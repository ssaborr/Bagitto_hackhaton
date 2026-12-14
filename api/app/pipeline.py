"""Durable intake materialiser (separate process, same container as the API).

The API commits ONE small durable row per accepted batch in ``intake_batches``
and returns 202 immediately; ``hk_ingestion_seconds`` measures that durable Hot
write.  This process then materialises, in intake order and within the
contract's 5 s budget, everything the rest of the system expects:

* the custody chain link (hash chain, computed here as sole chain writer);
* the events rows (prebuilt COPY block stored in the intake payload);
* the exact WORM archive bytes, compressed in the outbox (``archive_pending``);
* the three replication jobs.

All rows of one group are committed in ONE transaction together with the
``state='done'`` update (payload freed, row kept forever as replay registry).
Running in its own process uses the second (half) CPU of the API container
without competing with the request event loop for the GIL.
"""

from __future__ import annotations

import asyncio
import logging
import signal
from types import SimpleNamespace

from minio import Minio
from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool
from urllib3 import PoolManager, Timeout

from . import hklib
from .archive import ArchiveWorker, unpack_intake_payload
from .config import (
    CUSTODY_LOCK_ID,
    MINIO_HOSTS,
    NODES,
    PIPELINE_MAX_BATCHES,
    PIPELINE_POLL_SECONDS,
    Settings,
)
from .db import (
    copy_field,
    fetch_custody_head,
    insert_archive_pending_bulk,
    insert_custody_bulk,
    insert_events_copy,
    insert_replication_jobs_bulk,
)
from .fastjson import loads_fast

logger = logging.getLogger("hk.pipeline")

PENDING_SQL = (
    "SELECT seq, batch_id::text, received_at, source_module, key_fingerprint, "
    "created_at_raw, payload_hash, merkle_root, event_count, pow_nonce, "
    "pow_difficulty, required_difficulty, leaves_bytes, payload "
    "FROM intake_batches WHERE state = 'pending' ORDER BY seq LIMIT %s"
)


def _copy_block(archive, leaves_bytes: bytes, batch_id_text: str, received_at) -> bytes:
    """Rebuild the exact events COPY block from the archive's masked events.

    The archive bytes are already in the intake row (stored once, in place of a
    duplicate COPY text).  The logs array cannot contain a raw ``"],`` sequence
    inside a string because JSON quotes are escaped, so the delimiters are
    unambiguous.  Parsing 500 events with orjson costs ~2 ms in this process.
    """
    mid = archive.batch_mid
    marker = b'"logs":['
    start = mid.index(marker) + len(marker)
    end = mid.index(b'],"merkle_root"', start)
    logs = loads_fast(b"[" + mid[start:end] + b"]")
    received_text = str(received_at)
    leaves = memoryview(leaves_bytes)
    lines: list[str] = []
    for index, event in enumerate(logs):
        leaf_hash = leaves[index * 32:(index + 1) * 32].hex()
        lines.append(
            f"{received_text}\t{event['log_id']}\t{batch_id_text}"
            f"\t{event['timestamp']}\t{event['source_type']}"
            f"\t{copy_field(event['source_node'])}\t{event['src_ip_pseudo']}"
            f"\t{event['dst_ip_pseudo']}\t{event['subject_pseudo']}"
            f"\t{event['actor_pseudo']}\t{copy_field(event['action'])}"
            f"\t{event['status']}\t{event['event_type']}"
            f"\t{copy_field(event['content'])}\t{index}\t{leaf_hash}\n"
        )
    return "".join(lines).encode("utf-8")


def _build_group(rows, head: str):
    """Hash the chain and finalise archives outside the transaction."""
    previous = head
    events = []
    custody_values = []
    archive_rows = []
    seqs = []
    batch_ids = []
    for row in rows:
        (
            seq, batch_id_text, received_at, source_module, key_fingerprint,
            created_at_raw, payload_hash, merkle_root, event_count, pow_nonce,
            pow_difficulty, required_difficulty, leaves_bytes, payload,
        ) = row
        current = hklib.custody_hash(
            previous,
            batch_id_text,
            payload_hash,
            merkle_root,
            created_at_raw,
            source_module,
            int(pow_nonce),
            int(pow_difficulty),
        )
        archive = unpack_intake_payload(batch_id_text, bytes(payload))
        copy_block = _copy_block(
            archive, bytes(leaves_bytes), batch_id_text, received_at
        )
        object_bytes, archive_sha = archive.finalize(previous, current)
        # The exact bytes are rebuilt by the archive worker from the intake
        # fragments + custody hashes; only their hash and size are needed here.
        events.append(copy_block)
        custody_values.append({
            "batch_id": batch_id_text,
            "source_module": source_module,
            "key_fingerprint": key_fingerprint,
            "created_at": created_at_raw,
            "received_at": received_at,
            "event_count": int(event_count),
            "payload_hash": payload_hash,
            "merkle_root": merkle_root,
            "previous_hash": previous,
            "current_hash": current,
            "pow_nonce": int(pow_nonce),
            "pow_difficulty": int(pow_difficulty),
            "required_difficulty": int(required_difficulty),
            "archive_sha256": archive_sha,
            "archive_size": len(object_bytes),
            "leaves_bytes": bytes(leaves_bytes),
        })
        archive_rows.append((
            batch_id_text,
            archive.object_key,
            None,
            archive_sha,
            len(object_bytes),
            received_at,
            False,
        ))
        seqs.append(seq)
        batch_ids.append(batch_id_text)
        previous = current
    return previous, events, custody_values, archive_rows, seqs, batch_ids


async def _commit_group(conn, rows, head: str) -> str:
    previous, events, custody_values, archive_rows, seqs, batch_ids = _build_group(
        rows, head
    )
    async with conn.transaction():
        await insert_events_copy(conn, b"".join(events))
        await insert_custody_bulk(conn, custody_values)
        await insert_archive_pending_bulk(conn, archive_rows)
        await insert_replication_jobs_bulk(conn, batch_ids, rows[0][2])
        await conn.execute(
            # Keep payload/leaves until all three replication jobs finish: the
            # archive worker rebuilds the WORM bytes from them.
            "UPDATE intake_batches SET state = 'done', processed_at = now(), "
            "attempts = attempts + 1 WHERE seq = ANY(%s)",
            (seqs,),
        )
    return previous


async def _connect(settings: Settings) -> AsyncConnection:
    conn = await AsyncConnection.connect(
        settings.db_dsn, autocommit=True, connect_timeout=5
    )
    await conn.execute("SET application_name = 'hk-pipeline'")
    # Session-level advisory lock: only one materialiser may own the chain.
    await conn.execute("SELECT pg_advisory_lock(%s)", (CUSTODY_LOCK_ID,))
    return conn


async def run(stopping: asyncio.Event | None = None) -> None:
    settings = Settings()
    stopping = stopping or asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stopping.set)
        except (NotImplementedError, RuntimeError):
            pass
    conn: AsyncConnection | None = None
    backoff = 0.05
    head = ""
    while not stopping.is_set():
        try:
            if conn is None or conn.closed:
                conn = await _connect(settings)
                head = await fetch_custody_head(conn)
                logger.info("pipeline started (chain head %s…)", head[:12])
            cur = await conn.execute(PENDING_SQL, (PIPELINE_MAX_BATCHES,))
            rows = await cur.fetchall()
            if not rows:
                backoff = 0.05
                try:
                    await asyncio.wait_for(
                        stopping.wait(), timeout=PIPELINE_POLL_SECONDS
                    )
                except asyncio.TimeoutError:
                    pass
                continue
            try:
                import time as _time

                started = _time.perf_counter()
                head = await _commit_group(conn, rows, head)
                elapsed = (_time.perf_counter() - started) * 1000.0
                if elapsed > 150.0:
                    logger.warning(
                        "slow pipeline group: %.1f ms rows=%d events=%d",
                        elapsed,
                        len(rows),
                        sum(int(row[8]) for row in rows),
                    )
                backoff = 0.05
            except Exception as exc:  # noqa: BLE001 - isolate a bad group
                logger.warning(
                    "intake group failed (%d rows): %s", len(rows), type(exc).__name__
                )
                if conn.closed:
                    raise
                # Retry row by row so one poison batch cannot block the rest.
                for row in rows:
                    try:
                        head = await _commit_group(conn, [row], head)
                    except Exception as single_exc:  # noqa: BLE001
                        if conn.closed:
                            raise
                        logger.error(
                            "intake row seq=%s failed: %s",
                            row[0],
                            type(single_exc).__name__,
                        )
                        if isinstance(single_exc, ValueError):
                            # Corrupt payload: cannot ever materialise.
                            await conn.execute(
                                "UPDATE intake_batches SET state = 'failed', "
                                "payload = NULL, processed_at = now() "
                                "WHERE seq = %s",
                                (row[0],),
                            )
                        else:
                            raise
                await asyncio.sleep(backoff)
                backoff = min(1.0, backoff * 2)
        except asyncio.CancelledError:
            break
        except Exception as exc:  # noqa: BLE001 - database restart etc.
            logger.warning("pipeline error: %s", type(exc).__name__)
            if conn is not None:
                try:
                    await conn.close()
                except Exception:  # noqa: BLE001
                    pass
            conn = None
            await asyncio.sleep(backoff)
            backoff = min(1.0, backoff * 2)
    if conn is not None:
        try:
            await conn.close()
        except Exception:  # noqa: BLE001
            pass


async def _run_archiver(stopping: asyncio.Event) -> None:
    """Replicate staged WORM objects to N1/N2/N3 from THIS process.

    Running archive rebuild + MinIO PUTs here (a separate OS process from the
    API) keeps the request event loop free of zstd/hash/GIL bursts, so
    ``db_commit`` is no longer delayed by background archive ticks.
    """
    settings = Settings()
    pool = AsyncConnectionPool(
        settings.db_dsn,
        min_size=1,
        max_size=4,
        open=False,
        max_idle=60,
        check=AsyncConnectionPool.check_connection,
    )
    await pool.open(wait=False)
    minio = {
        node: Minio(
            MINIO_HOSTS[node],
            access_key=settings.minio_user,
            secret_key=settings.minio_password,
            secure=False,
            http_client=PoolManager(
                timeout=Timeout(connect=2.0, read=3.0),
                maxsize=16,
                retries=False,
            ),
        )
        for node in NODES
    }
    shim = SimpleNamespace(
        state=SimpleNamespace(
            settings=settings, db=pool, minio=minio, storage_stats={}
        )
    )
    worker = ArchiveWorker(shim)
    logger.info("archive worker started in pipeline process")
    while not stopping.is_set():
        try:
            await worker.tick()
        except asyncio.CancelledError:
            break
        except Exception as exc:  # noqa: BLE001 - background loop must survive
            logger.warning("archive tick error: %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stopping.wait(), timeout=0.25)
        except asyncio.TimeoutError:
            pass
    try:
        await pool.close()
    except Exception:  # noqa: BLE001
        pass


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    async def _both() -> None:
        stopping = asyncio.Event()
        await asyncio.gather(run(stopping), _run_archiver(stopping))

    asyncio.run(_both())


if __name__ == "__main__":
    main()
