"""Single-writer group commit for the Hot path.

Every accepted batch and every refusal row is persisted by one dedicated
PostgreSQL connection.  Request handlers do the parallel CPU work (validation,
redaction, encryption, archive serialization, COPY-text formatting) and enqueue
a self-contained item.  The writer drains what is queued and commits it as one
transaction:

* the custody advisory lock is taken once, then replay is decided against the
  authoritative committed chain;
* custody hashes are computed in queue order, then archive objects are
  finalized and compressed in a small thread pool (hashlib/zstd release the
  GIL, so this uses the container's second core and keeps the event loop free);
* one COPY stream carries every event row of the group;
* custody links, archive outbox blobs and replication jobs are inserted with
  three bulk statements instead of one round trip per batch;
* one COMMIT, hence one fsync for every batch and refusal in the group.

Because this connection is the only writer of ``custody``, the chain head can be
cached in memory and read back from the database on every (re)connection.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from psycopg import AsyncConnection
from psycopg import InterfaceError as PgInterfaceError
from psycopg import OperationalError as PgOperationalError

from . import hklib
from .archive import PreparedArchive
from .config import (
    CUSTODY_LOCK_ID,
    WRITER_GROUP_DELAY_MS,
    WRITER_MAX_GROUP_BATCHES,
    WRITER_MAX_GROUP_EVENTS,
)
from .db import (
    GENESIS,
    fetch_custody_head,
    fetch_existing_batches,
    insert_archive_pending_bulk,
    insert_custody_bulk,
    insert_events_copy,
    insert_rejections_bulk,
    insert_replication_jobs_bulk,
    pack_archive_bytes,
)

MAX_GROUP_ITEMS = 256
MAX_GROUP_BATCHES = max(1, WRITER_MAX_GROUP_BATCHES)
MAX_GROUP_EVENTS = max(1, WRITER_MAX_GROUP_EVENTS)
GROUP_DELAY_SECONDS = max(0.0, WRITER_GROUP_DELAY_MS / 1000.0)
QUEUE_MAX_ITEMS = 2_048

logger = logging.getLogger("hk.writer")


class WriterStopped(RuntimeError):
    """The writer is shutting down; the request must return 503."""


@dataclass(slots=True)
class AcceptedBatch:
    batch_id: uuid.UUID
    batch_id_text: str
    source_module: str
    key_fingerprint: str
    created_at_raw: str
    received_at: datetime
    event_count: int
    payload_hash: str
    merkle_root: str
    pow_nonce: int
    pow_difficulty: int
    required_difficulty: int
    leaves_bytes: bytes
    copy_block: bytes
    archive: PreparedArchive
    future: asyncio.Future | None = None
    replay: bool = False


@dataclass(slots=True)
class RejectionRecord:
    batch_id: str | None
    sender_pseudo: str
    cause: str
    http_code: int
    future: asyncio.Future | None = None


def _finalize_storage(
    archive: PreparedArchive, previous: str, current: str
) -> tuple[bytes, str, bytes, bool]:
    """Hash + compress one archive object; runs in a worker thread."""
    object_bytes, archive_sha = archive.finalize(previous, current)
    packed, compressed = pack_archive_bytes(object_bytes)
    return object_bytes, archive_sha, packed, compressed


class CommitWriter:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self._queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=QUEUE_MAX_ITEMS)
        self._deferred: deque[Any] = deque()
        self._task: asyncio.Task | None = None
        self._ready: asyncio.Event | None = None
        self._conn: AsyncConnection | None = None
        self._head: str = GENESIS
        self._stopping = False
        # Two workers match the 1.5 vCPU budget without oversubscribing the
        # event loop; the work is mostly hashlib/zlib, which release the GIL.
        self._pool: ThreadPoolExecutor | None = None

    # --- lifecycle -----------------------------------------------------------

    async def start(self) -> None:
        self._ready = asyncio.Event()
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="hk-finalize")
        self._task = asyncio.create_task(self._run(), name="commit-writer")
        await self._ready.wait()

    async def stop(self) -> None:
        self._stopping = True
        task = self._task
        self._task = None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self._fail_pending(WriterStopped("writer stopped"))
        pool = self._pool
        self._pool = None
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                await conn.close()
            except Exception:  # noqa: BLE001
                pass

    # --- submission ----------------------------------------------------------

    async def submit_batch(self, item: AcceptedBatch) -> str:
        """Enqueue an accepted batch and wait until it is committed."""
        if self._stopping:
            raise WriterStopped("writer stopped")
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        item.future = future
        await self._queue.put(item)
        return await future

    def submit_rejection(
        self,
        *,
        batch_id: str | None,
        sender_pseudo: str,
        cause: str,
        http_code: int,
    ) -> asyncio.Future:
        """Enqueue a refusal row; the returned future resolves once committed.

        Refusals are never awaited on the response path: the caller attaches a
        callback that increments ``hk_rejections_total`` only when the row is
        really committed, so the D dashboard's API-vs-DB comparison stays exact
        even under a 50k events/s wall of invalid PoW.
        """
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        item = RejectionRecord(
            batch_id=batch_id,
            sender_pseudo=sender_pseudo,
            cause=cause,
            http_code=int(http_code),
            future=future,
        )
        if self._stopping:
            future.set_result(False)
            return future
        try:
            self._queue.put_nowait(item)
        except asyncio.QueueFull:
            async def _enqueue_later() -> None:
                try:
                    await self._queue.put(item)
                except asyncio.CancelledError:
                    self._resolve_rejection(item, False)

            asyncio.create_task(_enqueue_later(), name="rejection-enqueue")
        return future

    # --- writer loop ---------------------------------------------------------

    async def _run(self) -> None:
        backoff = 0.05
        while not self._stopping:
            try:
                await self._connect()
                break
            except asyncio.CancelledError:
                self._fail_pending(WriterStopped("writer stopped"))
                return
            except Exception:  # noqa: BLE001 - database still starting
                await asyncio.sleep(backoff)
                backoff = min(1.0, backoff * 2)
        if self._ready is not None:
            self._ready.set()
        try:
            while not self._stopping:
                group = await self._collect_group()
                try:
                    await self._process_group(group)
                except asyncio.CancelledError:
                    for item in group:
                        self._fail_item(item, WriterStopped("writer stopped"))
                    raise
        except asyncio.CancelledError:
            pass
        finally:
            self._fail_pending(WriterStopped("writer stopped"))

    async def _connect(self) -> None:
        old = self._conn
        self._conn = None
        if old is not None:
            try:
                await old.close()
            except Exception:  # noqa: BLE001
                pass
        conn = await AsyncConnection.connect(
            self.dsn, autocommit=True, connect_timeout=5
        )
        await conn.execute("SET application_name = 'hk-commit-writer'")
        self._head = await fetch_custody_head(conn)
        self._conn = conn

    async def _collect_group(self) -> list[Any]:
        first = await self._next_item()
        group: list[Any] = [first]
        batches = 1 if isinstance(first, AcceptedBatch) else 0
        events = first.event_count if isinstance(first, AcceptedBatch) else 0
        loop = asyncio.get_running_loop()
        deadline = loop.time() + GROUP_DELAY_SECONDS
        while len(group) < MAX_GROUP_ITEMS:
            nxt = self._pop_nowait()
            if nxt is None:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                try:
                    nxt = await asyncio.wait_for(self._queue.get(), timeout=remaining)
                except asyncio.TimeoutError:
                    break
            if isinstance(nxt, AcceptedBatch):
                size = nxt.event_count
                if batches >= MAX_GROUP_BATCHES or events + size > MAX_GROUP_EVENTS:
                    self._deferred.append(nxt)
                    break
                batches += 1
                events += size
            group.append(nxt)
        return group

    async def _next_item(self) -> Any:
        if self._deferred:
            return self._deferred.popleft()
        return await self._queue.get()

    def _pop_nowait(self) -> Any | None:
        if self._deferred:
            return self._deferred.popleft()
        try:
            return self._queue.get_nowait()
        except asyncio.QueueEmpty:
            return None

    async def _process_group(self, group: list[Any]) -> None:
        try:
            await self._commit_group(group)
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate a failed group
            first_error = exc
            logger.warning(
                "commit group failed (%d items): %s", len(group), type(exc).__name__
            )
        broken = self._connection_broken(first_error)
        if broken:
            try:
                await self._connect()
            except Exception as reconnect_error:  # noqa: BLE001
                for item in group:
                    self._fail_item(item, reconnect_error)
                await asyncio.sleep(0.2)
                return
        if len(group) == 1:
            self._fail_item(group[0], first_error)
            return
        # Retry one item per transaction so a single bad row cannot take a
        # whole group down; each retry re-runs the replay pre-check.
        for item in group:
            try:
                await self._commit_group([item])
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self._fail_item(item, exc)
                if self._connection_broken(exc):
                    try:
                        await self._connect()
                    except Exception:  # noqa: BLE001
                        pass

    def _connection_broken(self, exc: BaseException) -> bool:
        conn = self._conn
        if conn is None or conn.closed:
            return True
        return isinstance(exc, (PgOperationalError, PgInterfaceError))

    async def _commit_group(self, group: list[Any]) -> None:
        conn = self._conn
        if conn is None or conn.closed:
            await self._connect()
            conn = self._conn
        assert conn is not None
        accepted = [item for item in group if isinstance(item, AcceptedBatch)]
        rejections = [item for item in group if isinstance(item, RejectionRecord)]
        previous = self._head
        async with conn.transaction():
            if accepted:
                # The xact lock makes replay/reject decisions authoritative
                # against any external writer and keeps custody.seq in chain
                # order.  Replay is checked before paying for archive bytes.
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(%s)", (CUSTODY_LOCK_ID,)
                )
                existing = await fetch_existing_batches(
                    conn, (item.batch_id for item in accepted)
                )
                local: set[uuid.UUID] = set()
                live: list[AcceptedBatch] = []
                for item in accepted:
                    if item.batch_id in existing or item.batch_id in local:
                        item.replay = True
                    else:
                        item.replay = False
                        local.add(item.batch_id)
                        live.append(item)

                chains: list[tuple[AcceptedBatch, str, str]] = []
                for item in live:
                    current = hklib.custody_hash(
                        previous,
                        item.batch_id_text,
                        item.payload_hash,
                        item.merkle_root,
                        item.created_at_raw,
                        item.source_module,
                        item.pow_nonce,
                        item.pow_difficulty,
                    )
                    chains.append((item, previous, current))
                    previous = current

                if chains:
                    loop = asyncio.get_running_loop()
                    pool = self._pool
                    if pool is None:
                        raise WriterStopped("writer stopped")
                    prepared = await asyncio.gather(
                        *(
                            loop.run_in_executor(
                                pool, _finalize_storage, item.archive, prev, cur
                            )
                            for item, prev, cur in chains
                        )
                    )
                    await insert_events_copy(
                        conn, b"".join(item.copy_block for item in live)
                    )
                    custody_values: list[dict[str, Any]] = []
                    archive_rows: list[tuple] = []
                    for (item, prev, cur), result in zip(chains, prepared):
                        object_bytes, archive_sha, packed, compressed = result
                        custody_values.append({
                            "batch_id": item.batch_id,
                            "source_module": item.source_module,
                            "key_fingerprint": item.key_fingerprint,
                            "created_at": item.created_at_raw,
                            "received_at": item.received_at,
                            "event_count": item.event_count,
                            "payload_hash": item.payload_hash,
                            "merkle_root": item.merkle_root,
                            "previous_hash": prev,
                            "current_hash": cur,
                            "pow_nonce": item.pow_nonce,
                            "pow_difficulty": item.pow_difficulty,
                            "required_difficulty": item.required_difficulty,
                            "archive_sha256": archive_sha,
                            "archive_size": len(object_bytes),
                            "leaves_bytes": item.leaves_bytes,
                        })
                        archive_rows.append((
                            item.batch_id,
                            item.archive.object_key,
                            packed,
                            archive_sha,
                            len(object_bytes),
                            item.received_at,
                            compressed,
                        ))
                    await insert_custody_bulk(conn, custody_values)
                    await insert_archive_pending_bulk(conn, archive_rows)
                    await insert_replication_jobs_bulk(
                        conn,
                        [item.batch_id for item in live],
                        live[0].received_at,
                    )
            if rejections:
                await insert_rejections_bulk(
                    conn,
                    [
                        (
                            item.batch_id,
                            item.sender_pseudo,
                            item.cause,
                            item.http_code,
                        )
                        for item in rejections
                    ],
                )
        # The transaction committed: publish the new chain head and outcomes.
        self._head = previous
        for item in accepted:
            future = item.future
            if future is not None and not future.done():
                future.set_result("replay" if item.replay else "accepted")
        for item in rejections:
            self._resolve_rejection(item, True)

    # --- completion helpers --------------------------------------------------

    def _resolve_rejection(self, item: RejectionRecord, value: bool) -> None:
        future = item.future
        if future is not None and not future.done():
            future.set_result(value)

    def _fail_item(self, item: Any, error: BaseException) -> None:
        future = item.future
        if future is None or future.done():
            return
        if isinstance(item, RejectionRecord):
            future.set_result(False)
            return
        future.set_exception(error)

    def _fail_pending(self, error: BaseException) -> None:
        items: list[Any] = list(self._deferred)
        self._deferred.clear()
        while True:
            try:
                items.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        for item in items:
            self._fail_item(item, error)
