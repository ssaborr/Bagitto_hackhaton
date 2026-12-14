"""Archive layout, MinIO helpers and the durable asynchronous replicator.

Design choice (documented in README): one JSON object per accepted batch per
node, under ``batches/<batch_id>.json``.  The object embeds the cleaned batch and
its manifest, so N1/N2/N3 always hold the same number of objects (the F trial
compares object counts) while the manifest still exposes the Merkle leaves,
root, payload hash and a verifiable hash of the cleaned batch.

The Hot commit is the end of the request.  Bytes are staged in
``archive_pending`` and three ``replication_jobs`` are committed atomically with
the custody link/events.  The worker below retries each node independently, with
idempotent PUTs so a write is never duplicated after a lost DB update.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import struct
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from minio.error import S3Error

from . import hklib
from .config import (
    ARCHIVE_PREFIX,
    BUCKET,
    NODES,
    Settings,
)
from .fastjson import archive_event_bytes, quoted_ascii, string as json_string
from .metrics import metrics

MAX_JOB_BATCH = 60
MAX_HEAD_SWEEP = 600


def archive_object_key(batch_id: str) -> str:
    return f"{ARCHIVE_PREFIX}{batch_id}.json"


def object_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unpack_archive_bytes(raw: bytes) -> bytes:
    """Decode a staged outbox blob: zstd (current) or zlib (older rows)."""
    try:
        import zstandard

        return zstandard.ZstdDecompressor().decompress(raw, max_output_size=64 * 1024 * 1024)
    except Exception:  # noqa: BLE001 - fall back to the legacy zlib format
        return zlib.decompress(raw)


INTAKE_FRAGMENT_COUNT = 8  # 3 batch fragments + 4 manifest fragments + private


def pack_intake_payload(archive: "PreparedArchive") -> bytes:
    """Compress the sanitised archive fragments for durable intake.

    The bytes stored in ``intake_batches.payload`` already contain masked text,
    pseudonymised identifiers and AES-GCM private envelopes only: nothing here
    is clear PII or a clear secret, so storing it is allowed by the contract
    ("masquer avant tout stockage").  zstd level 1 is ~1 ms for a 500-event
    batch and keeps the Hot WAL insert small.  The events COPY block is not
    stored: the materialiser rebuilds it from these exact archive events, so a
    500-event batch costs one payload, not two.
    """
    parts = (
        archive.batch_head,
        archive.batch_mid,
        archive.batch_tail,
        archive.manifest_a,
        archive.manifest_b,
        archive.manifest_c,
        archive.manifest_d,
        archive.private,
    )
    packed = bytearray()
    for part in parts:
        packed += struct.pack(">I", len(part))
        packed += part
    raw = bytes(packed)
    try:
        import zstandard

        return zstandard.ZstdCompressor(level=1).compress(raw)
    except ImportError:  # pragma: no cover - zstandard is vendored in the image
        return zlib.compress(raw, 3)


def unpack_intake_payload(batch_id: str, blob: bytes) -> PreparedArchive:
    """Inverse of :func:`pack_intake_payload`; runs in the pipeline process."""
    try:
        import zstandard

        raw = zstandard.ZstdDecompressor().decompress(
            bytes(blob), max_output_size=64 * 1024 * 1024
        )
    except Exception:  # noqa: BLE001 - legacy zlib fallback
        raw = zlib.decompress(bytes(blob))
    parts: list[bytes] = []
    offset = 0
    for _ in range(INTAKE_FRAGMENT_COUNT):
        if offset + 4 > len(raw):
            raise ValueError("intake payload truncated")
        (length,) = struct.unpack_from(">I", raw, offset)
        offset += 4
        parts.append(raw[offset:offset + length])
        offset += length
    if offset != len(raw):
        raise ValueError("intake payload has trailing bytes")
    archive = PreparedArchive(
        batch_id=batch_id,
        object_key=archive_object_key(batch_id),
        batch_head=parts[0],
        batch_mid=parts[1],
        batch_tail=parts[2],
        manifest_a=parts[3],
        manifest_b=parts[4],
        manifest_c=parts[5],
        manifest_d=parts[6],
        private=parts[7],
    )
    return archive


@dataclass(slots=True)
class PreparedArchive:
    """Everything in the archive object except the two chain hashes.

    The request path serializes the 500 events and the encrypted per-subject
    envelopes once and splits the batch and manifest documents around the
    ``current_hash``/``previous_hash`` slots.  The group-commit writer only
    splices the 64-byte hashes into these byte fragments and hashes the result;
    it never re-serializes events.
    """

    batch_id: str
    object_key: str
    batch_head: bytes
    batch_mid: bytes
    batch_tail: bytes
    manifest_a: bytes
    manifest_b: bytes
    manifest_c: bytes
    manifest_d: bytes
    private: bytes = b"{}"

    def finalize(self, previous_hash: str, current_hash: str) -> tuple[bytes, str]:
        current = current_hash.encode("ascii")
        previous = previous_hash.encode("ascii")
        batch_bytes = (
            self.batch_head + current + self.batch_mid + previous + self.batch_tail
        )
        batch_sha = hashlib.sha256(batch_bytes).hexdigest().encode("ascii")
        manifest_bytes = (
            self.manifest_a + batch_sha + self.manifest_b + current
            + self.manifest_c + previous + self.manifest_d
        )
        data = (
            b'{"batch":' + batch_bytes
            + b',"format":"hk2026.archive.v2","manifest":' + manifest_bytes
            + b',"private":' + self.private + b"}"
        )
        return data, hashlib.sha256(data).hexdigest()


def prepare_archive_object(
    *,
    batch_id: str,
    created_at_raw: str,
    source_module: str,
    payload_hash: str,
    merkle_root: str,
    event_count: int,
    received_at: datetime,
    key_fingerprint: str,
    pow_nonce: int,
    pow_difficulty: int,
    required_difficulty: int,
    leaves: list[str],
    event_bytes: list[bytes],
    private: bytes = b"{}",
) -> PreparedArchive:
    """Build the request-time fragments of the archive object."""
    received_at_iso = received_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    object_key = archive_object_key(batch_id)
    json_batch_id = json_string(batch_id)
    json_created_at = json_string(created_at_raw)
    json_received_at = json_string(received_at_iso)
    json_source_module = json_string(source_module)
    json_object_key = json_string(object_key)
    # Merkle leaves are lower-case hex digests.
    json_leaves = b"[" + b",".join(quoted_ascii(leaf) for leaf in leaves) + b"]"
    fp = key_fingerprint.encode("ascii")
    mr = merkle_root.encode("ascii")
    ph = payload_hash.encode("ascii")
    count = str(event_count).encode("ascii")
    nonce = str(pow_nonce).encode("ascii")
    difficulty = str(pow_difficulty).encode("ascii")
    required = str(required_difficulty).encode("ascii")

    batch_head = (
        b'{"batch_id":' + json_batch_id
        + b',"created_at":' + json_created_at
        + b',"current_hash":"'
    )
    batch_mid = (
        b'","event_count":' + count
        + b',"key_fingerprint":"' + fp + b'"'
        + b',"logs":[' + b",".join(event_bytes) + b"]"
        + b',"merkle_root":"' + mr + b'"'
        + b',"payload_hash":"' + ph + b'"'
        + b',"pow_difficulty":' + difficulty
        + b',"pow_nonce":' + nonce
        + b',"previous_hash":"'
    )
    batch_tail = (
        b'","received_at":' + json_received_at
        + b',"required_difficulty":' + required
        + b',"source_module":' + json_source_module
        + b"}"
    )
    manifest_a = (
        b'{"batch_id":' + json_batch_id
        + b',"batch_sha256":"'
    )
    manifest_b = (
        b'","created_at":' + json_created_at
        + b',"current_hash":"'
    )
    manifest_c = (
        b'","event_count":' + count
        + b',"format":"hk2026.manifest.v1"'
        + b',"key_fingerprint":"' + fp + b'"'
        + b',"leaves":' + json_leaves
        + b',"merkle_root":"' + mr + b'"'
        + b',"object_key":' + json_object_key
        + b',"payload_hash":"' + ph + b'"'
        + b',"pow_difficulty":' + difficulty
        + b',"pow_nonce":' + nonce
        + b',"previous_hash":"'
    )
    manifest_d = (
        b'","received_at":' + json_received_at
        + b',"redaction":"irreversible-before-storage"'
        + b',"required_difficulty":' + required
        + b',"source_module":' + json_source_module
        + b"}"
    )
    return PreparedArchive(
        batch_id=batch_id,
        object_key=object_key,
        batch_head=batch_head,
        batch_mid=batch_mid,
        batch_tail=batch_tail,
        manifest_a=manifest_a,
        manifest_b=manifest_b,
        manifest_c=manifest_c,
        manifest_d=manifest_d,
        private=bytes(private),
    )


def build_archive_object(
    *,
    batch_id: str,
    created_at_raw: str,
    source_module: str,
    payload_hash: str,
    merkle_root: str,
    event_count: int,
    received_at: datetime,
    key_fingerprint: str,
    pow_nonce: int,
    pow_difficulty: int,
    previous_hash: str,
    current_hash: str,
    required_difficulty: int,
    leaves: list[str],
    events: list[dict[str, Any]],
    private: bytes = b"{}",
) -> tuple[bytes, str]:
    """Return the exact bytes written to every node and their SHA-256.

    Nothing personal is in clear here: PII only appears inside the per-subject
    AES-GCM ciphertext of the ``private`` map, and free-text/action were
    redacted before this function is called.  Leaves are over the raw received
    events, as required by the contract; they are one-way hashes and do not
    reveal the payload.
    """
    prepared = prepare_archive_object(
        batch_id=batch_id,
        created_at_raw=created_at_raw,
        source_module=source_module,
        payload_hash=payload_hash,
        merkle_root=merkle_root,
        event_count=event_count,
        received_at=received_at,
        key_fingerprint=key_fingerprint,
        pow_nonce=pow_nonce,
        pow_difficulty=pow_difficulty,
        required_difficulty=required_difficulty,
        leaves=leaves,
        event_bytes=[archive_event_bytes(event) for event in events],
        private=private,
    )
    return prepared.finalize(previous_hash, current_hash)


def build_archive_event(event: dict[str, Any]) -> bytes:
    """Canonical bytes of one cleaned archive event (request-time helper)."""
    return archive_event_bytes(event)


def private_envelope(data_key: bytes | None, log_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    if data_key is None:
        return None
    from .crypto import b64, encrypt_private

    nonce, ciphertext = encrypt_private(data_key, log_id, payload)
    return {
        "nonce": b64(nonce),
        "ciphertext": b64(ciphertext),
        "key_ref": hashlib.sha256(data_key).hexdigest()[:32],
        "alg": "AES-256-GCM",
    }


# --- MinIO helpers ------------------------------------------------------------

def _norm_etag(value: str | None) -> str:
    return (value or "").strip().strip('"')


def put_bytes(client, key: str, data: bytes, sha256: str, batch_id: str) -> dict[str, Any]:
    result = client.put_object(
        BUCKET,
        key,
        io.BytesIO(data),
        length=len(data),
        content_type="application/json",
        metadata={"sha256": sha256, "batch-id": batch_id},
    )
    return {
        "key": key,
        "etag": _norm_etag(getattr(result, "etag", None)),
        "version_id": getattr(result, "version_id", None),
        "size": len(data),
        "sha256": sha256,
        "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def get_bytes(client, key: str) -> bytes:
    response = client.get_object(BUCKET, key)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def stat_etag(client, key: str) -> str | None:
    try:
        stat = client.stat_object(BUCKET, key)
        return _norm_etag(getattr(stat, "etag", None))
    except S3Error as exc:
        if exc.code in ("NoSuchKey", "NoSuchObject", "NotFound"):
            return None
        raise
    except Exception:  # noqa: BLE001 - caller treats network errors as "unknown"
        return None


def stat_sha256_metadata(client, key: str) -> str | None:
    try:
        stat = client.stat_object(BUCKET, key)
        metadata = {str(k).lower(): str(v) for k, v in (stat.metadata or {}).items()}
        return metadata.get("x-amz-meta-sha256") or metadata.get("sha256")
    except Exception:  # noqa: BLE001
        return None


def bucket_stats(client) -> tuple[int, int]:
    count = 0
    size = 0
    for item in client.list_objects(BUCKET, prefix=ARCHIVE_PREFIX, recursive=True):
        count += 1
        size += int(getattr(item, "size", 0) or 0)
    return count, size


# --- asynchronous replicator --------------------------------------------------


def _build_due_batches(
    batch_ids: list[str],
    blob_rows: dict[str, tuple],
    jobs_by_batch: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    batches: list[dict[str, Any]] = []
    for batch_id in batch_ids:
        blob = blob_rows.get(batch_id)
        jobs = jobs_by_batch.get(batch_id) or []
        if blob is None or not jobs:
            continue
        if blob[2] is None:
            # New outbox rows carry no duplicated bytes: rebuild the exact
            # WORM object from the intake fragments + custody chain hashes and
            # verify it against the SHA-256 recorded in custody.
            payload = blob[8]
            if payload is None:
                continue
            archive = unpack_intake_payload(batch_id, bytes(payload))
            data, sha = archive.finalize(blob[6], blob[7])
            if sha != blob[3] or len(data) != int(blob[4]):
                continue
        else:
            raw = bytes(blob[2])
            data = _unpack_archive_bytes(raw) if blob[5] else raw
        batches.append(
            {
                "batch_id": batch_id,
                "jobs": jobs,
                "key": blob[1],
                "data": data,
                "sha256": blob[3],
                "size": int(blob[4]),
            }
        )
    return batches

class ArchiveWorker:
    """Copy each staged object to N1/N2/N3, grouped by batch.

    One batch has three jobs and one staged payload.  Fetching/decompressing
    the payload once and marking all three jobs in a single transaction cuts
    the replicator's DB/CPU cost by roughly 3x compared with the naive
    per-job loop, which matters while the jury ingests at 15 000 events/s.
    """

    def __init__(self, app) -> None:
        self.app = app
        self.settings: Settings = app.state.settings
        self.running = True
        self._last_metrics = 0.0

    async def run(self) -> None:
        while self.running:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - background loop must survive
                pass
            await asyncio.sleep(0.25)

    async def stop(self) -> None:
        self.running = False

    async def tick(self) -> None:
        import time

        now = time.monotonic()
        if now - self._last_metrics >= 1.0:
            # Publish queue state BEFORE any slow MinIO call: when a node is
            # down, Grafana must show the pending copies immediately.
            await update_replication_metrics(self.app)
            self._last_metrics = now
        batches = await self._due_batches()
        if batches:
            semaphore = asyncio.Semaphore(6)

            async def limited(batch: dict[str, Any]) -> Any:
                async with semaphore:
                    return await self._replicate_batch(batch)

            results = await asyncio.gather(
                *(limited(batch) for batch in batches), return_exceptions=True
            )
            outcomes = [item for item in results if isinstance(item, tuple)]
            if outcomes:
                await self._apply_outcomes(outcomes)
            await update_replication_metrics(self.app)
            self._last_metrics = time.monotonic()

    async def _due_batches(self) -> list[dict[str, Any]]:
        try:
            async with self.app.state.db.connection(timeout=3) as conn:
                cur = await conn.execute(
                    "SELECT batch_id::text FROM replication_jobs "
                    "WHERE status = 'pending' AND next_attempt_at <= now() "
                    "GROUP BY batch_id ORDER BY min(next_attempt_at) ASC LIMIT %s",
                    (MAX_JOB_BATCH,),
                )
                batch_ids = [row[0] for row in await cur.fetchall()]
                if not batch_ids:
                    return []
                cur = await conn.execute(
                    "SELECT id, batch_id::text, node, attempts FROM replication_jobs "
                    "WHERE batch_id = ANY(%s::uuid[]) AND status = 'pending'",
                    (batch_ids,),
                )
                job_rows = await cur.fetchall()
                cur = await conn.execute(
                    "SELECT p.batch_id::text, p.object_key, p.object_bytes, p.archive_sha256, "
                    "       p.size_bytes, p.compressed, c.previous_hash, c.current_hash, "
                    "       i.payload "
                    "FROM archive_pending p "
                    "JOIN custody c ON c.batch_id = p.batch_id "
                    "LEFT JOIN intake_batches i ON i.batch_id = p.batch_id "
                    "WHERE p.batch_id = ANY(%s::uuid[])",
                    (batch_ids,),
                )
                blob_rows = {row[0]: row for row in await cur.fetchall()}
        except Exception:  # noqa: BLE001
            return []

        jobs_by_batch: dict[str, list[dict[str, Any]]] = {batch_id: [] for batch_id in batch_ids}
        for row in job_rows:
            jobs_by_batch.setdefault(row[1], []).append(
                {"id": row[0], "batch_id": row[1], "node": row[2], "attempts": int(row[3])}
            )

        # Decompressing up to 60 zstd blobs is CPU work that must not block the
        # ingest event loop; one worker call decodes the whole tick.
        return await asyncio.to_thread(
            _build_due_batches, batch_ids, blob_rows, jobs_by_batch
        )

    async def _replicate_batch(self, batch: dict[str, Any]) -> tuple:
        """PUT one batch to its nodes; return the raw outcomes for the next commit."""
        outcomes = await asyncio.gather(
            *(self._process_node(batch, job) for job in batch["jobs"]),
            return_exceptions=True,
        )
        done: list[dict[str, Any]] = []
        failed: list[tuple[dict[str, Any], str]] = []
        for outcome in outcomes:
            if isinstance(outcome, BaseException) or outcome is None:
                continue
            job, info, error = outcome
            if info is not None:
                done.append({"job": job, "info": info})
            else:
                failed.append((job, error or "Error"))
        return batch, done, failed

    async def _apply_outcomes(self, results: list[tuple]) -> None:
        """Persist every tick's replication results in one transaction.

        The archives themselves are already written (idempotent PUTs); this
        transaction only records job status and drops the staged bytes.  Four
        bulk statements cover the whole tick (one update for done jobs, one
        unnest update for custody storage/etag, one for retries, one delete),
        instead of three to four round trips per replicated batch: during a
        15k events/s trial the worker replicates 30 batches/s and the per-row
        loop alone competed with the hot commit writer for the 1 vCPU Hot
        budget.  A lost commit merely causes an idempotent retry, so
        `synchronous_commit=off` keeps fsync off the replicator path.
        """
        done_ids: list[int] = []
        custody_batch_ids: list[str] = []
        custody_storage: list[str] = []
        custody_etags: list[str] = []
        failed_ids: list[int] = []
        failed_delays: list[int] = []
        failed_errors: list[str] = []
        pending_batches: list[str] = []
        for batch, done, failed in results:
            if done:
                done_ids.extend(int(entry["job"]["id"]) for entry in done)
                storage = {entry["job"]["node"]: entry["info"] for entry in done}
                custody_batch_ids.append(batch["batch_id"])
                custody_storage.append(
                    json.dumps(storage, ensure_ascii=False, separators=(",", ":"))
                )
                custody_etags.append(
                    next((entry["info"].get("etag") or None for entry in done), None)
                )
            for job, error in failed:
                failed_ids.append(int(job["id"]))
                failed_delays.append(min(5, 2 ** min(job["attempts"], 3)))
                failed_errors.append((error or "Error")[:120])
            pending_batches.append(batch["batch_id"])
        try:
            async with self.app.state.db.connection(timeout=4) as conn:
                async with conn.transaction():
                    await conn.execute("SET LOCAL synchronous_commit = off")
                    if done_ids:
                        await conn.execute(
                            "UPDATE replication_jobs SET status = 'done', attempts = attempts + 1, "
                            "updated_at = now(), last_error = NULL WHERE id = ANY(%s)",
                            (done_ids,),
                        )
                    if custody_batch_ids:
                        await conn.execute(
                            "UPDATE custody c SET "
                            "storage = coalesce(c.storage, '{}'::jsonb) || s.storage::jsonb, "
                            "archive_etag = COALESCE(NULLIF(c.archive_etag, ''), s.etag), "
                            "archive_last_modified = now() "
                            "FROM unnest(%s::uuid[], %s::text[], %s::text[]) "
                            "     AS s(batch_id, storage, etag) "
                            "WHERE c.batch_id = s.batch_id",
                            (custody_batch_ids, custody_storage, custody_etags),
                        )
                    if failed_ids:
                        await conn.execute(
                            "UPDATE replication_jobs j SET attempts = j.attempts + 1, "
                            "next_attempt_at = now() + (f.delay_s * interval '1 second'), "
                            "updated_at = now(), last_error = f.err "
                            "FROM unnest(%s::bigint[], %s::int[], %s::text[]) "
                            "     AS f(id, delay_s, err) "
                            "WHERE j.id = f.id",
                            (failed_ids, failed_delays, failed_errors),
                        )
                    # The staged bytes are only needed while a copy is pending.
                    if pending_batches:
                        await conn.execute(
                            "DELETE FROM archive_pending p WHERE p.batch_id = ANY(%s::uuid[]) "
                            "AND NOT EXISTS (SELECT 1 FROM replication_jobs j "
                            "                WHERE j.batch_id = p.batch_id AND j.status = 'pending')",
                            (pending_batches,),
                        )
                        # Free the intake payload once all three nodes hold the
                        # rebuilt WORM object; the row itself stays forever as
                        # the replay registry.
                        await conn.execute(
                            "UPDATE intake_batches i SET payload = NULL, leaves_bytes = NULL "
                            "WHERE i.batch_id = ANY(%s::uuid[]) AND i.payload IS NOT NULL "
                            "AND NOT EXISTS (SELECT 1 FROM replication_jobs j "
                            "                WHERE j.batch_id = i.batch_id AND j.status = 'pending')",
                            (pending_batches,),
                        )
        except Exception:  # noqa: BLE001 - objects are there; a retry will re-mark them
            pass

    async def _process_node(
        self, batch: dict[str, Any], job: dict[str, Any]
    ) -> tuple[dict[str, Any], dict[str, Any] | None, str | None]:
        node = job["node"]
        client = self.app.state.minio[node]
        try:
            info = await asyncio.wait_for(
                asyncio.to_thread(self._ensure_object, client, batch, job), timeout=4
            )
        except Exception as exc:  # noqa: BLE001
            metrics.replication_writes.labels(node=node, result="failed").inc()
            return job, None, type(exc).__name__
        metrics.replication_writes.labels(node=node, result="ok").inc()
        return job, info, None

    def _ensure_object(self, client, batch: dict[str, Any], job: dict[str, Any]) -> dict[str, Any]:
        # Idempotent: after a lost DB update, do not create a second version
        # (which would change the object count the F trial compares across
        # nodes).  The pre-check is only needed on retries.
        if job["attempts"] > 0 and stat_sha256_metadata(client, batch["key"]) == batch["sha256"]:
            return {
                "key": batch["key"],
                "etag": stat_etag(client, batch["key"]) or "",
                "version_id": None,
                "size": batch["size"],
                "sha256": batch["sha256"],
                "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "existing": True,
            }
        return put_bytes(client, batch["key"], batch["data"], batch["sha256"], batch["batch_id"])


async def update_replication_metrics(app) -> None:
    try:
        async with app.state.db.connection(timeout=2) as conn:
            cur = await conn.execute(
                "SELECT node, count(*), "
                "coalesce(EXTRACT(EPOCH FROM now() - min(created_at)), 0) "
                "FROM replication_jobs WHERE status = 'pending' GROUP BY node"
            )
            rows = await cur.fetchall()
    except Exception:  # noqa: BLE001
        return
    pending = {node: 0 for node in NODES}
    lag = {node: 0.0 for node in NODES}
    for node, count, age in rows:
        if node in pending:
            pending[node] = int(count)
            lag[node] = float(age or 0)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(pending[node])
        metrics.replication_lag.labels(node=node).set(lag[node])


async def refresh_storage_stats(app, *, full: bool = True) -> None:
    """Health + object/size counters cached in app.state.storage_stats."""
    stats = dict(getattr(app.state, "storage_stats", {}))

    async def one(node: str) -> None:
        client = app.state.minio[node]
        healthy = False
        try:
            healthy = bool(await asyncio.wait_for(asyncio.to_thread(client.bucket_exists, BUCKET), timeout=2))
        except Exception:  # noqa: BLE001
            healthy = False
        metrics.storage_healthy.labels(node=node).set(1 if healthy else 0)
        entry = dict(stats.get(node, {}))
        entry["healthy"] = healthy
        entry.setdefault("object_count", 0)
        entry.setdefault("size_bytes", 0)
        entry["last_sync_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        if healthy and full:
            try:
                count, size = await asyncio.wait_for(asyncio.to_thread(bucket_stats, client), timeout=4)
                entry["object_count"] = count
                entry["size_bytes"] = size
            except Exception:  # noqa: BLE001
                pass
        stats[node] = entry

    await asyncio.gather(*(one(node) for node in NODES), return_exceptions=True)
    app.state.storage_stats = stats


async def storage_watch(app) -> None:
    ticks = 0
    while True:
        try:
            # Listing every object on three nodes is a heavy, GIL-bound scan.
            # It is only needed for /storage/status, so skip it while a load
            # test is running and refresh every 10 s once the load stops.
            try:
                busy = app.state.pow_window.total > 0
            except Exception:  # noqa: BLE001
                busy = False
            full = (ticks % 2 == 0) and not busy
            await refresh_storage_stats(app, full=full)
        except Exception:  # noqa: BLE001
            pass
        ticks += 1
        await asyncio.sleep(5)


def storage_snapshot(app) -> dict[str, Any]:
    from .db import utcnow

    stats = getattr(app.state, "storage_stats", {})
    settings: Settings = app.state.settings
    retention_until = None
    try:
        from datetime import timedelta

        retention_until = (utcnow() + timedelta(days=int(settings.worm_retention_days))).isoformat().replace("+00:00", "Z")
    except Exception:  # noqa: BLE001
        retention_until = None
    nodes: dict[str, Any] = {}
    # Replication lag is refreshed by the archive loop; read the live gauges.
    from prometheus_client import REGISTRY

    def gauge(name: str, labels: dict[str, str]) -> float:
        try:
            value = REGISTRY.get_sample_value(name, labels)
            return float(value or 0)
        except Exception:  # noqa: BLE001
            return 0.0

    for node in NODES:
        entry = stats.get(node, {})
        healthy = bool(entry.get("healthy", False))
        node_data = {
            "healthy": healthy,
            "object_count": int(entry.get("object_count", 0)),
            "size_bytes": int(entry.get("size_bytes", 0)),
            "replication_lag_seconds": round(gauge("hk_replication_lag_seconds", {"node": node}), 3),
            "last_sync_at": entry.get("last_sync_at"),
            "object_lock_mode": "COMPLIANCE" if node in ("n2", "n3") else None,
            "retention_until": retention_until if node in ("n2", "n3") else None,
        }
        nodes[node] = node_data
    return {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "nodes": nodes,
    }
