"""Database helpers: rejections, audit chain, custody chain, bulk writes."""

from __future__ import annotations

import hashlib
import zlib
from datetime import datetime, timezone
from typing import Any

from psycopg.types.json import Jsonb

from . import hklib
from .config import AUDIT_LOCK_ID, Settings
from .metrics import metrics

GENESIS = "0" * 64


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def sender_pseudonym(settings: Settings, source_module: str | None, client_ip: str | None) -> str:
    material = f"{source_module or 'unknown'}|{client_ip or 'unknown'}"
    return hklib.pseudonym(settings.hmac_key, material, 16)


async def insert_rejection(
    conn,
    settings: Settings,
    *,
    batch_id: str | None,
    source_module: str | None,
    client_ip: str | None,
    cause: str,
    http_code: int,
) -> None:
    await conn.execute(
        "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) "
        "VALUES (%s, %s, %s, %s)",
        (
            batch_id,
            sender_pseudonym(settings, source_module, client_ip),
            cause,
            int(http_code),
        ),
    )


async def record_rejection(
    pool,
    settings: Settings,
    *,
    batch_id: str | None,
    source_module: str | None,
    client_ip: str | None,
    cause: str,
    http_code: int,
) -> bool:
    """Persist exactly one rejection row.  Returns True when committed.

    The caller increments ``hk_rejections_total`` only on success, so the D
    dashboard's API-vs-database comparison stays exact.  A rejection is never
    allowed to become a 500: on transient DB failure the original HTTP code is
    still returned, and the metric is not incremented.
    """
    row = (
        batch_id,
        sender_pseudonym(settings, source_module, client_ip),
        cause,
        int(http_code),
    )
    for attempt in range(2):
        try:
            async with pool.connection(timeout=2) as conn:
                await conn.execute(
                    "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) "
                    "VALUES (%s, %s, %s, %s)",
                    row,
                )
            return True
        except Exception:  # noqa: BLE001 - never turn a rejection into a 5xx
            if attempt:
                return False
    return False


async def append_audit(
    conn,
    *,
    action: str,
    result: str,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> str:
    """Append one link to the audit chain.

    Documented formula (README): `current = SHA256(previous_hash + canonical_json(payload))`
    where payload = {action, role, case_id, reason, result, details}.  `at` and
    `seq` are ordering metadata and are not part of the payload, so the chain is
    recomputable from the row fields alone.
    """
    payload = {
        "action": action,
        "role": role,
        "case_id": case_id,
        "reason": reason,
        "result": result,
        "details": details or {},
    }
    content = hklib.canonical_json(payload)
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_ID,))
    cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    row = await cur.fetchone()
    previous = row[0] if row else GENESIS
    current = hashlib.sha256(previous.encode("utf-8") + content).hexdigest()
    await conn.execute(
        "INSERT INTO audit_log "
        "(action, role, case_id, reason, result, details, previous_hash, current_hash) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        (action, role, case_id, reason, result, Jsonb(details or {}), previous, current),
    )
    # The counter is incremented by the caller only after the transaction
    # commits, so the API-vs-DB audit comparison in dashboard G is exact.
    return current


def audit_counter(action: str, result: str) -> None:
    metrics.audit_entries.labels(action=action, result=result).inc()


async def audit(
    pool,
    *,
    action: str,
    result: str,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> bool:
    try:
        async with pool.connection() as conn:
            async with conn.transaction():
                await append_audit(
                    conn,
                    action=action,
                    result=result,
                    role=role,
                    case_id=case_id,
                    reason=reason,
                    details=details,
                )
        audit_counter(action, result)
        return True
    except Exception:  # noqa: BLE001 - auditing must not break the response path
        return False


_CUSTODY_COLUMNS = (
    "previous_hash, batch_id, payload_hash, merkle_root, created_at, "
    "source_module, pow_nonce, pow_difficulty, current_hash"
)
_AUDIT_COLUMNS = (
    "action, role, case_id, reason, result, details, previous_hash, current_hash"
)


def verify_custody_rows(rows, anchor: str = GENESIS) -> tuple[bool, int]:
    """Pure verification loop (runs in a thread for long chains)."""
    previous = anchor
    for row in rows:
        (stored_previous, batch_id, payload_hash, merkle_root, created_at,
         source_module, pow_nonce, pow_difficulty, stored_current) = row
        if stored_previous != previous:
            return False, len(rows)
        expected = hklib.custody_hash(
            previous,
            str(batch_id),
            payload_hash,
            merkle_root,
            created_at,
            source_module,
            int(pow_nonce),
            int(pow_difficulty),
        )
        if expected != stored_current:
            return False, len(rows)
        previous = stored_current
    return True, len(rows)


def verify_audit_rows(rows, anchor: str = GENESIS) -> tuple[bool, int]:
    previous = anchor
    for row in rows:
        action, role, case_id, reason, result, details, stored_previous, stored_current = row
        if stored_previous != previous:
            return False, len(rows)
        payload = {
            "action": action,
            "role": role,
            "case_id": case_id,
            "reason": reason,
            "result": result,
            "details": details or {},
        }
        content = hklib.canonical_json(payload)
        expected = hashlib.sha256(previous.encode("utf-8") + content).hexdigest()
        if expected != stored_current:
            return False, len(rows)
        previous = stored_current
    return True, len(rows)


async def recompute_custody_chain(conn) -> tuple[bool, int]:
    cur = await conn.execute(
        f"SELECT {_CUSTODY_COLUMNS} FROM custody ORDER BY seq ASC"
    )
    rows = await cur.fetchall()
    return verify_custody_rows(rows)


async def recompute_audit_chain(conn) -> tuple[bool, int]:
    cur = await conn.execute(
        f"SELECT {_AUDIT_COLUMNS} FROM audit_log ORDER BY seq ASC"
    )
    rows = await cur.fetchall()
    return verify_audit_rows(rows)


async def recompute_custody_tail(conn, limit: int = 200) -> tuple[bool, int]:
    """Verify the last ``limit`` custody links plus their anchoring link.

    The extra row before the window supplies the anchor hash, so the checked
    tail is contiguous with the rest of the chain.  A full pass still runs
    periodically; this is the cheap per-10s health check.
    """
    cur = await conn.execute(
        f"SELECT {_CUSTODY_COLUMNS} FROM ("
        f"  SELECT seq, {_CUSTODY_COLUMNS} FROM custody ORDER BY seq DESC LIMIT %s"
        f") tail ORDER BY seq ASC",
        (max(1, int(limit)) + 1,),
    )
    rows = await cur.fetchall()
    if not rows:
        return True, 0
    anchor = GENESIS if len(rows) <= limit else rows[0][8]
    window = rows if len(rows) <= limit else rows[1:]
    ok, _ = verify_custody_rows(window, anchor)
    return ok, len(window)


async def recompute_audit_tail(conn, limit: int = 200) -> tuple[bool, int]:
    cur = await conn.execute(
        f"SELECT {_AUDIT_COLUMNS} FROM ("
        f"  SELECT seq, {_AUDIT_COLUMNS} FROM audit_log ORDER BY seq DESC LIMIT %s"
        f") tail ORDER BY seq ASC",
        (max(1, int(limit)) + 1,),
    )
    rows = await cur.fetchall()
    if not rows:
        return True, 0
    anchor = GENESIS if len(rows) <= limit else rows[0][7]
    window = rows if len(rows) <= limit else rows[1:]
    ok, _ = verify_audit_rows(window, anchor)
    return ok, len(window)


async def fetch_existing_batches(conn, batch_ids) -> set:
    """Batch ids already present in the custody chain (replay detection)."""
    ids = list(batch_ids)
    if not ids:
        return set()
    cur = await conn.execute(
        "SELECT batch_id FROM custody WHERE batch_id = ANY(%s)", (ids,)
    )
    return {row[0] for row in await cur.fetchall()}


async def fetch_custody_head(conn) -> str:
    cur = await conn.execute(
        "SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1"
    )
    row = await cur.fetchone()
    return row[0] if row else GENESIS


async def insert_rejections_bulk(conn, rows: list[tuple]) -> None:
    """Persist a group of refusals with one round trip (row = 4-tuple)."""
    if not rows:
        return
    async with conn.cursor() as cur:
        await cur.executemany(
            "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) "
            "VALUES (%s, %s, %s, %s)",
            rows,
        )


EVENTS_COPY_SQL = (
    "COPY events (received_at, log_id, batch_id, event_ts, source_type, "
    "source_node, src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, "
    "action, status, event_type, content_masked, leaf_index, leaf_hash) "
    "FROM STDIN WITH (FORMAT text)"
)


def copy_field(value: str) -> str:
    """Escape one text field for PostgreSQL's text COPY format.

    Only client-controlled fields (action, free text, source node) need this;
    UUIDs, timestamps, pseudonyms, hashes and integers are already safe.  A NUL
    cannot be represented by text COPY at all and is dropped from the stored
    copy (the archive keeps the canonical value).
    """
    if "\x00" in value:
        value = value.replace("\x00", "")
    if "\\" in value or "\t" in value or "\n" in value or "\r" in value:
        return (
            value.replace("\\", "\\\\")
            .replace("\t", "\\t")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
        )
    return value


async def insert_events_copy(conn, block: bytes) -> None:
    """Send a prebuilt text COPY block (all accepted rows of one group).

    Building the block once in the request replaces hundreds of per-row
    psycopg adaptations and awaits.  Measured on the target image: ~2 ms of
    Python to build 500 lines and ~10 ms of server COPY, versus ~16 ms for
    ``write_row`` plus its adaptation overhead.
    """
    if not block:
        return
    async with conn.cursor() as cur:
        async with cur.copy(EVENTS_COPY_SQL) as copy:
            await copy.write(block)


async def insert_events_bulk(conn, rows: list[tuple]) -> None:
    """Legacy per-row COPY helper kept for probes and tests."""
    if not rows:
        return
    async with conn.cursor() as cur:
        async with cur.copy(EVENTS_COPY_SQL) as copy:
            for row in rows:
                await copy.write_row(row)


async def insert_private_bulk(conn, rows: list[tuple]) -> None:
    if not rows:
        return
    types = ("uuid", "uuid", "text", "timestamptz", "bytea", "bytea")
    casts = ", ".join(f"%s::{kind}[]" for kind in types)
    sql = (
        "INSERT INTO event_private "
        "(batch_id, log_id, subject_pseudo, received_at, nonce, ciphertext) "
        f"SELECT * FROM unnest({casts})"
    )
    await conn.execute(sql, [list(column) for column in zip(*rows)])


CUSTODY_INSERT_PREFIX = (
    "INSERT INTO custody "
    "(batch_id, source_module, key_fingerprint, created_at, received_at, event_count, "
    "payload_hash, merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, "
    "pow_difficulty, required_difficulty, storage, integrity_status, archive_sha256, "
    "archive_size, merkle_leaves_bytes) VALUES "
)


def _custody_row(values: dict[str, Any]) -> tuple:
    # Merkle leaves are packed as raw 32-byte digests in a bytea column: a
    # 500-event batch costs 16 KiB instead of ~34 KiB of JSONB plus its parse
    # and TOAST work.  `merkle_leaves` (JSONB) stays in the schema for the
    # provided tooling, but the Hot path no longer materializes it.
    return (
        values["batch_id"],
        values["source_module"],
        values["key_fingerprint"],
        values["created_at"],
        values["received_at"],
        values["event_count"],
        values["payload_hash"],
        values["merkle_root"],
        values["previous_hash"],
        values["current_hash"],
        True,
        values["pow_nonce"],
        values["pow_difficulty"],
        values["required_difficulty"],
        Jsonb({}),
        "pending",
        values["archive_sha256"],
        values["archive_size"],
        values["leaves_bytes"],
    )


async def insert_custody(conn, values: dict[str, Any]) -> None:
    await conn.execute(
        CUSTODY_INSERT_PREFIX + "(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        _custody_row(values),
    )


async def insert_custody_bulk(conn, values_list: list[dict[str, Any]]) -> None:
    """Insert all custody links of a group in one round trip, in chain order."""
    if not values_list:
        return
    row_sql = "(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
    sql = CUSTODY_INSERT_PREFIX + ",".join([row_sql] * len(values_list))
    params = [value for values in values_list for value in _custody_row(values)]
    await conn.execute(sql, params)


ARCHIVE_ZLIB_LEVEL = 3
ARCHIVE_ZSTD_LEVEL = 1

try:  # Vendored wheel in the API image; zlib fallback keeps bare interpreters working.
    import zstandard as _zstd
except ImportError:  # pragma: no cover
    _zstd = None


def pack_archive_bytes(object_bytes: bytes) -> tuple[bytes, bool]:
    """Compress the staged WORM bytes for the durable outbox.

    Zstandard level 1 on a real 450 KiB archive object takes ~1.1 ms and
    yields ~171 KiB, versus ~7 ms / ~205 KiB for zlib level 3.  The replicator
    is the only reader, and it accepts both formats (it tries zstd first, then
    zlib), so old staged rows survive an upgrade.  Incompressible objects are
    stored raw.
    """
    raw = bytes(object_bytes)
    if _zstd is not None:
        packed = _zstd.ZstdCompressor(level=ARCHIVE_ZSTD_LEVEL).compress(raw)
    else:  # pragma: no cover
        packed = zlib.compress(raw, ARCHIVE_ZLIB_LEVEL)
    if len(packed) >= len(raw):
        return raw, False
    return packed, True


async def insert_archive_pending(
    conn,
    *,
    batch_id,
    object_key: str,
    object_bytes: bytes,
    archive_sha256: str,
    size_bytes: int,
    created_at: datetime,
) -> None:
    packed, is_compressed = pack_archive_bytes(object_bytes)
    await conn.execute(
        "INSERT INTO archive_pending "
        "(batch_id, object_key, object_bytes, archive_sha256, size_bytes, created_at, compressed) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (
            batch_id,
            object_key,
            packed,
            archive_sha256,
            size_bytes,
            created_at,
            is_compressed,
        ),
    )


async def insert_archive_pending_bulk(conn, rows: list[tuple]) -> None:
    """Insert pre-packed outbox rows: (batch_id, key, packed, sha, size, at, compressed)."""
    if not rows:
        return
    row_sql = "(%s, %s, %s, %s, %s, %s, %s)"
    sql = (
        "INSERT INTO archive_pending "
        "(batch_id, object_key, object_bytes, archive_sha256, size_bytes, created_at, compressed) "
        "VALUES " + ",".join([row_sql] * len(rows))
    )
    params = [value for row in rows for value in row]
    await conn.execute(sql, params)


async def insert_replication_jobs(conn, batch_id, created_at: datetime, nodes=("n1", "n2", "n3")) -> None:
    values = ",".join(["(%s, %s, 'pending', %s)"] * len(nodes))
    params: list[Any] = []
    for node in nodes:
        params.extend((batch_id, node, created_at))
    await conn.execute(
        "INSERT INTO replication_jobs (batch_id, node, status, next_attempt_at) "
        f"VALUES {values}",
        params,
    )


async def insert_replication_jobs_bulk(
    conn, batch_ids: list, created_at: datetime, nodes=("n1", "n2", "n3")
) -> None:
    if not batch_ids:
        return
    await conn.execute(
        "INSERT INTO replication_jobs (batch_id, node, status, next_attempt_at) "
        "SELECT b.batch_id, n.node, 'pending', %s "
        "FROM unnest(%s::uuid[]) AS b(batch_id) "
        "CROSS JOIN unnest(%s::text[]) AS n(node)",
        (created_at, list(batch_ids), list(nodes)),
    )


async def cleanup_retention(pool, settings: Settings) -> None:
    """Delete Hot-window private payloads and prune old completed jobs."""
    try:
        async with pool.connection() as conn:
            await conn.execute(
                "DELETE FROM event_private WHERE received_at < now() - (%s * interval '1 hour')",
                (int(settings.hot_retention_hours),),
            )
            await conn.execute(
                "DELETE FROM replication_jobs WHERE status = 'done' "
                "AND updated_at < now() - interval '1 hour'"
            )
            await conn.execute(
                "DELETE FROM archive_pending WHERE created_at < now() - interval '1 day' "
                "AND NOT EXISTS (SELECT 1 FROM replication_jobs j "
                "WHERE j.batch_id = archive_pending.batch_id AND j.status <> 'done')"
            )
    except Exception:  # noqa: BLE001
        pass


async def subject_erasure_state(conn, subject_pseudo: str) -> tuple[bool, datetime | None]:
    cur = await conn.execute(
        "SELECT destroyed_at, wrapped_key FROM subject_keys WHERE subject_pseudo = %s",
        (subject_pseudo,),
    )
    row = await cur.fetchone()
    if not row:
        return False, None
    destroyed_at, wrapped = row
    return (wrapped is None or destroyed_at is not None), destroyed_at
