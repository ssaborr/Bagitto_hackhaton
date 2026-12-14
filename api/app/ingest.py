"""Strict ingest pipeline: the seven checks, then one durable Hot commit.

The hot path deliberately stops at the PostgreSQL commit.  Mounting MinIO here
would couple p99 latency to three object stores and would leave side effects on
partial failures; archives are written by the durable outbox worker instead.

All persistence goes through the single group-commit writer: the request builds
its event rows and archive byte fragments in parallel, enqueues one item, and
waits for the group COMMIT.  Refusals are enqueued as well and their counter is
incremented by a callback only once the row is committed, because the D
dashboard compares API counters with database rows.
"""

from __future__ import annotations

import hashlib
import time
import zlib
from collections import deque
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from . import hklib
from .archive import prepare_archive_object
from .config import (
    CLOCK_SKEW_SECONDS,
    MAX_BODY_BYTES,
    POW_HIGH_BITS,
    POW_LOW_BITS,
    POW_NORMAL_MAX_EVENTS,
    POW_WINDOW_SECONDS,
)
from .crypto import (
    b64,
    batch_aad,
    data_key_reference,
    encrypt_private_batch,
    load_or_create_subject_keys_pool,
    pseudonym,
    redact_text_fast,
)
from .db import copy_field, record_rejection, sender_pseudonym, utcnow
from .fastjson import (
    archive_event_bytes_raw,
    event_bytes,
    events_array_bytes,
    private_batch_bytes,
    private_envelope_bytes,
    quoted_ascii,
)
from .metrics import metrics
from .schemas import StructureError, loads_json, validate_batch
from .writer import AcceptedBatch

router = APIRouter()


class PowWindow:
    """Sliding 1 s window shared by all concurrent requests in this worker."""

    def __init__(self) -> None:
        self._items: deque[tuple[float, int]] = deque()
        self._total = 0
        self._lock = None

    def _lock_or_create(self):
        # asyncio.Lock must be created inside the running loop in some Python
        # versions; keep creation lazy and stable.
        if self._lock is None:
            import asyncio

            self._lock = asyncio.Lock()
        return self._lock

    def _prune(self, now: float) -> None:
        cutoff = now - POW_WINDOW_SECONDS
        while self._items and self._items[0][0] < cutoff:
            _, count = self._items.popleft()
            self._total -= count
        if self._total < 0:
            self._total = 0

    @property
    def total(self) -> int:
        return self._total

    @staticmethod
    def required_for(total: int) -> int:
        return POW_HIGH_BITS if total > POW_NORMAL_MAX_EVENTS else POW_LOW_BITS

    async def register(self, count: int) -> int:
        lock = self._lock_or_create()
        async with lock:
            now = time.monotonic()
            self._prune(now)
            self._items.append((now, int(count)))
            self._total += int(count)
            required = self.required_for(self._total)
            metrics.pow_window_events.set(self._total)
            metrics.pow_difficulty.set(required)
            return required

    async def decay(self) -> None:
        lock = self._lock_or_create()
        async with lock:
            now = time.monotonic()
            self._prune(now)
            required = self.required_for(self._total)
            metrics.pow_window_events.set(self._total)
            metrics.pow_difficulty.set(required)


async def pow_decay_task(app) -> None:
    import asyncio

    while True:
        try:
            await app.state.pow_window.decay()
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(0.2)


async def _read_limited(request: Request) -> bytes | None:
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_BODY_BYTES:
                return None
        except ValueError:
            return None
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _meta(data: Any) -> tuple[str | None, str | None, list[Any] | None]:
    if not isinstance(data, dict):
        return None, None, None
    batch_id = data.get("batch_id")
    batch_text = batch_id[:64] if isinstance(batch_id, str) else None
    module = data.get("source_module")
    module_text = module[:64] if isinstance(module, str) else None
    logs = data.get("logs")
    return batch_text, module_text, logs if isinstance(logs, list) else None


def _verify_canonical(public_key, payload_bytes: bytes, signature_der: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        public_key.verify(
            signature_der,
            payload_bytes,
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, ValueError):
        return False


async def _refuse(
    app,
    request: Request,
    *,
    cause: str,
    code: int,
    batch_id: str | None,
    source_module: str | None,
    detail: str,
) -> JSONResponse:
    client_ip = request.client.host if request.client else "unknown"
    writer = getattr(app.state, "writer", None)
    if writer is not None:
        sender = sender_pseudonym(app.state.settings, source_module, client_ip)
        future = writer.submit_rejection(
            batch_id=batch_id,
            sender_pseudo=sender,
            cause=cause,
            http_code=code,
        )

        def _count_if_committed(done, _cause: str = cause) -> None:
            if done.cancelled() or done.exception() is not None:
                return
            if done.result():
                metrics.rejections.labels(cause=_cause).inc()

        future.add_done_callback(_count_if_committed)
    else:
        try:
            persisted = await record_rejection(
                app.state.db,
                app.state.settings,
                batch_id=batch_id,
                source_module=source_module,
                client_ip=client_ip,
                cause=cause,
                http_code=code,
            )
            if persisted:
                metrics.rejections.labels(cause=cause).inc()
        except Exception:  # noqa: BLE001 - a refusal is never a 500
            pass
    metrics.batches.labels(result="rejected").inc()
    return JSONResponse(
        {"detail": detail, "cause": cause, "batch_id": batch_id},
        status_code=code,
    )


@router.post("/ingest/batch")
async def ingest_batch(request: Request):
    started = time.perf_counter()
    app = request.app
    settings = app.state.settings
    stage_times: dict[str, float] = {}
    last_mark = started

    def lap(name: str) -> None:
        nonlocal last_mark
        now = time.perf_counter()
        stage_times[name] = now - last_mark
        last_mark = now

    body = await _read_limited(request)
    if body is None:
        return await _refuse(
            app, request, cause="structure", code=422,
            batch_id=None, source_module=None, detail="corps trop volumineux ou illisible",
        )
    try:
        payload = loads_json(body)
    except StructureError:
        return await _refuse(
            app, request, cause="structure", code=422,
            batch_id=None, source_module=None, detail="JSON invalide",
        )

    lap("body")
    batch_text, module_text, raw_logs = _meta(payload)
    if raw_logs is not None:
        metrics.logs_received.inc(len(raw_logs))

    try:
        parsed = validate_batch(payload)
    except StructureError:
        return await _refuse(
            app, request, cause="structure", code=422,
            batch_id=batch_text, source_module=module_text, detail="structure du lot non conforme",
        )

    lap("validate")

    # 2. Proof of work, with the difficulty required by the server.  The current
    #    batch is included in the 1 s window, before the check.
    required = await app.state.pow_window.register(len(parsed.logs))
    if not hklib.pow_ok(
        parsed.pow_challenge,
        parsed.payload_hash,
        parsed.pow_nonce,
        required,
    ):
        metrics.pow_validations.labels(result="rejected").inc()
        return await _refuse(
            app, request, cause="pow", code=429,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail=f"preuve de travail insuffisante ({required} bits exigés)",
        )
    metrics.pow_validations.labels(result="accepted").inc()

    lap("pow")

    # 3. Hash of the canonical received logs array.  The same canonical bytes
    #    feed the signature check and the Merkle leaves below, so the logs are
    #    serialized once instead of four times.
    canonical_logs = [event_bytes(event) for event in parsed.logs]
    payload_bytes = events_array_bytes(canonical_logs)
    actual_hash = hashlib.sha256(payload_bytes).hexdigest()
    if actual_hash != parsed.payload_hash:
        return await _refuse(
            app, request, cause="hash", code=422,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="payload_hash ne correspond pas au contenu",
        )

    lap("hash")

    # 4. Key fingerprint is the only authority; the envelope key is not.
    #    The DER bytes were already Base64-decoded once during validation.
    fingerprint = hashlib.sha256(parsed.public_key_der).hexdigest()
    if fingerprint != settings.generator_key_fingerprint:
        return await _refuse(
            app, request, cause="key", code=403,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="clé publique non autorisée",
        )

    # 5. ECDSA P-256/SHA-256 over the canonical logs array.
    try:
        public_key = hklib.load_public_key(parsed.public_key)
        signature_ok = _verify_canonical(public_key, payload_bytes, parsed.signature_der)
    except Exception:  # noqa: BLE001
        signature_ok = False
    if not signature_ok:
        return await _refuse(
            app, request, cause="signature", code=403,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="signature invalide",
        )

    lap("signature")

    # 6. Freshness: 120 s in the past or in the future.
    now = datetime.now(timezone.utc)
    skew = abs((now - parsed.created_at).total_seconds())
    if skew > CLOCK_SKEW_SECONDS:
        return await _refuse(
            app, request, cause="clock", code=422,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="horodatage du lot hors tolérance",
        )

    lap("clock")

    # 7. Replay is decided authoritatively by the commit writer (pre-check then
    #    re-check under the custody lock).  No preliminary read is made here.

    # --- accepted path: minimise, pseudonymise, redact, encrypt, serialize ----
    received_at = utcnow()
    batch_id_text = str(parsed.batch_id)
    received_text = str(received_at)
    leaves_bytes = [hashlib.sha256(item).digest() for item in canonical_logs]
    leaves = [leaf.hex() for leaf in leaves_bytes]
    leaves_packed = b"".join(leaves_bytes)
    root = hklib.merkle_root(leaves_bytes)

    pseudo_by_subject: dict[str, str] = {}
    for event in parsed.logs:
        subject = event["subject_id"]
        if subject not in pseudo_by_subject:
            pseudo_by_subject[subject] = pseudonym(settings, subject)
    pseudos = set(pseudo_by_subject.values())
    try:
        keys = await load_or_create_subject_keys_pool(app.state.db, settings, pseudos)
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "base momentanément indisponible"}, status_code=503)

    lap("subject_keys")

    # 80 subjects per batch: hash each data key once, not once per event.
    key_refs = {key: data_key_reference(key) for key in keys.values() if key is not None}

    red_token = red_password = red_cookie = red_key = 0
    local_pseudo: dict[str, str] = {}
    # Raw PII is collected per subject and encrypted in one envelope per
    # subject at the end of the loop.  The masked action/free-text stay in the
    # clear archive event (redaction happens before any storage).
    private_by_subject: dict[str, list[list[Any]]] = {}
    copy_lines: list[str] = []
    archive_events: list[bytes] = []
    for index, event in enumerate(parsed.logs):
        raw_subject = event["subject_id"]
        subject_pseudo = pseudo_by_subject[raw_subject]
        masked_text, t1, p1, c1, k1 = redact_text_fast(event["free_text"])
        masked_action, t2, p2, c2, k2 = redact_text_fast(event["action"])
        red_token += t1 + t2
        red_password += p1 + p2
        red_cookie += c1 + c2
        red_key += k1 + k2

        src_ip = event["src_ip"]
        dst_ip = event["dst_ip"]
        actor = event["actor"]
        src_pseudo = local_pseudo.get(src_ip)
        if src_pseudo is None:
            src_pseudo = pseudonym(settings, src_ip)
            local_pseudo[src_ip] = src_pseudo
        dst_pseudo = local_pseudo.get(dst_ip)
        if dst_pseudo is None:
            dst_pseudo = pseudonym(settings, dst_ip)
            local_pseudo[dst_ip] = dst_pseudo
        actor_pseudo = local_pseudo.get(actor)
        if actor_pseudo is None:
            actor_pseudo = pseudonym(settings, actor)
            local_pseudo[actor] = actor_pseudo

        private_by_subject.setdefault(subject_pseudo, []).append(
            [index, src_ip, dst_ip, raw_subject, actor]
        )

        log_id_text = str(parsed.log_ids[index])
        leaf_hash = leaves[index]
        source_node = event["source_node"]
        source_type = event["source_type"]
        event_type = event["event_type"]
        timestamp = event["timestamp"]
        # Prebuild the PostgreSQL text COPY line.  This replaces 500 per-row
        # psycopg adaptations in the writer; only client-controlled fields
        # need text escaping, everything else is UUID/hex/ISO/integer.
        copy_lines.append(
            f"{received_text}\t{log_id_text}\t{batch_id_text}"
            f"\t{timestamp}\t{source_type}"
            f"\t{copy_field(source_node)}\t{src_pseudo}\t{dst_pseudo}"
            f"\t{subject_pseudo}\t{actor_pseudo}\t{copy_field(masked_action)}"
            f"\t{event['status']}\t{event_type}"
            f"\t{copy_field(masked_text)}\t{index}\t{leaf_hash}\n"
        )
        archive_events.append(
            archive_event_bytes_raw(
                log_id=log_id_text,
                timestamp=timestamp,
                source_type=source_type,
                source_node=source_node,
                status=event["status"],
                event_type=event_type,
                action=masked_action,
                content=masked_text,
                subject_pseudo=subject_pseudo,
                src_ip_pseudo=src_pseudo,
                dst_ip_pseudo=dst_pseudo,
                actor_pseudo=actor_pseudo,
            )
        )

    # One compressed AES-GCM envelope per subject per batch: the archive keeps
    # the raw IPs/subject/actor decryptable only with that subject's data key,
    # and an erased subject simply has no envelope (or a destroyed key).
    private_parts: list[bytes] = []
    for subject_pseudo in sorted(private_by_subject):
        data_key = keys.get(subject_pseudo)
        if data_key is None:
            continue
        plaintext = private_batch_bytes(private_by_subject[subject_pseudo])
        compressed = zlib.compress(plaintext, 3)
        nonce, ciphertext = encrypt_private_batch(
            data_key, batch_aad(batch_id_text, subject_pseudo), compressed
        )
        private_parts.append(
            quoted_ascii(subject_pseudo)
            + b":"
            + private_envelope_bytes(b64(ciphertext), key_refs[data_key], b64(nonce))
        )
    private_json = b"{" + b",".join(private_parts) + b"}"

    copy_block = "".join(copy_lines).encode("utf-8")
    lap("prepare")

    prepared = prepare_archive_object(
        batch_id=batch_id_text,
        created_at_raw=parsed.created_at_raw,
        source_module=parsed.source_module,
        payload_hash=parsed.payload_hash,
        merkle_root=root,
        event_count=len(parsed.logs),
        received_at=received_at,
        key_fingerprint=fingerprint,
        pow_nonce=parsed.pow_nonce,
        pow_difficulty=parsed.pow_difficulty,
        required_difficulty=required,
        leaves=leaves,
        event_bytes=archive_events,
        private=private_json,
    )

    lap("archive_prepare")

    writer = getattr(app.state, "writer", None)
    if writer is None:
        return JSONResponse({"detail": "base momentanément indisponible"}, status_code=503)
    item = AcceptedBatch(
        batch_id=parsed.batch_id,
        batch_id_text=batch_id_text,
        source_module=parsed.source_module,
        key_fingerprint=fingerprint,
        created_at_raw=parsed.created_at_raw,
        received_at=received_at,
        event_count=len(parsed.logs),
        payload_hash=parsed.payload_hash,
        merkle_root=root,
        pow_nonce=parsed.pow_nonce,
        pow_difficulty=parsed.pow_difficulty,
        required_difficulty=required,
        leaves_bytes=leaves_packed,
        copy_block=copy_block,
        archive=prepared,
    )
    try:
        outcome = await writer.submit_batch(item)
    except Exception:  # noqa: BLE001 - never leak SQL details to the client
        return JSONResponse({"detail": "base momentanément indisponible"}, status_code=503)

    lap("db_commit")

    if outcome == "replay":
        return await _refuse(
            app, request, cause="replay", code=409,
            batch_id=str(parsed.batch_id), source_module=parsed.source_module,
            detail="lot déjà accepté",
        )

    elapsed = time.perf_counter() - started
    metrics.ingestion_seconds.observe(elapsed)
    for stage, seconds in stage_times.items():
        metrics.ingest_stage_seconds.labels(stage=stage).observe(seconds)
    metrics.logs_accepted.inc(len(parsed.logs))
    metrics.batches.labels(result="accepted").inc()
    redaction_counts = {
        "token": red_token,
        "password": red_password,
        "cookie": red_cookie,
        "key": red_key,
    }
    for kind, value in redaction_counts.items():
        if value:
            metrics.secret_redactions.labels(kind=kind).inc(value)
    return JSONResponse(
        {
            "status": "accepted",
            "batch_id": str(parsed.batch_id),
            "events": len(parsed.logs),
            "merkle_root": root,
            "required_difficulty": required,
            "ingestion_ms": round(elapsed * 1000, 2),
        },
        status_code=202,
    )
