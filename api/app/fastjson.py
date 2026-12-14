"""Fast, contract-exact JSON helpers for the hot path.

``hklib.canonical_json`` is the reference implementation (sorted keys, compact
separators, UTF-8 without ASCII escaping).  The functions below produce exactly
the same bytes for the fixed-shape event and archive documents, but avoid
building/sorting a generic dictionary and avoid a second traversal of the whole
500-event payload.  ``json.encoder.encode_basestring`` is the same C escaper
CPython uses for ``ensure_ascii=False``; its output is byte-identical.
"""

from __future__ import annotations

import json
from functools import lru_cache
from json.encoder import encode_basestring
from typing import Any

try:  # The vendored Linux wheel is present in the image; local tests may not.
    import orjson
except ImportError:  # pragma: no cover - exercised only on a bare interpreter
    orjson = None  # type: ignore[assignment]


# Event keys in ``sorted()`` order, as required by canonical JSON.
_EVENT_ORDER = (
    "action",
    "actor",
    "dst_ip",
    "event_type",
    "free_text",
    "log_id",
    "source_node",
    "source_type",
    "src_ip",
    "status",
    "subject_id",
    "timestamp",
)

_PRIVATE_ORDER = ("action", "actor", "dst_ip", "free_text", "src_ip", "subject_id")


@lru_cache(maxsize=32768)
def string(value: str) -> bytes:
    """JSON string literal (quotes included) as UTF-8 bytes.

    The generator repeats actions, free texts, nodes, actors, subjects, IPs and
    event types thousands of times per run.  Escaping is pure, so caching it
    removes most of the remaining per-event CPU without changing one byte.
    """
    return encode_basestring(value).encode("utf-8")


def quoted_ascii(value: str) -> bytes:
    """Quote a value that is *known* to contain only JSON-safe ASCII.

    Callers must only pass validated UUIDs, lower-case hex, Base64 or ISO
    timestamps produced by this code.  It is never used on client free text.
    """
    return b'"' + value.encode("ascii") + b'"'


_INT_BYTES = tuple(str(value).encode("ascii") for value in range(600))


def dumps_fast(value: Any) -> bytes:
    """Canonical JSON: orjson when available, reference stdlib otherwise."""
    if orjson is not None:
        return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def loads_fast(raw: bytes) -> Any:
    """Strict UTF-8 JSON parse.  orjson rejects NaN/Infinity and trailing data."""
    if orjson is not None:
        return orjson.loads(raw)
    text = raw.decode("utf-8")
    return json.loads(
        text,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
    )


def event_bytes(event: dict[str, Any]) -> bytes:
    """Canonical bytes of one contract event (feeds hash, signature, leaves).

    The vendored orjson sorts keys and emits UTF-8 without ASCII escaping in a
    single C call.  Tested byte-identical to the reference builder (including
    every ASCII control character and non-BMP code points), so the hot path
    uses it when present and keeps the explicit builder as the fallback.
    """
    if orjson is not None:
        return orjson.dumps(event, option=orjson.OPT_SORT_KEYS)
    return (
        b'{"action":' + string(event["action"])
        + b',"actor":' + string(event["actor"])
        + b',"dst_ip":' + string(event["dst_ip"])
        + b',"event_type":' + string(event["event_type"])
        + b',"free_text":' + string(event["free_text"])
        + b',"log_id":' + quoted_ascii(event["log_id"])
        + b',"source_node":' + string(event["source_node"])
        + b',"source_type":' + string(event["source_type"])
        + b',"src_ip":' + string(event["src_ip"])
        + b',"status":' + _INT_BYTES[int(event["status"])]
        + b',"subject_id":' + string(event["subject_id"])
        + b',"timestamp":' + string(event["timestamp"])
        + b"}"
    )


def events_array_bytes(canonical_events: list[bytes]) -> bytes:
    return b"[" + b",".join(canonical_events) + b"]"


def private_payload_bytes(
    *,
    action: str,
    actor: str,
    dst_ip: str,
    free_text: str,
    src_ip: str,
    subject_id: str,
) -> bytes:
    """Canonical private payload; kept for legacy readers and tests."""
    return (
        b'{"action":' + string(action)
        + b',"actor":' + string(actor)
        + b',"dst_ip":' + string(dst_ip)
        + b',"free_text":' + string(free_text)
        + b',"src_ip":' + string(src_ip)
        + b',"subject_id":' + string(subject_id)
        + b"}"
    )


def json_string_uncached(value: str) -> bytes:
    """JSON string literal for fields that are unique per event (timestamps).

    Caching them would evict the repeated action/content/source values that do
    benefit from the LRU.
    """
    return encode_basestring(value).encode("utf-8")


def private_batch_bytes(records: list[list[Any]]) -> bytes:
    """Compact JSON of one subject's raw PII records for the archive envelope.

    Format: ``[[log_index, src_ip, dst_ip, subject_id, actor], ...]``.  It is
    compressed then encrypted with the subject's data key, so it never exists
    in clear outside the request process.
    """
    if orjson is not None:
        return orjson.dumps(records)
    return json.dumps(
        records, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def private_envelope_bytes(ciphertext_b64: str, key_ref: str, nonce_b64: str) -> bytes:
    """Canonical bytes of one per-subject AES-GCM envelope (sorted keys)."""
    return (
        b'{"alg":"AES-256-GCM+zlib","ciphertext":' + quoted_ascii(ciphertext_b64)
        + b',"key_ref":' + quoted_ascii(key_ref)
        + b',"nonce":' + quoted_ascii(nonce_b64)
        + b"}"
    )


# --- archive document fragments ----------------------------------------------

_ARCHIVE_EVENT_ORDER = (
    "action",
    "actor_pseudo",
    "content",
    "dst_ip_pseudo",
    "event_type",
    "log_id",
    "source_node",
    "source_type",
    "src_ip_pseudo",
    "status",
    "subject_pseudo",
    "timestamp",
)

_MANIFEST_ORDER = (
    "batch_id",
    "batch_sha256",
    "created_at",
    "current_hash",
    "event_count",
    "format",
    "key_fingerprint",
    "leaves",
    "merkle_root",
    "object_key",
    "payload_hash",
    "pow_difficulty",
    "pow_nonce",
    "previous_hash",
    "received_at",
    "redaction",
    "required_difficulty",
    "source_module",
)

_BATCH_ORDER = (
    "batch_id",
    "created_at",
    "current_hash",
    "event_count",
    "key_fingerprint",
    "logs",
    "merkle_root",
    "payload_hash",
    "pow_difficulty",
    "pow_nonce",
    "previous_hash",
    "received_at",
    "required_difficulty",
    "source_module",
)


def archive_event_bytes(event: dict[str, Any]) -> bytes:
    """Canonical bytes of one cleaned, pseudonymised archive event (dict form).

    Kept as the readable reference used by tests and offline tools; the hot
    path calls :func:`archive_event_bytes_raw` to avoid building a dict.
    """
    return archive_event_bytes_raw(
        log_id=event["log_id"],
        timestamp=event["timestamp"],
        source_type=event["source_type"],
        source_node=event["source_node"],
        status=int(event["status"]),
        event_type=event["event_type"],
        action=event["action"],
        content=event["content"],
        subject_pseudo=event["subject_pseudo"],
        src_ip_pseudo=event["src_ip_pseudo"],
        dst_ip_pseudo=event["dst_ip_pseudo"],
        actor_pseudo=event["actor_pseudo"],
    )


def archive_event_bytes_raw(
    *,
    log_id: str,
    timestamp: str,
    source_type: str,
    source_node: str,
    status: int,
    event_type: str,
    action: str,
    content: str,
    subject_pseudo: str,
    src_ip_pseudo: str,
    dst_ip_pseudo: str,
    actor_pseudo: str,
) -> bytes:
    """Canonical bytes of one archive event without an intermediate dict.

    The archive keeps the cleaned (masked) action/free-text in clear and the
    raw personal identifiers only inside the per-subject ciphertext.  Merkle
    leaves live once in the manifest/custody row, not on every event, which
    removes ~45 KiB of incompressible hex per batch.
    """
    return (
        b'{"action":' + string(action)
        + b',"actor_pseudo":' + quoted_ascii(actor_pseudo)
        + b',"content":' + string(content)
        + b',"dst_ip_pseudo":' + quoted_ascii(dst_ip_pseudo)
        + b',"event_type":' + string(event_type)
        + b',"log_id":' + quoted_ascii(log_id)
        + b',"source_node":' + string(source_node)
        + b',"source_type":' + string(source_type)
        + b',"src_ip_pseudo":' + quoted_ascii(src_ip_pseudo)
        + b',"status":' + _INT_BYTES[int(status)]
        + b',"subject_pseudo":' + quoted_ascii(subject_pseudo)
        + b',"timestamp":' + json_string_uncached(timestamp)
        + b"}"
    )
