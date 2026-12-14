"""Single-writer durable intake + refusal log for the Hot path.

The request path validates the seven checks, masks every secret, pseudonymises
every identifier, encrypts personal data and serialises the prebuilt archive
fragments and events COPY block.  It then enqueues one self-contained intake
row.  A single dedicated PostgreSQL connection group-commits the queued intake
rows (and refusal rows) in ONE transaction:

* ``INSERT INTO intake_batches ... ON CONFLICT (batch_id) DO NOTHING RETURNING
  batch_id`` decides replay authoritatively with the primary key; no read is
  needed before the write;
* one COMMIT means one fsync for every batch and refusal in the group.

The 202 is returned once that row is durable.  A separate process
(``app.pipeline``) materialises, within the contract's 5 s budget, the custody
link, the events rows, the archive outbox bytes and the replication jobs from
the already-sanitised payload stored in the intake row.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from psycopg import AsyncConnection
from psycopg import InterfaceError as PgInterfaceError
from psycopg import OperationalError as PgOperationalError

from .config import (
    WRITER_GROUP_DELAY_MS,
    WRITER_MAX_GROUP_BATCHES,
    WRITER_MAX_GROUP_EVENTS,
)
from .db import insert_rejections_bulk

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
    payload: bytes
    future: asyncio.Future | None = None
    replay: bool = False
    enqueued_at: float = 0.0


@dataclass(slots=True)
class RejectionRecord:
    batch_id: str | None
    sender_pseudo: str
    cause: str
    http_code: int
    future: asyncio.Future | None = None


INTAKE_ROW_SQL = (
    "(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
)


def _intake_params(item: AcceptedBatch) -> tuple:
    return (
        item.batch_id,
        item.received_at,
        item.source_module,
        item.key_fingerprint,
        item.created_at_raw,
        item.payload_hash,
        item.merkle_root,
        item.event_count,
        item.pow_nonce,
        item.pow_difficulty,
        item.required_difficulty,
        item.leaves_bytes,
        item.payload,
    )


class CommitWriter:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self._queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=QUEUE_MAX_ITEMS)
        self._deferred: deque[Any] = deque()
        self._task: asyncio.Task | None = None
        self._ready: asyncio.Event | None = None
        self._conn: AsyncConnection | None = None
        self._stopping = False

    # --- lifecycle -----------------------------------------------------------

    async def start(self) -> None:
        self._ready = asyncio.Event()
        self._task = asyncio.create_task(self._run(), name="intake-writer")
        await self._ready.wait()

    async def stop(self) -> None:
        self._stopping = True
        task = self._task
        self._task = None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self._fail_pending(WriterStopped("writer stopped"))
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                await conn.close()
            except Exception:  # noqa: BLE001
                pass

    # --- submission ----------------------------------------------------------

    async def submit_batch(self, item: AcceptedBatch) -> str:
        """Enqueue an accepted batch and wait until its intake row is durable."""
        if self._stopping:
            raise WriterStopped("writer stopped")
        import time as _time

        future: asyncio.Future = asyncio.get_running_loop().create_future()
        item.future = future
        item.enqueued_at = _time.perf_counter()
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
        """Enqueue a refusal row; the returned future resolves once committed."""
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
        await conn.execute("SET application_name = 'hk-intake-writer'")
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
                "intake group failed (%d items): %s", len(group), type(exc).__name__
            )
        if self._connection_broken(first_error):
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
        import time as _time

        started = _time.perf_counter()
        conn = self._conn
        if conn is None or conn.closed:
            await self._connect()
            conn = self._conn
        assert conn is not None
        accepted = [item for item in group if isinstance(item, AcceptedBatch)]
        rejections = [item for item in group if isinstance(item, RejectionRecord)]
        inserted: set[str] = set()
        sql_started = started
        async with conn.transaction():
            if accepted:
                sql = (
                    "INSERT INTO intake_batches "
                    "(batch_id, received_at, source_module, key_fingerprint, "
                    "created_at_raw, payload_hash, merkle_root, event_count, "
                    "pow_nonce, pow_difficulty, required_difficulty, leaves_bytes, payload) "
                    "VALUES " + ",".join([INTAKE_ROW_SQL] * len(accepted)) + " "
                    "ON CONFLICT (batch_id) DO NOTHING RETURNING batch_id::text"
                )
                params = [
                    value for item in accepted for value in _intake_params(item)
                ]
                cur = await conn.execute(sql, params)
                inserted = {row[0] for row in await cur.fetchall()}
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
            sql_ms = (_time.perf_counter() - sql_started) * 1000.0
        # The transaction committed: publish the outcomes.
        commit_ms = (_time.perf_counter() - sql_started) * 1000.0 - sql_ms
        queue_ms = (
            (sql_started - min(item.enqueued_at for item in accepted)) * 1000.0
            if accepted else 0.0
        )
        for item in accepted:
            item.replay = item.batch_id_text not in inserted
            future = item.future
            if future is not None and not future.done():
                future.set_result("replay" if item.replay else "accepted")
        for item in rejections:
            self._resolve_rejection(item, True)
        elapsed = (_time.perf_counter() - started) * 1000.0
        if elapsed > 25.0:
            logger.warning(
                "intake commit: total=%.1f ms queue=%.1f sql=%.1f commit=%.1f "
                "group=%d accepted=%d rejections=%d bytes=%d",
                elapsed,
                queue_ms,
                sql_ms,
                commit_ms,
                len(group),
                len(accepted),
                len(rejections),
                sum(len(item.payload) + len(item.leaves_bytes) for item in accepted),
            )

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
