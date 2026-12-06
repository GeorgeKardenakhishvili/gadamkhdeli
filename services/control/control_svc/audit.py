"""Hash-chained, append-only audit log: hash = sha256(prev_hash + canonical_event).

A single writer appends under an asyncio lock, so the chain stays linear even under concurrent
requests. ``append_many`` accepts a ``stage`` callback that adds the caller's own state changes
to the same transaction: a decision and its audit record commit together or not at all.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import Engine, func
from sqlmodel import Session, col, select

from contracts.audit import (
    GENESIS_HASH,
    AuditEvent,
    AuditEventIn,
    AuditEventType,
    AuditVerifyResult,
    compute_event_hash,
    verify_chain,
)
from contracts.crypto import canonical_json
from control_svc.db import AuditRow
from control_svc.platform import ServiceError

SUBJECT_KEYS = (
    "subject",
    "purchase_id",
    "intent_mandate_id",
    "approval_id",
    "refund_id",
    "order_id",
    "payment_id",
    "payment_mandate_id",
    "checkout_id",
    "shop_id",
    "run_id",
    "claim_id",
    "user_id",
)

Stage = Callable[[Session], None]
logger = logging.getLogger("control.audit")


class AuditWriteError(ServiceError):
    """The audit append failed: the caller must not proceed with its decision."""

    status = 503
    type_ = "https://gadamkhdeli.ge/problems/audit-unavailable"
    title = "Audit log unavailable"


def _subjects(payload: dict[str, Any]) -> str:
    ids = [str(payload[k]) for k in SUBJECT_KEYS if isinstance(payload.get(k), str | int)]
    return "|" + "|".join(dict.fromkeys(ids)) + "|" if ids else "|"


@dataclass
class AuditLog:
    engine: Engine
    clock: Callable[[], datetime]
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _subscribers: set[asyncio.Queue[AuditEvent]] = field(default_factory=set)

    async def append(
        self,
        actor: str,
        type_: AuditEventType,
        payload: dict[str, Any] | None = None,
        trace_id: str | None = None,
        stage: Stage | None = None,
    ) -> AuditEvent:
        events = await self.append_many(
            [AuditEventIn(actor=actor, type=type_, trace_id=trace_id, payload=payload or {})],
            stage=stage,
        )
        return events[0]

    async def append_in(self, event: AuditEventIn) -> AuditEvent:
        return (await self.append_many([event]))[0]

    async def append_many(
        self, events: Sequence[AuditEventIn], stage: Stage | None = None
    ) -> list[AuditEvent]:
        for ev in events:
            # Fails fast on floats or other non-canonical payloads (no partial chain writes).
            try:
                canonical_json(ev.payload)
            except (TypeError, ValueError) as exc:
                raise ServiceError(
                    f"audit payload is not canonical JSON (integers only): {exc}", status=422
                ) from exc
        async with self._lock:
            try:
                written = self._write(events, stage)
            except Exception as exc:
                logger.exception("audit append failed")
                raise AuditWriteError(f"audit append failed: {type(exc).__name__}") from exc
        self._fan_out(written)
        return written

    def _fan_out(self, written: Sequence[AuditEvent]) -> None:
        """Best-effort delivery to live subscribers. Runs AFTER the commit, so it must never
        raise into the appender: a full queue (stalled SSE client) is dropped and logged; the
        stream then closes and the client resumes from its Last-Event-ID."""
        for q in list(self._subscribers):
            try:
                for ev in written:
                    q.put_nowait(ev)
            except asyncio.QueueFull:
                self._subscribers.discard(q)
                logger.warning(
                    "audit subscriber dropped: queue full (slow consumer)",
                    extra={"queue_max": q.maxsize},
                )
            except Exception:
                self._subscribers.discard(q)
                logger.exception("audit subscriber dropped: fan-out failed")

    def _write(self, events: Sequence[AuditEventIn], stage: Stage | None) -> list[AuditEvent]:
        with Session(self.engine) as s:
            last = s.exec(select(AuditRow).order_by(col(AuditRow.seq).desc()).limit(1)).first()
            prev_hash = last.hash if last else GENESIS_HASH
            seq = last.seq if last else 0
            if stage is not None:
                stage(s)
            written: list[AuditEvent] = []
            for ev in events:
                seq += 1
                body: dict[str, Any] = {
                    "seq": seq,
                    "ts": self.clock(),
                    "actor": ev.actor,
                    "type": ev.type,
                    "trace_id": ev.trace_id,
                    "payload": ev.payload,
                }
                body_json = json.loads(canonical_json(body))
                digest = compute_event_hash(prev_hash, body_json)
                event = AuditEvent.model_validate(
                    {**body_json, "prev_hash": prev_hash, "hash": digest}
                )
                s.add(
                    AuditRow(
                        seq=seq,
                        actor=ev.actor,
                        type=str(ev.type),
                        trace_id=ev.trace_id,
                        subjects=_subjects(ev.payload),
                        prev_hash=prev_hash,
                        hash=digest,
                        doc=json.dumps(body_json, ensure_ascii=False, sort_keys=True),
                    )
                )
                written.append(event)
                prev_hash = digest
            s.commit()
            return written

    # ------------------------------------------------------------------ reads

    @staticmethod
    def _to_event(row: AuditRow) -> AuditEvent:
        body = json.loads(row.doc)
        return AuditEvent.model_validate({**body, "prev_hash": row.prev_hash, "hash": row.hash})

    def all_events(self) -> list[AuditEvent]:
        with Session(self.engine) as s:
            rows = s.exec(select(AuditRow).order_by(col(AuditRow.seq))).all()
            return [self._to_event(r) for r in rows]

    def verify(self) -> AuditVerifyResult:
        with Session(self.engine) as s:
            rows = s.exec(select(AuditRow).order_by(col(AuditRow.seq))).all()
        events: list[AuditEvent] = []
        for row in rows:
            try:
                ev = self._to_event(row)
            except Exception:
                return AuditVerifyResult(ok=False, length=len(rows), first_bad_seq=row.seq)
            # The indexed columns must agree with the hashed body too.
            if ev.seq != row.seq or str(ev.type) != row.type or ev.actor != row.actor:
                return AuditVerifyResult(ok=False, length=len(rows), first_bad_seq=row.seq)
            events.append(ev)
        return verify_chain(events)

    def query(
        self,
        *,
        trace_id: str | None = None,
        subject: str | None = None,
        type_: str | None = None,
        actor: str | None = None,
        after_seq: int = 0,
        limit: int = 200,
    ) -> list[AuditEvent]:
        stmt = select(AuditRow).where(col(AuditRow.seq) > after_seq)
        if trace_id:
            stmt = stmt.where(AuditRow.trace_id == trace_id)
        if subject:
            stmt = stmt.where(col(AuditRow.subjects).contains(f"|{subject}|", autoescape=True))
        if type_:
            stmt = stmt.where(AuditRow.type == type_)
        if actor:
            stmt = stmt.where(AuditRow.actor == actor)
        stmt = stmt.order_by(col(AuditRow.seq)).limit(limit)
        with Session(self.engine) as s:
            return [self._to_event(r) for r in s.exec(stmt).all()]

    def length(self) -> int:
        with Session(self.engine) as s:
            return int(s.exec(select(func.count()).select_from(AuditRow)).one())

    # ------------------------------------------------------------ live stream

    def subscribe(self, maxsize: int = 1000) -> asyncio.Queue[AuditEvent]:
        q: asyncio.Queue[AuditEvent] = asyncio.Queue(maxsize=maxsize)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[AuditEvent]) -> None:
        self._subscribers.discard(q)

    def is_subscribed(self, q: asyncio.Queue[AuditEvent]) -> bool:
        return q in self._subscribers

    async def stream(
        self,
        after_seq: int,
        is_disconnected: Callable[[], Awaitable[bool]],
        *,
        page: int = 1000,
        ping_s: float = 15.0,
    ) -> AsyncIterator[tuple[str, AuditEvent | None]]:
        """Live feed for SSE: ``("audit", event)`` rows strictly after ``after_seq`` in seq
        order, then ``("ping", None)`` keep-alives.

        Subscribes BEFORE replaying, so nothing appended during the replay is missed; replays
        every page (not just the first) until the log is exhausted, then switches to the queue
        and drops anything already replayed (seq <= last), so there are no gaps or duplicates.
        If the appender drops this subscriber (queue full), the stream ends once the queue is
        drained; the client resumes from its last seq (Last-Event-ID / after_seq).
        """
        q = self.subscribe()
        try:
            last = after_seq
            while True:
                rows = self.query(after_seq=last, limit=page)
                if not rows:
                    break
                for ev in rows:
                    last = ev.seq
                    yield "audit", ev
            while not await is_disconnected():
                if q.empty() and not self.is_subscribed(q):
                    return
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=ping_s)
                except TimeoutError:
                    yield "ping", None
                    continue
                if ev.seq > last:
                    last = ev.seq
                    yield "audit", ev
        finally:
            self.unsubscribe(q)

    # ------------------------------------------------------------ demo only

    def tamper_MOCK(self, seq: int) -> bool:  # noqa: N802 - MOCK suffix is the project convention
        """DEMO_MODE only: rewrite one row's payload without re-hashing (shows red verification)."""
        with Session(self.engine) as s:
            row = s.get(AuditRow, seq)
            if row is None:
                return False
            body = json.loads(row.doc)
            body["payload"] = {**body.get("payload", {}), "tampered": True}
            row.doc = json.dumps(body, ensure_ascii=False, sort_keys=True)
            s.add(row)
            s.commit()
            return True
