"""SQLite persistence (SQLModel): runs, run events, tool-call hashes, chat sessions, watch state.

Run events are also fanned out in-process so the SSE endpoint can stream them live.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine
from sqlalchemy.pool import StaticPool
from sqlmodel import Field, Session, SQLModel, col, create_engine, select

from contracts.agent import Run, RunStatus
from contracts.common import utcnow
from contracts.events import RunEvent, RunEventType

TERMINAL_EVENTS = {
    RunEventType.RUN_FINISHED,
    RunEventType.RUN_EXHAUSTED,
    RunEventType.RUN_FAILED,
}


class RunRow(SQLModel, table=True):
    __tablename__ = "runs"  # type: ignore[assignment]
    run_id: str = Field(primary_key=True)
    mandate_id: str = Field(index=True)
    status: str
    created_at: str
    purchase_id: str | None = None


class RunEventRow(SQLModel, table=True):
    __tablename__ = "run_events"  # type: ignore[assignment]
    id: int | None = Field(default=None, primary_key=True)
    run_id: str = Field(index=True)
    seq: int
    type: str
    text_ka: str
    data_json: str
    ts: str


class ToolCallRow(SQLModel, table=True):
    __tablename__ = "tool_calls"  # type: ignore[assignment]
    id: int | None = Field(default=None, primary_key=True)
    run_id: str = Field(index=True)
    step: int
    tool: str
    input_sha256: str
    output_sha256: str
    ts: str


class ChatSessionRow(SQLModel, table=True):
    __tablename__ = "chat_sessions"  # type: ignore[assignment]
    session_id: str = Field(primary_key=True)
    slots_json: str
    updated_at: str


class WatchStateRow(SQLModel, table=True):
    __tablename__ = "watch_state"  # type: ignore[assignment]
    mandate_id: str = Field(primary_key=True)
    last_checked_at: str | None = None
    next_check_at: str | None = None
    done: bool = False
    last_run_id: str | None = None


def make_engine(data_dir: str | None) -> Engine:
    if data_dir is None:
        engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
    else:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        engine = create_engine(
            f"sqlite:///{Path(data_dir) / 'agent.db'}", connect_args={"check_same_thread": False}
        )
    SQLModel.metadata.create_all(engine)
    return engine


class Store:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self._waiters: dict[str, set[asyncio.Event]] = {}

    # ------------------------------------------------------------------ runs
    def create_run(self, run: Run) -> None:
        with Session(self.engine) as s:
            s.add(
                RunRow(
                    run_id=run.run_id,
                    mandate_id=run.mandate_id,
                    status=run.status.value,
                    created_at=run.created_at.isoformat(),
                    purchase_id=run.purchase_id,
                )
            )
            s.commit()

    def get_run(self, run_id: str) -> Run | None:
        with Session(self.engine) as s:
            row = s.get(RunRow, run_id)
            if row is None:
                return None
            return Run(
                run_id=row.run_id,
                mandate_id=row.mandate_id,
                status=RunStatus(row.status),
                created_at=datetime.fromisoformat(row.created_at),
                purchase_id=row.purchase_id,
            )

    def update_run(
        self, run_id: str, *, status: RunStatus | None = None, purchase_id: str | None = None
    ) -> None:
        with Session(self.engine) as s:
            row = s.get(RunRow, run_id)
            if row is None:
                return
            if status is not None:
                row.status = status.value
            if purchase_id is not None:
                row.purchase_id = purchase_id
            s.add(row)
            s.commit()

    def active_run_for(self, mandate_id: str) -> str | None:
        with Session(self.engine) as s:
            row = s.exec(
                select(RunRow).where(
                    RunRow.mandate_id == mandate_id, RunRow.status == RunStatus.RUNNING.value
                )
            ).first()
            return row.run_id if row else None

    # ---------------------------------------------------------------- events
    def append_event(
        self,
        run_id: str,
        type_: RunEventType,
        text_ka: str = "",
        data: dict[str, Any] | None = None,
    ) -> RunEvent:
        with Session(self.engine) as s:
            last = s.exec(
                select(RunEventRow)
                .where(RunEventRow.run_id == run_id)
                .order_by(col(RunEventRow.seq).desc())
            ).first()
            seq = 0 if last is None else last.seq + 1
            ev = RunEvent(
                run_id=run_id, seq=seq, type=type_, text_ka=text_ka, data=data or {}, ts=utcnow()
            )
            s.add(
                RunEventRow(
                    run_id=run_id,
                    seq=seq,
                    type=type_.value,
                    text_ka=text_ka,
                    data_json=json.dumps(ev.data, ensure_ascii=False, default=str),
                    ts=ev.ts.isoformat(),
                )
            )
            s.commit()
        for waiter in list(self._waiters.get(run_id, set())):
            waiter.set()
        return ev

    def events(self, run_id: str, after_seq: int = -1) -> list[RunEvent]:
        with Session(self.engine) as s:
            rows = s.exec(
                select(RunEventRow)
                .where(RunEventRow.run_id == run_id, RunEventRow.seq > after_seq)
                .order_by(col(RunEventRow.seq))
            ).all()
            return [
                RunEvent(
                    run_id=r.run_id,
                    seq=r.seq,
                    type=RunEventType(r.type),
                    text_ka=r.text_ka,
                    data=json.loads(r.data_json),
                    ts=datetime.fromisoformat(r.ts),
                )
                for r in rows
            ]

    def subscribe(self, run_id: str) -> asyncio.Event:
        ev = asyncio.Event()
        self._waiters.setdefault(run_id, set()).add(ev)
        return ev

    def unsubscribe(self, run_id: str, ev: asyncio.Event) -> None:
        self._waiters.get(run_id, set()).discard(ev)

    # ------------------------------------------------------------ tool calls
    def record_tool_call(
        self, run_id: str, step: int, tool: str, input_sha256: str, output_sha256: str
    ) -> None:
        with Session(self.engine) as s:
            s.add(
                ToolCallRow(
                    run_id=run_id,
                    step=step,
                    tool=tool,
                    input_sha256=input_sha256,
                    output_sha256=output_sha256,
                    ts=utcnow().isoformat(),
                )
            )
            s.commit()

    def tool_calls(self, run_id: str) -> list[ToolCallRow]:
        with Session(self.engine) as s:
            return list(
                s.exec(
                    select(ToolCallRow)
                    .where(ToolCallRow.run_id == run_id)
                    .order_by(col(ToolCallRow.id))
                ).all()
            )

    # ------------------------------------------------------------------ chat
    def get_slots(self, session_id: str) -> dict[str, Any]:
        with Session(self.engine) as s:
            row = s.get(ChatSessionRow, session_id)
            return json.loads(row.slots_json) if row else {}

    def save_slots(self, session_id: str, slots: dict[str, Any]) -> None:
        with Session(self.engine) as s:
            row = s.get(ChatSessionRow, session_id) or ChatSessionRow(
                session_id=session_id, slots_json="{}", updated_at=""
            )
            row.slots_json = json.dumps(slots, ensure_ascii=False)
            row.updated_at = utcnow().isoformat()
            s.add(row)
            s.commit()

    # ----------------------------------------------------------------- watch
    def get_watch(self, mandate_id: str) -> WatchStateRow | None:
        with Session(self.engine) as s:
            return s.get(WatchStateRow, mandate_id)

    def save_watch(self, row: WatchStateRow) -> None:
        with Session(self.engine) as s:
            s.merge(row)
            s.commit()
