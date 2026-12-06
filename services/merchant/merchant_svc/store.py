"""Tiny SQLModel document store (namespace + key -> JSON) in SQLite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import Engine
from sqlalchemy.pool import StaticPool
from sqlmodel import Field, Session, SQLModel, create_engine, select


class Doc(SQLModel, table=True):
    ns: str = Field(primary_key=True)
    key: str = Field(primary_key=True)
    body: str


def make_engine(data_dir: str | None, name: str) -> Engine:
    """``data_dir=None`` gives an isolated in-memory database (tests)."""
    if data_dir is None:
        engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
    else:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        engine = create_engine(
            f"sqlite:///{Path(data_dir) / name}", connect_args={"check_same_thread": False}
        )
    SQLModel.metadata.create_all(engine)
    return engine


class Store:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def get(self, ns: str, key: str) -> dict[str, Any] | None:
        with Session(self.engine) as s:
            doc = s.get(Doc, (ns, key))
            return json.loads(doc.body) if doc else None

    def put(self, ns: str, key: str, body: dict[str, Any]) -> None:
        with Session(self.engine) as s:
            doc = s.get(Doc, (ns, key))
            text = json.dumps(body, ensure_ascii=False)
            if doc:
                doc.body = text
            else:
                doc = Doc(ns=ns, key=key, body=text)
            s.add(doc)
            s.commit()

    def list(self, ns: str) -> list[dict[str, Any]]:
        with Session(self.engine) as s:
            rows = s.exec(select(Doc).where(Doc.ns == ns)).all()
            return [json.loads(r.body) for r in rows]
