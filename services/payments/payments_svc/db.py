"""SQLModel storage (SQLite at {data_dir}/payments.db)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import UniqueConstraint
from sqlalchemy.pool import StaticPool
from sqlmodel import Field, Session, SQLModel, create_engine


def aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


class PaymentRow(SQLModel, table=True):
    __tablename__ = "payments"  # type: ignore[assignment]
    payment_id: str = Field(primary_key=True)
    payment_mandate_id: str = Field(unique=True, index=True)
    purchase_id: str
    provider: str
    provider_order_id: str = Field(unique=True, index=True)
    provider_payment_id: str | None = None
    checkout_url: str | None = None
    status: str = Field(index=True)
    amount_minor: int
    actual_amount_minor: int = 0
    refunded_minor: int = 0
    response_code: str | None = None
    created_at: datetime
    updated_at: datetime
    expires_at: datetime
    hold_id: str | None = Field(default=None, index=True)  # D12 capture from this hold


class HoldRow(SQLModel, table=True):
    """D12 pre-authorisation holds. One capture per hold (provider rule), then the rest is
    released; or released whole (revoke/expiry/fulfilled)."""

    __tablename__ = "holds"  # type: ignore[assignment]
    hold_id: str = Field(primary_key=True)
    hold_mandate_id: str = Field(unique=True, index=True)
    intent_mandate_id: str = Field(index=True)
    provider: str
    provider_order_id: str = Field(unique=True, index=True)
    checkout_url: str | None = None
    # created | processing | authorized | captured | released | declined | expired
    status: str = Field(index=True)
    amount_minor: int
    captured_minor: int = 0
    released_minor: int = 0
    capture_payment_id: str | None = Field(default=None, unique=True)
    created_at: datetime
    updated_at: datetime
    expires_at: datetime


class NonceRow(SQLModel, table=True):
    """Consumed single-use keys (mandate nonces and mandate ids)."""

    __tablename__ = "nonces"  # type: ignore[assignment]
    key: str = Field(primary_key=True)
    kind: str
    used_at: datetime


class CallbackRow(SQLModel, table=True):
    __tablename__ = "callbacks"  # type: ignore[assignment]
    __table_args__ = (UniqueConstraint("order_id", "order_status", name="uq_cb_order_status"),)
    id: int | None = Field(default=None, primary_key=True)
    order_id: str = Field(index=True)
    order_status: str
    body_sha256: str
    raw_body: str
    received_at: datetime
    processed: bool = False


class RefundRow(SQLModel, table=True):
    __tablename__ = "refunds"  # type: ignore[assignment]
    refund_id: str = Field(primary_key=True)
    reverse_id: str
    payment_id: str = Field(index=True)
    order_id: str
    amount_minor: int
    reason: str
    status: str  # pending | approved | declined | failed
    baseline_minor: int | None = None  # Flitt reversal_amount observed before the first /reverse
    attempts: int = 0  # poller reconcile attempts while pending
    created_at: datetime
    updated_at: datetime


class EventRow(SQLModel, table=True):
    """Outbox of signed PaymentEvents for control."""

    __tablename__ = "payment_events"  # type: ignore[assignment]
    event_id: str = Field(primary_key=True)
    payment_id: str = Field(index=True)
    body_json: str
    delivered: bool = Field(default=False, index=True)
    attempts: int = 0
    created_at: datetime


class MockOrderRow(SQLModel, table=True):
    """State of PaymentProviderMOCK orders (its 'remote' side)."""

    __tablename__ = "mock_orders"  # type: ignore[assignment]
    order_id: str = Field(primary_key=True)
    payment_id: str
    amount_minor: int
    status: str
    reversal_minor: int = 0
    reverse_ids_json: str = "{}"
    masked_card: str = ""
    response_code: str = ""
    created_at: datetime
    expires_at: datetime
    preauth: bool = False  # D12 hold: approved = funds held until capture or release
    captured_minor: int = 0


class Store:
    def __init__(self, url: str) -> None:
        kwargs: dict[str, object] = {"connect_args": {"check_same_thread": False}}
        if url.endswith(":memory:") or url == "sqlite://":
            kwargs["poolclass"] = StaticPool
        self.engine = create_engine(url, **kwargs)  # type: ignore[arg-type]
        SQLModel.metadata.create_all(self.engine)

    @classmethod
    def at(cls, data_dir: str) -> Store:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        return cls(f"sqlite:///{Path(data_dir) / 'payments.db'}")

    @contextmanager
    def session(self) -> Iterator[Session]:
        with Session(self.engine, expire_on_commit=False) as s:
            yield s
