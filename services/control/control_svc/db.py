"""SQLModel tables and engine. Contract objects are stored as canonical JSON documents.

Datetimes live inside the JSON documents (ISO strings), never in SQLite datetime columns, so
timezone information cannot be lost on a round trip.
"""

from __future__ import annotations

from sqlalchemy import Engine, event
from sqlmodel import Field, SQLModel, create_engine


class AuditRow(SQLModel, table=True):
    """Append-only. The application never issues UPDATE or DELETE on this table."""

    __tablename__ = "audit_events"  # pyright: ignore[reportAssignmentType]
    seq: int = Field(primary_key=True)
    actor: str = Field(index=True)
    type: str = Field(index=True)
    trace_id: str | None = Field(default=None, index=True)
    subjects: str = Field(default="|", index=True)
    prev_hash: str
    hash: str
    doc: str


class UserKeyRow(SQLModel, table=True):
    __tablename__ = "user_keys"  # pyright: ignore[reportAssignmentType]
    key_id: str = Field(primary_key=True)
    user_id: str = Field(index=True)
    public_key: str
    mock: bool = False
    created_at: str


class MockSignerRow(SQLModel, table=True):
    """UserSignerMOCK custodial keys (DEMO_MODE fallback only)."""

    __tablename__ = "mock_user_signer"  # pyright: ignore[reportAssignmentType]
    user_id: str = Field(primary_key=True)
    private_key: str
    public_key: str
    key_id: str


class IntentRow(SQLModel, table=True):
    __tablename__ = "intents"  # pyright: ignore[reportAssignmentType]
    id: str = Field(primary_key=True)
    user_id: str = Field(index=True)
    mode: str = Field(index=True)
    status: str = Field(index=True)
    # Status to return to when a payment fails (active or watching).
    resume_status: str | None = None
    fulfilling_purchase_id: str | None = None
    updated_at: str
    doc: str


class MerchantRow(SQLModel, table=True):
    __tablename__ = "merchants"  # pyright: ignore[reportAssignmentType]
    shop_id: str = Field(primary_key=True)
    base_url: str
    doc: str


class PurchaseRow(SQLModel, table=True):
    __tablename__ = "purchases"  # pyright: ignore[reportAssignmentType]
    purchase_id: str = Field(primary_key=True)
    intent_mandate_id: str = Field(index=True)
    status: str = Field(index=True)
    cart_hash: str = Field(index=True)
    order_id: str | None = Field(default=None, index=True)
    requested_checkout: str | None = None
    selected_plan_id: str | None = None
    status_before_refund: str | None = None
    completed_at: str | None = None
    # D12: authorised, waiting for the user to authorise the intent's hold until this ISO time;
    # then capture, or fall back to the D5 redirect.
    hold_wait_until: str | None = Field(default=None, index=True)
    doc: str


class PaymentMandateRow(SQLModel, table=True):
    __tablename__ = "payment_mandates"  # pyright: ignore[reportAssignmentType]
    payment_mandate_id: str = Field(primary_key=True)
    purchase_id: str = Field(index=True)
    nonce: str = Field(unique=True)
    # issued -> consumed -> settled | voided
    status: str = Field(index=True)
    doc: str


class HoldRow(SQLModel, table=True):
    """D12: one pre-authorisation hold per signed buy_now intent (control's view of it)."""

    __tablename__ = "holds"  # pyright: ignore[reportAssignmentType]
    hold_id: str = Field(primary_key=True)
    intent_mandate_id: str = Field(unique=True, index=True)
    status: str = Field(index=True)  # contracts.payments.HoldStatus
    doc: str  # contracts.payments.Hold (last confirmed state)
    mandate_doc: str  # the control-signed HoldMandate


class ApprovalRow(SQLModel, table=True):
    __tablename__ = "approvals"  # pyright: ignore[reportAssignmentType]
    id: str = Field(primary_key=True)
    purchase_id: str = Field(index=True)
    status: str = Field(index=True)
    doc: str
    decision_doc: str | None = None


class RefundRow(SQLModel, table=True):
    __tablename__ = "refunds"  # pyright: ignore[reportAssignmentType]
    refund_id: str = Field(primary_key=True)
    purchase_id: str = Field(index=True)
    idempotency_key: str | None = Field(default=None, unique=True)
    # pending | approved | declined | failed
    status: str = Field(index=True)
    amount_minor: int
    mandate_doc: str
    decision_doc: str


class DamageClaimRow(SQLModel, table=True):
    """Damage claims control has evaluated (D11): first-claim check and store-routing record."""

    __tablename__ = "damage_claims"  # pyright: ignore[reportAssignmentType]
    claim_id: str = Field(primary_key=True)
    order_id: str = Field(index=True)
    purchase_id: str = Field(index=True)
    photo_sha256: str
    # auto_refund | route_to_store. Never changes once the claim has a live refund.
    routing: str
    created_at: str
    # The ONE refund this claim may have (pending/approved). Cleared only by a failed reverse.
    refund_id: str | None = None
    # Signature of the store acceptance redeemed by refund_id (a decision is redeemed once).
    store_decision_sig: str | None = None


class PaymentEventRow(SQLModel, table=True):
    """Dedupe registry for payments -> control events."""

    __tablename__ = "payment_events"  # pyright: ignore[reportAssignmentType]
    event_id: str = Field(primary_key=True)
    purchase_id: str = Field(index=True)
    doc: str


def make_engine(url: str) -> Engine:
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine = create_engine(url, connect_args=connect_args)
    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _record) -> None:  # type: ignore[no-untyped-def]
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()

    SQLModel.metadata.create_all(engine)
    return engine
