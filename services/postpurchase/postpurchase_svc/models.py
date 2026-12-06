"""SQLModel tables owned by postpurchase."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlmodel import Field, SQLModel


def utc(dt: datetime) -> datetime:
    """SQLite drops tzinfo; everything we store is UTC."""
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


class Watch(SQLModel, table=True):
    order_id: str = Field(primary_key=True)
    shop_id: str
    sku: str
    qty: int
    paid_unit_minor: int
    purchase_id: str
    created_at: datetime
    status: str = "processing"
    events_json: str = "[]"
    photo_url: str = ""
    last_error: str = ""


class ClaimRow(SQLModel, table=True):
    claim_id: str = Field(primary_key=True)
    order_id: str = Field(index=True)
    kind: str
    status: str
    refund_request_id: str | None = None
    store_claim_id: str | None = None
    filed_audited: bool = False  # claim_filed is on the audit chain (precondition to forward)
    note_ka: str = ""
    photo_path: str = ""
    photo_sha256: str = ""
    # D11 pipeline state (JSON docs of contract models)
    product_json: str = ""  # ClaimProduct the vision model saw
    assessment_json: str = ""
    screening_json: str = ""
    routing_json: str = ""  # control's rule hits
    facts_json: str = ""  # ClaimPurchaseFacts from control
    audit_refs_json: str = "[]"
    packet_json: str = ""
    store_decision_json: str = ""
    store_reason_ka: str | None = None
    basis: str = ""  # auto_triage | store_accepted (of the refund in flight)
    # Retry bookkeeping: what claims_tick should redo for a needs_review claim
    # (filed | route | forward | refund); "" = not retryable (a human must look).
    retry_stage: str = ""
    review_reason: str | None = None
    attempts: int = 0
    created_at: datetime
    updated_at: datetime | None = None
