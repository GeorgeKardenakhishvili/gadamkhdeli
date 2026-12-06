"""Postpurchase contracts: order watches, delivery tracking, damage claims (D11).

A damage claim (photo + note) is triaged by a vision model (advisory, untrusted), screened by the
firewall, and routed by control's deterministic refund rules: an automatic sandbox refund, or a
``DisputePacket`` for the store, whose staff accept (refund) or dispute (human review).
"""

# pyright: reportArgumentType=false

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field

from contracts.ap2 import HASH, SIG, T0
from contracts.common import MONEY_EX, Contract, Mandate, Money, UtcDatetime, example_of
from contracts.crypto import sign, verify
from contracts.firewall import RuleHit
from contracts.ucp import FulfillmentEvent, FulfillmentStatus

_M0 = {"amount_minor": 0, "currency": "GEL"}
_SHA = "0" * 64


class OrderWatchCreate(Contract):
    """Control -> postpurchase POST /internal/orders after a completed checkout."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "order_id": "ord-1",
                    "shop_id": "shop-1",
                    "sku": "lap-1",
                    "qty": 1,
                    "paid_unit_price": MONEY_EX,
                    "purchase_id": "pur-1",
                }
            ]
        },
    )
    order_id: str
    shop_id: str
    sku: str
    qty: int = Field(ge=1)
    paid_unit_price: Money
    purchase_id: str


class Tracking(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "order_id": "ord-1",
                    "status": "shipped",
                    "events": [{"status": "shipped", "at": T0, "note": ""}],
                }
            ]
        },
    )
    order_id: str
    status: FulfillmentStatus
    events: list[FulfillmentEvent] = Field(default_factory=list)


class ClaimKind(StrEnum):
    DAMAGED = "damaged"


class ClaimStatus(StrEnum):
    """Damage-claim lifecycle (D11). Transitions are explicit in postpurchase and tested.

    received -> assessing -> auto_refunded | refunding | awaiting_store | needs_review
    awaiting_store -> store_accepted | disputed
    store_accepted -> refunded | refunding | needs_review
    refunding -> refunded | auto_refunded | needs_review
    needs_review -> assessing | awaiting_store | store_accepted (automatic retries)
    needs_review | disputed -> closed (operator resolve); closed | disputed -> needs_review (reopen)
    Terminal for automation: auto_refunded, refunded, disputed, closed.
    """

    RECEIVED = "received"
    ASSESSING = "assessing"
    AUTO_REFUNDED = "auto_refunded"
    AWAITING_STORE = "awaiting_store"
    STORE_ACCEPTED = "store_accepted"
    REFUNDING = "refunding"
    REFUNDED = "refunded"
    DISPUTED = "disputed"
    NEEDS_REVIEW = "needs_review"
    CLOSED = "closed"  # an operator closed it (POST /internal/claims/{id}/resolve), audited


class DamageType(StrEnum):
    SCREEN_CRACK = "screen_crack"
    CASING_DENT = "casing_dent"
    SCRATCHES = "scratches"
    BROKEN_PART = "broken_part"
    MISSING_PARTS = "missing_parts"
    LIQUID_DAMAGE = "liquid_damage"
    OTHER = "other"
    NONE = "none"
    UNCLEAR = "unclear"


class AssessmentStatus(StrEnum):
    OK = "ok"
    UNAVAILABLE = "unavailable"  # vision error, timeout or schema failure: fail closed


class ClaimAssessment(Contract):
    """Vision triage of a claim photo. ADVISORY and UNTRUSTED: control's deterministic rules
    decide. Confidences are integer percent (0-100; the audit chain rejects floats).
    ``text_in_image`` and ``summary_ka`` are model output derived from the photo: they are
    screened by the firewall and never used as instructions."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "status": "ok",
                    "matches_order": True,
                    "match_confidence": 92,
                    "damage_visible": True,
                    "damage_type": "screen_crack",
                    "damage_confidence": 90,
                    "text_in_image": "",
                    "summary_ka": "ფოტოზე ჩანს შეკვეთილი ლეპტოპი გატეხილი ეკრანით.",
                    "model": "gpt-5.5",
                    "assessed_at": T0,
                    "error": None,
                }
            ]
        },
    )
    status: AssessmentStatus
    matches_order: bool = False
    match_confidence: int = Field(default=0, ge=0, le=100)
    damage_visible: bool = False
    damage_type: DamageType = DamageType.UNCLEAR
    damage_confidence: int = Field(default=0, ge=0, le=100)
    text_in_image: str = Field(default="", max_length=1000)
    summary_ka: str = Field(default="", max_length=1000)
    model: str
    assessed_at: UtcDatetime
    error: str | None = Field(default=None, max_length=200)


class ClaimScreening(Contract):
    """Firewall verdicts on a claim's untrusted text: the customer's note, the text the vision
    model read in the photo, and the model's own summary. ``clean`` = every non-empty item was
    checked and judged clean. Firewall unreachable -> checked=False, clean=False (fail closed)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "checked": True,
                    "clean": False,
                    "note_flagged": False,
                    "image_text_flagged": True,
                    "summary_flagged": False,
                    "rule_ids": ["FW-INJ-3"],
                }
            ]
        },
    )
    checked: bool
    clean: bool
    note_flagged: bool = False
    image_text_flagged: bool = False
    summary_flagged: bool = False
    rule_ids: list[str] = Field(default_factory=list)


class AuditRef(Contract):
    """Pointer into control's hash-chained audit log (verify with /audit/verify)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [{"seq": 42, "hash": HASH, "type": "claim_filed", "event": ""}]
        },
    )
    seq: int = Field(ge=1)
    hash: str
    type: str
    event: str = ""


class ClaimPurchaseFacts(Contract):
    """Control's view of the purchase behind a claim (returned on damage refund requests).
    Mandate ids and hashes only; no card data, no checkout URL, no provider secrets."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "purchase_id": "pur-1",
                    "shop_id": "shop-1",
                    "intent_mandate_id": "int-1",
                    "cart_mandate_id": "cart-1",
                    "cart_mandate_hash": HASH,
                    "payment_mandate_id": "pm-1",
                    "payment_mandate_hash": HASH,
                    "purchase_status": "completed",
                    "payment_status": "approved",
                    "payment_provider": "mock",
                    "captured": MONEY_EX,
                    "refunded": _M0,
                }
            ]
        },
    )
    purchase_id: str
    shop_id: str
    intent_mandate_id: str
    cart_mandate_id: str
    cart_mandate_hash: str
    payment_mandate_id: str | None = None
    payment_mandate_hash: str | None = None
    purchase_status: str
    payment_status: str | None = None
    payment_provider: str | None = None
    captured: Money
    refunded: Money = Money(amount_minor=0)


class ClaimProduct(Contract):
    """The ordered SKU's catalog data (merchant text: untrusted)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "sku": "lap-1",
                    "title_ka": "ლეპტოპი Lenovo ThinkPad T14",
                    "category": "laptops",
                    "brand": "Lenovo",
                    "colour": "black",
                    "specs": {"ram": "16GB"},
                    "image_url": None,
                }
            ]
        },
    )
    sku: str
    title_ka: str = ""
    category: str = ""
    brand: str = ""
    colour: str = ""
    specs: dict[str, str] = Field(default_factory=dict)
    image_url: str | None = None


class DisputePacket(Contract):
    """Everything a human needs to decide a claim that control routed to the store (D11)."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "packet_version": "1",
                    "claim_id": "clm-1",
                    "order_id": "ord-1",
                    "shop_id": "shop-1",
                    "product": example_of(ClaimProduct),
                    "qty": 1,
                    "paid_unit_price": MONEY_EX,
                    "claimed_amount": MONEY_EX,
                    "purchase": example_of(ClaimPurchaseFacts),
                    "delivery_status": "delivered",
                    "delivered_at": T0,
                    "delivery_events": [{"status": "delivered", "at": T0, "note": ""}],
                    "photo_sha256": _SHA,
                    "photo_media_type": "image/png",
                    "note_ka": "ეკრანი გატეხილია",
                    "assessment": example_of(ClaimAssessment),
                    "screening": example_of(ClaimScreening),
                    "routing_reasons": [
                        {
                            "rule_id": "R-REF-AUTO-CAP",
                            "outcome": "deny",
                            "message_ka": "თანხა ავტომატური დაბრუნების ზღვარს აჭარბებს",
                            "evidence": {"amount_minor": 250000, "cap_minor": 50000},
                        }
                    ],
                    "audit_refs": [example_of(AuditRef)],
                    "built_at": T0,
                }
            ]
        },
    )
    packet_version: Literal["1"] = "1"
    claim_id: str
    order_id: str
    shop_id: str
    product: ClaimProduct
    qty: int = Field(ge=1)
    paid_unit_price: Money
    claimed_amount: Money
    purchase: ClaimPurchaseFacts | None = None
    delivery_status: FulfillmentStatus
    delivered_at: UtcDatetime | None = None
    delivery_events: list[FulfillmentEvent] = Field(default_factory=list)
    photo_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    photo_media_type: Literal["image/png", "image/jpeg", "image/webp"]
    note_ka: str = Field(default="", max_length=2000)
    assessment: ClaimAssessment
    screening: ClaimScreening
    routing_reasons: list[RuleHit] = Field(default_factory=list)
    audit_refs: list[AuditRef] = Field(default_factory=list)
    built_at: UtcDatetime


class ClaimCreate(Contract):
    """Form fields of POST /v1/claims (the photo travels as multipart)."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"order_id": "ord-1", "kind": "damaged", "note_ka": "ეკრანი გატეხილია"}]
        },
    )
    order_id: str
    kind: ClaimKind = ClaimKind.DAMAGED
    note_ka: str = ""


class Claim(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "claim_id": "clm-1",
                    "order_id": "ord-1",
                    "kind": "damaged",
                    "status": "awaiting_store",
                    "refund_request_id": None,
                    "store_claim_id": "sc-1",
                    "assessment": example_of(ClaimAssessment),
                    "screening": example_of(ClaimScreening),
                    "routing_reasons": [],
                    "store_reason_ka": None,
                    "review_reason": None,
                    "created_at": T0,
                    "updated_at": T0,
                }
            ]
        },
    )
    claim_id: str
    order_id: str
    kind: ClaimKind
    status: ClaimStatus
    refund_request_id: str | None = Field(default=None, description="control's refund_id")
    store_claim_id: str | None = None
    assessment: ClaimAssessment | None = None
    screening: ClaimScreening | None = None
    routing_reasons: list[RuleHit] = Field(
        default_factory=list, description="control's rule hits (why it auto-refunded or routed)"
    )
    store_reason_ka: str | None = Field(default=None, description="the store's dispute reason")
    review_reason: str | None = None
    created_at: UtcDatetime
    updated_at: UtcDatetime | None = None


class ClaimEvidence(Contract):
    """Postpurchase -> shop (MCP tool submit_claim): the photo plus the dispute packet.

    The photo is forwarded as uploaded (sniffed PNG/JPEG/WEBP, size-capped). note_flagged: the
    firewall judged the note suspicious OR could not check it (fail closed).
    """

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "claim_id": "clm-1",
                    "order_id": "ord-1",
                    "kind": "damaged",
                    "sku": "lap-1",
                    "qty": 1,
                    "paid_unit_price": MONEY_EX,
                    "delivery_status": "delivered",
                    "delivery_events": [{"status": "delivered", "at": T0, "note": ""}],
                    "note_ka": "ეკრანი გატეხილია",
                    "note_flagged": False,
                    "photo_media_type": "image/png",
                    "photo_sha256": _SHA,
                    "photo_b64": "iVBORw0KGgo=",
                    "filed_at": T0,
                    "packet": example_of(DisputePacket),
                }
            ]
        },
    )
    claim_id: str
    order_id: str
    kind: ClaimKind
    sku: str
    qty: int = Field(ge=1)
    paid_unit_price: Money
    delivery_status: FulfillmentStatus
    delivery_events: list[FulfillmentEvent] = Field(default_factory=list)
    note_ka: str = Field(default="", max_length=2000)
    note_flagged: bool = False
    photo_media_type: Literal["image/png", "image/jpeg", "image/webp"]
    photo_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    photo_b64: str
    filed_at: UtcDatetime
    packet: DisputePacket | None = None


class ClaimResolveAction(StrEnum):
    CLOSE = "close"
    REOPEN = "reopen"


class ClaimResolve(Contract):
    """Operator -> postpurchase POST /internal/claims/{id}/resolve (audited).

    close: needs_review | disputed -> closed. reopen: closed | disputed -> needs_review (human
    queue), or needs_review -> needs_review with the retry budget reset and ``retry_stage``."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"action": "close", "note": "refunded by phone", "retry_stage": None}]
        },
    )
    action: ClaimResolveAction
    note: str = Field(default="", max_length=500)
    retry_stage: Literal["filed", "route", "forward", "refund"] | None = None


class StoreClaimReceipt(Contract):
    """Shop -> postpurchase: the shop stored the claim; its staff decide (accept or dispute)."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "store_claim_id": "sc-1",
                    "order_id": "ord-1",
                    "status": "received",
                    "received_at": T0,
                }
            ]
        },
    )
    store_claim_id: str
    order_id: str
    status: str = "received"
    received_at: UtcDatetime


# ------------------------------------------------------------------ store decision


class StoreClaimState(StrEnum):
    RECEIVED = "received"
    ACCEPTED = "accepted"
    DISPUTED = "disputed"


class StoreDecisionKind(StrEnum):
    ACCEPTED = "accepted"
    DISPUTED = "disputed"


class StoreDecisionContents(Mandate):
    """What the shop signs (Ed25519, its pinned key) when its staff decide a claim."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "store_claim_id": "sc-1",
                    "claim_id": "clm-1",
                    "order_id": "ord-1",
                    "merchant_id": "shop-1",
                    "decision": "accepted",
                    "claimed_amount": MONEY_EX,
                    "reason_ka": "",
                    "decided_at": T0,
                }
            ]
        },
    )
    store_claim_id: str
    claim_id: str
    order_id: str
    merchant_id: str
    decision: StoreDecisionKind
    claimed_amount: Money = Field(
        description="The amount the store accepts; control refunds exactly this, once"
    )
    reason_ka: str = Field(default="", max_length=1000)
    decided_at: UtcDatetime


class SignedStoreDecision(Mandate):
    """Shop-signed store decision. Control verifies it with the shop's pinned key before a
    store-accepted refund (a decision is a signed record, not a boolean)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "contents": example_of(StoreDecisionContents),
                    "merchant_signature": SIG,
                    "key_id": "shop-1-k1",
                }
            ]
        },
    )
    contents: StoreDecisionContents
    merchant_signature: str
    key_id: str


class StoreClaimStatus(Contract):
    """Shop -> postpurchase (MCP get_claim): the store's decision, the source of truth (D3)."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "store_claim_id": "sc-1",
                    "claim_id": "clm-1",
                    "order_id": "ord-1",
                    "status": "accepted",
                    "reason_ka": "",
                    "decision": example_of(SignedStoreDecision),
                }
            ]
        },
    )
    store_claim_id: str
    claim_id: str
    order_id: str
    status: StoreClaimState
    reason_ka: str = ""
    decision: SignedStoreDecision | None = None


def sign_store_decision(
    contents: StoreDecisionContents, private_key: str, key_id: str
) -> SignedStoreDecision:
    return SignedStoreDecision(
        contents=contents, merchant_signature=sign(private_key, contents), key_id=key_id
    )


def verify_store_decision(d: SignedStoreDecision, public_key: str) -> bool:
    return verify(public_key, d.contents, d.merchant_signature)
