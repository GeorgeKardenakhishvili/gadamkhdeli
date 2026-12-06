"""Control-plane request/response models: purchases, approvals, refunds, merchants."""

# pyright: reportArgumentType=false

from __future__ import annotations

from enum import StrEnum

from pydantic import ConfigDict, Field, model_validator

from contracts.ap2 import T0, T1, CartMandate, RefundReason
from contracts.common import MONEY_EX, Contract, Jwk, Money, UtcDatetime, example_of
from contracts.firewall import RuleHit, RuleOutcome
from contracts.postpurchase import (
    AuditRef,
    ClaimAssessment,
    ClaimPurchaseFacts,
    ClaimScreening,
    SignedStoreDecision,
)
from contracts.pricing import TrueCostBreakdown
from contracts.ucp import CheckoutCreate

__all__ = [
    "ApprovalKind",
    "ApprovalRequest",
    "ApprovalStatus",
    "DamageRefundEvidence",
    "DiffLine",
    "MerchantRecord",
    "MerchantStatus",
    "MerchantTrust",
    "PaymentMode",
    "Purchase",
    "PurchaseAgentView",
    "PurchaseDecision",
    "PurchaseOutcome",
    "PurchaseRequest",
    "PurchaseStatus",
    "RefundBasis",
    "RefundDecision",
    "RefundOutcome",
    "RefundRequest",
    "RuleHit",
    "RuleOutcome",
]

_M0 = {"amount_minor": 0, "currency": "GEL"}


class PaymentMode(StrEnum):
    """How an authorised purchase is paid (D12).

    hold_capture: control captured (or will capture) the amount from the user's hold, with no
    human at pay time; hold_wait: waiting for the user to authorise the hold (then capture, or
    fall back to redirect after a timeout); redirect: D5 hosted-page checkout.
    """

    HOLD_CAPTURE = "hold_capture"
    HOLD_WAIT = "hold_wait"
    REDIRECT = "redirect"


class PurchaseOutcome(StrEnum):
    AUTHORIZED = "authorized"
    APPROVAL_REQUIRED = "approval_required"
    DENIED = "denied"


class PurchaseStatus(StrEnum):
    REQUESTED = "requested"
    DENIED = "denied"
    AWAITING_APPROVAL = "awaiting_approval"
    AUTHORIZED = "authorized"
    PAYMENT_PENDING = "payment_pending"
    PAYMENT_FAILED = "payment_failed"
    PAID = "paid"
    COMPLETED = "completed"
    REFUNDING = "refunding"
    PARTIALLY_REFUNDED = "partially_refunded"
    REFUNDED = "refunded"


class PurchaseRequest(Contract):
    """Agent -> control POST /v1/purchases."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "intent_mandate_id": "int-1",
                    "shop_id": "shop-1",
                    "checkout_id": "co-1",
                    "cart_mandate": example_of(CartMandate),
                    "selected_plan_id": None,
                    "requested_checkout": {
                        "line_items": [{"sku": "lap-1", "qty": 1}],
                        "installment_plan_id": None,
                        "addon_ids": [],
                    },
                    "rationale": "ყველაზე დაბალი რეალური ღირებულება",
                }
            ]
        },
    )
    intent_mandate_id: str
    shop_id: str
    checkout_id: str
    cart_mandate: CartMandate
    selected_plan_id: str | None = None
    requested_checkout: CheckoutCreate | None = Field(
        default=None, description="The CheckoutCreate the agent sent, for the cart diff (R-DENY-6)"
    )
    rationale: str = ""


class PurchaseDecision(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "purchase_id": "pur-1",
                    "outcome": "approval_required",
                    "reasons": [
                        {
                            "rule_id": "R-APP-1",
                            "outcome": "approve",
                            "message_ka": "ბიუჯეტს 140 ₾-ით აჭარბებს",
                            "evidence": {},
                        }
                    ],
                    "approval_id": "apr-1",
                    "true_cost": example_of(TrueCostBreakdown),
                }
            ]
        },
    )
    purchase_id: str
    outcome: PurchaseOutcome
    reasons: list[RuleHit] = Field(default_factory=list)
    approval_id: str | None = None
    true_cost: TrueCostBreakdown | None = None
    payment_mode: PaymentMode | None = None


class Purchase(Contract):
    """Full purchase record (web view). Contains checkout_url: never show to the agent."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "purchase_id": "pur-1",
                    "intent_mandate_id": "int-1",
                    "shop_id": "shop-1",
                    "checkout_id": "co-1",
                    "status": "payment_pending",
                    "cart_mandate": example_of(CartMandate),
                    "true_cost": example_of(TrueCostBreakdown),
                    "reasons": [],
                    "approval_id": None,
                    "payment_mandate_id": "pm-1",
                    "payment_id": "pay-1",
                    "checkout_url": "https://pay.flitt.com/checkout?token=abc",
                    "order_id": None,
                    "amount": MONEY_EX,
                    "refunded": _M0,
                    "created_at": T0,
                    "updated_at": T0,
                }
            ]
        },
    )
    purchase_id: str
    intent_mandate_id: str
    shop_id: str
    checkout_id: str
    status: PurchaseStatus
    cart_mandate: CartMandate
    true_cost: TrueCostBreakdown
    reasons: list[RuleHit] = Field(default_factory=list)
    approval_id: str | None = None
    payment_mandate_id: str | None = None
    payment_id: str | None = None
    checkout_url: str | None = None
    order_id: str | None = None
    amount: Money
    refunded: Money = Money(amount_minor=0)
    created_at: UtcDatetime
    updated_at: UtcDatetime
    payment_mode: PaymentMode | None = None
    hold_id: str | None = None  # D12: the hold this purchase is (to be) captured from

    def agent_view(self) -> PurchaseAgentView:
        """Redacted projection: no checkout_url, no payment or provider identifiers."""
        return PurchaseAgentView(
            purchase_id=self.purchase_id,
            status=self.status,
            reasons=self.reasons,
            approval_id=self.approval_id,
            order_id=self.order_id,
            amount=self.amount,
            true_cost=self.true_cost,
            updated_at=self.updated_at,
            payment_mode=self.payment_mode,
        )


class PurchaseAgentView(Contract):
    """What the agent may see of a purchase. Deliberately has no checkout_url or payment ids."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "purchase_id": "pur-1",
                    "status": "payment_pending",
                    "reasons": [],
                    "approval_id": None,
                    "order_id": None,
                    "amount": MONEY_EX,
                    "true_cost": example_of(TrueCostBreakdown),
                    "updated_at": T0,
                }
            ]
        },
    )
    purchase_id: str
    status: PurchaseStatus
    reasons: list[RuleHit] = Field(default_factory=list)
    approval_id: str | None = None
    order_id: str | None = None
    amount: Money
    true_cost: TrueCostBreakdown
    updated_at: UtcDatetime
    # How it is paid, never with which hold, order or payment id (D12).
    payment_mode: PaymentMode | None = None


# ------------------------------------------------------------------ approvals


class ApprovalKind(StrEnum):
    PURCHASE = "purchase"
    REFUND = "refund"
    MERCHANT = "merchant"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class DiffLine(Contract):
    """One row of the intent-vs-cart diff shown to the approver."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {"field": "true_cost", "intent": "2500.00 GEL", "cart": "2640.00 GEL", "ok": False}
            ]
        },
    )
    field: str
    intent: str
    cart: str
    ok: bool


class ApprovalRequest(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "id": "apr-1",
                    "kind": "purchase",
                    "status": "pending",
                    "purchase_id": "pur-1",
                    "subject_hash": "a" * 64,
                    "diff": [
                        {
                            "field": "true_cost",
                            "intent": "2500.00 GEL",
                            "cart": "2640.00 GEL",
                            "ok": False,
                        }
                    ],
                    "reasons": [
                        {
                            "rule_id": "R-APP-1",
                            "outcome": "approve",
                            "message_ka": "ბიუჯეტს 140 ₾-ით აჭარბებს",
                            "evidence": {},
                        }
                    ],
                    "true_cost": example_of(TrueCostBreakdown),
                    "created_at": T0,
                    "expires_at": T1,
                }
            ]
        },
    )
    id: str
    kind: ApprovalKind
    status: ApprovalStatus = ApprovalStatus.PENDING
    purchase_id: str | None = None
    subject_hash: str = Field(description="Hash the user signature must bind to (cart hash)")
    diff: list[DiffLine] = Field(default_factory=list)
    reasons: list[RuleHit] = Field(default_factory=list)
    true_cost: TrueCostBreakdown | None = None
    created_at: UtcDatetime
    expires_at: UtcDatetime


# -------------------------------------------------------------------- refunds


class RefundBasis(StrEnum):
    AUTO_TRIAGE = "auto_triage"  # control's R-REF-AUTO decides (vision is advisory input)
    STORE_ACCEPTED = "store_accepted"  # the shop's staff accepted (shop-signed decision)


class DamageRefundEvidence(Contract):
    """Evidence on a ``reason=damaged`` refund request (D11). Required for that reason.

    auto_triage: control evaluates R-REF-AUTO (all conditions or route to the store).
    store_accepted: control verifies the shop-signed decision against its pinned key, and that
    it routed this claim to the store before (R-REF-STORE), then R-REF-1/3 apply."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "claim_id": "clm-1",
                    "basis": "auto_triage",
                    "photo_sha256": "0" * 64,
                    "assessment": example_of(ClaimAssessment),
                    "screening": {
                        "checked": True,
                        "clean": True,
                        "note_flagged": False,
                        "image_text_flagged": False,
                        "summary_flagged": False,
                        "rule_ids": [],
                    },
                    "delivered_at": T0,
                    "store_decision": None,
                }
            ]
        },
    )
    claim_id: str
    basis: RefundBasis
    photo_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    assessment: ClaimAssessment
    screening: ClaimScreening
    delivered_at: UtcDatetime | None = None
    store_decision: SignedStoreDecision | None = None


class RefundRequest(Contract):
    """Postpurchase -> control POST /v1/refunds."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "order_id": "ord-1",
                    "purchase_id": "pur-1",
                    "amount": MONEY_EX,
                    "reason": "damaged",
                    "evidence_ref": "claim:clm-1",
                    "idempotency_key": "claim-clm-1",
                    "damage_evidence": example_of(DamageRefundEvidence),
                }
            ]
        },
    )
    order_id: str
    purchase_id: str | None = None
    amount: Money
    reason: RefundReason
    evidence_ref: str | None = None
    idempotency_key: str | None = Field(
        default=None, description="Same key returns the same RefundDecision"
    )
    damage_evidence: DamageRefundEvidence | None = None

    @model_validator(mode="after")
    def _damage_needs_evidence(self) -> RefundRequest:
        if self.reason is RefundReason.DAMAGED and self.damage_evidence is None:
            raise ValueError("reason=damaged requires damage_evidence (D11)")
        return self


class RefundOutcome(StrEnum):
    APPROVED = "approved"
    DENIED = "denied"
    ROUTE_TO_STORE = "route_to_store"  # damage claim: no refund now; the store decides (D11)


class RefundDecision(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "refund_id": "rf-0001",
                    "outcome": "approved",
                    "reasons": [
                        {
                            "rule_id": "R-REF-3",
                            "outcome": "allow",
                            "message_ka": "თანხის დაბრუნება დამტკიცებულია",
                            "evidence": {},
                        }
                    ],
                    "amount": MONEY_EX,
                    "refund_status": "approved",
                    "purchase_facts": example_of(ClaimPurchaseFacts),
                    "audit_refs": [example_of(AuditRef)],
                }
            ]
        },
    )
    refund_id: str | None = None
    outcome: RefundOutcome
    reasons: list[RuleHit] = Field(default_factory=list)
    amount: Money | None = None
    refund_status: str | None = Field(
        default=None,
        description="Approved refunds: pending | approved | declined | failed (payments' answer, "
        "current on idempotent replays)",
    )
    purchase_facts: ClaimPurchaseFacts | None = None
    audit_refs: list[AuditRef] = Field(default_factory=list)


# ------------------------------------------------------------------ merchants


class MerchantTrust(StrEnum):
    NEW = "new"
    KNOWN = "known"
    FLAGGED = "flagged"


class MerchantStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"


class MerchantRecord(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "shop_id": "shop-1",
                    "name": "Mtatsminda Tech (MOCK)",
                    "endpoint": "http://shop-1:8101/mcp",
                    "pinned_key": {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                        "kid": "shop-1-k1",
                        "use": "sig",
                        "alg": "EdDSA",
                    },
                    "status": "active",
                    "trust": "known",
                }
            ]
        },
    )
    shop_id: str
    name: str
    endpoint: str
    pinned_key: Jwk
    status: MerchantStatus = MerchantStatus.ACTIVE
    trust: MerchantTrust = MerchantTrust.NEW
