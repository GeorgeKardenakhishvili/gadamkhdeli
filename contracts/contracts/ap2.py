"""AP2-shaped mandates: Intent, Cart, Payment, Refund, Receipt and Approval.

Signed artefacts are frozen. Each carries its signature next to the signed contents, and the
signature covers canonical JSON of the contents only (never of the signature itself).
Hashes: ``cart_mandate_hash = sha256(canonical(CartMandate))`` and
``intent_hash = sha256(canonical(IntentMandate))``.
"""

# pyright: reportArgumentType=false

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import ConfigDict, Field, model_validator

from contracts.common import (
    MONEY_EX,
    Contract,
    InstallmentOffer,
    Jwk,
    LineItem,
    Mandate,
    Money,
    UtcDatetime,
)
from contracts.crypto import sha256_hex, sign, verify

T0 = "2026-12-05T10:00:00Z"
T1 = "2026-12-05T10:15:00Z"
SIG = "c2lnbmF0dXJlLWV4YW1wbGU"
HASH = "a" * 64


class IntentMode(StrEnum):
    BUY_NOW = "buy_now"
    WATCH = "watch"


class IntentStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    WATCHING = "watching"
    FULFILLING = "fulfilling"
    FULFILLED = "fulfilled"
    REVOKED = "revoked"
    EXPIRED = "expired"
    DISCARDED = "discarded"


class RefundReason(StrEnum):
    DAMAGED = "damaged"
    MERCHANT_FAILURE = "merchant_failure"


class WatchSpec(Mandate):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [{"check_interval_s": 60, "watch_until": "2026-12-12T10:00:00Z"}]
        },
    )
    check_interval_s: int = Field(ge=1)
    watch_until: UtcDatetime


class UserSignature(Contract):
    model_config = ConfigDict(
        extra="forbid", json_schema_extra={"examples": [{"signature": SIG, "key_id": "k-1"}]}
    )
    signature: str
    key_id: str


class UserKeyRegistration(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "user_id": "demo-user",
                    "public_key_jwk": {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                        "kid": "k-1",
                        "use": "sig",
                        "alg": "EdDSA",
                    },
                }
            ]
        },
    )
    user_id: str
    public_key_jwk: Jwk


_INTENT_FIELDS: dict[str, Any] = {
    "mode": "buy_now",
    "natural_language_description": "სამუშაო ლეპტოპი 2500 ₾-მდე",
    "categories": ["laptops"],
    "budget_max": MONEY_EX,
    "max_installment_months": 12,
    "allow_installments": True,
    "merchants": [],
    "skus": [],
    "max_quantity": 1,
    "requires_refundability": True,
    "user_cart_confirmation_required": False,
    "intent_expiry": "2026-12-06T10:00:00Z",
    "watch": None,
}


class IntentDraft(Contract):
    """What the agent or web proposes. Becomes an IntentMandate once id/user are assigned."""

    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [_INTENT_FIELDS]})
    mode: IntentMode = IntentMode.BUY_NOW
    natural_language_description: str
    categories: list[str] = Field(min_length=1)
    budget_max: Money = Field(description="True-cost cap (cash + financing)")
    max_installment_months: int = Field(ge=0, le=120, default=0)
    allow_installments: bool = False
    merchants: list[str] = Field(default_factory=list, description="Empty = any registry shop")
    skus: list[str] = Field(default_factory=list)
    max_quantity: int = Field(ge=1, le=1000, default=1)
    requires_refundability: bool = True
    user_cart_confirmation_required: bool = False
    intent_expiry: UtcDatetime
    watch: WatchSpec | None = None

    @model_validator(mode="after")
    def _check(self) -> IntentDraft:
        if self.mode is IntentMode.WATCH and self.watch is None:
            raise ValueError("watch mode requires a watch spec")
        if self.mode is IntentMode.BUY_NOW and self.watch is not None:
            raise ValueError("buy_now mode must not carry a watch spec")
        if self.budget_max.amount_minor <= 0:
            raise ValueError("budget_max must be positive")
        if not self.allow_installments and self.max_installment_months:
            raise ValueError("max_installment_months must be 0 when installments are disallowed")
        return self


_INTENT_MANDATE_EX = {
    **_INTENT_FIELDS,
    "id": "int-1",
    "user_id": "demo-user",
    "created_at": T0,
    "user_signature": {"signature": SIG, "key_id": "k-1"},
}


class IntentMandate(IntentDraft):
    """User-signed intent. Immutable. Lifecycle status lives in IntentRecord, not here."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={"examples": [_INTENT_MANDATE_EX]},
    )
    id: str
    user_id: str
    created_at: UtcDatetime
    user_signature: UserSignature | None = None

    def signing_payload(self) -> dict[str, Any]:
        """The exact object the user signs: this mandate without ``user_signature``."""
        return self.model_dump(mode="json", exclude={"user_signature"})

    def content_hash(self) -> str:
        return intent_hash(self)

    def is_expired(self, now: datetime, leeway_s: int = 0) -> bool:
        return (now - self.intent_expiry).total_seconds() > leeway_s


class IntentRecord(Contract):
    """An intent mandate plus its lifecycle status (ARCHITECTURE 5.1)."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "mandate": _INTENT_MANDATE_EX,
                    "status": "active",
                    "updated_at": T0,
                }
            ]
        },
    )
    mandate: IntentMandate
    status: IntentStatus = IntentStatus.DRAFT
    updated_at: UtcDatetime
    # A purchase of this intent that is not settled yet (requested / awaiting approval /
    # authorized / payment pending). While set, no new purchase or run may start.
    open_purchase_id: str | None = None


def intent_hash(intent: IntentMandate) -> str:
    return sha256_hex(intent)


def verify_intent_signature(intent: IntentMandate, public_key: str) -> bool:
    sig = intent.user_signature
    return sig is not None and verify(public_key, intent.signing_payload(), sig.signature)


# ---------------------------------------------------------------- cart mandate


class PaymentItem(Mandate):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={"examples": [{"label": "ლეპტოპი", "amount": MONEY_EX}]},
    )
    label: str
    amount: Money


class PaymentRequest(Mandate):
    """W3C PaymentRequest shape: items and total (total = sum of items)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [{"items": [{"label": "ლეპტოპი", "amount": MONEY_EX}], "total": MONEY_EX}]
        },
    )
    items: list[PaymentItem]
    total: Money

    @model_validator(mode="after")
    def _total(self) -> PaymentRequest:
        if sum(i.amount.amount_minor for i in self.items) != self.total.amount_minor:
            raise ValueError("payment_request.total must equal the sum of items")
        return self


_LINE_EX = {
    "line_id": "l1",
    "kind": "product",
    "sku": "lap-1",
    "addon_id": None,
    "title_ka": "ლეპტოპი",
    "quantity": 1,
    "unit_price": MONEY_EX,
}
_CART_CONTENTS_EX = {
    "id": "cart-1",
    "checkout_id": "co-1",
    "merchant_id": "shop-1",
    "merchant_name": "Mtatsminda Tech (MOCK)",
    "line_items": [_LINE_EX],
    "payment_request": {"items": [{"label": "ლეპტოპი", "amount": MONEY_EX}], "total": MONEY_EX},
    "installment_plan": None,
    "user_cart_confirmation_required": False,
    "cart_expiry": T1,
}


class CartContents(Mandate):
    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_extra={"examples": [_CART_CONTENTS_EX]}
    )
    id: str
    checkout_id: str
    merchant_id: str
    merchant_name: str
    line_items: list[LineItem]
    payment_request: PaymentRequest
    installment_plan: InstallmentOffer | None = None
    user_cart_confirmation_required: bool = False
    cart_expiry: UtcDatetime

    def is_expired(self, now: datetime, leeway_s: int = 0) -> bool:
        return (now - self.cart_expiry).total_seconds() > leeway_s


class CartMandate(Mandate):
    """Merchant-signed cart. Any checkout change produces a new one."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "contents": _CART_CONTENTS_EX,
                    "merchant_authorization": SIG,
                    "key_id": "shop-1-k1",
                }
            ]
        },
    )
    contents: CartContents
    merchant_authorization: str | None = None
    key_id: str | None = None

    def content_hash(self) -> str:
        return cart_mandate_hash(self)


def cart_mandate_hash(cart: CartMandate) -> str:
    return sha256_hex(cart)


def sign_cart(contents: CartContents, private_key: str, key_id: str) -> CartMandate:
    return CartMandate(
        contents=contents, merchant_authorization=sign(private_key, contents), key_id=key_id
    )


def verify_cart(cart: CartMandate, public_key: str) -> bool:
    return cart.merchant_authorization is not None and verify(
        public_key, cart.contents, cart.merchant_authorization
    )


# ------------------------------------------------------------ payment mandate

_PM_CONTENTS_EX = {
    "payment_mandate_id": "pm-1",
    "purchase_id": "pur-1",
    "intent_mandate_id": "int-1",
    "intent_hash": HASH,
    "cart_mandate_hash": HASH,
    "checkout_id": "co-1",
    "merchant_id": "shop-1",
    "amount": MONEY_EX,
    "nonce": "n-0000001",
    "issued_at": T0,
    "expires_at": T1,
    "approval_id": None,
    "policy_version": "2026-12-05.1",
    "hold_id": None,
}


class PaymentMandateContents(Mandate):
    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_extra={"examples": [_PM_CONTENTS_EX]}
    )
    payment_mandate_id: str
    purchase_id: str
    intent_mandate_id: str
    intent_hash: str
    cart_mandate_hash: str
    checkout_id: str
    merchant_id: str
    amount: Money = Field(description="Flitt charge (= cash part), never the financing cost")
    nonce: str = Field(min_length=8)
    issued_at: UtcDatetime
    expires_at: UtcDatetime
    approval_id: str | None = None
    policy_version: str
    # D12: set = capture this amount from the user's pre-authorised hold (server to server);
    # None = D5 redirect checkout (the user pays on the hosted page).
    hold_id: str | None = None

    @model_validator(mode="after")
    def _expiry(self) -> PaymentMandateContents:
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")
        if self.amount.amount_minor <= 0:
            raise ValueError("amount must be positive")
        return self


class PaymentMandate(Mandate):
    """Control-signed, single-use. Payments accepts nothing else."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {"contents": _PM_CONTENTS_EX, "control_signature": SIG, "key_id": "control-k1"}
            ]
        },
    )
    contents: PaymentMandateContents
    control_signature: str | None = None
    key_id: str | None = None


SignedPaymentMandate = PaymentMandate


def sign_payment_mandate(
    contents: PaymentMandateContents, private_key: str, key_id: str
) -> PaymentMandate:
    return PaymentMandate(
        contents=contents, control_signature=sign(private_key, contents), key_id=key_id
    )


def verify_payment_mandate(pm: PaymentMandate, public_key: str) -> bool:
    return pm.control_signature is not None and verify(
        public_key, pm.contents, pm.control_signature
    )


# ------------------------------------------------------------ hold mandate (D12)


class HoldReleaseReason(StrEnum):
    REVOKED = "revoked"
    EXPIRED = "expired"
    FULFILLED = "fulfilled"


_HM_CONTENTS_EX = {
    "hold_mandate_id": "hm-1",
    "hold_id": "hold-1",
    "intent_mandate_id": "int-1",
    "intent_hash": HASH,
    "user_id": "demo-user",
    "payee": "gadamkhdeli-platform",
    "amount": MONEY_EX,
    "nonce": "n-hold-0001",
    "issued_at": T0,
    "expires_at": T1,
    "policy_version": "2026-12-05.1",
}


class HoldMandateContents(Mandate):
    """What control signs to open a pre-authorisation hold for a signed intent (D12).

    amount = the intent budget; payee = the platform merchant account (the shop is paid by the
    platform after capture). expires_at <= intent_expiry and <= the provider's hold lifetime."""

    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_extra={"examples": [_HM_CONTENTS_EX]}
    )
    hold_mandate_id: str
    hold_id: str
    intent_mandate_id: str
    intent_hash: str
    user_id: str
    payee: str
    amount: Money
    nonce: str = Field(min_length=8)
    issued_at: UtcDatetime
    expires_at: UtcDatetime
    policy_version: str

    @model_validator(mode="after")
    def _check(self) -> HoldMandateContents:
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")
        if self.amount.amount_minor <= 0:
            raise ValueError("hold amount must be positive")
        return self


class HoldMandate(Mandate):
    """Control-signed. Payments opens a hold only for one of these."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {"contents": _HM_CONTENTS_EX, "control_signature": SIG, "key_id": "control-k1"}
            ]
        },
    )
    contents: HoldMandateContents
    control_signature: str | None = None
    key_id: str | None = None


def sign_hold_mandate(contents: HoldMandateContents, private_key: str, key_id: str) -> HoldMandate:
    return HoldMandate(
        contents=contents, control_signature=sign(private_key, contents), key_id=key_id
    )


def verify_hold_mandate(hm: HoldMandate, public_key: str) -> bool:
    return hm.control_signature is not None and verify(
        public_key, hm.contents, hm.control_signature
    )


_HR_CONTENTS_EX = {
    "release_id": "hr-1",
    "hold_id": "hold-1",
    "hold_mandate_id": "hm-1",
    "intent_mandate_id": "int-1",
    "reason": "revoked",
    "nonce": "n-release-01",
    "issued_at": T0,
    "expires_at": T1,
}


class HoldReleaseContents(Mandate):
    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_extra={"examples": [_HR_CONTENTS_EX]}
    )
    release_id: str
    hold_id: str
    hold_mandate_id: str
    intent_mandate_id: str
    reason: HoldReleaseReason
    nonce: str = Field(min_length=8)
    issued_at: UtcDatetime
    expires_at: UtcDatetime

    @model_validator(mode="after")
    def _check(self) -> HoldReleaseContents:
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")
        return self


class HoldRelease(Mandate):
    """Control-signed instruction to release (cancel) a hold. Idempotent at payments."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {"contents": _HR_CONTENTS_EX, "control_signature": SIG, "key_id": "control-k1"}
            ]
        },
    )
    contents: HoldReleaseContents
    control_signature: str | None = None
    key_id: str | None = None


def sign_hold_release(contents: HoldReleaseContents, private_key: str, key_id: str) -> HoldRelease:
    return HoldRelease(
        contents=contents, control_signature=sign(private_key, contents), key_id=key_id
    )


def verify_hold_release(hr: HoldRelease, public_key: str) -> bool:
    return hr.control_signature is not None and verify(
        public_key, hr.contents, hr.control_signature
    )


# -------------------------------------------------------------- refund mandate

_RM_CONTENTS_EX = {
    "refund_id": "rf-0001",
    "reverse_id": "rf-0001",
    "payment_id": "pay-1",
    "order_id": "ord-1",
    "purchase_id": "pur-1",
    "amount": MONEY_EX,
    "reason": "damaged",
    "approval_id": None,
    "nonce": "n-rf-0001",
    "issued_at": T0,
    "expires_at": T1,
}


class RefundMandateContents(Mandate):
    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_extra={"examples": [_RM_CONTENTS_EX]}
    )
    refund_id: str
    reverse_id: str
    payment_id: str
    order_id: str
    purchase_id: str
    amount: Money
    reason: RefundReason
    approval_id: str | None = None
    nonce: str = Field(min_length=8)
    issued_at: UtcDatetime
    expires_at: UtcDatetime

    @model_validator(mode="after")
    def _check(self) -> RefundMandateContents:
        if self.reverse_id != self.refund_id:
            raise ValueError("reverse_id must equal refund_id")
        if self.amount.amount_minor <= 0:
            raise ValueError("refund amount must be positive")
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")
        return self


class RefundMandate(Mandate):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {"contents": _RM_CONTENTS_EX, "control_signature": SIG, "key_id": "control-k1"}
            ]
        },
    )
    contents: RefundMandateContents
    control_signature: str | None = None
    key_id: str | None = None


SignedRefundMandate = RefundMandate


def sign_refund_mandate(
    contents: RefundMandateContents, private_key: str, key_id: str
) -> RefundMandate:
    return RefundMandate(
        contents=contents, control_signature=sign(private_key, contents), key_id=key_id
    )


def verify_refund_mandate(rm: RefundMandate, public_key: str) -> bool:
    return rm.control_signature is not None and verify(
        public_key, rm.contents, rm.control_signature
    )


# --------------------------------------------------------------- payment receipt

_RC_CONTENTS_EX = {
    "receipt_id": "rc-1",
    "payment_id": "pay-1",
    "payment_mandate_id": "pm-1",
    "checkout_id": "co-1",
    "cart_mandate_hash": "a" * 64,
    "amount": MONEY_EX,
    "paid_at": T0,
}


class PaymentReceiptContents(Mandate):
    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_extra={"examples": [_RC_CONTENTS_EX]}
    )
    receipt_id: str
    payment_id: str
    payment_mandate_id: str
    checkout_id: str
    # Binds the receipt to the exact merchant-signed cart that was paid for, so a
    # receipt cannot complete a cart that was updated after payment (same total).
    cart_mandate_hash: str = Field(min_length=64, max_length=64)
    amount: Money
    paid_at: UtcDatetime


class PaymentReceipt(Mandate):
    """Control-signed proof of a confirmed payment, handed to the merchant at completion."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {"contents": _RC_CONTENTS_EX, "control_signature": SIG, "key_id": "control-k1"}
            ]
        },
    )
    contents: PaymentReceiptContents
    control_signature: str | None = None
    key_id: str | None = None


def sign_receipt(contents: PaymentReceiptContents, private_key: str, key_id: str) -> PaymentReceipt:
    return PaymentReceipt(
        contents=contents, control_signature=sign(private_key, contents), key_id=key_id
    )


def verify_receipt(rc: PaymentReceipt, public_key: str) -> bool:
    return rc.control_signature is not None and verify(
        public_key, rc.contents, rc.control_signature
    )


# --------------------------------------------------------------------- approval


class ApprovalSubjectType(StrEnum):
    PURCHASE = "purchase"
    REFUND = "refund"
    MERCHANT = "merchant"


class ApprovalDecisionValue(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


class ApprovalSigningPayload(Mandate):
    """Exactly what the user's key signs for an approval."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "approval_id": "apr-1",
                    "subject_type": "purchase",
                    "subject_hash": HASH,
                    "decision": "approved",
                    "decided_at": T0,
                }
            ]
        },
    )
    approval_id: str
    subject_type: ApprovalSubjectType
    subject_hash: str = Field(description="cart_mandate_hash for purchases")
    decision: ApprovalDecisionValue
    decided_at: UtcDatetime


class ApprovalDecision(Contract):
    """Request body for POST /v1/approvals/{id}/decision."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {"decision": "approved", "decided_at": T0, "signature": SIG, "key_id": "k-1"}
            ]
        },
    )
    decision: ApprovalDecisionValue
    decided_at: UtcDatetime
    signature: str
    key_id: str


class Approval(Mandate):
    """User-signed record bound to the exact subject hash (a changed cart invalidates it)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "approval_id": "apr-1",
                    "subject_type": "purchase",
                    "subject_hash": HASH,
                    "decision": "approved",
                    "reasons": ["R-APP-1"],
                    "decided_at": T0,
                    "user_id": "demo-user",
                    "user_signature": {"signature": SIG, "key_id": "k-1"},
                }
            ]
        },
    )
    approval_id: str
    subject_type: ApprovalSubjectType
    subject_hash: str
    decision: ApprovalDecisionValue
    reasons: list[str] = Field(default_factory=list)
    decided_at: UtcDatetime
    user_id: str
    user_signature: UserSignature

    def signing_payload(self) -> ApprovalSigningPayload:
        return ApprovalSigningPayload(
            approval_id=self.approval_id,
            subject_type=self.subject_type,
            subject_hash=self.subject_hash,
            decision=self.decision,
            decided_at=self.decided_at,
        )


def verify_approval(approval: Approval, public_key: str) -> bool:
    return verify(public_key, approval.signing_payload(), approval.user_signature.signature)
