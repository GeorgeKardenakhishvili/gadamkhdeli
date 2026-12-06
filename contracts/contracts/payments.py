"""Payment, refund and payment-event contracts (payments <-> control, provider interface)."""

# pyright: reportArgumentType=false

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import ConfigDict, Field

from contracts.ap2 import SIG, T0, T1, RefundReason
from contracts.common import MONEY_EX, Contract, Money, UtcDatetime, example_of

_M0 = {"amount_minor": 0, "currency": "GEL"}


class FlittOrderStatus(StrEnum):
    """Flitt ``order_status`` values."""

    CREATED = "created"
    PROCESSING = "processing"
    APPROVED = "approved"
    DECLINED = "declined"
    EXPIRED = "expired"
    REVERSED = "reversed"


class PaymentStatus(StrEnum):
    """Our payment state machine: Flitt statuses plus partially_reversed."""

    CREATED = "created"
    PROCESSING = "processing"
    APPROVED = "approved"
    DECLINED = "declined"
    EXPIRED = "expired"
    PARTIALLY_REVERSED = "partially_reversed"
    REVERSED = "reversed"

    @property
    def is_final(self) -> bool:
        return self in {
            PaymentStatus.DECLINED,
            PaymentStatus.EXPIRED,
            PaymentStatus.REVERSED,
        }


class PaymentProviderName(StrEnum):
    FLITT = "flitt"
    MOCK = "mock"


class RefundStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DECLINED = "declined"
    FAILED = "failed"


class Payment(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "payment_id": "pay-1",
                    "payment_mandate_id": "pm-1",
                    "purchase_id": "pur-1",
                    "provider": "flitt",
                    "provider_order_id": "gdk-pm-1",
                    "checkout_url": "https://pay.flitt.com/checkout?token=abc",
                    "status": "created",
                    "amount": MONEY_EX,
                    "refunded": _M0,
                    "created_at": T0,
                    "updated_at": T0,
                    "expires_at": T1,
                    "hold_id": None,
                }
            ]
        },
    )
    payment_id: str
    payment_mandate_id: str
    purchase_id: str
    provider: PaymentProviderName
    provider_order_id: str
    checkout_url: str | None = None
    status: PaymentStatus
    amount: Money
    refunded: Money = Money(amount_minor=0)
    created_at: UtcDatetime
    updated_at: UtcDatetime
    expires_at: UtcDatetime
    # D12: the payment was captured from this pre-authorisation hold (no hosted page).
    hold_id: str | None = None


class HoldStatus(StrEnum):
    """Pre-authorisation hold lifecycle (D12).

    created/processing: waiting for the user on the hosted page; authorized: funds held
    (confirmed via provider status); captured: one capture done, the rest released;
    released: cancelled without capture; declined/expired: never held; unavailable: the
    provider does not support holds (or could not be reached), so D5 redirect applies.
    """

    CREATED = "created"
    PROCESSING = "processing"
    AUTHORIZED = "authorized"
    CAPTURED = "captured"
    RELEASED = "released"
    DECLINED = "declined"
    EXPIRED = "expired"
    UNAVAILABLE = "unavailable"

    @property
    def is_final(self) -> bool:
        return self not in {HoldStatus.CREATED, HoldStatus.PROCESSING, HoldStatus.AUTHORIZED}


class Hold(Contract):
    """A pre-authorisation hold. Contains checkout_url: never show to the agent."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "hold_id": "hold-1",
                    "hold_mandate_id": "hm-1",
                    "intent_mandate_id": "int-1",
                    "provider": "mock",
                    "provider_order_id": "gdk-hold-1",
                    "checkout_url": "http://localhost:8500/v1/mock/checkout/hold-1",
                    "status": "authorized",
                    "amount": MONEY_EX,
                    "captured": _M0,
                    "released": _M0,
                    "capture_payment_id": None,
                    "error": None,
                    "created_at": T0,
                    "updated_at": T0,
                    "expires_at": T1,
                }
            ]
        },
    )
    hold_id: str
    hold_mandate_id: str
    intent_mandate_id: str
    provider: PaymentProviderName | None = None
    provider_order_id: str | None = None
    checkout_url: str | None = None
    status: HoldStatus
    amount: Money
    captured: Money = Money(amount_minor=0)
    released: Money = Money(amount_minor=0)
    capture_payment_id: str | None = None
    error: str | None = None
    created_at: UtcDatetime
    updated_at: UtcDatetime
    expires_at: UtcDatetime

    @property
    def remaining_minor(self) -> int:
        """What may still be captured: nothing unless the hold is authorised and uncaptured."""
        if self.status is not HoldStatus.AUTHORIZED or self.capture_payment_id:
            return 0
        return self.amount.amount_minor - self.captured.amount_minor


class Refund(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "refund_id": "rf-0001",
                    "reverse_id": "rf-0001",
                    "payment_id": "pay-1",
                    "order_id": "ord-1",
                    "amount": MONEY_EX,
                    "reason": "damaged",
                    "status": "approved",
                    "created_at": T0,
                }
            ]
        },
    )
    refund_id: str
    reverse_id: str
    payment_id: str
    order_id: str
    amount: Money
    reason: RefundReason
    status: RefundStatus
    created_at: UtcDatetime


class PaymentEventType(StrEnum):
    PAID = "paid"
    DECLINED = "declined"
    EXPIRED = "expired"
    REFUNDED = "refunded"
    PARTIALLY_REFUNDED = "partially_refunded"
    REFUND_FAILED = "refund_failed"


class PaymentEvent(Contract):
    """Emitted by payments to control (signed with the payments key)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "event_id": "ev-1",
                    "type": "paid",
                    "payment_id": "pay-1",
                    "payment_mandate_id": "pm-1",
                    "purchase_id": "pur-1",
                    "provider_order_id": "gdk-pm-1",
                    "status": "approved",
                    "amount": MONEY_EX,
                    "refunded_total": _M0,
                    "refund_id": None,
                    "response_code": None,
                    "occurred_at": T0,
                }
            ]
        },
    )
    event_id: str
    type: PaymentEventType
    payment_id: str
    payment_mandate_id: str
    purchase_id: str
    provider_order_id: str
    status: PaymentStatus
    amount: Money
    refunded_total: Money = Money(amount_minor=0)
    refund_id: str | None = None
    response_code: str | None = None
    occurred_at: UtcDatetime


class SignedPaymentEvent(Contract):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "event": example_of(PaymentEvent),
                    "signature": SIG,
                    "key_id": "payments-k1",
                }
            ]
        },
    )
    event: PaymentEvent
    signature: str
    key_id: str


# ---- provider interface (payments internal, kept here so adapters share one shape)


class ProviderOrder(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "order_id": "gdk-pm-1",
                    "checkout_url": "https://pay.flitt.com/checkout?token=abc",
                    "provider_payment_id": None,
                }
            ]
        },
    )
    order_id: str
    checkout_url: str
    provider_payment_id: str | None = None


class ProviderStatus(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "order_id": "gdk-pm-1",
                    "status": "approved",
                    "amount": MONEY_EX,
                    "reversal_amount": _M0,
                    "capture_amount": _M0,
                    "response_code": None,
                    "raw": {},
                }
            ]
        },
    )
    order_id: str
    status: FlittOrderStatus
    amount: Money
    reversal_amount: Money = Money(amount_minor=0)
    # Pre-authorisation orders only: the captured amount (0 = not captured yet).
    capture_amount: Money = Money(amount_minor=0)
    response_code: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict, description="Redacted provider payload")


class ProviderReverse(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "order_id": "gdk-pm-1",
                    "reverse_id": "rf-0001",
                    "status": "approved",
                    "amount": MONEY_EX,
                }
            ]
        },
    )
    order_id: str
    reverse_id: str
    status: RefundStatus
    amount: Money
