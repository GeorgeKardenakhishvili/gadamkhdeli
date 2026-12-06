"""D12: the agent's Georgian text says how control pays; it never sees hold identifiers."""

from __future__ import annotations

import pytest

from agent_svc.tools import PAID_FROM_HOLD_KA, WAITING_FOR_HOLD_KA, decision_text_ka
from contracts.policy import PaymentMode, PurchaseDecision, PurchaseOutcome


@pytest.mark.parametrize(
    ("mode", "needle"),
    [
        (PaymentMode.HOLD_CAPTURE, PAID_FROM_HOLD_KA),
        (PaymentMode.HOLD_WAIT, WAITING_FOR_HOLD_KA),
        (PaymentMode.REDIRECT, "გადახდა შეგიძლიათ დაფაში"),
        (None, "გადახდა შეგიძლიათ დაფაში"),
    ],
)
def test_authorized_text_follows_payment_mode(mode: PaymentMode | None, needle: str) -> None:
    d = PurchaseDecision(purchase_id="p-1", outcome=PurchaseOutcome.AUTHORIZED, payment_mode=mode)
    assert needle in decision_text_ka(d)


def test_other_outcomes_ignore_payment_mode() -> None:
    d = PurchaseDecision(
        purchase_id="p-1", outcome=PurchaseOutcome.DENIED, payment_mode=PaymentMode.HOLD_CAPTURE
    )
    assert PAID_FROM_HOLD_KA not in decision_text_ka(d)
