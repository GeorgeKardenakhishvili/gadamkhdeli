"""D12: hold mandate, hold release, capture-mode payment mandate and the Hold record."""

import pytest
from pydantic import ValidationError

from contracts.ap2 import (
    HoldMandateContents,
    HoldReleaseContents,
    HoldReleaseReason,
    PaymentMandateContents,
    sign_hold_mandate,
    sign_hold_release,
    sign_payment_mandate,
    verify_hold_mandate,
    verify_hold_release,
    verify_payment_mandate,
)
from contracts.common import Money, example_of
from contracts.crypto import generate_keypair
from contracts.payments import Hold, HoldStatus, Payment
from contracts.policy import PaymentMode, Purchase, PurchaseDecision, PurchaseOutcome


def _hm(**over: object) -> HoldMandateContents:
    base = dict(example_of(HoldMandateContents))
    base.update(over)
    return HoldMandateContents.model_validate(base)


def test_hold_mandate_sign_verify_and_tamper() -> None:
    kp, other = generate_keypair(), generate_keypair()
    hm = sign_hold_mandate(_hm(), kp.private_key, kp.key_id)
    assert verify_hold_mandate(hm, kp.public_key)
    assert not verify_hold_mandate(hm, other.public_key)
    bigger = hm.model_copy(
        update={"contents": hm.contents.model_copy(update={"amount": Money.of(9_999_999)})}
    )
    assert not verify_hold_mandate(bigger, kp.public_key)
    assert not verify_hold_mandate(hm.model_copy(update={"control_signature": None}), kp.public_key)


@pytest.mark.parametrize(
    "over",
    [
        {"amount": {"amount_minor": 0, "currency": "GEL"}},
        {"expires_at": "2026-12-05T10:00:00Z"},  # == issued_at
        {"nonce": "short"},
    ],
)
def test_hold_mandate_rejects_bad_values(over: dict) -> None:
    with pytest.raises(ValidationError):
        _hm(**over)


def test_hold_release_sign_verify_and_reason_binding() -> None:
    kp = generate_keypair()
    c = HoldReleaseContents.model_validate(example_of(HoldReleaseContents))
    hr = sign_hold_release(c, kp.private_key, kp.key_id)
    assert verify_hold_release(hr, kp.public_key)
    other_hold = hr.model_copy(update={"contents": c.model_copy(update={"hold_id": "hold-2"})})
    assert not verify_hold_release(other_hold, kp.public_key)
    assert {r.value for r in HoldReleaseReason} == {"revoked", "expired", "fulfilled"}


def test_payment_mandate_capture_mode_is_signed() -> None:
    kp = generate_keypair()
    redirect = PaymentMandateContents.model_validate(example_of(PaymentMandateContents))
    assert redirect.hold_id is None
    capture = redirect.model_copy(update={"hold_id": "hold-1"})
    pm = sign_payment_mandate(capture, kp.private_key, kp.key_id)
    assert verify_payment_mandate(pm, kp.public_key)
    # turning a capture mandate into a redirect one (or pointing it at another hold) breaks it
    for hid in (None, "hold-2"):
        forged = pm.model_copy(update={"contents": capture.model_copy(update={"hold_id": hid})})
        assert not verify_payment_mandate(forged, kp.public_key)


def _hold(**over: object) -> Hold:
    base = dict(example_of(Hold))
    base.update(over)
    return Hold.model_validate(base)


def test_hold_remaining_only_when_authorized_and_uncaptured() -> None:
    assert _hold().remaining_minor == 250000
    assert _hold(captured={"amount_minor": 1000, "currency": "GEL"}).remaining_minor == 249000
    assert _hold(capture_payment_id="pay-1").remaining_minor == 0
    for st in (
        "created",
        "processing",
        "captured",
        "released",
        "declined",
        "expired",
        "unavailable",
    ):
        assert _hold(status=st).remaining_minor == 0, st


def test_hold_status_finality() -> None:
    live = {s for s in HoldStatus if not s.is_final}
    assert live == {HoldStatus.CREATED, HoldStatus.PROCESSING, HoldStatus.AUTHORIZED}


def test_payment_mode_on_purchase_agent_view_has_no_hold_id() -> None:
    p = Purchase.model_validate(example_of(Purchase)).model_copy(
        update={"payment_mode": PaymentMode.HOLD_CAPTURE, "hold_id": "hold-1"}
    )
    view = p.agent_view().model_dump(mode="json")
    assert view["payment_mode"] == "hold_capture"
    assert "hold_id" not in view
    assert "checkout_url" not in view
    assert "payment_id" not in view
    assert (
        PurchaseDecision(purchase_id="p", outcome=PurchaseOutcome.AUTHORIZED).payment_mode is None
    )
    assert Payment.model_validate(example_of(Payment)).hold_id is None
