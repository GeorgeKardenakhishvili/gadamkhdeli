from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from contracts.ap2 import (
    ApprovalSigningPayload,
    CartContents,
    IntentDraft,
    IntentMandate,
    PaymentMandate,
    PaymentMandateContents,
    PaymentReceiptContents,
    RefundMandateContents,
    UserSignature,
    cart_mandate_hash,
    intent_hash,
    sign_cart,
    sign_payment_mandate,
    sign_receipt,
    sign_refund_mandate,
    verify_approval,
    verify_cart,
    verify_intent_signature,
    verify_payment_mandate,
    verify_receipt,
    verify_refund_mandate,
)
from contracts.common import example_of
from contracts.crypto import generate_keypair, sign
from contracts.ucp import (
    CheckoutSession,
    CheckoutStatus,
    UcpMeta,
    UcpProfile,
)

NOW = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)


def _cart_contents() -> CartContents:
    return CartContents.model_validate(example_of(CartContents))


def _pm_contents(**kw: object) -> PaymentMandateContents:
    d = {**example_of(PaymentMandateContents), **kw}
    return PaymentMandateContents.model_validate(d)


def test_cart_sign_verify_roundtrip_and_tamper() -> None:
    kp = generate_keypair()
    cart = sign_cart(_cart_contents(), kp.private_key, kp.key_id)
    assert verify_cart(cart, kp.public_key)
    assert not verify_cart(cart, generate_keypair().public_key)
    again = type(cart).model_validate_json(cart.model_dump_json())
    assert verify_cart(again, kp.public_key)
    assert cart_mandate_hash(again) == cart_mandate_hash(cart) == cart.content_hash()
    forged_contents = cart.contents.model_copy(update={"merchant_id": "shop-9"})
    forged = cart.model_copy(update={"contents": forged_contents})
    assert not verify_cart(forged, kp.public_key)
    assert cart_mandate_hash(forged) != cart_mandate_hash(cart)


def test_payment_mandate_sign_verify_and_frozen() -> None:
    kp = generate_keypair()
    pm = sign_payment_mandate(_pm_contents(), kp.private_key, kp.key_id)
    assert verify_payment_mandate(pm, kp.public_key)
    assert verify_payment_mandate(
        PaymentMandate.model_validate_json(pm.model_dump_json()), kp.public_key
    )
    tampered = pm.model_copy(
        update={"contents": pm.contents.model_copy(update={"amount": {"amount_minor": 1}})}
    )
    assert not verify_payment_mandate(tampered, kp.public_key)
    with pytest.raises(ValidationError):
        pm.key_id = "x"  # type: ignore[misc]


def test_mandates_forbid_extra_fields() -> None:
    d = {**example_of(PaymentMandateContents), "surprise": 1}
    with pytest.raises(ValidationError):
        PaymentMandateContents.model_validate(d)


def test_payment_mandate_invalid_values() -> None:
    with pytest.raises(ValidationError):
        _pm_contents(amount={"amount_minor": -5, "currency": "GEL"})
    with pytest.raises(ValidationError):
        _pm_contents(amount={"amount_minor": 0, "currency": "GEL"})
    with pytest.raises(ValidationError):
        _pm_contents(expires_at="2026-12-05T09:00:00Z")
    with pytest.raises(ValidationError):
        _pm_contents(issued_at="2026-12-05T10:00:00")  # naive datetime
    with pytest.raises(ValidationError):
        _pm_contents(amount={"amount_minor": 100, "currency": "USD"})


def test_datetimes_normalised_to_utc() -> None:
    c = _pm_contents(issued_at="2026-12-05T14:00:00+04:00")
    assert c.issued_at == datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
    assert c.issued_at.utcoffset() == timedelta(0)


def test_refund_and_receipt_roundtrip() -> None:
    kp = generate_keypair()
    rm = sign_refund_mandate(
        RefundMandateContents.model_validate(example_of(RefundMandateContents)),
        kp.private_key,
        kp.key_id,
    )
    assert verify_refund_mandate(rm, kp.public_key)
    rc = sign_receipt(
        PaymentReceiptContents.model_validate(example_of(PaymentReceiptContents)),
        kp.private_key,
        kp.key_id,
    )
    assert verify_receipt(rc, kp.public_key)
    assert not verify_receipt(rc, generate_keypair().public_key)


def test_refund_reverse_id_must_equal_refund_id() -> None:
    d = {**example_of(RefundMandateContents), "reverse_id": "other-id"}
    with pytest.raises(ValidationError):
        RefundMandateContents.model_validate(d)


def test_cart_total_must_match_items() -> None:
    d = example_of(CartContents)
    d["payment_request"] = {**d["payment_request"], "total": {"amount_minor": 1, "currency": "GEL"}}  # type: ignore[index]
    with pytest.raises(ValidationError):
        CartContents.model_validate(d)


def _draft(**kw: object) -> dict[str, object]:
    return {**example_of(IntentDraft), **kw}


def test_intent_rules() -> None:
    with pytest.raises(ValidationError):
        IntentDraft.model_validate(_draft(mode="watch"))  # no watch spec
    with pytest.raises(ValidationError):
        IntentDraft.model_validate(_draft(max_installment_months=-1))
    with pytest.raises(ValidationError):
        IntentDraft.model_validate(_draft(allow_installments=False, max_installment_months=6))
    with pytest.raises(ValidationError):
        IntentDraft.model_validate(_draft(budget_max={"amount_minor": 0, "currency": "GEL"}))
    with pytest.raises(ValidationError):
        IntentDraft.model_validate(_draft(intent_expiry="tomorrow"))
    ok = IntentDraft.model_validate(
        _draft(mode="watch", watch={"check_interval_s": 60, "watch_until": "2026-12-12T10:00:00Z"})
    )
    assert ok.watch is not None


def test_intent_user_signature_and_hash() -> None:
    kp = generate_keypair()
    unsigned = IntentMandate.model_validate({**example_of(IntentMandate), "user_signature": None})
    sig = sign(kp.private_key, unsigned.signing_payload())
    signed = unsigned.model_copy(
        update={"user_signature": UserSignature(signature=sig, key_id=kp.key_id)}
    )
    assert verify_intent_signature(signed, kp.public_key)
    assert not verify_intent_signature(unsigned, kp.public_key)
    assert intent_hash(signed) == signed.content_hash() != intent_hash(unsigned)
    assert not signed.is_expired(NOW)
    assert signed.is_expired(NOW + timedelta(days=2))


def test_approval_signature() -> None:
    from contracts.ap2 import Approval

    kp = generate_keypair()
    payload = ApprovalSigningPayload.model_validate(example_of(ApprovalSigningPayload))
    ap = Approval(
        **payload.model_dump(),
        user_id="u",
        reasons=["R-APP-1"],
        user_signature=UserSignature(signature=sign(kp.private_key, payload), key_id=kp.key_id),
    )
    assert verify_approval(ap, kp.public_key)
    changed = ap.model_copy(update={"subject_hash": "b" * 64})
    assert not verify_approval(changed, kp.public_key)


def test_checkout_statuses_and_session() -> None:
    assert {s.value for s in CheckoutStatus} == {
        "incomplete", "complete_in_progress", "completed", "canceled",
    }  # fmt: skip
    s = CheckoutSession.model_validate(example_of(CheckoutSession))
    assert s.cart_mandate is not None


def test_ucp_meta_aliases() -> None:
    m = UcpMeta.model_validate({"ucp-agent": "a", "idempotency-key": "k"})
    assert m.model_dump(by_alias=True) == {"ucp-agent": "a", "idempotency-key": "k"}


def test_ucp_profile_roundtrip() -> None:
    p = UcpProfile.model_validate(example_of(UcpProfile))
    assert UcpProfile.model_validate_json(p.model_dump_json()) == p
