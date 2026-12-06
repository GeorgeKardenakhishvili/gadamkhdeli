import pytest
from pydantic import ValidationError

from contracts.audit import (
    GENESIS_HASH,
    AuditEvent,
    AuditEventIn,
    compute_event_hash,
    event_body,
    verify_chain,
)
from contracts.common import example_of
from contracts.firewall import ContentVerdict, RuleHit
from contracts.payments import (
    FlittOrderStatus,
    Payment,
    PaymentEvent,
    PaymentStatus,
)
from contracts.policy import (
    Purchase,
    PurchaseAgentView,
    PurchaseDecision,
    PurchaseOutcome,
    RefundRequest,
)


def _chain(n: int) -> list[AuditEvent]:
    out: list[AuditEvent] = []
    prev = GENESIS_HASH
    for i in range(1, n + 1):
        body = {
            "seq": i, "ts": "2026-12-05T10:00:00Z", "actor": "control",
            "type": "policy_decision", "trace_id": "t", "payload": {"n": i},
        }  # fmt: skip
        h = compute_event_hash(prev, body)
        out.append(AuditEvent.model_validate({**body, "prev_hash": prev, "hash": h}))
        prev = h
    return out


def test_audit_chain_verifies_and_detects_tamper() -> None:
    events = _chain(5)
    assert verify_chain(events).ok
    bad = [*events[:2], events[2].model_copy(update={"payload": {"n": 99}}), *events[3:]]
    res = verify_chain(bad)
    assert (res.ok, res.first_bad_seq) == (False, 3)
    assert verify_chain(events[:1] + events[2:]).first_bad_seq == 3  # gap
    assert verify_chain([]).ok


def test_audit_hash_formula() -> None:
    from contracts.crypto import canonical_json, sha256_hex

    ev = _chain(1)[0]
    assert ev.hash == sha256_hex(GENESIS_HASH.encode() + canonical_json(event_body(ev)))


def test_audit_payload_rejects_floats_when_hashed() -> None:
    with pytest.raises(TypeError):
        compute_event_hash(GENESIS_HASH, {
            "seq": 1, "ts": "x", "actor": "a", "type": "other", "trace_id": None,
            "payload": {"c": 0.5},
        })  # fmt: skip
    AuditEventIn.model_validate(example_of(AuditEventIn))


def test_payment_enums_match_flitt() -> None:
    assert {s.value for s in FlittOrderStatus} == {
        "created", "processing", "approved", "declined", "expired", "reversed",
    }  # fmt: skip
    assert {s.value for s in FlittOrderStatus} <= {s.value for s in PaymentStatus}
    assert PaymentStatus.PARTIALLY_REVERSED.value == "partially_reversed"
    assert PaymentStatus.DECLINED.is_final
    assert not PaymentStatus.APPROVED.is_final


def test_payment_money_is_int_minor() -> None:
    p = Payment.model_validate(example_of(Payment))
    assert isinstance(p.amount.amount_minor, int)
    d = example_of(Payment)
    d["amount"] = {"amount_minor": 10.5, "currency": "GEL"}
    with pytest.raises(ValidationError):
        Payment.model_validate(d)
    PaymentEvent.model_validate(example_of(PaymentEvent))


def test_agent_view_has_no_checkout_url_or_payment_ids() -> None:
    fields = set(PurchaseAgentView.model_fields)
    assert not fields & {"checkout_url", "payment_id", "payment_mandate_id", "cart_mandate"}
    purchase = Purchase.model_validate(example_of(Purchase))
    assert purchase.checkout_url
    view = purchase.agent_view()
    assert "checkout_url" not in view.model_dump_json()
    assert "pay.flitt.com" not in view.model_dump_json()


def test_purchase_decision_and_refund_request() -> None:
    d = PurchaseDecision.model_validate(example_of(PurchaseDecision))
    assert d.outcome is PurchaseOutcome.APPROVAL_REQUIRED
    assert isinstance(d.reasons[0], RuleHit)
    bad = example_of(RefundRequest)
    bad["reason"] = "because"
    with pytest.raises(ValidationError):
        RefundRequest.model_validate(bad)


def test_content_verdict_confidence_range() -> None:
    d = example_of(ContentVerdict)
    d["confidence"] = 1.5
    with pytest.raises(ValidationError):
        ContentVerdict.model_validate(d)
