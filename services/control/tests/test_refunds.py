"""CTL6: refund requests (R-REF-1/3), no approval gate, capped, re-verified, signed.

Damage refunds (D11: R-REF-AUTO, R-REF-STORE) are in test_damage_refunds.py; a damaged refund
without evidence is refused at the contract edge. Over HTTP only ``reason=damaged`` with
damage evidence is accepted; ``merchant_failure`` is control-internal, so the R-REF-1/3 cap and
race tests here call ``ControlService.request_refund`` in-process (``world.refund_internal``)."""

from __future__ import annotations

from typing import Any

from contracts.ap2 import RefundMandate, verify_refund_mandate
from contracts.payments import PaymentEventType

SVC = {"x-service-token": "test-postpurchase-token"}  # refunds: postpurchase only


def _completed(world: Any, price: int = 200_000) -> tuple[str, str]:
    world.add_product(price=price)
    d = world.purchase(world.create_intent(), world.make_cart())
    world.payment_event(d["purchase_id"])
    full = world.full(d["purchase_id"])
    assert full["status"] == "completed"
    return d["purchase_id"], full["order_id"]


def _refund(world: Any, order_id: str, amount: int, reason: str, **kw: Any) -> Any:
    body = {
        "order_id": order_id,
        "amount": {"amount_minor": amount, "currency": "GEL"},
        "reason": reason,
        **kw,
    }
    return world.refund_internal(body)


def test_full_refund_signed_and_executed(world: Any) -> None:
    pid, order = _completed(world)
    r = _refund(world, order, 200_000, "merchant_failure", evidence_ref="claim:c1")
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["outcome"] == "approved"
    assert [h["rule_id"] for h in d["reasons"]] == ["R-REF-3"]
    [raw] = world.refund_mandates
    rm = RefundMandate.model_validate(raw)
    jwk = world.client.get("/.well-known/jwks.json").json()["keys"][0]
    assert verify_refund_mandate(rm, jwk["x"])
    assert rm.contents.refund_id == d["refund_id"] == rm.contents.reverse_id
    pay = world.payments[world.full(pid)["payment_id"]]
    assert order  # merchant order id is how callers address the refund...
    assert rm.contents.order_id == pay["provider_order_id"]  # ...payments binds the provider's
    assert rm.contents.purchase_id == pid
    assert rm.contents.payment_id == world.full(pid)["payment_id"]
    full = world.full(pid)
    assert full["status"] == "refunded"
    assert full["refunded"]["amount_minor"] == 200_000
    types = world.audit_types()
    assert {"refund_requested", "refund_decided", "refund_executed"} <= set(types)


def test_refund_over_captured_denied(world: Any) -> None:
    _, order = _completed(world)
    d = _refund(world, order, 200_001, "merchant_failure").json()
    assert d["outcome"] == "denied"
    assert [h["rule_id"] for h in d["reasons"]] == ["R-REF-1"]
    assert world.refund_mandates == []


def test_cumulative_cap_across_partial_refunds(world: Any) -> None:
    pid, order = _completed(world)
    world.add_product(price=150_000)
    a = _refund(world, order, 50_000, "merchant_failure").json()
    assert a["outcome"] == "approved"
    assert world.full(pid)["status"] == "partially_refunded"
    b = _refund(world, order, 150_001, "merchant_failure").json()
    assert b["outcome"] == "denied"
    c = _refund(world, order, 150_000, "merchant_failure").json()
    assert c["outcome"] == "approved"
    full = world.full(pid)
    assert full["status"] == "refunded"
    assert full["refunded"]["amount_minor"] == 200_000


def test_price_drop_reason_no_longer_exists(world: Any) -> None:
    """Price protection was removed (D9): control rejects the reason at the contract edge."""
    _, order = _completed(world)
    r = _refund(world, order, 1_000, "price_drop")
    assert r.status_code == 422
    assert world.refund_mandates == []


def test_idempotency_key_returns_same_decision(world: Any) -> None:
    _, order = _completed(world)
    a = _refund(world, order, 10_000, "merchant_failure", idempotency_key="claim-1").json()
    b = _refund(world, order, 10_000, "merchant_failure", idempotency_key="claim-1").json()
    assert a == b
    assert len(world.refund_mandates) == 1


def test_refund_requires_service_token_and_known_order(world: Any) -> None:
    body = {
        "order_id": "nope",
        "amount": {"amount_minor": 1, "currency": "GEL"},
        "reason": "merchant_failure",
    }
    assert world.client.post("/v1/refunds", json=body).status_code == 401
    assert world.refund_internal(body).status_code == 404


def test_refund_not_allowed_before_completion(world: Any) -> None:
    world.add_product()
    d = world.purchase(world.create_intent(), world.make_cart())
    body = {
        "order_id": "x",
        "purchase_id": d["purchase_id"],
        "amount": {"amount_minor": 1, "currency": "GEL"},
        "reason": "merchant_failure",
    }
    assert world.refund_internal(body).status_code == 409


def test_pending_refund_settled_by_payment_event(world: Any) -> None:
    pid, order = _completed(world)
    world.refund_status = "pending"
    d = _refund(world, order, 50_000, "merchant_failure").json()
    assert world.full(pid)["status"] == "refunding"
    r = world.payment_event(
        pid, PaymentEventType.PARTIALLY_REFUNDED, refunded_total=50_000, refund_id=d["refund_id"]
    )
    assert r.status_code == 200
    full = world.full(pid)
    assert full["status"] == "partially_refunded"
    assert full["refunded"]["amount_minor"] == 50_000


def test_failed_refund_restores_status_and_can_be_retried(world: Any) -> None:
    pid, order = _completed(world)
    world.refund_status = "failed"
    d = _refund(world, order, 50_000, "merchant_failure", idempotency_key="k").json()
    assert d["outcome"] == "approved"
    assert world.full(pid)["status"] == "completed"
    world.refund_status = "approved"
    d2 = _refund(world, order, 50_000, "merchant_failure", idempotency_key="k").json()
    assert d2["refund_id"] != d["refund_id"]
    assert world.full(pid)["status"] == "partially_refunded"


def test_refunds_have_no_approval_gate(world: Any) -> None:
    _, order = _completed(world)
    _refund(world, order, 200_000, "merchant_failure")
    assert world.client.get("/v1/approvals").json() == []


def test_refund_not_signed_when_payment_bound_to_other_purchase(world: Any) -> None:
    pid, order = _completed(world)
    world.payments[world.full(pid)["payment_id"]]["purchase_id"] = "pur-other"
    r = _refund(world, order, 50_000, "merchant_failure")
    assert r.status_code == 502
    assert world.refund_mandates == []
    assert world.full(pid)["status"] == "completed"


def test_damaged_refund_without_evidence_is_refused(world: Any) -> None:
    """D11: 'damaged' needs damage_evidence (assessment + screening, or a signed store decision)."""
    _, order = _completed(world)
    r = _refund(world, order, 10_000, "damaged")
    assert r.status_code == 422
    assert world.refund_mandates == []


def test_http_merchant_failure_refund_is_422_and_moves_no_money(world: Any) -> None:
    """Only damaged-with-evidence refunds cross the HTTP edge (reviewer must-fix 1)."""
    _, order = _completed(world)
    for kw in ({}, {"idempotency_key": "k"}, {"evidence_ref": "claim:x"}):
        body = {
            "order_id": order,
            "amount": {"amount_minor": 10_000, "currency": "GEL"},
            "reason": "merchant_failure",
            **kw,
        }
        r = world.client.post("/v1/refunds", json=body, headers=SVC)
        assert r.status_code == 422, r.text
    assert world.refund_mandates == []
    assert "refund_decided" not in world.audit_types()
