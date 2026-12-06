"""CTL5: payment events -> checkout completion -> order, failures, merchant-failure refund."""

from __future__ import annotations

from typing import Any

from contracts.ap2 import cart_mandate_hash, verify_receipt
from contracts.crypto import generate_keypair
from contracts.payments import PaymentEventType
from control_svc.auth import mint_user_session
from control_svc.merchants import MerchantError, MerchantUnavailableError

USER = {"x-user-session": mint_user_session("test-secret", "demo-user", 4_102_444_800)}


def _bought(world: Any, price: int = 200_000) -> tuple[str, str]:
    world.add_product(price=price)
    intent_id = world.create_intent()
    d = world.purchase(intent_id, world.make_cart())
    assert d["outcome"] == "authorized"
    return intent_id, d["purchase_id"]


def test_paid_completes_checkout_with_signed_receipt(world: Any) -> None:
    intent_id, pid = _bought(world)
    r = world.payment_event(pid)
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "processed"}
    [receipt] = world.gateway.receipts
    jwk = world.client.get("/.well-known/jwks.json").json()["keys"][0]
    assert verify_receipt(receipt, jwk["x"])
    full = world.full(pid)
    assert receipt.contents.cart_mandate_hash == cart_mandate_hash(
        world.svc.get_purchase(pid).cart_mandate
    )
    assert receipt.contents.payment_mandate_id == full["payment_mandate_id"]
    assert receipt.contents.amount.amount_minor == full["amount"]["amount_minor"]
    [(_, _, idem)] = world.gateway.called("complete_checkout")
    assert idem == f"complete-{pid}"
    assert full["status"] == "completed"
    assert full["order_id"].startswith("ord-")
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "fulfilled"
    [watch] = world.order_watches
    assert watch["order_id"] == full["order_id"]
    assert watch["paid_unit_price"]["amount_minor"] == 200_000
    statuses = [r.status for r in world.svc.store.mandates_for(pid)]
    assert statuses == ["settled"]
    types = world.audit_types()
    assert "checkout_completed" in types
    assert "order_watch_created" in types


def test_duplicate_event_is_noop(world: Any) -> None:
    _, pid = _bought(world)
    assert world.payment_event(pid, event_id="ev-1").json()["status"] == "processed"
    assert world.payment_event(pid, event_id="ev-1").json()["status"] == "duplicate"
    assert len(world.gateway.called("complete_checkout")) == 1
    assert "callback_duplicate" in world.audit_types()


def test_forged_event_signature_rejected(world: Any) -> None:
    _, pid = _bought(world)
    r = world.payment_event(pid, key=generate_keypair())
    assert r.status_code == 403
    assert world.full(pid)["status"] == "payment_pending"
    assert world.gateway.called("complete_checkout") == []
    assert "callback_forged" in world.audit_types()


def test_event_requires_service_token(world: Any) -> None:
    r = world.client.post("/internal/payment-events", json={})
    assert r.status_code == 401


def test_declined_then_retry_issues_new_nonce_then_paid(world: Any) -> None:
    intent_id, pid = _bought(world)
    old = world.mandates[0]
    assert world.payment_event(pid, PaymentEventType.DECLINED).status_code == 200
    assert world.full(pid)["status"] == "payment_failed"
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "active"
    assert [r.status for r in world.svc.store.mandates_for(pid)] == ["voided"]
    r = world.client.post(f"/v1/purchases/{pid}/retry-payment", headers=USER)
    assert r.status_code == 200, r.text
    new = world.mandates[-1]
    assert new.contents.nonce != old.contents.nonce
    assert new.contents.payment_mandate_id != old.contents.payment_mandate_id
    assert world.full(pid)["status"] == "payment_pending"
    world.payment_event(pid)
    assert world.full(pid)["status"] == "completed"


def test_expired_payment_marks_failed(world: Any) -> None:
    _, pid = _bought(world)
    world.payment_event(pid, PaymentEventType.EXPIRED)
    assert world.full(pid)["status"] == "payment_failed"


def test_retry_requires_user_session_and_failed_state(world: Any) -> None:
    _, pid = _bought(world)
    assert world.client.post(f"/v1/purchases/{pid}/retry-payment").status_code == 401
    r = world.client.post(f"/v1/purchases/{pid}/retry-payment", headers=USER)
    assert r.status_code == 409


def test_retry_rechecks_price(world: Any) -> None:
    _, pid = _bought(world)
    world.payment_event(pid, PaymentEventType.DECLINED)
    world.add_product(price=150_000)  # catalog changed since the cart was signed
    r = world.client.post(f"/v1/purchases/{pid}/retry-payment", headers=USER)
    assert r.json()["outcome"] == "denied"
    assert "R-DENY-5" in [h["rule_id"] for h in r.json()["reasons"]]


def test_merchant_unfulfillable_triggers_full_refund(world: Any) -> None:
    intent_id, pid = _bought(world)
    world.gateway.complete_error = MerchantError("paid_unfulfillable", "out of stock")
    world.payment_event(pid)
    [rm] = world.refund_mandates
    c = rm["contents"]
    assert c["reason"] == "merchant_failure"
    assert c["amount"]["amount_minor"] == 200_000
    assert c["reverse_id"] == c["refund_id"]
    full = world.full(pid)
    assert full["status"] == "refunded"
    assert full["refunded"]["amount_minor"] == 200_000
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "active"
    assert "refund_executed" in world.audit_types()


def test_retryable_merchant_error_retried_with_same_key(world: Any) -> None:
    _, pid = _bought(world)
    world.gateway.complete_errors = [
        MerchantError("control_unavailable", "jwks"),
        MerchantError("internal_error", "oops"),
    ]
    world.payment_event(pid)
    calls = world.gateway.called("complete_checkout")
    assert len(calls) == 3
    assert {c[2] for c in calls} == {f"complete-{pid}"}
    assert world.full(pid)["status"] == "completed"
    assert world.refund_mandates == []


def test_merchant_transport_failure_checks_status_then_refunds(world: Any) -> None:
    _, pid = _bought(world)
    world.gateway.complete_error = MerchantUnavailableError("timeout")
    world.payment_event(pid)
    assert world.full(pid)["status"] == "refunded"
    assert world.gateway.called("get_checkout")


def test_stale_paid_event_alerts_and_refunds_orphan(world: Any) -> None:
    _, pid = _bought(world)
    world.payment_event(pid, PaymentEventType.DECLINED)
    world.client.post(f"/v1/purchases/{pid}/retry-payment", headers=USER)
    # forge a 'paid' for the voided mandate by tampering the stored purchase lookup
    from contracts.common import Money
    from contracts.crypto import sign
    from contracts.payments import PaymentEvent, PaymentStatus, SignedPaymentEvent

    old_pm = world.mandates[0].contents
    old_pay = world.payments[f"pay-{old_pm.payment_mandate_id}"]
    old_pay["status"] = "approved"  # provider captured on the voided mandate after all
    ev = PaymentEvent(
        event_id="ev-stale",
        type=PaymentEventType.PAID,
        payment_id=old_pay["payment_id"],
        payment_mandate_id=old_pm.payment_mandate_id,
        purchase_id=pid,
        provider_order_id=old_pay["provider_order_id"],
        status=PaymentStatus.APPROVED,
        amount=Money(amount_minor=200_000),
        occurred_at=world.clock.now,
    )
    signed = SignedPaymentEvent(
        event=ev, signature=sign(world.payments_key.private_key, ev), key_id="pay-k1"
    )
    r = world.client.post(
        "/internal/payment-events",
        json=signed.model_dump(mode="json"),
        headers={"x-service-token": "test-payments-token"},
    )
    # Money was captured on a stale mandate: alert + automatic refund for that payment_id.
    assert r.json()["status"] == "orphan_refunded"
    assert world.full(pid)["status"] == "payment_pending"
    [refund] = [
        m for m in world.refund_mandates if m["contents"]["payment_id"] == old_pay["payment_id"]
    ]
    assert refund["contents"]["order_id"] == old_pay["provider_order_id"]
    assert refund["contents"]["purchase_id"] == pid
    assert refund["contents"]["reason"] == "merchant_failure"
    assert refund["contents"]["amount"]["amount_minor"] == 200_000
    types = [e["type"] for e in world.client.get(f"/v1/audit?subject={pid}").json()]
    assert "other" in types
    alerts = [
        e
        for e in world.client.get(f"/v1/audit?subject={pid}").json()
        if e["payload"].get("event") == "alert_captured_payment_orphaned"
    ]
    assert alerts
    assert alerts[0]["payload"]["severity"] == "alert"
