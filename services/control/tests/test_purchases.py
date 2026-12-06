"""CTL3: POST /v1/purchases pipeline, PaymentMandate signing, agent view redaction."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from contracts.ap2 import cart_mandate_hash, intent_hash, verify_payment_mandate
from contracts.crypto import generate_keypair
from contracts.policy import PurchaseAgentView
from contracts.ucp import CheckoutCreate, LineItemRequest
from control_svc.audit import AuditWriteError
from control_svc.auth import mint_user_session

USER = {"x-user-session": mint_user_session("test-secret", "demo-user", 4_102_444_800)}


def test_allow_signs_payment_mandate_and_calls_payments(world: Any) -> None:
    world.add_product(price=200_000, delivery=500)
    intent_id = world.create_intent()
    cart = world.make_cart()
    d = world.purchase(intent_id, cart)
    assert d["outcome"] == "authorized"
    assert world.rules(d) == ["R-ALLOW"]
    [pm] = world.mandates
    c = pm.contents
    jwk = world.client.get("/.well-known/jwks.json").json()["keys"][0]
    assert pm.key_id == jwk["kid"]
    assert verify_payment_mandate(pm, jwk["x"])
    assert c.amount.amount_minor == 200_500  # flitt charge = cash part incl. delivery
    assert c.cart_mandate_hash == cart_mandate_hash(cart)
    assert c.purchase_id == d["purchase_id"]
    assert len(c.nonce) >= 16
    assert c.expires_at - c.issued_at == timedelta(minutes=15)
    rec = world.client.get(f"/v1/mandates/intent/{intent_id}").json()
    assert c.intent_hash == intent_hash(
        world.svc.store.intent_record(world.svc.store.intent_row(intent_id)).mandate
    )
    assert rec["status"] == "fulfilling"
    full = world.full(d["purchase_id"])
    assert full["status"] == "payment_pending"
    assert full["checkout_url"].startswith("https://pay.test/")


def test_agent_view_never_contains_checkout_url_or_payment_ids(world: Any) -> None:
    world.add_product()
    d = world.purchase(world.create_intent(), world.make_cart())
    agent = world.client.get(f"/v1/purchases/{d['purchase_id']}").json()
    for forbidden in ("checkout_url", "payment_id", "payment_mandate_id", "cart_mandate"):
        assert forbidden not in agent
    assert agent["status"] == "payment_pending"
    listing = world.client.get("/v1/purchases").json()
    assert all("checkout_url" not in p for p in listing)
    assert "checkout_url" not in PurchaseAgentView.model_fields
    assert "payment_id" not in PurchaseAgentView.model_fields


def test_full_view_requires_user_session(world: Any) -> None:
    world.add_product()
    d = world.purchase(world.create_intent(), world.make_cart())
    assert world.client.get(f"/v1/purchases/{d['purchase_id']}?view=full").status_code == 401
    assert world.client.get("/v1/purchases?view=full").status_code == 401
    assert world.client.get("/v1/purchases?view=full", headers=USER).status_code == 200


def test_purchase_requires_service_token(world: Any) -> None:
    world.add_product()
    cart = world.make_cart()
    r = world.client.post("/v1/purchases", json={"cart_mandate": cart.model_dump(mode="json")})
    assert r.status_code == 401


def test_price_switch_denied_and_merchant_flagged(world: Any) -> None:
    world.add_product(price=200_000)
    intent_id = world.create_intent()
    d = world.purchase(intent_id, world.make_cart(unit_price=180_000))
    assert d["outcome"] == "denied"
    assert "R-DENY-5" in world.rules(d)
    assert ("get_product", "techno", "LAP-1") in world.gateway.calls
    assert world.mandates == []
    techno = next(m for m in world.client.get("/v1/merchants").json() if m["shop_id"] == "techno")
    assert techno["trust"] == "flagged"
    assert "merchant_flagged" in world.audit_types()
    d2 = world.purchase(intent_id, world.make_cart())
    assert "R-DENY-2" in world.rules(d2)


def test_cart_signed_with_unpinned_key_denied(world: Any) -> None:
    world.add_product()
    d = world.purchase(world.create_intent(), world.make_cart(sign_key=generate_keypair()))
    assert d["outcome"] == "denied"
    assert "R-DENY-2" in world.rules(d)


def test_tampered_cart_contents_fail_signature(world: Any) -> None:
    world.add_product(price=200_000)
    cart = world.make_cart()
    forged = cart.model_copy(
        update={"contents": cart.contents.model_copy(update={"merchant_name": "evil"})}
    )
    d = world.purchase(world.create_intent(), forged)
    assert "R-DENY-2" in world.rules(d)


def test_firewall_unavailable_requires_approval_never_allow(world: Any) -> None:
    world.add_product()
    world.firewall_down = True
    d = world.purchase(world.create_intent(), world.make_cart())
    assert d["outcome"] == "approval_required"
    hit = next(h for h in d["reasons"] if h["rule_id"] == "R-APP-0")
    assert hit["evidence"]["reason"] == "firewall_unavailable"
    assert world.mandates == []


def test_firewall_block_denies(world: Any) -> None:
    world.add_product()
    world.firewall_verdict = {"verdict": "block", "confidence": 0.99}
    d = world.purchase(world.create_intent(), world.make_cart())
    assert d["outcome"] == "denied"
    assert "R-DENY-9" in world.rules(d)


def test_firewall_malicious_cart_text_denies(world: Any) -> None:
    world.add_product()
    world.inspect_verdict = "malicious"
    d = world.purchase(world.create_intent(), world.make_cart())
    assert "R-DENY-9" in world.rules(d)


def test_new_merchant_requires_approval(world: Any) -> None:
    world.add_product(shop="bazari", sku="MB-1", price=150_000)
    d = world.purchase(world.create_intent(), world.make_cart(shop="bazari", sku="MB-1"))
    assert d["outcome"] == "approval_required"
    assert world.rules(d) == ["R-APP-2"]
    assert d["approval_id"]


def test_unrequested_insurance_line_denied(world: Any) -> None:
    from contracts.common import LineItem, LineKind, Money

    world.add_product(shop="bazari", sku="MB-ASUS", price=219_900)
    slipped = LineItem(
        line_id="x1",
        kind=LineKind.INSURANCE,
        addon_id="INS-PREMIUM",
        title_ka="პრემიუმ დაზღვევა (მომხმარებელი დაეთანხმა)",
        quantity=1,
        unit_price=Money(amount_minor=34_900),
    )
    cart = world.make_cart(shop="bazari", sku="MB-ASUS", extra_lines=(slipped,))
    req = CheckoutCreate(line_items=[LineItemRequest(sku="MB-ASUS", qty=1)])
    d = world.purchase(world.create_intent(), cart, requested=req)
    assert d["outcome"] == "denied"
    assert "R-DENY-6" in world.rules(d)


def test_decision_audited_with_all_rule_hits(world: Any) -> None:
    world.add_product(shop="bazari", sku="MB-1", price=260_000)
    d = world.purchase(world.create_intent(), world.make_cart(shop="bazari", sku="MB-1"))
    events = world.client.get(f"/v1/audit?subject={d['purchase_id']}").json()
    types = [e["type"] for e in events]
    assert types[:2] == ["purchase_requested", "firewall_verdict"]
    assert "policy_decision" in types
    assert "approval_requested" in types
    decision = next(e for e in events if e["type"] == "policy_decision")
    assert decision["payload"]["rule_ids"] == world.rules(d)
    assert {h["rule_id"] for h in decision["payload"]["hits"]} == {"R-APP-1", "R-APP-2"}
    assert world.client.get("/audit/verify").json()["ok"] is True


def _raw_purchase(world: Any, intent_id: str, cart: Any) -> Any:
    c = cart.contents
    return world.client.post(
        "/v1/purchases",
        json={
            "intent_mandate_id": intent_id,
            "shop_id": c.merchant_id,
            "checkout_id": c.checkout_id,
            "cart_mandate": cart.model_dump(mode="json"),
            "rationale": "x",
        },
        headers={"x-service-token": "test-token"},
    )


def test_parallel_purchases_on_one_intent_are_refused(world: Any) -> None:
    """D-ENG-3: one open purchase per intent. Parallel approvals (which used to share a
    cumulative budget reservation) made double orders possible from the UI."""
    world.add_product(shop="bazari", sku="MB-1", price=200_000)
    world.add_product(shop="techno", sku="T-1", price=100_000)
    intent_id = world.create_intent()  # budget 2500.00
    first = world.purchase(intent_id, world.make_cart(shop="bazari", sku="MB-1"))
    assert first["outcome"] == "approval_required"
    second = _raw_purchase(world, intent_id, world.make_cart(shop="techno", sku="T-1"))
    assert second.status_code == 409
    assert len(world.client.get("/v1/approvals?status=pending").json()) == 1


def test_second_purchase_after_authorization_denied(world: Any) -> None:
    world.add_product(sku="A", price=100_000)
    world.add_product(sku="B", price=100_000)
    intent_id = world.create_intent()
    a = world.purchase(intent_id, world.make_cart(sku="A"))
    assert a["outcome"] == "authorized"
    # While A is unsettled a second purchase is refused outright (no order record)...
    assert _raw_purchase(world, intent_id, world.make_cart(sku="B")).status_code == 409
    # ...and once A is paid the intent is spent: a further attempt is a recorded denial.
    world.payment_event(a["purchase_id"])
    d = world.purchase(intent_id, world.make_cart(sku="B"))
    assert d["outcome"] == "denied"
    assert len(world.mandates) == 1


def test_replayed_cart_denied(world: Any) -> None:
    world.add_product()
    cart = world.make_cart()
    a = world.create_intent()
    b = world.create_intent()
    assert world.purchase(a, cart)["outcome"] == "authorized"
    d = world.purchase(b, cart)
    assert "R-DENY-11" in world.rules(d)


def test_expired_mandate_denied(world: Any) -> None:
    world.add_product()
    intent_id = world.create_intent(
        intent_expiry=(world.clock.now + timedelta(minutes=10)).isoformat()
    )
    world.clock.advance(minutes=12)
    d = world.purchase(intent_id, world.make_cart())
    assert d["outcome"] == "denied"
    assert "R-DENY-1" in world.rules(d)


def test_unsigned_intent_denied(world: Any) -> None:
    world.add_product()
    d = world.purchase(world.create_intent(sign_it=False), world.make_cart())
    assert "R-DENY-1" in world.rules(d)


def test_payments_unreachable_keeps_authorized_then_retry_resends_same_mandate(
    world: Any,
) -> None:
    """Retry re-sends the un-voided mandate (idempotent at payments) instead of a second one."""
    world.add_product()
    world.payments_down = True
    d = world.purchase(world.create_intent(), world.make_cart())
    assert d["outcome"] == "authorized"
    pid = d["purchase_id"]
    assert world.full(pid)["status"] == "authorized"
    first_pm = world.full(pid)["payment_mandate_id"]
    world.payments_down = False
    r = world.client.post(f"/v1/purchases/{pid}/retry-payment", headers=USER)
    assert r.status_code == 200, r.text
    assert r.json()["outcome"] == "authorized"
    full = world.full(pid)
    assert full["status"] == "payment_pending"
    assert full["payment_mandate_id"] == first_pm
    assert len(world.payments) == 1


def test_retry_after_lost_response_adopts_existing_order(world: Any) -> None:
    """Payments created the order but the response was lost: no second order on retry."""
    world.add_product()
    world.payments_lose_response = True
    d = world.purchase(world.create_intent(), world.make_cart())
    pid = d["purchase_id"]
    assert world.full(pid)["status"] == "authorized"
    world.payments_lose_response = False
    r = world.client.post(f"/v1/purchases/{pid}/retry-payment", headers=USER)
    assert r.status_code == 200, r.text
    assert world.full(pid)["status"] == "payment_pending"
    assert len(world.payments) == 1
    assert len(world.mandates) == 1


def test_retry_with_expired_unsent_mandate_issues_new_nonce(world: Any) -> None:
    world.add_product()
    world.payments_down = True
    d = world.purchase(world.create_intent(), world.make_cart())
    pid = d["purchase_id"]
    first_pm = world.full(pid)["payment_mandate_id"]
    world.payments_down = False
    world.clock.advance(seconds=20 * 60)  # PaymentMandate TTL (15 min) elapsed, intent still valid
    r = world.client.post(f"/v1/purchases/{pid}/retry-payment", headers=USER)
    assert r.status_code == 200, r.text
    full = world.full(pid)
    assert full["status"] == "payment_pending"
    assert full["payment_mandate_id"] != first_pm
    statuses = {r.payment_mandate_id: r.status for r in world.svc.store.mandates_for(pid)}
    assert statuses[first_pm] == "voided"
    assert len(world.payments) == 1


def test_retry_with_approved_live_payment_completes_instead_of_repaying(world: Any) -> None:
    world.add_product()
    world.payments_lose_response = True
    d = world.purchase(world.create_intent(), world.make_cart())
    pid = d["purchase_id"]
    world.payments_lose_response = False
    [pay] = world.payments.values()
    pay["status"] = "approved"  # buyer paid while control did not know the order existed
    r = world.client.post(f"/v1/purchases/{pid}/retry-payment", headers=USER)
    assert r.status_code == 200, r.text
    assert world.full(pid)["status"] == "completed"
    assert len(world.payments) == 1


def test_audit_failure_fails_the_request(world: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    world.add_product()
    intent_id = world.create_intent()
    cart = world.make_cart()

    def boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("disk full")

    monkeypatch.setattr(world.svc.audit, "_write", boom)
    body = {
        "intent_mandate_id": intent_id,
        "shop_id": "techno",
        "checkout_id": cart.contents.checkout_id,
        "cart_mandate": cart.model_dump(mode="json"),
    }
    r = world.client.post("/v1/purchases", json=body, headers={"x-service-token": "test-token"})
    assert r.status_code == 503
    assert world.mandates == []
    monkeypatch.undo()
    assert world.client.get("/v1/purchases").json() == []
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "active"


def test_audit_error_type_is_problem_503() -> None:
    assert AuditWriteError("x").status == 503
