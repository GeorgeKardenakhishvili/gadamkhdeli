"""CTL4: human approvals as signed records bound to the cart hash."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from contracts.ap2 import Approval, cart_mandate_hash, verify_approval
from contracts.crypto import generate_keypair, sha256_hex, sign
from contracts.ucp import CheckoutCreate, LineItemRequest
from control_svc.auth import mint_user_session

OPS = {"x-service-token": "test-web-token"}
USER = {"x-user-session": mint_user_session("test-secret", "demo-user", 4_102_444_800)}


def _decide(
    world: Any,
    approval_id: str,
    decision: str = "approved",
    *,
    key: Any = None,
    payload_patch: dict[str, Any] | None = None,
    kid: str = "user-k1",
) -> httpx.Response:
    body = world.client.get(
        f"/v1/approvals/{approval_id}/signing-payload?decision={decision}"
    ).json()
    payload = {**body["payload"], **(payload_patch or {})}
    sig = sign((key or world.user_key).private_key, payload)
    return world.client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={
            "decision": decision,
            "decided_at": body["payload"]["decided_at"],
            "signature": sig,
            "key_id": kid,
        },
        headers=USER,
    )


def _over_budget(world: Any) -> tuple[str, dict[str, Any]]:
    world.add_product(price=264_000)
    intent_id = world.create_intent()
    d = world.purchase(intent_id, world.make_cart())
    assert d["outcome"] == "approval_required"
    return intent_id, d


def test_over_budget_good_fit_creates_approval_request_with_diff(world: Any) -> None:
    _, d = _over_budget(world)
    [req] = world.client.get("/v1/approvals?status=pending").json()
    assert req["id"] == d["approval_id"]
    assert req["purchase_id"] == d["purchase_id"]
    assert req["kind"] == "purchase"
    cart = world.svc.get_purchase(d["purchase_id"]).cart_mandate
    # Subject = sha256(canonical(cart.contents)): independent of the merchant signature bytes.
    assert req["subject_hash"] == sha256_hex(cart.contents)
    diff = {row["field"]: row for row in req["diff"]}
    assert diff["true_cost"]["cart"] == "2640.00 GEL"
    assert diff["true_cost"]["ok"] is False
    [reason] = req["reasons"]
    assert reason["rule_id"] == "R-APP-1"
    assert "140.00 ₾" in reason["message_ka"]
    assert req["true_cost"]["true_cost"]["amount_minor"] == 264_000
    assert world.full(d["purchase_id"])["status"] == "awaiting_approval"
    assert world.mandates == []


@pytest.mark.parametrize("kind", ["over_budget", "new_merchant", "installment", "suspicious"])
def test_each_escalation_kind_produces_approval(world: Any, kind: str) -> None:
    from contracts.common import InstallmentOffer

    shop, price, plan_id, req = "techno", 200_000, None, None
    if kind == "over_budget":
        price = 270_000
    elif kind == "new_merchant":
        shop = "bazari"
    elif kind == "installment":
        plan_id = "p6"
        req = CheckoutCreate(
            line_items=[LineItemRequest(sku="LAP-1", qty=1)], installment_plan_id="p6"
        )
    else:
        world.firewall_verdict = {"verdict": "allow", "confidence": 0.6}
    world.add_product(
        shop=shop,
        price=price,
        plans=[InstallmentOffer(plan_id="p6", provider_name="BnplRailMOCK", months=6)],
    )
    d = world.purchase(
        world.create_intent(), world.make_cart(shop=shop, plan_id=plan_id), requested=req
    )
    expected = {
        "over_budget": "R-APP-1",
        "new_merchant": "R-APP-2",
        "installment": "R-APP-3",
        "suspicious": "R-APP-4",
    }[kind]
    assert d["outcome"] == "approval_required"
    assert world.rules(d) == [expected]


def test_approve_issues_mandate_bound_to_approval(world: Any) -> None:
    intent_id, d = _over_budget(world)
    r = _decide(world, d["approval_id"])
    assert r.status_code == 200, r.text
    approval = Approval.model_validate(r.json())
    assert approval.decision.value == "approved"
    assert verify_approval(approval, world.user_key.public_key)
    [pm] = world.mandates
    assert pm.contents.approval_id == d["approval_id"]
    cart = world.svc.get_purchase(d["purchase_id"]).cart_mandate
    assert approval.subject_hash == sha256_hex(cart.contents)
    assert pm.contents.cart_mandate_hash == cart_mandate_hash(cart)
    full = world.full(d["purchase_id"])
    assert full["status"] == "payment_pending"
    assert full["approval_id"] == d["approval_id"]
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "fulfilling"
    assert world.client.get(f"/v1/approvals/{d['approval_id']}").json()["status"] == "approved"
    decided = [
        e
        for e in world.client.get(f"/v1/audit?subject={d['approval_id']}").json()
        if e["type"] == "approval_decided"
    ]
    assert decided[0]["payload"]["signature"] == approval.user_signature.signature


def test_bad_signature_rejected_and_stays_pending(world: Any) -> None:
    _, d = _over_budget(world)
    r = _decide(world, d["approval_id"], key=generate_keypair())
    assert r.status_code == 422
    assert world.client.get(f"/v1/approvals/{d['approval_id']}").json()["status"] == "pending"
    assert world.mandates == []


def test_signature_over_other_cart_hash_rejected(world: Any) -> None:
    _, d = _over_budget(world)
    r = _decide(world, d["approval_id"], payload_patch={"subject_hash": "b" * 64})
    assert r.status_code == 422
    assert world.mandates == []


def test_signed_rejection_cannot_be_replayed_as_approval(world: Any) -> None:
    _, d = _over_budget(world)
    body = world.client.get(
        f"/v1/approvals/{d['approval_id']}/signing-payload?decision=rejected"
    ).json()
    sig = sign(world.user_key.private_key, body["payload"])
    r = world.client.post(
        f"/v1/approvals/{d['approval_id']}/decision",
        json={
            "decision": "approved",
            "decided_at": body["payload"]["decided_at"],
            "signature": sig,
            "key_id": "user-k1",
        },
        headers=USER,
    )
    assert r.status_code == 422


def test_merchant_changed_cart_invalidates_approval(world: Any) -> None:
    _, d = _over_budget(world)
    purchase = world.svc.get_purchase(d["purchase_id"])
    key = ("techno", purchase.checkout_id)
    other = world.make_cart()  # a different signed cart for the same checkout id
    world.gateway.checkouts[key] = world.gateway.checkouts[key].model_copy(
        update={"cart_mandate": other}
    )
    r = _decide(world, d["approval_id"])
    assert r.status_code == 409
    assert world.full(d["purchase_id"])["status"] == "denied"
    assert world.client.get(f"/v1/approvals/{d['approval_id']}").json()["status"] == "expired"
    assert world.mandates == []


def test_reject_denies_and_cancels_checkout(world: Any) -> None:
    intent_id, d = _over_budget(world)
    r = _decide(world, d["approval_id"], "rejected")
    assert r.status_code == 200
    assert r.json()["decision"] == "rejected"
    assert world.full(d["purchase_id"])["status"] == "denied"
    assert world.gateway.called("cancel_checkout")
    assert world.mandates == []
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "active"


def test_timeout_denies_and_cancels(world: Any) -> None:
    _, d = _over_budget(world)
    world.clock.advance(minutes=31)
    assert world.client.post("/admin/mock/sweep", headers=OPS).json()["approvals_expired"] == 1
    assert world.full(d["purchase_id"])["status"] == "denied"
    assert world.client.get(f"/v1/approvals/{d['approval_id']}").json()["status"] == "expired"
    assert world.gateway.called("cancel_checkout")


def test_deciding_after_expiry_is_rejected(world: Any) -> None:
    _, d = _over_budget(world)
    body = world.client.get(
        f"/v1/approvals/{d['approval_id']}/signing-payload?decision=approved"
    ).json()
    world.clock.advance(minutes=31)
    sig = sign(world.user_key.private_key, body["payload"])
    r = world.client.post(
        f"/v1/approvals/{d['approval_id']}/decision",
        json={
            "decision": "approved",
            "decided_at": body["payload"]["decided_at"],
            "signature": sig,
            "key_id": "user-k1",
        },
        headers=USER,
    )
    assert r.status_code == 409
    assert world.full(d["purchase_id"])["status"] == "denied"


def test_double_decision_conflicts(world: Any) -> None:
    _, d = _over_budget(world)
    assert _decide(world, d["approval_id"]).status_code == 200
    assert _decide(world, d["approval_id"]).status_code == 409
    assert len(world.mandates) == 1


def test_decision_requires_user_session(world: Any) -> None:
    _, d = _over_budget(world)
    r = world.client.post(
        f"/v1/approvals/{d['approval_id']}/decision",
        json={
            "decision": "approved",
            "decided_at": world.clock.now.isoformat(),
            "signature": "x",
            "key_id": "user-k1",
        },
    )
    assert r.status_code == 401


def test_approval_rechecks_price_before_signing_mandate(world: Any) -> None:
    _, d = _over_budget(world)
    world.add_product(price=250_000)  # catalog moved after the approval was requested
    r = _decide(world, d["approval_id"])
    assert r.status_code == 200
    full = world.full(d["purchase_id"])
    assert full["status"] == "denied"
    assert "R-DENY-5" in [h["rule_id"] for h in full["reasons"]]
    assert world.mandates == []


def test_user_signer_mock_signs_approval(world: Any) -> None:
    _, d = _over_budget(world)
    body = world.client.get(
        f"/v1/approvals/{d['approval_id']}/signing-payload?decision=approved"
    ).json()
    signed = world.client.post(
        "/v1/dev/sign", json={"payload": body["payload"]}, headers={**OPS, **USER}
    )
    assert signed.status_code == 200
    s = signed.json()
    assert s["signer"] == "UserSignerMOCK"
    assert s["key_id"].startswith("mock-")
    r = world.client.post(
        f"/v1/approvals/{d['approval_id']}/decision",
        json={
            "decision": "approved",
            "decided_at": body["payload"]["decided_at"],
            "signature": s["signature"],
            "key_id": s["key_id"],
        },
        headers=USER,
    )
    assert r.status_code == 200, r.text
    assert world.full(d["purchase_id"])["status"] == "payment_pending"
    key_events = [
        e for e in world.client.get("/v1/audit?type=key_registered").json() if e["payload"]["mock"]
    ]
    assert len(key_events) == 1


def test_dev_sign_requires_session(world: Any) -> None:
    assert world.client.post("/v1/dev/sign", json={"payload": {}}).status_code == 401
    assert world.client.post("/v1/dev/sign", json={"payload": {}}, headers=OPS).status_code == 401
    # the session alone is not enough either: the signer is reachable only via the web proxy
    assert world.client.post("/v1/dev/sign", json={"payload": {}}, headers=USER).status_code == 401
