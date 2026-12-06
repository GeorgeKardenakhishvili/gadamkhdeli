"""One open purchase per intent mandate (double-order bug from the UI: a second run started
while the first purchase was still awaiting approval)."""

from __future__ import annotations

from typing import Any

from contracts.crypto import sign
from control_svc.auth import mint_user_session

SVC = {"x-service-token": "test-token"}
USER = {"x-user-session": mint_user_session("test-secret", "demo-user", 4_102_444_800)}


def _over_budget(world: Any) -> tuple[str, dict[str, Any]]:
    world.add_product(price=264_000)
    intent_id = world.create_intent()
    d = world.purchase(intent_id, world.make_cart())
    assert d["outcome"] == "approval_required"
    return intent_id, d


def _decide(world: Any, approval_id: str, decision: str) -> Any:
    body = world.client.get(
        f"/v1/approvals/{approval_id}/signing-payload?decision={decision}"
    ).json()
    return world.client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={
            "decision": decision,
            "decided_at": body["payload"]["decided_at"],
            "signature": sign(world.user_key.private_key, body["payload"]),
            "key_id": "user-k1",
        },
        headers=USER,
    )


def _post_purchase(world: Any, intent_id: str) -> Any:
    cart = world.make_cart()
    c = cart.contents
    return world.client.post(
        "/v1/purchases",
        json={
            "intent_mandate_id": intent_id,
            "shop_id": c.merchant_id,
            "checkout_id": c.checkout_id,
            "cart_mandate": cart.model_dump(mode="json"),
            "selected_plan_id": None,
            "requested_checkout": None,
            "rationale": "მეორე მცდელობა",
        },
        headers=SVC,
    )


def test_intent_record_exposes_the_open_purchase(world: Any) -> None:
    intent_id, d = _over_budget(world)
    rec = world.client.get(f"/v1/mandates/intent/{intent_id}").json()
    assert rec["status"] == "active"
    assert rec["open_purchase_id"] == d["purchase_id"]
    listed = {r["mandate"]["id"]: r for r in world.client.get("/v1/mandates/intent").json()}
    assert listed[intent_id]["open_purchase_id"] == d["purchase_id"]


def test_second_purchase_while_one_awaits_approval_is_409_and_creates_nothing(world: Any) -> None:
    intent_id, d = _over_budget(world)
    before = world.client.get("/v1/approvals?status=pending").json()
    r = _post_purchase(world, intent_id)
    assert r.status_code == 409
    assert r.headers["content-type"].startswith("application/problem+json")
    assert d["purchase_id"] in r.json()["detail"]
    assert world.client.get("/v1/approvals?status=pending").json() == before
    assert "purchase_rejected_open_exists" in str(world.client.get("/v1/audit").json())


def test_after_rejection_the_intent_is_free_again(world: Any) -> None:
    intent_id, d = _over_budget(world)
    assert _decide(world, d["approval_id"], "rejected").status_code == 200
    rec = world.client.get(f"/v1/mandates/intent/{intent_id}").json()
    assert rec["open_purchase_id"] is None
    assert _post_purchase(world, intent_id).status_code == 200


def test_fresh_intent_has_no_open_purchase(world: Any) -> None:
    intent_id = world.create_intent()
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["open_purchase_id"] is None
