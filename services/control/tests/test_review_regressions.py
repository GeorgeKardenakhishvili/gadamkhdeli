"""Regression tests for the control review round (items 1-9)."""

from __future__ import annotations

from typing import Any

import pytest

from contracts.crypto import generate_keypair, sha256_hex, sign
from contracts.payments import PaymentEventType
from control_svc.auth import mint_user_session

USER = {"x-user-session": mint_user_session("test-secret", "demo-user", 4_102_444_800)}
SVC = {"x-service-token": "test-token"}


def _decide(world: Any, approval_id: str) -> Any:
    body = world.client.get(f"/v1/approvals/{approval_id}/signing-payload?decision=approved").json()
    return world.client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={
            "decision": "approved",
            "decided_at": body["payload"]["decided_at"],
            "signature": sign(world.user_key.private_key, body["payload"]),
            "key_id": "user-k1",
        },
        headers=USER,
    )


def _rule_ids(d: dict[str, Any]) -> list[str]:
    return [h["rule_id"] for h in d["reasons"]]


# ---------------------------------------------------------------- item 1


def test_retry_over_budget_due_to_other_reservation_requires_approval(world: Any) -> None:
    world.add_product(shop="techno", sku="T-1", price=100_000)
    world.add_product(shop="bazari", sku="B-1", price=200_000)
    intent_id = world.create_intent()  # budget 2500.00
    a = world.purchase(intent_id, world.make_cart(shop="techno", sku="T-1"))
    assert a["outcome"] == "authorized"
    world.payment_event(a["purchase_id"], PaymentEventType.DECLINED)
    b = world.purchase(intent_id, world.make_cart(shop="bazari", sku="B-1"))
    assert b["outcome"] == "approval_required"  # reserves 2000.00
    r = world.client.post(f"/v1/purchases/{a['purchase_id']}/retry-payment", headers=USER)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["outcome"] == "approval_required"
    assert "R-APP-1" in _rule_ids(d)
    assert d["approval_id"]
    assert d["approval_id"] != b["approval_id"]
    assert world.full(a["purchase_id"])["status"] == "awaiting_approval"
    assert len(world.mandates) == 1  # no new PaymentMandate issued


def test_decide_with_new_approve_hit_rerequests_instead_of_signing(world: Any) -> None:
    world.add_product(shop="bazari", sku="B-1", price=200_000)
    world.add_product(shop="techno", sku="T-1", price=100_000)
    intent_id = world.create_intent()
    b = world.purchase(intent_id, world.make_cart(shop="bazari", sku="B-1"))
    assert _rule_ids(b) == ["R-APP-2"]  # approved diff covers only "new merchant"
    # D-ENG-3 now refuses a parallel purchase over HTTP; inject one past the guard to keep this
    # defensive re-request path (a new approve hit appearing at decision time) covered.
    world.svc.store.open_purchase_id = lambda _intent_id: None  # type: ignore[method-assign]
    a = world.purchase(intent_id, world.make_cart(shop="techno", sku="T-1"))
    assert a["outcome"] == "approval_required"  # total now 3000.00 > 2500.00
    del world.svc.store.open_purchase_id
    r = _decide(world, b["approval_id"])
    assert r.status_code == 409, r.text
    problem = r.json()
    new_id = problem["approval_id"]
    assert new_id != b["approval_id"]
    assert "R-APP-1" in problem["reason_codes"]
    assert world.mandates == []
    full = world.full(b["purchase_id"])
    assert full["status"] == "awaiting_approval"
    assert full["approval_id"] == new_id
    assert world.client.get(f"/v1/approvals/{new_id}").json()["status"] == "pending"


# ---------------------------------------------------------------- item 2


def _completed(world: Any) -> tuple[str, str]:
    world.add_product(price=200_000)
    d = world.purchase(world.create_intent(), world.make_cart())
    world.payment_event(d["purchase_id"])
    full = world.full(d["purchase_id"])
    assert full["status"] == "completed"
    return d["purchase_id"], full["order_id"]


def _refund_body(order_id: str, amount: int) -> dict[str, Any]:
    return {
        "order_id": order_id,
        "amount": {"amount_minor": amount, "currency": "GEL"},
        "reason": "merchant_failure",
    }


def test_refund_event_after_local_rollback_is_applied(world: Any) -> None:
    pid, order = _completed(world)
    world.refunds_down = True
    r = world.refund_internal(_refund_body(order, 200_000))
    assert r.status_code == 502
    # Outcome unknown (timeout): the refund stays pending, so it keeps counting against the
    # captured amount (red-team finding: rolling back let parallel refunds over-approve).
    assert world.full(pid)["status"] == "refunding"
    decided = [
        e
        for e in world.client.get(f"/v1/audit?subject={pid}").json()
        if e["type"] == "refund_decided"
    ]
    refund_id = decided[-1]["payload"]["refund_id"]
    assert world.svc.store.refund_row(refund_id).status == "pending"
    world.refunds_down = False
    # ...but the provider did execute it and reports it later.
    ev = world.payment_event(
        pid, PaymentEventType.REFUNDED, refunded_total=200_000, refund_id=refund_id
    )
    assert ev.status_code == 200, ev.text
    full = world.full(pid)
    assert full["status"] == "refunded"
    assert full["refunded"]["amount_minor"] == 200_000
    assert world.svc.store.refund_row(refund_id).status == "approved"
    again = world.refund_internal(_refund_body(order, 200_000))
    assert again.status_code in (200, 409)
    if again.status_code == 200:
        assert again.json()["outcome"] == "denied"


# ---------------------------------------------------------------- item 3


@pytest.mark.parametrize("kid", [None, "techno-k2"])
def test_cart_key_id_must_match_pinned_kid(world: Any, kid: str | None) -> None:
    world.add_product()
    cart = world.make_cart().model_copy(update={"key_id": kid})
    d = world.purchase(world.create_intent(), cart)
    assert d["outcome"] == "denied"
    assert "R-DENY-2" in _rule_ids(d)


def test_cart_hash_and_replay_key_are_contents_hash(world: Any) -> None:
    world.add_product()
    cart = world.make_cart()
    d = world.purchase(world.create_intent(), cart)
    row = world.svc._purchase_row(d["purchase_id"])
    assert row.cart_hash == sha256_hex(cart.contents)
    # Same contents re-signed (different signature bytes) is still a replay.
    resigned = cart.model_copy(
        update={"merchant_authorization": "x" + (cart.merchant_authorization or "")[1:]}
    )
    d2 = world.purchase(world.create_intent(), resigned)
    assert d2["outcome"] == "denied"


# ---------------------------------------------------------------- item 5


def test_firewall_verdict_audited_with_evidence_on_deny_path(world: Any) -> None:
    world.add_product(category="phone")  # category not in intent -> deterministic deny
    d = world.purchase(world.create_intent(), world.make_cart())
    assert d["outcome"] == "denied"
    verdicts = [
        e
        for e in world.client.get(f"/v1/audit?subject={d['purchase_id']}").json()
        if e["type"] == "firewall_verdict"
    ]
    assert verdicts, "deny paths must still record the firewall verdict"
    p = verdicts[0]["payload"]
    for key in ("action", "content", "confidence_pct", "findings", "rule_version"):
        assert key in p
    assert p["rule_version"] == "fw-t"


# ---------------------------------------------------------------- item 6


def test_dev_service_token_refused_in_flitt_mode(tmp_path: Any) -> None:
    from pydantic import SecretStr

    from control_svc.main import create_app
    from control_svc.settings import Settings

    s = Settings(
        data_dir=str(tmp_path),
        db_url=f"sqlite:///{tmp_path}/c.db",
        payment_provider="flitt",
        background_tasks=False,
        control_signing_key=generate_keypair().private_key,
        user_session_secret=SecretStr("a-real-secret-for-this-test"),
    )
    assert s.uses_dev_service_token
    with pytest.raises(RuntimeError, match="SERVICE_TOKEN"):
        create_app(s)


# ---------------------------------------------------------------- item 7


def test_profile_declaring_wrong_shop_id_is_flagged_under_expected_id(
    world_factory: Any,
) -> None:
    w = world_factory(merchant_ids="techno,gadget,shopx")
    recs = {m["shop_id"]: m for m in w.client.get("/v1/merchants").json()}
    assert "bazari" not in recs  # the URL's declared id is not trusted
    assert recs["shopx"]["trust"] == "flagged"
    assert recs["shopx"]["endpoint"] == "http://bazari.test/mcp/"
    assert recs["techno"]["trust"] == "known"


# ---------------------------------------------------------------- item 8


def test_approval_then_reeval_deny_cancels_checkout(world: Any) -> None:
    world.add_product(price=264_000)
    d = world.purchase(world.create_intent(), world.make_cart())
    assert d["outcome"] == "approval_required"
    world.add_product(price=250_000)  # catalog moved: R-DENY-5 on re-evaluation
    r = _decide(world, d["approval_id"])
    assert r.status_code == 200
    assert world.full(d["purchase_id"])["status"] == "denied"
    checkout_id = world.svc.get_purchase(d["purchase_id"]).checkout_id
    cancels = [c for c in world.gateway.calls if c[0] == "cancel_checkout"]
    assert cancels
    assert cancels[0][1] == "techno"
    assert checkout_id


def test_parallel_refund_while_one_is_in_flight_cannot_exceed_captured(world: Any) -> None:
    _, order = _completed(world)
    world.refunds_down = True  # first refund: outcome unknown, stays pending
    assert world.refund_internal(_refund_body(order, 120_000)).status_code == 502
    world.refunds_down = False
    second = world.refund_internal(_refund_body(order, 120_000))
    # Refused either as "refund in progress" (409) or by R-REF-1 (pending counts): never approved.
    assert second.status_code in (200, 409)
    if second.status_code == 200:
        assert second.json()["outcome"] == "denied"
    assert len(world.refund_mandates) == 0  # no second signed mandate reached payments


def test_definitive_payments_rejection_marks_refund_failed_and_rolls_back(world: Any) -> None:
    pid, order = _completed(world)
    world.refunds_reject = True  # payments answers a definitive 4xx
    r = world.refund_internal(_refund_body(order, 50_000))
    world.refunds_reject = False
    assert r.status_code == 502
    assert world.full(pid)["status"] == "completed"
    failed = [
        e
        for e in world.client.get(f"/v1/audit?subject={pid}").json()
        if e["payload"].get("event") == "refund_failed"
    ]
    assert failed
