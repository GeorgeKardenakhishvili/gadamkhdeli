"""D12: hold at mandate signing, capture by control, fallback to D5, release."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from contracts.ap2 import HoldMandate, PaymentMandate, verify_hold_mandate
from contracts.crypto import sign
from contracts.payments import PaymentEventType
from control_svc.auth import mint_user_session
from control_svc.policy import HoldCaptureContext, HoldPlan, evaluate_hold_capture

# Same values as conftest (control tests keep their constants local).
T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
SVC = {"x-service-token": "test-token"}  # the agent identity
OPS = {"x-service-token": "test-web-token"}  # the web operator console
USER_SESSION = {"x-user-session": mint_user_session("test-secret", "demo-user", 4_102_444_800)}
World = Any

# ----------------------------------------------------------------- pure rules


def _ctx(**over: Any) -> HoldCaptureContext:
    base: dict[str, Any] = {
        "now": T0,
        "intent_id": "int-1",
        "amount_minor": 200_800,
        "authorized_by": "policy_allow",
        "approval_signed": False,
        "hold_exists": True,
        "hold_intent_id": "int-1",
        "hold_status": "authorized",
        "hold_status_fresh": True,
        "hold_amount_minor": 250_000,
        "hold_captured_minor": 0,
        "hold_capture_payment_id": None,
        "hold_expires_at": T0 + timedelta(hours=1),
        "purchase_captured": False,
    }
    base.update(over)
    return HoldCaptureContext(**base)


def _failed(ctx: HoldCaptureContext) -> list[str]:
    return [h.rule_id for h in evaluate_hold_capture(ctx).hits if h.outcome.value != "allow"]


def test_all_hold_rules_pass_gives_capture() -> None:
    res = evaluate_hold_capture(_ctx())
    assert res.plan is HoldPlan.CAPTURE
    assert res.rule_ids == [
        "R-HOLD-AUTH",
        "R-HOLD-INTENT",
        "R-HOLD-CONFIRMED",
        "R-HOLD-AMOUNT",
        "R-HOLD-ONCE",
    ]
    signed = _ctx(authorized_by="approval", approval_signed=True)
    assert evaluate_hold_capture(signed).plan is HoldPlan.CAPTURE


@pytest.mark.parametrize(
    ("over", "rule", "plan"),
    [
        ({"authorized_by": "approval", "approval_signed": False}, "R-HOLD-AUTH", "redirect"),
        ({"authorized_by": "agent"}, "R-HOLD-AUTH", "redirect"),
        ({"hold_exists": False, "hold_intent_id": None}, "R-HOLD-INTENT", "redirect"),
        ({"hold_intent_id": "int-other"}, "R-HOLD-INTENT", "redirect"),
        ({"hold_status_fresh": False}, "R-HOLD-CONFIRMED", "redirect"),
        ({"hold_status": "released"}, "R-HOLD-CONFIRMED", "redirect"),
        ({"hold_status": "declined"}, "R-HOLD-CONFIRMED", "redirect"),
        ({"hold_expires_at": T0 - timedelta(seconds=1)}, "R-HOLD-CONFIRMED", "redirect"),
        ({"hold_status": "created"}, "R-HOLD-CONFIRMED", "wait"),
        ({"hold_status": "processing"}, "R-HOLD-CONFIRMED", "wait"),
        ({"amount_minor": 250_001}, "R-HOLD-AMOUNT", "redirect"),
        ({"hold_captured_minor": 100_000}, "R-HOLD-AMOUNT", "redirect"),
        ({"hold_capture_payment_id": "pay-1"}, "R-HOLD-ONCE", "redirect"),
        ({"purchase_captured": True}, "R-HOLD-ONCE", "redirect"),
    ],
)
def test_each_failed_hold_rule_blocks_capture(over: dict[str, Any], rule: str, plan: str) -> None:
    ctx = _ctx(**over)
    assert rule in _failed(ctx)
    assert evaluate_hold_capture(ctx).plan.value == plan


def test_pending_hold_too_small_does_not_wait() -> None:
    ctx = _ctx(hold_status="created", amount_minor=300_000)
    assert evaluate_hold_capture(ctx).plan is HoldPlan.REDIRECT


# ------------------------------------------------------------------- helpers


def _hold_intent(world: World, **over: Any) -> str:
    iid = world.create_intent(sign_it=False, **over)
    world.sign_intent(iid, payment_hold=True)
    return iid


def _tick(world: World) -> dict[str, int]:
    portal = world.client.portal
    assert portal is not None
    return portal.call(world.svc.hold_tick)


def _audit(world: World) -> list[dict[str, Any]]:
    return world.client.get("/v1/audit?limit=1000").json()


def _hold_events(world: World, event: str) -> list[dict[str, Any]]:
    return [
        e for e in _audit(world) if e["type"] == "hold_event" and e["payload"].get("event") == event
    ]


def _decide(world: World, approval_id: str) -> Any:
    body = world.client.get(f"/v1/approvals/{approval_id}/signing-payload?decision=approved")
    payload = body.json()["payload"]
    return world.client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={
            "decision": "approved",
            "decided_at": payload["decided_at"],
            "signature": sign(world.user_key.private_key, payload),
            "key_id": world.user_kid,
        },
        headers=USER_SESSION,
    )


# ------------------------------------------------------------------- opening


def test_signing_with_payment_hold_opens_a_control_signed_hold_for_the_budget(
    world: World,
) -> None:
    iid = _hold_intent(world)
    [body] = world.hold_mandates
    hm = HoldMandate.model_validate(body)
    jwks = world.client.get("/.well-known/jwks.json").json()["keys"]
    assert verify_hold_mandate(hm, next(k["x"] for k in jwks if k["kid"] == hm.key_id))
    assert hm.contents.intent_mandate_id == iid
    assert hm.contents.amount.amount_minor == 250_000  # = budget
    assert hm.contents.payee == "gadamkhdeli-platform"
    intent = world.svc.get_intent(iid).mandate
    assert hm.contents.expires_at <= intent.intent_expiry

    r = world.client.get(f"/v1/mandates/intent/{iid}/hold", headers=USER_SESSION)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "created"
    assert r.json()["checkout_url"].endswith(hm.contents.hold_id)
    assert world.client.get(f"/v1/mandates/intent/{iid}/hold", headers=OPS).status_code == 200
    types = world.audit_types()
    assert "hold_mandate_issued" in types
    assert "hold_event" in types


def test_agent_cannot_read_the_hold(world: World) -> None:
    iid = _hold_intent(world)
    r = world.client.get(f"/v1/mandates/intent/{iid}/hold", headers=SVC)
    assert r.status_code == 403
    denied = [e for e in _audit(world) if e["payload"].get("event") == "access_forbidden"]
    assert denied
    assert denied[-1]["payload"]["acting_service"] == "agent"


def test_no_hold_without_the_flag_or_for_watch_mandates(world: World) -> None:
    iid = world.create_intent()
    assert world.client.get(f"/v1/mandates/intent/{iid}/hold", headers=OPS).status_code == 404
    watch = world.create_intent(
        sign_it=False,
        mode="watch",
        watch={
            "check_interval_s": 60,
            "watch_until": (world.clock.now + timedelta(hours=12)).isoformat(),
        },
    )
    world.sign_intent(watch, payment_hold=True)
    assert world.hold_mandates == []


def test_provider_without_holds_leaves_hold_unavailable_and_pays_by_redirect(
    world: World,
) -> None:
    world.holds_supported = False
    world.add_product()
    iid = _hold_intent(world)
    hold = world.client.get(f"/v1/mandates/intent/{iid}/hold", headers=OPS).json()
    assert hold["status"] == "unavailable"
    assert hold["error"] == "holds_unsupported"
    d = world.purchase(iid, world.make_cart())
    assert d["outcome"] == "authorized"
    assert d["payment_mode"] == "redirect"
    p = world.full(d["purchase_id"])
    assert p["status"] == "payment_pending"
    assert p["checkout_url"]
    assert world.mandates[-1].contents.hold_id is None


# ------------------------------------------------------------------- capture


def test_allowed_purchase_is_captured_from_authorised_hold_without_a_pay_click(
    world: World,
) -> None:

    world.add_product(price=200_000)
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    d = world.purchase(iid, world.make_cart())
    assert d["outcome"] == "authorized"
    assert d["payment_mode"] == "hold_capture"
    pm: PaymentMandate = world.mandates[-1]
    assert pm.contents.hold_id == world.hold_of(iid)["hold_id"]
    p = world.full(d["purchase_id"])
    assert p["status"] == "payment_pending"
    assert p["checkout_url"] is None
    assert p["payment_mode"] == "hold_capture"
    assert p["hold_id"] == pm.contents.hold_id
    # the agent sees the mode, never the hold, order or payment ids
    view = world.client.get(f"/v1/purchases/{d['purchase_id']}", headers=SVC).json()
    assert view["payment_mode"] == "hold_capture"
    assert "hold_id" not in view

    assert world.payment_event(d["purchase_id"], PaymentEventType.PAID).status_code == 200
    assert world.full(d["purchase_id"])["status"] == "completed"
    hold = world.client.get(f"/v1/mandates/intent/{iid}/hold", headers=OPS).json()
    assert hold["status"] == "captured"
    assert hold["captured"]["amount_minor"] == 200_000
    assert hold["released"]["amount_minor"] == 50_000
    [decision] = _hold_events(world, "hold_capture_decision")
    assert decision["payload"]["plan"] == "capture"


def test_purchase_before_hold_authorisation_waits_then_captures(world: World) -> None:
    world.add_product(price=200_000)
    iid = _hold_intent(world)
    d = world.purchase(iid, world.make_cart())
    assert d["payment_mode"] == "hold_wait"
    p = world.full(d["purchase_id"])
    assert p["status"] == "authorized"
    assert p["checkout_url"] is None
    assert world.mandates == []  # nothing issued while waiting
    assert _tick(world)["captured"] == 0  # still waiting
    world.authorise_hold(iid)
    assert _tick(world)["captured"] == 1
    p = world.full(d["purchase_id"])
    assert p["status"] == "payment_pending"
    assert p["payment_mode"] == "hold_capture"
    assert world.mandates[-1].contents.hold_id is not None


def test_hold_tick_never_calls_payments_while_holding_the_control_lock(world: World) -> None:
    """Regression (e2e deadlock): payments holds its lock while delivering events to control, so
    the periodic tick must read hold statuses before taking control's lock."""
    world.add_product(price=200_000)
    iid = _hold_intent(world)  # an open, unauthorised hold: the tick syncs it every time
    world.purchase(iid, world.make_cart())  # and a purchase waiting for it
    seen: list[bool] = []
    real = world.svc.payments.get_hold

    async def spy(hold_id: str) -> Any:
        seen.append(world.svc._lock.locked())
        return await real(hold_id)

    world.svc.payments.get_hold = spy
    try:
        out = _tick(world)
    finally:
        world.svc.payments.get_hold = real
    assert seen == [False]
    assert out["synced"] == 1


def test_hold_wait_times_out_to_redirect(world: World) -> None:
    world.add_product(price=200_000)
    iid = _hold_intent(world)
    d = world.purchase(iid, world.make_cart())
    world.clock.advance(seconds=world.svc.settings.hold_wait_s + 1)
    assert _tick(world)["fallback"] == 1
    p = world.full(d["purchase_id"])
    assert p["status"] == "payment_pending"
    assert p["payment_mode"] == "redirect"
    assert p["checkout_url"]
    assert world.mandates[-1].contents.hold_id is None
    [fb] = _hold_events(world, "hold_fallback_redirect")
    assert fb["payload"]["reason"] == "hold_wait_timeout"


def test_pay_manually_while_waiting_switches_to_redirect(world: World) -> None:
    world.add_product(price=200_000)
    iid = _hold_intent(world)
    d = world.purchase(iid, world.make_cart())
    r = world.client.post(f"/v1/purchases/{d['purchase_id']}/retry-payment", headers=USER_SESSION)
    assert r.status_code == 200, r.text
    p = world.full(d["purchase_id"])
    assert p["payment_mode"] == "redirect"
    assert p["checkout_url"]
    world.authorise_hold(iid)
    assert _tick(world)["captured"] == 0  # no longer waiting: no double payment


def test_approved_purchase_within_hold_is_captured_after_signed_approval(world: World) -> None:
    world.add_product(shop="bazari", price=150_000)  # new merchant: R-APP-2, within budget
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    d = world.purchase(iid, world.make_cart(shop="bazari"))
    assert d["outcome"] == "approval_required"
    assert world.mandates == []
    assert _decide(world, d["approval_id"]).status_code == 200
    pm = world.mandates[-1]
    assert pm.contents.hold_id is not None
    assert pm.contents.approval_id == d["approval_id"]
    assert world.full(d["purchase_id"])["payment_mode"] == "hold_capture"


def test_approved_upgrade_above_the_hold_falls_back_to_redirect(world: World) -> None:
    world.add_product(price=264_000)  # over budget (R-APP-1), above the 2500 hold
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    d = world.purchase(iid, world.make_cart())
    assert _decide(world, d["approval_id"]).status_code == 200
    p = world.full(d["purchase_id"])
    assert p["payment_mode"] == "redirect"
    assert p["checkout_url"]
    assert world.mandates[-1].contents.hold_id is None
    [decision] = _hold_events(world, "hold_capture_decision")
    assert decision["payload"]["plan"] == "redirect"
    assert "R-HOLD-AMOUNT" in [
        h["rule_id"] for h in decision["payload"]["hits"] if h["outcome"] == "deny"
    ]
    assert world.hold_of(iid)["status"] == "authorized"  # untouched, released later


def test_capture_refused_by_payments_falls_back_to_redirect(world: World) -> None:
    world.add_product(price=200_000)
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    world.capture_reject = "hold_not_authorized"
    d = world.purchase(iid, world.make_cart())
    p = world.full(d["purchase_id"])
    assert p["status"] == "payment_pending"
    assert p["payment_mode"] == "redirect"
    assert p["checkout_url"]
    [fb] = _hold_events(world, "hold_fallback_redirect")
    assert fb["payload"]["reason"] == "capture_rejected:hold_not_authorized"


def test_one_capture_per_hold_second_purchase_goes_redirect(world: World) -> None:
    world.add_product(price=100_000)
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    d1 = world.purchase(iid, world.make_cart())
    assert d1["payment_mode"] == "hold_capture"
    # first purchase fails at payment (declined): the intent resumes, the hold is spent
    world.hold_of(iid)["status"] = "captured"
    world.payment_event(d1["purchase_id"], PaymentEventType.DECLINED)
    d2 = world.purchase(iid, world.make_cart())
    assert d2["payment_mode"] == "redirect"


# ------------------------------------------------------------------- release


def test_revoke_releases_the_hold(world: World) -> None:
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    r = world.client.post(f"/v1/mandates/intent/{iid}/revoke", headers=USER_SESSION)
    assert r.status_code == 200
    [rel] = world.hold_releases
    assert rel["contents"]["reason"] == "revoked"
    hold = world.client.get(f"/v1/mandates/intent/{iid}/hold", headers=OPS).json()
    assert hold["status"] == "released"
    assert hold["released"]["amount_minor"] == 250_000
    assert _hold_events(world, "hold_released")


def test_expired_intent_releases_its_hold(world: World) -> None:
    iid = _hold_intent(world, intent_expiry=(T0 + timedelta(hours=2)).isoformat())
    world.authorise_hold(iid)
    world.clock.advance(hours=3)
    portal = world.client.portal
    assert portal is not None
    portal.call(world.svc.sweep)
    assert _tick(world)["released"] == 1
    assert world.hold_releases[-1]["contents"]["reason"] == "expired"


def test_hold_released_when_intent_fulfilled_by_redirect(world: World) -> None:
    world.add_product(price=264_000)
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    d = world.purchase(iid, world.make_cart())
    _decide(world, d["approval_id"])
    world.payment_event(d["purchase_id"], PaymentEventType.PAID)
    assert world.full(d["purchase_id"])["status"] == "completed"
    assert _tick(world)["released"] == 1
    assert world.hold_releases[-1]["contents"]["reason"] == "fulfilled"
    assert _tick(world)["released"] == 0  # idempotent: nothing left to release


def test_paid_event_for_current_capture_mandate_is_adopted_while_authorized(world: World) -> None:
    """Review 3: the capture ran but its response was lost (purchase still `authorized`); the
    PAID event for the purchase's current mandate and amount must be adopted, not ignored."""
    world.add_product(price=200_000)
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    world.payments_lose_response = True
    d = world.purchase(iid, world.make_cart())
    world.payments_lose_response = False
    p = world.full(d["purchase_id"])
    assert p["status"] == "authorized"
    assert p["payment_mode"] == "hold_capture"
    r = world.payment_event(d["purchase_id"], PaymentEventType.PAID)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "processed"
    assert world.full(d["purchase_id"])["status"] in ("paid", "completed")
    events = [e for e in _audit(world) if e["type"] == "payment_event"]
    assert events[-1]["payload"].get("adopted") is True


def test_capture_409_with_existing_payment_adopts_it_instead_of_redirect(world: World) -> None:
    """Review 4: payments says a payment already stands behind the purchase: adopt that payment
    (probe), never issue a second, redirect mandate."""
    world.add_product(price=200_000)
    iid = _hold_intent(world)
    world.authorise_hold(iid)
    world.capture_reject = "active_payment_exists"
    d = world.purchase(iid, world.make_cart())
    p = world.full(d["purchase_id"])
    assert p["status"] in ("paid", "completed")
    assert p["payment_mode"] == "hold_capture"
    assert p["checkout_url"] is None
    assert _hold_events(world, "hold_fallback_redirect") == []
    assert all(m.contents.hold_id is not None for m in world.mandates)
