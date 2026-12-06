"""E2E6 (D12): sign once, authorise one payment hold, then the agent's purchase is paid
automatically from the hold. D5 redirect checkout is the fallback."""

from __future__ import annotations

import harness as hx
import httpx

LAPTOP = ("gadget", "GH-LEN-IP5")  # 1999 + 9 delivery = 2008 GEL, trusted shop
UPGRADE = ("gadget", "GH-HP-PB450")  # 2149 + 9 delivery: over a 2000 budget -> approval (R-APP-1)


def gel(n: int) -> dict:
    return {"amount_minor": n * 100, "currency": "GEL"}


def _hold_events(http: httpx.Client, *needles: str) -> list[dict]:
    return [e for e in hx.chain_for(http, *needles) if e["type"] == "hold_event"]


def _decision(http: httpx.Client, purchase_id: str) -> dict:
    evs = [
        e
        for e in hx.chain_for(http, purchase_id)
        if e["type"] == "hold_event" and e["payload"].get("event") == "hold_capture_decision"
    ]
    assert evs, "no hold_capture_decision audited"
    return evs[-1]["payload"]


def test_a_sign_authorise_hold_run_captured_automatically_no_pay_click(
    http: httpx.Client, user: hx.User
) -> None:
    iid = user.hold_intent(merchants=["gadget"], skus=["GH-LEN-IP5"])
    hold = user.hold(iid)
    assert hold["status"] == "created"
    assert hold["amount"]["amount_minor"] == 250000
    assert "/v1/mock/checkout/" in hold["checkout_url"]
    # the agent never sees the hold
    r = http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}/hold", headers=hx.AGENT_SVC)
    assert r.status_code == 403
    user.authorise_hold(iid)

    rid, evs, run = hx.run_to_end(http, iid)
    assert run["status"] == "finished", run
    assert run["purchase_id"], run
    dec = hx.decisions(evs)[-1]
    assert dec["data"]["outcome"] == "authorized"
    assert dec["data"]["payment_mode"] == "hold_capture"

    # no hx.pay(...) anywhere: the capture pays the merchant
    done = user.wait_purchase(run["purchase_id"], {"completed"})
    assert done["payment_mode"] == "hold_capture"
    assert done["hold_id"] == hold["hold_id"]
    assert done["order_id"]
    assert not done["checkout_url"]
    payment = hx.get_payment(http, done["payment_id"])
    assert payment["status"] == "approved"
    assert payment["hold_id"] == hold["hold_id"]
    assert payment["amount"]["amount_minor"] == 200800
    order = hx.mcp_call("gadget", "get_order", {"order_id": done["order_id"]})
    assert order["paid"]["amount_minor"] == 200800

    h = user.wait_hold(iid, {"captured"})
    assert h["captured"]["amount_minor"] == 200800
    assert h["released"]["amount_minor"] == 250000 - 200800
    assert "R-ALLOW" in {r["rule_id"] for r in done["reasons"]} or any(
        r["outcome"] == "allow" for r in done["reasons"]
    )
    assert _decision(http, done["purchase_id"])["plan"] == "capture"
    hx.assert_audit_ok(http)
    got = hx.types(hx.chain_for(http, rid, iid, done["purchase_id"]))
    for needed in (
        "hold_mandate_issued",
        "hold_event",
        "payment_mandate_issued",
        "checkout_completed",
    ):
        assert needed in got, (needed, sorted(got))
    # the agent timeline says it was paid from the hold
    assert any("დაბლოკილი თანხიდან" in e.get("text_ka", "") for e in evs), [
        e.get("text_ka") for e in evs
    ]


def test_a2_purchase_before_hold_authorisation_waits_then_captures(
    http: httpx.Client, user: hx.User
) -> None:
    iid = user.hold_intent(merchants=["gadget"], skus=["GH-LEN-IP5"])
    _, evs, run = hx.run_to_end(http, iid)
    dec = hx.decisions(evs)[-1]["data"]
    assert dec["outcome"] == "authorized", dec
    assert dec["payment_mode"] == "hold_wait", dec
    p = user.purchase(run["purchase_id"])
    assert p["status"] == "authorized"
    assert p["payment_mode"] == "hold_wait"
    assert not p["payment_id"]
    user.authorise_hold(iid)
    done = user.wait_purchase(p["purchase_id"], {"completed"})  # control's hold tick captures
    assert done["payment_mode"] == "hold_capture"
    assert not done["checkout_url"]
    assert user.wait_hold(iid, {"captured"})["captured"]["amount_minor"] == 200800


def test_b_approved_purchase_within_hold_is_captured(http: httpx.Client, user: hx.User) -> None:
    iid = user.hold_intent(merchants=["gadget"], user_cart_confirmation_required=True)
    user.authorise_hold(iid)
    out = hx.direct_purchase(http, iid, *LAPTOP)["decision"]
    assert out["outcome"] == "approval_required", out
    assert "R-APP-5" in {r["rule_id"] for r in out["reasons"]}
    assert user.decide(out["approval_id"]).status_code == 200
    done = user.wait_purchase(out["purchase_id"], {"completed"})
    assert done["payment_mode"] == "hold_capture"
    assert done["approval_id"] == out["approval_id"]
    assert not done["checkout_url"]
    assert user.wait_hold(iid, {"captured"})["captured"]["amount_minor"] == 200800


def test_c_purchase_above_the_hold_falls_back_to_redirect(
    http: httpx.Client, user: hx.User
) -> None:
    iid = user.hold_intent(merchants=["gadget"], budget_max=gel(2000))
    user.authorise_hold(iid)
    out = hx.direct_purchase(http, iid, *UPGRADE)["decision"]
    assert out["outcome"] == "approval_required"
    assert "R-APP-1" in {r["rule_id"] for r in out["reasons"]}
    assert user.decide(out["approval_id"]).status_code == 200
    p = user.wait_purchase(out["purchase_id"], {"payment_pending"})
    assert p["payment_mode"] == "redirect"
    assert p["checkout_url"]
    assert not p["hold_id"]
    dec = _decision(http, p["purchase_id"])
    assert dec["plan"] == "redirect"
    assert "R-HOLD-AMOUNT" in {h["rule_id"] for h in dec["hits"] if h["outcome"] == "deny"}
    assert user.hold(iid)["status"] == "authorized"  # untouched by the redirect payment
    hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD)
    assert user.wait_purchase(p["purchase_id"], {"completed"})["order_id"]
    # fulfilled by redirect -> the unused hold is released by control
    rel = user.wait_hold(iid, {"released"})
    assert rel["released"]["amount_minor"] == 200000
    assert rel["captured"]["amount_minor"] == 0


def test_d_revoke_releases_the_hold(http: httpx.Client, user: hx.User) -> None:
    iid = user.hold_intent(merchants=["gadget"])
    user.authorise_hold(iid)
    user.revoke(iid)
    h = user.wait_hold(iid, {"released"})
    assert h["released"]["amount_minor"] == 250000
    assert h["captured"]["amount_minor"] == 0
    evs = _hold_events(http, h["hold_id"])
    assert any(e["payload"].get("event") == "hold_released" for e in evs), evs
    hx.assert_audit_ok(http)


def test_e_capture_above_the_hold_is_denied(http: httpx.Client, user: hx.User) -> None:
    """Control never asks for an above-hold capture (R-HOLD-AMOUNT, case c), and payments refuses
    one even when the mandate is genuinely control-signed (unit: capture_exceeds_hold). Here: the
    hold stays usable and no capture happens for a purchase above it."""
    iid = user.hold_intent(merchants=["gadget"], budget_max=gel(2000))
    user.authorise_hold(iid)
    out = hx.direct_purchase(http, iid, *UPGRADE)["decision"]
    assert user.decide(out["approval_id"]).status_code == 200
    p = user.wait_purchase(out["purchase_id"], {"payment_pending"})
    h = user.hold(iid)
    assert h["status"] == "authorized"
    assert h["captured"]["amount_minor"] == 0
    assert not h["capture_payment_id"]
    assert hx.get_payment(http, p["payment_id"])["hold_id"] is None


def test_unauthorised_hold_times_out_to_manual_payment_on_request(
    http: httpx.Client, user: hx.User
) -> None:
    """While waiting for the hold, the user can pay by redirect instead (D5 fallback)."""
    iid = user.hold_intent(merchants=["gadget"], skus=["GH-LEN-IP5"])
    _, _, run = hx.run_to_end(http, iid)
    p = user.purchase(run["purchase_id"])
    assert p["payment_mode"] == "hold_wait"
    r = user.retry_payment(p["purchase_id"])
    assert r.status_code == 200, r.text
    p = user.wait_purchase(p["purchase_id"], {"payment_pending"})
    assert p["payment_mode"] == "redirect"
    assert p["checkout_url"]
    hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD)
    assert user.wait_purchase(p["purchase_id"], {"completed"})["order_id"]
    assert user.wait_hold(iid, {"released"})["captured"]["amount_minor"] == 0
