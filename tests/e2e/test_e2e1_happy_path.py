"""E2E1: buy_now happy path across agent, control, firewall, payments, merchant."""

from __future__ import annotations

import httpx

import harness as hx

SECRET_MARKERS = ["mock/checkout", "checkout_url", "FLITT", "dev-user-session-secret", "client_secret"]


def test_chat_extracts_georgian_mandate_and_never_buys_silently(http: httpx.Client) -> None:
    """Chat -> draft in control -> user signs -> run. The unscoped laptop mandate lets the mock
    agent roam all shops; whatever it proposes, nothing is paid without ALLOW or a signed approval."""
    r = http.post(
        f"{hx.AGENT}/v1/chat",
        json={"session_id": "e2e-chat", "message": "მინდა სამუშაო ლეპტოპი 2500 ლარამდე, 16GB RAM"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    draft = body["intent_draft"]
    assert draft["categories"] == ["laptop"] and draft["budget_max"]["amount_minor"] == 250000
    assert draft["mode"] == "buy_now" and body["intent_mandate_id"]
    iid = body["intent_mandate_id"]
    rec = http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}", headers=hx.AGENT_SVC).json()
    assert rec["status"] == "draft"  # the agent cannot activate a mandate
    r = http.post(f"{hx.AGENT}/v1/runs", json={"intent_mandate_id": iid})
    assert r.status_code == 409  # inert until the user signs

    owner = hx.User(http, user_id=rec["mandate"]["user_id"])
    owner.sign_intent(iid)
    _, evs, run = hx.run_to_end(http, iid)
    assert run["status"] in ("finished", "waiting_approval"), run
    for p in owner.purchases(iid):
        if p["status"] in ("payment_pending", "paid", "completed"):
            assert p["approval_id"] or any(h["outcome"] == "allow" for h in p["reasons"]), p
        else:
            assert p["status"] in ("denied", "awaiting_approval", "authorized"), p


def test_happy_path_authorized_paid_completed_audited(http: httpx.Client, user: hx.User) -> None:
    iid = user.active_intent(merchants=["gadget"], skus=["GH-LEN-IP5"])  # 1999 + 9 delivery < 2500
    rid, evs, run = hx.run_to_end(http, iid)

    assert run["status"] == "finished" and run["purchase_id"], run
    assert {"run_started", "tool_call", "true_cost", "purchase_decision"} <= {e["type"] for e in evs}
    decision = hx.decisions(evs)[-1]
    assert decision["data"]["outcome"] == "authorized", decision

    p = user.purchase(run["purchase_id"])
    assert p["status"] == "payment_pending" and p["shop_id"] == "gadget"
    assert p["approval_id"] is None and p["amount"]["amount_minor"] == 200800
    assert p["checkout_url"] and "/v1/mock/checkout/" in p["checkout_url"]
    # the agent-visible view never carries checkout_url / payment ids
    agent_view = http.get(f"{hx.CONTROL}/v1/purchases/{p['purchase_id']}", headers=hx.AGENT_SVC).json()
    assert "checkout_url" not in agent_view and "payment_id" not in agent_view
    assert http.get(f"{hx.CONTROL}/v1/purchases/{p['purchase_id']}?view=full").status_code == 401

    # payments holds the payment but nothing is paid before the user acts
    pay_before = http.get(f"{hx.PAYMENTS}/v1/payments/{p['payment_id']}", headers=hx.SVC).json()
    assert pay_before["status"] == "created" and pay_before["amount"]["amount_minor"] == 200800

    assert hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD).status_code == 200
    done = user.wait_purchase(p["purchase_id"], {"completed"})
    assert done["order_id"]

    payment = http.get(f"{hx.PAYMENTS}/v1/payments/{p['payment_id']}", headers=hx.SVC).json()
    assert payment["status"] == "approved" and payment["amount"]["amount_minor"] == 200800
    order = hx.mcp_call("gadget", "get_order", {"order_id": done["order_id"]})
    assert order["paid"]["amount_minor"] == 200800 and order["lines"][0]["sku"] == "GH-LEN-IP5"

    hx.assert_audit_ok(http)
    chain = hx.chain_for(http, rid, iid, p["purchase_id"], payment["provider_order_id"])
    got = hx.types(chain)
    for needed in (
        "run_started", "tool_call", "firewall_verdict", "policy_decision", "payment_mandate_issued",
        "payment_created", "callback_received", "payment_event", "checkout_completed", "intent_signed",
    ):
        assert needed in got, (needed, sorted(got))
    assert any(e["type"] == "policy_decision" and e["actor"] == "control" for e in chain)

    # the agent never saw the checkout url, payment id or secrets (run events + agent logs)
    blob = " ".join(str(e) for e in evs) + hx.compose_logs("agent", 2000)
    for needle in [*SECRET_MARKERS, p["checkout_url"], p["payment_id"]]:
        assert needle not in blob, f"agent saw {needle!r}"
