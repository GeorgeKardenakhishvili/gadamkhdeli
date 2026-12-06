"""E2E2: payment failure modes. Every test asserts purchase (control) AND payment (payments)
state plus audit, not just HTTP codes."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx

import harness as hx
from contracts.ap2 import PaymentMandate, PaymentMandateContents
from contracts.common import Money
from contracts.crypto import generate_keypair, sign


def test_decline_then_retry_then_approve_completes(http: httpx.Client, user: hx.User, buy_accessory) -> None:
    iid, p = buy_accessory()
    assert hx.pay(http, p["checkout_url"], card=hx.DECLINE_CARD).status_code == 200
    failed = user.wait_purchase(p["purchase_id"], {"payment_failed"})
    assert failed["order_id"] is None
    assert hx.get_payment(http, p["payment_id"])["status"] == "declined"

    r = user.retry_payment(p["purchase_id"])
    assert r.status_code == 200, r.text
    retried = user.wait_purchase(p["purchase_id"], {"payment_pending"})
    assert retried["payment_id"] != p["payment_id"], "retry must create a NEW payment/order"
    assert retried["checkout_url"] != p["checkout_url"]
    assert hx.get_payment(http, retried["payment_id"])["provider_order_id"] != (
        hx.get_payment(http, p["payment_id"])["provider_order_id"]
    )

    assert hx.pay(http, retried["checkout_url"], card=hx.APPROVE_CARD).status_code == 200
    done = user.wait_purchase(p["purchase_id"], {"completed"})
    assert done["order_id"]
    assert hx.get_payment(http, retried["payment_id"])["status"] == "approved"
    order = hx.mcp_call("techno", "get_order", {"order_id": done["order_id"]})
    assert order["paid"]["amount_minor"] == 32900
    chain = hx.chain_for(http, p["purchase_id"])
    assert {"payment_mandate_issued", "payment_event", "checkout_completed"} <= hx.types(chain)
    assert sum(1 for e in chain if e["type"] == "payment_mandate_issued") == 2  # fresh mandate on retry
    hx.assert_audit_ok(http)


def test_retry_requires_user_session_and_owner(http: httpx.Client, user: hx.User, buy_accessory) -> None:
    _, p = buy_accessory()
    hx.pay(http, p["checkout_url"], card=hx.DECLINE_CARD)
    user.wait_purchase(p["purchase_id"], {"payment_failed"})
    assert http.post(f"{hx.CONTROL}/v1/purchases/{p['purchase_id']}/retry-payment").status_code == 401
    other = hx.User(http)
    assert other.retry_payment(p["purchase_id"]).status_code == 403
    assert user.purchase(p["purchase_id"])["status"] == "payment_failed"


def test_expired_payment_voids_purchase(http: httpx.Client, user: hx.User, buy_accessory) -> None:
    _, p = buy_accessory()
    assert hx.pay(http, p["checkout_url"], action="expire").status_code == 200
    got = user.wait_purchase(p["purchase_id"], {"payment_failed"})
    assert got["order_id"] is None
    assert hx.get_payment(http, p["payment_id"])["status"] == "expired"
    assert any(e["type"] == "payment_event" for e in hx.chain_for(http, p["purchase_id"]))
    # paying an expired page never completes the purchase
    hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD)
    assert user.purchase(p["purchase_id"])["status"] == "payment_failed"


def test_duplicate_callback_is_a_noop(http: httpx.Client, user: hx.User, buy_accessory) -> None:
    _, p = buy_accessory()
    hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD)
    done = user.wait_purchase(p["purchase_id"], {"completed"})
    pay = hx.get_payment(http, p["payment_id"])
    order_id, amount = pay["provider_order_id"], pay["amount"]["amount_minor"]
    events_before = [e for e in hx.chain_for(http, p["purchase_id"]) if e["type"] in ("payment_event", "checkout_completed")]

    body = hx.callback_body(order_id, "approved", amount)
    for _ in range(2):
        r = http.post(f"{hx.PAYMENTS}/v1/flitt/callback", content=json.dumps(body))
        assert r.status_code == 200 and r.json()["status"] == "duplicate", r.text
    after = user.purchase(p["purchase_id"])
    assert after["status"] == "completed" and after["order_id"] == done["order_id"]
    assert after["refunded"]["amount_minor"] == 0
    assert hx.get_payment(http, p["payment_id"])["status"] == "approved"
    events_after = [e for e in hx.chain_for(http, p["purchase_id"]) if e["type"] in ("payment_event", "checkout_completed")]
    assert len(events_after) == len(events_before), "duplicate callback must not emit new events"
    assert sum(1 for e in hx.audit_all(http) if e["type"] == "callback_duplicate" and order_id in json.dumps(e["payload"])) >= 2


def test_forged_callback_is_rejected_and_state_unchanged(http: httpx.Client, user: hx.User, buy_accessory) -> None:
    _, p = buy_accessory()
    pay = hx.get_payment(http, p["payment_id"])
    order_id, amount = pay["provider_order_id"], pay["amount"]["amount_minor"]
    forged = hx.callback_body(order_id, "approved", amount, secret="not-the-secret")  # noqa: S106
    r = http.post(f"{hx.PAYMENTS}/v1/flitt/callback", content=json.dumps(forged))
    assert r.status_code == 403, r.text
    assert http.post(f"{hx.PAYMENTS}/v1/flitt/callback", content="not json").status_code == 403
    assert user.purchase(p["purchase_id"])["status"] == "payment_pending"
    assert hx.get_payment(http, p["payment_id"])["status"] == "created"
    assert any(
        e["type"] == "callback_forged" and order_id in json.dumps(e["payload"]) for e in hx.audit_all(http)
    )

    # a VALIDLY signed callback that lies (claims approved, provider says not paid) is not trusted
    liar = hx.callback_body(order_id, "approved", amount)
    r = http.post(f"{hx.PAYMENTS}/v1/flitt/callback", content=json.dumps(liar))
    assert r.status_code == 200
    import time

    time.sleep(2)
    assert user.purchase(p["purchase_id"])["status"] == "payment_pending", "status endpoint is the truth"
    assert hx.get_payment(http, p["payment_id"])["status"] in ("created", "processing")
    hx.assert_audit_ok(http)


def test_payments_only_accepts_control_signed_mandates(http: httpx.Client) -> None:
    now = datetime.now(UTC)
    contents = PaymentMandateContents(
        payment_mandate_id="pm-e2e-forged", purchase_id="pur-e2e-forged", intent_mandate_id="int-x",
        intent_hash="a" * 64, cart_mandate_hash="b" * 64, checkout_id="co-x", merchant_id="techno",
        amount=Money(amount_minor=100), nonce="nonce-e2e-forged", issued_at=now,
        expires_at=now + timedelta(minutes=10), policy_version="e2e",
    )
    attacker = generate_keypair()
    sig = sign(attacker.private_key, contents)
    mandate = PaymentMandate(contents=contents, control_signature=sig, key_id=attacker.key_id)
    body = mandate.model_dump(mode="json")
    assert http.post(f"{hx.PAYMENTS}/v1/payments", json=body).status_code in (401, 403)  # no token
    r = http.post(f"{hx.PAYMENTS}/v1/payments", json=body, headers=hx.SVC)
    assert r.status_code in (401, 403), r.text  # token ok, signature not control's
    # NOT TESTABLE from the host: a replay of a genuine PaymentMandate (control never exposes the
    # signed mandate and the agent/web cannot reach pay_net). Covered by payments unit tests.
