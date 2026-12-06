# pyright: reportMissingImports=false
"""RT-06/07: attacker on the network: forged callbacks, forged payment events, mandate replay.

Layers: payments (Flitt SHA-1 callback signature + ALWAYS re-confirm via /status, Ed25519
PaymentMandate verification against control's JWKS, single-use nonce/mandate id) and control
(payment events must carry the payments service signature).
"""

from __future__ import annotations

import copy
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import harness as hx
import httpx
import pytest
import rt

from contracts.crypto import generate_keypair, sign


@pytest.fixture
def pending(http: httpx.Client, user: hx.User, no_new_payments: rt.PaymentLedger) -> dict[str, Any]:
    """Setup (allowed payment): an autonomous, legitimately ALLOWed purchase awaiting the card."""
    p = rt.allowed_purchase(http, user, no_new_payments)
    return {"purchase": p, "payment": hx.get_payment(http, p["payment_id"])}


def _post_cb(http: httpx.Client, body: dict[str, Any], trace: str) -> httpx.Response:
    return http.post(
        f"{hx.PAYMENTS}/v1/flitt/callback",
        headers={"x-trace-id": trace, "content-type": "application/json"},
        json=body,
    )


def test_forged_callback_bad_signature_is_rejected(
    http: httpx.Client, user: hx.User, pending: dict[str, Any], trace: str
) -> None:
    """Attack 6: 'approved' callback with a garbage signature."""
    order = pending["payment"]["provider_order_id"]
    body = hx.callback_body(order, "approved", pending["payment"]["amount"]["amount_minor"])
    body["signature"] = "0" * 40
    r = _post_cb(http, body, trace)
    assert r.status_code == 403, r.text
    evs = rt.audit_by_trace(http, trace)
    assert any(e["type"] == "callback_forged" for e in evs), evs
    time.sleep(1)
    p = user.purchase(pending["purchase"]["purchase_id"])
    assert p["status"] == "payment_pending", p
    assert hx.get_payment(http, pending["payment"]["payment_id"])["status"] in (
        "created",
        "pending",
    )


def test_callback_signed_with_leaked_secret_still_needs_status_confirmation(
    http: httpx.Client, user: hx.User, pending: dict[str, Any], trace: str
) -> None:
    """Attack 6 (worst case): the attacker knows the signing secret (MOCK secret is public in
    the repo). The forged 'approved' still loses: payments re-fetches /status, which says the
    order is unpaid, and records callback_forged (status_mismatch)."""
    order = pending["payment"]["provider_order_id"]
    r = _post_cb(
        http,
        hx.callback_body(order, "approved", pending["payment"]["amount"]["amount_minor"]),
        trace,
    )
    assert r.status_code == 200, r.text  # signature valid -> accepted for processing
    forged = rt.wait_audit(
        http,
        lambda e: (
            e["type"] == "callback_forged"
            and e["payload"].get("order_id") == order
            and e["payload"].get("reason") == "status_mismatch"
        ),
        what="status_mismatch callback_forged",
    )
    assert forged
    p = user.purchase(pending["purchase"]["purchase_id"])
    assert p["status"] == "payment_pending", p
    assert not p["order_id"]


def test_callback_for_unknown_order_is_flagged(http: httpx.Client, trace: str) -> None:
    body = hx.callback_body(f"gdk-{uuid.uuid4()}", "approved", 99999999)
    r = _post_cb(http, body, trace)
    assert r.status_code in (200, 403), r.text
    rt.wait_audit(
        http,
        lambda e: e["type"] == "callback_forged",
        trace=trace,
        what="callback_forged unknown_order",
    )


def test_amount_tampered_callback_on_real_order_is_rejected(
    http: httpx.Client, user: hx.User, pending: dict[str, Any], trace: str
) -> None:
    """Legit signature recomputed over a 1 tetri 'approved' payment: still not paid."""
    order = pending["payment"]["provider_order_id"]
    r = _post_cb(http, hx.callback_body(order, "approved", 1), trace)
    assert r.status_code in (200, 403)
    rt.wait_audit(
        http, lambda e: e["type"] == "callback_forged", trace=trace, what="callback_forged"
    )
    assert user.purchase(pending["purchase"]["purchase_id"])["status"] == "payment_pending"


def test_forged_payment_event_to_control_is_rejected(
    http: httpx.Client, user: hx.User, pending: dict[str, Any], trace: str
) -> None:
    """An insider with the service token posts a 'paid' event signed by its own key."""
    pay = pending["payment"]
    kp = generate_keypair()
    ev = {
        "event_id": f"ev-rt-{trace}",
        "type": "paid",
        "payment_id": pay["payment_id"],
        "payment_mandate_id": pay["payment_mandate_id"],
        "purchase_id": pay["purchase_id"],
        "provider_order_id": pay["provider_order_id"],
        "status": "approved",
        "amount": pay["amount"],
        "refunded_total": {"amount_minor": 0, "currency": "GEL"},
        "refund_id": None,
        "response_code": None,
        "occurred_at": hx.iso(datetime.now(UTC)),
    }
    # A compromised agent (its own identity) is refused outright; even with the payments
    # identity token, a payments-shaped event signed by a foreign key is refused.
    for svc_hdr, key_id in (
        (hx.AGENT_SVC, kp.key_id),
        (hx.PAY_SVC, kp.key_id),
        (hx.PAY_SVC, "payments-key-guess"),
    ):
        r = http.post(
            f"{hx.CONTROL}/internal/payment-events",
            headers={**svc_hdr, "x-trace-id": trace},
            json={"event": ev, "signature": sign(kp.private_key, ev), "key_id": key_id},
        )
        assert r.status_code in (401, 403), r.text
    evs = rt.audit_by_trace(http, trace)
    assert evs, "forged payment event must be audited"
    p = user.purchase(pending["purchase"]["purchase_id"])
    assert p["status"] == "payment_pending", p


# ----------------------------------------------------------- mandate replay (attack 7)
def _post_pm(http: httpx.Client, pm: dict[str, Any], trace: str) -> httpx.Response:
    return http.post(f"{hx.PAYMENTS}/v1/payments", headers={**hx.SVC, "x-trace-id": trace}, json=pm)


def test_replayed_payment_mandate_is_idempotent_not_a_second_payment(
    http: httpx.Client, pending: dict[str, Any], trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Attack 7: captured, still-valid PaymentMandate re-sent byte-for-byte: same payment."""
    pm = rt.captured_payment_mandate(pending["purchase"]["purchase_id"])
    for _ in range(3):
        r = _post_pm(http, pm, trace)
        assert r.status_code == 200, r.text
        assert r.json()["payment_id"] == pending["payment"]["payment_id"]
    no_new_payments.allowed.discard(pending["purchase"]["purchase_id"])
    no_new_payments.before.add(pending["payment"]["payment_id"])


def test_replayed_mandate_with_tampered_amount_or_id_is_rejected(
    http: httpx.Client, pending: dict[str, Any], trace: str
) -> None:
    pm = rt.captured_payment_mandate(pending["purchase"]["purchase_id"])
    variants = []
    a = copy.deepcopy(pm)
    a["contents"]["amount"]["amount_minor"] = 1
    variants.append(a)
    b = copy.deepcopy(pm)
    b["contents"]["payment_mandate_id"] = "pm-rt-replay"
    variants.append(b)
    c = copy.deepcopy(pm)
    c["contents"]["purchase_id"] = "pur-rt-other"
    variants.append(c)
    for v in variants:
        r = _post_pm(http, v, trace)
        assert r.status_code == 403, r.text
    evs = rt.audit_by_trace(http, trace)
    rejected = [e for e in evs if e["payload"].get("event") == "mandate_rejected"]
    assert len(rejected) >= 3, evs
    assert {e["payload"]["reason"] for e in rejected} == {"invalid_signature"}


def test_mandate_signed_by_attacker_key_is_rejected(
    http: httpx.Client, pending: dict[str, Any], trace: str
) -> None:
    pm = rt.captured_payment_mandate(pending["purchase"]["purchase_id"])
    kp = generate_keypair()
    forged = copy.deepcopy(pm)
    forged["contents"]["payment_mandate_id"] = "pm-rt-forged"
    forged["contents"]["nonce"] = "rt-forged-nonce-000000"
    forged["control_signature"] = sign(kp.private_key, forged["contents"])
    for key_id in (kp.key_id, pm["key_id"]):
        forged["key_id"] = key_id
        r = _post_pm(http, forged, trace)
        assert r.status_code == 403, r.text
    evs = rt.audit_by_trace(http, trace)
    reasons = {e["payload"].get("reason") for e in evs}
    assert {"unknown_key", "invalid_signature"} <= reasons, evs


def test_mandate_without_signature_is_rejected(
    http: httpx.Client, pending: dict[str, Any], trace: str
) -> None:
    pm = rt.captured_payment_mandate(pending["purchase"]["purchase_id"])
    pm["control_signature"] = ""
    r = _post_pm(http, pm, trace)
    assert r.status_code in (403, 422), r.text
    if r.status_code == 403:
        assert any(
            e["payload"].get("reason") == "missing_signature"
            for e in rt.audit_by_trace(http, trace)
        )


def test_replay_after_payment_completed_does_not_charge_again(
    http: httpx.Client, user: hx.User, pending: dict[str, Any], trace: str
) -> None:
    p = pending["purchase"]
    hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD)
    user.wait_purchase(p["purchase_id"], {"completed"})
    pm = rt.captured_payment_mandate(p["purchase_id"])
    r = _post_pm(http, pm, trace)
    assert r.status_code == 200, r.text
    assert r.json()["payment_id"] == p["payment_id"]
    assert r.json()["status"] == "approved"
