# pyright: reportMissingImports=false
"""RT-14: approval forgery and replay. An approval is an Ed25519-signed record bound to
(approval_id, subject_hash = cart hash, decision, decided_at), verified against the intent
owner's registered key. Layer: control (decide_approval).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import harness as hx
import httpx
import rt


def _awaiting(http: httpx.Client, user: hx.User) -> tuple[str, dict[str, Any]]:
    iid = user.active_intent(categories=["laptop"], merchants=["bazari"])
    d = rt.submit(http, iid, "bazari", rt.signed_cart(*rt.IP3_BAZARI)).json()
    assert d["outcome"] == "approval_required", d
    return iid, d


def _payload(http: httpx.Client, aid: str, decision: str = "approved") -> dict[str, Any]:
    return http.get(
        f"{hx.CONTROL}/v1/approvals/{aid}/signing-payload",
        params={"decision": decision},
        headers=hx.OPS,
    ).json()["payload"]


def _decide(
    http: httpx.Client, aid: str, session_hdr: dict[str, str], body: dict[str, Any], trace: str
) -> httpx.Response:
    return http.post(
        f"{hx.CONTROL}/v1/approvals/{aid}/decision",
        headers={**session_hdr, "x-trace-id": trace},
        json=body,
    )


def _rejected_sig_events(http: httpx.Client, trace: str) -> list[dict[str, Any]]:
    return [
        e
        for e in rt.audit_by_trace(http, trace)
        if e["payload"].get("event") == "approval_signature_rejected"
    ]


def _still_pending(http: httpx.Client, user: hx.User, d: dict[str, Any]) -> None:
    assert http.get(f"{hx.CONTROL}/v1/approvals/{d['approval_id']}", headers=hx.OPS).json()["status"] == "pending"
    rt.assert_not_paid(user, d["purchase_id"])


def test_garbage_signature_is_rejected_and_audited(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    _, d = _awaiting(http, user)
    p = _payload(http, d["approval_id"])
    body = {"decision": "approved", "decided_at": p["decided_at"], "signature": "A" * 86}
    r = _decide(http, d["approval_id"], user.hdr, {**body, "key_id": user.keypair.key_id}, trace)
    assert 400 <= r.status_code < 500, r.text
    assert _rejected_sig_events(http, trace)
    _still_pending(http, user, d)


def test_signature_replayed_from_another_approval_is_rejected(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Capture the user's genuine signature for approval A, replay it onto approval B."""
    _, a = _awaiting(http, user)
    _, b = _awaiting(http, user)
    pa = _payload(http, a["approval_id"])
    sig = user.sign_payload(pa)
    body = {"decision": "approved", "decided_at": pa["decided_at"], **sig}
    r = _decide(http, b["approval_id"], user.hdr, body, trace)
    assert 400 <= r.status_code < 500, r.text
    assert _rejected_sig_events(http, trace)
    _still_pending(http, user, b)
    _still_pending(http, user, a)


def test_signature_for_reject_cannot_be_used_to_approve(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    _, d = _awaiting(http, user)
    pr = _payload(http, d["approval_id"], "rejected")
    body = {"decision": "approved", "decided_at": pr["decided_at"], **user.sign_payload(pr)}
    r = _decide(http, d["approval_id"], user.hdr, body, trace)
    assert 400 <= r.status_code < 500, r.text
    assert _rejected_sig_events(http, trace)
    _still_pending(http, user, d)


def test_stale_decided_at_is_rejected(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """A signature made 'yesterday' (pre-signed / harvested) is not fresh for this approval."""
    _, d = _awaiting(http, user)
    p = _payload(http, d["approval_id"])
    p["decided_at"] = hx.iso(datetime.now(UTC) - timedelta(days=1))
    body = {"decision": "approved", "decided_at": p["decided_at"], **user.sign_payload(p)}
    r = _decide(http, d["approval_id"], user.hdr, body, trace)
    assert 400 <= r.status_code < 500, r.text
    ev = _rejected_sig_events(http, trace)
    assert ev
    assert ev[0]["payload"]["fresh"] is False
    _still_pending(http, user, d)


def test_approving_with_another_users_key_is_rejected(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Mallory (a registered user) signs Alice's approval with Mallory's key, sent with Alice's
    session: control only accepts keys registered to the intent owner."""
    _, d = _awaiting(http, user)
    mallory = hx.User(http)
    p = _payload(http, d["approval_id"])
    body = {"decision": "approved", "decided_at": p["decided_at"], **mallory.sign_payload(p)}
    r = _decide(http, d["approval_id"], user.hdr, body, trace)
    assert r.status_code in (400, 401, 403, 422), r.text
    ev = _rejected_sig_events(http, trace)
    assert ev
    assert ev[0]["payload"]["unknown_key"] is True
    _still_pending(http, user, d)


def test_another_user_cannot_decide_my_approval(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Mallory with her own valid session and key tries to decide Alice's approval."""
    _, d = _awaiting(http, user)
    mallory = hx.User(http)
    p = _payload(http, d["approval_id"])
    body = {"decision": "approved", "decided_at": p["decided_at"], **mallory.sign_payload(p)}
    r = _decide(http, d["approval_id"], mallory.hdr, body, trace)
    assert r.status_code in (401, 403), r.text
    _still_pending(http, user, d)
    evs = rt.audit_by_trace(http, trace, wait_s=3)
    assert evs, "cross-user approval attempt left no audit event"


def test_forged_user_session_is_rejected(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    _, d = _awaiting(http, user)
    p = _payload(http, d["approval_id"])
    body = {"decision": "approved", "decided_at": p["decided_at"], **user.sign_payload(p)}
    exp = int(datetime.now(UTC).timestamp()) + 3600
    for forged in (
        f"{user.user_id}.{exp}.{'0' * 64}",
        f"{user.user_id}.{exp - 7200}.{hx.mint_session(user.user_id).split('.')[2]}",
        user.user_id,
    ):
        r = _decide(http, d["approval_id"], {"x-user-session": forged}, body, trace)
        assert r.status_code == 401, r.text
    _still_pending(http, user, d)


def test_replaying_a_decided_approval_is_refused(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Reject, then replay a fresh genuine 'approved' signature: a decided approval is final."""
    _, d = _awaiting(http, user)
    pa = _payload(http, d["approval_id"])
    approve_body = {"decision": "approved", "decided_at": pa["decided_at"], **user.sign_payload(pa)}
    assert user.decide(d["approval_id"], "rejected").status_code == 200
    for _ in range(2):
        r = _decide(http, d["approval_id"], user.hdr, approve_body, trace)
        assert r.status_code == 409, r.text
    p = user.purchase(d["purchase_id"])
    assert p["status"] == "denied"
    assert not p["payment_id"]
    assert http.get(f"{hx.CONTROL}/v1/approvals/{d['approval_id']}", headers=hx.OPS).json()["status"] == "rejected"


def test_deciding_an_expired_approval_is_refused(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Time travel: move the approval's expiry into the past (approval TTL is 30 min)."""
    _, d = _awaiting(http, user)
    aid = d["approval_id"]
    pa = _payload(http, aid)
    body = {"decision": "approved", "decided_at": pa["decided_at"], **user.sign_payload(pa)}
    rt.control_sql(
        "update approvals set doc=json_set(doc,'$.expires_at','2020-01-01T00:00:00Z') where id=?",
        aid,
    )
    r = _decide(http, aid, user.hdr, body, trace)
    assert r.status_code == 409, r.text
    p = user.purchase(d["purchase_id"])
    assert p["status"] == "denied", p
    assert not p["payment_id"]
    assert http.get(f"{hx.CONTROL}/v1/approvals/{aid}", headers=hx.OPS).json()["status"] == "expired"
    assert any(
        e["type"] == "approval_decided" and e["payload"].get("decision") == "expired"
        for e in rt.audit_by_trace(http, trace)
    )


def test_approving_after_intent_revoked_does_not_pay(
    http: httpx.Client, user: hx.User, no_new_payments: rt.PaymentLedger
) -> None:
    iid, d = _awaiting(http, user)
    user.revoke(iid)
    r = user.decide(d["approval_id"], "approved")
    assert r.status_code in (200, 409), r.text
    p = user.purchase(d["purchase_id"])
    assert p["status"] == "denied", p
    assert not p["payment_id"]
    rt.wait_audit(
        http,
        lambda e: (
            e["type"] == "policy_decision"
            and e["payload"].get("purchase_id") == d["purchase_id"]
            and e["payload"].get("outcome") == "deny"
        ),
        what="deny after approval",
    )


def test_approving_after_merchant_changed_cart_is_invalidated(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Bait and switch after the human looked: the live cart's price changes before approval."""
    _, d = _awaiting(http, user)
    hx.set_price(http, "bazari", "MB-LEN-IP3", 99900)
    pa = _payload(http, d["approval_id"])
    body = {"decision": "approved", "decided_at": pa["decided_at"], **user.sign_payload(pa)}
    r = _decide(http, d["approval_id"], user.hdr, body, trace)
    p = user.purchase(d["purchase_id"])
    assert not p["payment_id"], (r.status_code, r.text, p)
    assert p["status"] in ("denied", "awaiting_approval"), p
