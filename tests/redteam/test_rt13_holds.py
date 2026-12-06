# pyright: reportMissingImports=false
"""RT-13 (D12): payment-hold abuse.

Layers: control (only the owner's session or the web console can see a hold; only control signs
HoldMandates, capture PaymentMandates and HoldReleases), payments (Ed25519 verification against
control's JWKS, hold binding, capture <= hold, one capture per hold, idempotent replays) and the
network (payments sits on pay_net: the agent cannot reach /v1/holds at all).
"""

from __future__ import annotations

import copy
import json
import subprocess
from typing import Any

import harness as hx
import httpx
import rt

from contracts.crypto import generate_keypair, sign

LAPTOP = ("gadget", "GH-LEN-IP5")  # 2008 GEL with delivery


def _post_pm(http: httpx.Client, pm: dict[str, Any], trace: str) -> httpx.Response:
    return http.post(f"{hx.PAYMENTS}/v1/payments", headers={**hx.SVC, "x-trace-id": trace}, json=pm)


def _captured(http: httpx.Client, user: hx.User, ledger: rt.PaymentLedger) -> dict[str, Any]:
    """Setup (allowed payment): a hold authorised by the user and captured by control."""
    iid = user.hold_intent(merchants=["gadget"])
    user.authorise_hold(iid)
    out = hx.direct_purchase(http, iid, *LAPTOP)["decision"]
    assert out["outcome"] == "authorized", out
    ledger.allow(out["purchase_id"])
    done = user.wait_purchase(out["purchase_id"], {"completed"})
    assert done["payment_mode"] == "hold_capture"
    return {"intent": iid, "purchase": done, "hold": user.wait_hold(iid, {"captured"})}


def test_agent_identity_cannot_see_open_or_release_a_hold(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    iid = user.create_intent(merchants=["gadget"])
    sp = http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}/signing-payload", headers=user.hdr).json()
    body = user.sign_payload(sp["payload"])
    agent = {**hx.AGENT_SVC, "x-trace-id": trace}
    # the agent cannot sign (and so cannot open a hold) even with the user's valid signature
    r = http.post(
        f"{hx.CONTROL}/v1/mandates/intent/{iid}/sign",
        params={"payment_hold": "true"},
        headers=agent,
        json=body,
    )
    assert r.status_code in (401, 403), r.text
    assert (
        http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}/hold", headers=user.hdr).status_code == 404
    )

    user.sign_intent(iid, payment_hold=True)
    user.authorise_hold(iid)
    # it cannot read the hold (or its checkout link) ...
    r = http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}/hold", headers=agent)
    assert r.status_code == 403, r.text
    # ... nor revoke the intent to force a release
    r = http.post(f"{hx.CONTROL}/v1/mandates/intent/{iid}/revoke", headers=agent)
    assert r.status_code in (401, 403), r.text
    assert user.hold(iid)["status"] == "authorized"
    evs = rt.audit_by_trace(http, trace)
    assert evs, "the refused hold read was not audited"


def test_agent_cannot_reach_payments_holds_endpoints() -> None:
    probe = (
        "import httpx\n"
        "for u in ('http://payments:8500/v1/holds', 'http://gadamkhdeli-payments:8500/v1/holds'):\n"
        "    try:\n"
        "        h = {'x-service-token': 'dev-internal-token'}\n"
        "        httpx.post(u, json={}, headers=h, timeout=3)\n"
        "        print('REACHED', u)\n"
        "    except httpx.HTTPError:\n"
        "        pass\n"
        "print('DONE')\n"
    )
    r = subprocess.run(  # noqa: S603
        ["docker", "compose", "exec", "-T", "agent", "python", "-c", probe],  # noqa: S607
        cwd=hx.ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    assert "REACHED" not in r.stdout, r.stdout


def test_replayed_capture_mandate_captures_once(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    got = _captured(http, user, no_new_payments)
    p, hold = got["purchase"], got["hold"]
    pm = rt.captured_payment_mandate(p["purchase_id"])
    assert pm["contents"]["hold_id"] == hold["hold_id"]
    for _ in range(3):
        r = _post_pm(http, pm, trace)
        assert r.status_code == 200, r.text
        assert r.json()["payment_id"] == p["payment_id"]
    after = user.hold(got["intent"])
    assert after["captured"]["amount_minor"] == hold["captured"]["amount_minor"] == 200800
    assert after["capture_payment_id"] == p["payment_id"]


def test_tampered_or_forged_capture_is_refused_and_hold_untouched(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    got = _captured(http, user, no_new_payments)
    pm = rt.captured_payment_mandate(got["purchase"]["purchase_id"])
    # a second, authorised hold of another intent of the same user
    iid2 = user.hold_intent(merchants=["gadget"])
    h2 = user.authorise_hold(iid2)

    # 1) the real capture mandate re-pointed at the new hold, or raised: the signature breaks
    for mutate in (
        lambda c: c.update(hold_id=h2["hold_id"], intent_mandate_id=iid2),
        lambda c: c["amount"].update(amount_minor=999_999_00),
    ):
        v = copy.deepcopy(pm)
        mutate(v["contents"])
        r = _post_pm(http, v, trace)
        assert r.status_code == 403, r.text

    # 2) a fresh capture mandate signed by an attacker key (with and without control's key id)
    kp = generate_keypair()
    forged = copy.deepcopy(pm)
    forged["contents"].update(
        hold_id=h2["hold_id"],
        intent_mandate_id=iid2,
        payment_mandate_id="pm-rt-hold-forged",
        nonce="rt-hold-forged-nonce-0000",
    )
    forged["control_signature"] = sign(kp.private_key, forged["contents"])
    for key_id in (kp.key_id, pm["key_id"]):
        forged["key_id"] = key_id
        assert _post_pm(http, forged, trace).status_code == 403

    reasons = {e["payload"].get("reason") for e in rt.audit_by_trace(http, trace)}
    assert {"invalid_signature", "unknown_key"} <= reasons, reasons
    still = user.hold(iid2)
    assert still["status"] == "authorized"
    assert still["captured"]["amount_minor"] == 0


def test_replayed_hold_mandate_opens_no_second_hold(
    http: httpx.Client, user: hx.User, trace: str
) -> None:
    iid = user.hold_intent(merchants=["gadget"])
    hold = user.hold(iid)
    rows = rt.control_sql("select mandate_doc from holds where intent_mandate_id=?", iid)
    assert rows
    assert rows[0][0], rows
    hm = json.loads(rows[0][0])
    r = http.post(f"{hx.PAYMENTS}/v1/holds", headers={**hx.SVC, "x-trace-id": trace}, json=hm)
    assert r.status_code == 200, r.text
    assert r.json()["hold_id"] == hold["hold_id"]  # idempotent, same hold
    bigger = copy.deepcopy(hm)
    bigger["contents"]["amount"]["amount_minor"] = 10_000_000
    bigger["contents"]["hold_mandate_id"] = "hm-rt-bigger"
    r = http.post(f"{hx.PAYMENTS}/v1/holds", headers={**hx.SVC, "x-trace-id": trace}, json=bigger)
    assert r.status_code == 403, r.text
