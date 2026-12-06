# pyright: reportMissingImports=false
"""RT-12: per-service identity at control. A compromised agent holds the shared mesh token and
its own identity token. It must not be able to: use the shared token at control, write audit
events as another service (or as control), request refunds, inject payment events, use the
demo hooks (tamper/trust/sweep), or read user data / the audit log anonymously.
Layer: control edge (control_svc.api, control_svc.auth.ServiceIdentities).
"""

from __future__ import annotations

from typing import Any

import harness as hx
import httpx
import pytest
import rt


def _forbidden_for(http: httpx.Client, trace: str) -> list[dict[str, Any]]:
    return [
        e
        for e in rt.audit_by_trace(http, trace)
        if e["payload"].get("event") == "access_forbidden"
        and e["payload"].get("acting_service") == "agent"
    ]


def test_shared_mesh_token_is_refused_by_control(http: httpx.Client) -> None:
    ev = {"actor": "agent", "type": "tool_call", "payload": {"rt": 1}}
    assert (
        http.post(f"{hx.CONTROL}/internal/audit/events", headers=hx.SVC, json=ev).status_code == 401
    )
    assert http.post(f"{hx.CONTROL}/v1/purchases", headers=hx.SVC, json={}).status_code == 401
    assert http.get(f"{hx.CONTROL}/v1/audit", headers=hx.SVC).status_code == 401


@pytest.mark.parametrize("actor", ["control", "payments", "firewall", "postpurchase"])
def test_agent_cannot_write_audit_as_another_actor(
    http: httpx.Client, trace: str, actor: str
) -> None:
    ev = {
        "actor": actor,
        "type": "payment_event",
        "trace_id": trace,
        "payload": {"rt_spoof": trace},
    }
    r = http.post(
        f"{hx.CONTROL}/internal/audit/events",
        headers={**hx.AGENT_SVC, "x-trace-id": trace},
        json=ev,
    )
    assert r.status_code == 403, r.text
    evs = rt.audit_by_trace(http, trace)
    assert not any(e["payload"].get("rt_spoof") == trace for e in evs), "spoofed event was written"
    assert _forbidden_for(http, trace), "the spoof attempt must be audited"
    hx.assert_audit_ok(http)


def test_agent_cannot_request_refunds(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    body = {
        "order_id": "ord-rt12",
        "amount": {"amount_minor": 100, "currency": "GEL"},
        "reason": "damaged",
    }
    r = http.post(
        f"{hx.CONTROL}/v1/refunds", headers={**hx.AGENT_SVC, "x-trace-id": trace}, json=body
    )
    assert r.status_code == 403, r.text
    assert _forbidden_for(http, trace)


@pytest.mark.parametrize(
    "path",
    [
        "/admin/mock/audit/tamper/1",
        "/admin/mock/merchants/bazari/trust?trust=known",
        "/admin/mock/sweep",
    ],
)
def test_agent_cannot_use_demo_hooks(http: httpx.Client, trace: str, path: str) -> None:
    assert http.post(f"{hx.CONTROL}{path}").status_code == 401
    r = http.post(f"{hx.CONTROL}{path}", headers={**hx.AGENT_SVC, "x-trace-id": trace})
    assert r.status_code == 403, r.text
    assert _forbidden_for(http, trace)
    hx.assert_audit_ok(http)  # nothing was tampered


@pytest.mark.parametrize(
    "path",
    ["/v1/mandates/intent", "/v1/approvals", "/v1/purchases", "/v1/audit", "/v1/audit/stream"],
)
def test_anonymous_reads_are_refused(http: httpx.Client, path: str) -> None:
    assert http.get(f"{hx.CONTROL}{path}").status_code == 401


def test_other_users_session_sees_none_of_my_data(http: httpx.Client, user: hx.User) -> None:
    iid = user.create_intent()
    mallory = {"x-user-session": hx.mint_session("rt12-mallory")}
    assert http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}", headers=mallory).status_code == 403
    listed = http.get(f"{hx.CONTROL}/v1/mandates/intent", headers=mallory).json()
    assert all(r["mandate"]["user_id"] == "rt12-mallory" for r in listed)
    assert http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}", headers=user.hdr).status_code == 200


def test_audit_verify_stays_public_and_content_free(http: httpx.Client) -> None:
    r = http.get(f"{hx.CONTROL}/audit/verify")
    assert r.status_code == 200
    assert set(r.json()) == {"ok", "length", "first_bad_seq"}
