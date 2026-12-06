"""Audit client: best-effort POST to control with 2 quick retries, never raises."""

from __future__ import annotations

import json

import httpx
import respx

from contracts.audit import AuditEventIn, AuditEventType
from firewall_svc.audit import ControlAudit

URL = "http://control.test/internal/audit/events"


def _event() -> AuditEventIn:
    return AuditEventIn(
        actor="firewall",
        type=AuditEventType.FIREWALL_VERDICT,
        trace_id="trace-1",
        payload={"kind": "content", "verdict": "clean", "confidence_pct": 95},
    )


@respx.mock
async def test_posts_event_with_service_token_and_trace() -> None:
    route = respx.post(URL).mock(return_value=httpx.Response(201, json={"seq": 1}))
    async with httpx.AsyncClient() as client:
        await ControlAudit(client, "http://control.test/", "tok").emit(_event())
    req = route.calls.last.request
    assert req.headers["x-service-token"] == "tok"
    assert req.headers["x-trace-id"] == "trace-1"
    body = json.loads(req.content)
    assert body["type"] == "firewall_verdict"
    assert body["payload"]["confidence_pct"] == 95


@respx.mock
async def test_retries_then_succeeds() -> None:
    route = respx.post(URL).mock(
        side_effect=[httpx.Response(503), httpx.ConnectError("down"), httpx.Response(201)]
    )
    async with httpx.AsyncClient() as client:
        await ControlAudit(client, "http://control.test", "tok", backoff_s=0).emit(_event())
    assert route.call_count == 3


@respx.mock
async def test_gives_up_silently_after_two_retries() -> None:
    route = respx.post(URL).mock(return_value=httpx.Response(500))
    async with httpx.AsyncClient() as client:
        await ControlAudit(client, "http://control.test", "tok", backoff_s=0).emit(_event())
    assert route.call_count == 3


def test_app_writes_to_control_with_the_firewall_identity_token() -> None:
    """Control binds audit actors to per-service tokens; the shared mesh token is refused."""
    from firewall_svc.main import create_app
    from firewall_svc.settings import Settings

    settings = Settings(
        judge_llm_provider="mock",
        audit_enabled=True,
        service_token="shared-mesh-token",
        service_token_firewall="fw-identity-token",
    )
    app = create_app(settings=settings)
    sink = app.state.audit
    assert isinstance(sink, ControlAudit)
    assert sink.service_token == "fw-identity-token"
