"""Per-service identity at control: token -> service name, actor binding, route allowlists,
authenticated reads with owner filtering, operator-only demo hooks and audit reads."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from contracts.crypto import generate_keypair
from control_svc.auth import DEV_SERVICE_TOKENS, ServiceIdentities, mint_user_session

SHARED_TOKEN = "shared-mesh-token"
SESSION_SECRET = "test-secret"
SVC = {"x-service-token": "test-token"}  # agent
PAY_SVC = {"x-service-token": "test-payments-token"}
PP_SVC = {"x-service-token": "test-postpurchase-token"}
FW_SVC = {"x-service-token": "test-firewall-token"}
OPS = {"x-service-token": "test-web-token"}
ANON = {"x-service-token": ""}
USER_SESSION = {"x-user-session": mint_user_session(SESSION_SECRET, "demo-user", 4_102_444_800)}
SHARED = {"x-service-token": SHARED_TOKEN}
MALLORY = {"x-user-session": mint_user_session(SESSION_SECRET, "mallory", 4_102_444_800)}


def _forbidden_events(world: Any) -> list[dict[str, Any]]:
    return [
        e
        for e in world.client.get("/v1/audit?limit=1000", headers=OPS).json()
        if e["payload"].get("event") == "access_forbidden"
    ]


def _audit(actor: str, **payload: Any) -> dict[str, Any]:
    return {"actor": actor, "type": "tool_call", "payload": payload}


# ------------------------------------------------------------- identity map


def test_identity_map_resolves_each_service_and_rejects_unknown() -> None:
    ids = ServiceIdentities({"agent": "agent-token-1", "web": "web-token-1"})
    assert ids.identify("agent-token-1") == "agent"
    assert ids.identify("web-token-1") == "web"
    assert ids.identify("nope-nope-nope") is None
    assert ids.identify("") is None
    assert ids.identify(None) is None


@pytest.mark.parametrize(
    ("tokens", "shared", "msg"),
    [
        ({"agent": "same-token-x", "web": "same-token-x"}, "", "own token"),
        ({"agent": "shared-mesh-token"}, "shared-mesh-token", "differ from the shared"),
        ({"agent": ""}, "", "at least 8"),
        ({"agent": "short"}, "", "at least 8"),
    ],
)
def test_identity_map_refuses_unsafe_configs(tokens: dict[str, str], shared: str, msg: str) -> None:
    with pytest.raises(ValueError, match=msg):
        ServiceIdentities(tokens, shared_token=shared)


def test_app_refuses_to_start_with_duplicate_identity_tokens(world_factory: Any) -> None:
    with pytest.raises(RuntimeError, match="own token"):
        world_factory(service_token_agent="dup-token-123", service_token_web="dup-token-123")


def test_app_refuses_identity_token_equal_to_shared_token(world_factory: Any) -> None:
    with pytest.raises(RuntimeError, match="differ from the shared"):
        world_factory(service_token_web="shared-mesh-token")


def test_dev_identity_tokens_refused_in_flitt_mode(world_factory: Any) -> None:
    with pytest.raises(RuntimeError, match="SERVICE_TOKEN_AGENT"):
        world_factory(
            payment_provider="flitt",
            service_token="a-real-shared-token",
            user_session_secret="a-real-session-secret",
            service_token_agent=DEV_SERVICE_TOKENS["agent"],
            control_signing_key=generate_keypair().private_key,
        )


def test_shared_mesh_token_is_not_accepted_by_control(world: Any) -> None:
    body = _audit("agent", x=1)
    assert world.client.post("/internal/audit/events", json=body, headers=SHARED).status_code == 401
    assert world.client.post("/v1/purchases", json={}, headers=SHARED).status_code == 401
    assert world.client.get("/v1/mandates/intent", headers=SHARED).status_code == 401
    assert world.client.post("/admin/mock/sweep", headers=SHARED).status_code == 401


# ------------------------------------------------------- audit actor binding


@pytest.mark.parametrize(
    ("headers", "actor"),
    [(SVC, "agent"), (FW_SVC, "firewall"), (PAY_SVC, "payments"), (PP_SVC, "postpurchase")],
)
def test_service_writes_audit_as_itself(world: Any, headers: dict[str, str], actor: str) -> None:
    r = world.client.post("/internal/audit/events", json=_audit(actor, ok=1), headers=headers)
    assert r.status_code == 201, r.text
    assert r.json()["actor"] == actor


@pytest.mark.parametrize("spoofed", ["payments", "firewall", "postpurchase", "web", "user"])
def test_agent_cannot_write_audit_as_another_actor(world: Any, spoofed: str) -> None:
    before = world.svc.audit.length()
    r = world.client.post("/internal/audit/events", json=_audit(spoofed, x=1), headers=SVC)
    assert r.status_code == 403
    events = world.svc.audit.all_events()[before:]
    # the spoofed event is not written; the attempt is recorded by control
    assert [e.actor for e in events] == ["control"]
    assert events[0].payload["acting_service"] == "agent"


@pytest.mark.parametrize("headers", [SVC, FW_SVC, PAY_SVC, PP_SVC, OPS])
def test_nobody_writes_actor_control_over_http(world: Any, headers: dict[str, str]) -> None:
    r = world.client.post("/internal/audit/events", json=_audit("control", x=1), headers=headers)
    assert r.status_code == 403
    assert not any(e.payload.get("x") == 1 for e in world.svc.audit.all_events())
    assert world.client.get("/audit/verify").json()["ok"] is True


# ------------------------------------------------------- route allowlists


def test_purchases_only_from_agent(world: Any) -> None:
    for h in (PP_SVC, PAY_SVC, FW_SVC, OPS):
        assert world.client.post("/v1/purchases", json={}, headers=h).status_code == 403
    assert len(_forbidden_events(world)) == 4


def test_payment_events_only_from_payments(world: Any) -> None:
    for h in (SVC, PP_SVC, FW_SVC, OPS):
        assert world.client.post("/internal/payment-events", json={}, headers=h).status_code == 403
    # payments passes auth and reaches body validation
    assert (
        world.client.post("/internal/payment-events", json={}, headers=PAY_SVC).status_code == 422
    )


def test_intent_drafts_by_service_only_from_agent(world: Any) -> None:
    body = {
        "natural_language_description": "x",
        "categories": ["laptop"],
        "budget_max": {"amount_minor": 1000, "currency": "GEL"},
        "intent_expiry": "2026-12-06T10:00:00Z",
    }
    r = world.client.post("/v1/mandates/intent", json=body, headers=PP_SVC)
    assert r.status_code == 403
    assert world.client.post("/v1/mandates/intent", json=body, headers=SVC).status_code == 201


# ------------------------------------------------------------- refunds


def _completed(world: Any) -> tuple[str, str]:
    world.add_product()
    d = world.purchase(world.create_intent(), world.make_cart())
    world.payment_event(d["purchase_id"])
    return d["purchase_id"], world.full(d["purchase_id"])["order_id"]


def _refund_body(order: str, amount: int = 10_000) -> dict[str, Any]:
    return {
        "order_id": order,
        "amount": {"amount_minor": amount, "currency": "GEL"},
        "reason": "merchant_failure",
    }


def _damaged_body(world: Any, order: str, amount: int = 10_000) -> dict[str, Any]:
    """The only refund shape accepted over HTTP: damaged + auto-triage evidence (D11)."""
    now = world.clock.now
    return {
        "order_id": order,
        "amount": {"amount_minor": amount, "currency": "GEL"},
        "reason": "damaged",
        "damage_evidence": {
            "claim_id": "clm-id-1",
            "basis": "auto_triage",
            "photo_sha256": "ab" * 32,
            "assessment": {
                "status": "ok",
                "matches_order": True,
                "match_confidence": 95,
                "damage_visible": True,
                "damage_type": "casing_dent",
                "damage_confidence": 93,
                "text_in_image": "",
                "summary_ka": "ჩანს დაზიანება",
                "model": "VisionMOCK",
                "assessed_at": now.isoformat(),
            },
            "screening": {"checked": True, "clean": True},
            "delivered_at": (now - timedelta(days=1)).isoformat(),
        },
    }


@pytest.mark.parametrize("headers", [SVC, PAY_SVC, FW_SVC, OPS])
def test_refund_refused_for_services_other_than_postpurchase(
    world: Any, headers: dict[str, str]
) -> None:
    _, order = _completed(world)
    r = world.client.post("/v1/refunds", json=_refund_body(order), headers=headers)
    assert r.status_code == 403
    assert world.refund_mandates == []
    assert "/v1/refunds" in _forbidden_events(world)[-1]["payload"]["what"]


def test_refund_by_postpurchase_only(world: Any) -> None:
    _, order = _completed(world)
    r = world.client.post("/v1/refunds", json=_damaged_body(world, order), headers=PP_SVC)
    assert r.status_code == 200, r.text
    assert r.json()["outcome"] == "approved"
    assert len(world.refund_mandates) == 1


def test_no_user_session_refund_path(world: Any) -> None:
    """No ADR covers user-initiated refunds: even the owner's session is not enough."""
    _, order = _completed(world)
    for hdr in (USER_SESSION, MALLORY, {**USER_SESSION, **SVC}):
        r = world.client.post("/v1/refunds", json=_refund_body(order), headers=hdr)
        assert r.status_code in (401, 403), hdr
    assert world.refund_mandates == []


def test_refund_policy_caps_still_apply_for_postpurchase(world: Any) -> None:
    _, order = _completed(world)  # 2000 GEL captured
    body = _damaged_body(world, order, 999_999_99)
    r = world.client.post("/v1/refunds", json=body, headers=PP_SVC)
    assert r.status_code == 200
    assert r.json()["outcome"] != "approved"
    assert world.refund_mandates == []


# ------------------------------------------------------------- demo hooks


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("post", "/admin/mock/audit/tamper/1"),
        ("post", "/admin/mock/merchants/bazari/trust?trust=known"),
        ("post", "/admin/mock/sweep"),
    ],
)
def test_demo_hooks_require_web_operator_token(world: Any, method: str, path: str) -> None:
    call = getattr(world.client, method)
    assert call(path).status_code == 401
    assert call(path, headers=SVC).status_code == 403  # the agent cannot tamper/trust/sweep
    assert call(path, headers=OPS).status_code == 200
    assert any(e["payload"].get("acting_service") == "agent" for e in _forbidden_events(world))


def test_dev_signer_needs_web_token_and_session(world: Any) -> None:
    body = {"payload": {"a": 1}}
    assert world.client.post("/v1/dev/sign", json=body, headers=USER_SESSION).status_code == 401
    assert world.client.post("/v1/dev/sign", json=body, headers=OPS).status_code == 401
    r = world.client.post("/v1/dev/sign", json=body, headers={**OPS, **USER_SESSION})
    assert r.status_code == 200


# ------------------------------------------------------------------ reads


def _approval(world: Any) -> dict[str, Any]:
    world.add_product(price=270_000)
    d = world.purchase(world.create_intent(), world.make_cart())
    assert d["outcome"] == "approval_required", d
    return d


def test_reads_require_session_or_service_token(world: Any) -> None:
    d = _approval(world)
    intent_id = world.svc.get_purchase(d["purchase_id"]).intent_mandate_id
    paths = [
        "/v1/mandates/intent",
        f"/v1/mandates/intent/{intent_id}",
        f"/v1/mandates/intent/{intent_id}/signing-payload",
        "/v1/approvals",
        f"/v1/approvals/{d['approval_id']}",
        f"/v1/approvals/{d['approval_id']}/signing-payload?decision=approved",
        "/v1/purchases",
        f"/v1/purchases/{d['purchase_id']}",
        "/v1/audit",
        "/v1/audit/stream",
    ]
    for p in paths:
        assert world.client.get(p, headers=ANON).status_code == 401, p
        assert world.client.get(p, headers=SHARED).status_code == 401, p
    for p in paths[:8]:
        assert world.client.get(p, headers=SVC).status_code == 200, p
        assert world.client.get(p, headers=USER_SESSION).status_code == 200, p
        assert world.client.get(p, headers=OPS).status_code == 200, p
        for other in (PAY_SVC, PP_SVC, FW_SVC):  # no cross-user reads for these identities
            assert world.client.get(p, headers=other).status_code == 403, p


def test_session_reads_are_owner_filtered(world: Any) -> None:
    d = _approval(world)
    intent_id = world.svc.get_purchase(d["purchase_id"]).intent_mandate_id
    assert world.client.get("/v1/mandates/intent", headers=MALLORY).json() == []
    assert world.client.get("/v1/approvals", headers=MALLORY).json() == []
    assert world.client.get("/v1/purchases", headers=MALLORY).json() == []
    for p in (
        f"/v1/mandates/intent/{intent_id}",
        f"/v1/mandates/intent/{intent_id}/signing-payload",
        f"/v1/approvals/{d['approval_id']}",
        f"/v1/approvals/{d['approval_id']}/signing-payload?decision=approved",
        f"/v1/purchases/{d['purchase_id']}",
    ):
        assert world.client.get(p, headers=MALLORY).status_code == 403, p
    r = world.client.get("/v1/mandates/intent?user_id=demo-user", headers=MALLORY)
    assert r.status_code == 403
    mine = world.client.get("/v1/mandates/intent", headers=USER_SESSION).json()
    assert [m["mandate"]["id"] for m in mine] == [intent_id]
    assert len(world.client.get("/v1/approvals", headers=USER_SESSION).json()) == 1
    assert any(e["payload"].get("acting_user") == "mallory" for e in _forbidden_events(world))


def test_audit_reads_are_operator_only_and_verify_stays_public(world: Any) -> None:
    for h in (USER_SESSION, SVC, PAY_SVC, PP_SVC, FW_SVC):
        assert world.client.get("/v1/audit", headers=h).status_code in (401, 403)
    assert world.client.get("/v1/audit", headers=OPS).status_code == 200
    v = world.client.get("/audit/verify", headers=ANON)
    assert v.status_code == 200
    assert set(v.json()) == {"ok", "length", "first_bad_seq"}  # a verdict, no event content
