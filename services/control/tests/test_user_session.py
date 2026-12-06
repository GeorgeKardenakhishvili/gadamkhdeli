"""HMAC-bound AuthMOCK sessions: the agent (service token only) cannot act as the user."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from contracts.crypto import generate_keypair, public_jwk, sign
from control_svc.auth import (
    DEV_USER_SESSION_SECRET,
    mint_user_session,
    verify_user_session,
)
from control_svc.platform import UnauthorizedError

SECRET = "test-secret"
FAR = 4_102_444_800  # 2100-01-01
SVC = {"x-service-token": "test-token"}
OPS = {"x-service-token": "test-web-token"}


def session(user: str = "demo-user", exp: int = FAR, secret: str = SECRET) -> dict[str, str]:
    return {"x-user-session": mint_user_session(secret, user, exp)}


def _forged(world: Any) -> dict[str, dict[str, str]]:
    good = mint_user_session(SECRET, "demo-user", FAR)
    expired = int((world.clock.now - timedelta(minutes=1)).timestamp())
    return {
        "bad_hmac": {"x-user-session": good[:-4] + "0000"},
        "wrong_secret": session(secret="guess"),
        "expired": session(exp=expired),
        "user_swapped": {"x-user-session": good.replace("demo-user", "mallory", 1)},
        "malformed": {"x-user-session": "demo"},
        "plain_user_id": {"x-user-session": "demo-user"},
    }


FORGERIES = ["bad_hmac", "wrong_secret", "expired", "user_swapped", "malformed", "plain_user_id"]


def _approval(world: Any) -> dict[str, Any]:
    world.add_product(price=264_000)
    d = world.purchase(world.create_intent(), world.make_cart())
    assert d["outcome"] == "approval_required"
    return d


def _decision_body(world: Any, approval_id: str, key: Any = None) -> dict[str, Any]:
    body = world.client.get(f"/v1/approvals/{approval_id}/signing-payload?decision=approved").json()
    return {
        "decision": "approved",
        "decided_at": body["payload"]["decided_at"],
        "signature": sign((key or world.user_key).private_key, body["payload"]),
        "key_id": "user-k1",
    }


# ----------------------------------------------------------------- unit


def test_mint_and_verify_round_trip() -> None:
    now = datetime(2026, 12, 5, tzinfo=UTC)
    tok = mint_user_session(SECRET, "demo-user", FAR)
    user, exp, mac = tok.split(".")
    assert (user, int(exp), len(mac)) == ("demo-user", FAR, 64)
    assert verify_user_session(SECRET, tok, now) == "demo-user"


@pytest.mark.parametrize("header", [None, "", "a.b", "u.notint.ff", "u.1.ff"])
def test_verify_rejects_garbage(header: str | None) -> None:
    with pytest.raises(UnauthorizedError):
        verify_user_session(SECRET, header, datetime(2026, 12, 5, tzinfo=UTC))


def test_user_id_with_dot_cannot_be_minted() -> None:
    with pytest.raises(ValueError, match="must not contain"):
        mint_user_session(SECRET, "a.b", FAR)


# ------------------------------------------------------- forged sessions


@pytest.mark.parametrize("forgery", FORGERIES)
def test_forged_session_cannot_decide_approval(world: Any, forgery: str) -> None:
    d = _approval(world)
    r = world.client.post(
        f"/v1/approvals/{d['approval_id']}/decision",
        json=_decision_body(world, d["approval_id"]),
        headers=_forged(world)[forgery],
    )
    assert r.status_code == 401
    assert r.headers["content-type"].startswith("application/problem+json")
    assert world.client.get(f"/v1/approvals/{d['approval_id']}").json()["status"] == "pending"
    assert world.mandates == []


@pytest.mark.parametrize("forgery", FORGERIES)
def test_forged_session_cannot_register_key(world: Any, forgery: str) -> None:
    k = generate_keypair()
    r = world.client.post(
        "/v1/users/keys",
        json={
            "user_id": "demo-user",
            "public_key_jwk": public_jwk(k.public_key, "evil").model_dump(),
        },
        headers=_forged(world)[forgery],
    )
    assert r.status_code == 401
    assert world.svc.store.user_key("evil") is None


@pytest.mark.parametrize("forgery", FORGERIES)
def test_forged_session_cannot_use_dev_signer(world: Any, forgery: str) -> None:
    r = world.client.post(
        "/v1/dev/sign", json={"payload": {"a": 1}}, headers={**OPS, **_forged(world)[forgery]}
    )
    assert r.status_code == 401


def test_other_users_valid_session_is_forbidden(world: Any) -> None:
    d = _approval(world)
    mallory = session("mallory")
    r = world.client.post(
        f"/v1/approvals/{d['approval_id']}/decision",
        json=_decision_body(world, d["approval_id"]),
        headers=mallory,
    )
    assert r.status_code == 403
    # Red-team finding: the cross-user attempt itself is audited (not only bad signatures).
    forbidden = [
        e
        for e in world.client.get("/v1/audit", headers=OPS).json()
        if e["payload"].get("event") == "access_forbidden"
    ]
    assert forbidden
    assert forbidden[-1]["payload"]["acting_user"] == "mallory"
    assert forbidden[-1]["payload"]["subject"] == d["approval_id"]
    k = generate_keypair()
    r = world.client.post(
        "/v1/users/keys",
        json={
            "user_id": "demo-user",
            "public_key_jwk": public_jwk(k.public_key, "m2").model_dump(),
        },
        headers=mallory,
    )
    assert r.status_code == 403
    r = world.client.post(
        "/v1/dev/sign",
        json={"payload": {"a": 1}, "user_id": "demo-user"},
        headers={**OPS, **mallory},
    )
    assert r.status_code == 403
    pid = d["purchase_id"]
    assert world.client.get(f"/v1/purchases/{pid}?view=full", headers=mallory).status_code == 403
    assert world.client.get("/v1/purchases?view=full", headers=mallory).json() == []
    intent_id = world.svc.get_purchase(pid).intent_mandate_id
    r = world.client.post(f"/v1/mandates/intent/{intent_id}/revoke", headers=mallory)
    assert r.status_code == 403


# ------------------------------------------------- agent with service token


def test_agent_with_service_token_cannot_register_keys(world: Any) -> None:
    k = generate_keypair()
    r = world.client.post(
        "/v1/users/keys",
        json={
            "user_id": "demo-user",
            "public_key_jwk": public_jwk(k.public_key, "agent").model_dump(),
        },
        headers=SVC,
    )
    assert r.status_code == 401


def test_agent_with_service_token_cannot_decide_approvals(world: Any) -> None:
    d = _approval(world)
    r = world.client.post(
        f"/v1/approvals/{d['approval_id']}/decision",
        json=_decision_body(world, d["approval_id"]),
        headers=SVC,
    )
    assert r.status_code == 401
    assert world.mandates == []


def test_agent_with_service_token_cannot_sign_or_mock_sign(world: Any) -> None:
    intent_id = world.create_intent(sign_it=False)
    payload = world.client.get(f"/v1/mandates/intent/{intent_id}/signing-payload").json()
    r = world.client.post(
        f"/v1/mandates/intent/{intent_id}/sign",
        json={
            "signature": sign(world.user_key.private_key, payload["payload"]),
            "key_id": "user-k1",
        },
        headers=SVC,
    )
    assert r.status_code == 401
    # the agent's identity is known but the signer is web-only: 403 (and audited)
    assert world.client.post("/v1/dev/sign", json={"payload": {}}, headers=SVC).status_code == 403
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "draft"


def test_agent_drafts_for_user_but_only_owner_session_activates(world: Any) -> None:
    body = {
        "natural_language_description": "x",
        "categories": ["laptop"],
        "budget_max": {"amount_minor": 1000, "currency": "GEL"},
        "intent_expiry": (world.clock.now + timedelta(days=1)).isoformat(),
    }
    r = world.client.post("/v1/mandates/intent", json=body, headers={**SVC, "x-user-id": "mallory"})
    assert r.status_code == 201
    rec = r.json()
    assert rec["mandate"]["user_id"] == "mallory"
    assert rec["status"] == "draft"
    payload = world.client.get(f"/v1/mandates/intent/{rec['mandate']['id']}/signing-payload").json()
    r = world.client.post(
        f"/v1/mandates/intent/{rec['mandate']['id']}/sign",
        json={
            "signature": sign(world.user_key.private_key, payload["payload"]),
            "key_id": "user-k1",
        },
        headers=session("demo-user"),
    )
    assert r.status_code == 403


def test_web_session_creates_draft_for_session_user(world: Any) -> None:
    body = {
        "natural_language_description": "x",
        "categories": ["laptop"],
        "budget_max": {"amount_minor": 1000, "currency": "GEL"},
        "intent_expiry": (world.clock.now + timedelta(days=1)).isoformat(),
    }
    r = world.client.post(
        "/v1/mandates/intent", json=body, headers={**session("demo-user"), "x-user-id": "mallory"}
    )
    assert r.json()["mandate"]["user_id"] == "demo-user"
    bad = world.client.post("/v1/mandates/intent", json=body, headers=_forged(world)["bad_hmac"])
    assert bad.status_code == 401


# ------------------------------------------------------------- startup


def test_dev_default_secret_refused_in_flitt_mode(tmp_path: Any) -> None:
    from control_svc.main import create_app
    from control_svc.settings import Settings

    s = Settings(
        data_dir=str(tmp_path),
        db_url=f"sqlite:///{tmp_path}/c.db",
        payment_provider="flitt",
        background_tasks=False,
        control_signing_key=generate_keypair().private_key,
    )
    assert s.uses_dev_session_secret
    with pytest.raises(RuntimeError, match="USER_SESSION_SECRET"):
        create_app(s)


def test_dev_default_secret_allowed_in_mock_mode_with_warning(
    tmp_path: Any, caplog: pytest.LogCaptureFixture
) -> None:
    from control_svc.main import create_app
    from control_svc.settings import Settings

    s = Settings(
        data_dir=str(tmp_path),
        db_url=f"sqlite:///{tmp_path}/c.db",
        background_tasks=False,
        control_signing_key=generate_keypair().private_key,
    )
    app = create_app(s)
    assert app.state.settings.user_session_secret.get_secret_value() == DEV_USER_SESSION_SECRET
