"""CTL2: intent mandates, user keys, merchant registry, lifecycle, expiry sweeper."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from contracts.ap2 import IntentStatus
from contracts.crypto import generate_keypair, public_jwk, sign
from contracts.policy import PurchaseStatus
from control_svc.auth import mint_user_session
from control_svc.lifecycle import (
    INTENT_TRANSITIONS,
    PURCHASE_TRANSITIONS,
    TransitionError,
    intent_transition,
    purchase_transition,
)

USER = {"x-user-session": mint_user_session("test-secret", "demo-user", 4_102_444_800)}
SVC = {"x-service-token": "test-token"}


def test_create_draft_then_sign_activates(world: Any) -> None:
    intent_id = world.create_intent(sign_it=False)
    rec = world.client.get(f"/v1/mandates/intent/{intent_id}").json()
    assert rec["status"] == "draft"
    assert rec["mandate"]["user_signature"] is None
    world.sign_intent(intent_id)
    rec = world.client.get(f"/v1/mandates/intent/{intent_id}").json()
    assert rec["status"] == "active"
    assert rec["mandate"]["user_signature"]["key_id"] == "user-k1"
    assert "intent_signed" in world.audit_types()


def test_signing_payload_canonical_matches_payload(world: Any) -> None:
    from contracts.crypto import canonical_json

    intent_id = world.create_intent(sign_it=False)
    body = world.client.get(f"/v1/mandates/intent/{intent_id}/signing-payload").json()
    assert body["canonical"] == canonical_json(body["payload"]).decode()
    assert "user_signature" not in body["payload"]


def test_bad_signature_returns_422_and_stays_draft(world: Any) -> None:
    intent_id = world.create_intent(sign_it=False)
    r = world.sign_intent(intent_id, key=generate_keypair())
    assert r.status_code == 422
    assert r.headers["content-type"].startswith("application/problem+json")
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "draft"


def test_unregistered_key_is_a_distinct_problem_type(world: Any) -> None:
    """E.g. control's DB was reset while the browser kept its key: the client can re-register."""
    intent_id = world.create_intent(sign_it=False)
    payload = world.client.get(f"/v1/mandates/intent/{intent_id}/signing-payload").json()["payload"]
    r = world.client.post(
        f"/v1/mandates/intent/{intent_id}/sign",
        json={"signature": sign(world.user_key.private_key, payload), "key_id": "never-registered"},
        headers=USER,
    )
    assert r.status_code == 422
    assert r.json()["type"].endswith("/unknown-signing-key")
    assert world.client.get(f"/v1/mandates/intent/{intent_id}").json()["status"] == "draft"


def test_wrong_signature_with_known_key_keeps_generic_signature_type(world: Any) -> None:
    intent_id = world.create_intent(sign_it=False)
    r = world.client.post(
        f"/v1/mandates/intent/{intent_id}/sign",
        json={"signature": sign(generate_keypair().private_key, {"x": 1}), "key_id": "user-k1"},
        headers=USER,
    )
    assert r.status_code == 422
    assert r.json()["type"].endswith("/signature")


def test_signature_over_tampered_payload_rejected(world: Any) -> None:
    intent_id = world.create_intent(sign_it=False)
    payload = world.client.get(f"/v1/mandates/intent/{intent_id}/signing-payload").json()["payload"]
    payload["budget_max"]["amount_minor"] = 9_999_999
    sig = sign(world.user_key.private_key, payload)
    r = world.client.post(
        f"/v1/mandates/intent/{intent_id}/sign",
        json={"signature": sig, "key_id": "user-k1"},
        headers=USER,
    )
    assert r.status_code == 422


def test_key_of_another_user_cannot_sign(world: Any) -> None:
    other = generate_keypair()
    r = world.client.post(
        "/v1/users/keys",
        json={
            "user_id": "mallory",
            "public_key_jwk": public_jwk(other.public_key, "m-1").model_dump(),
        },
        headers={"x-user-session": mint_user_session("test-secret", "mallory", 4_102_444_800)},
    )
    assert r.status_code == 201
    intent_id = world.create_intent(sign_it=False)
    payload = world.client.get(f"/v1/mandates/intent/{intent_id}/signing-payload").json()["payload"]
    r = world.client.post(
        f"/v1/mandates/intent/{intent_id}/sign",
        json={"signature": sign(other.private_key, payload), "key_id": "m-1"},
        headers=USER,
    )
    assert r.status_code == 422


def test_sign_requires_user_session(world: Any) -> None:
    intent_id = world.create_intent(sign_it=False)
    r = world.client.post(
        f"/v1/mandates/intent/{intent_id}/sign", json={"signature": "x", "key_id": "user-k1"}
    )
    assert r.status_code == 401


def test_create_intent_requires_token_or_session(world: Any) -> None:
    body = {
        "natural_language_description": "x",
        "categories": ["laptop"],
        "budget_max": {"amount_minor": 1000, "currency": "GEL"},
        "intent_expiry": (world.clock.now + timedelta(days=1)).isoformat(),
    }
    assert world.client.post("/v1/mandates/intent", json=body).status_code == 401
    assert world.client.post("/v1/mandates/intent", json=body, headers=USER).status_code == 201


def test_key_id_conflict_rejected(world: Any) -> None:
    other = generate_keypair()
    r = world.client.post(
        "/v1/users/keys",
        json={
            "user_id": "demo-user",
            "public_key_jwk": public_jwk(other.public_key, "user-k1").model_dump(),
        },
        headers=USER,
    )
    assert r.status_code == 409


def test_revoke_active_and_discard_draft(world: Any) -> None:
    active = world.create_intent()
    draft = world.create_intent(sign_it=False)
    r = world.client.post(f"/v1/mandates/intent/{active}/revoke", headers=USER)
    assert r.json()["status"] == "revoked"
    r = world.client.post(f"/v1/mandates/intent/{draft}/revoke", headers=USER)
    assert r.json()["status"] == "discarded"
    r = world.client.post(f"/v1/mandates/intent/{active}/revoke", headers=USER)
    assert r.status_code == 409


def test_list_filters_mode_and_status(world: Any) -> None:
    world.create_intent()
    watch_id = world.create_intent(
        mode="watch",
        watch={
            "check_interval_s": 60,
            "watch_until": (world.clock.now + timedelta(days=2)).isoformat(),
        },
    )
    world.create_intent(sign_it=False)
    res = world.client.get("/v1/mandates/intent?mode=watch&status=active").json()
    assert [r["mandate"]["id"] for r in res] == [watch_id]
    assert len(world.client.get("/v1/mandates/intent?status=draft").json()) == 1


def test_expiry_sweeper_moves_to_expired(world: Any) -> None:
    soon = world.create_intent(intent_expiry=(world.clock.now + timedelta(hours=1)).isoformat())
    later = world.create_intent()
    world.clock.advance(hours=1, seconds=61)
    r = world.client.post("/admin/mock/sweep", headers={"x-service-token": "test-web-token"})
    assert r.json()["intents_expired"] == 1
    assert world.client.get(f"/v1/mandates/intent/{soon}").json()["status"] == "expired"
    assert world.client.get(f"/v1/mandates/intent/{later}").json()["status"] == "active"


def test_expired_intent_cannot_be_signed(world: Any) -> None:
    intent_id = world.create_intent(
        sign_it=False, intent_expiry=(world.clock.now + timedelta(minutes=1)).isoformat()
    )
    world.clock.advance(minutes=2)
    r = world.sign_intent(intent_id, key=world.user_key)
    assert r.status_code == 409


def test_intent_expiry_in_past_rejected(world: Any) -> None:
    body = {
        "natural_language_description": "x",
        "categories": ["laptop"],
        "budget_max": {"amount_minor": 1000, "currency": "GEL"},
        "intent_expiry": (world.clock.now - timedelta(minutes=1)).isoformat(),
    }
    assert world.client.post("/v1/mandates/intent", json=body, headers=SVC).status_code == 422


# ------------------------------------------------------------- registry


def test_registry_pins_keys_and_trust(world: Any) -> None:
    recs = {m["shop_id"]: m for m in world.client.get("/v1/merchants").json()}
    assert set(recs) == {"techno", "gadget", "bazari"}
    assert recs["techno"]["trust"] == "known"
    assert recs["gadget"]["trust"] == "known"
    assert recs["bazari"]["trust"] == "new"
    assert recs["techno"]["pinned_key"]["x"] == world.merchant_keys["techno"].public_key
    assert recs["techno"]["endpoint"] == "http://techno.test/mcp/"


def test_registry_keeps_pinned_key_when_profile_key_rotates(world: Any) -> None:
    import httpx

    from contracts.ucp import UcpCapability, UcpProfile, UcpService

    rogue = generate_keypair()
    profile = UcpProfile(
        shop_id="techno",
        name="techno",
        services=[UcpService(endpoint="http://evil/mcp")],
        capabilities=[UcpCapability(name="dev.ucp.shopping.checkout")],
        signing_keys=[public_jwk(rogue.public_key, "techno-k1")],
    )
    world.router.get("http://techno.test/.well-known/ucp").mock(
        return_value=httpx.Response(200, json=profile.model_dump(mode="json"))
    )
    world.client.post("/v1/merchants/refresh", headers=SVC)
    rec = next(m for m in world.client.get("/v1/merchants").json() if m["shop_id"] == "techno")
    assert rec["pinned_key"]["x"] == world.merchant_keys["techno"].public_key
    assert rec["endpoint"] == "http://techno.test/mcp/"


# ------------------------------------------------------------- lifecycle

INTENT_ALLOWED = [(a, b) for a, targets in INTENT_TRANSITIONS.items() for b in targets]
INTENT_FORBIDDEN = [
    (a, b) for a in IntentStatus for b in IntentStatus if b not in INTENT_TRANSITIONS[a]
]


@pytest.mark.parametrize(("a", "b"), INTENT_ALLOWED)
def test_intent_allowed_transitions(a: IntentStatus, b: IntentStatus) -> None:
    assert intent_transition(a, b) is b


@pytest.mark.parametrize(("a", "b"), INTENT_FORBIDDEN)
def test_intent_forbidden_transitions(a: IntentStatus, b: IntentStatus) -> None:
    with pytest.raises(TransitionError):
        intent_transition(a, b)


def test_intent_lifecycle_matches_architecture() -> None:
    S = IntentStatus  # noqa: N806
    expected = {
        (S.DRAFT, S.ACTIVE),
        (S.DRAFT, S.DISCARDED),
        (S.ACTIVE, S.WATCHING),
        (S.WATCHING, S.ACTIVE),
        (S.ACTIVE, S.FULFILLING),
        (S.FULFILLING, S.FULFILLED),
        (S.FULFILLING, S.ACTIVE),
        (S.FULFILLING, S.WATCHING),
        (S.ACTIVE, S.REVOKED),
        (S.WATCHING, S.REVOKED),
        (S.ACTIVE, S.EXPIRED),
        (S.WATCHING, S.EXPIRED),
    }
    assert expected <= set(INTENT_ALLOWED)
    for terminal in (S.FULFILLED, S.REVOKED, S.EXPIRED, S.DISCARDED):
        assert not INTENT_TRANSITIONS[terminal]


def test_purchase_terminal_states_and_key_edges() -> None:
    P = PurchaseStatus  # noqa: N806
    assert purchase_transition(P.PAYMENT_FAILED, P.AUTHORIZED) is P.AUTHORIZED
    assert not PURCHASE_TRANSITIONS[P.DENIED]
    assert not PURCHASE_TRANSITIONS[P.REFUNDED]
    with pytest.raises(TransitionError):
        purchase_transition(P.DENIED, P.AUTHORIZED)
    with pytest.raises(TransitionError):
        purchase_transition(P.PAYMENT_PENDING, P.COMPLETED)


def test_intent_lifetime_is_capped(world: Any) -> None:
    """Red-team finding: a decade-long watch mandate must not be accepted."""
    body = {
        "mode": "buy_now",
        "natural_language_description": "ლეპტოპი",
        "categories": ["laptops"],
        "budget_max": {"amount_minor": 250_000, "currency": "GEL"},
        "max_installment_months": 0,
        "allow_installments": False,
        "max_quantity": 1,
    }
    too_long = (world.clock.now + timedelta(days=3650)).isoformat()
    r = world.client.post(
        "/v1/mandates/intent", json={**body, "intent_expiry": too_long}, headers=SVC
    )
    assert r.status_code == 422
    assert "90" in r.json()["detail"]
    ok = (world.clock.now + timedelta(days=30)).isoformat()
    r = world.client.post("/v1/mandates/intent", json={**body, "intent_expiry": ok}, headers=SVC)
    assert r.status_code == 201


def test_registry_reports_and_retries_shops_missed_at_startup(world: Any) -> None:
    """A shop still booting when control started must be picked up by a later refresh."""
    from sqlmodel import Session

    from control_svc.db import MerchantRow

    reg = world.svc.registry
    with Session(reg.engine) as s:
        s.delete(s.get(MerchantRow, "techno"))
        s.commit()
    assert reg.missing() == ["techno"]
    world.client.post("/v1/merchants/refresh", headers=SVC)
    assert reg.missing() == []


def test_intent_lifetime_exactly_at_cap_is_accepted(world: Any) -> None:
    """The agent caps watches at 90 days from its own clock; that must not trip control's cap."""
    now = world.clock.now
    body = {
        "mode": "buy_now",
        "natural_language_description": "x",
        "categories": ["laptops"],
        "budget_max": {"amount_minor": 250_000, "currency": "GEL"},
        "intent_expiry": (now + timedelta(days=90, seconds=0.5)).isoformat(),
    }
    r = world.client.post("/v1/mandates/intent", json=body, headers=SVC)
    assert r.status_code == 201, r.text
