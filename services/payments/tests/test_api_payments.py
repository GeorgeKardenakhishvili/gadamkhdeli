from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from contracts.crypto import generate_keypair, verify
from contracts.payments import Payment, PaymentEvent

from .conftest import FLITT_KEY, TOKEN, Env

APPROVE = "4444555511116666"
DECLINE = "4444111155556666"

Factory = Callable[..., TestClient]


def create(client: TestClient, body: dict[str, object], headers: dict[str, str] | None = None):
    return client.post("/v1/payments", json=body, headers=TOKEN if headers is None else headers)


def test_valid_mandate_creates_payment_with_checkout_url(env: Env, make_client: Factory) -> None:
    client = make_client()
    body = env.mandate(amount=250000)
    r = create(client, body)
    assert r.status_code == 200, r.text
    pay = Payment.model_validate(r.json())
    assert pay.provider.value == "mock"
    assert pay.provider_order_id.startswith("gdk-")
    assert pay.amount.amount_minor == 250000
    assert pay.status.value == "created"
    assert pay.payment_mandate_id == body["contents"]["payment_mandate_id"]
    assert pay.checkout_url
    assert f"/v1/mock/checkout/{pay.payment_id}" in pay.checkout_url
    assert "payment_created" in env.audit_types()


def test_missing_service_token_rejected(env: Env, make_client: Factory) -> None:
    r = create(make_client(), env.mandate(), headers={})
    assert r.status_code == 401
    assert r.headers["content-type"].startswith("application/problem+json")


def test_wrong_service_token_rejected(env: Env, make_client: Factory) -> None:
    r = create(make_client(), env.mandate(), headers={"x-service-token": "nope"})
    assert r.status_code == 401


def test_unsigned_mandate_rejected_with_audit(env: Env, make_client: Factory) -> None:
    body = env.mandate()
    body["control_signature"] = None
    r = create(make_client(), body)
    assert r.status_code == 403
    assert r.headers["content-type"].startswith("application/problem+json")
    assert "mandate_rejected" in {a["payload"].get("event") for a in env.audit}


def test_signature_by_other_key_rejected(env: Env, make_client: Factory) -> None:
    rogue = generate_keypair()
    r = create(make_client(), env.mandate(key=rogue, key_id=env.control_keys.key_id))
    assert r.status_code == 403
    assert env.audit
    assert env.audit[-1]["payload"]["reason"] == "invalid_signature"


def test_unknown_key_id_rejected(env: Env, make_client: Factory) -> None:
    r = create(make_client(), env.mandate(key_id="no-such-kid"))
    assert r.status_code == 403


def test_tampered_amount_rejected(env: Env, make_client: Factory) -> None:
    body = env.mandate(amount=1000)
    body["contents"]["amount"]["amount_minor"] = 1
    assert create(make_client(), body).status_code == 403


def test_expired_mandate_rejected(env: Env, make_client: Factory) -> None:
    r = create(make_client(), env.mandate(ttl=timedelta(0)))
    assert r.status_code == 403
    assert env.audit[-1]["payload"]["reason"] == "expired"


def test_replayed_nonce_rejected_and_audited(env: Env, make_client: Factory) -> None:
    client = make_client()
    assert create(client, env.mandate(nonce="nonce-aaaaaaaa")).status_code == 200
    again = env.mandate(nonce="nonce-aaaaaaaa")  # fresh mandate id, same nonce
    r = create(client, again)
    assert r.status_code == 403
    assert "mandate_replay" in env.audit_types()


def test_same_mandate_retried_is_idempotent(env: Env, make_client: Factory) -> None:
    client = make_client()
    body = env.mandate()
    first = create(client, body)
    again = create(client, body)
    assert first.status_code == again.status_code == 200
    assert first.json()["payment_id"] == again.json()["payment_id"]


def test_lifetime_is_capped_by_mandate_expiry_with_floor(env: Env, make_client: Factory) -> None:
    client = make_client(payment_provider="flitt")
    create(client, env.mandate(ttl=timedelta(seconds=300)))
    create(client, env.mandate(ttl=timedelta(seconds=10)))
    assert [r["lifetime"] for r in env.flitt.create_bodies] == [300, 60]


def test_flitt_refuses_dev_service_token(env: Env) -> None:
    from payments_svc.main import create_app

    with pytest.raises(RuntimeError):
        create_app(
            env.settings.model_copy(
                update={"payment_provider": "flitt", "service_token": "dev-internal-token"}
            )
        )


def test_flitt_refuses_dev_identity_token(env: Env) -> None:
    from payments_svc.main import create_app

    with pytest.raises(RuntimeError, match="SERVICE_TOKEN_PAYMENTS"):
        create_app(
            env.settings.model_copy(
                update={
                    "payment_provider": "flitt",
                    "service_token": "a-real-mesh-token",
                    "service_token_payments": "dev-payments-token",
                }
            )
        )


def test_jwks_ignores_non_ed25519_keys_and_honours_pin(env: Env, make_client: Factory) -> None:
    import httpx

    good = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": env.control_keys.public_key,
        "kid": env.control_keys.key_id,
    }
    bad = {**good, "crv": "P-256", "kid": "bad"}
    env.router.get("http://control.test/.well-known/jwks.json").mock(
        return_value=httpx.Response(200, json={"keys": [bad, good]})
    )
    assert create(make_client(), env.mandate()).status_code == 200
    env2 = make_client(control_key_id="some-other-kid")
    assert create(env2, env.mandate()).status_code == 403


def test_get_payment(env: Env, make_client: Factory) -> None:
    client = make_client()
    pay = create(client, env.mandate()).json()
    r = client.get(f"/v1/payments/{pay['payment_id']}", headers=TOKEN)
    assert r.status_code == 200
    assert r.json()["payment_id"] == pay["payment_id"]
    assert client.get("/v1/payments/pay-missing", headers=TOKEN).status_code == 404
    assert client.get(f"/v1/payments/{pay['payment_id']}").status_code == 401


def test_jwks_serves_payments_public_key(env: Env, make_client: Factory) -> None:
    client = make_client()
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    assert len(keys) == 1
    assert keys[0]["kty"] == "OKP"
    assert "d" not in keys[0]


# ---------------------------------------------------------------- MOCK provider


def mock_pay(client: TestClient, payment_id: str, query: str):
    return client.post(f"/v1/mock/checkout/{payment_id}/pay?{query}")


def test_mock_page_lists_actions(env: Env, make_client: Factory) -> None:
    client = make_client()
    pay = create(client, env.mandate()).json()
    page = client.get(f"/v1/mock/checkout/{pay['payment_id']}")
    assert page.status_code == 200
    assert "text/html" in page.headers["content-type"]
    assert "MOCK" in page.text
    assert APPROVE in page.text
    assert DECLINE in page.text
    assert "expire" in page.text.lower()
    assert (
        client.get(f"/v1/payments/{pay['payment_id']}", headers=TOKEN).json()["status"]
        == "processing"
    )


def test_mock_approve_card_approves_and_notifies_control(env: Env, make_client: Factory) -> None:
    client = make_client()
    pay = create(client, env.mandate(amount=7000)).json()
    r = mock_pay(client, pay["payment_id"], f"card={APPROVE}")
    assert r.status_code == 200
    got = client.get(f"/v1/payments/{pay['payment_id']}", headers=TOKEN).json()
    assert got["status"] == "approved"
    assert len(env.events) == 1
    signed = env.events[0]
    event = PaymentEvent.model_validate(signed["event"])
    assert event.type.value == "paid"
    assert event.amount.amount_minor == 7000
    jwk = client.get("/.well-known/jwks.json").json()["keys"][0]
    assert signed["key_id"] == jwk["kid"]
    assert verify(jwk["x"], event, signed["signature"])
    assert "payment_event" in env.audit_types()
    assert "4444555511116666" not in str(env.audit)
    assert "4444555511116666" not in r.text


def test_mock_decline_card_declines(env: Env, make_client: Factory) -> None:
    client = make_client()
    pay = create(client, env.mandate()).json()
    mock_pay(client, pay["payment_id"], f"card={DECLINE}")
    assert (
        client.get(f"/v1/payments/{pay['payment_id']}", headers=TOKEN).json()["status"]
        == "declined"
    )
    assert env.events[0]["event"]["type"] == "declined"


def test_mock_expire_action_expires(env: Env, make_client: Factory) -> None:
    client = make_client()
    pay = create(client, env.mandate()).json()
    mock_pay(client, pay["payment_id"], "action=expire")
    assert (
        client.get(f"/v1/payments/{pay['payment_id']}", headers=TOKEN).json()["status"] == "expired"
    )
    assert env.events[0]["event"]["type"] == "expired"


def test_mock_pay_twice_does_not_change_final_state(env: Env, make_client: Factory) -> None:
    client = make_client()
    pay = create(client, env.mandate()).json()
    mock_pay(client, pay["payment_id"], f"card={APPROVE}")
    mock_pay(client, pay["payment_id"], f"card={DECLINE}")
    assert (
        client.get(f"/v1/payments/{pay['payment_id']}", headers=TOKEN).json()["status"]
        == "approved"
    )
    assert len(env.events) == 1


def test_mock_lifetime_expiry_resolved_by_poller(env: Env, make_client: Factory) -> None:
    client = make_client()
    pay = create(client, env.mandate()).json()
    env.tick(timedelta(hours=2))
    client.portal.call(client.app.state.service.poll_once)  # type: ignore[attr-defined]
    assert (
        client.get(f"/v1/payments/{pay['payment_id']}", headers=TOKEN).json()["status"] == "expired"
    )


def test_mock_duplicate_callback_is_idempotent(env: Env, make_client: Factory) -> None:
    client = make_client(mock_duplicate_callback=True)
    pay = create(client, env.mandate()).json()
    mock_pay(client, pay["payment_id"], f"card={APPROVE}")
    assert len(env.events) == 1
    assert "callback_duplicate" in env.audit_types()


def test_mock_endpoints_404_when_provider_is_flitt(env: Env, make_client: Factory) -> None:
    client = make_client(payment_provider="flitt")
    assert client.get("/v1/mock/checkout/pay-x").status_code == 404
    assert client.post("/v1/mock/checkout/pay-x/pay?card=1").status_code == 404


# ---------------------------------------------------------------- Flitt provider via API


def test_flitt_create_unique_order_ids_and_callback_url(env: Env, make_client: Factory) -> None:
    client = make_client(payment_provider="flitt", payments_public_url="https://pub.example")
    a = create(client, env.mandate(amount=1234)).json()
    b = create(client, env.mandate(amount=1234)).json()
    assert a["provider"] == "flitt"
    assert a["checkout_url"].startswith("https://pay.flitt.com/")
    assert a["provider_order_id"] != b["provider_order_id"]
    assert all(r["order_id"].startswith("gdk-") for r in env.flitt.create_bodies)
    first = env.flitt.create_bodies[0]
    assert first["amount"] == 1234
    assert first["server_callback_url"] == ("https://pub.example/v1/flitt/callback")


def test_flitt_without_public_url_omits_callback(env: Env, make_client: Factory) -> None:
    client = make_client(payment_provider="flitt", payments_public_url="")
    create(client, env.mandate())
    assert "server_callback_url" not in env.flitt.create_bodies[0]


def test_flitt_create_failure_returns_502_and_nonce_stays_usable(
    env: Env, make_client: Factory
) -> None:
    client = make_client(payment_provider="flitt")
    env.flitt.down = True
    body = env.mandate()
    assert create(client, body).status_code == 502
    env.flitt.down = False
    assert create(client, body).status_code == 200


def test_secrets_never_logged_or_returned(
    env: Env, make_client: Factory, caplog: pytest.LogCaptureFixture
) -> None:
    client = make_client(payment_provider="flitt", payments_public_url="https://pub.example")
    with caplog.at_level(logging.DEBUG):
        r = create(client, env.mandate())
        pid = r.json()["payment_id"]
        env.flitt.set_status(env.flitt.only_order(), "approved")
        client.portal.call(client.app.state.service.poll_once)  # type: ignore[attr-defined]
        got = client.get(f"/v1/payments/{pid}", headers=TOKEN)
    assert got.json()["status"] == "approved"
    logs = " ".join(
        rec.getMessage() + str(getattr(rec, "extra_fields", "")) for rec in caplog.records
    )
    assert FLITT_KEY not in logs
    assert FLITT_KEY not in r.text
    assert FLITT_KEY not in got.text
    assert FLITT_KEY not in str(env.audit)
    assert FLITT_KEY not in str(env.events)
    assert FLITT_KEY not in client.get("/.well-known/jwks.json").text


def test_second_mandate_for_same_purchase_conflicts_while_payment_is_live(
    env: Env, make_client: Factory
) -> None:
    client = make_client()
    first = create(client, env.mandate(purchase_id="pur-same")).json()
    r = create(client, env.mandate(purchase_id="pur-same"))
    assert r.status_code == 409
    assert r.headers["content-type"].startswith("application/problem+json")
    assert r.json()["reason"] == "active_payment_exists"
    assert r.json()["payment_id"] == first["payment_id"]
    assert any(a["payload"].get("event") == "active_payment_exists" for a in env.audit)


def test_new_mandate_for_already_paid_purchase_conflicts(env: Env, make_client: Factory) -> None:
    client = make_client()
    first = create(client, env.mandate(purchase_id="pur-paid")).json()
    mock_pay(client, first["payment_id"], "card=4444555511116666")
    r = create(client, env.mandate(purchase_id="pur-paid"))
    assert r.status_code == 409
    assert r.json()["reason"] == "purchase_already_paid"
    assert r.json()["payment_id"] == first["payment_id"]
    assert any(a["payload"].get("event") == "purchase_already_paid" for a in env.audit)


def test_retry_after_declined_or_expired_payment_is_allowed(env: Env, make_client: Factory) -> None:
    client = make_client()
    a = create(client, env.mandate(purchase_id="pur-same")).json()
    mock_pay(client, a["payment_id"], "card=4444111155556666")
    b = create(client, env.mandate(purchase_id="pur-same"))
    assert b.status_code == 200
    mock_pay(client, b.json()["payment_id"], "action=expire")
    assert create(client, env.mandate(purchase_id="pur-same")).status_code == 200
