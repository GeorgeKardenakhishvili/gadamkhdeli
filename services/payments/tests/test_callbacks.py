from __future__ import annotations

import json
from collections.abc import Callable

from fastapi.testclient import TestClient

from .conftest import TOKEN, Env
from .test_api_payments import create

Factory = Callable[..., TestClient]


def flitt_client(make_client: Factory) -> TestClient:
    return make_client(payment_provider="flitt", payments_public_url="https://pub.example")


def status_of(client: TestClient, pid: str) -> str:
    return client.get(f"/v1/payments/{pid}", headers=TOKEN).json()["status"]


def post_cb(client: TestClient, body: dict[str, object]):
    return client.post("/v1/flitt/callback", json=body)


def poll(client: TestClient) -> None:
    client.portal.call(client.app.state.service.poll_once)  # type: ignore[attr-defined]


def test_valid_callback_confirmed_by_status_approves(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    pid = create(client, env.mandate(amount=5000)).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    r = post_cb(client, env.flitt.callback(oid, "approved"))
    assert r.status_code == 200
    assert status_of(client, pid) == "approved"
    assert [e["event"]["type"] for e in env.events] == ["paid"]
    assert "callback_received" in env.audit_types()


def test_declined_and_expired_callbacks(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    p1 = create(client, env.mandate()).json()
    p2 = create(client, env.mandate()).json()
    for p, st in ((p1, "declined"), (p2, "expired")):
        env.flitt.set_status(p["provider_order_id"], st)
        assert post_cb(client, env.flitt.callback(p["provider_order_id"], st)).status_code == 200
    assert status_of(client, p1["payment_id"]) == "declined"
    assert status_of(client, p2["payment_id"]) == "expired"
    assert sorted(e["event"]["type"] for e in env.events) == ["declined", "expired"]


def test_duplicate_callback_is_noop_200(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    pid = create(client, env.mandate()).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    cb = env.flitt.callback(oid, "approved")
    assert post_cb(client, cb).status_code == 200
    calls_before = env.flitt.status_calls
    r2 = post_cb(client, cb)
    assert r2.status_code == 200
    assert env.flitt.status_calls == calls_before  # no re-processing
    assert status_of(client, pid) == "approved"
    assert len(env.events) == 1
    assert "callback_duplicate" in env.audit_types()


def test_forged_callback_bad_signature_rejected(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    pid = create(client, env.mandate()).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")  # even if it were true, a forged cb is rejected
    forged = env.flitt.callback(oid, "approved", secret="attacker-guess")
    r = post_cb(client, forged)
    assert r.status_code == 403
    assert status_of(client, pid) == "created"
    assert not env.events
    assert "callback_forged" in env.audit_types()


def test_unsigned_callback_rejected(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    pid = create(client, env.mandate()).json()["payment_id"]
    body = env.flitt.callback(env.flitt.only_order(), "approved")
    del body["signature"]
    assert post_cb(client, body).status_code == 403
    assert status_of(client, pid) == "created"


def test_garbage_callback_body_rejected(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    r = client.post("/v1/flitt/callback", content=b"not json at all")
    assert r.status_code in (400, 403)
    assert "callback_forged" in env.audit_types()


def test_callback_status_mismatch_leaves_state_unchanged(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    pid = create(client, env.mandate()).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "declined")  # truth
    r = post_cb(client, env.flitt.callback(oid, "approved"))  # validly signed lie/replay
    assert r.status_code == 200
    assert status_of(client, pid) == "created"
    assert not env.events
    forged = [a for a in env.audit if a["type"] == "callback_forged"]
    assert forged
    assert forged[0]["payload"]["reason"] == "status_mismatch"
    # the poller then resolves by status truth
    poll(client)
    assert status_of(client, pid) == "declined"


def test_callback_returns_200_even_if_status_check_fails_then_poller_resolves(
    env: Env, make_client: Factory
) -> None:
    client = flitt_client(make_client)
    pid = create(client, env.mandate()).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    env.flitt.down = True
    assert post_cb(client, env.flitt.callback(oid, "approved")).status_code == 200
    assert status_of(client, pid) == "created"
    env.flitt.down = False
    poll(client)
    assert status_of(client, pid) == "approved"
    assert len(env.events) == 1


def test_callback_for_unknown_order_is_200_and_audited(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    create(client, env.mandate())
    oid = env.flitt.only_order()
    cb = env.flitt.callback(oid, "approved")
    cb["order_id"] = "gdk-unknown"
    from payments_svc.flitt_signature import flitt_signature

    from .conftest import FLITT_KEY

    cb["signature"] = flitt_signature({k: v for k, v in cb.items() if k != "signature"}, FLITT_KEY)
    assert post_cb(client, cb).status_code == 200
    assert any(a["payload"].get("reason") == "unknown_order" for a in env.audit)


def test_poller_resolves_without_callback(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    p1 = create(client, env.mandate()).json()
    p2 = create(client, env.mandate()).json()
    p3 = create(client, env.mandate()).json()
    env.flitt.set_status(p1["provider_order_id"], "approved")
    env.flitt.set_status(p2["provider_order_id"], "declined")
    env.flitt.set_status(p3["provider_order_id"], "processing")
    poll(client)
    assert status_of(client, p1["payment_id"]) == "approved"
    assert status_of(client, p2["payment_id"]) == "declined"
    assert status_of(client, p3["payment_id"]) == "processing"
    env.flitt.set_status(p3["provider_order_id"], "expired")
    poll(client)
    assert status_of(client, p3["payment_id"]) == "expired"
    assert sorted(e["event"]["type"] for e in env.events) == ["declined", "expired", "paid"]
    n = len(env.events)
    poll(client)  # final payments are not re-notified
    assert len(env.events) == n


def test_status_amount_mismatch_is_not_approved(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    p = create(client, env.mandate(amount=5000)).json()
    env.flitt.orders[p["provider_order_id"]].amount = 4000
    env.flitt.set_status(p["provider_order_id"], "approved")
    poll(client)
    assert status_of(client, p["payment_id"]) == "created"
    assert any(a["payload"].get("reason") == "amount_mismatch" for a in env.audit)


def test_event_delivery_retried_with_tenacity_until_2xx(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    create(client, env.mandate())
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    env.events_status[:] = [500, 502, 200]
    post_cb(client, env.flitt.callback(oid, "approved"))
    assert len(env.events) == 1


def test_undelivered_event_is_redelivered_by_poller(env: Env, make_client: Factory) -> None:
    client = flitt_client(make_client)
    create(client, env.mandate())
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    env.events_status[:] = [500] * 4  # exhausts the inline retries
    post_cb(client, env.flitt.callback(oid, "approved"))
    assert env.events == []
    poll(client)
    assert len(env.events) == 1
    poll(client)
    assert len(env.events) == 1  # delivered exactly once after 2xx


def test_audit_failure_blocks_state_change(env: Env, make_client: Factory) -> None:
    import httpx

    client = flitt_client(make_client)
    pid = create(client, env.mandate()).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    env.router.post("http://control.test/internal/audit/events").mock(
        return_value=httpx.Response(500)
    )
    poll(client)
    assert status_of(client, pid) == "created"
    assert json.dumps(env.events) == "[]"


def test_stale_callback_is_audited_stale_and_confirmed_status_applied(
    env: Env, make_client: Factory
) -> None:
    client = flitt_client(make_client)
    pid = create(client, env.mandate()).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    assert post_cb(client, env.flitt.callback(oid, "processing")).status_code == 200
    assert status_of(client, pid) == "approved"
    assert any(a["payload"].get("event") == "callback_stale" for a in env.audit)
    assert "callback_forged" not in env.audit_types()


def test_duplicate_of_unprocessed_callback_is_processed_again(
    env: Env, make_client: Factory
) -> None:
    client = flitt_client(make_client)
    pid = create(client, env.mandate()).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    env.flitt.down = True
    cb = env.flitt.callback(oid, "approved")
    post_cb(client, cb)
    assert status_of(client, pid) == "created"
    env.flitt.down = False
    assert post_cb(client, cb).status_code == 200  # duplicate, but the twin never processed
    assert status_of(client, pid) == "approved"


def test_stored_callback_has_only_whitelisted_fields(env: Env, make_client: Factory) -> None:
    from sqlmodel import select

    from payments_svc.db import CallbackRow

    client = flitt_client(make_client)
    create(client, env.mandate())
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    cb = env.flitt.callback(oid, "approved")
    cb["sender_email"] = "someone@example.com"
    from payments_svc.flitt_signature import flitt_signature

    from .conftest import FLITT_KEY

    cb["signature"] = flitt_signature({k: v for k, v in cb.items() if k != "signature"}, FLITT_KEY)
    post_cb(client, cb)
    with client.app.state.service.store.session() as s:  # type: ignore[attr-defined]
        rows = list(s.exec(select(CallbackRow)))
    assert rows
    assert "someone@example.com" not in rows[0].raw_body
    assert rows[0].body_sha256
