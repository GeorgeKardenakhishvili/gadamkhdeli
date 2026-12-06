from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi.testclient import TestClient

from contracts.crypto import generate_keypair
from contracts.payments import PaymentEvent

from .conftest import TOKEN, Env
from .test_api_payments import create

Factory = Callable[..., TestClient]


def paid(env: Env, make_client: Factory, amount: int = 10000) -> tuple[TestClient, str, str]:
    client = make_client(payment_provider="flitt")
    pid = create(client, env.mandate(amount=amount)).json()["payment_id"]
    oid = env.flitt.only_order()
    env.flitt.set_status(oid, "approved")
    client.portal.call(client.app.state.service.poll_once)  # type: ignore[attr-defined]
    assert client.get(f"/v1/payments/{pid}", headers=TOKEN).json()["status"] == "approved"
    env.events.clear()
    return client, pid, oid


def refund(client: TestClient, body: dict[str, object]):
    return client.post("/v1/refunds", json=body, headers=TOKEN)


def pstatus(client: TestClient, pid: str) -> dict[str, Any]:
    return client.get(f"/v1/payments/{pid}", headers=TOKEN).json()


def test_partial_refund_then_remainder(env: Env, make_client: Factory) -> None:
    client, pid, _ = paid(env, make_client, 10000)
    body = env.refund_mandate(pid, 3000, refund_id="rf-00000001")
    r = refund(client, body)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "approved"
    assert r.json()["reverse_id"] == "rf-00000001"
    assert env.flitt.reverse_bodies[0]["reverse_id"] == "rf-00000001"
    assert env.flitt.reverse_bodies[0]["amount"] == 3000
    p = pstatus(client, pid)
    assert p["status"] == "partially_reversed"
    assert p["refunded"]["amount_minor"] == 3000
    ev = PaymentEvent.model_validate(env.events[-1]["event"])
    assert ev.type.value == "partially_refunded"
    assert ev.refund_id == "rf-00000001"
    assert ev.refunded_total.amount_minor == 3000

    r2 = refund(client, env.refund_mandate(pid, 7000))
    assert r2.status_code == 200
    p = pstatus(client, pid)
    assert p["status"] == "reversed"
    assert p["refunded"]["amount_minor"] == 10000
    assert env.events[-1]["event"]["type"] == "refunded"
    assert "refund_executed" in env.audit_types()


def test_cumulative_refund_above_actual_amount_rejected_before_flitt(
    env: Env, make_client: Factory
) -> None:
    client, pid, _ = paid(env, make_client, 10000)
    assert refund(client, env.refund_mandate(pid, 6000)).status_code == 200
    calls = len(env.flitt.reverse_bodies)
    r = refund(client, env.refund_mandate(pid, 4001))
    assert r.status_code == 409
    assert r.headers["content-type"].startswith("application/problem+json")
    assert len(env.flitt.reverse_bodies) == calls
    assert refund(client, env.refund_mandate(pid, 4000)).status_code == 200


def test_single_refund_above_amount_rejected(env: Env, make_client: Factory) -> None:
    client, pid, _ = paid(env, make_client, 10000)
    assert refund(client, env.refund_mandate(pid, 10001)).status_code == 409
    assert env.flitt.reverse_bodies == []


def test_retry_after_lost_response_reuses_reverse_id_no_double_refund(
    env: Env, make_client: Factory
) -> None:
    client, pid, oid = paid(env, make_client, 10000)
    env.flitt.lose_next_reverse_response = True  # applied at Flitt, response 504, internal retry
    r = refund(client, env.refund_mandate(pid, 2500, refund_id="rf-00000002"))
    assert r.status_code == 200
    assert {b["reverse_id"] for b in env.flitt.reverse_bodies} == {"rf-00000002"}
    assert sum(env.flitt.orders[oid].reversals.values()) == 2500


def test_outage_then_client_retry_same_refund_id(env: Env, make_client: Factory) -> None:
    client, pid, oid = paid(env, make_client, 10000)
    body = env.refund_mandate(pid, 2500, refund_id="rf-00000003")
    env.flitt.down = True
    assert refund(client, body).status_code == 502
    assert pstatus(client, pid)["status"] == "approved"
    env.flitt.down = False
    r = refund(client, body)  # same mandate, same nonce: resumes, not a replay
    assert r.status_code == 200
    assert r.json()["status"] == "approved"
    assert sum(env.flitt.orders[oid].reversals.values()) == 2500
    n = len(env.flitt.reverse_bodies)
    again = refund(client, body)  # already done: no new call, no double refund
    assert again.status_code == 200
    assert again.json()["status"] == "approved"
    assert len(env.flitt.reverse_bodies) == n
    assert pstatus(client, pid)["refunded"]["amount_minor"] == 2500


def test_same_refund_id_different_amount_conflicts(env: Env, make_client: Factory) -> None:
    client, pid, _ = paid(env, make_client, 10000)
    assert refund(client, env.refund_mandate(pid, 1000, refund_id="rf-00000004")).status_code == 200
    r = refund(client, env.refund_mandate(pid, 2000, refund_id="rf-00000004"))
    assert r.status_code == 409


def test_refund_requires_valid_control_signature(env: Env, make_client: Factory) -> None:
    client, pid, _ = paid(env, make_client)
    r = refund(client, env.refund_mandate(pid, 100, key=generate_keypair()))
    assert r.status_code == 403
    assert env.flitt.reverse_bodies == []
    assert client.post("/v1/refunds", json=env.refund_mandate(pid, 100)).status_code == 401


def test_refund_nonce_replay_with_new_refund_id_rejected(env: Env, make_client: Factory) -> None:
    client, pid, _ = paid(env, make_client)
    assert refund(client, env.refund_mandate(pid, 100, nonce="shared-nonce-1")).status_code == 200
    assert refund(client, env.refund_mandate(pid, 100, nonce="shared-nonce-1")).status_code == 403


def test_refund_unapproved_payment_conflicts(env: Env, make_client: Factory) -> None:
    client = make_client(payment_provider="flitt")
    pid = create(client, env.mandate()).json()["payment_id"]
    assert refund(client, env.refund_mandate(pid, 100)).status_code == 409


def test_refund_unknown_payment_404(env: Env, make_client: Factory) -> None:
    client = make_client(payment_provider="flitt")
    assert refund(client, env.refund_mandate("pay-nope", 100)).status_code == 404


def test_flitt_declined_reversal_marks_refund_declined_no_state_change(
    env: Env, make_client: Factory
) -> None:
    client, pid, oid = paid(env, make_client, 10000)
    env.flitt.orders[oid].reversals["external"] = 9500  # reversed outside, Flitt will refuse
    r = refund(client, env.refund_mandate(pid, 800))
    assert r.status_code == 200
    assert r.json()["status"] == "failed"
    assert pstatus(client, pid)["refunded"]["amount_minor"] == 0
    assert env.events[-1]["event"]["type"] == "refund_failed"


def test_mock_provider_partial_refund(env: Env, make_client: Factory) -> None:
    client = make_client()
    pay = create(client, env.mandate(amount=9000)).json()
    client.post(f"/v1/mock/checkout/{pay['payment_id']}/pay?card=4444555511116666")
    r = refund(client, env.refund_mandate(pay["payment_id"], 4000))
    assert r.status_code == 200
    assert r.json()["status"] == "approved"
    assert pstatus(client, pay["payment_id"])["status"] == "partially_reversed"
    assert refund(client, env.refund_mandate(pay["payment_id"], 5001)).status_code == 409
    assert refund(client, env.refund_mandate(pay["payment_id"], 5000)).status_code == 200
    assert pstatus(client, pay["payment_id"])["status"] == "reversed"


def test_lost_reply_then_failure_on_retry_still_ends_approved(
    env: Env, make_client: Factory
) -> None:
    client, pid, oid = paid(env, make_client, 10000)
    env.flitt.lose_then_fail = True  # applied, reply dropped, retry answers failure 1030
    r = refund(client, env.refund_mandate(pid, 2500, refund_id="rf-00000009"))
    assert r.status_code == 200
    assert r.json()["status"] == "approved"
    assert sum(env.flitt.orders[oid].reversals.values()) == 2500
    assert pstatus(client, pid)["refunded"]["amount_minor"] == 2500


def test_refund_must_match_payment_order_and_purchase(env: Env, make_client: Factory) -> None:
    client, pid, _ = paid(env, make_client, 10000)
    r = refund(client, env.refund_mandate(pid, 100, order_id="gdk-someone-elses"))
    assert r.status_code == 403
    assert env.flitt.reverse_bodies == []
    assert any(a["payload"].get("reason") == "payment_binding_mismatch" for a in env.audit)


def test_refund_baseline_ignores_money_already_reversed_elsewhere(
    env: Env, make_client: Factory
) -> None:
    client, pid, oid = paid(env, make_client, 10000)
    env.flitt.orders[oid].reversals["other"] = 3000  # earlier reversal not in our books
    env.flitt.lose_then_fail = False
    r = refund(client, env.refund_mandate(pid, 2000))
    assert r.json()["status"] == "approved"
    assert pstatus(client, pid)["refunded"]["amount_minor"] == 5000


def test_pending_refund_poller_retries_are_capped(env: Env, make_client: Factory) -> None:
    client, pid, _ = paid(env, make_client, 10000)
    env.flitt.down = True
    body = env.refund_mandate(pid, 2500, refund_id="rf-0000000a")
    assert refund(client, body).status_code == 502
    for _ in range(21):
        client.portal.call(client.app.state.service.poll_once)  # type: ignore[attr-defined]
    assert env.events[-1]["event"]["type"] == "refund_failed"
    again = refund(client, body)
    assert again.json()["status"] == "failed"


def test_refund_event_is_deferred_until_after_the_response(env: Env, make_client: Factory) -> None:
    """Red-team finding (deadlock): control calls /v1/refunds while holding its lock, so the
    refund payment event must not be posted back to control before we answer."""
    client, pid, _ = paid(env, make_client, 10000)
    svc = client.app.state.service  # type: ignore[attr-defined]
    portal = client.portal
    assert portal is not None
    rm = env.refund_mandate(pid, 3000, refund_id="rf-00000009")
    from contracts.ap2 import RefundMandate

    result, deferred = portal.call(svc.refund_deferred, RefundMandate.model_validate(rm))
    assert result.status.value == "approved"
    assert env.events == []  # nothing posted to control during the request
    assert len(deferred) == 1
    for event_id in deferred:
        portal.call(svc.deliver_event, event_id)
    assert env.events[-1]["event"]["refund_id"] == "rf-00000009"


def test_refund_endpoint_still_delivers_the_event(env: Env, make_client: Factory) -> None:
    client, pid, _ = paid(env, make_client, 10000)
    r = refund(client, env.refund_mandate(pid, 2000, refund_id="rf-0000000a"))
    assert r.status_code == 200
    assert env.events[-1]["event"]["refund_id"] == "rf-0000000a"  # via background task
