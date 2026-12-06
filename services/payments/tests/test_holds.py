"""D12: pre-authorisation holds on PaymentProviderMOCK, capture by control mandate, release."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from fastapi.testclient import TestClient

from contracts.ap2 import PaymentMandate
from contracts.crypto import generate_keypair

TOKEN = {"x-service-token": "tok-test"}  # as in conftest
Env = Any

APPROVE = "4444555511116666"
DECLINE = "4444111155556666"


def _open(client: TestClient, env: Env, **kw: Any) -> dict[str, Any]:
    r = client.post("/v1/holds", json=env.hold_mandate(**kw), headers=TOKEN)
    assert r.status_code == 200, r.text
    return r.json()


def _authorise(client: TestClient, hold: dict[str, Any], card: str = APPROVE) -> dict[str, Any]:
    assert client.get(f"/v1/mock/checkout/{hold['hold_id']}").status_code == 200
    page = client.post(f"/v1/mock/checkout/{hold['hold_id']}/pay?card={card}")
    assert page.status_code == 200
    return client.get(f"/v1/holds/{hold['hold_id']}", headers=TOKEN).json()


def test_hold_is_created_from_a_signed_mandate_and_authorised_on_the_mock_page(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client()
    hm = env.hold_mandate(amount=250000)
    hold = c.post("/v1/holds", json=hm, headers=TOKEN).json()
    assert hold["status"] == "created"
    assert hold["amount"]["amount_minor"] == 250000
    assert hold["checkout_url"].endswith(f"/v1/mock/checkout/{hold['hold_id']}")
    # retry of the same signed mandate is idempotent
    again = c.post("/v1/holds", json=hm, headers=TOKEN).json()
    assert again["hold_id"] == hold["hold_id"]
    page = c.get(f"/v1/mock/checkout/{hold['hold_id']}").text
    assert "Authorise hold" in page
    assert "2500.00 GEL" in page
    got = _authorise(c, hold)
    assert got["status"] == "authorized"
    assert got["captured"]["amount_minor"] == 0
    assert "hold_event" in env.audit_types()


def test_declined_card_leaves_no_hold(env: Env, make_client: Callable[..., TestClient]) -> None:
    c = make_client()
    hold = _authorise(c, _open(c, env), card=DECLINE)
    assert hold["status"] == "declined"


def test_hold_needs_control_signature(env: Env, make_client: Callable[..., TestClient]) -> None:
    c = make_client()
    attacker = generate_keypair()
    r = c.post("/v1/holds", json=env.hold_mandate(key=attacker), headers=TOKEN)
    assert r.status_code == 403
    unsigned = {**env.hold_mandate(), "control_signature": None}
    assert c.post("/v1/holds", json=unsigned, headers=TOKEN).status_code == 403
    assert c.post("/v1/holds", json=env.hold_mandate()).status_code == 401  # no service token


def test_capture_from_authorised_hold_pays_and_releases_the_rest(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client()
    hold = _authorise(c, _open(c, env, amount=250000))
    pm = env.mandate(amount=200800, hold_id=hold["hold_id"])
    r = c.post("/v1/payments", json=pm, headers=TOKEN)
    assert r.status_code == 200, r.text
    pay = r.json()
    assert pay["status"] == "approved"
    assert pay["checkout_url"] is None
    assert pay["hold_id"] == hold["hold_id"]
    assert pay["amount"]["amount_minor"] == 200800
    # the PAID event reached control (delivered after the response)
    assert [e["event"]["type"] for e in env.events] == ["paid"]
    after = c.get(f"/v1/holds/{hold['hold_id']}", headers=TOKEN).json()
    assert after["status"] == "captured"
    assert after["capture_payment_id"] == pay["payment_id"]
    assert after["captured"]["amount_minor"] == 200800
    assert after["released"]["amount_minor"] == 250000 - 200800

    # a replay of the same capture mandate captures once (idempotent, same payment)
    again = c.post("/v1/payments", json=pm, headers=TOKEN).json()
    assert again["payment_id"] == pay["payment_id"]
    # a second, fresh capture mandate on the same hold is refused
    other = env.mandate(amount=100, hold_id=hold["hold_id"])
    r2 = c.post("/v1/payments", json=other, headers=TOKEN)
    assert r2.status_code == 409
    assert r2.json()["reason"] == "hold_already_captured"
    assert len(env.events) == 1


def test_captured_payment_refunds_against_the_captured_amount(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client()
    hold = _authorise(c, _open(c, env, amount=50000))
    pay = c.post(
        "/v1/payments", json=env.mandate(amount=32900, hold_id=hold["hold_id"]), headers=TOKEN
    ).json()
    too_much = c.post(
        "/v1/refunds", json=env.refund_mandate(pay["payment_id"], 33000), headers=TOKEN
    )
    assert too_much.status_code == 409
    ok = c.post("/v1/refunds", json=env.refund_mandate(pay["payment_id"], 10000), headers=TOKEN)
    assert ok.status_code == 200
    assert ok.json()["status"] == "approved"
    assert c.get(f"/v1/payments/{pay['payment_id']}", headers=TOKEN).json()["status"] == (
        "partially_reversed"
    )


def test_capture_rules_at_payments(env: Env, make_client: Callable[..., TestClient]) -> None:
    c = make_client()
    hold = _open(c, env, amount=100000, intent_id="im-1")
    # not authorised yet
    r = c.post("/v1/payments", json=env.mandate(amount=500, hold_id=hold["hold_id"]), headers=TOKEN)
    assert r.status_code == 409
    assert r.json()["reason"] == "hold_not_authorized"
    _authorise(c, hold)
    # above the hold
    r = c.post(
        "/v1/payments", json=env.mandate(amount=100001, hold_id=hold["hold_id"]), headers=TOKEN
    )
    assert r.status_code == 403
    assert r.json()["reason"] == "capture_exceeds_hold"
    # another intent's mandate cannot capture this hold
    r = c.post(
        "/v1/payments",
        json=env.mandate(amount=500, hold_id=hold["hold_id"], intent_id="im-other"),
        headers=TOKEN,
    )
    assert r.status_code == 403
    assert r.json()["reason"] == "hold_binding_mismatch"
    # unknown hold, attacker-signed capture
    r = c.post("/v1/payments", json=env.mandate(amount=500, hold_id="hold-nope"), headers=TOKEN)
    assert r.status_code == 403
    attacker = generate_keypair()
    r = c.post(
        "/v1/payments",
        json=env.mandate(amount=500, hold_id=hold["hold_id"], key=attacker),
        headers=TOKEN,
    )
    assert r.status_code == 403
    assert env.events == []  # nothing was paid
    assert c.get(f"/v1/holds/{hold['hold_id']}", headers=TOKEN).json()["status"] == "authorized"


def test_release_authorised_hold_is_idempotent(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client()
    hold = _authorise(c, _open(c, env, amount=250000))
    rel = env.hold_release(hold)
    r = c.post(f"/v1/holds/{hold['hold_id']}/release", json=rel, headers=TOKEN)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "released"
    assert r.json()["released"]["amount_minor"] == 250000
    again = c.post(f"/v1/holds/{hold['hold_id']}/release", json=rel, headers=TOKEN)
    assert again.status_code == 200
    assert again.json()["status"] == "released"
    # released funds cannot be captured
    r = c.post("/v1/payments", json=env.mandate(amount=500, hold_id=hold["hold_id"]), headers=TOKEN)
    assert r.status_code == 409


def test_release_of_unauthorised_hold_voids_its_page(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client()
    hold = _open(c, env)
    r = c.post(f"/v1/holds/{hold['hold_id']}/release", json=env.hold_release(hold), headers=TOKEN)
    assert r.json()["status"] == "released"
    assert r.json()["released"]["amount_minor"] == 0
    late = _authorise(c, hold)  # the user opens the old link afterwards
    assert late["status"] == "released"


def test_release_after_capture_changes_nothing(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client()
    hold = _authorise(c, _open(c, env, amount=250000))
    c.post("/v1/payments", json=env.mandate(amount=1000, hold_id=hold["hold_id"]), headers=TOKEN)
    r = c.post(f"/v1/holds/{hold['hold_id']}/release", json=env.hold_release(hold), headers=TOKEN)
    assert r.json()["status"] == "captured"
    assert r.json()["captured"]["amount_minor"] == 1000


def test_release_needs_control_signature_and_binding(
    env: Env, make_client: Callable[..., TestClient]
) -> None:

    c = make_client()
    hold = _authorise(c, _open(c, env))
    bad = env.hold_release(hold, key=generate_keypair())
    assert (
        c.post(f"/v1/holds/{hold['hold_id']}/release", json=bad, headers=TOKEN).status_code == 403
    )
    other = _open(c, env)
    cross = env.hold_release(other)  # signed for another hold
    r = c.post(f"/v1/holds/{hold['hold_id']}/release", json=cross, headers=TOKEN)
    assert r.status_code == 403
    assert c.get(f"/v1/holds/{hold['hold_id']}", headers=TOKEN).json()["status"] == "authorized"


def test_flitt_reports_holds_unsupported(env: Env, make_client: Callable[..., TestClient]) -> None:
    c = make_client(payment_provider="flitt")
    r = c.post("/v1/holds", json=env.hold_mandate(), headers=TOKEN)
    assert r.status_code == 409
    assert r.json()["reason"] == "holds_unsupported"
    assert env.flitt.create_bodies == []  # no preauth order was attempted


def test_events_are_delivered_after_the_lock_so_a_concurrent_capture_never_stalls(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    """Regression (D12 review M1): control captures while holding its own lock, and its event
    handler waits on that lock. If payments delivered a PAID event while holding *its* lock,
    the two would deadlock until a timeout."""
    c = make_client()
    svc = c.app.state.service  # type: ignore[attr-defined]
    redirect = c.post("/v1/payments", json=env.mandate(amount=1000), headers=TOKEN).json()
    hold = _authorise(c, _open(c, env, amount=250000))
    capture_pm = PaymentMandate.model_validate(env.mandate(amount=2000, hold_id=hold["hold_id"]))
    real = svc._deliver
    locked_at_delivery: list[bool] = []
    captured: list[Any] = []

    async def control_like_delivery(event_id: str) -> bool:
        locked_at_delivery.append(svc._lock.locked())
        if not captured:
            # control's handler is blocked until its in-flight request_purchase capture finishes
            captured.append(await asyncio.wait_for(svc.create_payment(capture_pm), timeout=3))
        return await real(event_id)

    svc._deliver = control_like_delivery
    try:
        page = c.post(f"/v1/mock/checkout/{redirect['payment_id']}/pay?card={APPROVE}")
        assert page.status_code == 200
    finally:
        svc._deliver = real
    assert captured
    assert captured[0].status.value == "approved"
    assert locked_at_delivery
    assert not any(locked_at_delivery)
    got = c.get(f"/v1/payments/{redirect['payment_id']}", headers=TOKEN).json()
    assert got["status"] == "approved"


def test_same_capture_mandate_queued_behind_the_first_gets_the_same_payment(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client()
    svc = c.app.state.service  # type: ignore[attr-defined]
    hold = _authorise(c, _open(c, env, amount=250000))
    pm = PaymentMandate.model_validate(env.mandate(amount=2000, hold_id=hold["hold_id"]))

    real_capture = svc.provider.capture

    async def slow_capture(order_id: str, amount: Any) -> None:
        await asyncio.sleep(0.05)  # the second request passes the pre-lock check meanwhile
        await real_capture(order_id, amount)

    async def both() -> list[Any]:
        return list(await asyncio.gather(svc.create_payment(pm), svc.create_payment(pm)))

    svc.provider.capture = slow_capture
    try:
        first, second = c.portal.call(both)  # type: ignore[union-attr]
    finally:
        svc.provider.capture = real_capture
    assert first.payment_id == second.payment_id
    after = c.get(f"/v1/holds/{hold['hold_id']}", headers=TOKEN).json()
    assert after["captured"]["amount_minor"] == 2000


# ---- card on file (MOCK): signing the mandate is the only human step


def test_card_on_file_authorises_the_hold_at_creation_with_no_page(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client(mock_card_on_file=True)
    hm = env.hold_mandate(amount=250000)
    hold = c.post("/v1/holds", json=hm, headers=TOKEN).json()
    assert hold["status"] == "authorized"
    assert hold["amount"]["amount_minor"] == 250000
    # a retried request stays idempotent and is still authorised
    assert c.post("/v1/holds", json=hm, headers=TOKEN).json()["hold_id"] == hold["hold_id"]
    # the status change is audited with the saved card masked, never in full
    flat = str(env.audit)
    assert "card_on_file" in flat
    assert APPROVE not in flat


def test_card_on_file_hold_is_captured_and_the_rest_released(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    c = make_client(mock_card_on_file=True)
    hold = _open(c, env, amount=250000)
    pay = c.post(
        "/v1/payments", json=env.mandate(amount=149900, hold_id=hold["hold_id"]), headers=TOKEN
    ).json()
    assert pay["status"] == "approved"
    assert pay["checkout_url"] is None
    after = c.get(f"/v1/holds/{hold['hold_id']}", headers=TOKEN).json()
    assert after["captured"]["amount_minor"] == 149900
    assert after["released"]["amount_minor"] == 250000 - 149900


def test_card_on_file_never_applies_to_plain_orders(
    env: Env, make_client: Callable[..., TestClient]
) -> None:
    """Only holds (opened from a user-signed mandate) use the saved card; a redirect order
    still waits for the hosted page."""
    c = make_client(mock_card_on_file=True)
    r = c.post("/v1/payments", json=env.mandate(amount=1000), headers=TOKEN)
    assert r.status_code == 200, r.text
    assert r.json()["status"] != "approved"
    assert r.json()["checkout_url"]
