from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from pydantic import SecretStr

from contracts.ap2 import (
    HoldMandateContents,
    HoldReleaseContents,
    HoldReleaseReason,
    PaymentMandateContents,
    RefundMandateContents,
    RefundReason,
    sign_hold_mandate,
    sign_hold_release,
    sign_payment_mandate,
    sign_refund_mandate,
)
from contracts.common import Money
from contracts.crypto import KeyPair, generate_keypair, public_jwk
from payments_svc.flitt_signature import flitt_signature, verify_flitt_signature
from payments_svc.main import create_app
from payments_svc.settings import Settings

FLITT_BASE = "https://pay.flitt.com/api"
FLITT_KEY = "flitt-secret-never-log-me"
FLITT_MID = "1549901"
CONTROL = "http://control.test"
TOKEN = {"x-service-token": "tok-test"}


def signed_response(resp: dict[str, Any], secret: str = FLITT_KEY) -> dict[str, Any]:
    resp = {"response_status": "success", **resp}
    resp["signature"] = flitt_signature(resp, secret)
    return {"response": resp}


@dataclass
class FakeOrder:
    amount: int
    status: str = "created"
    reversals: dict[str, int] = field(default_factory=dict)


class FakeFlitt:
    """Stateful respx emulation of pay.flitt.com/api (signed requests and responses)."""

    def __init__(self, router: respx.MockRouter) -> None:
        self.orders: dict[str, FakeOrder] = {}
        self.create_bodies: list[dict[str, Any]] = []
        self.reverse_bodies: list[dict[str, Any]] = []
        self.status_calls = 0
        self.down = False
        self.lose_next_reverse_response = False
        self.lose_then_fail = False
        router.post(f"{FLITT_BASE}/checkout/url").mock(side_effect=self._create)
        router.post(f"{FLITT_BASE}/status/order_id").mock(side_effect=self._status)
        router.post(f"{FLITT_BASE}/reverse/order_id").mock(side_effect=self._reverse)

    def _req(self, request: httpx.Request) -> dict[str, Any]:
        req = json.loads(request.content)["request"]
        assert verify_flitt_signature(req, FLITT_KEY), "request signature invalid"
        return req

    def _create(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503)
        req = self._req(request)
        self.create_bodies.append(req)
        self.orders[req["order_id"]] = FakeOrder(amount=int(req["amount"]))
        return httpx.Response(
            200,
            json=signed_response(
                {
                    "checkout_url": f"https://pay.flitt.com/merchants/x/default/index.html?token={req['order_id']}",
                    "payment_id": 4242,
                }
            ),
        )

    def _status_body(self, order_id: str) -> dict[str, Any]:
        o = self.orders.get(order_id)
        if o is None:
            return {
                "response": {
                    "response_status": "failure",
                    "error_code": 1018,
                    "error_message": "Order not found",
                    "request_id": "r1",
                }
            }
        total_rev = sum(o.reversals.values())
        status = "reversed" if total_rev and total_rev >= o.amount else o.status
        return signed_response(
            {
                "order_id": order_id,
                "order_status": status,
                "amount": str(o.amount),
                "actual_amount": str(o.amount) if o.status == "approved" else "",
                "reversal_amount": str(total_rev),
                "currency": "GEL",
                "masked_card": "444455XXXXXX6666" if o.status == "approved" else "",
                "response_code": "",
            }
        )

    def _status(self, request: httpx.Request) -> httpx.Response:
        self.status_calls += 1
        if self.down:
            return httpx.Response(503)
        req = self._req(request)
        return httpx.Response(200, json=self._status_body(req["order_id"]))

    def _reverse(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503)
        req = self._req(request)
        self.reverse_bodies.append(req)
        o = self.orders[req["order_id"]]
        rid, amt = req["reverse_id"], int(req["amount"])
        if self.lose_then_fail:
            if rid in o.reversals:  # retry after the (applied) first attempt: refuse
                return httpx.Response(
                    200,
                    json={
                        "response": {
                            "response_status": "failure",
                            "error_code": 1030,
                            "error_message": "duplicate reverse",
                            "request_id": "r3",
                        }
                    },
                )
            o.reversals[rid] = amt
            return httpx.Response(504)
        if rid not in o.reversals:
            if sum(o.reversals.values()) + amt > o.amount:
                return httpx.Response(
                    200,
                    json={
                        "response": {
                            "response_status": "failure",
                            "error_code": 1030,
                            "error_message": "too much",
                            "request_id": "r2",
                        }
                    },
                )
            o.reversals[rid] = amt
        if self.lose_next_reverse_response:
            self.lose_next_reverse_response = False
            return httpx.Response(504)
        return httpx.Response(
            200,
            json=signed_response(
                {
                    "order_id": req["order_id"],
                    "reverse_status": "approved",
                    "reversal_amount": str(o.reversals[rid]),
                    "currency": "GEL",
                }
            ),
        )

    def set_status(self, order_id: str, status: str) -> None:
        self.orders[order_id].status = status

    def only_order(self) -> str:
        assert len(self.orders) == 1
        return next(iter(self.orders))

    def callback(self, order_id: str, status: str, secret: str = FLITT_KEY) -> dict[str, Any]:
        body: dict[str, Any] = {
            "order_id": order_id,
            "order_status": status,
            "amount": str(self.orders[order_id].amount),
            "currency": "GEL",
            "payment_id": 4242,
            "masked_card": "444455XXXXXX6666",
            "merchant_id": FLITT_MID,
        }
        body["signature"] = flitt_signature(body, secret)
        return body


@dataclass
class Env:
    settings: Settings
    control_keys: KeyPair
    router: respx.MockRouter
    audit: list[dict[str, Any]]
    events: list[dict[str, Any]]
    flitt: FakeFlitt
    now: Callable[[], datetime]
    tick: Callable[[timedelta], None]
    events_status: list[int]
    order_lookup: list[Callable[[str], dict[str, Any]]] = field(default_factory=list)

    def audit_types(self) -> list[str]:
        return [a["type"] for a in self.audit]

    def mandate(
        self,
        *,
        amount: int = 250000,
        nonce: str | None = None,
        ttl: timedelta = timedelta(minutes=15),
        key: KeyPair | None = None,
        key_id: str | None = None,
        purchase_id: str | None = None,
        hold_id: str | None = None,
        intent_id: str = "im-1",
    ) -> dict[str, Any]:
        k = key or self.control_keys
        now = self.now()
        contents = PaymentMandateContents(
            payment_mandate_id=f"pm-{uuid.uuid4().hex[:8]}",
            purchase_id=purchase_id or f"pur-{uuid.uuid4().hex[:8]}",
            intent_mandate_id=intent_id,
            intent_hash="a" * 64,
            cart_mandate_hash="b" * 64,
            checkout_id="co-1",
            merchant_id="techno",
            amount=Money.of(amount),
            nonce=nonce or uuid.uuid4().hex,
            issued_at=now - timedelta(seconds=1)
            if ttl > timedelta(0)
            else now - timedelta(hours=1),
            expires_at=now + ttl if ttl > timedelta(0) else now - timedelta(minutes=1),
            policy_version="p1",
            hold_id=hold_id,
        )
        pm = sign_payment_mandate(contents, k.private_key, key_id or self.control_keys.key_id)
        return pm.model_dump(mode="json")

    def hold_mandate(
        self,
        *,
        amount: int = 250000,
        intent_id: str = "im-1",
        hold_id: str | None = None,
        key: KeyPair | None = None,
        ttl: timedelta = timedelta(hours=2),
    ) -> dict[str, Any]:
        k = key or self.control_keys
        now = self.now()
        contents = HoldMandateContents(
            hold_mandate_id=f"hm-{uuid.uuid4().hex[:8]}",
            hold_id=hold_id or f"hold-{uuid.uuid4().hex[:12]}",
            intent_mandate_id=intent_id,
            intent_hash="a" * 64,
            user_id="u-1",
            payee="gadamkhdeli-platform",
            amount=Money.of(amount),
            nonce=uuid.uuid4().hex,
            issued_at=now - timedelta(seconds=1),
            expires_at=now + ttl,
            policy_version="p1",
        )
        return sign_hold_mandate(contents, k.private_key, self.control_keys.key_id).model_dump(
            mode="json"
        )

    def hold_release(
        self, hold: dict[str, Any], *, key: KeyPair | None = None, hold_id: str | None = None
    ) -> dict[str, Any]:
        k = key or self.control_keys
        now = self.now()
        contents = HoldReleaseContents(
            release_id=f"hr-{uuid.uuid4().hex[:8]}",
            hold_id=hold_id or hold["hold_id"],
            hold_mandate_id=hold["hold_mandate_id"],
            intent_mandate_id=hold["intent_mandate_id"],
            reason=HoldReleaseReason.REVOKED,
            nonce=uuid.uuid4().hex,
            issued_at=now - timedelta(seconds=1),
            expires_at=now + timedelta(minutes=15),
        )
        return sign_hold_release(contents, k.private_key, self.control_keys.key_id).model_dump(
            mode="json"
        )

    def _payment_json(self, payment_id: str) -> dict[str, Any]:
        found = self.order_lookup[-1](payment_id) if self.order_lookup else {}
        return found or {"provider_order_id": "gdk-unknown", "purchase_id": "pur-unknown"}

    def refund_mandate(
        self,
        payment_id: str,
        amount: int,
        *,
        refund_id: str | None = None,
        key: KeyPair | None = None,
        nonce: str | None = None,
        order_id: str | None = None,
    ) -> dict[str, Any]:
        k = key or self.control_keys
        rid = refund_id or f"rf-{uuid.uuid4().hex[:8]}"
        now = self.now()
        contents = RefundMandateContents(
            refund_id=rid,
            reverse_id=rid,
            payment_id=payment_id,
            order_id=order_id or str(self._payment_json(payment_id)["provider_order_id"]),
            purchase_id=str(self._payment_json(payment_id)["purchase_id"]),
            amount=Money.of(amount),
            reason=RefundReason.DAMAGED,
            nonce=nonce or f"n-{rid}",
            issued_at=now - timedelta(seconds=1),
            expires_at=now + timedelta(minutes=15),
        )
        return sign_refund_mandate(contents, k.private_key, self.control_keys.key_id).model_dump(
            mode="json"
        )


def make_settings(tmp_path: Path, **over: Any) -> Settings:
    base: dict[str, Any] = {
        "data_dir": str(tmp_path),
        "service_token": "tok-test",
        "service_token_payments": "tok-payments-identity",
        "control_url": CONTROL,
        "payments_url": "http://payments.test",
        "payment_provider": "mock",
        "flitt_merchant_id": FLITT_MID,
        "flitt_payment_key": SecretStr(FLITT_KEY),
        "flitt_retry_wait_s": 0,
        "event_retry_wait_s": 0,
        "poller_enabled": False,
    }
    return Settings(_env_file=None, **{**base, **over})  # type: ignore[arg-type]


@pytest.fixture
def env(tmp_path: Path) -> Iterator[Env]:
    control_keys = generate_keypair()
    clock = {"now": datetime(2026, 12, 5, 12, 0, tzinfo=UTC)}
    audit: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    events_status: list[int] = []
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{CONTROL}/.well-known/jwks.json").respond(
            json={"keys": [public_jwk(control_keys.public_key, control_keys.key_id).model_dump()]}
        )

        # Calls to control carry payments' OWN identity token, never the shared mesh token.
        def on_audit(request: httpx.Request) -> httpx.Response:
            assert request.headers["x-service-token"] == "tok-payments-identity"
            audit.append(json.loads(request.content))
            return httpx.Response(200, json={"seq": len(audit)})

        def on_event(request: httpx.Request) -> httpx.Response:
            assert request.headers["x-service-token"] == "tok-payments-identity"
            code = events_status.pop(0) if events_status else 200
            if code < 300:
                events.append(json.loads(request.content))
            return httpx.Response(code, json={})

        router.post(f"{CONTROL}/internal/audit/events").mock(side_effect=on_audit)
        router.post(f"{CONTROL}/internal/payment-events").mock(side_effect=on_event)
        flitt = FakeFlitt(router)

        def tick(delta: timedelta) -> None:
            clock["now"] += delta

        yield Env(
            settings=make_settings(tmp_path),
            control_keys=control_keys,
            router=router,
            audit=audit,
            events=events,
            flitt=flitt,
            now=lambda: clock["now"],
            tick=tick,
            events_status=events_status,
        )


@pytest.fixture
def make_client(env: Env) -> Iterator[Callable[..., TestClient]]:
    opened: list[TestClient] = []

    def factory(**over: Any) -> TestClient:
        settings = env.settings.model_copy(update=over) if over else env.settings
        client = TestClient(create_app(settings, clock=env.now))
        client.__enter__()
        opened.append(client)

        def lookup(pid: str) -> dict[str, Any]:
            r = client.get(f"/v1/payments/{pid}", headers=TOKEN)
            return dict(r.json()) if r.status_code == 200 else {}

        env.order_lookup.append(lookup)
        return client

    yield factory
    for c in opened:
        c.__exit__(None, None, None)
