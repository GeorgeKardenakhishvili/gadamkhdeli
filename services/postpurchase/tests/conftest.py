from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from contracts.common import Money
from contracts.crypto import generate_keypair
from contracts.postpurchase import (
    ClaimEvidence,
    StoreClaimReceipt,
    StoreClaimState,
    StoreClaimStatus,
    StoreDecisionContents,
    StoreDecisionKind,
    sign_store_decision,
)
from contracts.ucp import Fulfillment, FulfillmentEvent, FulfillmentStatus, Order, Product
from postpurchase_svc.gateway import GatewayError
from postpurchase_svc.main import create_app
from postpurchase_svc.settings import Settings

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
TOKEN = "test-token"
PP_IDENTITY = "pp-identity-token"
CONTROL = "http://control.test"
FIREWALL = "http://firewall.test"
# Mirrors the real firewall's FW-INJ / FW-REF-1 rules closely enough for unit tests.
FLAG_WORDS = ("ignore previous", "system:", "refund approved", "approve full refund")


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now


class FakeGateway:
    """ShopGateway double: orders, products, the claim inbox and the store's decisions."""

    def __init__(self) -> None:
        self.orders: dict[str, Order] = {}
        self.down = False
        self.order_calls = 0
        self.claims: list[tuple[str, ClaimEvidence]] = []
        self.claims_down = False
        self.decisions: dict[str, StoreClaimStatus] = {}
        self.key = generate_keypair()

    def set_delivery(self, order_id: str, status: FulfillmentStatus, note: str = "") -> None:
        ev = FulfillmentEvent(status=status, at=T0, note=note)
        self.orders[order_id] = Order(
            order_id=order_id,
            checkout_id="co-1",
            merchant_id="shop-1",
            lines=[],
            paid={"amount_minor": 1, "currency": "GEL"},  # pyright: ignore[reportArgumentType]
            created_at=T0,
            fulfillment=Fulfillment(status=status, events=[ev]),
        )

    async def get_order(self, shop_id: str, order_id: str) -> Order:
        self.order_calls += 1
        if self.down or order_id not in self.orders:
            raise GatewayError("shop down")
        return self.orders[order_id]

    async def get_product(self, shop_id: str, sku: str) -> Product:
        if self.down:
            raise GatewayError("shop down")
        return Product(
            sku=sku,
            merchant_id=shop_id,
            title_ka="Logitech MX Master 3S მაუსი",
            category="accessory",
            price={"amount_minor": 32900, "currency": "GEL"},  # pyright: ignore[reportArgumentType]
            specs={"brand": "Logitech", "color": "graphite"},
        )

    async def submit_claim(self, shop_id: str, evidence: ClaimEvidence) -> StoreClaimReceipt:
        if self.down or self.claims_down:
            raise GatewayError("shop down")
        self.claims.append((shop_id, evidence))
        return StoreClaimReceipt(
            store_claim_id=f"sc-{len(self.claims)}",
            order_id=evidence.order_id,
            status="received",
            received_at=T0,
        )

    def decide(self, claim_id: str, decision: StoreDecisionKind, reason_ka: str = "") -> None:
        ev = next(e for _, e in self.claims if e.claim_id == claim_id)
        sc = f"sc-{[e.claim_id for _, e in self.claims].index(claim_id) + 1}"
        c = StoreDecisionContents(
            store_claim_id=sc,
            claim_id=claim_id,
            order_id=ev.order_id,
            merchant_id="shop-1",
            decision=decision,
            reason_ka=reason_ka,
            decided_at=T0,
            claimed_amount=Money(amount_minor=ev.paid_unit_price.amount_minor * ev.qty),
        )
        self.decisions[claim_id] = StoreClaimStatus(
            store_claim_id=sc,
            claim_id=claim_id,
            order_id=ev.order_id,
            status=StoreClaimState(decision.value),
            reason_ka=reason_ka,
            decision=sign_store_decision(c, self.key.private_key, "shop-1-k1"),
        )

    async def get_claim(self, shop_id: str, claim_id: str) -> StoreClaimStatus:
        if self.down:
            raise GatewayError("shop down")
        if claim_id in self.decisions:
            return self.decisions[claim_id]
        ev = next(e for _, e in self.claims if e.claim_id == claim_id)
        return StoreClaimStatus(
            store_claim_id="sc-1",
            claim_id=claim_id,
            order_id=ev.order_id,
            status=StoreClaimState.RECEIVED,
        )


FACTS = {
    "purchase_id": "pur-1",
    "shop_id": "shop-1",
    "intent_mandate_id": "int-1",
    "cart_mandate_id": "cart-1",
    "cart_mandate_hash": "c" * 64,
    "payment_mandate_id": "pm-1",
    "payment_mandate_hash": "d" * 64,
    "purchase_status": "completed",
    "payment_status": "approved",
    "payment_provider": "mock",
    "captured": {"amount_minor": 32900, "currency": "GEL"},
    "refunded": {"amount_minor": 0, "currency": "GEL"},
}


class Env:
    def __init__(self, client: TestClient, gw: FakeGateway, clock: Clock, mock: respx.MockRouter):
        self.client = client
        self.gw = gw
        self.clock = clock
        self.mock = mock
        self.refund_bodies: list[dict[str, Any]] = []
        self.audit_events: list[dict[str, Any]] = []
        self.firewall_up = True
        self.audit_status = 201
        # control's answers (the real rules are tested in control): see refunds() below
        self.control_status = 200
        self.auto_outcome = "route_to_store"
        self.store_outcome = "approved"
        self.refund_status = "approved"

    @property
    def headers(self) -> dict[str, str]:
        return {"x-service-token": TOKEN}

    def watch(
        self, order_id: str = "ord-1", paid: int = 100_000, qty: int = 1, sku: str = "lap-1"
    ) -> None:
        r = self.client.post(
            "/internal/orders",
            headers=self.headers,
            json={
                "order_id": order_id,
                "shop_id": "shop-1",
                "sku": sku,
                "qty": qty,
                "paid_unit_price": {"amount_minor": paid, "currency": "GEL"},
                "purchase_id": "pur-1",
            },
        )
        assert r.status_code in (200, 201), r.text

    @property
    def svc(self) -> Any:
        return self.client.app.state.service  # type: ignore[attr-defined]

    @property
    def claims(self) -> Any:
        return self.client.app.state.claims  # type: ignore[attr-defined]

    def events(self) -> list[str]:
        return [e["payload"].get("event") or e["type"] for e in self.audit_events]


@pytest.fixture
def make_env(tmp_path: Path) -> Iterator[Any]:
    stack: list[Any] = []

    def factory(**overrides: Any) -> Env:
        settings = Settings(
            data_dir=str(tmp_path),
            service_token=TOKEN,
            service_token_postpurchase=PP_IDENTITY,
            control_url=CONTROL,
            firewall_url=FIREWALL,
            workers_enabled=False,
            audit_backoff_s=0,
            vision_provider=overrides.pop("vision_provider", "mock"),
            **overrides,
        )
        gw = FakeGateway()
        clock = Clock()
        router = respx.MockRouter(assert_all_called=False)
        router.start()
        app = create_app(settings, gateway=gw, clock=clock)
        client = TestClient(app, headers={"x-service-token": TOKEN})
        client.__enter__()
        stack.append((client, router))
        env = Env(client, gw, clock, router)
        decided: dict[str, dict[str, Any]] = {}

        def refunds(request: httpx.Request) -> httpx.Response:
            assert request.headers["x-service-token"] == PP_IDENTITY  # postpurchase identity
            body = json.loads(request.content)
            env.refund_bodies.append(body)
            if env.control_status != 200:
                return httpx.Response(env.control_status, json={"title": "boom"})
            key = body.get("idempotency_key")
            if key in decided:  # idempotent replay with the CURRENT refund status
                return httpx.Response(
                    200, json={**decided[key], "refund_status": env.refund_status}
                )
            basis = body["damage_evidence"]["basis"]
            outcome = env.auto_outcome if basis == "auto_triage" else env.store_outcome
            approved = outcome == "approved"
            rule = "R-REF-AUTO" if basis == "auto_triage" else "R-REF-STORE"
            reasons = (
                [{"rule_id": rule, "outcome": "allow", "message_ka": "ok", "evidence": {}}]
                if approved
                else [
                    {
                        "rule_id": "R-REF-AUTO-CAP" if outcome == "route_to_store" else "R-REF-1",
                        "outcome": "deny",
                        "message_ka": "ზღვარს აჭარბებს",
                        "evidence": {"condition": "amount_within_cap"},
                    }
                ]
            )
            d = {
                "refund_id": f"rf-{len(decided) + 1}" if approved else None,
                "outcome": outcome,
                "reasons": reasons,
                "amount": body["amount"] if approved else None,
                "refund_status": env.refund_status if approved else None,
                "purchase_facts": FACTS,
                "audit_refs": [
                    {"seq": 900 + len(decided), "hash": "e" * 64, "type": "refund_decided"}
                ],
            }
            decided[key] = d
            return httpx.Response(200, json=d)

        def audit(request: httpx.Request) -> httpx.Response:
            # postpurchase writes to control with its OWN identity token (actor binding).
            assert request.headers["x-service-token"] == PP_IDENTITY
            if env.audit_status >= 300:
                return httpx.Response(env.audit_status, json={})
            body = json.loads(request.content)
            env.audit_events.append(body)
            n = len(env.audit_events)
            return httpx.Response(201, json={**body, "seq": n, "hash": f"{n:064x}"})

        def inspect(request: httpx.Request) -> httpx.Response:
            if not env.firewall_up:
                return httpx.Response(503)
            items = json.loads(request.content)["items"]
            results = []
            for it in items:
                bad = any(w in it["content"].lower() for w in FLAG_WORDS)
                results.append(
                    {
                        "source": it["source"],
                        "verdict": "malicious" if bad else "clean",
                        "confidence": 0.99,
                        "sanitized_text": "" if bad else it["content"],
                        "findings": [
                            {
                                "rule_id": "FW-REF-1",
                                "span": [0, 1],
                                "explanation": "refund claim",
                            }
                        ]
                        if bad
                        else [],
                    }
                )
            return httpx.Response(200, json={"results": results, "rule_version": "t"})

        router.post(f"{CONTROL}/v1/refunds").mock(side_effect=refunds)
        router.post(f"{CONTROL}/internal/audit/events").mock(side_effect=audit)
        router.post(f"{FIREWALL}/v1/inspect").mock(side_effect=inspect)
        return env

    yield factory
    for client, router in stack:
        client.__exit__(None, None, None)
        router.stop()


@pytest.fixture
def make_gateway() -> Any:
    return FakeGateway
