"""Test world for control: fake merchant gateway, respx-mocked peers, signed fixtures.

Outbound httpx goes through a respx router mounted as the app client's transport, so the
FastAPI TestClient itself is never intercepted and no network is used.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from pydantic import ValidationError

from contracts.ap2 import (
    CartContents,
    CartMandate,
    PaymentItem,
    PaymentMandate,
    PaymentReceipt,
    PaymentRequest,
    sign_cart,
)
from contracts.common import Addon, AddonKind, InstallmentOffer, LineItem, LineKind, Money
from contracts.crypto import KeyPair, generate_keypair, public_jwk, sign
from contracts.payments import (
    PaymentEvent,
    PaymentEventType,
    PaymentStatus,
    SignedPaymentEvent,
)
from contracts.policy import RefundRequest
from contracts.ucp import (
    CheckoutCreate,
    CheckoutSession,
    CheckoutStatus,
    CheckoutTotals,
    Product,
    UcpCapability,
    UcpProfile,
    UcpService,
    installments_ext,
)
from control_svc.auth import mint_user_session
from control_svc.main import create_app
from control_svc.merchants import MerchantError
from control_svc.platform import ServiceError
from control_svc.service import ControlService
from control_svc.settings import Settings

T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
SHOPS = {
    "techno": "http://techno.test",
    "gadget": "http://gadget.test",
    "bazari": "http://bazari.test",
}
FW = "http://firewall.test"
PAY = "http://payments.test"
PP = "http://postpurchase.test"
# Shared mesh token: control sends it to firewall/payments/postpurchase/shops; control itself
# does NOT accept it. Each peer has its own identity token for calls to control.
SHARED_TOKEN = "shared-mesh-token"
TOKEN = "test-token"
PAY_TOKEN = "test-payments-token"
PP_TOKEN = "test-postpurchase-token"
FW_TOKEN = "test-firewall-token"
WEB_TOKEN = "test-web-token"
SESSION_SECRET = "test-secret"
USER_SESSION = {"x-user-session": mint_user_session(SESSION_SECRET, "demo-user", 4_102_444_800)}
SVC = {"x-service-token": TOKEN}
PAY_SVC = {"x-service-token": PAY_TOKEN}
PP_SVC = {"x-service-token": PP_TOKEN}
FW_SVC = {"x-service-token": FW_TOKEN}
OPS = {"x-service-token": WEB_TOKEN}  # the web operator console
ANON = {"x-service-token": ""}  # opt out of OpsClient's default GET auth


class OpsClient(TestClient):
    """TestClient whose GETs default to the web operator token when the test sends neither a
    session nor a token, so state assertions stay terse. Pass ``headers=ANON`` to read
    unauthenticated. Non-GET requests are never defaulted."""

    def request(self, method: str, url: Any, **kw: Any) -> Any:  # type: ignore[override]
        if method.upper() == "GET":
            headers = dict(kw.get("headers") or {})
            if not {k.lower() for k in headers} & {"x-service-token", "x-user-session"}:
                headers.update(OPS)
            kw["headers"] = headers
        return super().request(method, url, **kw)


class Clock:
    def __init__(self, now: datetime = T0) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw: float) -> None:
        self.now = self.now + timedelta(**kw)


@dataclass
class FakeGateway:
    """MerchantGateway test double. Records every call."""

    products: dict[tuple[str, str], Product] = field(default_factory=dict)
    checkouts: dict[tuple[str, str], CheckoutSession] = field(default_factory=dict)
    calls: list[tuple[str, str, str]] = field(default_factory=list)
    receipts: list[PaymentReceipt] = field(default_factory=list)
    fail_product: Exception | None = None
    complete_error: Exception | None = None
    complete_errors: list[Exception] = field(default_factory=list)

    async def get_product(self, shop_id: str, sku: str) -> Product:
        self.calls.append(("get_product", shop_id, sku))
        if self.fail_product is not None:
            raise self.fail_product
        p = self.products.get((shop_id, sku))
        if p is None:
            raise MerchantError("not_found", sku)
        return p

    async def get_checkout(self, shop_id: str, checkout_id: str) -> CheckoutSession:
        self.calls.append(("get_checkout", shop_id, checkout_id))
        co = self.checkouts.get((shop_id, checkout_id))
        if co is None:
            raise MerchantError("checkout_not_found", checkout_id)
        return co

    async def complete_checkout(
        self, shop_id: str, checkout_id: str, receipt: PaymentReceipt, idempotency_key: str
    ) -> CheckoutSession:
        self.calls.append(("complete_checkout", shop_id, idempotency_key))
        self.receipts.append(receipt)
        if self.complete_errors:
            raise self.complete_errors.pop(0)
        if self.complete_error is not None:
            raise self.complete_error
        co = self.checkouts[(shop_id, checkout_id)]
        done = co.model_copy(
            update={"status": CheckoutStatus.COMPLETED, "order_id": f"ord-{checkout_id}"}
        )
        self.checkouts[(shop_id, checkout_id)] = done
        return done

    async def cancel_checkout(
        self, shop_id: str, checkout_id: str, idempotency_key: str
    ) -> CheckoutSession:
        self.calls.append(("cancel_checkout", shop_id, idempotency_key))
        co = self.checkouts[(shop_id, checkout_id)]
        done = co.model_copy(update={"status": CheckoutStatus.CANCELED})
        self.checkouts[(shop_id, checkout_id)] = done
        return done

    def called(self, name: str) -> list[tuple[str, str, str]]:
        return [c for c in self.calls if c[0] == name]


@dataclass
class InternalResult:
    """Response-shaped result of an in-process service call."""

    status_code: int
    body: dict[str, Any]

    def json(self) -> dict[str, Any]:
        return self.body

    @property
    def text(self) -> str:
        return json.dumps(self.body)


@dataclass
class World:
    client: TestClient
    svc: ControlService
    gateway: FakeGateway
    router: respx.Router
    clock: Clock
    merchant_keys: dict[str, KeyPair]
    payments_key: KeyPair
    user_key: KeyPair
    user_kid: str
    firewall_verdict: dict[str, Any] = field(
        default_factory=lambda: {"verdict": "allow", "confidence": 0.95}
    )
    inspect_verdict: str = "clean"
    firewall_down: bool = False
    payments_down: bool = False
    payments_lose_response: bool = False
    refunds_down: bool = False
    refunds_reject: bool = False  # payments answers a definitive 409
    payments: dict[str, dict[str, Any]] = field(default_factory=dict)
    mandates: list[PaymentMandate] = field(default_factory=list)
    refund_mandates: list[dict[str, Any]] = field(default_factory=list)
    refund_status: str = "approved"
    order_watches: list[dict[str, Any]] = field(default_factory=list)
    # D12 fake payments holds (mirrors services/payments rules)
    holds: dict[str, dict[str, Any]] = field(default_factory=dict)
    hold_mandates: list[dict[str, Any]] = field(default_factory=list)
    hold_releases: list[dict[str, Any]] = field(default_factory=list)
    holds_supported: bool = True
    capture_reject: str | None = None  # payments refuses the next capture with this reason

    def hold_of(self, intent_id: str) -> dict[str, Any]:
        return next(h for h in self.holds.values() if h["intent_mandate_id"] == intent_id)

    def authorise_hold(self, intent_id: str, status: str = "authorized") -> dict[str, Any]:
        """The user approves the hold on the hosted page (provider side)."""
        h = self.hold_of(intent_id)
        h["status"] = status
        return h

    # ------------------------------------------------------------ catalogue

    def add_product(
        self,
        shop: str = "techno",
        sku: str = "LAP-1",
        price: int = 200_000,
        *,
        category: str = "laptop",
        delivery: int = 0,
        addons: list[Addon] | None = None,
        plans: list[InstallmentOffer] | None = None,
        in_stock: bool = True,
        description: str = "სამუშაო ლეპტოპი",
    ) -> Product:
        p = Product(
            sku=sku,
            merchant_id=shop,
            title_ka=f"ლეპტოპი {sku}",
            description_ka=description,
            category=category,
            price=Money(amount_minor=price),
            delivery=Money(amount_minor=delivery),
            addons=addons or [],
            in_stock=in_stock,
            ext=installments_ext(plans or []),
        )
        self.gateway.products[(shop, sku)] = p
        return p

    def make_cart(
        self,
        shop: str = "techno",
        sku: str = "LAP-1",
        qty: int = 1,
        *,
        addon_ids: tuple[str, ...] = (),
        plan_id: str | None = None,
        unit_price: int | None = None,
        extra_lines: tuple[LineItem, ...] = (),
        expiry: timedelta = timedelta(minutes=30),
        sign_key: KeyPair | None = None,
        merchant_id: str | None = None,
        confirm: bool = False,
    ) -> CartMandate:
        p = self.gateway.products[(shop, sku)]
        lines = [
            LineItem(
                line_id="l1",
                kind=LineKind.PRODUCT,
                sku=sku,
                title_ka=p.title_ka,
                quantity=qty,
                unit_price=Money(
                    amount_minor=unit_price if unit_price is not None else p.price.amount_minor
                ),
            )
        ]
        plan = next((o for o in p.installment_offers() if o.plan_id == plan_id), None)
        wanted = set(addon_ids) | {a.addon_id for a in p.addons if a.mandatory}
        if plan:
            wanted |= set(plan.mandatory_addons)
        for a in p.addons:
            if a.addon_id in wanted:
                lines.append(
                    LineItem(
                        line_id=f"a-{a.addon_id}",
                        kind=LineKind.INSURANCE
                        if a.kind is AddonKind.INSURANCE
                        else LineKind.ADDON,
                        addon_id=a.addon_id,
                        title_ka=a.title_ka,
                        quantity=qty,
                        unit_price=a.price,
                    )
                )
        lines.extend(extra_lines)
        lines.append(
            LineItem(
                line_id="delivery",
                kind=LineKind.DELIVERY,
                title_ka="მიტანა",
                quantity=1,
                unit_price=p.delivery,
            )
        )
        checkout_id = f"co-{uuid.uuid4().hex[:8]}"
        items = [
            PaymentItem(label=li.title_ka, amount=Money(amount_minor=li.total_minor()))
            for li in lines
        ]
        total = sum(li.total_minor() for li in lines)
        contents = CartContents(
            id=f"cart-{uuid.uuid4().hex[:8]}",
            checkout_id=checkout_id,
            merchant_id=merchant_id or shop,
            merchant_name=f"{shop} (MOCK)",
            line_items=lines,
            payment_request=PaymentRequest(items=items, total=Money(amount_minor=total)),
            installment_plan=plan,
            user_cart_confirmation_required=confirm,
            cart_expiry=self.clock.now + expiry,
        )
        key = sign_key or self.merchant_keys[shop]
        cart = sign_cart(contents, key.private_key, f"{shop}-k1" if sign_key is None else "rogue")
        self.gateway.checkouts[(shop, checkout_id)] = CheckoutSession(
            id=checkout_id,
            merchant_id=shop,
            status=CheckoutStatus.INCOMPLETE,
            line_items=lines,
            totals=CheckoutTotals(
                items_total=Money(amount_minor=lines[0].total_minor()),
                addons_total=Money(amount_minor=0),
                delivery_total=p.delivery,
                total=Money(amount_minor=total),
            ),
            installment_plan=plan,
            expires_at=contents.cart_expiry,
            cart_mandate=cart,
            created_at=self.clock.now,
        )
        return cart

    # ---------------------------------------------------------------- intents

    def create_intent(self, *, sign_it: bool = True, **overrides: Any) -> str:
        body: dict[str, Any] = {
            "mode": "buy_now",
            "natural_language_description": "სამუშაო ლეპტოპი 2500 ₾-მდე",
            "categories": ["laptops"],
            "budget_max": {"amount_minor": 250_000, "currency": "GEL"},
            "max_installment_months": 12,
            "allow_installments": True,
            "max_quantity": 1,
            "intent_expiry": (self.clock.now + timedelta(days=1)).isoformat(),
        }
        body.update(overrides)
        r = self.client.post("/v1/mandates/intent", json=body, headers=SVC)
        assert r.status_code == 201, r.text
        intent_id = r.json()["mandate"]["id"]
        if sign_it:
            self.sign_intent(intent_id)
        return intent_id

    def sign_intent(
        self, intent_id: str, key: KeyPair | None = None, *, payment_hold: bool = False
    ) -> Any:
        payload = self.client.get(f"/v1/mandates/intent/{intent_id}/signing-payload").json()
        sig = sign((key or self.user_key).private_key, payload["payload"])
        q = "?payment_hold=true" if payment_hold else ""
        r = self.client.post(
            f"/v1/mandates/intent/{intent_id}/sign{q}",
            json={"signature": sig, "key_id": self.user_kid},
            headers=USER_SESSION,
        )
        if key is None:
            assert r.status_code == 200, r.text
        return r

    # -------------------------------------------------------------- purchases

    def purchase(
        self,
        intent_id: str,
        cart: CartMandate,
        *,
        requested: CheckoutCreate | None = None,
        shop: str | None = None,
        selected_plan_id: str | None = None,
    ) -> dict[str, Any]:
        c = cart.contents
        body = {
            "intent_mandate_id": intent_id,
            "shop_id": shop or c.merchant_id,
            "checkout_id": c.checkout_id,
            "cart_mandate": cart.model_dump(mode="json"),
            "selected_plan_id": selected_plan_id,
            "requested_checkout": requested.model_dump(mode="json") if requested else None,
            "rationale": "ყველაზე დაბალი რეალური ღირებულება",
        }
        r = self.client.post("/v1/purchases", json=body, headers=SVC)
        assert r.status_code == 200, r.text
        return r.json()

    def full(self, purchase_id: str) -> dict[str, Any]:
        r = self.client.get(f"/v1/purchases/{purchase_id}?view=full", headers=USER_SESSION)
        assert r.status_code == 200, r.text
        return r.json()

    def rules(self, decision: dict[str, Any]) -> list[str]:
        return [h["rule_id"] for h in decision["reasons"]]

    # --------------------------------------------------------- payment events

    def payment_event(
        self,
        purchase_id: str,
        type_: PaymentEventType = PaymentEventType.PAID,
        *,
        event_id: str | None = None,
        refunded_total: int = 0,
        refund_id: str | None = None,
        key: KeyPair | None = None,
    ) -> Any:
        p = self.full(purchase_id)
        status = {
            PaymentEventType.PAID: PaymentStatus.APPROVED,
            PaymentEventType.DECLINED: PaymentStatus.DECLINED,
            PaymentEventType.EXPIRED: PaymentStatus.EXPIRED,
            PaymentEventType.REFUNDED: PaymentStatus.REVERSED,
            PaymentEventType.PARTIALLY_REFUNDED: PaymentStatus.PARTIALLY_REVERSED,
            PaymentEventType.REFUND_FAILED: PaymentStatus.APPROVED,
        }[type_]
        ev = PaymentEvent(
            event_id=event_id or f"ev-{uuid.uuid4().hex[:8]}",
            type=type_,
            payment_id=p["payment_id"] or "pay-x",
            payment_mandate_id=p["payment_mandate_id"],
            purchase_id=purchase_id,
            provider_order_id=f"gdk-{p['payment_mandate_id']}",
            status=status,
            amount=Money.model_validate(p["amount"]),
            refunded_total=Money(amount_minor=refunded_total),
            refund_id=refund_id,
            occurred_at=self.clock.now,
        )
        if ev.payment_id in self.payments and type_ in (
            PaymentEventType.PAID,
            PaymentEventType.DECLINED,
            PaymentEventType.EXPIRED,
        ):
            self.payments[ev.payment_id]["status"] = status.value
        k = key or self.payments_key
        signed = SignedPaymentEvent(event=ev, signature=sign(k.private_key, ev), key_id="pay-k1")
        return self.client.post(
            "/internal/payment-events", json=signed.model_dump(mode="json"), headers=PAY_SVC
        )

    def refund_internal(self, body: dict[str, Any]) -> InternalResult:
        """Control-internal refund path (merchant_failure, orphan refunds): the HTTP edge only
        accepts ``reason=damaged`` with evidence, so cap/race tests call the service directly,
        on the same portal (event loop) as the HTTP client. ServiceError -> its status."""
        try:
            req = RefundRequest.model_validate(body)
        except ValidationError as e:
            return InternalResult(422, {"detail": str(e)})
        portal = self.client.portal
        assert portal is not None
        try:
            d = portal.call(self.svc.request_refund, req)
        except ServiceError as e:
            return InternalResult(e.status, {"detail": e.detail})
        return InternalResult(200, d.model_dump(mode="json"))

    def audit_types(self) -> list[str]:
        return [e["type"] for e in self.client.get("/v1/audit?limit=1000").json()]


def _install_peers(w: World) -> None:
    r = w.router

    def validate(request: httpx.Request) -> httpx.Response:
        if w.firewall_down:
            raise httpx.ConnectError("firewall down")
        return httpx.Response(
            200, json={**w.firewall_verdict, "findings": [], "rule_version": "fw-t"}
        )

    def inspect(request: httpx.Request) -> httpx.Response:
        if w.firewall_down:
            raise httpx.ConnectError("firewall down")
        items = json.loads(request.content)["items"]
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "source": it["source"],
                        "verdict": w.inspect_verdict,
                        "confidence": 0.97,
                        "sanitized_text": it["content"],
                        "findings": [],
                    }
                    for it in items
                ],
                "rule_version": "fw-t",
            },
        )

    def problem(status: int, reason: str) -> httpx.Response:
        return httpx.Response(status, json={"title": reason, "status": status, "reason": reason})

    def create_hold(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        c = body["contents"]
        if not w.holds_supported:
            return problem(409, "holds_unsupported")
        w.hold_mandates.append(body)
        w.holds[c["hold_id"]] = {
            "hold_id": c["hold_id"],
            "hold_mandate_id": c["hold_mandate_id"],
            "intent_mandate_id": c["intent_mandate_id"],
            "provider": "mock",
            "provider_order_id": f"gdk-hold-{c['hold_id']}",
            "checkout_url": f"https://pay.test/checkout/{c['hold_id']}",
            "status": "created",
            "amount": c["amount"],
            "captured": {"amount_minor": 0, "currency": "GEL"},
            "released": {"amount_minor": 0, "currency": "GEL"},
            "capture_payment_id": None,
            "error": None,
            "created_at": c["issued_at"],
            "updated_at": c["issued_at"],
            "expires_at": c["expires_at"],
        }
        return httpx.Response(200, json=w.holds[c["hold_id"]])

    def get_hold(request: httpx.Request) -> httpx.Response:
        hid = request.url.path.rsplit("/", 1)[-1]
        if hid not in w.holds:
            return problem(404, "not_found")
        return httpx.Response(200, json=w.holds[hid])

    def release_hold(request: httpx.Request) -> httpx.Response:
        hid = request.url.path.split("/")[-2]
        body = json.loads(request.content)
        assert body["contents"]["hold_id"] == hid
        w.hold_releases.append(body)
        h = w.holds[hid]
        if h["status"] in ("created", "processing"):
            h["status"] = "released"
        elif h["status"] == "authorized":
            h["status"] = "released"
            h["released"] = dict(h["amount"])
        return httpx.Response(200, json=h)

    def capture(pm: PaymentMandate) -> httpx.Response:
        c = pm.contents
        pid = f"pay-{c.payment_mandate_id}"
        if pid in w.payments:
            return httpx.Response(200, json=w.payments[pid])
        h = w.holds.get(c.hold_id or "")
        if h is None or h["intent_mandate_id"] != c.intent_mandate_id:
            return problem(403, "hold_binding_mismatch")
        if w.capture_reject:
            reason, w.capture_reject = w.capture_reject, None
            return problem(409, reason)
        if h["capture_payment_id"]:
            return problem(409, "hold_already_captured")
        if h["status"] != "authorized":
            return problem(409, "hold_not_authorized")
        if c.amount.amount_minor > h["amount"]["amount_minor"]:
            return problem(403, "capture_exceeds_hold")
        w.mandates.append(pm)
        h.update(
            status="captured",
            captured=c.amount.model_dump(mode="json"),
            released={
                "amount_minor": h["amount"]["amount_minor"] - c.amount.amount_minor,
                "currency": "GEL",
            },
            capture_payment_id=pid,
        )
        w.payments[pid] = {
            "payment_id": pid,
            "payment_mandate_id": c.payment_mandate_id,
            "purchase_id": c.purchase_id,
            "provider": "mock",
            "provider_order_id": h["provider_order_id"],
            "checkout_url": None,
            "status": "approved",
            "amount": c.amount.model_dump(mode="json"),
            "created_at": c.issued_at.isoformat(),
            "updated_at": c.issued_at.isoformat(),
            "expires_at": c.expires_at.isoformat(),
            "hold_id": c.hold_id,
        }
        if w.payments_lose_response:
            raise httpx.ReadTimeout("capture response lost")
        return httpx.Response(200, json=w.payments[pid])

    def create_payment(request: httpx.Request) -> httpx.Response:
        """Mirrors payments: idempotent per mandate, 403 expired, 409 second active payment."""
        if w.payments_down:
            raise httpx.ConnectError("payments down")
        pm = PaymentMandate.model_validate_json(request.content)
        c = pm.contents
        if c.hold_id is not None:
            return capture(pm)
        pid = f"pay-{c.payment_mandate_id}"
        if pid in w.payments:
            return httpx.Response(200, json=w.payments[pid])
        live = next(
            (
                p
                for p in w.payments.values()
                if p["purchase_id"] == c.purchase_id
                and p["status"] in ("created", "processing", "approved")
            ),
            None,
        )
        if live is not None:
            return httpx.Response(
                409,
                json={
                    "title": "Conflict",
                    "status": 409,
                    "reason": "active_payment_exists",
                    "payment_id": live["payment_id"],
                },
            )
        if c.expires_at <= w.clock.now:
            return httpx.Response(403, json={"title": "Mandate expired", "status": 403})
        w.mandates.append(pm)
        w.payments[pid] = {
            "payment_id": pid,
            "payment_mandate_id": c.payment_mandate_id,
            "purchase_id": c.purchase_id,
            "provider": "mock",
            "provider_order_id": f"gdk-{c.payment_mandate_id}",
            "checkout_url": f"https://pay.test/checkout/{c.payment_mandate_id}",
            "status": "created",
            "amount": c.amount.model_dump(mode="json"),
            "created_at": c.issued_at.isoformat(),
            "updated_at": c.issued_at.isoformat(),
            "expires_at": c.expires_at.isoformat(),
        }
        if w.payments_lose_response:
            raise httpx.ReadTimeout("response lost")
        return httpx.Response(201, json=w.payments[pid])

    def get_payment(request: httpx.Request) -> httpx.Response:
        pid = request.url.path.rsplit("/", 1)[-1]
        if pid not in w.payments:
            return httpx.Response(404, json={"title": "Not found", "status": 404})
        return httpx.Response(200, json=w.payments[pid])

    def create_refund(request: httpx.Request) -> httpx.Response:
        if w.refunds_down:
            raise httpx.ReadTimeout("refund timed out")
        if w.refunds_reject:
            return httpx.Response(409, json={"title": "Conflict", "status": 409})
        body = json.loads(request.content)
        c = body["contents"]
        pay = w.payments.get(c["payment_id"])
        if pay is None:
            return httpx.Response(404, json={"title": "Not found", "status": 404})
        if c["order_id"] != pay["provider_order_id"] or c["purchase_id"] != pay["purchase_id"]:
            # Mirrors payments: RefundMandate must be bound to the payment's own identifiers.
            return httpx.Response(
                403,
                json={"title": "Forbidden", "status": 403, "reason": "payment_binding_mismatch"},
            )
        w.refund_mandates.append(body)
        return httpx.Response(
            201,
            json={
                "refund_id": c["refund_id"],
                "reverse_id": c["reverse_id"],
                "payment_id": c["payment_id"],
                "order_id": c["order_id"],
                "amount": c["amount"],
                "reason": c["reason"],
                "status": w.refund_status,
                "created_at": c["issued_at"],
            },
        )

    def watch(request: httpx.Request) -> httpx.Response:
        w.order_watches.append(json.loads(request.content))
        return httpx.Response(201, json={})

    r.post(f"{FW}/v1/validate-action").mock(side_effect=validate)
    r.post(f"{FW}/v1/inspect").mock(side_effect=inspect)
    r.post(f"{PAY}/v1/payments").mock(side_effect=create_payment)
    r.post(f"{PAY}/v1/holds").mock(side_effect=create_hold)
    r.get(url__regex=rf"{PAY}/v1/holds/[^/]+$").mock(side_effect=get_hold)
    r.post(url__regex=rf"{PAY}/v1/holds/[^/]+/release$").mock(side_effect=release_hold)
    r.post(f"{PAY}/v1/refunds").mock(side_effect=create_refund)
    r.get(url__regex=rf"{PAY}/v1/payments/[^/]+$").mock(side_effect=get_payment)
    r.get(f"{PAY}/.well-known/jwks.json").mock(
        return_value=httpx.Response(
            200,
            json={
                "keys": [public_jwk(w.payments_key.public_key, "pay-k1").model_dump(mode="json")]
            },
        )
    )
    r.post(f"{PP}/internal/orders").mock(side_effect=watch)
    for shop, base in SHOPS.items():
        profile = UcpProfile(
            shop_id=shop,
            name=f"{shop} (MOCK)",
            services=[UcpService(endpoint=f"{base}/mcp")],
            capabilities=[UcpCapability(name="dev.ucp.shopping.checkout")],
            signing_keys=[public_jwk(w.merchant_keys[shop].public_key, f"{shop}-k1")],
        )
        r.get(f"{base}/.well-known/ucp").mock(
            return_value=httpx.Response(200, json=profile.model_dump(mode="json"))
        )


def make_settings(tmp_path: Any, **kw: Any) -> Settings:
    base: dict[str, Any] = {
        "data_dir": str(tmp_path),
        "db_url": f"sqlite:///{tmp_path}/control.db",
        "service_token": SHARED_TOKEN,
        "service_token_agent": TOKEN,
        "service_token_payments": PAY_TOKEN,
        "service_token_postpurchase": PP_TOKEN,
        "service_token_firewall": FW_TOKEN,
        "service_token_web": WEB_TOKEN,
        "firewall_url": FW,
        "payments_url": PAY,
        "postpurchase_url": PP,
        "merchant_urls": ",".join(SHOPS.values()),
        "demo_mode": True,
        "background_tasks": False,
        "control_signing_key": generate_keypair().private_key,
        "user_session_secret": SESSION_SECRET,
    }
    base.update(kw)
    return Settings(**base)


@pytest.fixture
def world(tmp_path: Any) -> Iterator[World]:
    w = build_world(tmp_path)
    yield w
    w.client.__exit__(None, None, None)


@pytest.fixture
def world_factory(tmp_path: Any) -> Any:
    """Build a world with custom settings: ``world_factory(demo_mode=False)``."""
    n = 0

    def make(**kw: Any) -> World:
        nonlocal n
        n += 1
        d = tmp_path / f"w{n}"
        d.mkdir()
        return build_world(d, **kw)

    return make


def build_world(tmp_path: Any, **settings_kw: Any) -> World:
    clock = Clock()
    gateway = FakeGateway()
    router = respx.Router(assert_all_mocked=True, assert_all_called=False)
    http = httpx.AsyncClient(transport=httpx.MockTransport(router.async_handler))
    app = create_app(
        make_settings(tmp_path, **settings_kw), gateway=gateway, http_client=http, clock=clock
    )
    client = OpsClient(app)
    client.__enter__()  # one event loop (portal) for the whole test, like production
    user = generate_keypair()
    w = World(
        client=client,
        svc=app.state.service,
        gateway=gateway,
        router=router,
        clock=clock,
        merchant_keys={s: generate_keypair() for s in SHOPS},
        payments_key=generate_keypair(),
        user_key=user,
        user_kid="user-k1",
    )
    _install_peers(w)
    r = client.post("/v1/merchants/refresh", headers=SVC)
    assert r.status_code == 200, r.text
    r = client.post(
        "/v1/users/keys",
        json={
            "user_id": "demo-user",
            "public_key_jwk": public_jwk(user.public_key, "user-k1").model_dump(mode="json"),
        },
        headers=USER_SESSION,
    )
    assert r.status_code == 201, r.text
    return w
