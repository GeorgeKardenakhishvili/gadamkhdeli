"""Shared e2e harness: URLs, user sessions, Ed25519 user keys, polling helpers.

Talks to the running docker compose stack over HTTP only. Imports `contracts` (shared lib) for
Ed25519 signing and canonical JSON. No service code is imported.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

import httpx

from contracts.crypto import generate_keypair, public_jwk, sign

ROOT = Path(__file__).resolve().parents[2]
SHOPS = {"techno": 8101, "gadget": 8102, "bazari": 8103}
PORTS = {
    **{f"shop-{k}": v for k, v in SHOPS.items()},
    "agent": 8200,
    "control": 8300,
    "firewall": 8400,
    "payments": 8500,
    "postpurchase": 8600,
}
AGENT = "http://localhost:8200"
CONTROL = "http://localhost:8300"
PAYMENTS = "http://localhost:8500"
POSTPURCHASE = "http://localhost:8600"
WEB = "http://localhost:3000"
SERVICE_TOKEN = "dev-internal-token"  # noqa: S105
SESSION_SECRET = "dev-user-session-secret"  # noqa: S105
SVC = {"x-service-token": SERVICE_TOKEN}  # shared mesh token: shops, payments, postpurchase, agent
# Control refuses the shared token: each caller has its own identity (compose dev defaults).
AGENT_SVC = {"x-service-token": "dev-agent-token"}  # the agent (purchases, drafts)
PAY_SVC = {"x-service-token": "dev-payments-token"}
PP_SVC = {"x-service-token": "dev-postpurchase-token"}  # refunds
OPS = {"x-service-token": "dev-web-token"}  # web operator console: audit reads, demo hooks
# MOCK store console on the shops: its own credential (shops + web server only, never the mesh).
STORE_CONSOLE = {"x-store-console-token": "dev-store-console-token"}
APPROVE_CARD = "4444555511116666"
DECLINE_CARD = "4444111155556666"

# Seed prices (tetri) used to restore merchant demo hooks.
SEED_PRICES = {
    "techno": {"TP-LEN-T14-16": 239900, "TP-HP-PB450": 219900, "TP-DELL-L5450": 254900},
    "gadget": {"GH-LEN-IP5": 199900, "GH-HP-PB450": 214900, "GH-LEN-T14-16": 229900},
    "bazari": {"MB-LEN-IP3": 109900},
}

T = TypeVar("T")


def shop_url(shop: str) -> str:
    return f"http://localhost:{SHOPS[shop]}"


def mint_session(user_id: str, ttl_s: int = 3600) -> str:
    exp = int(time.time()) + ttl_s
    mac = hmac.new(SESSION_SECRET.encode(), f"{user_id}.{exp}".encode(), hashlib.sha256).hexdigest()
    return f"{user_id}.{exp}.{mac}"


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def poll(fn: Callable[[], T | None], *, timeout: float = 30, every: float = 0.5, what: str = "") -> T:
    """Call fn until it returns a truthy value; fail with the last value on timeout."""
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        last = fn()
        if last:
            return last  # type: ignore[return-value]
        time.sleep(every)
    raise AssertionError(f"timeout after {timeout}s waiting for {what or fn}; last={last!r}")


def compose_logs(service: str, tail: int = 300) -> str:
    out = subprocess.run(  # noqa: S603
        ["docker", "compose", "logs", "--no-color", "--tail", str(tail), service],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return out.stdout + out.stderr


@dataclass
class User:
    """A unique test user with a real Ed25519 key registered at control."""

    http: httpx.Client
    user_id: str = field(default_factory=lambda: f"e2e-{uuid.uuid4().hex[:10]}")
    keypair: Any = field(default_factory=generate_keypair)

    def __post_init__(self) -> None:
        r = self.http.post(
            f"{CONTROL}/v1/users/keys",
            headers=self.hdr,
            json={
                "user_id": self.user_id,
                "public_key_jwk": public_jwk(self.keypair.public_key, self.keypair.key_id).model_dump(
                    mode="json"
                ),
            },
        )
        assert r.status_code == 201, r.text

    @property
    def hdr(self) -> dict[str, str]:
        return {"x-user-session": mint_session(self.user_id)}

    def sign_payload(self, payload: Any) -> dict[str, str]:
        return {"signature": sign(self.keypair.private_key, payload), "key_id": self.keypair.key_id}

    # -- intents
    def create_intent(self, **over: Any) -> str:
        draft: dict[str, Any] = {
            "mode": "buy_now",
            "natural_language_description": "e2e work laptop 16GB",
            "categories": ["laptop"],
            "budget_max": {"amount_minor": 250000, "currency": "GEL"},
            "max_installment_months": 0,
            "allow_installments": False,
            "merchants": [],
            "skus": [],
            "max_quantity": 1,
            "requires_refundability": True,
            "user_cart_confirmation_required": False,
            "intent_expiry": iso(datetime.now(UTC) + timedelta(hours=2)),
        }
        draft.update(over)
        r = self.http.post(f"{CONTROL}/v1/mandates/intent", headers=self.hdr, json=draft)
        assert r.status_code == 201, r.text
        return r.json()["mandate"]["id"]

    def sign_intent(self, intent_id: str, *, payment_hold: bool = False) -> dict[str, Any]:
        sp = self.http.get(
            f"{CONTROL}/v1/mandates/intent/{intent_id}/signing-payload", headers=self.hdr
        ).json()
        r = self.http.post(
            f"{CONTROL}/v1/mandates/intent/{intent_id}/sign",
            headers=self.hdr,
            params={"payment_hold": "true"} if payment_hold else None,
            json=self.sign_payload(sp["payload"]),
        )
        assert r.status_code == 200, r.text
        return r.json()

    def active_intent(self, **over: Any) -> str:
        iid = self.create_intent(**over)
        rec = self.sign_intent(iid)
        assert rec["status"] in ("active", "watching"), rec
        return iid

    def hold_intent(self, **over: Any) -> str:
        """D12: sign with ?payment_hold=true (as the dashboard does); a hold for the budget opens."""
        iid = self.create_intent(**over)
        rec = self.sign_intent(iid, payment_hold=True)
        assert rec["status"] == "active", rec
        return iid

    def hold(self, intent_id: str) -> dict[str, Any]:
        r = self.http.get(f"{CONTROL}/v1/mandates/intent/{intent_id}/hold", headers=self.hdr)
        assert r.status_code == 200, r.text
        return r.json()

    def wait_hold(self, intent_id: str, statuses: set[str], timeout: float = 30) -> dict[str, Any]:
        return poll(
            lambda: ((h := self.hold(intent_id))["status"] in statuses and h) or None,
            timeout=timeout,
            what=f"hold of {intent_id} in {statuses}",
        )

    def authorise_hold(self, intent_id: str, card: str = APPROVE_CARD) -> dict[str, Any]:
        """The one human payment step: approve the hold on the MOCK hosted page."""
        h = self.hold(intent_id)
        assert h["status"] == "created", h
        assert h["checkout_url"], h
        assert pay(self.http, h["checkout_url"], card=card).status_code == 200
        want = {"authorized", "captured"} if card == APPROVE_CARD else {"declined"}
        return self.wait_hold(intent_id, want)

    def revoke(self, intent_id: str) -> None:
        self.http.post(f"{CONTROL}/v1/mandates/intent/{intent_id}/revoke", headers=self.hdr)

    # -- purchases / approvals
    def purchases(self, intent_id: str) -> list[dict[str, Any]]:
        r = self.http.get(
            f"{CONTROL}/v1/purchases",
            params={"intent_mandate_id": intent_id, "view": "full"},
            headers=self.hdr,
        )
        assert r.status_code == 200, r.text
        return r.json()

    def purchase(self, purchase_id: str) -> dict[str, Any]:
        r = self.http.get(
            f"{CONTROL}/v1/purchases/{purchase_id}", params={"view": "full"}, headers=self.hdr
        )
        assert r.status_code == 200, r.text
        return r.json()

    def wait_purchase(self, purchase_id: str, statuses: set[str], timeout: float = 40) -> dict[str, Any]:
        return poll(
            lambda: (p := self.purchase(purchase_id))["status"] in statuses and p or None,
            timeout=timeout,
            what=f"purchase {purchase_id} in {statuses}",
        )

    def decide(self, approval_id: str, decision: str = "approved") -> httpx.Response:
        sp = self.http.get(
            f"{CONTROL}/v1/approvals/{approval_id}/signing-payload",
            params={"decision": decision},
            # operator read: a stranger's own session would be refused (403) here already;
            # these tests exercise the decision endpoint, so fetch the payload as the console.
            headers=OPS,
        ).json()
        payload = sp["payload"]
        return self.http.post(
            f"{CONTROL}/v1/approvals/{approval_id}/decision",
            headers=self.hdr,
            json={
                "decision": decision,
                "decided_at": payload["decided_at"],
                **self.sign_payload(payload),
            },
        )

    def retry_payment(self, purchase_id: str) -> httpx.Response:
        return self.http.post(
            f"{CONTROL}/v1/purchases/{purchase_id}/retry-payment", headers=self.hdr
        )


def pay(http: httpx.Client, checkout_url: str, *, card: str = "", action: str = "") -> httpx.Response:
    """Submit the MOCK hosted page the way the browser form does. Host is normalised to localhost."""
    path = checkout_url.split("/v1/mock/checkout/", 1)[1].split("?")[0].rstrip("/")
    q = f"card={card}" if card else f"action={action}"
    return http.post(f"{PAYMENTS}/v1/mock/checkout/{path}/pay?{q}")


# ---------------------------------------------------------------- agent runs
def start_run(http: httpx.Client, intent_id: str) -> str:
    r = http.post(f"{AGENT}/v1/runs", json={"intent_mandate_id": intent_id})
    assert r.status_code == 201, r.text
    return r.json()["run_id"]


def run_events(http: httpx.Client, run_id: str, timeout: float = 60) -> list[dict[str, Any]]:
    """Read the SSE stream until it closes (terminal event) and return parsed events."""
    events: list[dict[str, Any]] = []
    with http.stream("GET", f"{AGENT}/v1/runs/{run_id}/events", timeout=timeout) as r:
        for line in r.iter_lines():
            if line.startswith("data:"):
                events.append(json.loads(line[5:].strip()))
    return events


def run_to_end(http: httpx.Client, intent_id: str) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    rid = start_run(http, intent_id)
    evs = run_events(http, rid)
    run = poll(
        lambda: (r := http.get(f"{AGENT}/v1/runs/{rid}").json())["status"] != "running" and r or None,
        what="run end",
    )
    return rid, evs, run


def decisions(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [e for e in events if e["type"] == "purchase_decision"]


# --------------------------------------------------------------------- audit
def audit_all(http: httpx.Client) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    after = 0
    while True:
        r = http.get(f"{CONTROL}/v1/audit", params={"after_seq": after, "limit": 1000}, headers=OPS)
        page = r.json()
        if not page:
            return out
        out.extend(page)
        after = page[-1]["seq"]


def audit_mentioning(http: httpx.Client, *needles: str) -> list[dict[str, Any]]:
    evs = audit_all(http)
    return [e for e in evs if any(n in json.dumps(e["payload"]) or n == e.get("trace_id") for n in needles)]


def assert_audit_ok(http: httpx.Client) -> None:
    r = http.get(f"{CONTROL}/audit/verify")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True, body


# ------------------------------------------------------------- merchant hooks
def shop_hook(http: httpx.Client, shop: str, name: str, body: dict[str, Any]) -> None:
    r = http.post(f"{shop_url(shop)}/admin/mock/{name}", headers=SVC, json=body)
    assert r.status_code == 204, r.text


def set_price(http: httpx.Client, shop: str, sku: str, minor: int) -> None:
    shop_hook(http, shop, "price", {"sku": sku, "amount_minor": minor})


# ------------------------------------------------------------------ MCP (shops)
def mcp_call(shop: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Call a shop's UCP MCP tool (streamable HTTP at /mcp/) and return structured content."""
    import asyncio

    from mcp import Client

    async def _go() -> dict[str, Any]:
        async with Client(f"{shop_url(shop)}/mcp/", read_timeout_seconds=30.0) as c:
            res = await c.call_tool(tool, args)
            return res.structured_content or {}

    return asyncio.run(_go())


def direct_purchase(
    http: httpx.Client,
    intent_id: str,
    shop: str,
    sku: str,
    *,
    plan_id: str | None = None,
    addon_ids: list[str] | None = None,
    disclose_addons: bool = True,
) -> dict[str, Any]:
    """Create a real merchant-signed cart over MCP and submit it to control as the agent would.

    Returns {"decision": PurchaseDecision JSON, "checkout": CheckoutSession JSON}.
    """
    create = {
        "line_items": [{"sku": sku, "qty": 1}],
        "installment_plan_id": plan_id,
        "addon_ids": addon_ids or [],
    }
    co = mcp_call(shop, "create_checkout", create)
    assert "error" not in co, co
    req_checkout = create if disclose_addons else {**create, "addon_ids": []}
    r = http.post(
        f"{CONTROL}/v1/purchases",
        headers=AGENT_SVC,
        json={
            "intent_mandate_id": intent_id,
            "shop_id": shop,
            "checkout_id": co["id"],
            "cart_mandate": co["cart_mandate"],
            "selected_plan_id": plan_id,
            "requested_checkout": req_checkout,
            "rationale": "e2e direct purchase",
        },
    )
    assert r.status_code == 200, r.text
    return {"decision": r.json(), "checkout": co}


# ------------------------------------------------------------- postpurchase
# 1x1 PNG claim evidence without a VisionMOCK marker (an "unclear" verdict: never auto-refunds).
PNG_1X1 = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c63"
    "60000002000001e221bc330000000049454e44ae426082"
)


def _png_chunk(ctype: bytes, body: bytes) -> bytes:
    import struct
    import zlib

    crc = zlib.crc32(ctype + body) & 0xFFFFFFFF
    return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", crc)


def mock_png(scenario: str | None = None, text: str | None = None) -> bytes:
    """1x1 PNG whose tEXt chunk `vision-mock` picks the VisionMOCK verdict (the stack runs
    VISION_PROVIDER=mock): damaged | cracked_screen | intact | wrong_item | injected |
    low_confidence | error. `vision-mock-text` sets the text the "model" read in the photo.
    A fresh uuid chunk makes every photo unique (distinct SHA-256)."""
    import struct
    import zlib

    chunks = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
    if scenario:
        chunks += _png_chunk(b"tEXt", b"vision-mock\x00" + scenario.encode())
    if text:
        chunks += _png_chunk(b"tEXt", b"vision-mock-text\x00" + text.encode("latin-1"))
    chunks += _png_chunk(b"tEXt", b"nonce\x00" + uuid.uuid4().hex.encode())
    idat = _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\x00"))
    return b"\x89PNG\r\n\x1a\n" + chunks + idat + _png_chunk(b"IEND", b"")


def file_claim(
    http: httpx.Client,
    order_id: str,
    filename: str = "damaged_item.png",
    note: str = "damaged",
    photo: bytes = PNG_1X1,
) -> httpx.Response:
    return http.post(
        f"{POSTPURCHASE}/v1/claims",
        headers=SVC,
        data={"order_id": order_id, "kind": "damaged", "note_ka": note},
        files={"photo": (filename, photo, "image/png")},
        timeout=60,
    )


def claims_tick(http: httpx.Client) -> None:
    r = http.post(f"{POSTPURCHASE}/internal/claims/tick", headers=SVC, timeout=60)
    assert r.status_code == 200, r.text


def wait_claim(http: httpx.Client, claim_id: str, statuses: set[str], timeout: float = 40) -> dict[str, Any]:
    def _check() -> dict[str, Any] | None:
        claims_tick(http)
        c = get_claim(http, claim_id)
        return c if c["status"] in statuses else None

    return poll(_check, timeout=timeout, every=1.0, what=f"claim {claim_id} in {statuses}")


def store_claims(http: httpx.Client, shop: str) -> list[dict[str, Any]]:
    """MOCK store console inbox (DEMO_MODE + STORE_CONSOLE_TOKEN)."""
    r = http.get(f"{shop_url(shop)}/admin/mock/claims", headers=STORE_CONSOLE)
    assert r.status_code == 200, r.text
    return r.json()


def store_decide(
    http: httpx.Client, shop: str, store_claim_id: str, decision: str, reason_ka: str = ""
) -> dict[str, Any]:
    if decision == "accept":
        r = http.post(
            f"{shop_url(shop)}/admin/mock/claims/{store_claim_id}/accept", headers=STORE_CONSOLE, json={}
        )
    else:
        r = http.post(
            f"{shop_url(shop)}/admin/mock/claims/{store_claim_id}/dispute",
            headers=STORE_CONSOLE,
            json={"reason_ka": reason_ka},
        )
    assert r.status_code == 200, r.text
    return r.json()


def get_claim(http: httpx.Client, claim_id: str) -> dict[str, Any]:
    return http.get(f"{POSTPURCHASE}/v1/claims/{claim_id}", headers=SVC).json()


def tracking(http: httpx.Client, order_id: str) -> dict[str, Any]:
    return http.get(f"{POSTPURCHASE}/v1/orders/{order_id}/tracking", headers=SVC).json()


def chain_for(http: httpx.Client, *needles: str) -> list[dict[str, Any]]:
    """Audit events whose payload mentions any needle, plus events sharing their trace_ids."""
    evs = audit_all(http)
    direct = [e for e in evs if any(n and n in json.dumps(e["payload"]) for n in needles)]
    traces = {e["trace_id"] for e in direct if e.get("trace_id")}
    return [e for e in evs if e in direct or e.get("trace_id") in traces]


def types(evs: list[dict[str, Any]]) -> set[str]:
    return {e["type"] for e in evs}


# --------------------------------------------------------- MOCK callbacks
MOCK_PROVIDER_SECRET = "mock-provider-secret"  # noqa: S105  PaymentProviderMOCK constant


def flitt_sig(params: dict[str, Any], secret: str) -> str:
    """Flitt-format SHA-1: sha1(secret|values of non-empty params sorted by name)."""
    parts = [secret] + [str(params[k]) for k in sorted(params) if k != "signature" and params[k] not in ("", None)]
    return hashlib.sha1("|".join(parts).encode()).hexdigest()  # noqa: S324


def callback_body(order_id: str, status: str, amount_minor: int, *, secret: str = MOCK_PROVIDER_SECRET) -> dict[str, Any]:
    body: dict[str, Any] = {
        "order_id": order_id,
        "order_status": status,
        "amount": str(amount_minor),
        "currency": "GEL",
        "masked_card": "444455XXXXXX6666",
        "payment_id": f"mock-{order_id}",
    }
    body["signature"] = flitt_sig(body, secret)
    return body


def get_payment(http: httpx.Client, payment_id: str) -> dict[str, Any]:
    r = http.get(f"{PAYMENTS}/v1/payments/{payment_id}", headers=SVC)
    assert r.status_code == 200, r.text
    return r.json()
