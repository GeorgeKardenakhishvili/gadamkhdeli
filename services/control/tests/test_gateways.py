"""Outbound adapters: firewall client (auth, fail closed) and the UCP-over-MCP gateway."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from mcp.server import MCPServer

from contracts.ap2 import PaymentReceipt, PaymentReceiptContents
from contracts.common import Money
from contracts.ucp import CheckoutStatus, Product
from control_svc.merchants import (
    McpMerchantGateway,
    MerchantError,
    MerchantUnavailableError,
    parse_tool_result,
)

T0 = datetime(2026, 12, 5, 10, tzinfo=UTC)


def test_firewall_calls_carry_service_token_and_requested_checkout(world: Any) -> None:
    from contracts.ucp import CheckoutCreate, LineItemRequest

    world.add_product()
    req = CheckoutCreate(line_items=[LineItemRequest(sku="LAP-1", qty=1)])
    world.purchase(world.create_intent(), world.make_cart(), requested=req)
    calls = [c for c in world.router.calls if c.request.url.host == "firewall.test"]
    assert {c.request.url.path for c in calls} == {"/v1/validate-action", "/v1/inspect"}
    for c in calls:
        assert c.request.headers["x-service-token"] == "shared-mesh-token"
        assert c.request.headers.get("x-trace-id")
    proposal = json.loads(
        next(c for c in calls if "validate" in c.request.url.path).request.content
    )
    assert proposal["requested_checkout"]["line_items"] == [{"sku": "LAP-1", "qty": 1}]
    assert proposal["catalog_snapshot"][0]["sku"] == "LAP-1"


def test_firewall_401_means_unavailable_never_allow(world: Any) -> None:
    world.router.post("http://firewall.test/v1/validate-action").mock(
        return_value=httpx.Response(401, json={"title": "Unauthorized"})
    )
    world.add_product()
    d = world.purchase(world.create_intent(), world.make_cart())
    assert d["outcome"] == "approval_required"
    assert world.rules(d) == ["R-APP-0"]


def test_firewall_garbage_response_means_unavailable(world: Any) -> None:
    world.router.post("http://firewall.test/v1/inspect").mock(
        return_value=httpx.Response(200, json={"results": []})
    )
    world.add_product()
    d = world.purchase(world.create_intent(), world.make_cart())
    assert world.rules(d) == ["R-APP-0"]


def test_payments_and_postpurchase_calls_carry_service_token(world: Any) -> None:
    world.add_product()
    d = world.purchase(world.create_intent(), world.make_cart())
    world.payment_event(d["purchase_id"])
    for host in ("payments.test", "postpurchase.test"):
        calls = [c for c in world.router.calls if c.request.url.host == host]
        assert calls
        assert all(c.request.headers["x-service-token"] == "shared-mesh-token" for c in calls)


# ------------------------------------------------------------- MCP gateway


def _product() -> dict[str, Any]:
    return Product(
        sku="TP-1",
        merchant_id="techno",
        title_ka="ლეპტოპი",
        category="laptop",
        price=Money(amount_minor=239_900),
    ).model_dump(mode="json")


def _session(status: str = "incomplete", order_id: str | None = None) -> dict[str, Any]:
    return {
        "id": "co-1",
        "merchant_id": "techno",
        "status": status,
        "line_items": [],
        "totals": {
            "items_total": {"amount_minor": 0, "currency": "GEL"},
            "addons_total": {"amount_minor": 0, "currency": "GEL"},
            "delivery_total": {"amount_minor": 0, "currency": "GEL"},
            "total": {"amount_minor": 0, "currency": "GEL"},
        },
        "expires_at": (T0 + timedelta(minutes=30)).isoformat(),
        "order_id": order_id,
        "created_at": T0.isoformat(),
    }


def build_shop_double() -> tuple[MCPServer, list[dict[str, Any]]]:
    """In-process UCP MCP server double with the merchant's tool signatures."""
    srv = MCPServer("ucp-merchant-test")
    seen: list[dict[str, Any]] = []

    @srv.tool()
    async def get_product(sku: str) -> dict[str, Any]:
        if sku != "TP-1":
            return {"error": {"code": "product_not_found", "message": sku}}
        return _product()

    @srv.tool()
    async def get_checkout(id: str) -> dict[str, Any]:
        return _session()

    @srv.tool()
    async def complete_checkout(
        id: str,
        payment: dict[str, Any],
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        seen.append({"id": id, "payment": payment, "meta": meta})
        if not (meta or {}).get("idempotency-key"):
            return {"error": {"code": "missing_idempotency_key", "message": "x"}}
        if id == "co-unfulfillable":
            return {
                "error": {
                    "code": "paid_unfulfillable",
                    "message": "out of stock",
                    "receipt_id": payment["contents"]["receipt_id"],
                    "reason": "out_of_stock",
                }
            }
        return _session("completed", "ord-1")

    @srv.tool()
    async def cancel_checkout(id: str, meta: dict[str, Any] | None = None) -> dict[str, Any]:
        seen.append({"id": id, "meta": meta})
        return _session("canceled")

    return srv, seen


def _gateway(srv: MCPServer) -> McpMerchantGateway:
    return McpMerchantGateway(
        resolve_endpoint=lambda shop: "http://techno.test/mcp/" if shop == "techno" else None,
        timeout_s=5,
        target_for=lambda _url: srv,
    )


def _receipt() -> PaymentReceipt:
    return PaymentReceipt(
        contents=PaymentReceiptContents(
            receipt_id="rc-1",
            payment_id="pay-1",
            payment_mandate_id="pm-1",
            checkout_id="co-1",
            cart_mandate_hash="a" * 64,
            amount=Money(amount_minor=1),
            paid_at=T0,
        ),
        control_signature="sig",
        key_id="k",
    )


async def test_mcp_get_product_round_trip() -> None:
    srv, _ = build_shop_double()
    p = await _gateway(srv).get_product("techno", "TP-1")
    assert p.price.amount_minor == 239_900


async def test_mcp_error_envelope_raises_merchant_error() -> None:
    srv, _ = build_shop_double()
    with pytest.raises(MerchantError) as exc:
        await _gateway(srv).get_product("techno", "nope")
    assert exc.value.code == "product_not_found"


async def test_mcp_complete_sends_receipt_and_idempotency_meta() -> None:
    srv, seen = build_shop_double()
    s = await _gateway(srv).complete_checkout("techno", "co-1", _receipt(), "complete-pur-1")
    assert s.status is CheckoutStatus.COMPLETED
    assert s.order_id == "ord-1"
    assert seen[0]["meta"]["idempotency-key"] == "complete-pur-1"
    assert seen[0]["meta"]["ucp-agent"].startswith("gadamkhdeli-control")
    assert seen[0]["payment"]["contents"]["cart_mandate_hash"] == "a" * 64


async def test_mcp_paid_unfulfillable_is_merchant_error() -> None:
    srv, _ = build_shop_double()
    with pytest.raises(MerchantError) as exc:
        await _gateway(srv).complete_checkout("techno", "co-unfulfillable", _receipt(), "k")
    assert exc.value.code == "paid_unfulfillable"


async def test_mcp_cancel_and_get_checkout() -> None:
    srv, seen = build_shop_double()
    gw = _gateway(srv)
    assert (
        await gw.cancel_checkout("techno", "co-1", "cancel-1")
    ).status is CheckoutStatus.CANCELED
    assert seen[-1]["meta"]["idempotency-key"] == "cancel-1"
    assert (await gw.get_checkout("techno", "co-1")).status is CheckoutStatus.INCOMPLETE


async def test_mcp_unknown_shop_and_dead_endpoint_are_unavailable() -> None:
    srv, _ = build_shop_double()
    with pytest.raises(MerchantUnavailableError):
        await _gateway(srv).get_product("ghost", "TP-1")
    dead = McpMerchantGateway(resolve_endpoint=lambda _s: "http://127.0.0.1:9/mcp/", timeout_s=1)
    with pytest.raises(MerchantUnavailableError):
        await dead.get_product("techno", "TP-1")


def test_parse_tool_result_unwraps_text_and_result_key() -> None:
    class Block:
        def __init__(self, text: str) -> None:
            self.text = text

    class Res:
        structured_content = None
        is_error = False

        def __init__(self, text: str) -> None:
            self.content = [Block(text)]

    assert parse_tool_result(Res('{"result": {"a": 1}}')) == {"a": 1}
    with pytest.raises(MerchantError):
        parse_tool_result(Res("Unknown tool: x"))
