"""Shop access behind a Protocol (real: MCP over streamable HTTP; tests: a fake)."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Protocol

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from pydantic import ValidationError

from contracts.postpurchase import ClaimEvidence, StoreClaimReceipt, StoreClaimStatus
from contracts.ucp import Order, Product


class GatewayError(Exception):
    """Shop down, unknown shop, or an error envelope. Callers retry on the next tick."""


class ShopGateway(Protocol):
    async def get_order(self, shop_id: str, order_id: str) -> Order: ...
    async def submit_claim(self, shop_id: str, evidence: ClaimEvidence) -> StoreClaimReceipt: ...
    async def get_product(self, shop_id: str, sku: str) -> Product: ...
    async def get_claim(self, shop_id: str, claim_id: str) -> StoreClaimStatus: ...


_PHOTO = re.compile(r"photo_url=(\S+)")


def photo_url_from_note(note: str) -> str:
    m = _PHOTO.search(note)
    return m.group(1) if m else ""


class McpShopGateway:
    def __init__(self, shop_urls: dict[str, str], timeout_s: float = 10.0) -> None:
        self._urls = shop_urls
        self._timeout = timeout_s

    async def _call(self, shop_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        base = self._urls.get(shop_id)
        if base is None:
            raise GatewayError(f"unknown shop {shop_id}")
        try:
            async with asyncio.timeout(self._timeout):
                async with streamable_http_client(f"{base}/mcp/") as streams:  # noqa: SIM117
                    async with ClientSession(streams[0], streams[1]) as session:
                        await session.initialize()
                        res = await session.call_tool(tool, args)
        except Exception as exc:  # shop down, protocol error, timeout
            raise GatewayError(f"{shop_id} {tool} failed: {type(exc).__name__}") from exc
        data: Any = getattr(res, "structuredContent", None)
        if not isinstance(data, dict):
            for block in getattr(res, "content", []):
                text = getattr(block, "text", None)
                if text:
                    try:
                        data = json.loads(text)
                    except ValueError:
                        data = None
                    break
        if not isinstance(data, dict):
            raise GatewayError(f"{shop_id} {tool}: empty response")
        if "error" in data and isinstance(data["error"], dict):
            raise GatewayError(f"{shop_id} {tool}: {data['error'].get('code', 'error')}")
        return data  # pyright: ignore[reportUnknownVariableType]

    async def get_order(self, shop_id: str, order_id: str) -> Order:
        data = await self._call(shop_id, "get_order", {"order_id": order_id})
        try:
            return Order.model_validate(data)
        except ValidationError as exc:
            raise GatewayError(f"{shop_id} get_order: invalid payload") from exc

    async def submit_claim(self, shop_id: str, evidence: ClaimEvidence) -> StoreClaimReceipt:
        data = await self._call(
            shop_id, "submit_claim", {"evidence": evidence.model_dump(mode="json")}
        )
        try:
            return StoreClaimReceipt.model_validate(data)
        except ValidationError as exc:
            raise GatewayError(f"{shop_id} submit_claim: invalid receipt") from exc

    async def get_product(self, shop_id: str, sku: str) -> Product:
        data = await self._call(shop_id, "get_product", {"sku": sku})
        try:
            return Product.model_validate(data)
        except ValidationError as exc:
            raise GatewayError(f"{shop_id} get_product: invalid payload") from exc

    async def get_claim(self, shop_id: str, claim_id: str) -> StoreClaimStatus:
        data = await self._call(shop_id, "get_claim", {"claim_id": claim_id})
        try:
            return StoreClaimStatus.model_validate(data)
        except ValidationError as exc:
            raise GatewayError(f"{shop_id} get_claim: invalid payload") from exc
