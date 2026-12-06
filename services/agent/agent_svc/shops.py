"""Shop access behind a ``ShopGateway`` port: UCP discovery + MCP tool calls.

The real gateway reads ``/.well-known/ucp`` of each configured merchant and calls UCP tools
over MCP streamable HTTP at ``{shop_url}/mcp/``. Tests use an in-memory fake.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from mcp import Client
from pydantic import ValidationError

from agent_svc.platform import log_event
from agent_svc.untrusted import is_safe_id
from contracts.ucp import UcpProfile

logger = logging.getLogger("agent.shops")

UCP_AGENT = "gadamkhdeli-agent/0.1"

# Shop error codes are merchant-controlled text that reaches the model; only these pass.
SHOP_ERROR_CODES = frozenset(
    {
        "product_not_found",
        "out_of_stock",
        "invalid_request",
        "invalid_transition",
        "checkout_not_found",
        "checkout_canceled",
        "unknown_plan",
        "unknown_addon",
        "idempotency_conflict",
        "control_unavailable",
        "internal_error",
        "paid_unfulfillable",
    }
)
GENERIC_SHOP_ERROR = "shop_error"


def safe_error_code(code: object) -> str:
    return code if isinstance(code, str) and code in SHOP_ERROR_CODES else GENERIC_SHOP_ERROR


class ShopUnavailableError(Exception):
    """Transport failure, timeout or invalid response from a shop."""

    def __init__(self, shop_id: str, message: str) -> None:
        super().__init__(f"{shop_id}: {message}")
        self.shop_id = shop_id


class ShopToolError(Exception):
    """The shop answered with a UCP error envelope ``{"error": {"code", "message"}}``."""

    def __init__(self, shop_id: str, code: str) -> None:
        super().__init__(f"{shop_id}: {code}")
        self.shop_id = shop_id
        self.code = safe_error_code(code)


@dataclass(frozen=True)
class ShopInfo:
    shop_id: str
    mcp_endpoint: str


@dataclass(frozen=True)
class ShopListing:
    shops: list[ShopInfo]
    unreachable: list[str]


class ShopGateway(Protocol):
    async def list_shops(self) -> ShopListing: ...

    async def call(self, shop_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        """Call a UCP tool. Raises ShopUnavailableError or ShopToolError."""
        ...


def check_envelope(shop_id: str, data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ShopUnavailableError(shop_id, "non-object tool result")
    err = data.get("error")  # type: ignore[union-attr]
    if isinstance(err, dict):
        # The free-text message is never kept: it is merchant-controlled.
        raise ShopToolError(shop_id, safe_error_code(err.get("code")))  # type: ignore[union-attr]
    return data  # type: ignore[return-value]


RejectHook = Callable[[str, str], Awaitable[None]]  # (base_url, reason)

# The only shop MCP tools the agent may call. Shop tools for other services (submit_claim,
# get_claim: postpurchase's damage-claim channel; complete_checkout: control) are refused here,
# so the agent can neither read a store's claim decision nor file claims.
AGENT_SHOP_TOOLS = frozenset(
    {"search_catalog", "get_product", "create_checkout", "update_checkout"}
)


class McpShopGateway:
    """Real gateway: httpx for discovery, the official ``mcp`` client for tool calls.

    ``expected_ids`` pins each configured URL to a shop_id (positional, MERCHANT_IDS); a profile
    claiming another id, or a duplicate id, is rejected and reported through ``on_reject``.
    """

    def __init__(
        self,
        http: httpx.AsyncClient,
        merchant_urls: list[str],
        timeout_s: float,
        *,
        expected_ids: list[str] | None = None,
        on_reject: RejectHook | None = None,
        client_factory: Callable[[str, float], Any] | None = None,
    ) -> None:
        self._http = http
        self._urls = merchant_urls
        self._timeout = timeout_s
        self._expected = dict(zip(merchant_urls, expected_ids or [], strict=False))
        self._on_reject = on_reject
        self._client_factory = client_factory or (
            lambda url, t: Client(url, read_timeout_seconds=t)
        )
        self._known: dict[str, ShopInfo] = {}  # base url -> info

    async def _reject(self, base: str, reason: str) -> None:
        log_event(logger, "shop_rejected", url=base, reason=reason)
        if self._on_reject is not None:
            await self._on_reject(base, reason)

    async def _discover(self, base: str) -> ShopInfo:
        resp = await self._http.get(f"{base}/.well-known/ucp", timeout=self._timeout)
        resp.raise_for_status()
        profile = UcpProfile.model_validate(resp.json())
        if not is_safe_id(profile.shop_id):
            raise ValueError("unsafe shop id")
        # The profile endpoint may name a host only valid inside the shop's network; we
        # already know how to reach the shop, so the MCP endpoint is derived from base.
        return ShopInfo(shop_id=profile.shop_id, mcp_endpoint=f"{base}/mcp/")

    async def list_shops(self) -> ShopListing:
        shops: list[ShopInfo] = []
        unreachable: list[str] = []
        for base in self._urls:
            info = self._known.get(base)
            if info is None:
                try:
                    info = await self._discover(base)
                except (httpx.HTTPError, ValidationError, ValueError) as exc:
                    log_event(logger, "shop_discovery_failed", url=base, error=type(exc).__name__)
                    unreachable.append(base)
                    continue
                pinned = self._expected.get(base)
                if pinned is not None and info.shop_id != pinned:
                    await self._reject(base, "shop_id_mismatch")
                    unreachable.append(base)
                    continue
                if any(k.shop_id == info.shop_id for b, k in self._known.items() if b != base):
                    await self._reject(base, "duplicate_shop_id")
                    unreachable.append(base)
                    continue
                self._known[base] = info
            shops.append(info)
        return ShopListing(shops=shops, unreachable=unreachable)

    async def call(self, shop_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool not in AGENT_SHOP_TOOLS:
            raise ShopToolError(shop_id, "tool_not_allowed")
        info = next((s for s in self._known.values() if s.shop_id == shop_id), None)
        if info is None:
            await self.list_shops()
            info = next((s for s in self._known.values() if s.shop_id == shop_id), None)
        if info is None:
            raise ShopUnavailableError(shop_id, "unknown shop")
        try:
            async with asyncio.timeout(self._timeout):
                async with self._client_factory(info.mcp_endpoint, self._timeout) as c:
                    res = await c.call_tool(tool, args)
        except TimeoutError as exc:
            raise ShopUnavailableError(shop_id, "timeout") from exc
        except Exception as exc:  # transport errors surface as varied types/groups
            raise ShopUnavailableError(shop_id, type(exc).__name__) from exc
        data: Any = res.structured_content
        if data is None:
            text = next((getattr(b, "text", None) for b in res.content), None)
            try:
                data = json.loads(text) if text else None
            except json.JSONDecodeError as exc:
                raise ShopUnavailableError(shop_id, "unparseable tool result") from exc
        if res.is_error and not (isinstance(data, dict) and "error" in data):
            raise ShopUnavailableError(shop_id, "tool error")
        return check_envelope(shop_id, data)
