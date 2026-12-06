"""Merchant registry (pinned keys, trust) and the MCP gateway control uses to talk to shops.

Shop output is untrusted. Control only uses it for facts it can check itself: the catalog
price it re-fetches, and checkout status. The MCP endpoint is always derived from our own
configured base URL (``{shop_url}/mcp/``), never from the shop's self-declared profile.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx
from pydantic import ValidationError
from sqlalchemy import Engine
from sqlmodel import Session, select

from contracts.ap2 import PaymentReceipt
from contracts.audit import AuditEventType
from contracts.policy import MerchantRecord, MerchantTrust
from contracts.ucp import CheckoutSession, Product, UcpProfile
from control_svc.audit import AuditLog
from control_svc.db import MerchantRow
from control_svc.platform import log_event, outbound_headers

logger = logging.getLogger("control.merchants")

UCP_AGENT = "gadamkhdeli-control/1"


class MerchantError(Exception):
    """The shop answered with a UCP error envelope (business failure)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class MerchantUnavailableError(Exception):
    """Transport failure, timeout or unparsable answer."""


class MerchantGateway(Protocol):
    async def get_product(self, shop_id: str, sku: str) -> Product: ...

    async def get_checkout(self, shop_id: str, checkout_id: str) -> CheckoutSession: ...

    async def complete_checkout(
        self, shop_id: str, checkout_id: str, receipt: PaymentReceipt, idempotency_key: str
    ) -> CheckoutSession: ...

    async def cancel_checkout(
        self, shop_id: str, checkout_id: str, idempotency_key: str
    ) -> CheckoutSession: ...


def parse_tool_result(result: Any) -> dict[str, Any]:
    """Extract the JSON object from an MCP CallToolResult and unwrap UCP error envelopes."""
    data: Any = getattr(result, "structured_content", None)
    if data is None:
        for block in getattr(result, "content", []) or []:
            text = getattr(block, "text", None)
            if text is None:
                continue
            try:
                data = json.loads(text)
            except ValueError:
                data = {"error": {"code": "tool_error", "message": text[:200]}}
            break
    if isinstance(data, dict) and set(data) == {"result"} and isinstance(data["result"], dict):
        data = data["result"]
    if not isinstance(data, dict):
        raise MerchantUnavailableError("tool returned no JSON object")
    err = data.get("error")
    if isinstance(err, dict):
        raise MerchantError(str(err.get("code", "error")), str(err.get("message", ""))[:200])
    if getattr(result, "is_error", False):
        raise MerchantError("tool_error", "tool call failed")
    return data


@dataclass
class McpMerchantGateway:
    """UCP-over-MCP client. ``target_for`` maps an endpoint URL to an MCP target (tests pass an
    in-process server); by default the URL itself is used (streamable HTTP)."""

    resolve_endpoint: Callable[[str], str | None]
    timeout_s: float = 5.0
    target_for: Callable[[str], Any] | None = None

    async def _call(self, shop_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        from mcp import Client

        endpoint = self.resolve_endpoint(shop_id)
        if endpoint is None:
            raise MerchantUnavailableError(f"unknown shop {shop_id}")
        target = self.target_for(endpoint) if self.target_for else endpoint
        try:
            async with asyncio.timeout(self.timeout_s):
                async with Client(target, read_timeout_seconds=self.timeout_s) as client:
                    result = await client.call_tool(tool, args)
        except MerchantError:
            raise
        except Exception as exc:  # transport, timeout, protocol: all fail closed
            raise MerchantUnavailableError(f"{tool} on {shop_id}: {type(exc).__name__}") from exc
        return parse_tool_result(result)

    async def get_product(self, shop_id: str, sku: str) -> Product:
        data = await self._call(shop_id, "get_product", {"sku": sku})
        try:
            return Product.model_validate(data)
        except ValidationError as exc:
            raise MerchantUnavailableError("get_product returned an invalid Product") from exc

    async def get_checkout(self, shop_id: str, checkout_id: str) -> CheckoutSession:
        data = await self._call(shop_id, "get_checkout", {"id": checkout_id})
        return _session(data)

    async def complete_checkout(
        self, shop_id: str, checkout_id: str, receipt: PaymentReceipt, idempotency_key: str
    ) -> CheckoutSession:
        args = {
            "meta": {"ucp-agent": UCP_AGENT, "idempotency-key": idempotency_key},
            "id": checkout_id,
            "payment": receipt.model_dump(mode="json"),
        }
        return _session(await self._call(shop_id, "complete_checkout", args))

    async def cancel_checkout(
        self, shop_id: str, checkout_id: str, idempotency_key: str
    ) -> CheckoutSession:
        args = {
            "meta": {"ucp-agent": UCP_AGENT, "idempotency-key": idempotency_key},
            "id": checkout_id,
        }
        return _session(await self._call(shop_id, "cancel_checkout", args))


def _session(data: dict[str, Any]) -> CheckoutSession:
    try:
        return CheckoutSession.model_validate(data)
    except ValidationError as exc:
        raise MerchantUnavailableError("invalid CheckoutSession") from exc


@dataclass
class MerchantRegistry:
    engine: Engine
    http: httpx.AsyncClient
    audit: AuditLog
    merchant_urls: list[str]
    trusted: set[str]
    service_token: str
    # Expected shop_id per merchant_urls position. Binds each shop_id to its configured URL.
    merchant_ids: list[str] = field(default_factory=list)

    def get(self, shop_id: str) -> MerchantRecord | None:
        with Session(self.engine) as s:
            row = s.get(MerchantRow, shop_id)
            return MerchantRecord.model_validate_json(row.doc) if row else None

    def all(self) -> list[MerchantRecord]:
        with Session(self.engine) as s:
            rows = s.exec(select(MerchantRow)).all()
            return sorted(
                (MerchantRecord.model_validate_json(r.doc) for r in rows), key=lambda m: m.shop_id
            )

    def endpoint(self, shop_id: str) -> str | None:
        with Session(self.engine) as s:
            row = s.get(MerchantRow, shop_id)
            return f"{row.base_url}/mcp/" if row else None

    def missing(self) -> list[str]:
        """Configured shop_ids not yet discovered (e.g. the shop was still booting)."""
        known = {m.shop_id for m in self.all()}
        return [sid for sid in self.merchant_ids[: len(self.merchant_urls)] if sid not in known]

    async def refresh(self) -> list[MerchantRecord]:
        """Fetch each shop's /.well-known/ucp. First sight pins the key (trust on first use);
        later refreshes never replace a pinned key."""
        for i, base in enumerate(self.merchant_urls):
            expected = self.merchant_ids[i] if i < len(self.merchant_ids) else None
            if expected is None:
                log_event(logger, "merchant url has no expected shop_id; skipped", url=base)
                continue
            try:
                r = await self.http.get(
                    f"{base}/.well-known/ucp", headers=outbound_headers(self.service_token)
                )
                r.raise_for_status()
                profile = UcpProfile.model_validate(r.json())
            except (httpx.HTTPError, ValidationError, ValueError) as exc:
                log_event(logger, "merchant discovery failed", url=base, error=type(exc).__name__)
                continue
            await self._register(base, profile, expected)
        return self.all()

    async def ensure(self, shop_id: str) -> MerchantRecord | None:
        rec = self.get(shop_id)
        if rec is None:
            await self.refresh()
            rec = self.get(shop_id)
        return rec

    async def _register(self, base: str, profile: UcpProfile, expected: str) -> None:
        mismatch = profile.shop_id != expected
        existing = self.get(expected)
        if existing is not None:
            offered = {k.x for k in profile.signing_keys}
            if existing.pinned_key.x not in offered:
                log_event(logger, "merchant key changed; keeping pinned key", shop=profile.shop_id)
            return
        if not profile.signing_keys:
            log_event(logger, "merchant has no signing key", shop=profile.shop_id)
            return
        if mismatch:
            trust = MerchantTrust.FLAGGED
        elif expected in self.trusted:
            trust = MerchantTrust.KNOWN
        else:
            trust = MerchantTrust.NEW
        rec = MerchantRecord(
            shop_id=expected,
            name=profile.name if not mismatch else f"{profile.name} [declared {profile.shop_id}]",
            endpoint=f"{base}/mcp/",
            pinned_key=profile.signing_keys[0],
            trust=trust,
        )

        def stage(s: Session) -> None:
            if s.get(MerchantRow, rec.shop_id) is None:
                s.add(MerchantRow(shop_id=rec.shop_id, base_url=base, doc=rec.model_dump_json()))

        await self.audit.append(
            "control",
            AuditEventType.OTHER,
            {
                "event": "merchant_registered",
                "shop_id": rec.shop_id,
                "declared_shop_id": profile.shop_id,
                "shop_id_mismatch": mismatch,
                "trust": rec.trust.value,
                "pinned_kid": rec.pinned_key.kid,
                "pinned_x": rec.pinned_key.x,
            },
            stage=stage,
        )

    def stage_trust(self, shop_id: str, trust: MerchantTrust) -> Callable[[Session], None]:
        def stage(s: Session) -> None:
            row = s.get(MerchantRow, shop_id)
            if row is None:
                return
            rec = MerchantRecord.model_validate_json(row.doc).model_copy(update={"trust": trust})
            row.doc = rec.model_dump_json()
            s.add(row)

        return stage
