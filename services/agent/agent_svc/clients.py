"""Small HTTP clients for firewall, control and the audit chain (mocked with respx in tests)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx
from pydantic import ValidationError

from agent_svc.platform import current_trace_id, log_event, outbound_headers
from contracts.ap2 import IntentDraft, IntentMandate, IntentRecord, IntentStatus
from contracts.audit import AuditEventIn, AuditEventType
from contracts.common import utcnow
from contracts.firewall import InspectRequest, InspectResponse, UntrustedContent
from contracts.policy import MerchantRecord, PurchaseAgentView, PurchaseDecision, PurchaseRequest

logger = logging.getLogger("agent.clients")


class FirewallUnavailableError(Exception):
    """The firewall could not give a verdict. Callers fail closed (drop the content)."""


class ControlError(Exception):
    """Control is unreachable or answered with an error."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class FirewallClient:
    def __init__(self, http: httpx.AsyncClient, base_url: str, service_token: str) -> None:
        self._http = http
        self._base = base_url.rstrip("/")
        self._token = service_token

    async def inspect(self, items: list[UntrustedContent]) -> InspectResponse:
        if not items:
            return InspectResponse(results=[])
        body = InspectRequest(items=items).model_dump(mode="json")
        try:
            resp = await self._http.post(
                f"{self._base}/v1/inspect", json=body, headers=outbound_headers(self._token)
            )
        except httpx.HTTPError as exc:
            raise FirewallUnavailableError(f"firewall unreachable: {type(exc).__name__}") from exc
        if resp.status_code != 200:
            raise FirewallUnavailableError(f"firewall status {resp.status_code}")
        try:
            return InspectResponse.model_validate(resp.json())
        except (ValueError, ValidationError) as exc:
            raise FirewallUnavailableError("firewall returned an invalid body") from exc


def _intent_record(data: Any) -> IntentRecord:
    """Accept an IntentRecord or a bare IntentMandate (with optional status) from control."""
    if not isinstance(data, dict):
        raise ControlError("control returned a non-object intent")
    if "mandate" in data:
        return IntentRecord.model_validate(data)
    raw = dict(data)  # type: ignore[arg-type]
    status = raw.pop("status", IntentStatus.DRAFT.value)
    updated_at = raw.pop("updated_at", None) or utcnow().isoformat()
    return IntentRecord(
        mandate=IntentMandate.model_validate(raw),
        status=IntentStatus(status),
        updated_at=updated_at,  # type: ignore[arg-type]
    )


class ControlClient:
    def __init__(self, http: httpx.AsyncClient, base_url: str, service_token: str) -> None:
        self._http = http
        self._base = base_url.rstrip("/")
        self._token = service_token

    async def _request(self, method: str, path: str, **kw: Any) -> Any:
        try:
            resp = await self._http.request(
                method, f"{self._base}{path}", headers=outbound_headers(self._token), **kw
            )
        except httpx.HTTPError as exc:
            raise ControlError(f"control unreachable: {type(exc).__name__}") from exc
        if resp.status_code >= 400:
            raise ControlError(f"control {method} {path} -> {resp.status_code}", resp.status_code)
        try:
            return resp.json()
        except ValueError as exc:
            raise ControlError("control returned invalid JSON") from exc

    async def create_intent(self, draft: IntentDraft) -> IntentRecord:
        data = await self._request(
            "POST", "/v1/mandates/intent", json=draft.model_dump(mode="json")
        )
        try:
            return _intent_record(data)
        except (ValidationError, ValueError) as exc:
            raise ControlError("control returned an invalid intent") from exc

    async def get_intent(self, intent_id: str) -> IntentRecord:
        data = await self._request("GET", f"/v1/mandates/intent/{intent_id}")
        try:
            return _intent_record(data)
        except (ValidationError, ValueError) as exc:
            raise ControlError("control returned an invalid intent") from exc

    async def list_watch_intents(self) -> list[IntentRecord]:
        out: dict[str, IntentRecord] = {}
        for status in (IntentStatus.ACTIVE, IntentStatus.WATCHING):
            data = await self._request(
                "GET", "/v1/mandates/intent", params={"mode": "watch", "status": status.value}
            )
            items = data.get("items", []) if isinstance(data, dict) else data
            for item in items if isinstance(items, list) else []:
                try:
                    rec = _intent_record(item)
                except (ValidationError, ValueError, ControlError):
                    continue
                out[rec.mandate.id] = rec
        return list(out.values())

    async def list_merchants(self) -> list[MerchantRecord]:
        data = await self._request("GET", "/v1/merchants")
        items = data.get("items", []) if isinstance(data, dict) else data
        out: list[MerchantRecord] = []
        for item in items if isinstance(items, list) else []:
            try:
                out.append(MerchantRecord.model_validate(item))
            except ValidationError:
                continue
        return out

    async def request_purchase(self, req: PurchaseRequest) -> PurchaseDecision:
        data = await self._request("POST", "/v1/purchases", json=req.model_dump(mode="json"))
        try:
            return PurchaseDecision.model_validate(data)
        except ValidationError as exc:
            raise ControlError("control returned an invalid decision") from exc

    async def get_purchase(self, purchase_id: str) -> PurchaseAgentView:
        data = await self._request("GET", f"/v1/purchases/{purchase_id}")
        try:
            # extra="forbid": a body leaking checkout_url / payment ids is rejected outright.
            return PurchaseAgentView.model_validate(data)
        except ValidationError as exc:
            raise ControlError("control returned an invalid purchase view") from exc


class AuditClient:
    """Best-effort audit emitter: 2 quick retries, then a logged error (agent is not on a
    payment-affecting path; control audits every decision itself)."""

    def __init__(
        self, http: httpx.AsyncClient, base_url: str, service_token: str, retry_delay_s: float = 0.1
    ) -> None:
        self._http = http
        self._base = base_url.rstrip("/")
        self._token = service_token
        self._delay = retry_delay_s

    async def emit(self, type_: AuditEventType, payload: dict[str, Any]) -> bool:
        trace = current_trace_id()
        event = AuditEventIn(
            actor="agent", type=type_, trace_id=None if trace == "-" else trace, payload=payload
        )
        body = event.model_dump(mode="json")
        for attempt in range(3):
            try:
                resp = await self._http.post(
                    f"{self._base}/internal/audit/events",
                    json=body,
                    headers=outbound_headers(self._token),
                )
                if resp.status_code < 300:
                    return True
            except httpx.HTTPError:
                pass
            if attempt < 2:
                await asyncio.sleep(self._delay)
        log_event(logger, "audit_emit_failed", audit_type=type_.value)
        return False
