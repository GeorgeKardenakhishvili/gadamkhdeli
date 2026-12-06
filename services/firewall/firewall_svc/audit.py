"""Best-effort audit client: POST verdict summaries to control's hash chain.

The firewall is not payment-affecting, so failures are logged and swallowed after
2 quick retries. Payloads contain integers only (``confidence_pct``).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Protocol

import httpx

from contracts.audit import AuditEventIn
from contracts.http import TRACE_HEADER
from firewall_svc.platform import log_event, outbound_headers

logger = logging.getLogger("firewall.audit")


class AuditSink(Protocol):
    async def emit(self, event: AuditEventIn) -> None: ...


class NullAudit:
    async def emit(self, event: AuditEventIn) -> None:
        return None


class ControlAudit:
    def __init__(
        self,
        client: httpx.AsyncClient,
        control_url: str,
        service_token: str,
        *,
        retries: int = 2,
        backoff_s: float = 0.05,
    ) -> None:
        self.client = client
        self.url = control_url.rstrip("/") + "/internal/audit/events"
        self.service_token = service_token
        self.retries = retries
        self.backoff_s = backoff_s

    async def emit(self, event: AuditEventIn) -> None:
        headers = outbound_headers(self.service_token)
        if event.trace_id:
            headers[TRACE_HEADER] = event.trace_id
        body = event.model_dump(mode="json")
        for attempt in range(self.retries + 1):
            try:
                resp = await self.client.post(self.url, json=body, headers=headers, timeout=2.0)
                resp.raise_for_status()
                return
            except httpx.HTTPError as exc:
                if attempt == self.retries:
                    log_event(
                        logger,
                        "audit_post_failed",
                        error=type(exc).__name__,
                        event_type=event.type.value,
                    )
                    return
                await asyncio.sleep(self.backoff_s * (attempt + 1))
