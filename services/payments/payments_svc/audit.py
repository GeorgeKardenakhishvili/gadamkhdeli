"""Audit client: posts to control's append-only chain. Never carries secrets or card data."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from contracts.audit import AuditEventIn, AuditEventType
from payments_svc.platform import UpstreamError, current_trace_id, outbound_headers

logger = logging.getLogger("payments.audit")

ACTOR = "payments"


class AuditClient:
    def __init__(
        self,
        client: httpx.AsyncClient,
        control_url: str,
        service_token: str,
        *,
        retries: int = 2,
        retry_wait_s: float = 0.05,
    ) -> None:
        self._client = client
        self._url = f"{control_url.rstrip('/')}/internal/audit/events"
        self._token = service_token
        self._retries = retries
        self._wait = retry_wait_s

    async def emit(
        self, type_: AuditEventType, payload: dict[str, Any], *, critical: bool = False
    ) -> bool:
        """Best-effort with quick retries. ``critical=True`` raises if it cannot be recorded."""
        event = AuditEventIn(actor=ACTOR, type=type_, trace_id=current_trace_id(), payload=payload)
        body = event.model_dump(mode="json")
        last = "unknown"
        for attempt in range(self._retries + 1):
            try:
                resp = await self._client.post(
                    self._url, json=body, headers=outbound_headers(self._token)
                )
                if resp.status_code < 300:
                    return True
                last = f"HTTP {resp.status_code}"
            except httpx.HTTPError as exc:
                last = type(exc).__name__
            if attempt < self._retries:
                await asyncio.sleep(self._wait)
        logger.error("audit emit failed (%s): %s", type_.value, last)
        if critical:
            raise UpstreamError("audit log unavailable; refusing to proceed", reason="audit_down")
        return False
