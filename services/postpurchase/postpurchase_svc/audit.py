"""Best-effort audit client (control owns the chain). Integers only: floats are rejected."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from contracts.audit import AuditEventIn, AuditEventType
from contracts.postpurchase import AuditRef
from postpurchase_svc.platform import current_trace_id, outbound_headers

log = logging.getLogger("postpurchase.audit")


def assert_no_floats(value: Any, path: str = "payload") -> None:
    if isinstance(value, float):
        raise TypeError(f"float in audit payload at {path}")
    if isinstance(value, dict):
        for k, v in value.items():  # pyright: ignore[reportUnknownVariableType]
            assert_no_floats(v, f"{path}.{k}")
    elif isinstance(value, list | tuple):
        for i, v in enumerate(value):  # pyright: ignore[reportUnknownVariableType]
            assert_no_floats(v, f"{path}[{i}]")


class AuditClient:
    def __init__(
        self, http: httpx.AsyncClient, control_url: str, token: str, backoff_s: float = 0.1
    ) -> None:
        self._backoff = backoff_s
        self._http = http
        self._url = f"{control_url.rstrip('/')}/internal/audit/events"
        self._token = token

    async def emit(self, type_: AuditEventType, payload: dict[str, Any]) -> bool:
        """Post with exponential backoff. True when control accepted the event."""
        ok, _ = await self.emit_ref(type_, payload)
        return ok

    async def emit_ref(
        self, type_: AuditEventType, payload: dict[str, Any]
    ) -> tuple[bool, AuditRef | None]:
        """Like ``emit``, plus the event's chain position (seq + hash) when control reports it."""
        assert_no_floats(payload)
        ev = AuditEventIn(
            actor="postpurchase",
            type=type_,
            trace_id=current_trace_id(),
            payload=payload,
        )
        for attempt in range(3):
            try:
                r = await self._http.post(
                    self._url,
                    json=ev.model_dump(mode="json"),
                    headers=outbound_headers(self._token),
                )
                if r.status_code < 300:
                    return True, _ref(r, type_, payload)
                log.warning("audit rejected status=%s attempt=%s", r.status_code, attempt)
            except httpx.HTTPError as exc:
                log.warning("audit post failed attempt=%s err=%s", attempt, type(exc).__name__)
            if attempt < 2:
                await asyncio.sleep(self._backoff * (2**attempt))
        key = payload.get("idempotency_key") or payload.get("claim_id") or payload.get("order_id")
        log.error("audit emit FAILED type=%s key=%s", type_.value, key)
        return False, None


def _ref(r: httpx.Response, type_: AuditEventType, payload: dict[str, Any]) -> AuditRef | None:
    try:
        body = r.json()
        return AuditRef(
            seq=int(body["seq"]),
            hash=str(body["hash"]),
            type=type_.value,
            event=str(payload.get("event", "")),
        )
    except (ValueError, KeyError, TypeError):
        return None
