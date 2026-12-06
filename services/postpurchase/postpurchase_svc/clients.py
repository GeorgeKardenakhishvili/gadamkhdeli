"""HTTP client for the firewall (inspect). Wire models come from contracts."""

from __future__ import annotations

import logging

import httpx

from contracts.firewall import InspectRequest, InspectResponse, UntrustedContent, Verdict
from contracts.policy import RefundDecision, RefundRequest
from postpurchase_svc.platform import outbound_headers

log = logging.getLogger("postpurchase.clients")


class FirewallClient:
    """Fail closed: any failure or non-clean verdict means the text must not be used."""

    def __init__(self, http: httpx.AsyncClient, base_url: str, token: str) -> None:
        self._http = http
        self._url = f"{base_url.rstrip('/')}/v1/inspect"
        self._token = token

    async def inspect_text(self, source: str, text: str) -> tuple[bool, str]:
        """Return (clean, sanitized_text). Not clean -> sanitized text is empty."""
        clean, used, _ = await self.inspect_text_verdict(source, text)
        return clean, used

    async def inspect_text_verdict(self, source: str, text: str) -> tuple[bool, str, bool]:
        """(clean, sanitized_text, flagged): flagged = the firewall itself judged the text
        suspicious/malicious (as opposed to being unreachable, which is only "not clean")."""
        if not text.strip():
            return True, "", False
        body = InspectRequest(items=[UntrustedContent(source=source, content=text)])
        try:
            r = await self._http.post(
                self._url,
                json=body.model_dump(mode="json", exclude_none=True),
                headers=outbound_headers(self._token),
            )
            if r.status_code >= 300:
                return False, "", False
            res = InspectResponse.model_validate(r.json())
            v = res.results[0]
        except (httpx.HTTPError, ValueError, IndexError):
            log.warning("firewall unavailable, treating text as suspicious")
            return False, "", False
        if v.verdict == Verdict.CLEAN:
            return True, text, False
        return False, "", True

    async def inspect_items(
        self, items: list[tuple[str, str]]
    ) -> list[tuple[bool, list[str]]] | None:
        """Inspect several untrusted texts, each as its own item (so boundary rules apply per
        item). Returns [(flagged, rule_ids)] per input, empty texts unflagged; None when the
        firewall could not answer (callers fail closed)."""
        todo = [(i, src, txt) for i, (src, txt) in enumerate(items) if txt.strip()]
        out: list[tuple[bool, list[str]]] = [(False, []) for _ in items]
        if not todo:
            return out
        body = InspectRequest(
            items=[UntrustedContent(source=src, content=txt) for _, src, txt in todo]
        )
        try:
            r = await self._http.post(
                self._url,
                json=body.model_dump(mode="json", exclude_none=True),
                headers=outbound_headers(self._token),
            )
            if r.status_code >= 300:
                return None
            res = InspectResponse.model_validate(r.json())
            if len(res.results) != len(todo):
                return None
        except (httpx.HTTPError, ValueError):
            log.warning("firewall unavailable, treating claim text as unchecked")
            return None
        for (i, _, _), v in zip(todo, res.results, strict=True):
            out[i] = (v.verdict != Verdict.CLEAN, [f.rule_id for f in v.findings])
        return out


class ControlError(Exception):
    """Control unreachable, 5xx or a refused request. ``retryable`` = try again later."""

    def __init__(self, msg: str, *, retryable: bool) -> None:
        super().__init__(msg)
        self.retryable = retryable


class ControlClient:
    """POST /v1/refunds with postpurchase's OWN identity token (control: postpurchase only)."""

    def __init__(
        self, http: httpx.AsyncClient, base_url: str, token: str, timeout_s: float = 30.0
    ) -> None:
        self._http = http
        self._url = f"{base_url.rstrip('/')}/v1/refunds"
        self._token = token
        self._timeout_s = max(timeout_s, 30.0)  # control reverses at payments synchronously

    async def request_refund(self, req: RefundRequest) -> RefundDecision:
        try:
            r = await self._http.post(
                self._url,
                json=req.model_dump(mode="json", exclude_none=True),
                headers=outbound_headers(self._token),
                timeout=self._timeout_s,
            )
        except httpx.HTTPError as exc:
            raise ControlError(
                f"control unreachable: {type(exc).__name__}", retryable=True
            ) from exc
        if r.status_code >= 500 or r.status_code == 429:
            raise ControlError(f"control answered {r.status_code}", retryable=True)
        if r.status_code >= 300:
            raise ControlError(f"control refused: {r.status_code}", retryable=False)
        try:
            return RefundDecision.model_validate(r.json())
        except ValueError as exc:
            raise ControlError("control answered an invalid decision", retryable=True) from exc
