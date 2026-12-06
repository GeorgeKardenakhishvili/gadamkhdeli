"""Outbound HTTP clients: firewall, payments (+ its JWKS), postpurchase.

All calls send ``outbound_headers(service_token)`` (trace id + service token). The firewall
client fails closed: any error becomes ``FirewallSignal.unavailable`` (never allow).
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field

import httpx
from pydantic import ValidationError

from contracts.ap2 import HoldMandate, HoldRelease, PaymentMandate, RefundMandate
from contracts.common import Jwk
from contracts.crypto import verify
from contracts.firewall import (
    ActionProposal,
    ActionVerdict,
    InspectRequest,
    InspectResponse,
    UntrustedContent,
    Verdict,
)
from contracts.payments import Hold, Payment, Refund, SignedPaymentEvent
from contracts.postpurchase import OrderWatchCreate
from control_svc.platform import UpstreamError, UpstreamRejectedError, log_event, outbound_headers
from control_svc.policy import FirewallSignal

logger = logging.getLogger("control.clients")

_VERDICT_RANK = {Verdict.CLEAN: 0, Verdict.SUSPICIOUS: 1, Verdict.MALICIOUS: 2}


@dataclass
class FirewallClient:
    http: httpx.AsyncClient
    base_url: str
    service_token: str

    async def check(
        self, proposal: ActionProposal, items: list[UntrustedContent]
    ) -> FirewallSignal:
        headers = outbound_headers(self.service_token)
        try:
            r = await self.http.post(
                f"{self.base_url}/v1/validate-action",
                json=proposal.model_dump(mode="json"),
                headers=headers,
            )
            r.raise_for_status()
            action = ActionVerdict.model_validate(r.json())
            content: Verdict | None = Verdict.CLEAN
            conf = action.confidence
            findings = [f.rule_id for f in action.findings]
            if items:
                r2 = await self.http.post(
                    f"{self.base_url}/v1/inspect",
                    json=InspectRequest(items=items).model_dump(mode="json"),
                    headers=headers,
                )
                r2.raise_for_status()
                inspect = InspectResponse.model_validate(r2.json())
                if len(inspect.results) != len(items):
                    return FirewallSignal.unavailable("inspect result count mismatch")
                for res in inspect.results:
                    if _VERDICT_RANK[res.verdict] > _VERDICT_RANK[content]:
                        content = res.verdict
                    conf = min(conf, res.confidence)
                    findings.extend(f.rule_id for f in res.findings)
        except (httpx.HTTPError, ValidationError, ValueError) as exc:
            log_event(logger, "firewall unavailable", error=type(exc).__name__)
            return FirewallSignal.unavailable(type(exc).__name__)
        return FirewallSignal(
            checked=True,
            available=True,
            action=action.verdict,
            content=content,
            confidence_pct=round(conf * 100),
            findings=tuple(dict.fromkeys(findings)),
            rule_version=action.rule_version,
        )


class PaymentsRejectedError(UpstreamError):
    """Payments answered 4xx (e.g. expired/replayed mandate, or an active payment exists)."""

    def __init__(
        self, detail: str, status_code: int, payment_id: str | None, reason: str | None = None
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.payment_id = payment_id
        self.reason = reason


def _rejection(r: httpx.Response) -> PaymentsRejectedError:
    try:
        body = r.json()
    except ValueError:
        body = {}
    pid = body.get("payment_id") if isinstance(body, dict) else None
    reason = body.get("reason") if isinstance(body, dict) else None
    return PaymentsRejectedError(
        f"payments rejected: {r.status_code}" + (f" ({reason})" if reason else ""),
        r.status_code,
        pid if isinstance(pid, str) else None,
        reason if isinstance(reason, str) else None,
    )


@dataclass
class PaymentsClient:
    http: httpx.AsyncClient
    base_url: str
    service_token: str
    jwks_ttl_s: float = 300.0
    _keys: dict[str, str] = field(default_factory=dict)
    _fetched_at: float = 0.0

    async def create_payment(self, pm: PaymentMandate) -> Payment:
        try:
            r = await self.http.post(
                f"{self.base_url}/v1/payments",
                json=pm.model_dump(mode="json"),
                headers=outbound_headers(self.service_token),
            )
            if 400 <= r.status_code < 500:
                raise _rejection(r)
            r.raise_for_status()
            return Payment.model_validate(r.json())
        except (httpx.HTTPError, ValidationError, ValueError) as exc:
            raise UpstreamError(f"payments create failed: {type(exc).__name__}") from exc

    async def get_payment(self, payment_id: str) -> Payment:
        try:
            r = await self.http.get(
                f"{self.base_url}/v1/payments/{payment_id}",
                headers=outbound_headers(self.service_token),
            )
            r.raise_for_status()
            return Payment.model_validate(r.json())
        except (httpx.HTTPError, ValidationError, ValueError) as exc:
            raise UpstreamError(f"payments status failed: {type(exc).__name__}") from exc

    async def create_refund(self, rm: RefundMandate) -> Refund:
        try:
            r = await self.http.post(
                f"{self.base_url}/v1/refunds",
                json=rm.model_dump(mode="json"),
                headers=outbound_headers(self.service_token),
            )
        except httpx.HTTPError as exc:  # timeout / connection: outcome unknown
            raise UpstreamError(f"payments refund failed: {type(exc).__name__}") from exc
        if 400 <= r.status_code < 500:
            raise UpstreamRejectedError(f"payments rejected the refund: HTTP {r.status_code}")
        try:
            r.raise_for_status()
            return Refund.model_validate(r.json())
        except (httpx.HTTPError, ValidationError, ValueError) as exc:
            raise UpstreamError(f"payments refund failed: {type(exc).__name__}") from exc

    # ---- D12 holds
    async def _hold_call(self, method: str, path: str, body: object | None = None) -> Hold:
        try:
            r = await self.http.request(
                method,
                f"{self.base_url}{path}",
                json=body,
                headers=outbound_headers(self.service_token),
            )
            if 400 <= r.status_code < 500:
                raise _rejection(r)
            r.raise_for_status()
            return Hold.model_validate(r.json())
        except (httpx.HTTPError, ValidationError, ValueError) as exc:
            raise UpstreamError(f"payments hold call failed: {type(exc).__name__}") from exc

    async def create_hold(self, hm: HoldMandate) -> Hold:
        return await self._hold_call("POST", "/v1/holds", hm.model_dump(mode="json"))

    async def get_hold(self, hold_id: str) -> Hold:
        return await self._hold_call("GET", f"/v1/holds/{hold_id}")

    async def release_hold(self, hr: HoldRelease) -> Hold:
        return await self._hold_call(
            "POST", f"/v1/holds/{hr.contents.hold_id}/release", hr.model_dump(mode="json")
        )

    async def _refresh_keys(self) -> None:
        r = await self.http.get(
            f"{self.base_url}/.well-known/jwks.json", headers=outbound_headers(self.service_token)
        )
        r.raise_for_status()
        keys: dict[str, str] = {}
        for raw in r.json().get("keys", []):
            jwk = Jwk.model_validate(raw)
            if jwk.kid:
                keys[jwk.kid] = jwk.x
        self._keys = keys
        self._fetched_at = time.monotonic()

    async def public_key(self, kid: str) -> str | None:
        stale = time.monotonic() - self._fetched_at > self.jwks_ttl_s
        if kid not in self._keys or stale:
            try:
                await self._refresh_keys()
            except (httpx.HTTPError, ValidationError, ValueError) as exc:
                log_event(logger, "payments jwks fetch failed", error=type(exc).__name__)
        return self._keys.get(kid)

    async def verify_event(self, signed: SignedPaymentEvent) -> bool:
        pub = await self.public_key(signed.key_id)
        return pub is not None and verify(pub, signed.event, signed.signature)


@dataclass
class PostpurchaseClient:
    http: httpx.AsyncClient
    base_url: str
    service_token: str

    async def watch_order(self, body: OrderWatchCreate) -> None:
        try:
            r = await self.http.post(
                f"{self.base_url}/internal/orders",
                json=body.model_dump(mode="json"),
                headers=outbound_headers(self.service_token),
            )
            r.raise_for_status()
        except httpx.HTTPError as exc:
            raise UpstreamError(f"postpurchase failed: {type(exc).__name__}") from exc
