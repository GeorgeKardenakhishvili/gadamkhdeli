"""FlittProvider: signed JSON calls to pay.flitt.com/api with retries on 5xx/timeouts only."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from contracts.common import Money
from contracts.payments import (
    FlittOrderStatus,
    PaymentProviderName,
    ProviderOrder,
    ProviderReverse,
    ProviderStatus,
    RefundStatus,
)
from payments_svc.flitt_signature import (
    flitt_signature,
    redact_signature_string,
    verify_flitt_signature,
)
from payments_svc.platform import log_event
from payments_svc.providers import (
    CreateOrderRequest,
    HoldsUnsupportedError,
    ProviderFailureError,
    ProviderTimeoutError,
    SignatureMismatchError,
)

logger = logging.getLogger("payments.flitt")

_SAFE_RAW = (
    "order_id",
    "order_status",
    "response_status",
    "response_code",
    "response_description",
    "currency",
    "payment_id",
    "masked_card",
    "card_type",
    "rrn",
    "actual_amount",
    "reversal_amount",
    "amount",
)


class _RetryableError(Exception):
    pass


def _int(value: Any) -> int:
    if value in (None, ""):
        return 0
    try:
        return int(str(value))
    except ValueError as exc:
        raise ProviderFailureError(f"malformed amount in response: {value!r}") from exc


class FlittProvider:
    name = PaymentProviderName.FLITT
    # D12 sandbox check (2026-12-06): `preauth=Y` on /checkout/url returns error 1027
    # "Preauth not allowed" for our test merchant, and intermittently for the public test
    # merchant 1549901, whose preauth orders could not be read back via /status (1018) or
    # captured (/capture/order_id -> 1000). Holds are therefore NOT implemented for Flitt:
    # payments answers holds_unsupported and control uses the D5 redirect checkout.
    supports_holds = False

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        merchant_id: str,
        payment_key: str,
        base_url: str = "https://pay.flitt.com/api",
        retry_attempts: int = 3,
        retry_wait_s: float = 0.5,
    ) -> None:
        self._client = client
        self._merchant_id = merchant_id
        self._key = payment_key
        self._base = base_url.rstrip("/")
        self._attempts = retry_attempts
        self._wait = retry_wait_s

    # ------------------------------------------------------------------ transport
    async def _post(
        self, path: str, params: dict[str, Any], *, signed_response: bool = True
    ) -> dict[str, Any]:
        params = {k: v for k, v in params.items() if v not in (None, "")}
        params["signature"] = flitt_signature(params, self._key)
        url = f"{self._base}{path}"

        async def once() -> httpx.Response:
            try:
                resp = await self._client.post(url, json={"request": params})
            except httpx.TimeoutException as exc:
                raise _RetryableError(f"timeout calling {path}") from exc
            if resp.status_code >= 500:
                raise _RetryableError(f"{resp.status_code} from {path}")
            return resp

        try:
            async for attempt in AsyncRetrying(
                retry=retry_if_exception_type(_RetryableError),
                stop=stop_after_attempt(self._attempts),
                wait=wait_exponential(multiplier=self._wait, max=8),
                reraise=True,
            ):
                with attempt:
                    resp = await once()
        except _RetryableError as exc:
            raise ProviderTimeoutError(str(exc)) from exc
        return self._parse(path, resp, signed_response=signed_response)

    def _parse(
        self, path: str, resp: httpx.Response, *, signed_response: bool = True
    ) -> dict[str, Any]:
        try:
            body = resp.json()
            inner = body["response"]
            if not isinstance(inner, dict):
                raise TypeError("response is not an object")
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderFailureError(
                f"unparseable response (HTTP {resp.status_code}) from {path}"
            ) from exc
        if inner.get("response_status") != "success":
            raise ProviderFailureError(
                str(inner.get("error_message") or f"HTTP {resp.status_code}"),
                error_code=str(inner.get("error_code", "")),
                request_id=str(inner.get("request_id", "")),
            )
        sig_str = inner.get("response_signature_string")
        if isinstance(sig_str, str):
            logger.debug(
                "flitt response_signature_string",
                extra={
                    "extra_fields": {
                        "path": path,
                        "response_signature_string": redact_signature_string(sig_str, self._key),
                    }
                },
            )
        # Flitt does not sign /checkout/url responses (verified live 2026-12-05: keys are
        # checkout_url, payment_id, response_status only). That response grants nothing:
        # payment truth always comes from the signed /status/order_id response. So an
        # unsigned reply is accepted only there; a present signature is still verified.
        if not signed_response and "signature" not in inner:
            return inner
        if not verify_flitt_signature(inner, self._key):
            raise SignatureMismatchError(f"response signature mismatch from {path}")
        return inner

    # ------------------------------------------------------------------ operations
    async def create_order(self, req: CreateOrderRequest) -> ProviderOrder:
        params: dict[str, Any] = {
            "order_id": req.order_id,
            "merchant_id": self._merchant_id,
            "order_desc": req.description,
            "amount": req.amount.amount_minor,
            "currency": req.amount.currency,
            "lifetime": req.lifetime_s,
            "server_callback_url": req.server_callback_url,
            "response_url": req.response_url,
        }
        out = await self._post("/checkout/url", params, signed_response=False)
        url = out.get("checkout_url")
        if not isinstance(url, str) or not url:
            raise ProviderFailureError("success response without checkout_url")
        pid = out.get("payment_id")
        return ProviderOrder(
            order_id=req.order_id,
            checkout_url=url,
            provider_payment_id=str(pid) if pid not in (None, "") else None,
        )

    async def get_status(self, order_id: str) -> ProviderStatus:
        out = await self._post(
            "/status/order_id", {"order_id": order_id, "merchant_id": self._merchant_id}
        )
        try:
            status = FlittOrderStatus(str(out.get("order_status")))
        except ValueError as exc:
            raise ProviderFailureError(f"unknown order_status {out.get('order_status')!r}") from exc
        actual = _int(out.get("actual_amount"))
        amount = actual if actual > 0 else _int(out.get("amount"))
        log_event(
            logger,
            "flitt status",
            order_id=order_id,
            order_status=status.value,
            masked_card=out.get("masked_card"),
        )
        return ProviderStatus(
            order_id=order_id,
            status=status,
            amount=Money.of(amount),
            reversal_amount=Money.of(_int(out.get("reversal_amount"))),
            response_code=str(out["response_code"]) if out.get("response_code") else None,
            raw={k: out[k] for k in _SAFE_RAW if k in out},
        )

    async def reverse(self, order_id: str, amount: Money, reverse_id: str) -> ProviderReverse:
        out = await self._post(
            "/reverse/order_id",
            {
                "order_id": order_id,
                "merchant_id": self._merchant_id,
                "amount": amount.amount_minor,
                "currency": amount.currency,
                "reverse_id": reverse_id,
                "comment": f"refund {reverse_id}",
            },
            # A hint only: the signed /status reversal_amount decides the outcome.
            signed_response=False,
        )
        raw = str(out.get("reverse_status", "")).lower()
        status = {
            "approved": RefundStatus.APPROVED,
            "declined": RefundStatus.DECLINED,
        }.get(raw, RefundStatus.PENDING)
        log_event(logger, "flitt reverse", order_id=order_id, reverse_id=reverse_id, status=raw)
        return ProviderReverse(
            order_id=order_id,
            reverse_id=reverse_id,
            status=status,
            amount=Money.of(_int(out.get("reversal_amount")) or amount.amount_minor),
        )

    def verify_callback(self, payload: Mapping[str, Any]) -> bool:
        return verify_flitt_signature(payload, self._key)

    # ---- D12 holds: unverified against the sandbox (see supports_holds), so not implemented.
    async def create_hold(self, req: CreateOrderRequest) -> ProviderOrder:
        raise HoldsUnsupportedError("Flitt preauth is not enabled for this merchant (UNVERIFIED)")

    async def capture(self, order_id: str, amount: Money) -> None:
        raise HoldsUnsupportedError("Flitt capture is UNVERIFIED")

    async def release(self, order_id: str, amount: Money) -> None:
        raise HoldsUnsupportedError("Flitt hold release is UNVERIFIED")
