"""PaymentProvider port, request DTOs and typed provider errors."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from contracts.common import Money
from contracts.payments import (
    PaymentProviderName,
    ProviderOrder,
    ProviderReverse,
    ProviderStatus,
)


class ProviderError(Exception):
    """Base for provider failures."""


class ProviderTimeoutError(ProviderError):
    """Timeout / 5xx after all retries. State at the provider is unknown."""


class ProviderFailureError(ProviderError):
    """Flitt answered with response_status=failure (or a 4xx)."""

    def __init__(self, message: str, *, error_code: str = "", request_id: str = "") -> None:
        super().__init__(message)
        self.error_code = error_code
        self.request_id = request_id


class SignatureMismatchError(ProviderError):
    """Response or callback signature did not verify."""


class HoldsUnsupportedError(ProviderError):
    """The provider (or this merchant account) cannot do pre-authorisation holds (D12)."""


@dataclass(frozen=True)
class CreateOrderRequest:
    order_id: str
    amount: Money
    description: str
    lifetime_s: int
    server_callback_url: str = ""
    response_url: str = ""
    payment_id: str = ""  # our id; the MOCK provider uses it for its hosted page


class PaymentProvider(Protocol):
    name: PaymentProviderName

    async def create_order(self, req: CreateOrderRequest) -> ProviderOrder: ...

    async def get_status(self, order_id: str) -> ProviderStatus: ...

    async def reverse(self, order_id: str, amount: Money, reverse_id: str) -> ProviderReverse: ...

    def verify_callback(self, payload: Mapping[str, Any]) -> bool: ...

    # ---- D12 pre-authorisation holds. Providers without them raise HoldsUnsupportedError.
    supports_holds: bool

    async def create_hold(self, req: CreateOrderRequest) -> ProviderOrder:
        """Create a preauth order (the user authorises it on the hosted page)."""
        ...

    async def capture(self, order_id: str, amount: Money) -> None:
        """Capture once (amount <= held); the provider releases the rest. Confirm via status."""
        ...

    async def release(self, order_id: str, amount: Money) -> None:
        """Cancel an uncaptured hold in full (or void an order the user never authorised)."""
        ...


def mask_card(number: str) -> str:
    digits = "".join(ch for ch in number if ch.isdigit())
    if len(digits) < 10:
        return "*" * len(digits)
    return f"{digits[:6]}{'*' * (len(digits) - 10)}{digits[-4:]}"
