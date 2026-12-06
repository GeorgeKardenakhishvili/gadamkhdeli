from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import respx
from httpx import Response
from mcp import Client

from contracts.ap2 import (
    CartMandate,
    PaymentReceipt,
    PaymentReceiptContents,
    cart_mandate_hash,
    sign_receipt,
)
from contracts.common import Money
from contracts.crypto import KeyPair, generate_keypair, public_jwk
from merchant_svc.main import create_app
from merchant_svc.settings import Settings

CONTROL = "http://control.test"


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw: float) -> None:
        self.now += timedelta(**kw)


class Env:
    """One merchant app + control key + helpers."""

    def __init__(self, shop: str, **overrides: Any) -> None:
        self.clock = Clock()
        self.control_key: KeyPair = generate_keypair()
        self.settings = Settings(
            shop_id=shop,
            control_url=CONTROL,
            demo_mode=overrides.pop("demo_mode", True),
            port=8101,
            **overrides,
        )
        self.app = create_app(self.settings, clock=self.clock, in_memory=True)
        self.svc = self.app.state.svc

    def mock_jwks(self, router: respx.MockRouter) -> respx.Route:
        jwk = public_jwk(self.control_key.public_key, self.control_key.key_id)
        return router.get(f"{CONTROL}/.well-known/jwks.json").mock(
            return_value=Response(200, json={"keys": [jwk.model_dump(mode="json")]})
        )

    def receipt(
        self,
        checkout: dict[str, Any],
        key: KeyPair | None = None,
        amount: int | None = None,
        cart_hash: str | None = None,
    ) -> dict[str, Any]:
        k = key or self.control_key
        rc = sign_receipt(
            PaymentReceiptContents(
                receipt_id="rc-1",
                payment_id="pay-1",
                payment_mandate_id="pm-1",
                checkout_id=checkout["id"],
                cart_mandate_hash=cart_hash
                or cart_mandate_hash(CartMandate.model_validate(checkout["cart_mandate"])),
                amount=Money(
                    amount_minor=amount
                    if amount is not None
                    else checkout["totals"]["total"]["amount_minor"]
                ),
                paid_at=self.clock(),
            ),
            k.private_key,
            k.key_id,
        )
        return PaymentReceipt.model_dump(rc, mode="json")


@pytest.fixture
def make_env() -> Callable[..., Env]:
    return Env


@pytest.fixture
def env() -> Env:
    return Env("techno")


@pytest.fixture
def bazari() -> Env:
    return Env("bazari")


@pytest.fixture
def jwks() -> Any:
    with respx.mock(assert_all_called=False) as router:
        yield router


@pytest.fixture
def call() -> Callable[..., Any]:
    async def _call(client: Client, tool: str, **args: Any) -> dict[str, Any]:
        res = await client.call_tool(tool, args)
        assert res.structured_content is not None
        return res.structured_content

    return _call


@pytest.fixture
def connect() -> Callable[[Any], Client]:
    """In-process MCP client for an Env (use as ``async with connect(env) as c``)."""

    def _connect(e: Any) -> Client:
        return Client(e.app.state.mcp)

    return _connect
