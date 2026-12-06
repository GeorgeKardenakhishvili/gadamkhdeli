"""Live Flitt test-mode smoke test.

Opt-in (network): runs only with RUN_SANDBOX=1 (``scripts/verify.sh sandbox``) and a
Flitt merchant configured in settings (env or .env, loaded at runtime, never printed).
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest

from contracts.common import Money
from payments_svc.flitt_provider import FlittProvider
from payments_svc.providers import CreateOrderRequest
from payments_svc.settings import Settings

pytestmark = [
    pytest.mark.sandbox,
    pytest.mark.skipif(
        os.environ.get("RUN_SANDBOX") != "1", reason="set RUN_SANDBOX=1 to hit Flitt"
    ),
    pytest.mark.skipif(not Settings().flitt_merchant_id, reason="no Flitt merchant configured"),
]


async def test_live_create_order_and_status() -> None:
    settings = Settings()  # secrets come from env/.env at runtime, never printed
    async with httpx.AsyncClient(timeout=15) as client:
        provider = FlittProvider(
            client,
            merchant_id=settings.flitt_merchant_id,
            payment_key=settings.flitt_payment_key.get_secret_value(),
            base_url=settings.flitt_base_url,
        )
        order_id = f"gdk-{uuid.uuid4()}"
        order = await provider.create_order(
            CreateOrderRequest(
                order_id=order_id,
                amount=Money.of(100),
                description="Sandbox smoke test",
                lifetime_s=600,
            )
        )
        assert order.checkout_url.startswith("https://")
        status = await provider.get_status(order_id)
        assert status.status.value in {"created", "processing"}
