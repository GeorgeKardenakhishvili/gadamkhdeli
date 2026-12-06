from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from contracts.ap2 import HoldMandate, HoldRelease, PaymentMandate, RefundMandate
from contracts.common import Jwk, utcnow
from contracts.crypto import public_jwk
from contracts.payments import Hold, Payment, Refund
from payments_svc.audit import AuditClient
from payments_svc.db import Store
from payments_svc.flitt_provider import FlittProvider
from payments_svc.keys import JwksCache, load_signing_key
from payments_svc.mock_pages import checkout_page, hold_page, result_page
from payments_svc.mock_provider import PaymentProviderMOCK
from payments_svc.platform import (
    NotFoundError,
    configure_logging,
    install_platform,
    require_service_token,
)
from payments_svc.providers import PaymentProvider
from payments_svc.service import PaymentService
from payments_svc.settings import Settings, get_settings

logger = logging.getLogger("payments.main")


def build_provider(
    settings: Settings,
    store: Store,
    client: httpx.AsyncClient,
    clock: Callable[[], datetime],
) -> PaymentProvider:
    if settings.payment_provider == "flitt":
        key = settings.flitt_payment_key.get_secret_value()
        if not settings.flitt_merchant_id or not key:
            raise RuntimeError(
                "PAYMENT_PROVIDER=flitt needs FLITT_MERCHANT_ID and FLITT_PAYMENT_KEY"
            )
        return FlittProvider(
            client,
            merchant_id=settings.flitt_merchant_id,
            payment_key=key,
            base_url=settings.flitt_base_url,
            retry_attempts=settings.flitt_retry_attempts,
            retry_wait_s=settings.flitt_retry_wait_s,
        )
    return PaymentProviderMOCK(
        store, clock, public_base=settings.public_base, card_on_file=settings.mock_card_on_file
    )


def create_app(
    settings: Settings | None = None,
    *,
    http_client: httpx.AsyncClient | None = None,
    clock: Callable[[], datetime] | None = None,
    provider: PaymentProvider | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    if settings.payment_provider == "flitt" and settings.uses_dev_service_token:
        raise RuntimeError(
            "refusing to start with PAYMENT_PROVIDER=flitt and the dev SERVICE_TOKEN"
        )
    if settings.payment_provider == "flitt" and settings.uses_dev_identity_token:
        raise RuntimeError(
            "refusing to start with PAYMENT_PROVIDER=flitt and the dev SERVICE_TOKEN_PAYMENTS"
        )
    clock = clock or utcnow
    configure_logging(settings.service_name, settings.log_level)
    client = http_client or httpx.AsyncClient(timeout=settings.http_timeout_s)
    store = Store.at(settings.data_dir)
    key = load_signing_key(settings)
    service = PaymentService(
        settings,
        store,
        provider or build_provider(settings, store, client, clock),
        AuditClient(client, settings.control_url, settings.service_token_payments),
        JwksCache(
            client,
            settings.control_url,
            settings.service_token_payments,
            pinned_kid=settings.control_key_id,
        ),
        key,
        client,
        clock,
    )

    async def poll_loop() -> None:
        while True:
            try:
                await service.poll_once()
            except Exception:
                logger.exception("poller tick failed")
            await asyncio.sleep(settings.poll_interval_s)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(poll_loop()) if settings.poller_enabled else None
        try:
            yield
        finally:
            if task:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            if http_client is None:
                await client.aclose()

    app = FastAPI(title=f"gadamkhdeli-{settings.service_name}", version="0.1.0", lifespan=lifespan)
    app.state.service = service
    install_platform(app, settings.service_name)
    auth = [Depends(require_service_token(settings.service_token))]

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": settings.service_name}

    @app.get("/ready")
    def ready() -> dict[str, str]:
        return {"status": "ready", "service": settings.service_name}

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict[str, list[Jwk]]:
        return {"keys": [public_jwk(key.public_key, key.key_id)]}

    @app.post("/v1/payments", dependencies=auth)
    async def create_payment(mandate: PaymentMandate, background: BackgroundTasks) -> Payment:
        # A D12 capture confirms the payment in this call: its PAID event goes to control
        # after this response (control waits on its lock for it).
        result, deferred = await service.create_payment_deferred(mandate)
        for event_id in deferred:
            background.add_task(service.deliver_event, event_id)
        return result

    # ---- D12 pre-authorisation holds: control-signed mandates only (pay_net, control only)
    @app.post("/v1/holds", dependencies=auth)
    async def create_hold(mandate: HoldMandate) -> Hold:
        return await service.create_hold(mandate)

    @app.get("/v1/holds/{hold_id}", dependencies=auth)
    async def get_hold(hold_id: str) -> Hold:
        return await service.refresh_hold(hold_id, source="status_query")

    @app.post("/v1/holds/{hold_id}/release", dependencies=auth)
    async def release_hold(hold_id: str, release: HoldRelease) -> Hold:
        return await service.release_hold(hold_id, release)

    @app.get("/v1/payments/{payment_id}", dependencies=auth)
    def get_payment(payment_id: str) -> Payment:
        return service.get_payment(payment_id)

    @app.post("/v1/refunds", dependencies=auth)
    async def create_refund(mandate: RefundMandate, background: BackgroundTasks) -> Refund:
        # The refund event goes to control after this response (control waits on its lock).
        result, deferred = await service.refund_deferred(mandate)
        for event_id in deferred:
            background.add_task(service.deliver_event, event_id)
        return result

    @app.post("/v1/flitt/callback")
    async def flitt_callback(request: Request, background: BackgroundTasks) -> JSONResponse:
        status, body, cb_id = await service.ingest_callback(await request.body())
        if cb_id is not None:
            background.add_task(service.process_callback, cb_id)
        return JSONResponse(body, status_code=status, background=background)

    # ---- PaymentProviderMOCK hosted page (404 unless the MOCK provider is active)
    def mock_provider() -> PaymentProviderMOCK:
        if not isinstance(service.provider, PaymentProviderMOCK):
            raise NotFoundError("mock checkout is only available with PAYMENT_PROVIDER=mock")
        return service.provider

    @app.get("/v1/mock/checkout/{payment_id}", response_class=HTMLResponse)
    async def mock_checkout(payment_id: str) -> HTMLResponse:
        mock = mock_provider()
        order = mock.order_for_payment(payment_id)
        if order is None:
            raise NotFoundError(f"payment {payment_id} not found")
        mock.open_page(order.order_id)
        if service.is_hold(payment_id):
            hold = await service.refresh_hold(payment_id, source="mock_page")
            return HTMLResponse(
                hold_page(payment_id, order.order_id, hold.amount.amount_minor, hold.status.value)
            )
        payment = await service.refresh_payment(payment_id, source="mock_page")
        return HTMLResponse(
            checkout_page(
                payment_id, order.order_id, payment.amount.amount_minor, payment.status.value
            )
        )

    @app.post("/v1/mock/checkout/{payment_id}/pay", response_class=HTMLResponse)
    async def mock_pay(payment_id: str, card: str = "", action: str = "") -> HTMLResponse:
        mock = mock_provider()
        order = mock.order_for_payment(payment_id)
        if order is None:
            raise NotFoundError(f"payment {payment_id} not found")
        final = mock.submit(order.order_id, card=card, action=action)
        if service.is_hold(payment_id):
            hold = await service.refresh_hold(payment_id, source="mock_page")
            return HTMLResponse(result_page(hold.status.value, hold=True))
        await service.mock_callback(order.order_id)
        return HTMLResponse(result_page(final))

    return app


app = create_app()
