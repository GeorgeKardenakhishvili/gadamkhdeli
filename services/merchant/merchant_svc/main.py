from __future__ import annotations

import base64
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime

import httpx
from fastapi import FastAPI, Response
from mcp.server.transport_security import TransportSecuritySettings

from contracts.crypto import public_jwk
from contracts.ucp import PaymentHandler, UcpCapability, UcpProfile, UcpService
from merchant_svc.admin import admin_router, store_console_router
from merchant_svc.catalog import ShopCatalog, load_catalog
from merchant_svc.keys import load_keypair
from merchant_svc.mcp_tools import build_mcp
from merchant_svc.platform import configure_logging, install_platform
from merchant_svc.service import MerchantService, utc_clock
from merchant_svc.settings import Settings, get_settings
from merchant_svc.store import Store, make_engine

_PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)


def create_app(
    settings: Settings | None = None,
    *,
    catalog: ShopCatalog | None = None,
    clock: Callable[[], datetime] | None = None,
    http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
    in_memory: bool = False,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.service_name, settings.log_level)
    catalog = catalog or load_catalog(settings.shop_id, poison=settings.seed_poison)
    data_dir = None if in_memory else settings.data_dir
    store = Store(make_engine(data_dir, f"merchant_{catalog.shop_id}.db"))
    keypair = load_keypair(settings.merchant_signing_key, data_dir, catalog.shop_id)
    svc = MerchantService(
        settings=settings,
        catalog=catalog,
        store=store,
        keypair=keypair,
        clock=clock or utc_clock,
        http_factory=http_client_factory
        or (lambda: httpx.AsyncClient(timeout=settings.http_timeout_s)),
    )
    mcp = build_mcp(svc)
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with mcp_app.router.lifespan_context(mcp_app):
            try:
                yield
            finally:
                await svc.aclose()

    app = FastAPI(
        title=f"gadamkhdeli-merchant-{catalog.shop_id}", version="0.1.0", lifespan=lifespan
    )
    install_platform(app, settings.service_name)
    app.state.svc = svc
    app.state.mcp = mcp
    app.state.settings = settings

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": settings.service_name, "shop_id": catalog.shop_id}

    @app.get("/ready")
    def ready() -> dict[str, str]:
        return {"status": "ready", "service": settings.service_name}

    @app.get("/.well-known/ucp")
    def ucp_profile() -> dict[str, object]:
        profile = UcpProfile(
            shop_id=catalog.shop_id,
            name=catalog.name,
            services=[
                UcpService(
                    name="dev.ucp.shopping", transport="mcp", endpoint=f"{settings.base_url}/mcp/"
                )
            ],
            capabilities=[
                UcpCapability(name="dev.ucp.shopping.checkout"),
                UcpCapability(name="dev.ucp.shopping.fulfillment"),
            ],
            payment_handlers=[
                PaymentHandler(id="ge.flitt", available_instruments=["card"], config={})
            ],
            signing_keys=[public_jwk(keypair.public_key, keypair.key_id)],
        )
        return profile.model_dump(mode="json")

    @app.get("/mock/delivery-photos/{order_id}.png")
    def delivery_photo(order_id: str) -> Response:
        return Response(_PNG_1X1, media_type="image/png")

    if settings.demo_mode:
        if settings.store_console_token == settings.service_token:
            raise RuntimeError("STORE_CONSOLE_TOKEN must differ from SERVICE_TOKEN")
        app.include_router(admin_router(svc, settings.service_token))
        app.include_router(store_console_router(svc, settings.store_console_token))
    app.mount("/mcp", mcp_app)
    return app


def _default_app() -> FastAPI:
    return create_app()


app = _default_app()
