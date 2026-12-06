from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

import httpx
from fastapi import FastAPI

from contracts.common import utcnow
from control_svc.api import install_routes
from control_svc.audit import AuditLog
from control_svc.clients import FirewallClient, PaymentsClient, PostpurchaseClient
from control_svc.db import make_engine
from control_svc.keys import load_signing_key
from control_svc.merchants import McpMerchantGateway, MerchantGateway, MerchantRegistry
from control_svc.platform import configure_logging, install_platform, log_event
from control_svc.service import ControlService
from control_svc.settings import Settings, get_settings
from control_svc.signer_mock import UserSignerMOCK
from control_svc.store import Store

logger = logging.getLogger("control.main")


def build_service(
    settings: Settings,
    http: httpx.AsyncClient,
    *,
    gateway: MerchantGateway | None = None,
    clock: Callable[[], datetime] = utcnow,
    mcp_target_for: Callable[[str], Any] | None = None,
) -> ControlService:
    engine = make_engine(settings.database_url)
    audit = AuditLog(engine=engine, clock=clock)
    registry = MerchantRegistry(
        engine=engine,
        http=http,
        audit=audit,
        merchant_urls=settings.merchant_url_list,
        merchant_ids=settings.merchant_id_list,
        trusted=settings.trusted_merchant_set,
        service_token=settings.service_token,
    )
    gw: MerchantGateway = gateway or McpMerchantGateway(
        resolve_endpoint=registry.endpoint,
        timeout_s=settings.mcp_timeout_s,
        target_for=mcp_target_for,
    )
    return ControlService(
        settings=settings,
        engine=engine,
        store=Store(engine),
        audit=audit,
        registry=registry,
        gateway=gw,
        firewall=FirewallClient(http, settings.firewall_url, settings.service_token),
        payments=PaymentsClient(http, settings.payments_url, settings.service_token),
        postpurchase=PostpurchaseClient(http, settings.postpurchase_url, settings.service_token),
        key=load_signing_key(settings.control_signing_key, settings.data_dir),
        clock=clock,
        signer_mock=UserSignerMOCK(engine),
    )


async def _background(svc: ControlService, interval: float) -> None:
    while True:
        try:
            if svc.registry.missing():  # retry shops that were down at startup
                await svc.registry.refresh()
            await svc.sweep()
        except Exception:  # keep the loop alive; failures are logged
            logger.exception("background sweep failed")
        await asyncio.sleep(interval)


async def _hold_background(svc: ControlService, interval: float) -> None:
    """D12: capture for purchases whose hold got authorised, fallback, releases."""
    while True:
        try:
            await svc.hold_tick()
        except Exception:
            logger.exception("hold tick failed")
        await asyncio.sleep(interval)


def create_app(
    settings: Settings | None = None,
    *,
    gateway: MerchantGateway | None = None,
    http_client: httpx.AsyncClient | None = None,
    clock: Callable[[], datetime] = utcnow,
    mcp_target_for: Callable[[str], Any] | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.service_name, settings.log_level)
    flitt = settings.payment_provider.lower() == "flitt"
    if settings.uses_dev_session_secret:
        if flitt:
            raise RuntimeError("USER_SESSION_SECRET must be set when PAYMENT_PROVIDER=flitt")
        logger.warning("USER_SESSION_SECRET unset: using the dev default (AuthMOCK, demo only)")
    if settings.uses_dev_service_token:
        if flitt:
            raise RuntimeError("SERVICE_TOKEN must be set when PAYMENT_PROVIDER=flitt")
        logger.warning("SERVICE_TOKEN unset: using the dev default (demo only)")
    try:
        identities = settings.service_identities()
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc
    if dev_ids := identities.uses_dev_defaults():
        names = ", ".join(f"SERVICE_TOKEN_{n.upper()}" for n in dev_ids)
        if flitt:
            raise RuntimeError(f"{names} must be set when PAYMENT_PROVIDER=flitt")
        logger.warning("%s unset: using dev defaults (demo only)", names)
    owns_http = http_client is None
    http = http_client or httpx.AsyncClient(timeout=settings.http_timeout_s)
    service = build_service(
        settings, http, gateway=gateway, clock=clock, mcp_target_for=mcp_target_for
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        tasks: list[asyncio.Task[None]] = []
        if settings.background_tasks:
            try:
                await service.registry.refresh()
            except Exception:
                logger.exception("initial merchant refresh failed")
            tasks.append(asyncio.create_task(_background(service, settings.sweep_interval_s)))
            tasks.append(
                asyncio.create_task(_hold_background(service, settings.hold_tick_interval_s))
            )
        log_event(logger, "control started", key_id=service.key.key_id, demo=settings.demo_mode)
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            if owns_http:
                await http.aclose()

    app = FastAPI(title=f"gadamkhdeli-{settings.service_name}", version="0.2.0", lifespan=lifespan)
    app.state.service = service
    app.state.settings = settings
    app.state.identities = identities
    install_platform(app, settings.service_name)
    install_routes(app, settings.demo_mode)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": settings.service_name}

    @app.get("/ready")
    def ready() -> dict[str, str]:
        return {"status": "ready", "service": settings.service_name}

    return app


app = create_app()
