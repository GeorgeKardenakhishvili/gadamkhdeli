from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

from contracts.http import ProblemDetails
from contracts.postpurchase import (
    Claim,
    ClaimKind,
    ClaimResolve,
    ClaimStatus,
    DisputePacket,
    OrderWatchCreate,
    Tracking,
)
from postpurchase_svc.audit import AuditClient
from postpurchase_svc.claims import ClaimFlow
from postpurchase_svc.clients import ControlClient, FirewallClient
from postpurchase_svc.gateway import McpShopGateway, ShopGateway
from postpurchase_svc.packet import render_html
from postpurchase_svc.platform import configure_logging, install_platform, require_service_token
from postpurchase_svc.service import Service, now_utc
from postpurchase_svc.settings import Settings, get_settings
from postpurchase_svc.vision import VisionProvider, make_vision

log = logging.getLogger("postpurchase.main")


async def _loop(name: str, interval_s: float, tick: Callable[[], Awaitable[None]]) -> None:
    while True:
        try:
            await tick()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("%s tick crashed (continuing)", name)
        await asyncio.sleep(interval_s)


def _too_large(request: Request, status: int, detail: str) -> JSONResponse:
    body = ProblemDetails(
        type="https://gadamkhdeli.ge/problems/payload",
        title="Payload rejected",
        status=status,
        detail=detail,
        instance=str(request.url.path),
    )
    return JSONResponse(
        body.model_dump(mode="json", exclude_none=True),
        status_code=status,
        media_type="application/problem+json",
    )


def create_app(
    settings: Settings | None = None,
    *,
    gateway: ShopGateway | None = None,
    http_client: httpx.AsyncClient | None = None,
    clock: Callable[[], datetime] = now_utc,
    vision: VisionProvider | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    if settings.payment_provider.lower() == "flitt" and settings.uses_dev_tokens:
        raise RuntimeError(
            "refusing to start with PAYMENT_PROVIDER=flitt and dev "
            "SERVICE_TOKEN/SERVICE_TOKEN_POSTPURCHASE"
        )
    if (
        settings.payment_provider.lower() == "flitt"
        and settings.vision_provider.lower() == "mock"
        and vision is None
    ):
        # VisionMOCK reads its verdict from a PNG text chunk: anyone could forge a refund.
        raise RuntimeError("refusing to start with PAYMENT_PROVIDER=flitt and VISION_PROVIDER=mock")
    configure_logging(settings.service_name, settings.log_level)

    if settings.data_dir == ":memory:":
        engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
    else:
        Path(settings.data_dir).mkdir(parents=True, exist_ok=True)
        engine = create_engine(
            f"sqlite:///{settings.data_dir}/postpurchase-v2.db",
            connect_args={"check_same_thread": False},
        )
    SQLModel.metadata.create_all(engine)

    http = http_client or httpx.AsyncClient(timeout=settings.http_timeout_s)
    token = settings.service_token
    sessions = lambda: Session(engine, expire_on_commit=False)  # noqa: E731
    shops = gateway or McpShopGateway(settings.shop_url_map, settings.http_timeout_s)
    firewall = FirewallClient(http, settings.firewall_url, token)
    audit = AuditClient(
        http, settings.control_url, settings.service_token_postpurchase, settings.audit_backoff_s
    )
    svc = Service(settings, sessions, shops, firewall, audit, clock)
    key = settings.openai_api_key.get_secret_value() if settings.openai_api_key else None
    claims = ClaimFlow(
        settings,
        sessions,
        shops,
        firewall,
        ControlClient(
            http,
            settings.control_url,
            settings.service_token_postpurchase,
            settings.control_timeout_s,
        ),
        vision
        or make_vision(
            settings.vision_provider,
            api_key=key,
            model=settings.vision_model,
            timeout_s=settings.vision_timeout_s,
            clock=clock,
        ),
        audit,
        clock,
        svc.refresh_delivery,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        tasks: list[asyncio.Task[None]] = []
        if settings.workers_enabled:
            tasks = [
                asyncio.create_task(
                    _loop("delivery", settings.delivery_poll_interval_s, svc.delivery_tick)
                ),
                asyncio.create_task(_loop("claims", settings.claims_poll_interval_s, claims.tick)),
            ]
        try:
            yield
        finally:
            for t in tasks:
                t.cancel()
            for t in tasks:
                with contextlib.suppress(asyncio.CancelledError):
                    await t
            await http.aclose()

    app = FastAPI(title=f"gadamkhdeli-{settings.service_name}", version="0.1.0", lifespan=lifespan)
    install_platform(app, settings.service_name)
    app.state.service = svc
    app.state.claims = claims
    internal = Depends(require_service_token(settings.service_token))

    @app.middleware("http")
    async def limit_claim_upload(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.method == "POST" and request.url.path == "/v1/claims":
            raw = request.headers.get("content-length")
            limit = settings.max_photo_bytes + settings.multipart_overhead_bytes
            if raw is None or not raw.isdigit():
                return _too_large(request, 411, "Content-Length required")
            if int(raw) > limit:
                return _too_large(request, 413, "request body too large")
        return await call_next(request)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": settings.service_name}

    @app.get("/ready")
    def ready() -> dict[str, str]:
        return {"status": "ready", "service": settings.service_name}

    @app.post("/internal/orders", status_code=201, dependencies=[internal])
    async def register_order(body: OrderWatchCreate, response: Response) -> dict[str, str]:
        w, created = await svc.register_watch(body)
        if not created:
            response.status_code = 200
        return {"order_id": w.order_id, "status": "watching"}

    @app.get("/v1/orders/{order_id}/tracking", dependencies=[internal])
    def tracking(order_id: str) -> Tracking:
        return svc.tracking(order_id)

    @app.post("/v1/claims", status_code=202, dependencies=[internal])
    async def create_claim(
        order_id: Annotated[str, Form()],
        photo: Annotated[UploadFile, File()],
        background: BackgroundTasks,
        kind: Annotated[ClaimKind, Form()] = ClaimKind.DAMAGED,
        note_ka: Annotated[str, Form()] = "",
    ) -> Claim:
        """202 right after ``claim_filed`` is audited: vision triage, control's decision and the
        store hand-off run in the background; poll GET /v1/claims/{id}. Order not delivered
        yet -> 409 up front."""
        data = await photo.read(settings.max_photo_bytes + 1)
        claim = await claims.file(order_id, kind, note_ka, data)
        if claim.status is ClaimStatus.RECEIVED:
            background.add_task(claims.process, claim.claim_id)
        return claim

    @app.get("/v1/claims", dependencies=[internal])
    def list_claims(order_id: str | None = None) -> list[Claim]:
        return claims.list(order_id)

    @app.get("/v1/claims/{claim_id}", dependencies=[internal])
    def get_claim(claim_id: str) -> Claim:
        return claims.get(claim_id)

    @app.get("/v1/claims/{claim_id}/packet", dependencies=[internal])
    def get_packet(claim_id: str) -> DisputePacket:
        return claims.packet(claim_id)

    @app.get(
        "/v1/claims/{claim_id}/packet.html",
        dependencies=[internal],
        response_class=HTMLResponse,
    )
    def get_packet_html(claim_id: str) -> HTMLResponse:
        return HTMLResponse(
            render_html(claims.packet(claim_id)),
            headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.post("/internal/claims/tick", dependencies=[internal])
    async def claims_tick() -> dict[str, str]:
        """Run one claims pass now (store decisions, refund confirmation, retries)."""
        await claims.tick()
        return {"status": "ok"}

    @app.post("/internal/claims/{claim_id}/advance", dependencies=[internal])
    async def advance_claim(claim_id: str) -> Claim:
        return await claims.advance(claim_id)

    @app.post("/internal/claims/{claim_id}/resolve", dependencies=[internal])
    async def resolve_claim(claim_id: str, body: ClaimResolve) -> Claim:
        """Operator: close (needs_review|disputed -> closed) or reopen (-> needs_review,
        optionally with a retry stage). Audited as claim_status + claim_resolved."""
        return await claims.resolve(claim_id, body)

    return app


app = create_app()
