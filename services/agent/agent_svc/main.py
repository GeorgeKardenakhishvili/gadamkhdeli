from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Request, Response
from sse_starlette.sse import EventSourceResponse

from agent_svc.chat import IntentExtractor, handoff_slots
from agent_svc.clients import AuditClient, ControlClient, ControlError, FirewallClient
from agent_svc.llm import LLMClient, build_llm
from agent_svc.platform import (
    ConflictError,
    NotFoundError,
    UpstreamError,
    configure_logging,
    install_platform,
    log_event,
    require_service_token,
)
from agent_svc.runner import AgentRunner
from agent_svc.screening import Screener
from agent_svc.settings import Settings, get_settings
from agent_svc.shops import McpShopGateway, ShopGateway
from agent_svc.store import TERMINAL_EVENTS, Store, make_engine
from agent_svc.watch import WatchScheduler
from contracts.agent import ChatReply, ChatTurn, Run, RunCreate, RunStatus
from contracts.ap2 import IntentMandate, IntentStatus
from contracts.audit import AuditEventType
from contracts.common import utcnow
from contracts.events import RunEventType
from contracts.policy import MerchantStatus, MerchantTrust

logger = logging.getLogger("agent.main")
INTENT_ID_HEADER = "x-intent-mandate-id"


class AgentService:
    """Wires ports together; owns background run tasks."""

    def __init__(
        self,
        settings: Settings,
        *,
        http: httpx.AsyncClient,
        llm: LLMClient,
        gateway: ShopGateway,
        store: Store,
        now: Callable[[], datetime],
        sleep: Callable[[float], Awaitable[None]] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.settings = settings
        self.http = http
        self.llm = llm
        self.gateway = gateway
        self.store = store
        self.now = now
        self.control = ControlClient(http, settings.control_url, settings.service_token_agent)
        self.firewall = FirewallClient(http, settings.firewall_url, settings.service_token)
        self.audit = AuditClient(http, settings.control_url, settings.service_token_agent)
        self.screener = Screener(self.firewall)
        extra: dict[str, Any] = {}
        if sleep is not None:
            extra["sleep"] = sleep
        if clock is not None:
            extra["clock"] = clock
        self.runner = AgentRunner(
            settings=settings,
            llm=llm,
            gateway=gateway,
            screener=self.screener,
            control=self.control,
            audit=self.audit,
            store=store,
            **extra,
        )
        self.extractor = IntentExtractor(llm, settings)
        self.watch = WatchScheduler(
            control=self.control,
            gateway=gateway,
            store=store,
            start_run=self.start_run,
            now=now,
            jitter_ratio=settings.watch_jitter_ratio,
        )
        self.tasks: dict[str, asyncio.Task[RunStatus]] = {}

    async def start_run(self, intent: IntentMandate, trigger: str | None = None) -> str:
        run = Run(
            run_id=f"run-{uuid.uuid4().hex[:12]}",
            mandate_id=intent.id,
            status=RunStatus.RUNNING,
            created_at=utcnow(),
        )
        self.store.create_run(run)
        task = asyncio.create_task(self._guarded(run.run_id, intent, trigger))
        self.tasks[run.run_id] = task
        return run.run_id

    async def _guarded(self, run_id: str, intent: IntentMandate, trigger: str | None) -> RunStatus:
        try:
            return await self.runner.run(run_id, intent, trigger)
        except Exception:
            logger.exception("run crashed")
            self.store.update_run(run_id, status=RunStatus.FAILED)
            self.store.append_event(
                run_id,
                RunEventType.RUN_FAILED,
                "მოულოდნელი შეცდომა — ძიება შეწყდა. სცადეთ თავიდან.",
                {"status": RunStatus.FAILED.value},
            )
            return RunStatus.FAILED
        finally:
            self.tasks.pop(run_id, None)

    async def wait(self, run_id: str) -> None:
        task = self.tasks.get(run_id)
        if task is not None:
            await asyncio.shield(task)

    async def aclose(self) -> None:
        for task in list(self.tasks.values()):
            task.cancel()
        for task in list(self.tasks.values()):
            with contextlib.suppress(BaseException):
                await task


def create_app(
    settings: Settings | None = None,
    *,
    llm: LLMClient | None = None,
    gateway: ShopGateway | None = None,
    http_client: httpx.AsyncClient | None = None,
    in_memory: bool = False,
    now: Callable[[], datetime] = utcnow,
    sleep: Callable[[float], Awaitable[None]] | None = None,
    clock: Callable[[], float] | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.service_name, settings.log_level)
    http = http_client or httpx.AsyncClient(timeout=settings.http_timeout_s)
    store = Store(make_engine(None if in_memory else settings.data_dir))
    audit = AuditClient(http, settings.control_url, settings.service_token_agent)

    async def on_shop_rejected(base_url: str, reason: str) -> None:
        await audit.emit(
            AuditEventType.OTHER, {"event": "shop_rejected", "url": base_url, "reason": reason}
        )

    svc = AgentService(
        settings,
        http=http,
        llm=llm or build_llm(settings),
        gateway=gateway
        or McpShopGateway(
            http,
            settings.merchant_url_list,
            settings.mcp_timeout_s,
            expected_ids=settings.merchant_id_list,
            on_reject=on_shop_rejected,
        ),
        store=store,
        now=now,
        sleep=sleep,
        clock=clock,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        watcher: asyncio.Task[None] | None = None
        if settings.watch_enabled:
            watcher = asyncio.create_task(svc.watch.loop(settings.watch_poll_s))
        try:
            yield
        finally:
            if watcher is not None:
                watcher.cancel()
                with contextlib.suppress(BaseException):
                    await watcher
            await svc.aclose()
            await http.aclose()

    app = FastAPI(title=f"gadamkhdeli-{settings.service_name}", version="0.1.0", lifespan=lifespan)
    install_platform(app, settings.service_name)
    app.state.svc = svc

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": settings.service_name}

    @app.get("/ready")
    def ready() -> dict[str, str]:
        return {"status": "ready", "service": settings.service_name}

    @app.post("/v1/chat", response_model=ChatReply)
    async def chat(turn: ChatTurn, response: Response) -> ChatReply:
        slots = store.get_slots(turn.session_id)
        outcome = await svc.extractor.turn(slots, turn.message, svc.now())
        if outcome.draft is None:
            store.save_slots(turn.session_id, outcome.slots)
            return ChatReply(text_ka=outcome.text_ka)
        draft = outcome.draft
        if outcome.slots.get("trusted_only"):
            # Trust is control's registry, not the agent's opinion; the signed mandate carries the
            # allowlist, so both the agent's search and control's R-DENY-2 enforce it.
            try:
                registry = await svc.control.list_merchants()
            except ControlError as exc:
                store.save_slots(turn.session_id, outcome.slots)
                raise UpstreamError("სანდო მაღაზიების სია მიუწვდომელია — სცადეთ თავიდან") from exc
            trusted = [
                m
                for m in registry
                if m.trust is MerchantTrust.KNOWN and m.status is MerchantStatus.ACTIVE
            ]
            if not trusted:
                store.save_slots(turn.session_id, outcome.slots)
                return ChatReply(
                    text_ka="ამჟამად სანდო მაღაზია არ არის რეესტრში — მანდატი არ შეიქმნა."
                )
            draft = draft.model_copy(update={"merchants": [m.shop_id for m in trusted]})
            names = ", ".join(m.name for m in trusted)
            outcome = dataclasses.replace(
                outcome, draft=draft, text_ka=f"{outcome.text_ka} სანდო მაღაზიები: {names}."
            )
        try:
            record = await svc.control.create_intent(draft)
        except ControlError as exc:
            store.save_slots(turn.session_id, outcome.slots)
            raise UpstreamError("მანდატის შენახვა ვერ მოხერხდა — სცადეთ თავიდან") from exc
        # Draft handed off: keep only the request, so "try again with 3400" needs no re-typing.
        store.save_slots(turn.session_id, handoff_slots(outcome.slots))
        response.headers[INTENT_ID_HEADER] = record.mandate.id
        await svc.audit.emit(
            AuditEventType.INTENT_CREATED,
            {"intent_mandate_id": record.mandate.id, "source": "agent_chat"},
        )
        return ChatReply(
            text_ka=outcome.text_ka,
            intent_draft=draft,
            intent_mandate_id=record.mandate.id,
        )

    @app.post("/v1/runs", response_model=Run, status_code=201)
    async def create_run(body: RunCreate) -> Run:
        try:
            record = await svc.control.get_intent(body.intent_mandate_id)
        except ControlError as exc:
            if exc.status == 404:
                raise NotFoundError("მანდატი ვერ მოიძებნა") from exc
            raise UpstreamError("კონტროლის სერვისი მიუწვდომელია") from exc
        if record.status not in (IntentStatus.ACTIVE, IntentStatus.WATCHING):
            raise ConflictError("მანდატი არ არის აქტიური (საჭიროა ხელმოწერა)")
        if record.mandate.is_expired(svc.now()):
            raise ConflictError("მანდატს ვადა გაუვიდა")
        if record.open_purchase_id:
            raise ConflictError(
                "ამ მანდატზე შეკვეთა უკვე ელოდება დადასტურებას ან გადახდას — "
                "დაადასტურეთ ან უარყავით ის „დადასტურებების“ გვერდზე"
            )
        if store.active_run_for(record.mandate.id):
            raise ConflictError("ამ მანდატზე ძიება უკვე მიმდინარეობს")
        run_id = await svc.start_run(record.mandate)
        run = store.get_run(run_id)
        assert run is not None
        log_event(logger, "run_started", run_id=run_id, mandate_id=record.mandate.id)
        return run

    @app.get("/v1/runs/{run_id}", response_model=Run)
    def get_run(run_id: str) -> Run:
        run = store.get_run(run_id)
        if run is None:
            raise NotFoundError("ძიება ვერ მოიძებნა")
        return run

    @app.get("/v1/runs/{run_id}/events")
    async def run_events(run_id: str, request: Request) -> EventSourceResponse:
        if store.get_run(run_id) is None:
            raise NotFoundError("ძიება ვერ მოიძებნა")
        last_id = request.headers.get("last-event-id")
        after = int(last_id) if last_id and last_id.lstrip("-").isdigit() else -1

        async def gen() -> AsyncIterator[dict[str, str]]:
            nonlocal after
            waiter = store.subscribe(run_id)
            try:
                while True:
                    waiter.clear()
                    done = False
                    for ev in store.events(run_id, after):
                        after = ev.seq
                        yield {
                            "id": str(ev.seq),
                            "event": ev.type.value,
                            "data": ev.model_dump_json(),
                        }
                        done = done or ev.type in TERMINAL_EVENTS
                    if done:
                        return
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(waiter.wait(), timeout=1.0)
            finally:
                store.unsubscribe(run_id, waiter)

        return EventSourceResponse(gen(), ping=15)

    @app.post(
        "/internal/watch/tick",
        dependencies=[Depends(require_service_token(settings.service_token))],
    )
    async def watch_tick() -> dict[str, Any]:
        return asdict(await svc.watch.tick_once(force=True))  # manual tick: skip the interval

    return app


app = create_app()
