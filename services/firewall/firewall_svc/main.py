from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI

from contracts.audit import AuditEventIn, AuditEventType
from contracts.firewall import (
    ActionProposal,
    ActionVerdict,
    ActionVerdictValue,
    InspectRequest,
    InspectResponse,
    RulesInfo,
    Verdict,
)
from firewall_svc.action import ACTION_RULE_IDS, validate_action
from firewall_svc.audit import AuditSink, ControlAudit, NullAudit
from firewall_svc.inspector import Inspection, Inspector
from firewall_svc.judge import Judge
from firewall_svc.llm import LLMClient, build_llm
from firewall_svc.platform import (
    configure_logging,
    current_trace_id,
    install_platform,
    require_service_token,
)
from firewall_svc.rules import CODE_RULE_IDS, CONTENT_RULES, RULE_VERSION
from firewall_svc.settings import Settings, get_settings

ACTOR = "firewall"


def _pct(confidence: float) -> int:
    return round(confidence * 100)


def _content_event(ins: Inspection, trace_id: str) -> AuditEventIn:
    v = ins.verdict
    return AuditEventIn(
        actor=ACTOR,
        type=AuditEventType.FIREWALL_BLOCK
        if v.verdict is Verdict.MALICIOUS
        else AuditEventType.FIREWALL_VERDICT,
        trace_id=trace_id,
        payload={
            "kind": "content",
            "source": v.source,
            "verdict": v.verdict.value,
            "confidence_pct": _pct(v.confidence),
            "rule_ids": sorted({f.rule_id for f in v.findings}),
            "content_hash": ins.content_hash,
            "rule_version": RULE_VERSION,
            "cached": ins.cached,
        },
    )


def _action_event(p: ActionProposal, v: ActionVerdict, trace_id: str) -> AuditEventIn:
    c = p.cart.contents
    return AuditEventIn(
        actor=ACTOR,
        type=AuditEventType.FIREWALL_BLOCK
        if v.verdict is ActionVerdictValue.BLOCK
        else AuditEventType.FIREWALL_VERDICT,
        trace_id=trace_id,
        payload={
            "kind": "action",
            "verdict": v.verdict.value,
            "confidence_pct": _pct(v.confidence),
            "rule_ids": sorted({f.rule_id for f in v.findings}),
            "intent_id": p.intent.id,
            "merchant_id": c.merchant_id,
            "checkout_id": c.checkout_id,
            "cart_hash": p.cart.content_hash(),
            "rule_version": RULE_VERSION,
        },
    )


def create_app(
    settings: Settings | None = None,
    llm: LLMClient | None = None,
    audit: AuditSink | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.service_name, settings.log_level)

    http_client: httpx.AsyncClient | None = None
    if audit is None:
        if settings.audit_enabled:
            http_client = httpx.AsyncClient(timeout=settings.http_timeout_s)
            audit = ControlAudit(http_client, settings.control_url, settings.service_token_firewall)
        else:
            audit = NullAudit()
    sink: AuditSink = audit

    judge = (
        Judge(
            llm or build_llm(settings),
            timeout_s=settings.judge_timeout_s,
            model_id=None if llm else f"{settings.judge_llm_provider}:{settings.judge_model}",
        )
        if settings.judge_enabled
        else None
    )
    inspector = Inspector(
        judge,
        min_confidence=settings.judge_min_confidence,
        cache_size=settings.verdict_cache_size,
        max_concurrency=settings.judge_max_concurrency,
        judge_cache_ttl_s=settings.judge_cache_ttl_s,
    )
    auth = [Depends(require_service_token(settings.service_token))]

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if http_client is not None:
                await http_client.aclose()

    app = FastAPI(title=f"gadamkhdeli-{settings.service_name}", version="0.2.0", lifespan=lifespan)
    install_platform(app, settings.service_name)
    app.state.inspector = inspector
    app.state.audit = sink

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": settings.service_name}

    @app.get("/ready")
    def ready() -> dict[str, str]:
        return {"status": "ready", "service": settings.service_name}

    @app.get("/v1/rules")
    def rules() -> RulesInfo:
        ids = [r.rule_id for r in CONTENT_RULES] + list(CODE_RULE_IDS) + list(ACTION_RULE_IDS)
        return RulesInfo(rule_version=RULE_VERSION, rule_ids=ids)

    @app.post("/v1/inspect", dependencies=auth)
    async def inspect(body: InspectRequest, background: BackgroundTasks) -> InspectResponse:
        trace_id = current_trace_id()
        results = await inspector.inspect_many(body.items)
        for ins in results:
            background.add_task(sink.emit, _content_event(ins, trace_id))
        return InspectResponse(results=[r.verdict for r in results], rule_version=RULE_VERSION)

    @app.post("/v1/validate-action", dependencies=auth)
    async def validate(body: ActionProposal, background: BackgroundTasks) -> ActionVerdict:
        trace_id = current_trace_id()
        verdict, inspections = await validate_action(body, inspector)
        for ins in inspections:
            background.add_task(sink.emit, _content_event(ins, trace_id))
        background.add_task(sink.emit, _action_event(body, verdict, trace_id))
        return verdict

    return app


app = create_app()
