"""HTTP edge for control. Contract types in, contract types out; errors are RFC 7807.

Auth (AuthMOCK user session + per-service identity tokens):
- ``x-service-token``: each peer service has its OWN token (``SERVICE_TOKEN_<NAME>``); control
  maps it to a service name (control_svc.auth.ServiceIdentities). The shared mesh
  ``SERVICE_TOKEN`` is not accepted here. Routes name the services they allow:
  purchases -> agent; payment events -> payments; refunds -> postpurchase; demo hooks -> web
  (operator console); audit ingest -> any service, with the actor bound to the caller's
  identity (nobody may write as ``control``). An authenticated service on a route it may not
  use gets 403 and an ``access_forbidden`` audit event.
- ``x-user-session``: HMAC-bound AuthMOCK session minted by the web proxy with
  USER_SESSION_SECRET (format in control_svc.auth); the agent cannot forge it. Required for
  user-key registration, intent sign/revoke, approval decisions, retry-payment, the full
  purchase view (contains checkout_url) and the UserSignerMOCK. Users act only on their own
  intents, purchases and approvals (403 otherwise).
- Reads (intents, approvals, signing payloads, purchases) need a user session (owner-filtered)
  or the agent / web service identity (other services: 403). The audit list/stream is
  operator-only (web token). ``/audit/verify``, JWKS and the merchant registry stay public:
  they expose no user data.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, Header, Query, Request
from sse_starlette.sse import EventSourceResponse

from contracts.ap2 import (
    Approval,
    ApprovalDecision,
    ApprovalDecisionValue,
    ApprovalSigningPayload,
    IntentDraft,
    IntentRecord,
    RefundReason,
    UserKeyRegistration,
    UserSignature,
)
from contracts.audit import AuditEvent, AuditEventIn, AuditVerifyResult
from contracts.crypto import canonical_json
from contracts.http import SERVICE_TOKEN_HEADER
from contracts.payments import Hold, SignedPaymentEvent
from contracts.policy import (
    ApprovalRequest,
    MerchantRecord,
    MerchantTrust,
    PurchaseDecision,
    PurchaseRequest,
    RefundDecision,
    RefundRequest,
)
from control_svc.auth import ServiceIdentities, verify_user_session
from control_svc.platform import (
    ForbiddenError,
    NotFoundError,
    ServiceError,
    UnauthorizedError,
)
from control_svc.service import ControlService

USER_SESSION_HEADER = "x-user-session"
USER_ID_HEADER = "x-user-id"


def get_service(request: Request) -> ControlService:
    return request.app.state.service


Svc = Annotated[ControlService, Depends(get_service)]


def session_user(svc: ControlService, header: str | None) -> str:
    """Verify an HMAC-bound x-user-session (see control_svc.auth) and return its user_id."""
    return verify_user_session(
        svc.settings.user_session_secret.get_secret_value(), header, svc.now()
    )


def require_user_session(
    request: Request,
    x_user_session: str | None = Header(default=None, alias=USER_SESSION_HEADER),
) -> str:
    return session_user(request.app.state.service, x_user_session)


UserId = Annotated[str, Depends(require_user_session)]


def identify_service(request: Request, token: str | None) -> str | None:
    identities: ServiceIdentities = request.app.state.identities
    return identities.identify(token)


def require_service(*allowed: str) -> Any:
    """Dependency factory: the caller must present a known per-service token (401) belonging
    to one of ``allowed`` (403, audited). No names = any known service. Returns the name."""
    allow = frozenset(allowed)

    async def dependency(
        request: Request,
        x_service_token: str | None = Header(default=None, alias=SERVICE_TOKEN_HEADER),
    ) -> str:
        name = identify_service(request, x_service_token)
        if name is None:
            raise UnauthorizedError("missing or invalid service token")
        if allow and name not in allow:
            svc: ControlService = request.app.state.service
            await svc.deny_service(name, f"{request.method} {request.url.path}")
        return name

    return dependency


@dataclass(frozen=True)
class Principal:
    """Who is reading: a session user (owner-filtered) or an authenticated service."""

    user: str | None = None
    service: str | None = None


# Services that may read user data across users: the agent (works on the user's mandates) and
# the web operator console. Firewall, payments and postpurchase have no need to.
CROSS_USER_READERS = frozenset({"agent", "web"})


async def require_reader(
    request: Request,
    x_user_session: str | None = Header(default=None, alias=USER_SESSION_HEADER),
    x_service_token: str | None = Header(default=None, alias=SERVICE_TOKEN_HEADER),
) -> Principal:
    """A present session wins (and must be valid; reads are then owner-filtered). Otherwise a
    per-service token of a cross-user reader (agent, web) is required: 401 unknown, 403 other."""
    if x_user_session is not None:
        return Principal(user=session_user(request.app.state.service, x_user_session))
    name = identify_service(request, x_service_token)
    if name is None:
        raise UnauthorizedError("user session or service token required")
    if name not in CROSS_USER_READERS:
        svc: ControlService = request.app.state.service
        await svc.deny_service(name, f"read {request.url.path}")
    return Principal(service=name)


Reader = Annotated[Principal, Depends(require_reader)]
AnyService = Annotated[str, Depends(require_service())]


def build_router(demo_mode: bool) -> APIRouter:
    r = APIRouter()
    svc_auth = [Depends(require_service())]

    # ------------------------------------------------------------------ keys

    @r.get("/.well-known/jwks.json")
    async def jwks(svc: Svc) -> dict[str, Any]:
        return svc.key.jwks()

    @r.get("/.well-known/jwks", include_in_schema=False)
    async def jwks_alias(svc: Svc) -> dict[str, Any]:
        return svc.key.jwks()

    @r.post("/v1/users/keys", status_code=201)
    async def register_key(body: UserKeyRegistration, svc: Svc, user: UserId) -> dict[str, Any]:
        if body.user_id != user:
            raise ForbiddenError("can only register keys for the session user")
        return await svc.register_user_key(body)

    # ---------------------------------------------------------------- intents

    @r.post("/v1/mandates/intent", response_model=IntentRecord, status_code=201)
    async def create_intent(
        body: IntentDraft,
        svc: Svc,
        request: Request,
        x_user_id: str | None = Header(default=None, alias=USER_ID_HEADER),
        x_user_session: str | None = Header(default=None, alias=USER_SESSION_HEADER),
        x_service_token: str | None = Header(default=None, alias=SERVICE_TOKEN_HEADER),
    ) -> IntentRecord:
        # Web (user session): draft for the session user. Agent (service token): draft for
        # x-user-id. A draft is inert until a session-authenticated sign activates it.
        if x_user_session:
            return await svc.create_intent(body, session_user(svc, x_user_session))
        name = identify_service(request, x_service_token)
        if name is None:
            raise UnauthorizedError("service token or user session required")
        if name != "agent":
            await svc.deny_service(name, "draft intents for users")
        return await svc.create_intent(body, x_user_id or svc.settings.demo_user_id)

    @r.get("/v1/mandates/intent", response_model=list[IntentRecord])
    async def list_intents(
        svc: Svc,
        who: Reader,
        mode: str | None = None,
        status: str | None = None,
        user_id: str | None = None,
    ) -> list[IntentRecord]:
        if who.user is not None:
            if user_id not in (None, who.user):
                raise ForbiddenError("can only list the session user's intents")
            user_id = who.user
        return svc.list_intents(mode, status, user_id)

    async def _readable_intent(svc: ControlService, who: Principal, intent_id: str) -> None:
        if who.user is not None:
            await svc.ensure_owner(svc.intent_owner(intent_id), who.user, "intent", intent_id)

    @r.get("/v1/mandates/intent/{intent_id}", response_model=IntentRecord)
    async def get_intent(intent_id: str, svc: Svc, who: Reader) -> IntentRecord:
        await _readable_intent(svc, who, intent_id)
        return svc.get_intent(intent_id)

    @r.get("/v1/mandates/intent/{intent_id}/signing-payload")
    async def intent_signing_payload(intent_id: str, svc: Svc, who: Reader) -> dict[str, Any]:
        await _readable_intent(svc, who, intent_id)
        payload = svc.intent_signing_payload(intent_id)
        return {"payload": payload, "canonical": canonical_json(payload).decode("utf-8")}

    @r.post("/v1/mandates/intent/{intent_id}/sign", response_model=IntentRecord)
    async def sign_intent(
        intent_id: str, body: UserSignature, svc: Svc, user: UserId, payment_hold: bool = False
    ) -> IntentRecord:
        """``payment_hold=true`` (the dashboard always sends it): also open a pre-authorisation
        hold for the budget of a buy_now intent (D12)."""
        return await svc.sign_intent(intent_id, body, user, payment_hold=payment_hold)

    @r.get("/v1/mandates/intent/{intent_id}/hold", response_model=Hold)
    async def get_hold(
        request: Request,
        intent_id: str,
        svc: Svc,
        x_user_session: str | None = Header(default=None, alias=USER_SESSION_HEADER),
        x_service_token: str | None = Header(default=None, alias=SERVICE_TOKEN_HEADER),
    ) -> Hold:
        """D12 hold (with its checkout_url): the owner's session or the web console only. The
        agent never sees the hold (403, audited)."""
        if x_user_session is not None:
            user = session_user(svc, x_user_session)
            await svc.ensure_owner(svc.intent_owner(intent_id), user, "intent", intent_id)
            return svc.get_hold(intent_id)
        name = identify_service(request, x_service_token)
        if name is None:
            raise UnauthorizedError("user session or service token required")
        if name != "web":
            await svc.deny_service(name, f"read {request.url.path}")
        return svc.get_hold(intent_id)

    @r.post("/v1/mandates/intent/{intent_id}/revoke", response_model=IntentRecord)
    async def revoke_intent(intent_id: str, svc: Svc, user: UserId) -> IntentRecord:
        return await svc.revoke_intent(intent_id, user)

    # -------------------------------------------------------------- merchants

    @r.get("/v1/merchants", response_model=list[MerchantRecord])
    async def merchants(svc: Svc) -> list[MerchantRecord]:
        return svc.registry.all()

    @r.post("/v1/merchants/refresh", response_model=list[MerchantRecord], dependencies=svc_auth)
    async def refresh_merchants(svc: Svc) -> list[MerchantRecord]:
        return await svc.registry.refresh()

    # -------------------------------------------------------------- purchases

    @r.post(
        "/v1/purchases",
        response_model=PurchaseDecision,
        dependencies=[Depends(require_service("agent"))],
    )
    async def request_purchase(body: PurchaseRequest, svc: Svc) -> PurchaseDecision:
        return await svc.request_purchase(body)

    @r.get("/v1/purchases")
    async def list_purchases(
        request: Request,
        svc: Svc,
        intent_mandate_id: str | None = None,
        status: str | None = None,
        view: str = "agent",
        x_user_session: str | None = Header(default=None, alias=USER_SESSION_HEADER),
        x_service_token: str | None = Header(default=None, alias=SERVICE_TOKEN_HEADER),
    ) -> list[dict[str, Any]]:
        if view == "full":
            user = session_user(svc, x_user_session)
            items = svc.list_purchases(intent_mandate_id, status)
            return [
                p.model_dump(mode="json")
                for p in items
                if svc.intent_owner(p.intent_mandate_id) == user
            ]
        who = await require_reader(request, x_user_session, x_service_token)
        items = svc.list_purchases(intent_mandate_id, status)
        if who.user is not None:
            items = [p for p in items if svc.intent_owner(p.intent_mandate_id) == who.user]
        return [p.agent_view().model_dump(mode="json") for p in items]

    @r.get("/v1/purchases/{purchase_id}")
    async def get_purchase(
        request: Request,
        purchase_id: str,
        svc: Svc,
        view: str = "agent",
        x_user_session: str | None = Header(default=None, alias=USER_SESSION_HEADER),
        x_service_token: str | None = Header(default=None, alias=SERVICE_TOKEN_HEADER),
    ) -> dict[str, Any]:
        """Default: PurchaseAgentView (no checkout_url / payment ids), for a service or the
        owning user. ``view=full``: Purchase, only with the owner's user session."""
        if view == "full":
            user = session_user(svc, x_user_session)
            p = svc.get_purchase(purchase_id)
            if svc.purchase_owner(purchase_id) != user:
                raise ForbiddenError("purchase belongs to another user")
            return p.model_dump(mode="json")
        who = await require_reader(request, x_user_session, x_service_token)
        p = svc.get_purchase(purchase_id)
        if who.user is not None:
            await svc.ensure_owner(
                svc.purchase_owner(purchase_id), who.user, "purchase", purchase_id
            )
        return p.agent_view().model_dump(mode="json")

    @r.post("/v1/purchases/{purchase_id}/retry-payment", response_model=PurchaseDecision)
    async def retry_payment(purchase_id: str, svc: Svc, user: UserId) -> PurchaseDecision:
        return await svc.retry_payment(purchase_id, user)

    # -------------------------------------------------------------- approvals

    @r.get("/v1/approvals", response_model=list[ApprovalRequest])
    async def list_approvals(
        svc: Svc, who: Reader, status: str | None = None
    ) -> list[ApprovalRequest]:
        return svc.list_approvals(status, owner=who.user)

    async def _readable_approval(svc: ControlService, who: Principal, approval_id: str) -> None:
        if who.user is not None:
            owner = svc.approval_owner(approval_id)
            await svc.ensure_owner(owner, who.user, "approval", approval_id)

    @r.get("/v1/approvals/{approval_id}", response_model=ApprovalRequest)
    async def get_approval(approval_id: str, svc: Svc, who: Reader) -> ApprovalRequest:
        await _readable_approval(svc, who, approval_id)
        return svc.get_approval(approval_id)

    @r.get("/v1/approvals/{approval_id}/signing-payload")
    async def approval_signing_payload(
        approval_id: str, svc: Svc, who: Reader, decision: ApprovalDecisionValue
    ) -> dict[str, Any]:
        await _readable_approval(svc, who, approval_id)
        payload: ApprovalSigningPayload = svc.approval_signing_payload(approval_id, decision)
        return {
            "payload": payload.model_dump(mode="json"),
            "canonical": canonical_json(payload).decode("utf-8"),
        }

    @r.post("/v1/approvals/{approval_id}/decision", response_model=Approval)
    async def decide(approval_id: str, body: ApprovalDecision, svc: Svc, user: UserId) -> Approval:
        return await svc.decide_approval(approval_id, body, user)

    # ---------------------------------------------------------------- refunds

    @r.post(
        "/v1/refunds",
        response_model=RefundDecision,
        dependencies=[Depends(require_service("postpurchase"))],
    )
    async def refund(body: RefundRequest, svc: Svc) -> RefundDecision:
        """Refunds over HTTP: postpurchase only, ``reason=damaged`` with damage evidence only
        (D11: R-REF-AUTO or a shop-signed acceptance, R-REF-STORE; then R-REF-1/3).
        ``merchant_failure`` and orphan refunds are control-internal and never come through
        HTTP. No user-initiated refund path exists (no ADR)."""
        if body.reason is not RefundReason.DAMAGED or body.damage_evidence is None:
            raise ServiceError(
                "only reason=damaged with damage_evidence is accepted over HTTP", status=422
            )
        return await svc.request_refund(body)

    # --------------------------------------------------------- payment events

    @r.post("/internal/payment-events", dependencies=[Depends(require_service("payments"))])
    async def payment_event(body: SignedPaymentEvent, svc: Svc) -> dict[str, Any]:
        return await svc.handle_payment_event(body)

    # ------------------------------------------------------------------ audit

    @r.post("/internal/audit/events", response_model=AuditEvent, status_code=201)
    async def ingest(body: AuditEventIn, svc: Svc, caller: AnyService) -> AuditEvent:
        """The actor is bound to the caller's identity: a service writes only as itself, and
        nobody writes as ``control`` over HTTP (control appends in-process)."""
        if body.actor != caller:
            await svc.deny_service(caller, f"write audit events as actor '{body.actor}'")
        return await svc.audit.append_in(body)

    operator = [Depends(require_service("web"))]

    @r.get("/v1/audit", response_model=list[AuditEvent], dependencies=operator)
    async def audit_list(
        svc: Svc,
        trace_id: str | None = None,
        subject: str | None = None,
        type: str | None = None,
        actor: str | None = None,
        after_seq: int = 0,
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> list[AuditEvent]:
        return svc.audit.query(
            trace_id=trace_id,
            subject=subject,
            type_=type,
            actor=actor,
            after_seq=after_seq,
            limit=limit,
        )

    @r.get("/audit/verify", response_model=AuditVerifyResult)
    async def audit_verify(svc: Svc) -> AuditVerifyResult:
        return svc.audit.verify()

    @r.get("/v1/audit/verify", response_model=AuditVerifyResult, include_in_schema=False)
    async def audit_verify_v1(svc: Svc) -> AuditVerifyResult:
        return svc.audit.verify()

    @r.get("/v1/audit/stream", dependencies=operator)
    async def audit_stream(
        request: Request,
        svc: Svc,
        after_seq: int = 0,
        last_event_id: str | None = Header(default=None, alias="last-event-id"),
    ) -> EventSourceResponse:
        """SSE: replays events after ``after_seq`` (or the reconnect's Last-Event-ID) then
        streams new ones (event: audit). A subscriber dropped for falling behind gets its
        stream closed; the client reconnects and resumes from its Last-Event-ID."""
        start = after_seq
        if last_event_id and last_event_id.isdigit():
            start = max(start, int(last_event_id))

        async def gen() -> AsyncIterator[dict[str, str]]:
            async for kind, ev in svc.audit.stream(start, request.is_disconnected):
                if ev is None:
                    yield {"event": kind, "data": "{}"}
                else:
                    yield {"event": kind, "id": str(ev.seq), "data": ev.model_dump_json()}

        return EventSourceResponse(gen())

    # ------------------------------------------------------- demo-only hooks

    if demo_mode:

        @r.post("/admin/mock/audit/tamper/{seq}", dependencies=operator)
        async def tamper_MOCK(seq: int, svc: Svc) -> dict[str, Any]:  # noqa: N802
            if not svc.audit.tamper_MOCK(seq):
                raise NotFoundError(f"audit seq {seq} not found")
            return {"tampered_seq": seq, "mock": True}

        @r.post("/admin/mock/merchants/{shop_id}/trust", dependencies=operator)
        async def set_trust_MOCK(  # noqa: N802
            shop_id: str, trust: MerchantTrust, svc: Svc
        ) -> MerchantRecord:
            if svc.registry.get(shop_id) is None:
                raise NotFoundError(f"merchant {shop_id} not found")
            from contracts.audit import AuditEventType

            await svc.audit.append(
                "control",
                AuditEventType.OTHER,
                {"event": "merchant_trust_set_MOCK", "shop_id": shop_id, "trust": trust.value},
                stage=svc.registry.stage_trust(shop_id, trust),
            )
            rec = svc.registry.get(shop_id)
            assert rec is not None
            return rec

        @r.post("/admin/mock/sweep", dependencies=operator)
        async def sweep_MOCK(svc: Svc) -> dict[str, int]:  # noqa: N802
            return {**await svc.sweep(), **await svc.hold_tick()}

        @r.post("/v1/dev/sign", dependencies=operator)
        async def dev_sign(body: dict[str, Any], svc: Svc, user: UserId) -> dict[str, Any]:
            """UserSignerMOCK: body {"payload": {...}}. Signs for the session user only, and
            only through the web proxy (web token + session). MOCK, DEMO_MODE only."""
            if "payload" not in body:
                from control_svc.platform import ServiceError

                raise ServiceError("body.payload is required", status=422)
            if body.get("user_id") not in (None, user):
                raise ForbiddenError("can only sign for the session user")
            return await svc.mock_sign(user, body["payload"])

    return r


def install_routes(app: FastAPI, demo_mode: bool) -> None:
    app.include_router(build_router(demo_mode))
