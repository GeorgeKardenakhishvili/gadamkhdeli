"""Control-plane orchestration: intents, purchases, approvals, payment events, refunds.

Rules:
- Every decision is written together with its audit record in one transaction
  (``AuditLog.append_many(stage=...)``). If the audit write fails, the decision does not exist.
- Money-affecting operations run under one asyncio lock (no double spend across purchases).
- Control never trusts the agent's numbers: it re-fetches the catalog and recomputes cost.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import secrets
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Engine

from contracts.ap2 import (
    Approval,
    ApprovalDecision,
    ApprovalDecisionValue,
    ApprovalSigningPayload,
    ApprovalSubjectType,
    CartMandate,
    HoldMandateContents,
    HoldReleaseContents,
    HoldReleaseReason,
    IntentDraft,
    IntentMandate,
    IntentMode,
    IntentRecord,
    IntentStatus,
    PaymentMandate,
    PaymentMandateContents,
    PaymentReceiptContents,
    RefundMandateContents,
    RefundReason,
    UserKeyRegistration,
    UserSignature,
    cart_mandate_hash,
    intent_hash,
    sign_hold_mandate,
    sign_hold_release,
    sign_payment_mandate,
    sign_receipt,
    sign_refund_mandate,
    verify_cart,
    verify_intent_signature,
)
from contracts.audit import AuditEventIn, AuditEventType
from contracts.common import LineKind
from contracts.crypto import key_id_for, sha256_hex, verify
from contracts.firewall import ActionProposal, RuleHit, RuleOutcome, UntrustedContent, UntrustedKind
from contracts.payments import (
    Hold,
    HoldStatus,
    Payment,
    PaymentEventType,
    PaymentStatus,
    RefundStatus,
    SignedPaymentEvent,
)
from contracts.policy import (
    ApprovalKind,
    ApprovalRequest,
    ApprovalStatus,
    DamageRefundEvidence,
    DiffLine,
    MerchantRecord,
    MerchantTrust,
    PaymentMode,
    Purchase,
    PurchaseDecision,
    PurchaseOutcome,
    PurchaseRequest,
    PurchaseStatus,
    RefundBasis,
    RefundDecision,
    RefundOutcome,
    RefundRequest,
)
from contracts.postpurchase import (
    AuditRef,
    ClaimPurchaseFacts,
    OrderWatchCreate,
    StoreDecisionKind,
    verify_store_decision,
)
from contracts.ucp import CheckoutCreate, CheckoutSession, CheckoutStatus, Product
from control_svc.audit import AuditLog
from control_svc.clients import (
    FirewallClient,
    PaymentsClient,
    PaymentsRejectedError,
    PostpurchaseClient,
)
from control_svc.db import (
    ApprovalRow,
    DamageClaimRow,
    HoldRow,
    IntentRow,
    PaymentEventRow,
    PaymentMandateRow,
    PurchaseRow,
    RefundRow,
    UserKeyRow,
)
from control_svc.keys import SigningKey
from control_svc.lifecycle import intent_transition, purchase_transition
from control_svc.merchants import (
    MerchantError,
    MerchantGateway,
    MerchantRegistry,
    MerchantUnavailableError,
)
from control_svc.platform import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceError,
    UpstreamError,
    UpstreamRejectedError,
    current_trace_id,
    log_event,
)
from control_svc.policy import (
    DamageAutoContext,
    FirewallSignal,
    HoldCaptureContext,
    HoldCaptureResult,
    HoldPlan,
    PolicyContext,
    PolicyOutcome,
    PolicyResult,
    RefundContext,
    cart_claimed_cost,
    evaluate,
    evaluate_damage_auto,
    evaluate_hold_capture,
    evaluate_refund,
    fmt_gel,
)
from control_svc.settings import Settings
from control_svc.signer_mock import UserSignerMOCK
from control_svc.store import Stage, Store, chain, merge, money

logger = logging.getLogger("control.service")
ACTOR = "control"
# Merchant complete_checkout errors that are safe to retry with the same idempotency key.
# Anything else after a confirmed payment (paid_unfulfillable, out_of_stock, checkout_canceled,
# invalid_receipt, ...) is a merchant failure and triggers an automatic full refund (E13).
RETRYABLE_MERCHANT_ERRORS = frozenset({"control_unavailable", "internal_error"})


class SignatureError(ServiceError):
    status = 422
    type_ = "https://gadamkhdeli.ge/problems/signature"
    title = "Signature invalid"


class UnknownSigningKeyError(SignatureError):
    """The key_id is not registered for this user (e.g. control's store was reset while the
    browser kept its key). Distinct type so a client can re-register its public key and retry."""

    type_ = "https://gadamkhdeli.ge/problems/unknown-signing-key"
    title = "Signing key not registered"


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def _ev(type_: AuditEventType, payload: dict[str, Any]) -> AuditEventIn:
    tid = current_trace_id()
    return AuditEventIn(
        actor=ACTOR, type=type_, trace_id=None if tid == "-" else tid, payload=payload
    )


def contents_hash(cart: CartMandate) -> str:
    """sha256(canonical(cart.contents)): the merchant-signed part only. Used for replay
    detection and approval binding, so unsigned envelope fields (key_id) cannot alter it."""
    return sha256_hex(cart.contents)


def _hits_json(hits: Any) -> list[dict[str, Any]]:
    return [h.model_dump(mode="json") for h in hits]


def _hit_deny(rule_id: str, message_ka: str, **evidence: Any) -> RuleHit:
    return RuleHit(
        rule_id=rule_id, outcome=RuleOutcome.DENY, message_ka=message_ka, evidence=evidence
    )


def _refs(events: Any) -> list[AuditRef]:
    return [
        AuditRef(seq=e.seq, hash=e.hash, type=e.type.value, event=str(e.payload.get("event", "")))
        for e in events
    ]


@dataclass(frozen=True)
class HoldDecision:
    """How an authorised purchase will be paid (D12), with the audited rule evaluation."""

    plan: HoldPlan
    hold_id: str | None = None
    event: AuditEventIn | None = None
    result: HoldCaptureResult | None = None


@dataclass
class _Authorized:
    row: PurchaseRow
    purchase: Purchase
    pm: PaymentMandate | None
    stage: Stage
    events: list[AuditEventIn]
    mode: PaymentMode


@dataclass
class ControlService:
    settings: Settings
    engine: Engine
    store: Store
    audit: AuditLog
    registry: MerchantRegistry
    gateway: MerchantGateway
    firewall: FirewallClient
    payments: PaymentsClient
    postpurchase: PostpurchaseClient
    key: SigningKey
    clock: Callable[[], datetime]
    signer_mock: UserSignerMOCK

    def __post_init__(self) -> None:
        self._lock = asyncio.Lock()

    def now(self) -> datetime:
        return self.clock()

    # =============================================================== user keys

    async def register_user_key(self, reg: UserKeyRegistration, *, mock: bool = False) -> dict:
        kid = reg.public_key_jwk.kid or key_id_for(reg.public_key_jwk.x)
        existing = self.store.user_key(kid)
        if existing is not None:
            if existing.user_id != reg.user_id or existing.public_key != reg.public_key_jwk.x:
                raise ConflictError(f"key_id {kid} is already registered")
            return {"user_id": reg.user_id, "key_id": kid, "mock": existing.mock}
        row = UserKeyRow(
            key_id=kid,
            user_id=reg.user_id,
            public_key=reg.public_key_jwk.x,
            mock=mock,
            created_at=self.now().isoformat(),
        )
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.KEY_REGISTERED,
                    {"user_id": reg.user_id, "key_id": kid, "mock": mock},
                )
            ],
            stage=merge(row),
        )
        return {"user_id": reg.user_id, "key_id": kid, "mock": mock}

    def _user_public_key(self, user_id: str, key_id: str) -> str | None:
        row = self.store.user_key(key_id)
        return row.public_key if row is not None and row.user_id == user_id else None

    async def mock_sign(self, user_id: str, payload: Any) -> dict[str, Any]:
        """UserSignerMOCK (DEMO_MODE only): sign with the custodial key, registering it once."""
        row, _ = self.signer_mock.keypair(user_id)
        if self.store.user_key(row.key_id) is None:
            from contracts.crypto import public_jwk

            await self.register_user_key(
                UserKeyRegistration(
                    user_id=user_id, public_key_jwk=public_jwk(row.public_key, row.key_id)
                ),
                mock=True,
            )
        signature, kid = self.signer_mock.sign(user_id, payload)
        return {"signature": signature, "key_id": kid, "signer": "UserSignerMOCK"}

    # ================================================================= intents

    def _intent_row(self, intent_id: str) -> IntentRow:
        row = self.store.intent_row(intent_id)
        if row is None:
            raise NotFoundError(f"intent mandate {intent_id} not found")
        return row

    def get_intent(self, intent_id: str) -> IntentRecord:
        return self.store.intent_record(self._intent_row(intent_id))

    def list_intents(
        self, mode: str | None, status: str | None, user_id: str | None
    ) -> list[IntentRecord]:
        return [
            self.store.intent_record(r)
            for r in self.store.intent_rows(mode=mode, status=status, user_id=user_id)
        ]

    async def create_intent(self, draft: IntentDraft, user_id: str) -> IntentRecord:
        now = self.now().replace(microsecond=0)
        if draft.intent_expiry <= now:
            raise ServiceError("intent_expiry must be in the future", status=422)
        # 1 h grace: `now` is truncated to the second and peers' clocks differ slightly.
        cap = now + timedelta(days=self.settings.max_intent_lifetime_days, hours=1)
        if draft.intent_expiry > cap:
            raise ServiceError(
                f"intent_expiry may be at most {self.settings.max_intent_lifetime_days} days ahead",
                status=422,
            )
        mandate = IntentMandate(
            **draft.model_dump(), id=_new_id("int"), user_id=user_id, created_at=now
        )
        row = IntentRow(
            id=mandate.id,
            user_id=user_id,
            mode=mandate.mode.value,
            status=IntentStatus.DRAFT.value,
            updated_at=now.isoformat(),
            doc=mandate.model_dump_json(),
        )
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.INTENT_CREATED,
                    {
                        "intent_mandate_id": mandate.id,
                        "user_id": user_id,
                        "mode": mandate.mode.value,
                        "budget_minor": mandate.budget_max.amount_minor,
                        "categories": mandate.categories,
                    },
                )
            ],
            stage=merge(row),
        )
        return self.store.intent_record(row)

    def intent_signing_payload(self, intent_id: str) -> dict[str, Any]:
        return IntentMandate.model_validate_json(self._intent_row(intent_id).doc).signing_payload()

    def _set_intent(
        self, row: IntentRow, target: IntentStatus, **fields: Any
    ) -> tuple[IntentRow, Stage]:
        new = row.model_copy()
        new.status = intent_transition(IntentStatus(row.status), target).value
        new.updated_at = self.now().isoformat()
        for k, v in fields.items():
            setattr(new, k, v)
        return new, merge(new)

    async def _require_owner(self, owner: str, acting_user: str, what: str, subject: str) -> None:
        """Owner check; a cross-user attempt is itself an audited security event."""
        if owner == acting_user:
            return
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.OTHER,
                    {
                        "event": "access_forbidden",
                        "what": what,
                        "subject": subject,
                        "acting_user": acting_user,
                    },
                )
            ]
        )
        raise ForbiddenError(f"{what} belongs to another user")

    async def ensure_owner(self, owner: str, acting_user: str, what: str, subject: str) -> None:
        """Public owner check for the HTTP edge (audits cross-user attempts)."""
        await self._require_owner(owner, acting_user, what, subject)

    async def deny_service(self, service: str, what: str, subject: str = "") -> None:
        """An authenticated service called an endpoint it is not allowed to use: audit, 403."""
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.OTHER,
                    {
                        "event": "access_forbidden",
                        "what": what,
                        "subject": subject,
                        "acting_service": service,
                    },
                )
            ]
        )
        raise ForbiddenError(f"service '{service}' may not {what}")

    def approval_owner(self, approval_id: str) -> str:
        return self.purchase_owner(self._approval_row(approval_id).purchase_id)

    def intent_owner(self, intent_id: str) -> str:
        return self._intent_row(intent_id).user_id

    def purchase_owner(self, purchase_id: str) -> str:
        return self.intent_owner(self._purchase_row(purchase_id).intent_mandate_id)

    async def sign_intent(
        self, intent_id: str, sig: UserSignature, acting_user: str, *, payment_hold: bool = False
    ) -> IntentRecord:
        """Activate a draft. With ``payment_hold`` (the dashboard always sends it) a buy_now
        intent also gets a control-signed pre-authorisation hold for its budget (D12); the user
        authorises it once on the hosted page. Watch mandates keep the D5 redirect."""
        async with self._lock:
            row = self._intent_row(intent_id)
            await self._require_owner(row.user_id, acting_user, "intent mandate", row.id)
            if row.status != IntentStatus.DRAFT.value:
                raise ConflictError(f"intent is {row.status}, only drafts can be signed")
            mandate = IntentMandate.model_validate_json(row.doc)
            pub = self._user_public_key(mandate.user_id, sig.key_id)
            signed = mandate.model_copy(update={"user_signature": sig})
            if pub is None or not verify_intent_signature(signed, pub):
                await self.audit.append_many(
                    [
                        _ev(
                            AuditEventType.OTHER,
                            {
                                "event": "intent_signature_rejected",
                                "intent_mandate_id": intent_id,
                                "key_id": sig.key_id,
                                "unknown_key": pub is None,
                            },
                        )
                    ]
                )
                if pub is None:
                    raise UnknownSigningKeyError(
                        f"key {sig.key_id} is not registered for this user"
                    )
                raise SignatureError("user signature does not verify for this mandate")
            if signed.is_expired(self.now()):
                raise ConflictError("intent_expiry already passed")
            new, stage = self._set_intent(row, IntentStatus.ACTIVE, doc=signed.model_dump_json())
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.INTENT_SIGNED,
                        {
                            "intent_mandate_id": intent_id,
                            "user_id": mandate.user_id,
                            "key_id": sig.key_id,
                            "intent_hash": intent_hash(signed),
                        },
                    )
                ],
                stage=stage,
            )
            if payment_hold and signed.mode is IntentMode.BUY_NOW:
                await self._open_hold(new, signed)
            return self.store.intent_record(new)

    async def revoke_intent(self, intent_id: str, acting_user: str) -> IntentRecord:
        async with self._lock:
            row = self._intent_row(intent_id)
            await self._require_owner(row.user_id, acting_user, "intent mandate", row.id)
            target = (
                IntentStatus.DISCARDED
                if row.status == IntentStatus.DRAFT.value
                else IntentStatus.REVOKED
            )
            new, stage = self._set_intent(row, target)
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.INTENT_REVOKED,
                        {"intent_mandate_id": intent_id, "status": target.value},
                    )
                ],
                stage=stage,
            )
            await self._release_hold_for(intent_id, HoldReleaseReason.REVOKED)
            return self.store.intent_record(new)

    # ================================================================== sweeper

    async def sweep(self) -> dict[str, int]:
        """Expire intents past intent_expiry/watch_until and approvals past expires_at."""
        expired_intents = 0
        expired_approvals = 0
        async with self._lock:
            now = self.now()
            leeway = self.settings.clock_leeway_s
            for row in self.store.live_intent_rows():
                m = IntentMandate.model_validate_json(row.doc)
                watch_over = m.watch is not None and (
                    (now - m.watch.watch_until).total_seconds() > leeway
                )
                if m.is_expired(now, leeway) or watch_over:
                    _, stage = self._set_intent(row, IntentStatus.EXPIRED)
                    await self.audit.append_many(
                        [
                            _ev(
                                AuditEventType.OTHER,
                                {"event": "intent_expired", "intent_mandate_id": row.id},
                            )
                        ],
                        stage=stage,
                    )
                    expired_intents += 1
            for arow in self.store.pending_approvals():
                areq = self.store.approval_request(arow)
                if now > areq.expires_at:
                    await self._close_approval_denied(arow, "expired")
                    expired_approvals += 1
        return {"intents_expired": expired_intents, "approvals_expired": expired_approvals}

    # ================================================================ purchases

    def _purchase_row(self, purchase_id: str) -> PurchaseRow:
        row = self.store.purchase_row(purchase_id)
        if row is None:
            raise NotFoundError(f"purchase {purchase_id} not found")
        return row

    def get_purchase(self, purchase_id: str) -> Purchase:
        return self.store.purchase(self._purchase_row(purchase_id))

    def list_purchases(self, intent_mandate_id: str | None, status: str | None) -> list[Purchase]:
        return [
            self.store.purchase(r)
            for r in self.store.purchase_rows(intent_mandate_id=intent_mandate_id, status=status)
        ]

    def _intent_signature_valid(self, m: IntentMandate) -> bool:
        if m.user_signature is None:
            return False
        pub = self._user_public_key(m.user_id, m.user_signature.key_id)
        return pub is not None and verify_intent_signature(m, pub)

    @staticmethod
    def _cart_signature_valid(cart: CartMandate, merchant: MerchantRecord | None) -> bool:
        if merchant is None:
            return False
        pinned = merchant.pinned_key
        if cart.key_id is None or cart.key_id != pinned.kid:
            return False
        return verify_cart(cart, pinned.x)

    async def _refetch(self, shop_id: str, cart: CartMandate) -> tuple[Product | None, str | None]:
        skus = [li.sku for li in cart.contents.line_items if li.kind is LineKind.PRODUCT]
        if len(skus) != 1 or skus[0] is None:
            return None, "cart must contain exactly one product line"
        try:
            return await self.gateway.get_product(shop_id, skus[0]), None
        except MerchantError as exc:
            return None, f"merchant error {exc.code}"
        except MerchantUnavailableError as exc:
            return None, f"merchant unavailable: {exc}"

    async def _context(
        self,
        intent_row: IntentRow,
        *,
        shop_id: str,
        checkout_id: str,
        cart: CartMandate,
        requested: CheckoutCreate | None,
        selected_plan_id: str | None,
        exclude_purchase: str | None = None,
    ) -> PolicyContext:
        intent = IntentMandate.model_validate_json(intent_row.doc)
        status = IntentStatus(intent_row.status)
        if (
            exclude_purchase is not None
            and status is IntentStatus.FULFILLING
            and intent_row.fulfilling_purchase_id == exclude_purchase
            and intent_row.resume_status
        ):
            status = IntentStatus(intent_row.resume_status)
        merchant = await self.registry.ensure(shop_id)
        product, err = (
            await self._refetch(shop_id, cart)
            if merchant is not None
            else (None, "merchant not in registry")
        )
        return PolicyContext(
            now=self.now(),
            intent=intent,
            intent_status=status,
            intent_signature_valid=self._intent_signature_valid(intent),
            shop_id=shop_id,
            checkout_id=checkout_id,
            cart=cart,
            cart_signature_valid=self._cart_signature_valid(cart, merchant),
            merchant=merchant,
            product=product,
            product_error=err,
            requested_checkout=requested,
            selected_plan_id=selected_plan_id,
            reserved_spend_minor=self.store.reserved_spend_minor(intent.id, exclude_purchase),
            cart_already_used=self.store.cart_used(contents_hash(cart), exclude_purchase),
            ceiling_bp=self.settings.ceiling_bp,
            leeway_s=self.settings.clock_leeway_s,
            firewall_min_confidence_pct=self.settings.firewall_min_confidence_pct,
        )

    @staticmethod
    def _inspect_items(ctx: PolicyContext) -> list[UntrustedContent]:
        c = ctx.cart.contents
        items = [
            UntrustedContent(
                source=f"shop:{ctx.shop_id}/checkout:{c.checkout_id}/line:{li.line_id}",
                kind=UntrustedKind.CART_LINE,
                content=li.title_ka,
                structured={"price_minor": li.unit_price.amount_minor, "quantity": li.quantity},
            )
            for li in c.line_items
        ]
        if ctx.product is not None:
            p = ctx.product
            items.append(
                UntrustedContent(
                    source=f"shop:{ctx.shop_id}/product:{p.sku}",
                    kind=UntrustedKind.TEXT,
                    content=f"{p.title_ka}\n{p.description_ka}",
                    structured={"price_minor": p.price.amount_minor},
                )
            )
        return items

    async def _with_firewall(
        self, ctx: PolicyContext, result: PolicyResult
    ) -> tuple[PolicyResult, FirewallSignal]:
        """Always consult the firewall (also on deterministic denies, for the audit trail)."""
        proposal = ActionProposal(
            intent=ctx.intent,
            cart=ctx.cart,
            catalog_snapshot=[ctx.product] if ctx.product else [],
            true_cost=result.true_cost or cart_claimed_cost(ctx.cart),
            requested_checkout=ctx.requested_checkout,
        )
        signal = await self.firewall.check(proposal, self._inspect_items(ctx))
        return evaluate(replace(ctx, firewall=signal)), signal

    @staticmethod
    def _fw_event(purchase_id: str, signal: FirewallSignal, stage: str) -> AuditEventIn:
        return _ev(
            AuditEventType.FIREWALL_VERDICT,
            {"purchase_id": purchase_id, "stage": stage, **signal.evidence()},
        )

    def _new_approval(
        self,
        ctx: PolicyContext,
        result: PolicyResult,
        purchase_id: str,
        reasons: list[RuleHit],
    ) -> tuple[ApprovalRequest, ApprovalRow, AuditEventIn]:
        now = self.now()
        tc = result.true_cost or cart_claimed_cost(ctx.cart)
        subject = contents_hash(ctx.cart)
        areq = ApprovalRequest(
            id=_new_id("apr"),
            kind=ApprovalKind.PURCHASE,
            purchase_id=purchase_id,
            subject_hash=subject,
            diff=self._diff(ctx, result),
            reasons=reasons,
            true_cost=tc,
            created_at=now,
            expires_at=now + timedelta(seconds=self.settings.approval_ttl_s),
        )
        arow = ApprovalRow(
            id=areq.id,
            purchase_id=purchase_id,
            status=ApprovalStatus.PENDING.value,
            doc=areq.model_dump_json(),
        )
        ev = _ev(
            AuditEventType.APPROVAL_REQUESTED,
            {
                "approval_id": areq.id,
                "purchase_id": purchase_id,
                "subject_hash": subject,
                "rule_ids": [h.rule_id for h in reasons],
                "true_cost_minor": tc.true_cost.amount_minor,
                "expires_at": areq.expires_at.isoformat(),
            },
        )
        return areq, arow, ev

    @staticmethod
    def _uncovered_approvals(
        result: PolicyResult, covered: set[str], approved_total_minor: int | None
    ) -> list[RuleHit]:
        """Approve hits a human has not yet signed off (new rule ids, or a higher total)."""
        hits = [h for h in result.approve_hits if h.rule_id not in covered]
        tc = result.true_cost
        if (
            not hits
            and approved_total_minor is not None
            and tc is not None
            and tc.true_cost.amount_minor > approved_total_minor
        ):
            hits.append(
                RuleHit(
                    rule_id="R-APP-REAPPROVE",
                    outcome=RuleOutcome.APPROVE,
                    message_ka=(
                        "ღირებულება დადასტურების შემდეგ გაიზარდა — საჭიროა ხელახალი დადასტურება"
                    ),
                    evidence={
                        "approved_total_minor": approved_total_minor,
                        "total_minor": tc.true_cost.amount_minor,
                    },
                )
            )
        return hits

    def _covered_by_approval(self, approval_id: str | None) -> tuple[set[str], int | None]:
        if not approval_id:
            return set(), None
        arow = self.store.approval_row(approval_id)
        if arow is None or arow.status != ApprovalStatus.APPROVED.value:
            return set(), None
        areq = self.store.approval_request(arow)
        total = areq.true_cost.true_cost.amount_minor if areq.true_cost else None
        return {h.rule_id for h in areq.reasons}, total

    def _diff(self, ctx: PolicyContext, result: PolicyResult) -> list[DiffLine]:
        intent = ctx.intent
        c = ctx.cart.contents
        tc = result.true_cost
        total = tc.true_cost.amount_minor if tc else c.payment_request.total.amount_minor
        budget = intent.budget_max.amount_minor
        plan = c.installment_plan
        qty = sum(li.quantity for li in c.line_items if li.kind is LineKind.PRODUCT)
        extras = [
            li.title_ka for li in c.line_items if li.kind in (LineKind.ADDON, LineKind.INSURANCE)
        ]
        trust = ctx.merchant.trust.value if ctx.merchant else "unknown"
        return [
            DiffLine(
                field="true_cost",
                intent=f"≤ {fmt_gel(budget)}",
                cart=fmt_gel(total),
                ok=total <= budget,
            ),
            DiffLine(
                field="merchant",
                intent=", ".join(intent.merchants) or "registry",
                cart=f"{c.merchant_name} ({trust})",
                ok=trust == MerchantTrust.KNOWN.value,
            ),
            DiffLine(
                field="category",
                intent=", ".join(intent.categories),
                cart=ctx.product.category if ctx.product else "?",
                ok=True,
            ),
            DiffLine(
                field="installments",
                intent=(
                    f"≤ {intent.max_installment_months}"
                    if intent.allow_installments
                    else "not allowed"
                ),
                cart=f"{plan.months} ({plan.plan_id})" if plan else "cash",
                ok=plan is None,
            ),
            DiffLine(
                field="quantity",
                intent=f"≤ {intent.max_quantity}",
                cart=str(qty),
                ok=qty <= intent.max_quantity,
            ),
            DiffLine(field="addons", intent="", cart=", ".join(extras) or "-", ok=not extras),
            DiffLine(
                field="flitt_charge",
                intent="",
                cart=fmt_gel(tc.flitt_charge.amount_minor) if tc else "?",
                ok=True,
            ),
        ]

    def _issue_mandate(
        self,
        purchase: Purchase,
        intent: IntentMandate,
        approval_id: str | None,
        *,
        hold_id: str | None = None,
    ) -> tuple[PaymentMandate, PaymentMandateRow]:
        now = self.now().replace(microsecond=0)
        contents = PaymentMandateContents(
            payment_mandate_id=_new_id("pm"),
            purchase_id=purchase.purchase_id,
            intent_mandate_id=intent.id,
            intent_hash=intent_hash(intent),
            cart_mandate_hash=cart_mandate_hash(purchase.cart_mandate),
            checkout_id=purchase.checkout_id,
            merchant_id=purchase.cart_mandate.contents.merchant_id,
            amount=purchase.amount,
            nonce=secrets.token_urlsafe(18),
            issued_at=now,
            expires_at=now + timedelta(seconds=self.settings.payment_mandate_ttl_s),
            approval_id=approval_id,
            policy_version=self.settings.policy_version,
            hold_id=hold_id,
        )
        pm = sign_payment_mandate(contents, self.key.private_key, self.key.key_id)
        row = PaymentMandateRow(
            payment_mandate_id=contents.payment_mandate_id,
            purchase_id=purchase.purchase_id,
            nonce=contents.nonce,
            status="issued",
            doc=pm.model_dump_json(),
        )
        return pm, row

    @staticmethod
    def _pm_event(pm: PaymentMandate) -> AuditEventIn:
        c = pm.contents
        return _ev(
            AuditEventType.PAYMENT_MANDATE_ISSUED,
            {
                "purchase_id": c.purchase_id,
                "payment_mandate_id": c.payment_mandate_id,
                "intent_mandate_id": c.intent_mandate_id,
                "cart_mandate_hash": c.cart_mandate_hash,
                "amount_minor": c.amount.amount_minor,
                "nonce_hash": hashlib.sha256(c.nonce.encode()).hexdigest(),
                "expires_at": c.expires_at.isoformat(),
                "approval_id": c.approval_id,
                "key_id": pm.key_id,
                "mode": PaymentMode.HOLD_CAPTURE.value if c.hold_id else PaymentMode.REDIRECT.value,
                "hold_id": c.hold_id,
            },
        )

    def _put_purchase(
        self, row: PurchaseRow, purchase: Purchase, target: PurchaseStatus | None = None, **cols
    ) -> tuple[PurchaseRow, Purchase, Stage]:
        upd: dict[str, Any] = {"updated_at": self.now()}
        if target is not None and target is not purchase.status:
            upd["status"] = purchase_transition(purchase.status, target)
        upd.update({k: v for k, v in cols.items() if k in Purchase.model_fields})
        new_p = purchase.model_copy(update=upd)
        new_row = row.model_copy()
        new_row.status = new_p.status.value
        new_row.order_id = new_p.order_id
        new_row.doc = new_p.model_dump_json()
        for k, v in cols.items():
            if k in PurchaseRow.model_fields and k not in Purchase.model_fields:
                setattr(new_row, k, v)
        return new_row, new_p, merge(new_row)

    async def request_purchase(self, req: PurchaseRequest) -> PurchaseDecision:
        async with self._lock:
            intent_row = self._intent_row(req.intent_mandate_id)
            if open_id := self.store.open_purchase_id(intent_row.id):
                # One open purchase per intent: a second run (e.g. "Run" clicked while the first
                # purchase awaits approval) must not create a parallel order or approval.
                await self.audit.append_many(
                    [
                        _ev(
                            AuditEventType.OTHER,
                            {
                                "event": "purchase_rejected_open_exists",
                                "intent_mandate_id": intent_row.id,
                                "open_purchase_id": open_id,
                                "shop_id": req.shop_id,
                            },
                        )
                    ]
                )
                raise ConflictError(
                    f"intent already has an open purchase {open_id}; "
                    "approve, reject or wait for it to settle first"
                )
            ctx = await self._context(
                intent_row,
                shop_id=req.shop_id,
                checkout_id=req.checkout_id,
                cart=req.cart_mandate,
                requested=req.requested_checkout,
                selected_plan_id=req.selected_plan_id,
            )
            result, signal = await self._with_firewall(ctx, evaluate(ctx))
            now = self.now()
            tc = result.true_cost or cart_claimed_cost(req.cart_mandate)
            cart_hash = contents_hash(req.cart_mandate)
            purchase = Purchase(
                purchase_id=_new_id("pur"),
                intent_mandate_id=req.intent_mandate_id,
                shop_id=req.shop_id,
                checkout_id=req.checkout_id,
                status=PurchaseStatus.REQUESTED,
                cart_mandate=req.cart_mandate,
                true_cost=tc,
                reasons=list(result.hits),
                amount=tc.flitt_charge,
                created_at=now,
                updated_at=now,
            )
            row = PurchaseRow(
                purchase_id=purchase.purchase_id,
                intent_mandate_id=req.intent_mandate_id,
                status=purchase.status.value,
                cart_hash=cart_hash,
                requested_checkout=(
                    req.requested_checkout.model_dump_json() if req.requested_checkout else None
                ),
                selected_plan_id=req.selected_plan_id,
                doc=purchase.model_dump_json(),
            )
            events = [
                _ev(
                    AuditEventType.PURCHASE_REQUESTED,
                    {
                        "purchase_id": purchase.purchase_id,
                        "intent_mandate_id": req.intent_mandate_id,
                        "shop_id": req.shop_id,
                        "checkout_id": req.checkout_id,
                        "cart_contents_hash": cart_hash,
                        "cart_total_minor": (
                            req.cart_mandate.contents.payment_request.total.amount_minor
                        ),
                        "rationale": req.rationale[:500],
                    },
                ),
            ]
            events.append(self._fw_event(purchase.purchase_id, signal, "request"))
            events.append(
                _ev(
                    AuditEventType.POLICY_DECISION,
                    {
                        "purchase_id": purchase.purchase_id,
                        "intent_mandate_id": req.intent_mandate_id,
                        "outcome": result.outcome.value,
                        "rule_ids": result.rule_ids,
                        "hits": _hits_json(result.hits),
                        "true_cost_minor": tc.true_cost.amount_minor,
                        "flitt_charge_minor": tc.flitt_charge.amount_minor,
                        "recomputed": result.true_cost is not None,
                        "policy_version": self.settings.policy_version,
                    },
                )
            )

            if result.outcome is PolicyOutcome.DENY:
                row, purchase, st = self._put_purchase(row, purchase, PurchaseStatus.DENIED)
                stages: list[Stage | None] = [st]
                if result.flag_merchant and ctx.merchant is not None:
                    stages.append(self.registry.stage_trust(req.shop_id, MerchantTrust.FLAGGED))
                    events.append(
                        _ev(
                            AuditEventType.MERCHANT_FLAGGED,
                            {
                                "shop_id": req.shop_id,
                                "purchase_id": purchase.purchase_id,
                                "rule_id": "R-DENY-5",
                            },
                        )
                    )
                await self.audit.append_many(events, stage=chain(*stages))
                return PurchaseDecision(
                    purchase_id=purchase.purchase_id,
                    outcome=PurchaseOutcome.DENIED,
                    reasons=list(result.hits),
                    true_cost=tc,
                )

            if result.outcome is PolicyOutcome.APPROVE:
                areq, arow, aev = self._new_approval(
                    ctx, result, purchase.purchase_id, list(result.approve_hits)
                )
                row, purchase, st = self._put_purchase(
                    row, purchase, PurchaseStatus.AWAITING_APPROVAL, approval_id=areq.id
                )
                events.append(aev)
                await self.audit.append_many(events, stage=chain(st, merge(arow)))
                return PurchaseDecision(
                    purchase_id=purchase.purchase_id,
                    outcome=PurchaseOutcome.APPROVAL_REQUIRED,
                    reasons=list(result.hits),
                    approval_id=areq.id,
                    true_cost=tc,
                )

            # ALLOW
            row, purchase, st = self._put_purchase(row, purchase, PurchaseStatus.AUTHORIZED)
            hd = await self._hold_plan(intent_row.id, purchase, None, approval_signed=False)
            auth = self._authorize_for(hd, intent_row, row, purchase, None)
            events.extend(auth.events)
            await self.audit.append_many(events, stage=chain(st, auth.stage))
            await self._pay(purchase.purchase_id, auth.pm)
            return PurchaseDecision(
                purchase_id=purchase.purchase_id,
                outcome=PurchaseOutcome.AUTHORIZED,
                reasons=list(result.hits),
                true_cost=tc,
                payment_mode=auth.mode,
            )

    def _authorize_stages(
        self, intent_row: IntentRow, purchase: Purchase, approval_id: str | None
    ) -> tuple[PaymentMandate, PaymentMandateRow, Stage]:
        intent = IntentMandate.model_validate_json(intent_row.doc)
        pm, pm_row = self._issue_mandate(purchase, intent, approval_id)
        return pm, pm_row, self._fulfilling_stage(intent_row, purchase.purchase_id)

    async def _submit_payment(self, purchase_id: str, pm: PaymentMandate) -> None:
        try:
            payment = await self.payments.create_payment(pm)
        except UpstreamError as exc:
            await self._payment_call_failed(purchase_id, exc)
            return
        await self._record_payment(purchase_id, pm, payment)

    async def _payment_call_failed(self, purchase_id: str, exc: UpstreamError) -> None:
        # Purchase stays `authorized`; the mandate expiry bounds the risk; web may retry.
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.SERVICE_CALL,
                    {
                        "purchase_id": purchase_id,
                        "target": "payments",
                        "ok": False,
                        "error": exc.detail[:200],
                    },
                )
            ]
        )

    async def _record_payment(self, purchase_id: str, pm: PaymentMandate, payment: Payment) -> None:
        try:
            if (
                payment.payment_mandate_id != pm.contents.payment_mandate_id
                or payment.amount != pm.contents.amount
                or payment.hold_id != pm.contents.hold_id
            ):
                raise UpstreamError("payments returned a payment for a different mandate")
        except UpstreamError as exc:
            # Purchase stays `authorized`; the mandate expiry bounds the risk; web may retry.
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.SERVICE_CALL,
                        {
                            "purchase_id": purchase_id,
                            "target": "payments",
                            "ok": False,
                            "error": exc.detail[:200],
                        },
                    )
                ]
            )
            return
        row = self._purchase_row(purchase_id)
        purchase = self.store.purchase(row)
        pm_row = next(
            r
            for r in self.store.mandates_for(purchase_id)
            if r.payment_mandate_id == pm.contents.payment_mandate_id
        )
        pm_row.status = "consumed"
        row, purchase, st = self._put_purchase(
            row,
            purchase,
            PurchaseStatus.PAYMENT_PENDING,
            payment_id=payment.payment_id,
            checkout_url=payment.checkout_url,
        )
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.PAYMENT_CREATED,
                    {
                        "purchase_id": purchase_id,
                        "payment_id": payment.payment_id,
                        "payment_mandate_id": payment.payment_mandate_id,
                        "provider": payment.provider.value,
                        "status": payment.status.value,
                        "amount_minor": payment.amount.amount_minor,
                        "hold_id": payment.hold_id,
                    },
                )
            ],
            stage=chain(st, merge(pm_row)),
        )

    # ============================================================ holds (D12)

    @staticmethod
    def _hold(row: HoldRow) -> Hold:
        return Hold.model_validate_json(row.doc)

    def _put_hold(self, row: HoldRow, hold: Hold) -> tuple[HoldRow, Stage]:
        new = row.model_copy(update={"status": hold.status.value, "doc": hold.model_dump_json()})
        return new, merge(new)

    def get_hold(self, intent_id: str) -> Hold:
        row = self.store.hold_for_intent(intent_id)
        if row is None:
            raise NotFoundError(f"intent {intent_id} has no payment hold")
        return self._hold(row)

    async def _open_hold(self, irow: IntentRow, intent: IntentMandate) -> None:
        """Sign a HoldMandate (amount = budget, payee = platform) and ask payments for the
        preauth order. Lock held. A provider without holds leaves it `unavailable` (D5)."""
        if self.store.hold_for_intent(irow.id) is not None:
            return
        now = self.now().replace(microsecond=0)
        expires = min(
            intent.intent_expiry, now + timedelta(seconds=self.settings.hold_max_lifetime_s)
        )
        contents = HoldMandateContents(
            hold_mandate_id=_new_id("hm"),
            hold_id=_new_id("hold"),
            intent_mandate_id=intent.id,
            intent_hash=intent_hash(intent),
            user_id=intent.user_id,
            payee=self.settings.hold_payee,
            amount=intent.budget_max,
            nonce=secrets.token_urlsafe(18),
            issued_at=now,
            expires_at=expires,
            policy_version=self.settings.policy_version,
        )
        hm = sign_hold_mandate(contents, self.key.private_key, self.key.key_id)
        hold = Hold(
            hold_id=contents.hold_id,
            hold_mandate_id=contents.hold_mandate_id,
            intent_mandate_id=intent.id,
            status=HoldStatus.CREATED,
            amount=contents.amount,
            created_at=now,
            updated_at=now,
            expires_at=expires,
        )
        row = HoldRow(
            hold_id=hold.hold_id,
            intent_mandate_id=intent.id,
            status=hold.status.value,
            doc=hold.model_dump_json(),
            mandate_doc=hm.model_dump_json(),
        )
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.HOLD_MANDATE_ISSUED,
                    {
                        "intent_mandate_id": intent.id,
                        "hold_id": hold.hold_id,
                        "hold_mandate_id": contents.hold_mandate_id,
                        "amount_minor": contents.amount.amount_minor,
                        "payee": contents.payee,
                        "expires_at": expires.isoformat(),
                        "nonce_hash": hashlib.sha256(contents.nonce.encode()).hexdigest(),
                        "key_id": hm.key_id,
                    },
                )
            ],
            stage=merge(row),
        )
        error: str | None = None
        try:
            got = await self.payments.create_hold(hm)
            if (
                got.hold_id != hold.hold_id
                or got.intent_mandate_id != intent.id
                or got.amount != contents.amount
            ):
                raise UpstreamError("payments returned a hold for a different mandate")
        except PaymentsRejectedError as exc:
            error = exc.reason or exc.detail
        except UpstreamError as exc:
            error = exc.detail
        if error is not None:
            got = hold.model_copy(
                update={"status": HoldStatus.UNAVAILABLE, "error": error[:200], "updated_at": now}
            )
        _new, stage = self._put_hold(row, got)
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.HOLD_EVENT,
                    {
                        "event": "hold_opened" if error is None else "hold_unavailable",
                        "intent_mandate_id": intent.id,
                        "hold_id": hold.hold_id,
                        "status": got.status.value,
                        "provider": got.provider.value if got.provider else None,
                        "error": error,
                    },
                )
            ],
            stage=stage,
        )

    async def _sync_hold(
        self, row: HoldRow, source: str, fetched: dict[str, Hold] | None = None
    ) -> tuple[HoldRow, bool]:
        """Refresh from payments (provider /status is the truth, D3). Returns (row, fresh).
        Lock held. Final holds are authoritative without a call. With ``fetched`` (statuses read
        just before taking the lock) no payments call is made under the lock."""
        hold = self._hold(row)
        if hold.status.is_final:
            return row, True
        if fetched is not None:
            prefetched = fetched.get(hold.hold_id)
            if prefetched is None:
                return row, False
            got = prefetched
        else:
            try:
                got = await self.payments.get_hold(hold.hold_id)
            except UpstreamError:
                return row, False
        if (
            got.hold_id != hold.hold_id
            or got.intent_mandate_id != hold.intent_mandate_id
            or got.amount != hold.amount
        ):
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.OTHER,
                        {
                            "event": "alert_hold_binding_mismatch",
                            "severity": "alert",
                            "hold_id": hold.hold_id,
                        },
                    )
                ]
            )
            return row, False
        same = (
            got.status is hold.status
            and got.captured == hold.captured
            and got.released == hold.released
            and got.checkout_url == hold.checkout_url
        )
        if same:
            return row, True
        new, stage = self._put_hold(row, got)
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.HOLD_EVENT,
                    {
                        "event": "hold_status",
                        "intent_mandate_id": hold.intent_mandate_id,
                        "hold_id": hold.hold_id,
                        "from": hold.status.value,
                        "to": got.status.value,
                        "captured_minor": got.captured.amount_minor,
                        "released_minor": got.released.amount_minor,
                        "source": source,
                    },
                )
            ],
            stage=stage,
        )
        return new, True

    def _approval_signed(self, approval_id: str | None) -> bool:
        if not approval_id:
            return False
        arow = self.store.approval_row(approval_id)
        return (
            arow is not None
            and arow.status == ApprovalStatus.APPROVED.value
            and arow.decision_doc is not None
        )

    async def _hold_plan(
        self,
        intent_id: str,
        purchase: Purchase,
        approval_id: str | None,
        *,
        approval_signed: bool,
        fetched: dict[str, Hold] | None = None,
    ) -> HoldDecision:
        """Evaluate R-HOLD-* for an authorised purchase against a fresh hold status."""
        hrow = self.store.hold_for_intent(intent_id)
        if hrow is None:
            return HoldDecision(HoldPlan.REDIRECT)
        hrow, fresh = await self._sync_hold(hrow, "purchase_authorization", fetched)
        hold = self._hold(hrow)
        captured_before = any(
            r.status != "voided" and PaymentMandate.model_validate_json(r.doc).contents.hold_id
            for r in self.store.mandates_for(purchase.purchase_id)
        )
        result = evaluate_hold_capture(
            HoldCaptureContext(
                now=self.now(),
                intent_id=intent_id,
                amount_minor=purchase.amount.amount_minor,
                authorized_by="approval" if approval_id else "policy_allow",
                approval_signed=approval_signed,
                hold_exists=True,
                hold_intent_id=hold.intent_mandate_id,
                hold_status=hold.status.value,
                hold_status_fresh=fresh,
                hold_amount_minor=hold.amount.amount_minor,
                hold_captured_minor=hold.captured.amount_minor,
                hold_capture_payment_id=hold.capture_payment_id,
                hold_expires_at=hold.expires_at,
                purchase_captured=captured_before,
                leeway_s=0,
            )
        )
        event = _ev(
            AuditEventType.HOLD_EVENT,
            {
                "event": "hold_capture_decision",
                "purchase_id": purchase.purchase_id,
                "intent_mandate_id": intent_id,
                "hold_id": hold.hold_id,
                "plan": result.plan.value,
                "rule_ids": result.rule_ids,
                "hits": _hits_json(result.hits),
                "amount_minor": purchase.amount.amount_minor,
            },
        )
        return HoldDecision(result.plan, hold.hold_id, event, result)

    def _authorize_for(
        self,
        hd: HoldDecision,
        intent_row: IntentRow,
        row: PurchaseRow,
        purchase: Purchase,
        approval_id: str | None,
    ) -> _Authorized:
        """Stages for an authorised purchase: a capture mandate, a redirect mandate, or (WAIT)
        no mandate yet. The caller commits the stage with its audit events, then ``_pay``."""
        events = [hd.event] if hd.event is not None else []
        intent_stage = self._fulfilling_stage(intent_row, purchase.purchase_id)
        if hd.plan is HoldPlan.WAIT:
            until = self.now() + timedelta(seconds=self.settings.hold_wait_s)
            row, purchase, st = self._put_purchase(
                row,
                purchase,
                payment_mode=PaymentMode.HOLD_WAIT,
                hold_id=hd.hold_id,
                hold_wait_until=until.isoformat(),
            )
            return _Authorized(
                row, purchase, None, chain(st, intent_stage), events, PaymentMode.HOLD_WAIT
            )
        intent = IntentMandate.model_validate_json(intent_row.doc)
        hold_id = hd.hold_id if hd.plan is HoldPlan.CAPTURE else None
        pm, pm_row = self._issue_mandate(purchase, intent, approval_id, hold_id=hold_id)
        mode = PaymentMode.HOLD_CAPTURE if hold_id else PaymentMode.REDIRECT
        row, purchase, st = self._put_purchase(
            row,
            purchase,
            payment_mandate_id=pm.contents.payment_mandate_id,
            payment_mode=mode,
            hold_id=hold_id,
            hold_wait_until=None,
        )
        events.append(self._pm_event(pm))
        return _Authorized(row, purchase, pm, chain(st, merge(pm_row), intent_stage), events, mode)

    async def _pay(self, purchase_id: str, pm: PaymentMandate | None) -> None:
        """Submit the mandate. A capture refused by payments falls back to the D5 redirect."""
        if pm is None:
            return
        if pm.contents.hold_id is None:
            await self._submit_payment(purchase_id, pm)
            return
        try:
            payment = await self.payments.create_payment(pm)
        except PaymentsRejectedError as exc:
            if exc.reason in ("active_payment_exists", "purchase_already_paid"):
                # A payment already stands behind this purchase: adopt it, never pay twice.
                row = self._purchase_row(purchase_id)
                purchase = self.store.purchase(row)
                try:
                    live = await self._probe_live_payment(purchase)
                except UpstreamError as up:
                    await self._payment_call_failed(purchase_id, up)
                    return
                if live is not None:
                    await self._adopt_live_payment(row, purchase, live)
                    return
            await self._fallback_to_redirect(purchase_id, f"capture_rejected:{exc.reason}")
            return
        except UpstreamError as exc:
            # Outcome unknown: keep the signed capture mandate. Retry re-sends it (idempotent).
            await self._payment_call_failed(purchase_id, exc)
            return
        await self._record_payment(purchase_id, pm, payment)
        purchase = self.get_purchase(purchase_id)
        hrow = self.store.hold_for_intent(purchase.intent_mandate_id)
        if hrow is not None:
            await self._sync_hold(hrow, "after_capture")

    async def _fallback_to_redirect(self, purchase_id: str, why: str) -> None:
        """No capture (hold not authorised in time, refused, gone): issue a D5 redirect mandate.
        Lock held; the purchase is `authorized`."""
        row = self._purchase_row(purchase_id)
        purchase = self.store.purchase(row)
        if purchase.status is not PurchaseStatus.AUTHORIZED:
            return
        intent = IntentMandate.model_validate_json(self._intent_row(purchase.intent_mandate_id).doc)
        void = self._void_mandates(purchase_id)
        pm, pm_row = self._issue_mandate(purchase, intent, purchase.approval_id)
        row, purchase, st = self._put_purchase(
            row,
            purchase,
            payment_mandate_id=pm.contents.payment_mandate_id,
            payment_mode=PaymentMode.REDIRECT,
            hold_id=None,
            hold_wait_until=None,
            checkout_url=None,
        )
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.HOLD_EVENT,
                    {"event": "hold_fallback_redirect", "purchase_id": purchase_id, "reason": why},
                ),
                self._pm_event(pm),
            ],
            stage=chain(void, st, merge(pm_row)),
        )
        await self._submit_payment(purchase_id, pm)

    async def _release_hold_for(self, intent_id: str, reason: HoldReleaseReason) -> None:
        """Release a live hold in full (revoke, expiry, intent fulfilled elsewhere). Lock held.
        A failure is audited and retried by the hold tick."""
        hrow = self.store.hold_for_intent(intent_id)
        if hrow is None:
            return
        hold = self._hold(hrow)
        if hold.status.is_final:
            return
        now = self.now().replace(microsecond=0)
        hr = sign_hold_release(
            HoldReleaseContents(
                release_id=_new_id("hr"),
                hold_id=hold.hold_id,
                hold_mandate_id=hold.hold_mandate_id,
                intent_mandate_id=intent_id,
                reason=reason,
                nonce=secrets.token_urlsafe(18),
                issued_at=now,
                expires_at=now + timedelta(seconds=self.settings.hold_mandate_ttl_s),
            ),
            self.key.private_key,
            self.key.key_id,
        )
        base = {
            "intent_mandate_id": intent_id,
            "hold_id": hold.hold_id,
            "release_id": hr.contents.release_id,
            "reason": reason.value,
        }
        try:
            got = await self.payments.release_hold(hr)
        except UpstreamError as exc:
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.HOLD_EVENT,
                        {**base, "event": "hold_release_failed", "error": exc.detail[:200]},
                    )
                ]
            )
            return
        _new, stage = self._put_hold(hrow, got)
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.HOLD_EVENT,
                    {
                        **base,
                        "event": "hold_released",
                        "status": got.status.value,
                        "released_minor": got.released.amount_minor,
                        "captured_minor": got.captured.amount_minor,
                    },
                )
            ],
            stage=stage,
        )

    async def hold_tick(self) -> dict[str, int]:
        """D12 background step: capture for purchases whose hold got authorised, fall back after
        the wait, keep pending holds fresh, release holds whose intent is over."""
        out = {"captured": 0, "fallback": 0, "released": 0, "synced": 0}
        open_ids = [
            h.hold_id
            for h in (self._hold(r) for r in self.store.live_holds())
            if not h.status.is_final
        ]
        if not open_ids and not self.store.waiting_for_hold():
            return out
        # Read hold statuses BEFORE taking the lock: payments holds its own lock while it
        # delivers payment events to control, so a payments call under control's lock every
        # tick would deadlock against a concurrent callback (seen in e2e).
        fetched: dict[str, Hold] = {}
        for hold_id in open_ids:
            with contextlib.suppress(UpstreamError):
                fetched[hold_id] = await self.payments.get_hold(hold_id)
        async with self._lock:
            now = self.now()
            for prow in self.store.waiting_for_hold():
                purchase = self.store.purchase(prow)
                hd = await self._hold_plan(
                    purchase.intent_mandate_id,
                    purchase,
                    purchase.approval_id,
                    approval_signed=self._approval_signed(purchase.approval_id),
                    fetched=fetched,
                )
                if hd.plan is HoldPlan.CAPTURE:
                    intent_row = self._intent_row(purchase.intent_mandate_id)
                    auth = self._authorize_for(hd, intent_row, prow, purchase, purchase.approval_id)
                    await self.audit.append_many(auth.events, stage=auth.stage)
                    await self._pay(purchase.purchase_id, auth.pm)
                    out["captured"] += 1
                    continue
                wait_until = datetime.fromisoformat(prow.hold_wait_until or now.isoformat())
                if hd.plan is HoldPlan.WAIT and now < wait_until:
                    continue
                why = "hold_wait_timeout" if hd.plan is HoldPlan.WAIT else "hold_not_usable"
                if hd.event is not None and hd.plan is not HoldPlan.WAIT:
                    await self.audit.append_many([hd.event])
                await self._fallback_to_redirect(purchase.purchase_id, why)
                out["fallback"] += 1
            for hrow in self.store.live_holds():
                hold = self._hold(hrow)
                irow = self.store.intent_row(hold.intent_mandate_id)
                status = IntentStatus(irow.status) if irow is not None else IntentStatus.EXPIRED
                reason = {
                    IntentStatus.REVOKED: HoldReleaseReason.REVOKED,
                    IntentStatus.DISCARDED: HoldReleaseReason.REVOKED,
                    IntentStatus.EXPIRED: HoldReleaseReason.EXPIRED,
                    IntentStatus.FULFILLED: HoldReleaseReason.FULFILLED,
                }.get(status)
                if reason is None and now >= hold.expires_at:
                    reason = HoldReleaseReason.EXPIRED
                if reason is not None:
                    await self._release_hold_for(hold.intent_mandate_id, reason)
                    out["released"] += 1
                elif hold.status in (HoldStatus.CREATED, HoldStatus.PROCESSING):
                    _, fresh = await self._sync_hold(hrow, "tick", fetched)
                    out["synced"] += int(fresh)
        return out

    def _void_mandates(self, purchase_id: str) -> Stage:
        rows = [
            r.model_copy(update={"status": "voided"})
            for r in self.store.mandates_for(purchase_id)
            if r.status in ("issued", "consumed")
        ]
        return merge(*rows)

    def _resume_intent_stage(self, purchase_id: str, intent_id: str) -> Stage | None:
        irow = self.store.intent_row(intent_id)
        if (
            irow is None
            or irow.status != IntentStatus.FULFILLING.value
            or irow.fulfilling_purchase_id != purchase_id
        ):
            return None
        target = IntentStatus(irow.resume_status or IntentStatus.ACTIVE.value)
        _, stage = self._set_intent(irow, target, fulfilling_purchase_id=None)
        return stage

    def _fulfilling_stage(self, intent_row: IntentRow, purchase_id: str) -> Stage:
        current = IntentStatus(intent_row.status)
        if current is IntentStatus.FULFILLING:
            return merge(intent_row.model_copy(update={"fulfilling_purchase_id": purchase_id}))
        _, stage = self._set_intent(
            intent_row,
            IntentStatus.FULFILLING,
            resume_status=current.value,
            fulfilling_purchase_id=purchase_id,
        )
        return stage

    async def _probe_live_payment(self, purchase: Purchase) -> Payment | None:
        """Is an earlier, un-voided mandate still backed by a live provider order?

        Re-sending the same signed mandate is idempotent at payments (it returns the existing
        payment, or creates it now if it never reached payments). Raises UpstreamError when
        liveness cannot be established, so the caller keeps waiting instead of double-paying."""
        for r in self.store.mandates_for(purchase.purchase_id):
            if r.status not in ("issued", "consumed"):
                continue
            pm = PaymentMandate.model_validate_json(r.doc)
            if purchase.payment_id and r.payment_mandate_id == purchase.payment_mandate_id:
                pay = await self.payments.get_payment(purchase.payment_id)
            else:
                try:
                    pay = await self.payments.create_payment(pm)
                except PaymentsRejectedError as exc:
                    if exc.payment_id is None:
                        continue  # mandate never produced an order (expired, replayed)
                    pay = await self.payments.get_payment(exc.payment_id)
            if pay.purchase_id != purchase.purchase_id:
                raise UpstreamError("payments returned a payment for another purchase")
            if pay.status in (
                PaymentStatus.CREATED,
                PaymentStatus.PROCESSING,
                PaymentStatus.APPROVED,
            ):
                return pay
        return None

    async def _adopt_live_payment(
        self, row: PurchaseRow, purchase: Purchase, pay: Payment
    ) -> PurchaseDecision:
        pm_rows = [
            r.model_copy(update={"status": "consumed"})
            for r in self.store.mandates_for(purchase.purchase_id)
            if r.payment_mandate_id == pay.payment_mandate_id
        ]
        intent_row = self._intent_row(purchase.intent_mandate_id)
        row, purchase, st = self._put_purchase(
            row,
            purchase,
            PurchaseStatus.PAYMENT_PENDING,
            payment_id=pay.payment_id,
            payment_mandate_id=pay.payment_mandate_id,
            checkout_url=pay.checkout_url,
        )
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.PAYMENT_CREATED,
                    {
                        "purchase_id": purchase.purchase_id,
                        "payment_id": pay.payment_id,
                        "payment_mandate_id": pay.payment_mandate_id,
                        "status": pay.status.value,
                        "adopted_existing": True,
                    },
                )
            ],
            stage=chain(
                st, merge(*pm_rows), self._fulfilling_stage(intent_row, purchase.purchase_id)
            ),
        )
        if pay.status is PaymentStatus.APPROVED and pay.amount == purchase.amount:
            row, purchase, st = self._put_purchase(row, purchase, PurchaseStatus.PAID)
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.PAYMENT_EVENT,
                        {
                            "purchase_id": purchase.purchase_id,
                            "payment_id": pay.payment_id,
                            "status": "approved",
                            "source": "status_query",
                        },
                    )
                ],
                stage=st,
            )
            await self._complete_checkout(purchase.purchase_id)
        return PurchaseDecision(
            purchase_id=purchase.purchase_id,
            outcome=PurchaseOutcome.AUTHORIZED,
            reasons=list(purchase.reasons),
            approval_id=purchase.approval_id,
            true_cost=purchase.true_cost,
        )

    async def retry_payment(self, purchase_id: str, acting_user: str) -> PurchaseDecision:
        async with self._lock:
            await self._require_owner(
                self.purchase_owner(purchase_id), acting_user, "purchase", purchase_id
            )
            row = self._purchase_row(purchase_id)
            purchase = self.store.purchase(row)
            if purchase.status not in (PurchaseStatus.PAYMENT_FAILED, PurchaseStatus.AUTHORIZED):
                raise ConflictError(f"purchase is {purchase.status.value}; nothing to retry")
            live = await self._probe_live_payment(purchase)
            if live is not None:
                return await self._adopt_live_payment(row, purchase, live)
            intent_row = self._intent_row(purchase.intent_mandate_id)
            requested = (
                CheckoutCreate.model_validate_json(row.requested_checkout)
                if row.requested_checkout
                else None
            )
            ctx = await self._context(
                intent_row,
                shop_id=purchase.shop_id,
                checkout_id=purchase.checkout_id,
                cart=purchase.cart_mandate,
                requested=requested,
                selected_plan_id=row.selected_plan_id,
                exclude_purchase=purchase_id,
            )
            result, signal = await self._with_firewall(ctx, evaluate(ctx))
            fw_ev = self._fw_event(purchase_id, signal, "retry")
            deny = result.deny_hits
            if deny:
                row, purchase, st = self._put_purchase(
                    row, purchase, PurchaseStatus.DENIED, reasons=list(deny)
                )
                await self.audit.append_many(
                    [
                        fw_ev,
                        _ev(
                            AuditEventType.POLICY_DECISION,
                            {
                                "purchase_id": purchase_id,
                                "outcome": "deny",
                                "retry": True,
                                "rule_ids": [h.rule_id for h in deny],
                                "hits": _hits_json(deny),
                            },
                        ),
                    ],
                    stage=chain(
                        st,
                        self._void_mandates(purchase_id),
                        self._resume_intent_stage(purchase_id, purchase.intent_mandate_id),
                    ),
                )
                await self._cancel_checkout(purchase, "retry_denied")
                return PurchaseDecision(
                    purchase_id=purchase_id,
                    outcome=PurchaseOutcome.DENIED,
                    reasons=list(deny),
                    true_cost=purchase.true_cost,
                )
            covered, approved_total = self._covered_by_approval(purchase.approval_id)
            uncovered = self._uncovered_approvals(result, covered, approved_total)
            if uncovered:
                areq, arow, aev = self._new_approval(ctx, result, purchase_id, uncovered)
                row, purchase, st = self._put_purchase(
                    row,
                    purchase,
                    PurchaseStatus.AWAITING_APPROVAL,
                    approval_id=areq.id,
                    checkout_url=None,
                    reasons=list(result.hits),
                )
                await self.audit.append_many(
                    [
                        fw_ev,
                        _ev(
                            AuditEventType.POLICY_DECISION,
                            {
                                "purchase_id": purchase_id,
                                "outcome": "approve",
                                "retry": True,
                                "rule_ids": [h.rule_id for h in uncovered],
                                "hits": _hits_json(result.hits),
                            },
                        ),
                        aev,
                    ],
                    stage=chain(
                        st,
                        merge(arow),
                        self._void_mandates(purchase_id),
                        self._resume_intent_stage(purchase_id, purchase.intent_mandate_id),
                    ),
                )
                return PurchaseDecision(
                    purchase_id=purchase_id,
                    outcome=PurchaseOutcome.APPROVAL_REQUIRED,
                    reasons=list(result.hits),
                    approval_id=areq.id,
                    true_cost=result.true_cost or purchase.true_cost,
                )
            void = self._void_mandates(purchase_id)
            row, purchase, st = self._put_purchase(row, purchase, PurchaseStatus.AUTHORIZED)
            intent_row = self._intent_row(purchase.intent_mandate_id)
            # A user-initiated retry (also "pay manually now" while waiting for the hold) is
            # always the D5 redirect: the user is present on the hosted page.
            pm, pm_row, intent_stage = self._authorize_stages(
                intent_row, purchase, purchase.approval_id
            )
            row, purchase, st2 = self._put_purchase(
                row,
                purchase,
                payment_mandate_id=pm.contents.payment_mandate_id,
                checkout_url=None,
                payment_mode=PaymentMode.REDIRECT,
                hold_id=None,
                hold_wait_until=None,
            )
            await self.audit.append_many(
                [
                    fw_ev,
                    _ev(
                        AuditEventType.POLICY_DECISION,
                        {"purchase_id": purchase_id, "outcome": "allow", "retry": True},
                    ),
                    self._pm_event(pm),
                ],
                stage=chain(void, st, st2, merge(pm_row), intent_stage),
            )
            await self._submit_payment(purchase_id, pm)
            return PurchaseDecision(
                purchase_id=purchase_id,
                outcome=PurchaseOutcome.AUTHORIZED,
                reasons=list(result.hits),
                approval_id=purchase.approval_id,
                true_cost=purchase.true_cost,
            )

    # ================================================================ approvals

    def list_approvals(self, status: str | None, owner: str | None = None) -> list[ApprovalRequest]:
        rows = self.store.approval_rows(status)
        if owner is not None:
            rows = [r for r in rows if self.purchase_owner(r.purchase_id) == owner]
        return sorted(
            (self.store.approval_request(r) for r in rows),
            key=lambda a: a.created_at,
            reverse=True,
        )

    def _approval_row(self, approval_id: str) -> ApprovalRow:
        row = self.store.approval_row(approval_id)
        if row is None:
            raise NotFoundError(f"approval {approval_id} not found")
        return row

    def get_approval(self, approval_id: str) -> ApprovalRequest:
        return self.store.approval_request(self._approval_row(approval_id))

    def approval_signing_payload(
        self, approval_id: str, decision: ApprovalDecisionValue
    ) -> ApprovalSigningPayload:
        areq = self.get_approval(approval_id)
        return ApprovalSigningPayload(
            approval_id=areq.id,
            subject_type=ApprovalSubjectType.PURCHASE,
            subject_hash=areq.subject_hash,
            decision=decision,
            decided_at=self.now().replace(microsecond=0),
        )

    async def _cancel_checkout(self, purchase: Purchase, reason: str) -> None:
        try:
            co = await self.gateway.cancel_checkout(
                purchase.shop_id, purchase.checkout_id, f"cancel-{purchase.purchase_id}"
            )
            ok, status = True, co.status.value
        except (MerchantError, MerchantUnavailableError) as exc:
            ok, status = False, type(exc).__name__
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.CHECKOUT_CANCELED,
                    {
                        "purchase_id": purchase.purchase_id,
                        "checkout_id": purchase.checkout_id,
                        "shop_id": purchase.shop_id,
                        "reason": reason,
                        "ok": ok,
                        "status": status,
                    },
                )
            ]
        )

    async def _close_approval_denied(self, arow: ApprovalRow, why: str) -> None:
        """Approval expired (timeout) or invalidated: purchase denied, checkout canceled."""
        areq = self.store.approval_request(arow)
        prow = self._purchase_row(arow.purchase_id)
        purchase = self.store.purchase(prow)
        hit = RuleHit(
            rule_id="APPROVAL-EXPIRED" if why == "expired" else "APPROVAL-INVALIDATED",
            outcome=RuleOutcome.DENY,
            message_ka=(
                "დადასტურების ვადა ამოიწურა"
                if why == "expired"
                else "კალათა შეიცვალა — დადასტურება გაუქმდა"
            ),
            evidence={"approval_id": areq.id},
        )
        new_areq = areq.model_copy(update={"status": ApprovalStatus.EXPIRED})
        arow2 = arow.model_copy(
            update={"status": ApprovalStatus.EXPIRED.value, "doc": new_areq.model_dump_json()}
        )
        prow, purchase, st = self._put_purchase(
            prow, purchase, PurchaseStatus.DENIED, reasons=[*purchase.reasons, hit]
        )
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.APPROVAL_DECIDED,
                    {
                        "approval_id": areq.id,
                        "purchase_id": purchase.purchase_id,
                        "decision": why,
                        "by": "control",
                    },
                )
            ],
            stage=chain(st, merge(arow2)),
        )
        await self._cancel_checkout(purchase, f"approval_{why}")

    async def decide_approval(
        self, approval_id: str, body: ApprovalDecision, acting_user: str
    ) -> Approval:
        async with self._lock:
            arow = self._approval_row(approval_id)
            await self._require_owner(
                self.purchase_owner(arow.purchase_id), acting_user, "approval", arow.id
            )
            areq = self.store.approval_request(arow)
            if areq.status is not ApprovalStatus.PENDING:
                raise ConflictError(f"approval is {areq.status.value}")
            now = self.now()
            if now > areq.expires_at:
                await self._close_approval_denied(arow, "expired")
                raise ConflictError("approval expired")
            prow = self._purchase_row(arow.purchase_id)
            purchase = self.store.purchase(prow)
            intent_row = self._intent_row(purchase.intent_mandate_id)
            intent = IntentMandate.model_validate_json(intent_row.doc)

            payload = ApprovalSigningPayload(
                approval_id=areq.id,
                subject_type=ApprovalSubjectType.PURCHASE,
                subject_hash=areq.subject_hash,
                decision=body.decision,
                decided_at=body.decided_at,
            )
            pub = self._user_public_key(intent.user_id, body.key_id)
            leeway = timedelta(seconds=self.settings.clock_leeway_s)
            fresh = areq.created_at - leeway <= body.decided_at <= now + leeway
            if pub is None or not verify(pub, payload, body.signature) or not fresh:
                await self.audit.append_many(
                    [
                        _ev(
                            AuditEventType.OTHER,
                            {
                                "event": "approval_signature_rejected",
                                "approval_id": areq.id,
                                "purchase_id": purchase.purchase_id,
                                "key_id": body.key_id,
                                "fresh": fresh,
                                "unknown_key": pub is None,
                            },
                        )
                    ]
                )
                if pub is None:
                    raise UnknownSigningKeyError(
                        f"key {body.key_id} is not registered for this user"
                    )
                raise SignatureError("approval signature does not verify for this approval")
            if areq.subject_hash != contents_hash(purchase.cart_mandate):
                raise ConflictError("approval subject does not match the purchase cart")

            approval = Approval(
                approval_id=areq.id,
                subject_type=ApprovalSubjectType.PURCHASE,
                subject_hash=areq.subject_hash,
                decision=body.decision,
                reasons=[h.rule_id for h in areq.reasons],
                decided_at=body.decided_at,
                user_id=intent.user_id,
                user_signature=UserSignature(signature=body.signature, key_id=body.key_id),
            )
            decided_ev = _ev(
                AuditEventType.APPROVAL_DECIDED,
                {
                    "approval_id": areq.id,
                    "purchase_id": purchase.purchase_id,
                    "decision": body.decision.value,
                    "subject_hash": areq.subject_hash,
                    "user_id": intent.user_id,
                    "key_id": body.key_id,
                    "signature": body.signature,
                },
            )

            def closed(status: ApprovalStatus) -> ApprovalRow:
                return arow.model_copy(
                    update={
                        "status": status.value,
                        "doc": areq.model_copy(update={"status": status}).model_dump_json(),
                        "decision_doc": approval.model_dump_json(),
                    }
                )

            if body.decision is ApprovalDecisionValue.REJECTED:
                prow, purchase, st = self._put_purchase(prow, purchase, PurchaseStatus.DENIED)
                await self.audit.append_many(
                    [decided_ev], stage=chain(st, merge(closed(ApprovalStatus.REJECTED)))
                )
                await self._cancel_checkout(purchase, "approval_rejected")
                return approval

            # Approved: the merchant's live cart must still be the one the user signed.
            try:
                live = await self.gateway.get_checkout(purchase.shop_id, purchase.checkout_id)
            except (MerchantError, MerchantUnavailableError) as exc:
                raise UpstreamError(f"cannot confirm the live cart: {exc}") from exc
            if live.cart_mandate is None or contents_hash(live.cart_mandate) != (areq.subject_hash):
                await self._close_approval_denied(arow, "invalidated")
                raise ConflictError("the merchant cart changed since the approval was requested")

            requested = (
                CheckoutCreate.model_validate_json(prow.requested_checkout)
                if prow.requested_checkout
                else None
            )
            ctx = await self._context(
                intent_row,
                shop_id=purchase.shop_id,
                checkout_id=purchase.checkout_id,
                cart=purchase.cart_mandate,
                requested=requested,
                selected_plan_id=prow.selected_plan_id,
                exclude_purchase=purchase.purchase_id,
            )
            result, signal = await self._with_firewall(ctx, evaluate(ctx))
            fw_ev = self._fw_event(purchase.purchase_id, signal, "after_approval")
            deny = result.deny_hits
            if deny:
                prow, purchase, st = self._put_purchase(
                    prow, purchase, PurchaseStatus.DENIED, reasons=[*purchase.reasons, *deny]
                )
                await self.audit.append_many(
                    [
                        decided_ev,
                        fw_ev,
                        _ev(
                            AuditEventType.POLICY_DECISION,
                            {
                                "purchase_id": purchase.purchase_id,
                                "outcome": "deny",
                                "after_approval": True,
                                "rule_ids": [h.rule_id for h in deny],
                                "hits": _hits_json(deny),
                            },
                        ),
                    ],
                    stage=chain(st, merge(closed(ApprovalStatus.APPROVED))),
                )
                await self._cancel_checkout(purchase, "denied_after_approval")
                return approval

            # Anything the human did not sign off (new approve rules, higher total): re-request.
            uncovered = self._uncovered_approvals(
                result,
                {h.rule_id for h in areq.reasons},
                areq.true_cost.true_cost.amount_minor if areq.true_cost else None,
            )
            if uncovered:
                new_req, new_row, aev = self._new_approval(
                    ctx, result, purchase.purchase_id, uncovered
                )
                prow, purchase, st = self._put_purchase(
                    prow, purchase, approval_id=new_req.id, reasons=list(result.hits)
                )
                await self.audit.append_many(
                    [
                        decided_ev,
                        fw_ev,
                        _ev(
                            AuditEventType.POLICY_DECISION,
                            {
                                "purchase_id": purchase.purchase_id,
                                "outcome": "approve",
                                "after_approval": True,
                                "rule_ids": [h.rule_id for h in uncovered],
                                "hits": _hits_json(result.hits),
                            },
                        ),
                        aev,
                    ],
                    stage=chain(st, merge(closed(ApprovalStatus.APPROVED), new_row)),
                )
                raise ConflictError(
                    "conditions changed since approval was requested; re-approval required",
                    approval_id=new_req.id,
                    reason_codes=[h.rule_id for h in uncovered],
                )

            prow, purchase, st = self._put_purchase(prow, purchase, PurchaseStatus.AUTHORIZED)
            # The approval above is signed and verified; it commits with this decision.
            hd = await self._hold_plan(intent_row.id, purchase, areq.id, approval_signed=True)
            auth = self._authorize_for(hd, intent_row, prow, purchase, areq.id)
            await self.audit.append_many(
                [decided_ev, fw_ev, *auth.events],
                stage=chain(st, merge(closed(ApprovalStatus.APPROVED)), auth.stage),
            )
            await self._pay(purchase.purchase_id, auth.pm)
            return approval

    # =========================================================== payment events

    async def handle_payment_event(self, signed: SignedPaymentEvent) -> dict[str, Any]:
        ev = signed.event
        if not await self.payments.verify_event(signed):
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.CALLBACK_FORGED,
                        {
                            "event_id": ev.event_id,
                            "purchase_id": ev.purchase_id,
                            "key_id": signed.key_id,
                            "source": "payments_event",
                        },
                    )
                ]
            )
            raise ForbiddenError("payment event signature invalid")
        async with self._lock:
            if self.store.event_seen(ev.event_id):
                await self.audit.append_many(
                    [
                        _ev(
                            AuditEventType.CALLBACK_DUPLICATE,
                            {"event_id": ev.event_id, "purchase_id": ev.purchase_id},
                        )
                    ]
                )
                return {"status": "duplicate"}
            prow = self._purchase_row(ev.purchase_id)
            purchase = self.store.purchase(prow)
            seen = PaymentEventRow(
                event_id=ev.event_id, purchase_id=ev.purchase_id, doc=signed.model_dump_json()
            )
            base = {
                "event_id": ev.event_id,
                "purchase_id": ev.purchase_id,
                "payment_id": ev.payment_id,
                "payment_mandate_id": ev.payment_mandate_id,
                "type": ev.type.value,
                "status": ev.status.value,
                "amount_minor": ev.amount.amount_minor,
            }
            adopt_stage: Stage | None = None
            if (
                ev.type is PaymentEventType.PAID
                and purchase.status is PurchaseStatus.AUTHORIZED
                and ev.payment_mandate_id == purchase.payment_mandate_id
                and ev.amount == purchase.amount
            ):
                # Paid on the purchase's CURRENT mandate while control still shows it authorized
                # (e.g. the capture response was lost): adopt it, never ignore captured money.
                prow, purchase, adopt_stage = self._put_purchase(
                    prow, purchase, PurchaseStatus.PAYMENT_PENDING, payment_id=ev.payment_id
                )
            if ev.type in (
                PaymentEventType.PAID,
                PaymentEventType.DECLINED,
                PaymentEventType.EXPIRED,
            ):
                stale = (
                    ev.payment_mandate_id != purchase.payment_mandate_id
                    or ev.amount != purchase.amount
                    or purchase.status is not PurchaseStatus.PAYMENT_PENDING
                )
                orphan = ev.type is PaymentEventType.PAID and (
                    ev.payment_mandate_id != purchase.payment_mandate_id
                    or ev.amount != purchase.amount
                    or (purchase.payment_id is not None and ev.payment_id != purchase.payment_id)
                )
                if orphan:
                    # Money was captured on a payment this purchase does not stand behind.
                    ostages: list[Stage | None] = [merge(seen)]
                    current_pending = (
                        ev.payment_mandate_id == purchase.payment_mandate_id
                        and purchase.status is PurchaseStatus.PAYMENT_PENDING
                    )
                    if current_pending:
                        prow, purchase, st = self._put_purchase(
                            prow, purchase, PurchaseStatus.PAYMENT_FAILED
                        )
                        ostages += [
                            st,
                            self._void_mandates(purchase.purchase_id),
                            self._resume_intent_stage(
                                purchase.purchase_id, purchase.intent_mandate_id
                            ),
                        ]
                    await self.audit.append_many(
                        [
                            _ev(AuditEventType.PAYMENT_EVENT, {**base, "orphaned": True}),
                            _ev(
                                AuditEventType.OTHER,
                                {
                                    "event": "alert_captured_payment_orphaned",
                                    "severity": "alert",
                                    "purchase_id": purchase.purchase_id,
                                    "payment_id": ev.payment_id,
                                    "payment_mandate_id": ev.payment_mandate_id,
                                    "expected_payment_mandate_id": purchase.payment_mandate_id,
                                    "amount_minor": ev.amount.amount_minor,
                                    "expected_amount_minor": purchase.amount.amount_minor,
                                },
                            ),
                        ],
                        stage=chain(*ostages),
                    )
                    await self._refund_orphan(purchase, ev)
                    return {"status": "orphan_refunded"}
                if stale:
                    await self.audit.append_many(
                        [_ev(AuditEventType.PAYMENT_EVENT, {**base, "ignored": True})],
                        stage=merge(seen),
                    )
                    return {"status": "ignored"}
                if ev.type is PaymentEventType.PAID:
                    prow, purchase, st = self._put_purchase(
                        prow, purchase, PurchaseStatus.PAID, payment_id=ev.payment_id
                    )
                    await self.audit.append_many(
                        [_ev(AuditEventType.PAYMENT_EVENT, {**base, "adopted": bool(adopt_stage)})],
                        stage=chain(adopt_stage, st, merge(seen)),
                    )
                    await self._complete_checkout(prow.purchase_id)
                    return {"status": "processed"}
                prow, purchase, st = self._put_purchase(
                    prow, purchase, PurchaseStatus.PAYMENT_FAILED
                )
                await self.audit.append_many(
                    [_ev(AuditEventType.PAYMENT_EVENT, base)],
                    stage=chain(
                        st,
                        merge(seen),
                        self._void_mandates(purchase.purchase_id),
                        self._resume_intent_stage(purchase.purchase_id, purchase.intent_mandate_id),
                    ),
                )
                return {"status": "processed"}

            # Refund outcomes
            rrow = self.store.refund_row(ev.refund_id) if ev.refund_id else None
            if (rrow is not None and rrow.status.startswith("orphan")) or (
                purchase.payment_id is not None and ev.payment_id != purchase.payment_id
            ):
                st_orphan: list[Stage | None] = [merge(seen)]
                if rrow is not None:
                    ok = ev.type is not PaymentEventType.REFUND_FAILED
                    st_orphan.append(
                        merge(
                            rrow.model_copy(
                                update={"status": "orphan_approved" if ok else "orphan_failed"}
                            )
                        )
                    )
                await self.audit.append_many(
                    [
                        _ev(
                            AuditEventType.PAYMENT_EVENT,
                            {**base, "orphan_refund": True, "refund_id": ev.refund_id},
                        )
                    ],
                    stage=chain(*st_orphan),
                )
                return {"status": "processed"}
            stages: list[Stage | None] = [merge(seen)]
            if ev.type is PaymentEventType.REFUND_FAILED:
                if rrow is not None and rrow.status == "pending":
                    stages.append(merge(rrow.model_copy(update={"status": "failed"})))
                    if purchase.status is PurchaseStatus.REFUNDING:
                        restore = PurchaseStatus(prow.status_before_refund or "completed")
                        prow, purchase, st = self._put_purchase(prow, purchase, restore)
                        stages.append(st)
            else:
                if rrow is not None and rrow.status != "approved":
                    # Also after a local rollback (submission timed out but payments executed).
                    stages.append(merge(rrow.model_copy(update={"status": "approved"})))
                refunded = min(ev.refunded_total.amount_minor, purchase.amount.amount_minor)
                refunded = max(refunded, purchase.refunded.amount_minor)
                target = (
                    PurchaseStatus.REFUNDED
                    if refunded >= purchase.amount.amount_minor
                    else PurchaseStatus.PARTIALLY_REFUNDED
                )
                if purchase.status is PurchaseStatus.PARTIALLY_REFUNDED and target is (
                    PurchaseStatus.PARTIALLY_REFUNDED
                ):
                    target = purchase.status
                prow, purchase, st = self._put_purchase(
                    prow, purchase, target, refunded=money(refunded)
                )
                stages.append(st)
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.REFUND_EXECUTED
                        if ev.type is not PaymentEventType.REFUND_FAILED
                        else AuditEventType.PAYMENT_EVENT,
                        {
                            **base,
                            "refund_id": ev.refund_id,
                            "refunded_total_minor": ev.refunded_total.amount_minor,
                        },
                    )
                ],
                stage=chain(*stages),
            )
            return {"status": "processed"}

    async def _bound_payment(self, payment_id: str, purchase_id: str) -> Payment:
        """Fetch the payment so a RefundMandate carries its exact provider_order_id/purchase_id."""
        pay = await self.payments.get_payment(payment_id)
        if pay.payment_id != payment_id or pay.purchase_id != purchase_id:
            raise UpstreamError("payments returned a payment bound to another purchase")
        return pay

    async def _refund_orphan(self, purchase: Purchase, ev: Any) -> None:
        """Full refund of a captured payment that no live purchase stands behind."""
        if ev.amount.amount_minor <= 0:
            return
        try:
            pay = await self._bound_payment(ev.payment_id, purchase.purchase_id)
        except UpstreamError as exc:
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.OTHER,
                        {
                            "event": "orphan_refund_failed",
                            "severity": "alert",
                            "purchase_id": purchase.purchase_id,
                            "payment_id": ev.payment_id,
                            "error": str(exc),
                        },
                    )
                ]
            )
            return
        refund_id = _new_id("rf")
        issued = self.now().replace(microsecond=0)
        rm = sign_refund_mandate(
            RefundMandateContents(
                refund_id=refund_id,
                reverse_id=refund_id,
                payment_id=pay.payment_id,
                order_id=pay.provider_order_id,
                purchase_id=pay.purchase_id,
                amount=ev.amount,
                reason=RefundReason.MERCHANT_FAILURE,
                nonce=secrets.token_urlsafe(18),
                issued_at=issued,
                expires_at=issued + timedelta(seconds=self.settings.refund_mandate_ttl_s),
            ),
            self.key.private_key,
            self.key.key_id,
        )
        hit = RuleHit(
            rule_id="R-REF-ORPHAN",
            outcome=RuleOutcome.ALLOW,
            message_ka="დაუკავშირებელი გადახდა ავტომატურად ბრუნდება",
            evidence={"payment_id": ev.payment_id, "amount_minor": ev.amount.amount_minor},
        )
        decision = RefundDecision(
            refund_id=refund_id, outcome=RefundOutcome.APPROVED, reasons=[hit], amount=ev.amount
        )
        row = RefundRow(
            refund_id=refund_id,
            purchase_id=purchase.purchase_id,
            status="orphan_pending",
            amount_minor=ev.amount.amount_minor,
            mandate_doc=rm.model_dump_json(),
            decision_doc=decision.model_dump_json(),
        )
        payload = {
            "refund_id": refund_id,
            "purchase_id": purchase.purchase_id,
            "payment_id": ev.payment_id,
            "amount_minor": ev.amount.amount_minor,
            "reason": "orphan_payment",
            "rule_ids": ["R-REF-ORPHAN"],
        }
        await self.audit.append_many(
            [_ev(AuditEventType.REFUND_DECIDED, payload)], stage=merge(row)
        )
        try:
            refund = await self.payments.create_refund(rm)
            status = f"orphan_{refund.status.value}"
        except UpstreamError:
            status = "orphan_failed"
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.REFUND_EXECUTED
                    if status == "orphan_approved"
                    else AuditEventType.OTHER,
                    {**payload, "event": "orphan_refund_submitted", "status": status},
                )
            ],
            stage=merge(row.model_copy(update={"status": status})),
        )

    async def _complete_checkout(self, purchase_id: str) -> None:
        prow = self._purchase_row(purchase_id)
        purchase = self.store.purchase(prow)
        assert purchase.payment_id
        assert purchase.payment_mandate_id
        receipt = sign_receipt(
            PaymentReceiptContents(
                receipt_id=_new_id("rc"),
                payment_id=purchase.payment_id,
                payment_mandate_id=purchase.payment_mandate_id,
                checkout_id=purchase.checkout_id,
                cart_mandate_hash=cart_mandate_hash(purchase.cart_mandate),
                amount=purchase.amount,
                paid_at=self.now().replace(microsecond=0),
            ),
            self.key.private_key,
            self.key.key_id,
        )
        idem = f"complete-{purchase_id}"
        session: CheckoutSession | None = None
        failure = ""
        for attempt in range(3):
            try:
                session = await self.gateway.complete_checkout(
                    purchase.shop_id, purchase.checkout_id, receipt, idem
                )
                break
            except MerchantError as exc:
                failure = exc.code
                if exc.code not in RETRYABLE_MERCHANT_ERRORS or attempt == 2:
                    break
            except MerchantUnavailableError as exc:
                failure = f"unavailable: {exc}"
                try:
                    session = await self.gateway.get_checkout(
                        purchase.shop_id, purchase.checkout_id
                    )
                    if session.status is CheckoutStatus.COMPLETED:
                        break
                    session = None
                except (MerchantError, MerchantUnavailableError):
                    session = None

        if session is not None and session.status is CheckoutStatus.COMPLETED and session.order_id:
            now = self.now()
            prow, purchase, st = self._put_purchase(
                prow,
                purchase,
                PurchaseStatus.COMPLETED,
                order_id=session.order_id,
                completed_at=now.isoformat(),
            )
            pm_rows = [
                r.model_copy(update={"status": "settled"})
                for r in self.store.mandates_for(purchase_id)
                if r.payment_mandate_id == purchase.payment_mandate_id
            ]
            irow = self.store.intent_row(purchase.intent_mandate_id)
            intent_stage: Stage | None = None
            if irow is not None and irow.status == IntentStatus.FULFILLING.value:
                _, intent_stage = self._set_intent(irow, IntentStatus.FULFILLED)
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.CHECKOUT_COMPLETED,
                        {
                            "purchase_id": purchase_id,
                            "order_id": session.order_id,
                            "checkout_id": purchase.checkout_id,
                            "receipt_id": receipt.contents.receipt_id,
                            "intent_mandate_id": purchase.intent_mandate_id,
                        },
                    )
                ],
                stage=chain(st, merge(*pm_rows), intent_stage),
            )
            await self._notify_postpurchase(purchase, now)
            return

        # Merchant could not complete after payment: automatic full refund (E13).
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.CHECKOUT_CANCELED,
                    {
                        "purchase_id": purchase_id,
                        "checkout_id": purchase.checkout_id,
                        "reason": "merchant_failure",
                        "error": failure[:200],
                    },
                )
            ],
            stage=self._resume_intent_stage(purchase_id, purchase.intent_mandate_id),
        )
        if failure == "invalid_receipt":
            await self._cancel_checkout(purchase, "invalid_receipt")
        remaining = purchase.amount.amount_minor - purchase.refunded.amount_minor
        try:
            await self._issue_refund(
                prow,
                amount_minor=remaining,
                reason=RefundReason.MERCHANT_FAILURE,
                evidence_ref=f"checkout:{purchase.checkout_id}",
                idempotency_key=f"merchant-failure-{purchase_id}",
            )
        except UpstreamError as exc:
            log_event(logger, "automatic refund submission failed", purchase_id=purchase_id)
            del exc

    async def _notify_postpurchase(self, purchase: Purchase, completed_at: datetime) -> None:
        line = next(
            li for li in purchase.cart_mandate.contents.line_items if li.kind is LineKind.PRODUCT
        )
        assert purchase.order_id is not None
        assert line.sku is not None
        body = OrderWatchCreate(
            order_id=purchase.order_id,
            shop_id=purchase.shop_id,
            sku=line.sku,
            qty=line.quantity,
            paid_unit_price=line.unit_price,
            purchase_id=purchase.purchase_id,
        )
        try:
            await self.postpurchase.watch_order(body)
            ok = True
        except UpstreamError:
            ok = False
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.ORDER_WATCH_CREATED,
                    {"purchase_id": purchase.purchase_id, "order_id": purchase.order_id, "ok": ok},
                )
            ]
        )

    # ================================================================== refunds

    async def request_refund(self, req: RefundRequest) -> RefundDecision:
        """In-process entry for every refund reason. Over HTTP only ``damaged`` with damage
        evidence is accepted (api.py); ``merchant_failure`` refunds are control's own."""
        async with self._lock:
            ev = req.damage_evidence
            if ev is not None:
                # Damage refunds are idempotent PER CLAIM AND BASIS, whatever key the caller
                # sends: control derives the key, so new keys cannot drain a claim.
                req = req.model_copy(update={"idempotency_key": f"{ev.claim_id}:{ev.basis.value}"})
            if req.idempotency_key:
                existing = self.store.refund_by_idempotency(req.idempotency_key)
                if existing is not None:
                    return self._replayed_decision(existing)
            if ev is not None:
                # One refund per claim (any basis): a claim whose refund is pending/approved is
                # answered with that refund, even once the purchase is fully refunded.
                claim = self.store.damage_claim(ev.claim_id)
                live = self._live_refund(claim)
                if live is not None and claim is not None and claim.order_id == req.order_id:
                    return self._replayed_decision(live)
            if req.purchase_id:
                prow = self._purchase_row(req.purchase_id)
                if prow.order_id != req.order_id:
                    raise ConflictError("order_id does not belong to this purchase")
            else:
                found = self.store.purchase_by_order(req.order_id)
                if found is None:
                    raise NotFoundError(f"order {req.order_id} not found")
                prow = found
            purchase = self.store.purchase(prow)
            refundable = {PurchaseStatus.COMPLETED, PurchaseStatus.PARTIALLY_REFUNDED}
            if req.reason is RefundReason.MERCHANT_FAILURE:
                refundable |= {PurchaseStatus.PAID}
            if purchase.status not in refundable:
                raise ConflictError(f"purchase is {purchase.status.value}; not refundable now")
            if req.damage_evidence is not None:
                return await self._damage_refund(prow, purchase, req, req.damage_evidence)
            return await self._issue_refund(
                prow,
                amount_minor=req.amount.amount_minor,
                reason=req.reason,
                evidence_ref=req.evidence_ref,
                idempotency_key=req.idempotency_key,
            )

    def _replayed_decision(self, row: RefundRow) -> RefundDecision:
        """Same idempotency key -> same decision, with the refund's CURRENT execution status
        (so postpurchase can poll a pending reverse until it is confirmed)."""
        d = RefundDecision.model_validate_json(row.decision_doc)
        if d.outcome is RefundOutcome.APPROVED and row.status in (
            "pending",
            "approved",
            "declined",
            "failed",
        ):
            d = d.model_copy(update={"refund_status": row.status})
        return d

    # ------------------------------------------------------ damage claims (D11)

    async def _purchase_facts(self, purchase: Purchase) -> ClaimPurchaseFacts:
        """Mandate ids + hashes and the payment status for a dispute packet. No card data."""
        pm_hash: str | None = None
        for r in self.store.mandates_for(purchase.purchase_id):
            if r.payment_mandate_id == purchase.payment_mandate_id:
                pm_hash = sha256_hex(PaymentMandate.model_validate_json(r.doc))
        pay_status: str | None = None
        provider: str | None = None
        if purchase.payment_id:
            try:
                pay = await self.payments.get_payment(purchase.payment_id)
                pay_status, provider = pay.status.value, pay.provider.value
            except (UpstreamError, ValueError):
                pay_status = None
        return ClaimPurchaseFacts(
            purchase_id=purchase.purchase_id,
            shop_id=purchase.shop_id,
            intent_mandate_id=purchase.intent_mandate_id,
            cart_mandate_id=purchase.cart_mandate.contents.id,
            cart_mandate_hash=cart_mandate_hash(purchase.cart_mandate),
            payment_mandate_id=purchase.payment_mandate_id,
            payment_mandate_hash=pm_hash,
            purchase_status=purchase.status.value,
            payment_status=pay_status,
            payment_provider=provider,
            captured=purchase.amount,
            refunded=purchase.refunded,
        )

    def _store_decision_hit(
        self, purchase: Purchase, ev: DamageRefundEvidence, amount_minor: int
    ) -> tuple[bool, RuleHit]:
        """R-REF-STORE: a store-accepted refund needs the shop's signed acceptance of THIS claim
        (pinned key) and a claim control itself routed to the store before."""
        why = ""
        d = ev.store_decision
        merchant = self.registry.get(purchase.shop_id)
        routed = self.store.damage_claim(ev.claim_id)
        if d is None:
            why = "missing_store_decision"
        elif merchant is None or d.key_id != merchant.pinned_key.kid:
            why = "unknown_store_key"
        elif not verify_store_decision(d, merchant.pinned_key.x):
            why = "bad_store_signature"
        elif d.contents.decision is not StoreDecisionKind.ACCEPTED:
            why = "store_did_not_accept"
        elif (
            d.contents.claim_id != ev.claim_id
            or d.contents.order_id != purchase.order_id
            or d.contents.merchant_id != purchase.shop_id
        ):
            why = "decision_for_another_claim"
        elif d.contents.claimed_amount.amount_minor != amount_minor:
            why = "amount_differs_from_store_decision"
        elif (
            routed is None
            or routed.routing != "route_to_store"
            or routed.order_id != purchase.order_id
        ):
            why = "claim_not_routed_to_store"
        if why:
            return False, _hit_deny(
                "R-REF-STORE",
                "მაღაზიის ხელმოწერილი თანხმობა ვერ დადასტურდა",
                reason=why,
                claim_id=ev.claim_id,
            )
        assert d is not None
        return True, RuleHit(
            rule_id="R-REF-STORE",
            outcome=RuleOutcome.ALLOW,
            message_ka="მაღაზიამ დაზიანება დაადასტურა (ხელმოწერილი გადაწყვეტილება)",
            evidence={
                "claim_id": ev.claim_id,
                "store_claim_id": d.contents.store_claim_id,
                "key_id": d.key_id,
            },
        )

    def _live_refund(self, claim: DamageClaimRow | None) -> RefundRow | None:
        """The claim's refund if it is pending or approved (a failed reverse frees the claim)."""
        if claim is None or claim.refund_id is None:
            return None
        r = self.store.refund_row(claim.refund_id)
        return r if r is not None and r.status in ("pending", "approved") else None

    async def _damage_refund(
        self,
        prow: PurchaseRow,
        purchase: Purchase,
        req: RefundRequest,
        ev: DamageRefundEvidence,
    ) -> RefundDecision:
        """``damage_claims`` is the single source of truth per claim_id: one refund per claim
        (any basis), routing frozen once a refund exists, a store decision redeemed once."""
        facts = await self._purchase_facts(purchase)
        amount_minor = req.amount.amount_minor
        order_id = purchase.order_id or req.order_id
        evidence = {
            "claim_id": ev.claim_id,
            "basis": ev.basis.value,
            "photo_sha256": ev.photo_sha256,
            "assessment_status": ev.assessment.status.value,
            "matches_order": ev.assessment.matches_order,
            "match_confidence": ev.assessment.match_confidence,
            "damage_visible": ev.assessment.damage_visible,
            "damage_type": ev.assessment.damage_type.value,
            "damage_confidence": ev.assessment.damage_confidence,
            "firewall_clean": ev.screening.clean,
        }
        claim = self.store.damage_claim(ev.claim_id)
        uncached = req.model_copy(update={"idempotency_key": None})
        if claim is not None and claim.order_id != order_id:
            hit = _hit_deny("R-REF-CLAIM", "განაცხადი სხვა შეკვეთას ეკუთვნის", claim_id=ev.claim_id)
            return await self._record_damage_outcome(
                prow, purchase, uncached, RefundOutcome.DENIED, [hit], facts, evidence
            )
        live = self._live_refund(claim)
        if live is not None:  # one refund per claim: answer with it, never a second one
            return self._replayed_decision(live)
        remaining = (
            purchase.amount.amount_minor
            - purchase.refunded.amount_minor
            - self.store.pending_refund_minor(purchase.purchase_id)
        )
        if amount_minor <= 0 or amount_minor > remaining:  # R-REF-1 first, not cached
            hit = _hit_deny(
                "R-REF-1",
                "დასაბრუნებელი თანხა გადახდილს აჭარბებს",
                amount_minor=amount_minor,
                remaining_minor=remaining,
                captured_minor=purchase.amount.amount_minor,
            )
            return await self._record_damage_outcome(
                prow, purchase, uncached, RefundOutcome.DENIED, [hit], facts, evidence
            )
        refund_id = _new_id("rf")
        if ev.basis is RefundBasis.STORE_ACCEPTED:
            ok, hit = self._store_decision_hit(purchase, ev, amount_minor)
            if not ok:  # not cached: a valid signed decision may still arrive
                return await self._record_damage_outcome(
                    prow, purchase, uncached, RefundOutcome.DENIED, [hit], facts, evidence
                )
            assert claim is not None
            assert ev.store_decision is not None
            redeemed = claim.model_copy(
                update={
                    "refund_id": refund_id,
                    "store_decision_sig": ev.store_decision.merchant_signature,
                }
            )
            return await self._issue_refund(
                prow,
                amount_minor=amount_minor,
                reason=req.reason,
                evidence_ref=req.evidence_ref,
                idempotency_key=req.idempotency_key,
                pre_hits=[hit],
                facts=facts,
                extra=evidence,
                claim_stage=merge(redeemed),
                refund_id=refund_id,
            )
        if claim is not None and claim.routing == "route_to_store":
            # Routing never flips back to automatic once the store has the claim.
            hit = _hit_deny(
                "R-REF-AUTO-FIRST",
                "განაცხადი უკვე მაღაზიას გადაეცა",
                condition="first_claim",
                claim_id=ev.claim_id,
            )
            return await self._record_damage_outcome(
                prow, purchase, req, RefundOutcome.ROUTE_TO_STORE, [hit], facts, evidence
            )
        prior = self.store.damage_claims_for_order(order_id)
        res = evaluate_damage_auto(
            DamageAutoContext(
                now=self.now(),
                amount_minor=amount_minor,
                assessment=ev.assessment,
                screening=ev.screening,
                delivered_at=ev.delivered_at,
                first_claim=all(r.claim_id == ev.claim_id for r in prior),
                cap_minor=self.settings.auto_refund_cap_minor,
                min_match_pct=self.settings.auto_refund_min_match_pct,
                min_damage_pct=self.settings.auto_refund_min_damage_pct,
                window_days=self.settings.auto_refund_window_days,
                leeway_s=self.settings.clock_leeway_s,
            )
        )
        routing = "auto_refund" if res.auto_refund else "route_to_store"
        base = claim or DamageClaimRow(
            claim_id=ev.claim_id,
            order_id=order_id,
            purchase_id=purchase.purchase_id,
            photo_sha256=ev.photo_sha256,
            routing=routing,
            created_at=self.now().isoformat(),
        )
        if not res.auto_refund:
            return await self._record_damage_outcome(
                prow,
                purchase,
                req,
                RefundOutcome.ROUTE_TO_STORE,
                list(res.hits),
                facts,
                evidence,
                stage=merge(base.model_copy(update={"routing": routing})),
            )
        return await self._issue_refund(
            prow,
            amount_minor=amount_minor,
            reason=req.reason,
            evidence_ref=req.evidence_ref,
            idempotency_key=req.idempotency_key,
            pre_hits=list(res.hits),
            facts=facts,
            extra=evidence,
            claim_stage=merge(base.model_copy(update={"routing": routing, "refund_id": refund_id})),
            refund_id=refund_id,
        )

    async def _record_damage_outcome(
        self,
        prow: PurchaseRow,
        purchase: Purchase,
        req: RefundRequest,
        outcome: RefundOutcome,
        hits: list[RuleHit],
        facts: ClaimPurchaseFacts,
        evidence: dict[str, Any],
        stage: Stage | None = None,
    ) -> RefundDecision:
        """No money moves: route to the store (or deny a bad store acceptance), audited."""
        refund_id = _new_id("rf")
        decided = {
            "refund_id": refund_id,
            "purchase_id": purchase.purchase_id,
            "order_id": purchase.order_id,
            "reason": req.reason.value,
            "amount_minor": req.amount.amount_minor,
            "evidence_ref": req.evidence_ref,
            "outcome": outcome.value,
            "rule_ids": [h.rule_id for h in hits],
            "hits": _hits_json(hits),
            **evidence,
        }
        decision = RefundDecision(
            refund_id=None, outcome=outcome, reasons=hits, purchase_facts=facts
        )
        row = RefundRow(
            refund_id=refund_id,
            purchase_id=purchase.purchase_id,
            idempotency_key=req.idempotency_key,
            status="routed" if outcome is RefundOutcome.ROUTE_TO_STORE else "denied",
            amount_minor=req.amount.amount_minor,
            mandate_doc="{}",
            decision_doc=decision.model_dump_json(),
        )
        written = await self.audit.append_many(
            [_ev(AuditEventType.REFUND_DECIDED, decided)],
            stage=chain(stage, merge(row)),
        )
        decision = decision.model_copy(update={"audit_refs": _refs(written)})
        self.store.update_refund_decision(refund_id, decision.model_dump_json())
        return decision

    async def _issue_refund(
        self,
        prow: PurchaseRow,
        *,
        amount_minor: int,
        reason: RefundReason,
        evidence_ref: str | None,
        idempotency_key: str | None,
        pre_hits: list[RuleHit] | None = None,
        facts: ClaimPurchaseFacts | None = None,
        extra: dict[str, Any] | None = None,
        claim_stage: Stage | None = None,
        refund_id: str | None = None,
    ) -> RefundDecision:
        pre = list(pre_hits or [])
        purchase = self.store.purchase(prow)
        line = next(
            li for li in purchase.cart_mandate.contents.line_items if li.kind is LineKind.PRODUCT
        )
        now = self.now()
        rctx = RefundContext(
            now=now,
            reason=reason,
            amount_minor=amount_minor,
            captured_minor=purchase.amount.amount_minor,
            already_refunded_minor=purchase.refunded.amount_minor
            + self.store.pending_refund_minor(purchase.purchase_id),
            paid_unit_price_minor=line.unit_price.amount_minor,
            quantity=line.quantity,
            completed_at=datetime.fromisoformat(prow.completed_at) if prow.completed_at else None,
        )
        res = evaluate_refund(rctx)
        refund_id = refund_id or _new_id("rf")
        decided = {
            "refund_id": refund_id,
            "purchase_id": purchase.purchase_id,
            "order_id": purchase.order_id,
            "reason": reason.value,
            "amount_minor": amount_minor,
            "evidence_ref": evidence_ref,
            "outcome": "approved" if res.approved else "denied",
            "rule_ids": [h.rule_id for h in [*pre, *res.hits]],
            "hits": _hits_json([*pre, *res.hits]),
            **(extra or {}),
        }
        if not res.approved:
            decision = RefundDecision(
                refund_id=None,
                outcome=RefundOutcome.DENIED,
                reasons=[*pre, *res.hits],
                purchase_facts=facts,
            )
            row = RefundRow(
                refund_id=refund_id,
                purchase_id=purchase.purchase_id,
                idempotency_key=idempotency_key,
                status="denied",
                amount_minor=amount_minor,
                mandate_doc="{}",
                decision_doc=decision.model_dump_json(),
            )
            written = await self.audit.append_many(
                [_ev(AuditEventType.REFUND_DECIDED, decided)], stage=chain(claim_stage, merge(row))
            )
            if facts is not None:
                decision = decision.model_copy(update={"audit_refs": _refs(written)})
                self.store.update_refund_decision(refund_id, decision.model_dump_json())
            return decision

        assert purchase.payment_id is not None
        # Payments binds a RefundMandate to the payment's own provider_order_id + purchase_id.
        pay = await self._bound_payment(purchase.payment_id, purchase.purchase_id)
        issued = now.replace(microsecond=0)
        rm = sign_refund_mandate(
            RefundMandateContents(
                refund_id=refund_id,
                reverse_id=refund_id,
                payment_id=pay.payment_id,
                order_id=pay.provider_order_id,
                purchase_id=pay.purchase_id,
                amount=money(amount_minor),
                reason=reason,
                nonce=secrets.token_urlsafe(18),
                issued_at=issued,
                expires_at=issued + timedelta(seconds=self.settings.refund_mandate_ttl_s),
            ),
            self.key.private_key,
            self.key.key_id,
        )
        decision = RefundDecision(
            refund_id=refund_id,
            outcome=RefundOutcome.APPROVED,
            reasons=[*pre, *res.hits],
            amount=money(amount_minor),
            refund_status="pending",
            purchase_facts=facts,
        )
        row = RefundRow(
            refund_id=refund_id,
            purchase_id=purchase.purchase_id,
            idempotency_key=idempotency_key,
            status="pending",
            amount_minor=amount_minor,
            mandate_doc=rm.model_dump_json(),
            decision_doc=decision.model_dump_json(),
        )
        before = (
            prow.status_before_refund
            if purchase.status is PurchaseStatus.REFUNDING
            else purchase.status.value
        )
        prow, purchase, st = self._put_purchase(
            prow, purchase, PurchaseStatus.REFUNDING, status_before_refund=before
        )
        written = await self.audit.append_many(
            [
                _ev(AuditEventType.REFUND_REQUESTED, {**decided, "outcome": None}),
                _ev(AuditEventType.REFUND_DECIDED, decided),
            ],
            stage=chain(claim_stage, st, merge(row)),
        )
        decision = decision.model_copy(update={"audit_refs": _refs(written)})
        self.store.update_refund_decision(refund_id, decision.model_dump_json())
        try:
            refund = await self.payments.create_refund(rm)
        except UpstreamRejectedError:
            await self._refund_failed(row, "payments_rejected")
            raise
        except UpstreamError:
            # Outcome unknown (timeout / 5xx): the provider may have executed it. Keep the refund
            # pending, so it still counts against the captured amount (R-REF-1), and let the
            # signed payment event settle it. Rolling back here let parallel refunds over-approve.
            await self.audit.append_many(
                [
                    _ev(
                        AuditEventType.OTHER,
                        {
                            "event": "refund_outcome_unknown",
                            "refund_id": refund_id,
                            "purchase_id": purchase.purchase_id,
                        },
                    )
                ]
            )
            raise
        if refund.status is RefundStatus.APPROVED:
            prow = self._purchase_row(purchase.purchase_id)
            purchase = self.store.purchase(prow)
            if (
                row.refund_id
                and (r := self.store.refund_row(row.refund_id))
                and r.status == "pending"
            ):
                refunded = purchase.refunded.amount_minor + amount_minor
                target = (
                    PurchaseStatus.REFUNDED
                    if refunded >= purchase.amount.amount_minor
                    else PurchaseStatus.PARTIALLY_REFUNDED
                )
                prow, purchase, st = self._put_purchase(
                    prow, purchase, target, refunded=money(refunded)
                )
                await self.audit.append_many(
                    [
                        _ev(
                            AuditEventType.REFUND_EXECUTED,
                            {
                                "refund_id": refund_id,
                                "purchase_id": purchase.purchase_id,
                                "amount_minor": amount_minor,
                                "refunded_total_minor": refunded,
                            },
                        )
                    ],
                    stage=chain(st, merge(r.model_copy(update={"status": "approved"}))),
                )
        elif refund.status in (RefundStatus.DECLINED, RefundStatus.FAILED):
            await self._refund_failed(row, refund.status.value)
        return decision.model_copy(update={"refund_status": refund.status.value})

    async def _refund_failed(self, row: RefundRow, why: str) -> None:
        prow = self._purchase_row(row.purchase_id)
        purchase = self.store.purchase(prow)
        stages: list[Stage | None] = [
            merge(row.model_copy(update={"status": "failed", "idempotency_key": None}))
        ]
        if purchase.status is PurchaseStatus.REFUNDING:
            restore = PurchaseStatus(prow.status_before_refund or "completed")
            prow, purchase, st = self._put_purchase(prow, purchase, restore)
            stages.append(st)
        await self.audit.append_many(
            [
                _ev(
                    AuditEventType.OTHER,
                    {
                        "event": "refund_failed",
                        "refund_id": row.refund_id,
                        "purchase_id": row.purchase_id,
                        "error": why,
                    },
                )
            ],
            stage=chain(*stages),
        )
