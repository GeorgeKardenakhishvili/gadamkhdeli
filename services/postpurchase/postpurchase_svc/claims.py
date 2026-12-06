"""Damage claims (D11): vision triage -> firewall -> control decides -> store reviews.

Postpurchase never decides money. It gathers evidence (an ADVISORY, untrusted vision
assessment plus firewall verdicts on all claim text) and asks control, whose deterministic
R-REF-AUTO rule either refunds a small, clear, first claim automatically or routes it to the
store with the failed conditions. Routed claims carry a DisputePacket to the shop over MCP;
the shop's staff accept (control verifies the shop-signed decision and refunds, R-REF-STORE)
or dispute (human review, no money moves). The store's status is polled (D3).

Every transition is checked against ``TRANSITIONS``; every step is audited.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlmodel import Session, col, select

from contracts.ap2 import RefundReason
from contracts.audit import AuditEventType
from contracts.common import Money
from contracts.firewall import RuleHit
from contracts.policy import (
    DamageRefundEvidence,
    RefundBasis,
    RefundDecision,
    RefundOutcome,
    RefundRequest,
)
from contracts.postpurchase import (
    AuditRef,
    Claim,
    ClaimAssessment,
    ClaimEvidence,
    ClaimKind,
    ClaimProduct,
    ClaimPurchaseFacts,
    ClaimResolve,
    ClaimResolveAction,
    ClaimScreening,
    ClaimStatus,
    DisputePacket,
    SignedStoreDecision,
    StoreClaimState,
    StoreDecisionKind,
)
from contracts.ucp import FulfillmentEvent, FulfillmentStatus
from postpurchase_svc.audit import AuditClient
from postpurchase_svc.clients import ControlClient, ControlError, FirewallClient
from postpurchase_svc.gateway import GatewayError, ShopGateway
from postpurchase_svc.models import ClaimRow, Watch, utc
from postpurchase_svc.packet import build_packet, claim_product, delivered_at
from postpurchase_svc.platform import ConflictError, NotFoundError, ServiceError
from postpurchase_svc.settings import Settings
from postpurchase_svc.vision import VisionProvider

log = logging.getLogger("postpurchase.claims")

S = ClaimStatus
TRANSITIONS: dict[ClaimStatus, frozenset[ClaimStatus]] = {
    S.RECEIVED: frozenset({S.ASSESSING, S.NEEDS_REVIEW}),
    S.ASSESSING: frozenset({S.AUTO_REFUNDED, S.REFUNDING, S.AWAITING_STORE, S.NEEDS_REVIEW}),
    S.AWAITING_STORE: frozenset({S.STORE_ACCEPTED, S.DISPUTED}),
    S.STORE_ACCEPTED: frozenset({S.REFUNDED, S.REFUNDING, S.NEEDS_REVIEW}),
    S.REFUNDING: frozenset({S.REFUNDED, S.AUTO_REFUNDED, S.NEEDS_REVIEW}),
    S.NEEDS_REVIEW: frozenset(
        {S.ASSESSING, S.AWAITING_STORE, S.STORE_ACCEPTED, S.NEEDS_REVIEW, S.CLOSED}
    ),
    S.AUTO_REFUNDED: frozenset(),
    S.REFUNDED: frozenset(),
    # Operator resolution (POST /internal/claims/{id}/resolve): close, or reopen for review.
    S.DISPUTED: frozenset({S.NEEDS_REVIEW, S.CLOSED}),
    S.CLOSED: frozenset({S.NEEDS_REVIEW}),
}
TERMINAL = frozenset(s for s, nxt in TRANSITIONS.items() if not nxt)
# A new claim on the same order is refused while one is open or the order was refunded.
# After a store dispute (or an operator close) the customer may file again (control's
# first-claim rule then keeps any later claim away from the automatic path).
BLOCKS_NEW_CLAIM = frozenset(set(ClaimStatus) - {S.DISPUTED, S.CLOSED})
# Claims claims_tick looks at.
_POLLED = [S.AWAITING_STORE.value, S.STORE_ACCEPTED.value, S.REFUNDING.value]
# In-flight states a crashed worker could leave behind; claims_tick re-routes them when stale.
_IN_FLIGHT = [S.RECEIVED.value, S.ASSESSING.value]


class InvalidTransitionError(ServiceError):
    status = 409
    type_ = "https://gadamkhdeli.ge/problems/conflict"
    title = "Invalid claim transition"


def check_transition(src: ClaimStatus, dst: ClaimStatus) -> None:
    if dst not in TRANSITIONS[src]:
        raise InvalidTransitionError(f"claim cannot move {src.value} -> {dst.value}")


def sniff_image(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


class ClaimFlow:
    def __init__(
        self,
        settings: Settings,
        session_factory: Callable[[], Session],
        gateway: ShopGateway,
        firewall: FirewallClient,
        control: ControlClient,
        vision: VisionProvider,
        audit: AuditClient,
        clock: Callable[[], datetime],
        refresh_delivery: Callable[[str], Awaitable[None]],
    ) -> None:
        self.settings = settings
        self.session = session_factory
        self.gateway = gateway
        self.firewall = firewall
        self.control = control
        self.vision = vision
        self.audit = audit
        self.clock = clock
        self.refresh_delivery = refresh_delivery
        self._locks: dict[str, asyncio.Lock] = {}
        self._poll_failing: set[str] = set()  # claims whose last store poll failed (audit once)

    # ------------------------------------------------------------------ views

    @staticmethod
    def model(c: ClaimRow) -> Claim:
        return Claim(
            claim_id=c.claim_id,
            order_id=c.order_id,
            kind=ClaimKind(c.kind),
            status=ClaimStatus(c.status),
            refund_request_id=c.refund_request_id,
            store_claim_id=c.store_claim_id,
            assessment=(
                ClaimAssessment.model_validate_json(c.assessment_json)
                if c.assessment_json
                else None
            ),
            screening=(
                ClaimScreening.model_validate_json(c.screening_json) if c.screening_json else None
            ),
            routing_reasons=_hits(c.routing_json),
            store_reason_ka=c.store_reason_ka,
            review_reason=c.review_reason,
            created_at=utc(c.created_at),
            updated_at=utc(c.updated_at) if c.updated_at else None,
        )

    def _row(self, claim_id: str) -> ClaimRow:
        with self.session() as s:
            c = s.get(ClaimRow, claim_id)
            if c is None:
                raise NotFoundError(f"unknown claim {claim_id}")
            return c.model_copy()

    def get(self, claim_id: str) -> Claim:
        return self.model(self._row(claim_id))

    def list(self, order_id: str | None = None) -> list[Claim]:
        with self.session() as s:
            stmt = select(ClaimRow)
            if order_id:
                stmt = stmt.where(ClaimRow.order_id == order_id)
            rows = list(s.exec(stmt).all())
        return [self.model(c) for c in sorted(rows, key=lambda r: r.created_at, reverse=True)]

    def packet(self, claim_id: str) -> DisputePacket:
        c = self._row(claim_id)
        if not c.packet_json:
            raise NotFoundError(f"claim {claim_id} has no dispute packet (not routed to the store)")
        return DisputePacket.model_validate_json(c.packet_json)

    # ------------------------------------------------------------- persistence

    def _save(self, claim_id: str, **fields: Any) -> ClaimRow:
        with self.session() as s:
            c = s.get(ClaimRow, claim_id)
            assert c is not None
            for k, v in fields.items():
                setattr(c, k, v)
            c.updated_at = self.clock()
            s.add(c)
            s.commit()
            s.refresh(c)
            return c.model_copy()

    async def _move(
        self, claim_id: str, dst: ClaimStatus, *, reason: str = "", **fields: Any
    ) -> ClaimRow:
        """Checked transition + a ``claim_status`` audit event for every move."""
        c = self._row(claim_id)
        src = ClaimStatus(c.status)
        check_transition(src, dst)
        row = self._save(claim_id, status=dst.value, **fields)
        payload: dict[str, Any] = {
            "event": "claim_status",
            "order_id": c.order_id,
            "from": src.value,
            "to": dst.value,
        }
        if reason:
            payload["reason"] = reason[:200]
        if fields.get("retry_stage"):
            payload["retry_stage"] = fields["retry_stage"]
        await self._emit(claim_id, AuditEventType.OTHER, payload)
        return row

    async def _needs_review(self, claim_id: str, reason: str, retry_stage: str) -> ClaimRow:
        c = self._row(claim_id)
        return await self._move(
            claim_id,
            S.NEEDS_REVIEW,
            reason=reason,
            review_reason=reason[:200],
            retry_stage=retry_stage,
            attempts=c.attempts + 1,
        )

    async def _emit(self, claim_id: str, type_: AuditEventType, payload: dict[str, Any]) -> bool:
        ok, ref = await self.audit.emit_ref(type_, {"claim_id": claim_id, **payload})
        if ref is not None:
            c = self._row(claim_id)
            refs = json.loads(c.audit_refs_json or "[]")
            refs.append(ref.model_dump(mode="json"))
            self._save(claim_id, audit_refs_json=json.dumps(refs))
        return ok

    def _lock(self, claim_id: str) -> asyncio.Lock:
        return self._locks.setdefault(claim_id, asyncio.Lock())

    # ------------------------------------------------------------------ filing

    async def file(self, order_id: str, kind: ClaimKind, note_ka: str, photo: bytes) -> Claim:
        """Store the claim and audit ``claim_filed``; the caller schedules ``process`` (the
        HTTP edge answers 202 with the received claim and the UI polls)."""
        if not photo or len(photo) > self.settings.max_photo_bytes:
            raise ServiceError("photo is empty or too large", status=413)
        if sniff_image(photo) is None:  # the declared content type is never trusted
            raise ServiceError("photo must be a PNG, JPEG or WEBP image", status=415)
        with self.session() as s:
            if s.get(Watch, order_id) is None:
                raise NotFoundError(f"unknown order {order_id}")
        try:  # best effort: the courier may have delivered since the last poll
            await self.refresh_delivery(order_id)
        except Exception:
            log.warning("delivery refresh failed order=%s", order_id)
        with self.session() as s:
            w = s.get(Watch, order_id)
            assert w is not None
            if w.status != FulfillmentStatus.DELIVERED.value:
                raise ConflictError(
                    f"order {order_id} is {w.status}; a damage claim needs a delivered order"
                )
            blocking = s.exec(
                select(ClaimRow).where(
                    ClaimRow.order_id == order_id,
                    col(ClaimRow.status).in_([x.value for x in BLOCKS_NEW_CLAIM]),
                )
            ).first()
            if blocking is not None:
                raise ConflictError(f"order {order_id} already has a claim ({blocking.status})")
            claim_id = f"clm-{uuid.uuid4().hex[:12]}"
            # The evidence path never derives from the client filename.
            evidence_dir = Path(self.settings.data_dir) / "evidence"
            evidence_dir.mkdir(parents=True, exist_ok=True)
            path = evidence_dir / f"{claim_id}.bin"
            path.write_bytes(photo)
            now = self.clock()
            s.add(
                ClaimRow(
                    claim_id=claim_id,
                    order_id=order_id,
                    kind=kind.value,
                    status=S.RECEIVED.value,
                    note_ka=note_ka[:2000],
                    photo_path=str(path),
                    photo_sha256=hashlib.sha256(photo).hexdigest(),
                    created_at=now,
                    updated_at=now,
                )
            )
            s.commit()
        async with self._lock(claim_id):
            if not await self._audit_filed(claim_id):
                # Not on the audit chain yet: nothing is assessed or sent; claims_tick retries.
                await self._needs_review(claim_id, "audit_unavailable", "filed")
        return self.get(claim_id)

    async def process(self, claim_id: str) -> None:
        """Background step after filing: assess, ask control, refund or forward. A crash here
        leaves the claim received/assessing; claims_tick re-routes it once stale."""
        try:
            async with self._lock(claim_id):
                c = self._row(claim_id)
                if c.status == S.RECEIVED.value and c.filed_audited:
                    await self._assess_and_route(claim_id)
        except Exception:
            log.exception("claim processing crashed claim=%s", claim_id)

    async def _audit_filed(self, claim_id: str) -> bool:
        c = self._row(claim_id)
        size = len(await asyncio.to_thread(Path(c.photo_path).read_bytes))
        ok = await self._emit(
            claim_id,
            AuditEventType.CLAIM_FILED,
            {
                "order_id": c.order_id,
                "kind": c.kind,
                "photo_sha256": c.photo_sha256,
                "photo_bytes": size,
            },
        )
        if ok:
            self._save(claim_id, filed_audited=True)
        return ok

    # ------------------------------------------------------------------- ticks

    async def tick(self) -> None:
        """Poll the store for decisions, confirm pending refunds, retry failed steps."""
        await self._recover_stuck()
        with self.session() as s:
            rows = list(
                s.exec(
                    select(ClaimRow).where(
                        col(ClaimRow.status).in_([*_POLLED, S.NEEDS_REVIEW.value])
                    )
                ).all()
            )
        for c in rows:
            if c.status == S.NEEDS_REVIEW.value and (
                not c.retry_stage or c.attempts >= self.settings.claim_max_attempts
            ):
                continue
            try:
                await self.advance(c.claim_id)
            except Exception:  # one bad claim must not stop the others
                log.exception("claim tick failed claim=%s", c.claim_id)

    async def _recover_stuck(self) -> None:
        """received/assessing longer than the vision + control timeouts (plus a margin) means
        the worker died mid-step: move to needs_review with a retry stage (audited); the
        same tick then retries it."""
        cutoff = self.clock().timestamp() - self.settings.claim_stuck_after_s
        with self.session() as s:
            rows = list(s.exec(select(ClaimRow).where(col(ClaimRow.status).in_(_IN_FLIGHT))).all())
        for c in rows:
            seen = utc(c.updated_at or c.created_at).timestamp()
            if seen > cutoff or self._lock(c.claim_id).locked():
                continue
            async with self._lock(c.claim_id):
                cur = self._row(c.claim_id)
                if cur.status not in _IN_FLIGHT:
                    continue
                stage = "route" if cur.filed_audited else "filed"
                await self._needs_review(c.claim_id, f"stuck_in_{cur.status}", stage)

    async def resolve(self, claim_id: str, body: ClaimResolve) -> Claim:
        """Operator resolution of needs_review / disputed / closed claims (audited)."""
        async with self._lock(claim_id):
            c = self._row(claim_id)
            st = ClaimStatus(c.status)
            note = body.note.strip()
            if body.action is ClaimResolveAction.CLOSE:
                if st not in (S.NEEDS_REVIEW, S.DISPUTED):
                    raise InvalidTransitionError(f"cannot close a {st.value} claim")
                await self._move(
                    claim_id,
                    S.CLOSED,
                    reason="operator_closed",
                    retry_stage="",
                    review_reason=("closed: " + note)[:200] if note else "closed",
                )
            else:
                if st not in (S.NEEDS_REVIEW, S.DISPUTED, S.CLOSED):
                    raise InvalidTransitionError(f"cannot reopen a {st.value} claim")
                stage = body.retry_stage or ""
                if stage and st is not S.NEEDS_REVIEW:
                    raise InvalidTransitionError("retry_stage applies to needs_review claims only")
                needs = {
                    "refund": _store_accepted(c),
                    "forward": bool(c.packet_json),
                    "route": c.filed_audited,
                }
                if stage and not needs.get(stage, True):
                    raise InvalidTransitionError(f"claim has nothing to retry at {stage}")
                if st is not S.NEEDS_REVIEW:
                    self._ensure_no_open_claim(c.order_id, claim_id)
                await self._move(
                    claim_id,
                    S.NEEDS_REVIEW,
                    reason="operator_reopened",
                    retry_stage=stage,
                    attempts=0,
                    review_reason=("reopened: " + note)[:200] if note else "reopened",
                )
            await self._emit(
                claim_id,
                AuditEventType.OTHER,
                {
                    "event": "claim_resolved",
                    "order_id": c.order_id,
                    "action": body.action.value,
                    "from": st.value,
                    "retry_stage": body.retry_stage or "",
                    "note": note[:200],
                },
            )
        return self.get(claim_id)

    def _ensure_no_open_claim(self, order_id: str, claim_id: str) -> None:
        with self.session() as s:
            other = s.exec(
                select(ClaimRow).where(
                    ClaimRow.order_id == order_id,
                    ClaimRow.claim_id != claim_id,
                    col(ClaimRow.status).in_([x.value for x in BLOCKS_NEW_CLAIM]),
                )
            ).first()
        if other is not None:
            raise ConflictError(f"order {order_id} already has an open claim ({other.status})")

    async def advance(self, claim_id: str) -> Claim:
        async with self._lock(claim_id):
            c = self._row(claim_id)
            st = ClaimStatus(c.status)
            if st is S.AWAITING_STORE:
                await self._poll_store(claim_id)
            elif st is S.STORE_ACCEPTED:
                await self._store_refund(claim_id)
            elif st is S.REFUNDING:
                await self._confirm_refund(claim_id)
            elif st is S.NEEDS_REVIEW and c.retry_stage:
                await self._retry(claim_id, c.retry_stage)
        return self.get(claim_id)

    async def _retry(self, claim_id: str, stage: str) -> None:
        if stage == "filed":
            if not await self._audit_filed(claim_id):
                await self._needs_review(claim_id, "audit_unavailable", "filed")
                return
            await self._assess_and_route(claim_id)
        elif stage == "route":
            await self._assess_and_route(claim_id)
        elif stage == "forward":
            await self._forward(claim_id)
        elif stage == "refund":
            await self._move(
                claim_id,
                S.STORE_ACCEPTED,
                reason="retry_refund",
                retry_stage="",
                review_reason=None,
            )
            await self._store_refund(claim_id)

    # ---------------------------------------------------------- assess + route

    def _watch(self, order_id: str) -> Watch:
        with self.session() as s:
            w = s.get(Watch, order_id)
            assert w is not None
            return w.model_copy()

    async def _product(self, w: Watch) -> ClaimProduct:
        try:
            return claim_product(w.sku, await self.gateway.get_product(w.shop_id, w.sku))
        except GatewayError:
            return claim_product(w.sku, None)

    async def _assess_and_route(self, claim_id: str) -> None:
        c = await self._move(claim_id, S.ASSESSING, retry_stage="", review_reason=None)
        try:
            await self.refresh_delivery(c.order_id)
        except Exception:  # best effort: a stale timeline only fails the window condition
            log.warning("delivery refresh failed order=%s", c.order_id)
        w = self._watch(c.order_id)
        photo = await asyncio.to_thread(Path(c.photo_path).read_bytes)
        media_type = sniff_image(photo) or "image/png"
        if not c.assessment_json:
            product = await self._product(w)
            assessment = await self.vision.assess(photo, media_type, product)
            c = self._save(
                claim_id,
                product_json=product.model_dump_json(),
                assessment_json=assessment.model_dump_json(),
            )
            await self._emit(
                claim_id,
                AuditEventType.OTHER,
                {
                    "event": "claim_assessed",
                    "order_id": c.order_id,
                    "photo_sha256": c.photo_sha256,
                    **_assessment_audit(assessment),
                },
            )
        assessment = ClaimAssessment.model_validate_json(c.assessment_json)
        if not c.screening_json:
            screening = await self._screen(claim_id, c.note_ka, assessment)
            c = self._save(claim_id, screening_json=screening.model_dump_json())
            await self._emit(
                claim_id,
                AuditEventType.FIREWALL_VERDICT,
                {
                    "order_id": c.order_id,
                    "note_clean": not screening.note_flagged,
                    **screening.model_dump(mode="json"),
                },
            )
        screening = ClaimScreening.model_validate_json(c.screening_json)
        events = _events(w)
        req = RefundRequest(
            order_id=c.order_id,
            purchase_id=w.purchase_id,
            amount=Money(amount_minor=w.paid_unit_minor * w.qty),
            reason=RefundReason.DAMAGED,
            evidence_ref=f"claim:{claim_id}",
            idempotency_key=f"claim-{claim_id}-auto",
            damage_evidence=DamageRefundEvidence(
                claim_id=claim_id,
                basis=RefundBasis.AUTO_TRIAGE,
                photo_sha256=c.photo_sha256,
                assessment=assessment,
                screening=screening,
                delivered_at=delivered_at(events),
            ),
        )
        try:
            decision = await self.control.request_refund(req)
        except ControlError as exc:
            await self._emit(
                claim_id,
                AuditEventType.OTHER,
                {"event": "claim_routing_failed", "order_id": c.order_id, "error": str(exc)},
            )
            await self._needs_review(claim_id, str(exc), "route" if exc.retryable else "")
            return
        c = self._record_decision(claim_id, decision, RefundBasis.AUTO_TRIAGE)
        await self._emit(
            claim_id,
            AuditEventType.OTHER,
            {
                "event": "claim_routed",
                "order_id": c.order_id,
                "outcome": decision.outcome.value,
                "rule_ids": [h.rule_id for h in decision.reasons],
                "refund_id": decision.refund_id,
                "refund_status": decision.refund_status,
            },
        )
        if decision.outcome is RefundOutcome.ROUTE_TO_STORE:
            self._build_packet(claim_id, media_type)
            await self._forward(claim_id)
        else:
            await self._apply_refund_decision(claim_id, decision, RefundBasis.AUTO_TRIAGE)

    async def _screen(self, claim_id: str, note: str, a: ClaimAssessment) -> ClaimScreening:
        """All claim text is untrusted: the note, the text the model read in the photo, and the
        model's own summary each go through the firewall. Unreachable -> unchecked, not clean."""
        items = [
            (f"claim:{claim_id}/note", note),
            (f"claim:{claim_id}/image-text", a.text_in_image),
            (f"claim:{claim_id}/vision-summary", a.summary_ka),
        ]
        res = await self.firewall.inspect_items(items)
        if res is None:
            flags = [bool(t.strip()) for _, t in items]
            return ClaimScreening(
                checked=False,
                clean=False,
                note_flagged=flags[0],
                image_text_flagged=flags[1],
                summary_flagged=flags[2],
            )
        rule_ids = sorted({r for _, rs in res for r in rs})
        return ClaimScreening(
            checked=True,
            clean=not any(f for f, _ in res),
            note_flagged=res[0][0],
            image_text_flagged=res[1][0],
            summary_flagged=res[2][0],
            rule_ids=rule_ids,
        )

    def _record_decision(self, claim_id: str, d: RefundDecision, basis: RefundBasis) -> ClaimRow:
        c = self._row(claim_id)
        refs = json.loads(c.audit_refs_json or "[]")
        refs += [r.model_dump(mode="json") for r in d.audit_refs]
        fields: dict[str, Any] = {"audit_refs_json": json.dumps(refs), "basis": basis.value}
        if basis is RefundBasis.AUTO_TRIAGE:
            fields["routing_json"] = json.dumps([h.model_dump(mode="json") for h in d.reasons])
        if d.purchase_facts is not None:
            fields["facts_json"] = d.purchase_facts.model_dump_json()
        if d.refund_id:
            fields["refund_request_id"] = d.refund_id
        return self._save(claim_id, **fields)

    async def _apply_refund_decision(
        self, claim_id: str, d: RefundDecision, basis: RefundBasis
    ) -> None:
        stage = "route" if basis is RefundBasis.AUTO_TRIAGE else "refund"
        done = S.AUTO_REFUNDED if basis is RefundBasis.AUTO_TRIAGE else S.REFUNDED
        if d.outcome is RefundOutcome.APPROVED:
            if d.refund_status == "approved":
                await self._move(claim_id, done)
                await self._emit_refunded(claim_id, d, basis)
            elif d.refund_status in ("declined", "failed"):
                await self._needs_review(claim_id, f"refund_{d.refund_status}", stage)
                await self._emit(
                    claim_id,
                    AuditEventType.OTHER,
                    {"event": "claim_refund_failed", "refund_id": d.refund_id},
                )
            else:  # pending: the signed payment event settles it; claims_tick confirms
                await self._move(claim_id, S.REFUNDING)
        else:  # denied (e.g. R-REF-1 cap, bad store decision): a human must look
            await self._needs_review(
                claim_id, "control_denied: " + ",".join(h.rule_id for h in d.reasons), ""
            )

    async def _emit_refunded(self, claim_id: str, d: RefundDecision, basis: RefundBasis) -> None:
        await self._emit(
            claim_id,
            AuditEventType.OTHER,
            {
                "event": "claim_refunded",
                "basis": basis.value,
                "refund_id": d.refund_id,
                "amount_minor": d.amount.amount_minor if d.amount else None,
            },
        )

    # ------------------------------------------------------------- store path

    def _build_packet(self, claim_id: str, media_type: str) -> None:
        c = self._row(claim_id)
        w = self._watch(c.order_id)
        packet = build_packet(
            claim_id=claim_id,
            order_id=c.order_id,
            shop_id=w.shop_id,
            product=(
                ClaimProduct.model_validate_json(c.product_json)
                if c.product_json
                else ClaimProduct(sku=w.sku)
            ),
            qty=w.qty,
            paid_unit_minor=w.paid_unit_minor,
            purchase=(
                ClaimPurchaseFacts.model_validate_json(c.facts_json) if c.facts_json else None
            ),
            delivery_status=FulfillmentStatus(w.status),
            events=_events(w),
            photo_sha256=c.photo_sha256,
            media_type=media_type,
            note_ka=c.note_ka,
            assessment=ClaimAssessment.model_validate_json(c.assessment_json),
            screening=ClaimScreening.model_validate_json(c.screening_json),
            reasons=_hits(c.routing_json),
            refs=[AuditRef.model_validate(r) for r in json.loads(c.audit_refs_json or "[]")],
            now=self.clock(),
        )
        self._save(claim_id, packet_json=packet.model_dump_json())

    async def _forward(self, claim_id: str) -> None:
        c = self._row(claim_id)
        w = self._watch(c.order_id)
        try:
            photo = await asyncio.to_thread(Path(c.photo_path).read_bytes)
            media_type = sniff_image(photo)
            if media_type is None:
                raise ServiceError("stored evidence is not an image", status=500)
            packet = DisputePacket.model_validate_json(c.packet_json)
            evidence = ClaimEvidence(
                claim_id=claim_id,
                order_id=c.order_id,
                kind=ClaimKind(c.kind),
                sku=w.sku,
                qty=w.qty,
                paid_unit_price=Money(amount_minor=w.paid_unit_minor),
                delivery_status=FulfillmentStatus(w.status),
                delivery_events=_events(w),
                note_ka=c.note_ka[:2000],
                note_flagged=packet.screening.note_flagged,
                photo_media_type=media_type,  # pyright: ignore[reportArgumentType]
                photo_sha256=c.photo_sha256,
                photo_b64=base64.b64encode(photo).decode("ascii"),
                filed_at=utc(c.created_at),
                packet=packet,
            )
            receipt = await self.gateway.submit_claim(w.shop_id, evidence)
        except Exception as exc:
            if not isinstance(exc, GatewayError):
                log.exception("claim forward crashed claim=%s", claim_id)
            await self._needs_review(claim_id, f"store_unreachable: {exc}", "forward")
            await self._emit(
                claim_id,
                AuditEventType.OTHER,
                {"event": "claim_forward_failed", "order_id": c.order_id},
            )
            return
        await self._move(claim_id, S.AWAITING_STORE, store_claim_id=receipt.store_claim_id)
        await self._emit(
            claim_id,
            AuditEventType.OTHER,
            {
                "event": "claim_forwarded",
                "order_id": c.order_id,
                "shop_id": w.shop_id,
                "store_claim_id": receipt.store_claim_id,
                "photo_sha256": c.photo_sha256,
                "note_flagged": evidence.note_flagged,
                "rule_ids": [h.rule_id for h in packet.routing_reasons],
            },
        )

    async def _poll_store(self, claim_id: str) -> None:
        c = self._row(claim_id)
        w = self._watch(c.order_id)
        try:
            st = await self.gateway.get_claim(w.shop_id, claim_id)
        except GatewayError as exc:
            log.warning("store poll failed claim=%s err=%s", claim_id, exc)
            if claim_id not in self._poll_failing:  # audit the outage once, not every tick
                self._poll_failing.add(claim_id)
                await self._emit(
                    claim_id,
                    AuditEventType.OTHER,
                    {
                        "event": "claim_store_poll_failed",
                        "order_id": c.order_id,
                        "shop_id": w.shop_id,
                        "error": str(exc)[:200],
                    },
                )
            return
        if claim_id in self._poll_failing:
            self._poll_failing.discard(claim_id)
            await self._emit(
                claim_id,
                AuditEventType.OTHER,
                {"event": "claim_store_poll_recovered", "order_id": c.order_id},
            )
        if st.status is StoreClaimState.RECEIVED or st.decision is None:
            return
        payload = {
            "event": "store_decision",
            "order_id": c.order_id,
            "store_claim_id": st.store_claim_id,
            "decision": st.status.value,
            "key_id": st.decision.key_id,
        }
        if st.status is StoreClaimState.DISPUTED:
            await self._move(
                claim_id,
                S.DISPUTED,
                store_reason_ka=st.reason_ka[:1000],
                store_decision_json=st.decision.model_dump_json(),
            )
            await self._emit(claim_id, AuditEventType.OTHER, payload)
            return
        await self._move(
            claim_id, S.STORE_ACCEPTED, store_decision_json=st.decision.model_dump_json()
        )
        await self._emit(claim_id, AuditEventType.OTHER, payload)
        await self._store_refund(claim_id)

    def _store_request(self, c: ClaimRow, basis: RefundBasis) -> RefundRequest:
        w = self._watch(c.order_id)
        return RefundRequest(
            order_id=c.order_id,
            purchase_id=w.purchase_id,
            amount=Money(amount_minor=w.paid_unit_minor * w.qty),
            reason=RefundReason.DAMAGED,
            evidence_ref=f"claim:{c.claim_id}",
            idempotency_key=f"claim-{c.claim_id}-"
            + ("store" if basis is RefundBasis.STORE_ACCEPTED else "auto"),
            damage_evidence=DamageRefundEvidence(
                claim_id=c.claim_id,
                basis=basis,
                photo_sha256=c.photo_sha256,
                assessment=ClaimAssessment.model_validate_json(c.assessment_json),
                screening=ClaimScreening.model_validate_json(c.screening_json),
                delivered_at=delivered_at(_events(w)),
                store_decision=(
                    SignedStoreDecision.model_validate_json(c.store_decision_json)
                    if c.store_decision_json and basis is RefundBasis.STORE_ACCEPTED
                    else None
                ),
            ),
        )

    async def _store_refund(self, claim_id: str) -> None:
        c = self._row(claim_id)
        try:
            d = await self.control.request_refund(
                self._store_request(c, RefundBasis.STORE_ACCEPTED)
            )
        except ControlError as exc:
            await self._emit(
                claim_id,
                AuditEventType.OTHER,
                {
                    "event": "claim_store_refund_failed",
                    "order_id": c.order_id,
                    "error": str(exc)[:200],
                    "retryable": exc.retryable,
                },
            )
            await self._needs_review(claim_id, str(exc), "refund" if exc.retryable else "")
            return
        self._record_decision(claim_id, d, RefundBasis.STORE_ACCEPTED)
        await self._emit(
            claim_id,
            AuditEventType.OTHER,
            {
                "event": "claim_store_refund",
                "outcome": d.outcome.value,
                "rule_ids": [h.rule_id for h in d.reasons],
                "refund_id": d.refund_id,
                "refund_status": d.refund_status,
            },
        )
        await self._apply_refund_decision(claim_id, d, RefundBasis.STORE_ACCEPTED)

    async def _confirm_refund(self, claim_id: str) -> None:
        """Replay the idempotent request: control answers the refund's current status."""
        c = self._row(claim_id)
        basis = RefundBasis(c.basis or RefundBasis.AUTO_TRIAGE.value)
        try:
            d = await self.control.request_refund(self._store_request(c, basis))
        except ControlError:
            return
        if d.outcome is RefundOutcome.APPROVED and d.refund_status == "approved":
            await self._move(
                claim_id, S.AUTO_REFUNDED if basis is RefundBasis.AUTO_TRIAGE else S.REFUNDED
            )
            await self._emit_refunded(claim_id, d, basis)
        elif d.refund_status in ("declined", "failed") or d.outcome is not RefundOutcome.APPROVED:
            stage = "route" if basis is RefundBasis.AUTO_TRIAGE else "refund"
            await self._needs_review(
                claim_id, f"refund_{d.refund_status or d.outcome.value}", stage
            )


def _store_accepted(c: ClaimRow) -> bool:
    if not c.store_decision_json:
        return False
    d = SignedStoreDecision.model_validate_json(c.store_decision_json)
    return d.contents.decision is StoreDecisionKind.ACCEPTED


def _events(w: Watch) -> list[FulfillmentEvent]:
    return [FulfillmentEvent.model_validate(e) for e in json.loads(w.events_json or "[]")]


def _hits(raw: str) -> list[RuleHit]:
    return [RuleHit.model_validate(h) for h in json.loads(raw or "[]")]


def _assessment_audit(a: ClaimAssessment) -> dict[str, Any]:
    """Assessment for the audit chain (integers only; the untrusted text is kept short)."""
    return {
        "assessment_status": a.status.value,
        "model": a.model,
        "matches_order": a.matches_order,
        "match_confidence": a.match_confidence,
        "damage_visible": a.damage_visible,
        "damage_type": a.damage_type.value,
        "damage_confidence": a.damage_confidence,
        "text_in_image": a.text_in_image[:200],
        "error": a.error,
    }
