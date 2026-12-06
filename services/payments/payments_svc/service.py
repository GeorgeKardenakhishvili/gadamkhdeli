"""Payment orchestration: mandate-gated creation, callbacks, status truth, poller, refunds."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import uuid
from collections.abc import AsyncIterator, Callable
from contextvars import ContextVar
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl

import httpx
from sqlalchemy.exc import IntegrityError
from sqlmodel import col, select
from tenacity import (
    AsyncRetrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from contracts.ap2 import HoldMandate, HoldRelease, PaymentMandate, RefundMandate
from contracts.audit import AuditEventType
from contracts.common import Money
from contracts.crypto import KeyPair, sign, verify
from contracts.payments import (
    FlittOrderStatus,
    Hold,
    HoldStatus,
    Payment,
    PaymentEvent,
    PaymentEventType,
    PaymentProviderName,
    PaymentStatus,
    ProviderStatus,
    Refund,
    RefundStatus,
    SignedPaymentEvent,
)
from payments_svc.audit import AuditClient
from payments_svc.db import (
    CallbackRow,
    EventRow,
    HoldRow,
    NonceRow,
    PaymentRow,
    RefundRow,
    Store,
    aware,
)
from payments_svc.keys import JwksCache
from payments_svc.platform import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceError,
    UpstreamError,
    log_event,
    outbound_headers,
)
from payments_svc.providers import (
    CreateOrderRequest,
    HoldsUnsupportedError,
    PaymentProvider,
    ProviderError,
    ProviderFailureError,
    ProviderTimeoutError,
    SignatureMismatchError,
)
from payments_svc.settings import Settings

logger = logging.getLogger("payments.service")

_TRANSITIONS: dict[PaymentStatus, set[PaymentStatus]] = {
    PaymentStatus.CREATED: {
        PaymentStatus.PROCESSING,
        PaymentStatus.APPROVED,
        PaymentStatus.DECLINED,
        PaymentStatus.EXPIRED,
    },
    PaymentStatus.PROCESSING: {
        PaymentStatus.APPROVED,
        PaymentStatus.DECLINED,
        PaymentStatus.EXPIRED,
    },
    PaymentStatus.APPROVED: {PaymentStatus.PARTIALLY_REVERSED, PaymentStatus.REVERSED},
    PaymentStatus.PARTIALLY_REVERSED: {PaymentStatus.REVERSED},
}
_EVENT_FOR: dict[PaymentStatus, PaymentEventType] = {
    PaymentStatus.APPROVED: PaymentEventType.PAID,
    PaymentStatus.DECLINED: PaymentEventType.DECLINED,
    PaymentStatus.EXPIRED: PaymentEventType.EXPIRED,
    PaymentStatus.REVERSED: PaymentEventType.REFUNDED,
}
MAX_REFUND_POLLS = 20
_PAID = (
    PaymentStatus.APPROVED.value,
    PaymentStatus.PARTIALLY_REVERSED.value,
    PaymentStatus.REVERSED.value,
)
_OPEN = (PaymentStatus.CREATED.value, PaymentStatus.PROCESSING.value)


_CALLBACK_FIELDS = (
    "order_id",
    "order_status",
    "payment_id",
    "amount",
    "actual_amount",
    "reversal_amount",
    "currency",
    "masked_card",
    "response_code",
    "merchant_id",
)
_RANK = {"created": 0, "processing": 1, "approved": 2, "declined": 2, "expired": 2, "reversed": 3}
_HOLD_RANK = {"created": 0, "processing": 1, "authorized": 2}  # anything else is final (3)
_HOLD_OPEN = (HoldStatus.CREATED.value, HoldStatus.PROCESSING.value)


def hold_status_from(ps: ProviderStatus) -> HoldStatus:
    """Map a preauth order's confirmed provider status onto the hold lifecycle."""
    captured = ps.capture_amount.amount_minor > 0
    return {
        FlittOrderStatus.CREATED: HoldStatus.CREATED,
        FlittOrderStatus.PROCESSING: HoldStatus.PROCESSING,
        FlittOrderStatus.APPROVED: HoldStatus.CAPTURED if captured else HoldStatus.AUTHORIZED,
        FlittOrderStatus.DECLINED: HoldStatus.DECLINED,
        FlittOrderStatus.EXPIRED: HoldStatus.EXPIRED,
        FlittOrderStatus.REVERSED: HoldStatus.CAPTURED if captured else HoldStatus.RELEASED,
    }[ps.status]


class _EventRetryError(Exception):
    pass


# When set (by the /v1/refunds endpoint), refund payment events are collected here and delivered
# after the HTTP response instead of during it: control calls /v1/refunds while holding its
# own lock, so posting the event back synchronously deadlocks until the timeout.
_DEFERRED_EVENTS: ContextVar[list[str] | None] = ContextVar("deferred_events", default=None)
# Events produced while payments holds its lock. They are delivered only after the lock is
# released: control may be waiting on payments' lock while holding its own (it calls
# /v1/payments, /v1/holds* under its lock), so delivering under ours would deadlock (D12 review).
_LOCKED_EVENTS: ContextVar[list[str] | None] = ContextVar("locked_events", default=None)


class PaymentService:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        provider: PaymentProvider,
        audit: AuditClient,
        jwks: JwksCache,
        key: KeyPair,
        client: httpx.AsyncClient,
        clock: Callable[[], datetime],
    ) -> None:
        self.settings = settings
        self.store = store
        self.provider = provider
        self.audit = audit
        self.jwks = jwks
        self.key = key
        self.client = client
        self.clock = clock
        self._lock = asyncio.Lock()

    @contextlib.asynccontextmanager
    async def _locked(self) -> AsyncIterator[None]:
        """Take the service lock; events raised inside are delivered after it is released."""
        queue: list[str] = []
        try:
            async with self._lock:
                token = _LOCKED_EVENTS.set(queue)
                try:
                    yield
                finally:
                    _LOCKED_EVENTS.reset(token)
        finally:
            for event_id in queue:
                await self._dispatch(event_id)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _payment(row: PaymentRow) -> Payment:
        return Payment(
            payment_id=row.payment_id,
            payment_mandate_id=row.payment_mandate_id,
            purchase_id=row.purchase_id,
            provider=PaymentProviderName(row.provider),
            provider_order_id=row.provider_order_id,
            checkout_url=row.checkout_url,
            status=PaymentStatus(row.status),
            amount=Money.of(row.amount_minor),
            refunded=Money.of(row.refunded_minor),
            created_at=aware(row.created_at),
            updated_at=aware(row.updated_at),
            expires_at=aware(row.expires_at),
            hold_id=row.hold_id,
        )

    @staticmethod
    def _hold(row: HoldRow) -> Hold:
        return Hold(
            hold_id=row.hold_id,
            hold_mandate_id=row.hold_mandate_id,
            intent_mandate_id=row.intent_mandate_id,
            provider=PaymentProviderName(row.provider),
            provider_order_id=row.provider_order_id,
            checkout_url=row.checkout_url,
            status=HoldStatus(row.status),
            amount=Money.of(row.amount_minor),
            captured=Money.of(row.captured_minor),
            released=Money.of(row.released_minor),
            capture_payment_id=row.capture_payment_id,
            created_at=aware(row.created_at),
            updated_at=aware(row.updated_at),
            expires_at=aware(row.expires_at),
        )

    @staticmethod
    def _refund(row: RefundRow) -> Refund:
        from contracts.ap2 import RefundReason

        return Refund(
            refund_id=row.refund_id,
            reverse_id=row.reverse_id,
            payment_id=row.payment_id,
            order_id=row.order_id,
            amount=Money.of(row.amount_minor),
            reason=RefundReason(row.reason),
            status=RefundStatus(row.status),
            created_at=aware(row.created_at),
        )

    async def _reject(
        self, kind: str, mandate_id: str, reason: str, *, replay: bool = False
    ) -> ForbiddenError:
        await self.audit.emit(
            AuditEventType.MANDATE_REPLAY if replay else AuditEventType.OTHER,
            {"event": "mandate_rejected", "kind": kind, "mandate_id": mandate_id, "reason": reason},
        )
        return ForbiddenError(f"{kind} mandate rejected: {reason}", reason=reason)

    async def _verify_control(
        self,
        contents: Any,
        signature: str | None,
        key_id: str | None,
        *,
        kind: str,
        mandate_id: str,
    ) -> None:
        if not signature or not key_id:
            raise await self._reject(kind, mandate_id, "missing_signature")
        public = await self.jwks.get(key_id)
        if public is None:
            raise await self._reject(kind, mandate_id, "unknown_key")
        if not verify(public, contents, signature):
            raise await self._reject(kind, mandate_id, "invalid_signature")

    def _consume(self, keys: list[tuple[str, str]]) -> bool:
        """Atomically mark single-use keys consumed. False if any was already used."""
        now = self.clock()
        with self.store.session() as s:
            try:
                for key, kind in keys:
                    s.add(NonceRow(key=key, kind=kind, used_at=now))
                s.commit()
            except IntegrityError:
                s.rollback()
                return False
        return True

    def _release(self, keys: list[str]) -> None:
        with self.store.session() as s:
            for key in keys:
                row = s.get(NonceRow, key)
                if row:
                    s.delete(row)
            s.commit()

    # ------------------------------------------------------------------ payments
    async def create_payment(self, pm: PaymentMandate) -> Payment:
        c = pm.contents
        mid = c.payment_mandate_id
        await self._verify_control(
            c, pm.control_signature, pm.key_id, kind="payment", mandate_id=mid
        )
        with self.store.session() as s:
            same = s.exec(select(PaymentRow).where(PaymentRow.payment_mandate_id == mid)).first()
        if same is not None:
            # Same signed mandate retried (e.g. lost response): idempotent, not a replay.
            if same.amount_minor == c.amount.amount_minor and same.purchase_id == c.purchase_id:
                return self._payment(same)
            raise await self._reject("payment", mid, "replayed", replay=True)
        with self.store.session() as s:
            live = s.exec(
                select(PaymentRow).where(
                    PaymentRow.purchase_id == c.purchase_id,
                    col(PaymentRow.status).in_(_OPEN + _PAID),
                )
            ).first()
        if live is not None:
            code = "active_payment_exists" if live.status in _OPEN else "purchase_already_paid"
            await self.audit.emit(
                AuditEventType.OTHER,
                {
                    "event": code,
                    "purchase_id": c.purchase_id,
                    "mandate_id": mid,
                    "payment_id": live.payment_id,
                },
            )
            raise ConflictError(
                f"purchase {c.purchase_id} already has a {live.status} payment",
                reason=code,
                payment_id=live.payment_id,
            )
        if c.expires_at <= self.clock():
            raise await self._reject("payment", mid, "expired")
        if c.hold_id is not None:
            async with self._locked():
                return await self._capture(pm)
        keys = [(f"nonce:{c.nonce}", "payment"), (f"mandate:{mid}", "payment")]
        if not self._consume(keys):
            raise await self._reject("payment", mid, "replayed", replay=True)
        try:
            payment_id = f"pay-{uuid.uuid4().hex[:12]}"
            order_id = f"gdk-{uuid.uuid4()}"
            now = self.clock()
            lifetime = max(
                60,
                min(self.settings.payment_lifetime_s, int((c.expires_at - now).total_seconds())),
            )
            cb = self.settings.payments_public_url.rstrip("/")
            order = await self.provider.create_order(
                CreateOrderRequest(
                    order_id=order_id,
                    amount=c.amount,
                    description=f"Purchase {c.purchase_id}",
                    lifetime_s=lifetime,
                    server_callback_url=f"{cb}/v1/flitt/callback" if cb else "",
                    response_url=self.settings.payments_return_url,
                    payment_id=payment_id,
                )
            )
            await self.audit.emit(
                AuditEventType.PAYMENT_CREATED,
                {
                    "payment_id": payment_id,
                    "payment_mandate_id": mid,
                    "purchase_id": c.purchase_id,
                    "order_id": order_id,
                    "provider": self.provider.name.value,
                    "amount_minor": c.amount.amount_minor,
                },
                critical=True,
            )
            row = PaymentRow(
                payment_id=payment_id,
                payment_mandate_id=mid,
                purchase_id=c.purchase_id,
                provider=self.provider.name.value,
                provider_order_id=order_id,
                provider_payment_id=order.provider_payment_id,
                checkout_url=order.checkout_url,
                status=PaymentStatus.CREATED.value,
                amount_minor=c.amount.amount_minor,
                created_at=now,
                updated_at=now,
                expires_at=now + timedelta(seconds=lifetime),
            )
            with self.store.session() as s:
                s.add(row)
                s.commit()
        except ProviderError as exc:
            self._release([k for k, _ in keys])
            logger.warning("provider create_order failed: %s", type(exc).__name__)
            raise UpstreamError(f"payment provider unavailable: {type(exc).__name__}") from exc
        except BaseException:
            self._release([k for k, _ in keys])
            raise
        log_event(logger, "payment created", payment_id=payment_id, order_id=order_id)
        return self._payment(row)

    async def create_payment_deferred(self, pm: PaymentMandate) -> tuple[Payment, list[str]]:
        """create_payment(), returning payment events to deliver once the response is sent.

        A capture (D12) confirms the payment inside this call; control is waiting on its own
        lock for this response, so the PAID event must not be posted back synchronously."""
        deferred: list[str] = []
        token = _DEFERRED_EVENTS.set(deferred)
        try:
            return await self.create_payment(pm), deferred
        finally:
            _DEFERRED_EVENTS.reset(token)

    # ------------------------------------------------------------------ holds (D12)
    def _hold_row(self, hold_id: str) -> HoldRow:
        with self.store.session() as s:
            row = s.get(HoldRow, hold_id)
        if row is None:
            raise NotFoundError(f"hold {hold_id} not found")
        return row

    def is_hold(self, hold_id: str) -> bool:
        with self.store.session() as s:
            return s.get(HoldRow, hold_id) is not None

    async def create_hold(self, hm: HoldMandate) -> Hold:
        c = hm.contents
        hmid = c.hold_mandate_id
        await self._verify_control(c, hm.control_signature, hm.key_id, kind="hold", mandate_id=hmid)
        with self.store.session() as s:
            same = s.exec(select(HoldRow).where(HoldRow.hold_mandate_id == hmid)).first()
            clash = s.get(HoldRow, c.hold_id)
        if same is not None:
            if same.hold_id == c.hold_id and same.amount_minor == c.amount.amount_minor:
                return self._hold(same)  # retried request: idempotent
            raise await self._reject("hold", hmid, "replayed", replay=True)
        if clash is not None:
            raise await self._reject("hold", hmid, "replayed", replay=True)
        if c.expires_at <= self.clock():
            raise await self._reject("hold", hmid, "expired")
        if not self.provider.supports_holds:
            await self.audit.emit(
                AuditEventType.HOLD_EVENT,
                {
                    "event": "hold_unsupported",
                    "hold_id": c.hold_id,
                    "provider": self.provider.name.value,
                },
            )
            raise ConflictError(
                "payment provider does not support holds", reason="holds_unsupported"
            )
        keys = [(f"nonce:{c.nonce}", "hold"), (f"holdmandate:{hmid}", "hold")]
        if not self._consume(keys):
            raise await self._reject("hold", hmid, "replayed", replay=True)
        now = self.clock()
        order_id = f"gdk-hold-{uuid.uuid4()}"
        lifetime = max(60, int((c.expires_at - now).total_seconds()))
        try:
            order = await self.provider.create_hold(
                CreateOrderRequest(
                    order_id=order_id,
                    amount=c.amount,
                    description=f"Hold for mandate {c.intent_mandate_id}",
                    lifetime_s=lifetime,
                    response_url=self.settings.payments_return_url,
                    payment_id=c.hold_id,
                )
            )
        except HoldsUnsupportedError as exc:
            self._release([k for k, _ in keys])
            raise ConflictError(str(exc), reason="holds_unsupported") from exc
        except ProviderError as exc:
            self._release([k for k, _ in keys])
            raise UpstreamError(f"payment provider unavailable: {type(exc).__name__}") from exc
        row = HoldRow(
            hold_id=c.hold_id,
            hold_mandate_id=hmid,
            intent_mandate_id=c.intent_mandate_id,
            provider=self.provider.name.value,
            provider_order_id=order_id,
            checkout_url=order.checkout_url,
            status=HoldStatus.CREATED.value,
            amount_minor=c.amount.amount_minor,
            created_at=now,
            updated_at=now,
            expires_at=c.expires_at,
        )
        with self.store.session() as s:
            s.add(row)
            s.commit()
        await self.audit.emit(
            AuditEventType.HOLD_EVENT,
            {
                "event": "hold_created",
                "hold_id": c.hold_id,
                "hold_mandate_id": hmid,
                "intent_mandate_id": c.intent_mandate_id,
                "order_id": order_id,
                "provider": self.provider.name.value,
                "amount_minor": c.amount.amount_minor,
            },
            critical=True,
        )
        if getattr(self.provider, "card_on_file", False):
            # Authorised from the saved card already: record it now, not at the first poll.
            return await self.refresh_hold(c.hold_id, source="card_on_file")
        return self._hold(row)

    async def refresh_hold(self, hold_id: str, *, source: str) -> Hold:
        async with self._locked():
            return self._hold(await self._refresh_hold_locked(hold_id, source=source))

    async def _refresh_hold_locked(self, hold_id: str, *, source: str) -> HoldRow:
        """Provider status is the source of truth (D3). Moves forward only. Lock held."""
        row = self._hold_row(hold_id)
        if HoldStatus(row.status).is_final:
            return row
        try:
            ps = await self.provider.get_status(row.provider_order_id)
        except ProviderError as exc:
            log_event(logger, "hold status check failed", hold_id=hold_id, err=type(exc).__name__)
            return row
        target = hold_status_from(ps)
        if _HOLD_RANK.get(target.value, 3) <= _HOLD_RANK.get(row.status, 3):
            return row
        if target is HoldStatus.AUTHORIZED and ps.amount.amount_minor != row.amount_minor:
            await self.audit.emit(
                AuditEventType.CALLBACK_FORGED,
                {
                    "hold_id": hold_id,
                    "reason": "hold_amount_mismatch",
                    "expected_minor": row.amount_minor,
                    "reported_minor": ps.amount.amount_minor,
                },
            )
            return row
        await self.audit.emit(
            AuditEventType.HOLD_EVENT,
            {
                "event": "hold_status",
                "hold_id": hold_id,
                "order_id": row.provider_order_id,
                "from": row.status,
                "to": target.value,
                "source": source,
                "masked_card": str(ps.raw.get("masked_card", "")),
            },
            critical=True,
        )
        with self.store.session() as s:
            fresh = s.get(HoldRow, hold_id)
            assert fresh is not None
            fresh.status = target.value
            fresh.updated_at = self.clock()
            s.add(fresh)
            s.commit()
            return fresh

    async def release_hold(self, hold_id: str, hr: HoldRelease) -> Hold:
        """Cancel a hold in full. Idempotent: a final hold is returned unchanged. A release only
        ever returns money to the user, so it needs no single-use nonce, only control's key."""
        c = hr.contents
        await self._verify_control(
            c, hr.control_signature, hr.key_id, kind="hold_release", mandate_id=c.release_id
        )
        if c.hold_id != hold_id:
            raise await self._reject("hold_release", c.release_id, "hold_binding_mismatch")
        async with self._locked():
            row = self._hold_row(hold_id)
            if (
                row.hold_mandate_id != c.hold_mandate_id
                or row.intent_mandate_id != c.intent_mandate_id
            ):
                raise await self._reject("hold_release", c.release_id, "hold_binding_mismatch")
            row = await self._refresh_hold_locked(hold_id, source="release_check")
            if HoldStatus(row.status).is_final:
                return self._hold(row)
            if c.expires_at <= self.clock():
                raise await self._reject("hold_release", c.release_id, "expired")
            was_held = row.status == HoldStatus.AUTHORIZED.value
            try:
                await self.provider.release(row.provider_order_id, Money.of(row.amount_minor))
                ps = await self.provider.get_status(row.provider_order_id)
            except ProviderError as exc:
                raise UpstreamError(f"hold release failed: {type(exc).__name__}") from exc
            if ps.status not in (FlittOrderStatus.REVERSED, FlittOrderStatus.EXPIRED):
                raise UpstreamError(f"hold release not confirmed (status {ps.status.value})")
            with self.store.session() as s:
                fresh = s.get(HoldRow, hold_id)
                assert fresh is not None
                fresh.status = HoldStatus.RELEASED.value
                fresh.released_minor = fresh.amount_minor if was_held else 0
                fresh.updated_at = self.clock()
                s.add(fresh)
                s.commit()
            await self.audit.emit(
                AuditEventType.HOLD_EVENT,
                {
                    "event": "hold_released",
                    "hold_id": hold_id,
                    "release_id": c.release_id,
                    "reason": c.reason.value,
                    "released_minor": fresh.released_minor,
                    "was_authorized": was_held,
                },
                critical=True,
            )
            return self._hold(fresh)

    async def _capture(self, pm: PaymentMandate) -> Payment:
        """D12: capture the mandate amount from the user's hold. Lock held.

        Defence in depth (control checks the same rules first): the hold must exist, belong to
        the mandate's intent, be authorised per a fresh provider status, not be captured yet
        (one capture per hold), and hold at least the amount."""
        c = pm.contents
        mid = c.payment_mandate_id
        assert c.hold_id is not None
        with self.store.session() as s:
            # Re-checked under the lock: a re-send of the same mandate queued behind the first
            # capture gets that payment back (idempotent), not hold_already_captured.
            same = s.exec(select(PaymentRow).where(PaymentRow.payment_mandate_id == mid)).first()
            hold = s.get(HoldRow, c.hold_id)
        if same is not None:
            if same.amount_minor == c.amount.amount_minor and same.purchase_id == c.purchase_id:
                return self._payment(same)
            raise await self._reject("capture", mid, "replayed", replay=True)
        if hold is None:
            raise await self._reject("capture", mid, "unknown_hold")
        if hold.intent_mandate_id != c.intent_mandate_id:
            raise await self._reject("capture", mid, "hold_binding_mismatch")
        if hold.capture_payment_id is not None:
            await self.audit.emit(
                AuditEventType.MANDATE_REPLAY,
                {"event": "hold_already_captured", "hold_id": hold.hold_id, "mandate_id": mid},
            )
            raise ConflictError("hold already captured", reason="hold_already_captured")
        hold = await self._refresh_hold_locked(hold.hold_id, source="capture_check")
        if hold.status != HoldStatus.AUTHORIZED.value:
            raise ConflictError(f"hold is {hold.status}", reason="hold_not_authorized")
        if aware(hold.expires_at) <= self.clock():
            raise ConflictError("hold expired", reason="hold_expired")
        if c.amount.amount_minor > hold.amount_minor - hold.captured_minor:
            raise await self._reject("capture", mid, "capture_exceeds_hold")
        keys = [(f"nonce:{c.nonce}", "payment"), (f"mandate:{mid}", "payment")]
        if not self._consume(keys):
            raise await self._reject("capture", mid, "replayed", replay=True)
        payment_id = f"pay-{uuid.uuid4().hex[:12]}"
        order_id = hold.provider_order_id
        try:
            # On a timeout the outcome is unknown: the status below decides.
            with contextlib.suppress(ProviderTimeoutError):
                await self.provider.capture(order_id, c.amount)
            ps = await self.provider.get_status(order_id)
            if ps.capture_amount.amount_minor != c.amount.amount_minor:
                raise UpstreamError("capture not confirmed by provider status")
        except ProviderError as exc:
            self._release([k for k, _ in keys])
            raise UpstreamError(f"capture failed: {type(exc).__name__}") from exc
        except BaseException:
            self._release([k for k, _ in keys])
            raise
        now = self.clock()
        row = PaymentRow(
            payment_id=payment_id,
            payment_mandate_id=mid,
            purchase_id=c.purchase_id,
            provider=hold.provider,
            provider_order_id=order_id,
            checkout_url=None,
            status=PaymentStatus.CREATED.value,
            amount_minor=c.amount.amount_minor,
            created_at=now,
            updated_at=now,
            expires_at=aware(hold.expires_at),
            hold_id=hold.hold_id,
        )
        with self.store.session() as s:
            h = s.get(HoldRow, hold.hold_id)
            assert h is not None
            h.status = HoldStatus.CAPTURED.value
            h.captured_minor = c.amount.amount_minor
            h.released_minor = h.amount_minor - c.amount.amount_minor  # provider releases it
            h.capture_payment_id = payment_id
            h.updated_at = now
            s.add(h)
            s.add(row)
            s.commit()
        await self.audit.emit(
            AuditEventType.PAYMENT_CREATED,
            {
                "payment_id": payment_id,
                "payment_mandate_id": mid,
                "purchase_id": c.purchase_id,
                "order_id": order_id,
                "provider": hold.provider,
                "amount_minor": c.amount.amount_minor,
                "hold_id": hold.hold_id,
                "mode": "hold_capture",
            },
            critical=True,
        )
        await self.audit.emit(
            AuditEventType.HOLD_EVENT,
            {
                "event": "hold_captured",
                "hold_id": hold.hold_id,
                "payment_id": payment_id,
                "captured_minor": c.amount.amount_minor,
                "released_minor": hold.amount_minor - c.amount.amount_minor,
            },
            critical=True,
        )
        log_event(logger, "hold captured", payment_id=payment_id, hold_id=hold.hold_id)
        await self._apply(payment_id, ps, source="capture")
        return self.get_payment(payment_id)

    def get_payment(self, payment_id: str) -> Payment:
        with self.store.session() as s:
            row = s.get(PaymentRow, payment_id)
        if row is None:
            raise NotFoundError(f"payment {payment_id} not found")
        return self._payment(row)

    def _by_order(self, order_id: str) -> PaymentRow | None:
        with self.store.session() as s:
            return s.exec(
                select(PaymentRow).where(PaymentRow.provider_order_id == order_id)
            ).first()

    # ------------------------------------------------------------------ status truth
    async def refresh_payment(self, payment_id: str, *, source: str) -> Payment:
        """Fetch provider status (the source of truth) and apply it."""
        async with self._locked():
            with self.store.session() as s:
                row = s.get(PaymentRow, payment_id)
            if row is None:
                raise NotFoundError(f"payment {payment_id} not found")
            try:
                ps = await self.provider.get_status(row.provider_order_id)
            except ProviderError as exc:
                log_event(
                    logger, "status check failed", payment_id=payment_id, err=type(exc).__name__
                )
                return self._payment(row)
            await self._apply(payment_id, ps, source=source)
        return self.get_payment(payment_id)

    async def _apply(self, payment_id: str, ps: ProviderStatus, *, source: str) -> None:
        """Apply a confirmed provider status. Caller holds the lock."""
        with self.store.session() as s:
            row = s.get(PaymentRow, payment_id)
            assert row is not None
            current = PaymentStatus(row.status)
            target = PaymentStatus(ps.status.value)
            if target == current or target not in _TRANSITIONS.get(current, set()):
                return
            actual = row.actual_amount_minor
            refunded = row.refunded_minor
            if target == PaymentStatus.APPROVED:
                if ps.amount.amount_minor != row.amount_minor:
                    await self.audit.emit(
                        AuditEventType.CALLBACK_FORGED,
                        {
                            "payment_id": payment_id,
                            "reason": "amount_mismatch",
                            "expected_minor": row.amount_minor,
                            "reported_minor": ps.amount.amount_minor,
                        },
                    )
                    return
                actual = ps.amount.amount_minor
            elif target == PaymentStatus.REVERSED:
                refunded = ps.reversal_amount.amount_minor or actual
            await self.audit.emit(
                AuditEventType.PAYMENT_EVENT,
                {
                    "payment_id": payment_id,
                    "order_id": row.provider_order_id,
                    "from": current.value,
                    "to": target.value,
                    "source": source,
                    "amount_minor": row.amount_minor,
                    "masked_card": str(ps.raw.get("masked_card", "")),
                    "response_code": ps.response_code or "",
                },
                critical=True,
            )
            row.status = target.value
            row.actual_amount_minor = actual
            row.refunded_minor = refunded
            row.response_code = ps.response_code
            row.updated_at = self.clock()
            s.add(row)
            event_type = _EVENT_FOR.get(target)
            event_row = self._outbox(row, event_type, None) if event_type else None
            if event_row:
                s.add(event_row)
            s.commit()
        log_event(
            logger,
            "payment status",
            payment_id=payment_id,
            status=target.value,
            masked_card=str(ps.raw.get("masked_card", "")),
        )
        if event_row:
            await self._dispatch(event_row.event_id)

    async def _dispatch(self, event_id: str) -> None:
        """Deliver now, or after the HTTP response when the caller is waiting on control."""
        queued = _LOCKED_EVENTS.get()
        if queued is not None:
            queued.append(event_id)
            return
        deferred = _DEFERRED_EVENTS.get()
        if deferred is not None:
            deferred.append(event_id)
        else:
            await self._deliver(event_id)

    # ------------------------------------------------------------------ events to control
    def _outbox(self, row: PaymentRow, type_: PaymentEventType, refund_id: str | None) -> EventRow:
        event = PaymentEvent(
            event_id=f"ev-{uuid.uuid4().hex}",
            type=type_,
            payment_id=row.payment_id,
            payment_mandate_id=row.payment_mandate_id,
            purchase_id=row.purchase_id,
            provider_order_id=row.provider_order_id,
            status=PaymentStatus(row.status),
            amount=Money.of(row.amount_minor),
            refunded_total=Money.of(row.refunded_minor),
            refund_id=refund_id,
            response_code=row.response_code,
            occurred_at=self.clock(),
        )
        signed = SignedPaymentEvent(
            event=event, signature=sign(self.key.private_key, event), key_id=self.key.key_id
        )
        return EventRow(
            event_id=event.event_id,
            payment_id=row.payment_id,
            body_json=signed.model_dump_json(),
            created_at=self.clock(),
        )

    async def _deliver(self, event_id: str) -> bool:
        with self.store.session() as s:
            row = s.get(EventRow, event_id)
            if row is None or row.delivered:
                return True
            body = row.body_json
        url = f"{self.settings.control_url.rstrip('/')}/internal/payment-events"

        async def once() -> None:
            try:
                resp = await self.client.post(
                    url,
                    content=body,
                    headers={
                        **outbound_headers(self.settings.service_token_payments),
                        "content-type": "application/json",
                    },
                )
            except httpx.HTTPError as exc:
                raise _EventRetryError(type(exc).__name__) from exc
            if resp.status_code >= 300:
                raise _EventRetryError(f"HTTP {resp.status_code}")

        ok = True
        try:
            async for attempt in AsyncRetrying(
                retry=retry_if_exception_type(_EventRetryError),
                stop=stop_after_attempt(self.settings.event_retry_attempts),
                wait=wait_exponential(multiplier=self.settings.event_retry_wait_s, max=10),
                reraise=True,
            ):
                with attempt:
                    await once()
        except _EventRetryError as exc:
            ok = False
            logger.warning("payment event %s not delivered yet: %s", event_id, exc)
        with self.store.session() as s:
            row = s.get(EventRow, event_id)
            if row:
                row.attempts += 1
                row.delivered = ok
                s.add(row)
                s.commit()
        return ok

    async def deliver_pending_events(self) -> None:
        with self.store.session() as s:
            ids = [
                r.event_id
                for r in s.exec(
                    select(EventRow)
                    .where(col(EventRow.delivered).is_(False), EventRow.attempts < 100)
                    .order_by(col(EventRow.created_at))
                )
            ]
        for event_id in ids:
            await self._deliver(event_id)

    # ------------------------------------------------------------------ callbacks
    @staticmethod
    def _parse_callback(raw: bytes) -> dict[str, Any] | None:
        text = raw.decode("utf-8", errors="replace").strip()
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                inner = data.get("response")
                return inner if isinstance(inner, dict) and "order_status" in inner else data
        except ValueError:
            pass
        pairs = dict(parse_qsl(text, keep_blank_values=True))
        return pairs or None

    async def ingest_callback(self, raw: bytes) -> tuple[int, dict[str, Any], int | None]:
        """Verify + persist + dedupe. Returns (http status, body, callback row id to process)."""
        digest = hashlib.sha256(raw).hexdigest()
        payload = self._parse_callback(raw)
        if payload is None or not self.provider.verify_callback(payload):
            order_id = str(payload.get("order_id", "")) if payload else ""
            await self.audit.emit(
                AuditEventType.CALLBACK_FORGED,
                {"reason": "bad_signature", "order_id": order_id, "body_sha256": digest},
            )
            return 403, {"status": "rejected"}, None
        order_id = str(payload.get("order_id", ""))
        order_status = str(payload.get("order_status", ""))
        with self.store.session() as s:
            row = CallbackRow(
                order_id=order_id,
                order_status=order_status,
                body_sha256=digest,
                # PII minimisation: whitelisted fields only, plus the sha256 of the full body
                raw_body=json.dumps({k: payload[k] for k in _CALLBACK_FIELDS if k in payload}),
                received_at=self.clock(),
            )
            s.add(row)
            try:
                s.commit()
            except IntegrityError:
                s.rollback()
                row_id = None
            else:
                row_id = row.id
            retry_id: int | None = None
            if row_id is None:
                prior = s.exec(
                    select(CallbackRow).where(
                        CallbackRow.order_id == order_id,
                        CallbackRow.order_status == order_status,
                    )
                ).first()
                if prior is not None and not prior.processed:
                    retry_id = prior.id
        if row_id is None:
            await self.audit.emit(
                AuditEventType.CALLBACK_DUPLICATE,
                {"order_id": order_id, "order_status": order_status, "body_sha256": digest},
            )
            return 200, {"status": "duplicate"}, retry_id  # unprocessed twin: process again
        await self.audit.emit(
            AuditEventType.CALLBACK_RECEIVED,
            {
                "order_id": order_id,
                "order_status": order_status,
                "body_sha256": digest,
                "masked_card": str(payload.get("masked_card", "")),
            },
        )
        return 200, {"status": "accepted"}, row_id

    async def process_callback(self, callback_id: int) -> None:
        """Re-fetch status; only a status that matches the callback changes state."""
        try:
            with self.store.session() as s:
                cb = s.get(CallbackRow, callback_id)
                if cb is None or cb.processed:
                    return
                order_id, claimed = cb.order_id, cb.order_status
            payment = self._by_order(order_id)
            if payment is None:
                await self.audit.emit(
                    AuditEventType.CALLBACK_FORGED,
                    {"reason": "unknown_order", "order_id": order_id},
                )
                self._mark_processed(callback_id)
                return
            async with self._locked():
                try:
                    ps = await self.provider.get_status(order_id)
                except ProviderError as exc:
                    log_event(logger, "callback status check failed", err=type(exc).__name__)
                    return  # stays unprocessed; the poller resolves the payment
                if ps.status.value != claimed:
                    stale = _RANK.get(claimed, 99) < _RANK[ps.status.value]
                    # A validly signed callback that is merely behind the confirmed status is
                    # stale (reordered/retried), not forged. Other disagreements stay "forged".
                    payload: dict[str, Any] = {
                        "reason": "status_mismatch",
                        "order_id": order_id,
                        "claimed": claimed,
                        "confirmed": ps.status.value,
                    }
                    if stale:
                        await self.audit.emit(
                            AuditEventType.OTHER, {**payload, "event": "callback_stale"}
                        )
                        await self._apply(payment.payment_id, ps, source="callback_stale")
                    else:
                        await self.audit.emit(AuditEventType.CALLBACK_FORGED, payload)
                else:
                    await self._apply(payment.payment_id, ps, source="callback")
                self._mark_processed(callback_id)
        except ServiceError as exc:
            logger.warning("callback processing deferred: %s", exc.detail)
        except Exception:
            logger.exception("callback processing failed")

    def _mark_processed(self, callback_id: int) -> None:
        with self.store.session() as s:
            cb = s.get(CallbackRow, callback_id)
            if cb:
                cb.processed = True
                s.add(cb)
                s.commit()

    # ------------------------------------------------------------------ mock page support
    async def mock_callback(self, order_id: str) -> None:
        """PaymentProviderMOCK 'sends' its signed callback through the real ingest path."""
        mock: Any = self.provider
        raw = json.dumps(mock.make_callback(order_id)).encode()
        copies = 2 if self.settings.mock_duplicate_callback else 1
        for _ in range(copies):
            _, _, cb_id = await self.ingest_callback(raw)
            if cb_id is not None:
                await self.process_callback(cb_id)

    # ------------------------------------------------------------------ poller
    async def poll_once(self) -> None:
        with self.store.session() as s:
            ids = [
                r.payment_id
                for r in s.exec(select(PaymentRow).where(col(PaymentRow.status).in_(_OPEN)))
            ]
        for pid in ids:
            try:
                await self.refresh_payment(pid, source="poller")
            except ServiceError as exc:
                logger.warning("poll of %s deferred: %s", pid, exc.detail)
            except Exception:
                logger.exception("poll of %s failed", pid)
        with self.store.session() as s:
            holds = [
                r.hold_id
                for r in s.exec(select(HoldRow).where(col(HoldRow.status).in_(_HOLD_OPEN)))
            ]
        for hid in holds:
            try:
                await self.refresh_hold(hid, source="poller")
            except Exception:
                logger.exception("hold poll of %s failed", hid)
        with self.store.session() as s:
            pending = [
                r.refund_id for r in s.exec(select(RefundRow).where(RefundRow.status == "pending"))
            ]
        for rid in pending:
            try:
                async with self._locked():
                    await self._reconcile_pending_refund(rid)
            except (ServiceError, ProviderError) as exc:
                logger.warning("refund %s still pending: %s", rid, exc)
            except Exception:
                logger.exception("refund reconcile %s failed", rid)
        await self.deliver_pending_events()

    # ------------------------------------------------------------------ refunds
    async def _reconcile_pending_refund(self, refund_id: str) -> None:
        with self.store.session() as s:
            rf = s.get(RefundRow, refund_id)
            if rf is None or rf.status != "pending":
                return
            rf.attempts += 1
            give_up = rf.attempts > MAX_REFUND_POLLS
            s.add(rf)
            s.commit()
            pay = s.get(PaymentRow, rf.payment_id)
        if give_up and pay is not None:
            await self._finish_refund(rf, pay, RefundStatus.FAILED, None, "needs_review")
            return
        await self._execute_refund(refund_id)

    async def refund_deferred(self, rm: RefundMandate) -> tuple[Refund, list[str]]:
        """refund(), returning the payment events to deliver once the response is sent."""
        deferred: list[str] = []
        token = _DEFERRED_EVENTS.set(deferred)
        try:
            return await self.refund(rm), deferred
        finally:
            _DEFERRED_EVENTS.reset(token)

    async def deliver_event(self, event_id: str) -> None:
        """Deliver one outbox event (the poller redelivers anything that fails)."""
        await self._deliver(event_id)

    async def refund(self, rm: RefundMandate) -> Refund:
        c = rm.contents
        await self._verify_control(
            c, rm.control_signature, rm.key_id, kind="refund", mandate_id=c.refund_id
        )
        async with self._locked():
            with self.store.session() as s:
                existing = s.get(RefundRow, c.refund_id)
            if existing is not None:
                if (
                    existing.payment_id != c.payment_id
                    or existing.amount_minor != c.amount.amount_minor
                ):
                    raise ConflictError(
                        f"refund {c.refund_id} already exists with different parameters"
                    )
                if existing.status != "pending":
                    return self._refund(existing)
            else:
                await self._admit_refund(rm)
            return await self._execute_refund(c.refund_id)

    async def _admit_refund(self, rm: RefundMandate) -> None:
        c = rm.contents
        if c.expires_at <= self.clock():
            raise await self._reject("refund", c.refund_id, "expired")
        with self.store.session() as s:
            pay = s.get(PaymentRow, c.payment_id)
            if pay is None:
                raise NotFoundError(f"payment {c.payment_id} not found")
            mismatch = c.order_id != pay.provider_order_id or c.purchase_id != pay.purchase_id
            if mismatch:
                pass  # rejected below (audit needs an await outside the session)
            elif pay.status not in (
                PaymentStatus.APPROVED.value,
                PaymentStatus.PARTIALLY_REVERSED.value,
            ):
                raise ConflictError(
                    f"payment is {pay.status}; only approved payments can be refunded"
                )
            reserved = sum(
                r.amount_minor
                for r in s.exec(
                    select(RefundRow).where(
                        RefundRow.payment_id == c.payment_id,
                        col(RefundRow.status).in_(["pending", "approved"]),
                    )
                )
            )
            actual = pay.actual_amount_minor
        if mismatch:
            raise await self._reject("refund", c.refund_id, "payment_binding_mismatch")
        if reserved + c.amount.amount_minor > actual:
            await self.audit.emit(
                AuditEventType.REFUND_DECIDED,
                {
                    "refund_id": c.refund_id,
                    "payment_id": c.payment_id,
                    "decision": "rejected",
                    "reason": "exceeds_actual_amount",
                    "requested_minor": c.amount.amount_minor,
                    "already_refunded_minor": reserved,
                    "actual_amount_minor": actual,
                },
            )
            raise ConflictError(
                "cumulative refunds would exceed the captured amount",
                reason="exceeds_actual_amount",
            )
        keys = [(f"nonce:{c.nonce}", "refund")]
        if not self._consume(keys):
            raise await self._reject("refund", c.refund_id, "replayed", replay=True)
        try:
            await self.audit.emit(
                AuditEventType.REFUND_DECIDED,
                {
                    "refund_id": c.refund_id,
                    "payment_id": c.payment_id,
                    "decision": "accepted",
                    "amount_minor": c.amount.amount_minor,
                    "reason": c.reason.value,
                },
                critical=True,
            )
            now = self.clock()
            with self.store.session() as s:
                s.add(
                    RefundRow(
                        refund_id=c.refund_id,
                        reverse_id=c.reverse_id,
                        payment_id=c.payment_id,
                        order_id=c.order_id,
                        amount_minor=c.amount.amount_minor,
                        reason=c.reason.value,
                        status="pending",
                        created_at=now,
                        updated_at=now,
                    )
                )
                s.commit()
        except BaseException:
            self._release([k for k, _ in keys])
            raise

    async def _execute_refund(self, refund_id: str) -> Refund:
        """Call /reverse (same reverse_id every time); the signed /status decides. Lock held.

        /reverse replies (even failures) are hints: a reply may be lost after the money moved.
        So after any outcome we read ``reversal_amount`` and compare it with the baseline
        observed before the first attempt.
        """
        with self.store.session() as s:
            rf = s.get(RefundRow, refund_id)
            assert rf is not None
            pay = s.get(PaymentRow, rf.payment_id)
            assert pay is not None
        order_id = pay.provider_order_id
        amount = Money.of(rf.amount_minor)
        if rf.baseline_minor is None:
            try:
                before = await self.provider.get_status(order_id)
            except ProviderError as exc:
                raise UpstreamError("could not read payment status; retry the refund") from exc
            rf.baseline_minor = before.reversal_amount.amount_minor
            with self.store.session() as s:
                s.add(rf)
                s.commit()
        baseline = rf.baseline_minor
        hint = None
        failure: ProviderFailureError | None = None
        timed_out = False
        try:
            hint = await self.provider.reverse(order_id, amount, rf.reverse_id)
        except ProviderFailureError as exc:
            failure = exc
        except SignatureMismatchError:
            logger.warning("reverse reply failed signature verification; deferring to status")
        except ProviderTimeoutError:
            timed_out = True
        try:
            ps = await self.provider.get_status(order_id)
        except ProviderError as exc:
            raise UpstreamError(
                "could not confirm reversal; retry with the same refund id"
            ) from exc
        if ps.reversal_amount.amount_minor >= baseline + rf.amount_minor:
            return await self._finish_refund(rf, pay, RefundStatus.APPROVED, ps, "")
        if timed_out:
            raise UpstreamError("payment provider timed out; retry with the same refund id")
        if failure is not None:
            return await self._finish_refund(
                rf, pay, RefundStatus.FAILED, None, str(failure.error_code)
            )
        if hint is not None and hint.status == RefundStatus.DECLINED:
            return await self._finish_refund(rf, pay, RefundStatus.DECLINED, None, "declined")
        return self._refund(rf)  # unconfirmed: the poller reconciles (capped)

    async def _finish_refund(
        self,
        rf: RefundRow,
        pay: PaymentRow,
        status: RefundStatus,
        ps: ProviderStatus | None,
        code: str,
    ) -> Refund:
        await self.audit.emit(
            AuditEventType.REFUND_EXECUTED,
            {
                "refund_id": rf.refund_id,
                "reverse_id": rf.reverse_id,
                "payment_id": rf.payment_id,
                "status": status.value,
                "amount_minor": rf.amount_minor,
                "error_code": code,
            },
            critical=True,
        )
        with self.store.session() as s:
            row = s.get(RefundRow, rf.refund_id)
            payment = s.get(PaymentRow, rf.payment_id)
            assert row is not None
            assert payment is not None
            row.status = status.value
            row.updated_at = self.clock()
            s.add(row)
            if status == RefundStatus.APPROVED and ps is not None:
                total = ps.reversal_amount.amount_minor
                payment.refunded_minor = total
                full = ps.status.value == "reversed" or total >= payment.actual_amount_minor
                payment.status = (
                    PaymentStatus.REVERSED if full else PaymentStatus.PARTIALLY_REVERSED
                ).value
                etype = PaymentEventType.REFUNDED if full else PaymentEventType.PARTIALLY_REFUNDED
            else:
                etype = PaymentEventType.REFUND_FAILED
            payment.updated_at = self.clock()
            s.add(payment)
            event_row = self._outbox(payment, etype, rf.refund_id)
            s.add(event_row)
            s.commit()
            result = self._refund(row)
        await self._dispatch(event_row.event_id)
        return result
