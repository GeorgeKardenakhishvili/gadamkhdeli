"""Postpurchase domain logic: order watches and delivery tracking.

Damage claims (D11) live in ``claims.py``. Price protection was removed (D9). Refunds for
unfulfillable orders are control's own (R-REF-1/3).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime

from sqlmodel import Session, select

from contracts.audit import AuditEventType
from contracts.postpurchase import OrderWatchCreate, Tracking
from contracts.ucp import FulfillmentEvent, FulfillmentStatus
from postpurchase_svc.audit import AuditClient
from postpurchase_svc.clients import FirewallClient
from postpurchase_svc.gateway import GatewayError, ShopGateway, photo_url_from_note
from postpurchase_svc.models import Watch
from postpurchase_svc.platform import NotFoundError
from postpurchase_svc.settings import Settings

log = logging.getLogger("postpurchase.service")

_TERMINAL = {FulfillmentStatus.DELIVERED.value, FulfillmentStatus.CANCELED.value}


class Service:
    def __init__(
        self,
        settings: Settings,
        session_factory: Callable[[], Session],
        gateway: ShopGateway,
        firewall: FirewallClient,
        audit: AuditClient,
        clock: Callable[[], datetime],
    ) -> None:
        self.settings = settings
        self.session = session_factory
        self.gateway = gateway
        self.firewall = firewall
        self.audit = audit
        self.clock = clock

    # ------------------------------------------------------------------ watches

    async def register_watch(self, body: OrderWatchCreate) -> tuple[Watch, bool]:
        with self.session() as s:
            existing = s.get(Watch, body.order_id)
            if existing is not None:
                return existing, False
            now = self.clock()
            w = Watch(
                order_id=body.order_id,
                shop_id=body.shop_id,
                sku=body.sku,
                qty=body.qty,
                paid_unit_minor=body.paid_unit_price.amount_minor,
                purchase_id=body.purchase_id,
                created_at=now,
            )
            s.add(w)
            s.commit()
            s.refresh(w)
        await self.audit.emit(
            AuditEventType.ORDER_WATCH_CREATED,
            {
                "order_id": w.order_id,
                "shop_id": w.shop_id,
                "purchase_id": w.purchase_id,
                "qty": w.qty,
                "paid_unit_minor": w.paid_unit_minor,
            },
        )
        return w, True

    def tracking(self, order_id: str) -> Tracking:
        with self.session() as s:
            w = s.get(Watch, order_id)
            if w is None:
                raise NotFoundError(f"unknown order {order_id}")
            events = [FulfillmentEvent.model_validate(e) for e in json.loads(w.events_json)]
            return Tracking(order_id=w.order_id, status=FulfillmentStatus(w.status), events=events)

    # ----------------------------------------------------------------- delivery

    async def delivery_tick(self) -> None:
        with self.session() as s:
            ids = [w.order_id for w in s.exec(select(Watch)).all() if w.status not in _TERMINAL]
        for order_id in ids:
            try:
                await self._poll_delivery(order_id)
            except Exception:  # a bad shop must never kill the worker
                log.exception("delivery poll failed order=%s", order_id)

    async def _poll_delivery(self, order_id: str) -> None:
        with self.session() as s:
            w = s.get(Watch, order_id)
            if w is None:
                return
            shop_id = w.shop_id
        try:
            order = await self.gateway.get_order(shop_id, order_id)
        except GatewayError as exc:
            self._note_error(order_id, str(exc))
            return
        f = order.fulfillment
        photo = ""
        for ev in f.events:
            if ev.status == FulfillmentStatus.DELIVERED:
                photo = photo_url_from_note(ev.note) or photo
        with self.session() as s:
            w = s.get(Watch, order_id)
            if w is None:
                return
            changed = w.status != f.status.value
            w.status = f.status.value
            w.events_json = json.dumps([e.model_dump(mode="json") for e in f.events])
            w.photo_url = photo
            w.last_error = ""
            s.add(w)
            s.commit()
        if changed:
            await self.audit.emit(
                AuditEventType.OTHER,
                {
                    "event": "delivery_status",
                    "order_id": order_id,
                    "status": f.status.value,
                    "events": len(f.events),
                    "has_photo": bool(photo),
                },
            )

    def _note_error(self, order_id: str, msg: str) -> None:
        with self.session() as s:
            w = s.get(Watch, order_id)
            if w is not None:
                w.last_error = msg[:200]
                s.add(w)
                s.commit()

    async def refresh_delivery(self, order_id: str) -> None:
        """Poll one order's courier timeline now (claims use it for the delivery window)."""
        await self._poll_delivery(order_id)


def now_utc() -> datetime:
    return datetime.now(UTC)
