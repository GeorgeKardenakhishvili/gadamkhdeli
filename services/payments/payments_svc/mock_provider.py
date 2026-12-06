"""PaymentProviderMOCK: offline provider with a Flitt-like state machine and hosted page.

created -> processing (page opened) -> approved | declined | expired; approved -> reversed.
Behaves like Flitt test cards: 4444555511116666 approves, 4444111155556666 declines.

D12 holds (preauth orders) follow Flitt's documented pre-payment rules: approved = funds held;
exactly one capture (amount <= held, the rest is released automatically); before capture only
a full reversal (= release); after capture, partial reversals (refunds) up to the captured
amount. Status reports ``capture_amount`` and, once captured, ``amount`` = the captured amount.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Any

from contracts.common import Money
from contracts.payments import (
    FlittOrderStatus,
    PaymentProviderName,
    ProviderOrder,
    ProviderReverse,
    ProviderStatus,
    RefundStatus,
)
from payments_svc.db import MockOrderRow, Store, aware
from payments_svc.flitt_signature import flitt_signature, verify_flitt_signature
from payments_svc.providers import (
    CreateOrderRequest,
    ProviderFailureError,
    mask_card,
)

MOCK_SECRET = "mock-provider-secret"  # noqa: S105 - MOCK only, not a real credential
APPROVE_CARDS = frozenset(
    {"4444555511116666", "4444555566661111", "5555666644441111", "4444555566669999"}
)
SAVED_CARD = "4444555511116666"  # MOCK card on file: a public Flitt test card, never a real one
DECLINE_CARDS = frozenset({"4444111155556666", "4444111166665555", "2222555566663333"})
_FINAL = {"approved", "declined", "expired", "reversed"}


class PaymentProviderMOCK:
    name = PaymentProviderName.MOCK
    supports_holds = True

    def __init__(
        self,
        store: Store,
        clock: Callable[[], datetime],
        *,
        public_base: str = "",
        card_on_file: bool = False,
    ) -> None:
        self.card_on_file = card_on_file
        self._store = store
        self._clock = clock
        self._base = public_base.rstrip("/")

    async def create_order(self, req: CreateOrderRequest) -> ProviderOrder:
        return self._create(req, preauth=False)

    async def create_hold(self, req: CreateOrderRequest) -> ProviderOrder:
        return self._create(req, preauth=True)

    def _create(self, req: CreateOrderRequest, *, preauth: bool) -> ProviderOrder:
        now = self._clock()
        # Card on file: a hold is authorised from the saved card when it is created.
        saved = preauth and self.card_on_file
        with self._store.session() as s:
            s.add(
                MockOrderRow(
                    order_id=req.order_id,
                    payment_id=req.payment_id,
                    amount_minor=req.amount.amount_minor,
                    status="approved" if saved else "created",
                    masked_card=mask_card(SAVED_CARD) if saved else "",
                    created_at=now,
                    expires_at=now + timedelta(seconds=req.lifetime_s),
                    preauth=preauth,
                )
            )
            s.commit()
        return ProviderOrder(
            order_id=req.order_id,
            checkout_url=f"{self._base}/v1/mock/checkout/{req.payment_id}",
            provider_payment_id=f"mock-{req.order_id}",
        )

    def _row(self, order_id: str) -> MockOrderRow:
        with self._store.session() as s:
            row = s.get(MockOrderRow, order_id)
        if row is None:
            raise ProviderFailureError("Order not found", error_code="1018")
        return row

    def _expire_if_due(self, order_id: str) -> None:
        with self._store.session() as s:
            row = s.get(MockOrderRow, order_id)
            if (
                row
                and row.status in ("created", "processing")
                and self._clock() >= aware(row.expires_at)
            ):
                row.status = "expired"
                s.add(row)
                s.commit()

    async def get_status(self, order_id: str) -> ProviderStatus:
        self._expire_if_due(order_id)
        row = self._row(order_id)
        return ProviderStatus(
            order_id=order_id,
            status=FlittOrderStatus(row.status),
            amount=Money.of(row.captured_minor or row.amount_minor),
            reversal_amount=Money.of(row.reversal_minor),
            capture_amount=Money.of(row.captured_minor),
            response_code=row.response_code or None,
            raw={"order_status": row.status, "masked_card": row.masked_card},
        )

    async def reverse(self, order_id: str, amount: Money, reverse_id: str) -> ProviderReverse:
        with self._store.session() as s:
            row = s.get(MockOrderRow, order_id)
            if row is None:
                raise ProviderFailureError("Order not found", error_code="1018")
            done: dict[str, int] = json.loads(row.reverse_ids_json)
            if reverse_id not in done:  # idempotent on reverse_id
                if row.status != "approved":
                    raise ProviderFailureError("Order is not approved", error_code="1015")
                if row.preauth and not row.captured_minor:
                    raise ProviderFailureError("Hold is not captured", error_code="1015")
                limit = row.captured_minor or row.amount_minor
                if row.reversal_minor + amount.amount_minor > limit:
                    raise ProviderFailureError("Reversal exceeds order amount", error_code="1030")
                done[reverse_id] = amount.amount_minor
                row.reversal_minor += amount.amount_minor
                row.reverse_ids_json = json.dumps(done)
                if row.reversal_minor >= limit:
                    row.status = "reversed"
                s.add(row)
                s.commit()
            applied = done[reverse_id]
        return ProviderReverse(
            order_id=order_id,
            reverse_id=reverse_id,
            status=RefundStatus.APPROVED,
            amount=Money.of(applied),
        )

    # ---- D12 holds
    async def capture(self, order_id: str, amount: Money) -> None:
        with self._store.session() as s:
            row = s.get(MockOrderRow, order_id)
            if row is None:
                raise ProviderFailureError("Order not found", error_code="1018")
            if row.captured_minor == amount.amount_minor:
                return  # retry of the same capture: idempotent (as Flitt documents)
            if not row.preauth or row.status != "approved" or row.captured_minor:
                raise ProviderFailureError("Capture not allowed", error_code="1015")
            if not 0 < amount.amount_minor <= row.amount_minor:
                raise ProviderFailureError("Capture exceeds held amount", error_code="1030")
            row.captured_minor = amount.amount_minor  # the rest goes back to the card
            s.add(row)
            s.commit()

    async def release(self, order_id: str, amount: Money) -> None:
        self._expire_if_due(order_id)
        with self._store.session() as s:
            row = s.get(MockOrderRow, order_id)
            if row is None:
                raise ProviderFailureError("Order not found", error_code="1018")
            if row.status in ("created", "processing"):
                row.status = "expired"  # never authorised: void it so it cannot be paid later
            elif row.status == "approved" and not row.captured_minor:
                if amount.amount_minor != row.amount_minor:
                    raise ProviderFailureError("Only a full reversal of a hold", error_code="1030")
                row.status = "reversed"
                row.reversal_minor = row.amount_minor
            elif row.status == "approved":
                raise ProviderFailureError("Hold already captured", error_code="1015")
            s.add(row)
            s.commit()

    # ---- callbacks (the mock signs its own, verified by the same code path as Flitt's)
    def verify_callback(self, payload: Mapping[str, Any]) -> bool:
        return verify_flitt_signature(payload, MOCK_SECRET)

    def make_callback(self, order_id: str) -> dict[str, Any]:
        row = self._row(order_id)
        body: dict[str, Any] = {
            "order_id": order_id,
            "order_status": row.status,
            "amount": str(row.amount_minor),
            "currency": "GEL",
            "masked_card": row.masked_card,
            "payment_id": f"mock-{order_id}",
        }
        body["signature"] = flitt_signature(body, MOCK_SECRET)
        return body

    # ---- hosted page simulation
    def payment_id_for(self, order_id: str) -> str:
        return self._row(order_id).payment_id

    def order_for_payment(self, payment_id: str) -> MockOrderRow | None:
        from sqlmodel import select

        with self._store.session() as s:
            return s.exec(select(MockOrderRow).where(MockOrderRow.payment_id == payment_id)).first()

    def open_page(self, order_id: str) -> None:
        self._expire_if_due(order_id)
        with self._store.session() as s:
            row = s.get(MockOrderRow, order_id)
            if row and row.status == "created":
                row.status = "processing"
                s.add(row)
                s.commit()

    def submit(self, order_id: str, *, card: str = "", action: str = "") -> str:
        """Simulate the customer acting on the hosted page. Final states never change."""
        self._expire_if_due(order_id)
        with self._store.session() as s:
            row = s.get(MockOrderRow, order_id)
            if row is None:
                raise ProviderFailureError("Order not found", error_code="1018")
            if row.status in _FINAL:
                return row.status
            if action == "expire":
                row.status = "expired"
            else:
                digits = "".join(ch for ch in card if ch.isdigit())
                row.masked_card = mask_card(digits) if digits else ""
                if digits in APPROVE_CARDS:
                    row.status = "approved"
                else:  # known decline cards and any unknown card
                    row.status = "declined"
                    row.response_code = "1005"
            s.add(row)
            s.commit()
            return row.status
