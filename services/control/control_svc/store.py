"""Read helpers and staged writes over the control tables.

Writes are expressed as ``Stage`` callbacks so they commit in the same transaction as the
audit record that justifies them (see ``AuditLog.append_many``).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import Engine
from sqlmodel import Session, SQLModel, col, select

from contracts.ap2 import IntentMandate, IntentRecord, IntentStatus
from contracts.common import Money
from contracts.policy import ApprovalRequest, ApprovalStatus, Purchase, PurchaseStatus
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

Stage = Callable[[Session], None]

# Purchases whose true cost counts against the intent budget (cumulative / reserved spend).
RESERVING_STATUSES = frozenset(
    {
        PurchaseStatus.AWAITING_APPROVAL,
        PurchaseStatus.AUTHORIZED,
        PurchaseStatus.PAYMENT_PENDING,
        PurchaseStatus.PAID,
        PurchaseStatus.COMPLETED,
        PurchaseStatus.REFUNDING,
        PurchaseStatus.PARTIALLY_REFUNDED,
    }
)
# Not settled yet: while one exists, its intent may not start another purchase.
OPEN_PURCHASE_STATUSES = [
    s.value
    for s in (
        PurchaseStatus.REQUESTED,
        PurchaseStatus.AWAITING_APPROVAL,
        PurchaseStatus.AUTHORIZED,
        PurchaseStatus.PAYMENT_PENDING,
    )
]
# A cart mandate may back only one live purchase (replay protection, R-DENY-11).
CART_LOCKING_STATUSES = RESERVING_STATUSES | {PurchaseStatus.REFUNDED}


def merge(*rows: SQLModel) -> Stage:
    def stage(s: Session) -> None:
        for r in rows:
            # Fresh instance: model_copy() of a table model shares SQLAlchemy instance state.
            s.merge(type(r)(**r.model_dump()))
            s.flush()  # later stages may merge the same primary key again

    return stage


def chain(*stages: Stage | None) -> Stage:
    def stage(s: Session) -> None:
        for st in stages:
            if st is not None:
                st(s)

    return stage


@dataclass
class Store:
    engine: Engine

    def _get[T: SQLModel](self, model: type[T], key: str) -> T | None:
        with Session(self.engine) as s:
            row = s.get(model, key)
            if row is not None:
                s.expunge(row)
            return row

    def _all[T: SQLModel](self, stmt) -> list[T]:  # type: ignore[no-untyped-def]
        with Session(self.engine) as s:
            rows = list(s.exec(stmt).all())
            for r in rows:
                s.expunge(r)
            return rows

    # ------------------------------------------------------------- user keys

    def user_key(self, key_id: str) -> UserKeyRow | None:
        return self._get(UserKeyRow, key_id)

    def user_keys(self, user_id: str) -> list[UserKeyRow]:
        return self._all(select(UserKeyRow).where(UserKeyRow.user_id == user_id))

    # ---------------------------------------------------------------- intents

    def intent_row(self, intent_id: str) -> IntentRow | None:
        return self._get(IntentRow, intent_id)

    def intent_record(self, row: IntentRow) -> IntentRecord:
        return IntentRecord(
            mandate=IntentMandate.model_validate_json(row.doc),
            status=IntentStatus(row.status),
            updated_at=datetime.fromisoformat(row.updated_at),
            open_purchase_id=self.open_purchase_id(row.id),
        )

    def open_purchase_id(self, intent_id: str) -> str | None:
        """The intent's unsettled purchase, if any (at most one by construction)."""
        rows = self._all(
            select(PurchaseRow).where(
                PurchaseRow.intent_mandate_id == intent_id,
                col(PurchaseRow.status).in_(OPEN_PURCHASE_STATUSES),
            )
        )
        return rows[0].purchase_id if rows else None

    def intent_rows(
        self, *, mode: str | None, status: str | None, user_id: str | None
    ) -> list[IntentRow]:
        stmt = select(IntentRow)
        if mode:
            stmt = stmt.where(IntentRow.mode == mode)
        if status:
            stmt = stmt.where(IntentRow.status == status)
        if user_id:
            stmt = stmt.where(IntentRow.user_id == user_id)
        return self._all(stmt.order_by(col(IntentRow.updated_at).desc()))

    def live_intent_rows(self) -> list[IntentRow]:
        return self._all(
            select(IntentRow).where(
                col(IntentRow.status).in_([IntentStatus.ACTIVE.value, IntentStatus.WATCHING.value])
            )
        )

    # -------------------------------------------------------------- purchases

    def purchase_row(self, purchase_id: str) -> PurchaseRow | None:
        return self._get(PurchaseRow, purchase_id)

    def purchase_by_order(self, order_id: str) -> PurchaseRow | None:
        rows = self._all(select(PurchaseRow).where(PurchaseRow.order_id == order_id))
        return rows[0] if rows else None

    def purchase_rows(
        self, *, intent_mandate_id: str | None = None, status: str | None = None
    ) -> list[PurchaseRow]:
        stmt = select(PurchaseRow)
        if intent_mandate_id:
            stmt = stmt.where(PurchaseRow.intent_mandate_id == intent_mandate_id)
        if status:
            stmt = stmt.where(PurchaseRow.status == status)
        return self._all(stmt)

    @staticmethod
    def purchase(row: PurchaseRow) -> Purchase:
        return Purchase.model_validate_json(row.doc)

    def reserved_spend_minor(self, intent_id: str, exclude: str | None = None) -> int:
        total = 0
        for row in self.purchase_rows(intent_mandate_id=intent_id):
            if row.purchase_id == exclude or PurchaseStatus(row.status) not in RESERVING_STATUSES:
                continue
            total += self.purchase(row).true_cost.true_cost.amount_minor
        return total

    def cart_used(self, cart_hash: str, exclude: str | None = None) -> bool:
        rows = self._all(select(PurchaseRow).where(PurchaseRow.cart_hash == cart_hash))
        return any(
            r.purchase_id != exclude and PurchaseStatus(r.status) in CART_LOCKING_STATUSES
            for r in rows
        )

    def waiting_for_hold(self) -> list[PurchaseRow]:
        """D12: authorised purchases waiting for the user to authorise the intent's hold."""
        return self._all(
            select(PurchaseRow).where(
                col(PurchaseRow.hold_wait_until).is_not(None),
                PurchaseRow.status == PurchaseStatus.AUTHORIZED.value,
            )
        )

    # ------------------------------------------------------------------ holds

    def hold_for_intent(self, intent_id: str) -> HoldRow | None:
        rows = self._all(select(HoldRow).where(HoldRow.intent_mandate_id == intent_id))
        return rows[0] if rows else None

    def live_holds(self) -> list[HoldRow]:
        return self._all(
            select(HoldRow).where(col(HoldRow.status).in_(["created", "processing", "authorized"]))
        )

    # ------------------------------------------------------- payment mandates

    def mandates_for(self, purchase_id: str) -> list[PaymentMandateRow]:
        return self._all(
            select(PaymentMandateRow).where(PaymentMandateRow.purchase_id == purchase_id)
        )

    # -------------------------------------------------------------- approvals

    def approval_row(self, approval_id: str) -> ApprovalRow | None:
        return self._get(ApprovalRow, approval_id)

    def approval_rows(self, status: str | None = None) -> list[ApprovalRow]:
        stmt = select(ApprovalRow)
        if status:
            stmt = stmt.where(ApprovalRow.status == status)
        return self._all(stmt)

    @staticmethod
    def approval_request(row: ApprovalRow) -> ApprovalRequest:
        return ApprovalRequest.model_validate_json(row.doc)

    def pending_approvals(self) -> list[ApprovalRow]:
        return self.approval_rows(ApprovalStatus.PENDING.value)

    # ---------------------------------------------------------------- refunds

    def refund_by_idempotency(self, key: str) -> RefundRow | None:
        rows = self._all(select(RefundRow).where(RefundRow.idempotency_key == key))
        return rows[0] if rows else None

    def refund_row(self, refund_id: str) -> RefundRow | None:
        return self._get(RefundRow, refund_id)

    def pending_refund_minor(self, purchase_id: str) -> int:
        rows: Iterable[RefundRow] = self._all(
            select(RefundRow).where(
                RefundRow.purchase_id == purchase_id, RefundRow.status == "pending"
            )
        )
        return sum(r.amount_minor for r in rows)

    # ------------------------------------------------------------ damage claims

    def update_refund_decision(self, refund_id: str, decision_doc: str) -> None:
        """Best-effort enrichment of a stored decision (audit refs) after its audited write."""
        with Session(self.engine) as s:
            row = s.get(RefundRow, refund_id)
            if row is not None:
                row.decision_doc = decision_doc
                s.add(row)
                s.commit()

    def damage_claim(self, claim_id: str) -> DamageClaimRow | None:
        return self._get(DamageClaimRow, claim_id)

    def damage_claims_for_order(self, order_id: str) -> list[DamageClaimRow]:
        return self._all(select(DamageClaimRow).where(DamageClaimRow.order_id == order_id))

    # --------------------------------------------------------- payment events

    def event_seen(self, event_id: str) -> bool:
        return self._get(PaymentEventRow, event_id) is not None


def money(n: int) -> Money:
    return Money(amount_minor=n)


def dumps(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)
