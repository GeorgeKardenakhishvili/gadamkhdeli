"""Pure state machines (ARCHITECTURE 5.1 mandate lifecycle, 5.2 purchase orchestration)."""

from __future__ import annotations

from contracts.ap2 import IntentStatus
from contracts.policy import PurchaseStatus
from control_svc.platform import ConflictError

I = IntentStatus  # noqa: E741 - short alias for the tables below
P = PurchaseStatus

INTENT_TRANSITIONS: dict[IntentStatus, frozenset[IntentStatus]] = {
    I.DRAFT: frozenset({I.ACTIVE, I.DISCARDED}),
    I.ACTIVE: frozenset({I.WATCHING, I.FULFILLING, I.REVOKED, I.EXPIRED}),
    I.WATCHING: frozenset({I.ACTIVE, I.FULFILLING, I.REVOKED, I.EXPIRED}),
    I.FULFILLING: frozenset({I.FULFILLED, I.ACTIVE, I.WATCHING}),
    I.FULFILLED: frozenset(),
    I.REVOKED: frozenset(),
    I.EXPIRED: frozenset(),
    I.DISCARDED: frozenset(),
}

PURCHASE_TRANSITIONS: dict[PurchaseStatus, frozenset[PurchaseStatus]] = {
    P.REQUESTED: frozenset({P.DENIED, P.AWAITING_APPROVAL, P.AUTHORIZED}),
    P.AWAITING_APPROVAL: frozenset({P.AUTHORIZED, P.DENIED}),
    P.AUTHORIZED: frozenset({P.PAYMENT_PENDING, P.DENIED, P.AUTHORIZED, P.AWAITING_APPROVAL}),
    P.PAYMENT_PENDING: frozenset({P.PAID, P.PAYMENT_FAILED}),
    # payment_pending: an earlier provider order turned out to be live (reconciliation);
    # awaiting_approval: re-evaluation on retry found conditions a human must sign off.
    P.PAYMENT_FAILED: frozenset({P.AUTHORIZED, P.DENIED, P.PAYMENT_PENDING, P.AWAITING_APPROVAL}),
    # Direct paid/completed -> (partially_)refunded: a confirmed refund event that arrives
    # after a local rollback of a timed-out refund submission.
    P.PAID: frozenset({P.COMPLETED, P.REFUNDING, P.PARTIALLY_REFUNDED, P.REFUNDED}),
    P.COMPLETED: frozenset({P.REFUNDING, P.PARTIALLY_REFUNDED, P.REFUNDED}),
    P.REFUNDING: frozenset({P.PARTIALLY_REFUNDED, P.REFUNDED, P.COMPLETED, P.PAID}),
    P.PARTIALLY_REFUNDED: frozenset({P.REFUNDING, P.REFUNDED}),
    P.DENIED: frozenset(),
    P.REFUNDED: frozenset(),
}


class TransitionError(ConflictError):
    def __init__(self, kind: str, current: str, target: str) -> None:
        super().__init__(f"illegal {kind} transition {current} -> {target}")
        self.current = current
        self.target = target


def intent_transition(current: IntentStatus, target: IntentStatus) -> IntentStatus:
    if target not in INTENT_TRANSITIONS[current]:
        raise TransitionError("intent", current.value, target.value)
    return target


def purchase_transition(current: PurchaseStatus, target: PurchaseStatus) -> PurchaseStatus:
    if target not in PURCHASE_TRANSITIONS[current]:
        raise TransitionError("purchase", current.value, target.value)
    return target
