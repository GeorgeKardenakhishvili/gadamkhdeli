"""Append-only hash-chained audit events: hash = sha256(prev_hash + canonical_event)."""

# pyright: reportArgumentType=false

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from typing import Any

from pydantic import ConfigDict, Field

from contracts.ap2 import HASH, T0
from contracts.common import Contract, UtcDatetime
from contracts.crypto import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64


class AuditEventType(StrEnum):
    SERVICE_CALL = "service_call"
    RUN_STARTED = "run_started"
    RUN_FINISHED = "run_finished"
    RUN_EXHAUSTED = "run_exhausted"
    AGENT_STEP = "agent_step"
    TOOL_CALL = "tool_call"
    FIREWALL_VERDICT = "firewall_verdict"
    FIREWALL_BLOCK = "firewall_block"
    KEY_REGISTERED = "key_registered"
    INTENT_CREATED = "intent_created"
    INTENT_SIGNED = "intent_signed"
    INTENT_REVOKED = "intent_revoked"
    PURCHASE_REQUESTED = "purchase_requested"
    POLICY_DECISION = "policy_decision"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_DECIDED = "approval_decided"
    PAYMENT_MANDATE_ISSUED = "payment_mandate_issued"
    HOLD_MANDATE_ISSUED = "hold_mandate_issued"
    HOLD_EVENT = "hold_event"
    PAYMENT_CREATED = "payment_created"
    PAYMENT_EVENT = "payment_event"
    CALLBACK_RECEIVED = "callback_received"
    CALLBACK_DUPLICATE = "callback_duplicate"
    CALLBACK_FORGED = "callback_forged"
    MANDATE_REPLAY = "mandate_replay"
    CHECKOUT_COMPLETED = "checkout_completed"
    CHECKOUT_CANCELED = "checkout_canceled"
    MERCHANT_FLAGGED = "merchant_flagged"
    ORDER_WATCH_CREATED = "order_watch_created"
    CLAIM_FILED = "claim_filed"
    REFUND_REQUESTED = "refund_requested"
    REFUND_DECIDED = "refund_decided"
    REFUND_EXECUTED = "refund_executed"
    OTHER = "other"


class AuditEventIn(Contract):
    """Posted by services to control. ``payload`` must be JSON with integers only."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "actor": "agent",
                    "type": "tool_call",
                    "trace_id": "4bf92f3577b34da6",
                    "payload": {"tool": "search_shops", "args_hash": HASH},
                }
            ]
        },
    )
    actor: str
    type: AuditEventType
    trace_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class AuditEvent(Contract):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "seq": 1,
                    "ts": T0,
                    "actor": "agent",
                    "type": "tool_call",
                    "trace_id": "4bf92f3577b34da6",
                    "payload": {"tool": "search_shops", "args_hash": HASH},
                    "prev_hash": GENESIS_HASH,
                    "hash": HASH,
                }
            ]
        },
    )
    seq: int = Field(ge=1)
    ts: UtcDatetime
    actor: str
    type: AuditEventType
    trace_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    hash: str


class AuditVerifyResult(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"ok": True, "length": 42, "first_bad_seq": None}]},
    )
    ok: bool
    length: int
    first_bad_seq: int | None = None


def event_body(event: AuditEvent | dict[str, Any]) -> dict[str, Any]:
    """The hashed part of an event (everything except prev_hash and hash)."""
    d = event.model_dump(mode="json") if isinstance(event, AuditEvent) else dict(event)
    return {k: d[k] for k in ("seq", "ts", "actor", "type", "trace_id", "payload")}


def compute_event_hash(prev_hash: str, body: dict[str, Any] | AuditEvent) -> str:
    return sha256_hex(prev_hash.encode("utf-8") + canonical_json(event_body(body)))


def verify_chain(events: Sequence[AuditEvent]) -> AuditVerifyResult:
    """Recompute the chain from genesis. Reports the first bad seq (tamper, gap or reorder)."""
    prev = GENESIS_HASH
    for i, ev in enumerate(events, start=1):
        if ev.seq != i or ev.prev_hash != prev or ev.hash != compute_event_hash(prev, ev):
            return AuditVerifyResult(ok=False, length=len(events), first_bad_seq=ev.seq)
        prev = ev.hash
    return AuditVerifyResult(ok=True, length=len(events))
