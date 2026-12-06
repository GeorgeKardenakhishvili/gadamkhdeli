"""Agent HTTP API: chat, runs, true-cost tool candidates."""

# pyright: reportArgumentType=false

from __future__ import annotations

from enum import StrEnum

from pydantic import ConfigDict, Field

from contracts.ap2 import T0, IntentDraft
from contracts.common import Contract, UtcDatetime, example_of


class ChatTurn(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"session_id": "s-1", "message": "მინდა სამუშაო ლეპტოპი 2500 ₾-მდე"}]
        },
    )
    session_id: str
    message: str


class ChatReply(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {"text_ka": "გავიგე, ხელმოწერა გჭირდებათ.", "intent_draft": example_of(IntentDraft)}
            ]
        },
    )
    text_ka: str
    intent_draft: IntentDraft | None = None
    # Control's id for the saved draft, so the user can review and sign it.
    intent_mandate_id: str | None = None


class RunStatus(StrEnum):
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    WATCHING = "watching"
    FINISHED = "finished"
    EXHAUSTED = "exhausted"
    FAILED = "failed"


class RunCreate(Contract):
    model_config = ConfigDict(
        extra="forbid", json_schema_extra={"examples": [{"intent_mandate_id": "int-1"}]}
    )
    intent_mandate_id: str


class Run(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "run_id": "run-1",
                    "mandate_id": "int-1",
                    "status": "running",
                    "created_at": T0,
                    "purchase_id": None,
                }
            ]
        },
    )
    run_id: str
    mandate_id: str
    status: RunStatus
    created_at: UtcDatetime
    purchase_id: str | None = None


class TrueCostCandidate(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"shop_id": "shop-1", "sku": "lap-1", "plan_id": None, "addon_ids": []}]
        },
    )
    shop_id: str
    sku: str
    plan_id: str | None = None
    addon_ids: list[str] = Field(default_factory=list)
