"""Agent run events streamed to the web over SSE."""

# pyright: reportArgumentType=false

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import ConfigDict, Field

from contracts.ap2 import T0
from contracts.common import Contract, UtcDatetime


class RunEventType(StrEnum):
    RUN_STARTED = "run_started"
    THINKING = "thinking"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    OFFER_FOUND = "offer_found"
    OFFER_WITHHELD = "offer_withheld"
    TRUE_COST = "true_cost"
    PURCHASE_REQUESTED = "purchase_requested"
    PURCHASE_DECISION = "purchase_decision"
    ASK_USER = "ask_user"
    MESSAGE = "message"
    RUN_EXHAUSTED = "run_exhausted"
    RUN_FAILED = "run_failed"
    RUN_FINISHED = "run_finished"


class RunEvent(Contract):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "run_id": "run-1",
                    "seq": 3,
                    "type": "offer_withheld",
                    "text_ka": "1 შეთავაზება დაიბლოკა უსაფრთხოების მიზეზით",
                    "data": {"source": "shop:3/product:sku-777"},
                    "ts": T0,
                }
            ]
        },
    )
    run_id: str
    seq: int = Field(ge=0)
    type: RunEventType
    text_ka: str = ""
    data: dict[str, Any] = Field(default_factory=dict)
    ts: UtcDatetime
