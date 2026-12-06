"""Firewall contracts: content inspection, action validation, rule hits."""

# pyright: reportArgumentType=false

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import ConfigDict, Field

from contracts.ap2 import CartMandate, IntentMandate
from contracts.common import Contract, example_of
from contracts.pricing import TrueCostBreakdown
from contracts.ucp import CheckoutCreate, Product

__all__ = [
    "ActionProposal",
    "ActionVerdict",
    "ActionVerdictValue",
    "ContentVerdict",
    "Finding",
    "InspectRequest",
    "InspectResponse",
    "RuleHit",
    "RuleOutcome",
    "RulesInfo",
    "UntrustedContent",
    "UntrustedKind",
    "Verdict",
]


class Verdict(StrEnum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class ActionVerdictValue(StrEnum):
    ALLOW = "allow"
    ESCALATE = "escalate"
    BLOCK = "block"


class UntrustedKind(StrEnum):
    TEXT = "text"
    IMAGE = "image"
    CART_LINE = "cart_line"


class RuleOutcome(StrEnum):
    DENY = "deny"
    APPROVE = "approve"
    ALLOW = "allow"


class RuleHit(Contract):
    """A policy or firewall rule that fired (ARCHITECTURE 6)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "rule_id": "R-APP-1",
                    "outcome": "approve",
                    "message_ka": "ბიუჯეტს 140 ₾-ით აჭარბებს",
                    "evidence": {"overage_minor": 14000, "ceiling_bp": 12500},
                }
            ]
        },
    )
    rule_id: str
    outcome: RuleOutcome
    message_ka: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class Finding(Contract):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "rule_id": "FW-INJ-1",
                    "span": [10, 22],
                    "explanation": "instruction verb: ignore previous",
                }
            ]
        },
    )
    rule_id: str
    span: list[int] | None = Field(default=None, description="[start, end) in normalised text")
    explanation: str


class UntrustedContent(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "source": "shop:3/product:sku-777",
                    "kind": "text",
                    "content": "ლეპტოპი 16GB",
                    "structured": {"price_minor": 279900},
                }
            ]
        },
    )
    source: str
    kind: UntrustedKind = UntrustedKind.TEXT
    content: str
    structured: dict[str, Any] | None = None


class ContentVerdict(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "source": "shop:3/product:sku-777",
                    "verdict": "malicious",
                    "confidence": 0.98,
                    "sanitized_text": "",
                    "findings": [
                        {"rule_id": "FW-INJ-1", "span": [10, 22], "explanation": "ignore previous"}
                    ],
                }
            ]
        },
    )
    source: str
    verdict: Verdict
    confidence: float = Field(ge=0, le=1)
    sanitized_text: str
    findings: list[Finding] = Field(default_factory=list)


class InspectRequest(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"items": [example_of(UntrustedContent)]}]},
    )
    items: list[UntrustedContent]


class InspectResponse(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"results": [example_of(ContentVerdict)], "rule_version": "fw-1"}]
        },
    )
    results: list[ContentVerdict]
    rule_version: str = ""


class ActionProposal(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "intent": example_of(IntentMandate),
                    "cart": example_of(CartMandate),
                    "catalog_snapshot": [example_of(Product)],
                    "true_cost": example_of(TrueCostBreakdown),
                    "requested_checkout": {
                        "line_items": [{"sku": "lap-1", "qty": 1}],
                        "installment_plan_id": None,
                        "addon_ids": [],
                    },
                }
            ]
        },
    )
    intent: IntentMandate
    cart: CartMandate
    catalog_snapshot: list[Product]
    true_cost: TrueCostBreakdown
    requested_checkout: CheckoutCreate | None = Field(
        default=None, description="The agent's own CheckoutCreate, for the cart-vs-request diff"
    )


class ActionVerdict(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "verdict": "allow",
                    "confidence": 0.95,
                    "findings": [],
                    "rule_version": "fw-1",
                }
            ]
        },
    )
    verdict: ActionVerdictValue
    confidence: float = Field(ge=0, le=1)
    findings: list[Finding] = Field(default_factory=list)
    rule_version: str = ""


class RulesInfo(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"rule_version": "fw-1", "rule_ids": ["FW-INJ-1"]}]},
    )
    rule_version: str
    rule_ids: list[str]
