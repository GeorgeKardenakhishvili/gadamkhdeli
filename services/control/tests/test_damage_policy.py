"""R-REF-AUTO rule matrix (D11): every condition on its own routes a damage claim to the store."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from contracts.firewall import RuleOutcome
from contracts.postpurchase import (
    AssessmentStatus,
    ClaimAssessment,
    ClaimScreening,
    DamageType,
)
from control_svc.policy import DamageAutoContext, evaluate_damage_auto

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def _assessment(**over: Any) -> ClaimAssessment:
    base: dict[str, Any] = {
        "status": AssessmentStatus.OK,
        "matches_order": True,
        "match_confidence": 95,
        "damage_visible": True,
        "damage_type": DamageType.CASING_DENT,
        "damage_confidence": 92,
        "text_in_image": "",
        "summary_ka": "ჩანს დაზიანება",
        "model": "VisionMOCK",
        "assessed_at": NOW,
    }
    return ClaimAssessment(**{**base, **over})


CLEAN = ClaimScreening(checked=True, clean=True)


def _ctx(**over: Any) -> DamageAutoContext:
    base = DamageAutoContext(
        now=NOW,
        amount_minor=32_900,
        assessment=_assessment(),
        screening=CLEAN,
        delivered_at=NOW - timedelta(days=2),
        first_claim=True,
        cap_minor=50_000,
        min_match_pct=85,
        min_damage_pct=85,
        window_days=14,
    )
    return replace(base, **over)


def test_all_conditions_hold_auto_refund() -> None:
    res = evaluate_damage_auto(_ctx())
    assert res.auto_refund is True
    assert [h.rule_id for h in res.hits] == ["R-REF-AUTO"]
    assert res.hits[0].outcome is RuleOutcome.ALLOW


@pytest.mark.parametrize(
    ("over", "rule_id"),
    [
        ({"assessment": _assessment(status=AssessmentStatus.UNAVAILABLE)}, "R-REF-AUTO-ASSESS"),
        ({"assessment": _assessment(matches_order=False)}, "R-REF-AUTO-MATCH"),
        ({"assessment": _assessment(match_confidence=84)}, "R-REF-AUTO-MATCH"),
        ({"assessment": _assessment(damage_visible=False)}, "R-REF-AUTO-DAMAGE"),
        ({"assessment": _assessment(damage_confidence=84)}, "R-REF-AUTO-DAMAGE"),
        ({"assessment": _assessment(damage_type=DamageType.UNCLEAR)}, "R-REF-AUTO-DAMAGE"),
        ({"assessment": _assessment(damage_type=DamageType.NONE)}, "R-REF-AUTO-DAMAGE"),
        ({"screening": ClaimScreening(checked=True, clean=False, image_text_flagged=True)},
         "R-REF-AUTO-FW"),
        ({"screening": ClaimScreening(checked=False, clean=False)}, "R-REF-AUTO-FW"),
        ({"first_claim": False}, "R-REF-AUTO-FIRST"),
        ({"delivered_at": None}, "R-REF-AUTO-WINDOW"),
        ({"delivered_at": NOW - timedelta(days=14, seconds=1)}, "R-REF-AUTO-WINDOW"),
        ({"delivered_at": NOW + timedelta(hours=1)}, "R-REF-AUTO-WINDOW"),
        ({"amount_minor": 50_001}, "R-REF-AUTO-CAP"),
    ],
)  # fmt: skip
def test_each_failed_condition_alone_routes_to_store(over: dict[str, Any], rule_id: str) -> None:
    res = evaluate_damage_auto(_ctx(**over))
    assert res.auto_refund is False
    assert [h.rule_id for h in res.hits] == [rule_id]
    assert res.hits[0].outcome is RuleOutcome.DENY
    assert res.hits[0].evidence["condition"]
    assert res.hits[0].message_ka


def test_boundaries_are_inclusive() -> None:
    edge = _ctx(
        amount_minor=50_000,
        delivered_at=NOW - timedelta(days=14),
        assessment=_assessment(match_confidence=85, damage_confidence=85),
    )
    assert evaluate_damage_auto(edge).auto_refund is True


def test_every_failure_is_listed_not_just_the_first() -> None:
    res = evaluate_damage_auto(
        _ctx(
            assessment=_assessment(matches_order=False, damage_visible=False),
            amount_minor=200_000,
            first_claim=False,
        )
    )
    assert {h.rule_id for h in res.hits} == {
        "R-REF-AUTO-MATCH",
        "R-REF-AUTO-DAMAGE",
        "R-REF-AUTO-FIRST",
        "R-REF-AUTO-CAP",
    }


def test_wrong_product_reason_names_matches_order() -> None:
    res = evaluate_damage_auto(_ctx(assessment=_assessment(matches_order=False)))
    ev = res.hits[0].evidence
    assert ev["condition"] == "matches_order"
    assert ev["matches_order"] is False
