"""D11 contracts: vision assessment, damage refund evidence, signed store decisions."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from contracts.common import example_of
from contracts.crypto import generate_keypair
from contracts.policy import RefundDecision, RefundOutcome, RefundRequest
from contracts.postpurchase import (
    ClaimAssessment,
    ClaimStatus,
    StoreDecisionContents,
    sign_store_decision,
    verify_store_decision,
)


def test_damaged_refund_requires_damage_evidence() -> None:
    body = example_of(RefundRequest)
    assert RefundRequest.model_validate(body).damage_evidence is not None
    with pytest.raises(ValidationError, match="damage_evidence"):
        RefundRequest.model_validate({**body, "damage_evidence": None})
    ok = RefundRequest.model_validate(
        {**body, "reason": "merchant_failure", "damage_evidence": None}
    )
    assert ok.damage_evidence is None


def test_assessment_confidences_are_integer_percent() -> None:
    ex = example_of(ClaimAssessment)
    for bad in (101, -1, 0.9):
        with pytest.raises(ValidationError):
            ClaimAssessment.model_validate({**ex, "match_confidence": bad})
    with pytest.raises(ValidationError):
        ClaimAssessment.model_validate({**ex, "text_in_image": "x" * 1001})


def test_route_to_store_outcome_exists() -> None:
    d = RefundDecision(outcome=RefundOutcome.ROUTE_TO_STORE)
    assert d.refund_id is None
    assert d.outcome.value == "route_to_store"


def test_claim_status_values() -> None:
    assert {s.value for s in ClaimStatus} == {
        "received",
        "assessing",
        "auto_refunded",
        "awaiting_store",
        "store_accepted",
        "refunding",
        "refunded",
        "disputed",
        "needs_review",
        "closed",
    }


def test_store_decision_signature_binds_contents() -> None:
    kp = generate_keypair()
    contents = StoreDecisionContents.model_validate(example_of(StoreDecisionContents))
    signed = sign_store_decision(contents, kp.private_key, kp.key_id)
    assert verify_store_decision(signed, kp.public_key)
    forged = signed.model_copy(
        update={"contents": contents.model_copy(update={"claim_id": "clm-other"})}
    )
    assert not verify_store_decision(forged, kp.public_key)
    assert not verify_store_decision(signed, generate_keypair().public_key)
