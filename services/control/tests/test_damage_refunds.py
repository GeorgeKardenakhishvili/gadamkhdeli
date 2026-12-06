"""D11 damage refunds over HTTP: R-REF-AUTO (auto or route to store) and R-REF-STORE."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from contracts.ap2 import RefundMandate
from contracts.common import Money
from contracts.crypto import KeyPair, generate_keypair
from contracts.postpurchase import (
    StoreDecisionContents,
    StoreDecisionKind,
    sign_store_decision,
)

PP = {"x-service-token": "test-postpurchase-token"}
MOUSE = 32_900
LAPTOP = 200_000


def _completed(world: Any, price: int) -> tuple[str, str]:
    world.add_product(price=price)
    d = world.purchase(world.create_intent(), world.make_cart())
    world.payment_event(d["purchase_id"])
    full = world.full(d["purchase_id"])
    assert full["status"] == "completed"
    return d["purchase_id"], full["order_id"]


def _assessment(world: Any, **over: Any) -> dict[str, Any]:
    return {
        "status": "ok",
        "matches_order": True,
        "match_confidence": 95,
        "damage_visible": True,
        "damage_type": "casing_dent",
        "damage_confidence": 93,
        "text_in_image": "",
        "summary_ka": "ჩანს დაზიანება",
        "model": "VisionMOCK",
        "assessed_at": world.clock.now.isoformat(),
        **over,
    }


CLEAN = {"checked": True, "clean": True}


def _body(
    world: Any,
    order: str,
    amount: int,
    *,
    claim: str = "clm-1",
    basis: str = "auto_triage",
    key: str | None = None,
    assessment: dict[str, Any] | None = None,
    screening: dict[str, Any] | None = None,
    delivered_days_ago: float | None = 1,
    decision: dict[str, Any] | None = None,
) -> dict[str, Any]:
    delivered = (
        (world.clock.now - timedelta(days=delivered_days_ago)).isoformat()
        if delivered_days_ago is not None
        else None
    )
    return {
        "order_id": order,
        "amount": {"amount_minor": amount, "currency": "GEL"},
        "reason": "damaged",
        "evidence_ref": f"claim:{claim}",
        "idempotency_key": key or f"claim-{claim}-{basis}",
        "damage_evidence": {
            "claim_id": claim,
            "basis": basis,
            "photo_sha256": "ab" * 32,
            "assessment": assessment or _assessment(world),
            "screening": screening or CLEAN,
            "delivered_at": delivered,
            "store_decision": decision,
        },
    }


def _post(world: Any, body: dict[str, Any]) -> dict[str, Any]:
    r = world.client.post("/v1/refunds", json=body, headers=PP)
    assert r.status_code == 200, r.text
    return r.json()


def _ids(d: dict[str, Any]) -> list[str]:
    return [h["rule_id"] for h in d["reasons"]]


def _decision(
    world: Any,
    order: str,
    *,
    claim: str = "clm-1",
    kind: StoreDecisionKind = StoreDecisionKind.ACCEPTED,
    key: KeyPair | None = None,
    kid: str = "techno-k1",
    merchant: str = "techno",
    claimed: int = LAPTOP,
) -> dict[str, Any]:
    c = StoreDecisionContents(
        store_claim_id="sc-1",
        claim_id=claim,
        order_id=order,
        merchant_id=merchant,
        decision=kind,
        reason_ka="" if kind is StoreDecisionKind.ACCEPTED else "ფოტოზე სხვა ნივთია",
        decided_at=world.clock.now,
        claimed_amount=Money(amount_minor=claimed),
    )
    signed = sign_store_decision(c, (key or world.merchant_keys["techno"]).private_key, kid)
    return signed.model_dump(mode="json")


# ------------------------------------------------------------------ auto triage


def test_mouse_with_matching_damage_is_auto_refunded_and_signed(world: Any) -> None:
    pid, order = _completed(world, MOUSE)
    d = _post(world, _body(world, order, MOUSE))
    assert d["outcome"] == "approved", d
    assert _ids(d) == ["R-REF-AUTO", "R-REF-3"]
    assert d["refund_status"] == "approved"
    [raw] = world.refund_mandates
    assert RefundMandate.model_validate(raw).contents.reason.value == "damaged"
    full = world.full(pid)
    assert full["status"] == "refunded"
    assert full["refunded"]["amount_minor"] == MOUSE
    facts = d["purchase_facts"]
    assert facts["purchase_id"] == pid
    assert len(facts["cart_mandate_hash"]) == 64
    assert len(facts["payment_mandate_hash"]) == 64
    assert facts["payment_status"]
    assert "checkout_url" not in str(facts)
    assert {r["type"] for r in d["audit_refs"]} >= {"refund_decided"}
    decided = [
        e for e in world.client.get("/v1/audit?limit=1000").json() if e["type"] == "refund_decided"
    ][-1]
    assert decided["payload"]["claim_id"] == "clm-1"
    assert decided["payload"]["basis"] == "auto_triage"


def test_laptop_over_cap_routes_to_store_without_money(world: Any) -> None:
    pid, order = _completed(world, LAPTOP)
    d = _post(world, _body(world, order, LAPTOP))
    assert d["outcome"] == "route_to_store"
    assert d["refund_id"] is None
    assert _ids(d) == ["R-REF-AUTO-CAP"]
    assert d["reasons"][0]["evidence"]["cap_minor"] == 50_000
    assert d["purchase_facts"]["purchase_id"] == pid
    assert d["audit_refs"]
    assert world.refund_mandates == []
    assert world.full(pid)["status"] == "completed"
    decided = [
        e for e in world.client.get("/v1/audit?limit=1000").json() if e["type"] == "refund_decided"
    ][-1]
    assert decided["payload"]["outcome"] == "route_to_store"


def test_cap_boundary_is_inclusive(world: Any) -> None:
    _, order = _completed(world, 50_000)
    assert _post(world, _body(world, order, 50_000))["outcome"] == "approved"


def test_cap_boundary_plus_one_routes(world: Any) -> None:
    _, order = _completed(world, 50_001)
    assert _ids(_post(world, _body(world, order, 50_001))) == ["R-REF-AUTO-CAP"]


def test_wrong_product_routes_with_matches_order_reason(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    body = _body(world, order, MOUSE, assessment=_assessment(world, matches_order=False))
    d = _post(world, body)
    assert d["outcome"] == "route_to_store"
    assert _ids(d) == ["R-REF-AUTO-MATCH"]
    assert d["reasons"][0]["evidence"]["matches_order"] is False
    assert world.refund_mandates == []


def test_flagged_image_text_routes_to_store(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    fw = {"checked": True, "clean": False, "image_text_flagged": True, "rule_ids": ["FW-REF-1"]}
    d = _post(world, _body(world, order, MOUSE, screening=fw))
    assert _ids(d) == ["R-REF-AUTO-FW"]
    assert world.refund_mandates == []


def test_unavailable_assessment_routes_to_store(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    a = {"status": "unavailable", "model": "gpt-5.5", "assessed_at": world.clock.now.isoformat()}
    d = _post(world, _body(world, order, MOUSE, assessment=a))
    assert d["outcome"] == "route_to_store"
    assert {"R-REF-AUTO-ASSESS", "R-REF-AUTO-MATCH", "R-REF-AUTO-DAMAGE"} <= set(_ids(d))


def test_delivery_window_uses_controls_clock(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    d = _post(world, _body(world, order, MOUSE, delivered_days_ago=15))
    assert _ids(d) == ["R-REF-AUTO-WINDOW"]
    _, order2 = _completed(world, MOUSE)
    d2 = _post(world, _body(world, order2, MOUSE, claim="clm-2", delivered_days_ago=None))
    assert _ids(d2) == ["R-REF-AUTO-WINDOW"]


def test_second_claim_on_same_order_is_not_auto_refunded(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    first = _body(world, order, MOUSE, assessment=_assessment(world, damage_visible=False))
    assert _post(world, first)["outcome"] == "route_to_store"
    d = _post(world, _body(world, order, MOUSE, claim="clm-2"))
    assert _ids(d) == ["R-REF-AUTO-FIRST"]
    assert world.refund_mandates == []


def test_auto_refund_is_idempotent_per_key(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    a = _post(world, _body(world, order, MOUSE))
    b = _post(world, _body(world, order, MOUSE))
    assert a == b
    assert len(world.refund_mandates) == 1


def test_replay_reports_current_refund_status(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    world.refund_status = "pending"
    a = _post(world, _body(world, order, MOUSE))
    assert a["outcome"] == "approved"
    assert a["refund_status"] == "pending"
    again = _post(world, _body(world, order, MOUSE))
    assert again["refund_id"] == a["refund_id"]
    assert again["refund_status"] == "pending"
    assert len(world.refund_mandates) == 1


def test_route_to_store_replay_is_stable(world: Any) -> None:
    _, order = _completed(world, LAPTOP)
    a = _post(world, _body(world, order, LAPTOP))
    b = _post(world, _body(world, order, LAPTOP))
    assert a == b


# ------------------------------------------------------------------ store accepted


def _routed_laptop(world: Any) -> tuple[str, str]:
    pid, order = _completed(world, LAPTOP)
    assert _post(world, _body(world, order, LAPTOP))["outcome"] == "route_to_store"
    return pid, order


def test_store_accepted_refund_with_signed_decision(world: Any) -> None:
    pid, order = _routed_laptop(world)
    body = _body(world, order, LAPTOP, basis="store_accepted", decision=_decision(world, order))
    d = _post(world, body)
    assert d["outcome"] == "approved", d
    assert _ids(d) == ["R-REF-STORE", "R-REF-3"]
    assert d["refund_status"] == "approved"
    assert world.full(pid)["status"] == "refunded"
    assert len(world.refund_mandates) == 1
    assert _post(world, body) == d  # idempotent


def test_store_accepted_without_prior_routing_is_denied(world: Any) -> None:
    _, order = _completed(world, LAPTOP)
    body = _body(world, order, LAPTOP, basis="store_accepted", decision=_decision(world, order))
    d = _post(world, body)
    assert d["outcome"] == "denied"
    assert d["reasons"][0]["evidence"]["reason"] == "claim_not_routed_to_store"
    assert world.refund_mandates == []


def test_store_accepted_refused_for_bad_decisions(world: Any) -> None:
    _, order = _routed_laptop(world)
    other: KeyPair = generate_keypair()
    bad = {
        "missing_store_decision": None,
        "bad_store_signature": _decision(world, order, key=other),
        "unknown_store_key": _decision(world, order, kid="evil-k1"),
        "store_did_not_accept": _decision(world, order, kind=StoreDecisionKind.DISPUTED),
        "decision_for_another_claim": _decision(world, order, claim="clm-other"),
    }
    for i, (why, dec) in enumerate(bad.items()):
        body = _body(world, order, LAPTOP, basis="store_accepted", decision=dec, key=f"k-{i}")
        d = _post(world, body)
        assert d["outcome"] == "denied", why
        assert _ids(d) == ["R-REF-STORE"], why
        assert d["reasons"][0]["evidence"]["reason"] == why
    assert world.refund_mandates == []


def test_store_accepted_still_capped_by_r_ref_1(world: Any) -> None:
    _, order = _routed_laptop(world)
    dec = _decision(world, order, claimed=LAPTOP + 1)
    d = _post(world, _body(world, order, LAPTOP + 1, basis="store_accepted", decision=dec))
    assert d["outcome"] == "denied"
    assert _ids(d) == ["R-REF-1"]  # checked first, before the store decision
    assert world.refund_mandates == []


def test_store_accepted_amount_must_equal_claimed_amount(world: Any) -> None:
    _, order = _routed_laptop(world)
    dec = _decision(world, order)  # the shop accepted LAPTOP
    d = _post(world, _body(world, order, LAPTOP - 1, basis="store_accepted", decision=dec))
    assert d["outcome"] == "denied"
    assert d["reasons"][0]["evidence"]["reason"] == "amount_differs_from_store_decision"
    assert world.refund_mandates == []


# ------------------------------------------------- per-claim enforcement (damage_claims)


def test_two_keys_on_one_claim_give_exactly_one_refund_mandate(world: Any) -> None:
    """The idempotency key is derived from claim_id:basis; caller keys cannot fork it."""
    pid, order = _completed(world, MOUSE)
    world.add_product(price=MOUSE)  # irrelevant second listing, same order captured once
    a = _post(world, _body(world, order, MOUSE // 2, key="caller-key-A"))
    b = _post(world, _body(world, order, MOUSE // 2, key="caller-key-B"))
    assert a["outcome"] == b["outcome"] == "approved"
    assert a["refund_id"] == b["refund_id"]
    assert len(world.refund_mandates) == 1
    assert world.full(pid)["refunded"]["amount_minor"] == MOUSE // 2


def test_auto_then_store_basis_on_same_claim_gives_one_refund(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    a = _post(world, _body(world, order, MOUSE))
    assert a["outcome"] == "approved"
    dec = _decision(world, order, claimed=MOUSE)
    b = _post(world, _body(world, order, MOUSE, basis="store_accepted", decision=dec))
    assert b["refund_id"] == a["refund_id"]
    assert len(world.refund_mandates) == 1


def test_replayed_store_decision_gives_no_second_refund(world: Any) -> None:
    pid, order = _completed(world, LAPTOP)
    # Route with a partial amount so R-REF-1 alone would allow a second redemption.
    assert _post(world, _body(world, order, 50_001))["outcome"] == "route_to_store"
    dec = _decision(world, order, claimed=50_001)
    body = _body(world, order, 50_001, basis="store_accepted", decision=dec)
    first = _post(world, body)
    assert first["outcome"] == "approved"
    for key in ("replay-1", "replay-2"):
        again = _post(world, {**body, "idempotency_key": key})
        assert again["refund_id"] == first["refund_id"]
    assert len(world.refund_mandates) == 1
    assert world.full(pid)["refunded"]["amount_minor"] == 50_001
    row = world.svc.store.damage_claim("clm-1")
    assert row.refund_id == first["refund_id"]
    assert row.store_decision_sig == dec["merchant_signature"]


def test_reevaluation_after_refund_leaves_routing_unchanged(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    a = _post(world, _body(world, order, MOUSE))
    assert a["outcome"] == "approved"
    # Same claim re-submitted with evidence that would route it: the refund stands.
    worse = _assessment(world, matches_order=False)
    b = _post(world, _body(world, order, MOUSE, key="other", assessment=worse))
    assert b["outcome"] == "approved"
    assert b["refund_id"] == a["refund_id"]
    assert world.svc.store.damage_claim("clm-1").routing == "auto_refund"
    assert len(world.refund_mandates) == 1


def test_routed_claim_never_flips_to_auto(world: Any) -> None:
    _, order = _completed(world, MOUSE)
    low = _assessment(world, damage_confidence=10)
    assert _post(world, _body(world, order, MOUSE, assessment=low))["outcome"] == "route_to_store"
    # A later perfect assessment for the same claim cannot turn it into an auto refund.
    d = _post(world, _body(world, order, MOUSE, key="again"))
    assert d["outcome"] == "route_to_store"
    assert world.svc.store.damage_claim("clm-1").routing == "route_to_store"
    assert world.refund_mandates == []
