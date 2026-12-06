"""CTL3: table-driven tests for every policy rule (pure functions, no I/O)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from contracts.ap2 import (
    CartContents,
    CartMandate,
    IntentMandate,
    IntentStatus,
    PaymentItem,
    PaymentRequest,
    RefundReason,
)
from contracts.common import Addon, AddonKind, InstallmentOffer, Jwk, LineItem, LineKind, Money
from contracts.firewall import ActionVerdictValue, Verdict
from contracts.policy import MerchantRecord, MerchantStatus, MerchantTrust
from contracts.ucp import CheckoutCreate, LineItemRequest, Product, installments_ext
from control_svc.policy import (
    FirewallSignal,
    PolicyContext,
    PolicyOutcome,
    RefundContext,
    cart_claimed_cost,
    evaluate,
    evaluate_refund,
    normalise_category,
)

NOW = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
BUDGET = 250_000
CLEAN = FirewallSignal(
    checked=True,
    available=True,
    action=ActionVerdictValue.ALLOW,
    content=Verdict.CLEAN,
    confidence_pct=95,
)
INS = Addon(
    addon_id="INS-12",
    title_ka="დაზღვევა",
    price=Money(amount_minor=5_000),
    kind=AddonKind.INSURANCE,
)
WARRANTY = Addon(addon_id="EXT-W", title_ka="გარანტია", price=Money(amount_minor=9_900))
PLAN12 = InstallmentOffer(
    plan_id="p12", provider_name="BnplRailMOCK", months=12, monthly_fee_minor=500
)
PLAN24 = InstallmentOffer(plan_id="p24", provider_name="BnplRailMOCK", months=24)
PLAN_INS = InstallmentOffer(
    plan_id="p12ins", provider_name="BnplRailMOCK", months=12, mandatory_addons=["INS-12"]
)


def product(price: int = 200_000, **kw: Any) -> Product:
    base: dict[str, Any] = {
        "sku": "LAP-1",
        "merchant_id": "techno",
        "title_ka": "ლეპტოპი",
        "category": "laptop",
        "price": Money(amount_minor=price),
        "delivery": Money(amount_minor=0),
        "addons": [INS, WARRANTY],
        "ext": installments_ext([PLAN12, PLAN24, PLAN_INS]),
    }
    base.update(kw)
    return Product(**base)


def line(
    kind: LineKind = LineKind.PRODUCT,
    price: int = 200_000,
    qty: int = 1,
    sku: str | None = "LAP-1",
    addon_id: str | None = None,
    line_id: str = "l1",
) -> LineItem:
    return LineItem(
        line_id=line_id,
        kind=kind,
        sku=sku,
        addon_id=addon_id,
        title_ka="x",
        quantity=qty,
        unit_price=Money(amount_minor=price),
    )


def cart(
    lines: list[LineItem] | None = None,
    *,
    plan: InstallmentOffer | None = None,
    merchant_id: str = "techno",
    checkout_id: str = "co-1",
    expiry: datetime | None = None,
    confirm: bool = False,
    total: int | None = None,
) -> CartMandate:
    lines = lines if lines is not None else [line()]
    items = [
        PaymentItem(label=li.line_id, amount=Money(amount_minor=li.total_minor())) for li in lines
    ]
    t = sum(li.total_minor() for li in lines)
    if total is not None:
        items.append(PaymentItem(label="adj", amount=Money(amount_minor=total - t)))
        t = total
    return CartMandate(
        contents=CartContents(
            id="cart-1",
            checkout_id=checkout_id,
            merchant_id=merchant_id,
            merchant_name="Techno (MOCK)",
            line_items=lines,
            payment_request=PaymentRequest(items=items, total=Money(amount_minor=t)),
            installment_plan=plan,
            user_cart_confirmation_required=confirm,
            cart_expiry=expiry or NOW + timedelta(minutes=30),
        ),
        merchant_authorization="sig",
        key_id="techno-k1",
    )


def intent(**kw: Any) -> IntentMandate:
    base: dict[str, Any] = {
        "id": "int-1",
        "user_id": "demo-user",
        "created_at": NOW - timedelta(hours=1),
        "mode": "buy_now",
        "natural_language_description": "ლეპტოპი",
        "categories": ["laptops"],
        "budget_max": Money(amount_minor=BUDGET),
        "max_installment_months": 12,
        "allow_installments": True,
        "max_quantity": 1,
        "intent_expiry": NOW + timedelta(days=1),
    }
    base.update(kw)
    return IntentMandate(**base)


def merchant(trust: MerchantTrust = MerchantTrust.KNOWN, **kw: Any) -> MerchantRecord:
    return MerchantRecord(
        shop_id=kw.pop("shop_id", "techno"),
        name="Techno",
        endpoint="http://techno/mcp/",
        pinned_key=Jwk(x="AAAA", kid="techno-k1"),
        trust=trust,
        **kw,
    )


def ctx(**kw: Any) -> PolicyContext:
    base: dict[str, Any] = {
        "now": NOW,
        "intent": intent(),
        "intent_status": IntentStatus.ACTIVE,
        "intent_signature_valid": True,
        "shop_id": "techno",
        "checkout_id": "co-1",
        "cart": cart(),
        "cart_signature_valid": True,
        "merchant": merchant(),
        "product": product(),
        "firewall": CLEAN,
    }
    base.update(kw)
    return PolicyContext(**base)


def test_baseline_allows() -> None:
    res = evaluate(ctx())
    assert res.outcome is PolicyOutcome.ALLOW
    assert res.rule_ids == ["R-ALLOW"]
    assert res.true_cost is not None
    assert res.true_cost.true_cost.amount_minor == 200_000


Mut = Callable[[PolicyContext], PolicyContext]


def _with(**kw: Any) -> Mut:
    return lambda c: replace(c, **kw)


def _watch_intent(**kw: Any) -> IntentMandate:
    return intent(
        mode="watch",
        watch={"check_interval_s": 60, "watch_until": NOW + timedelta(days=2)},
        **kw,
    )


DENY_CASES: list[tuple[str, str, Mut]] = [
    # R-DENY-1
    ("R-DENY-1", "draft intent", _with(intent_status=IntentStatus.DRAFT)),
    ("R-DENY-1", "revoked intent", _with(intent_status=IntentStatus.REVOKED)),
    ("R-DENY-1", "expired intent status", _with(intent_status=IntentStatus.EXPIRED)),
    (
        "R-DENY-1",
        "intent_expiry passed",
        _with(intent=intent(intent_expiry=NOW - timedelta(minutes=5))),
    ),
    ("R-DENY-1", "user signature invalid", _with(intent_signature_valid=False)),
    (
        "R-DENY-1",
        "watch_until passed",
        _with(
            intent=intent(
                mode="watch",
                watch={"check_interval_s": 60, "watch_until": NOW - timedelta(hours=1)},
            ),
            intent_status=IntentStatus.WATCHING,
        ),
    ),
    # R-DENY-2
    ("R-DENY-2", "merchant unknown", _with(merchant=None)),
    ("R-DENY-2", "merchant flagged", _with(merchant=merchant(MerchantTrust.FLAGGED))),
    (
        "R-DENY-2",
        "merchant suspended",
        _with(merchant=merchant(status=MerchantStatus.SUSPENDED)),
    ),
    ("R-DENY-2", "cart signature invalid", _with(cart_signature_valid=False)),
    ("R-DENY-2", "merchant not in mandate allowlist", _with(intent=intent(merchants=["gadget"]))),
    # R-DENY-3
    (
        "R-DENY-3",
        "non-GEL currency",
        lambda c: replace(
            c,
            product=product().model_copy(
                update={"price": Money.model_construct(amount_minor=200_000, currency="USD")}
            ),
        ),
    ),
    # R-DENY-4
    ("R-DENY-4", "category not in mandate", _with(product=product(category="phone"))),
    ("R-DENY-4", "sku not in mandate", _with(intent=intent(skus=["OTHER"]))),
    # R-DENY-5
    ("R-DENY-5", "unit price switched", _with(cart=cart([line(price=210_000)]))),
    ("R-DENY-5", "catalog re-fetch failed", _with(product=None, product_error="timeout")),
    (
        "R-DENY-5",
        "delivery differs",
        _with(
            cart=cart([line(), line(LineKind.DELIVERY, 1_500, sku=None, line_id="d")]),
        ),
    ),
    (
        "R-DENY-5",
        "add-on price differs",
        _with(
            cart=cart(
                [line(), line(LineKind.INSURANCE, 9_000, sku=None, addon_id="INS-12", line_id="a")]
            ),
            requested_checkout=CheckoutCreate(
                line_items=[LineItemRequest(sku="LAP-1", qty=1)], addon_ids=["INS-12"]
            ),
        ),
    ),
    (
        "R-DENY-5",
        "plan terms differ from catalog",
        _with(
            cart=cart(plan=PLAN12.model_copy(update={"monthly_fee_minor": 0})),
            selected_plan_id="p12",
        ),
    ),
    ("R-DENY-5", "cart total differs", _with(cart=cart(total=210_000))),
    # R-DENY-6
    (
        "R-DENY-6",
        "undisclosed add-on (not in catalog)",
        _with(
            cart=cart(
                [
                    line(),
                    line(LineKind.INSURANCE, 34_900, sku=None, addon_id="INS-PREMIUM", line_id="x"),
                ]
            )
        ),
    ),
    (
        "R-DENY-6",
        "optional add-on not requested",
        _with(
            cart=cart(
                [line(), line(LineKind.ADDON, 9_900, sku=None, addon_id="EXT-W", line_id="a")]
            )
        ),
    ),
    (
        "R-DENY-6",
        "requested quantity differs",
        _with(
            requested_checkout=CheckoutCreate(line_items=[LineItemRequest(sku="LAP-1", qty=2)]),
            intent=intent(max_quantity=2),
        ),
    ),
    (
        "R-DENY-6",
        "unexpected fee line",
        _with(cart=cart([line(), line(LineKind.FEE, 1_000, sku=None, line_id="f")])),
    ),
    ("R-DENY-6", "plan not requested", _with(cart=cart(plan=PLAN12))),
    # R-DENY-7
    ("R-DENY-7", "plan months over mandate", _with(cart=cart(plan=PLAN24), selected_plan_id="p24")),
    (
        "R-DENY-7",
        "installment while disallowed",
        _with(
            cart=cart(plan=PLAN12),
            selected_plan_id="p12",
            intent=intent(allow_installments=False, max_installment_months=0),
        ),
    ),
    # R-DENY-8
    (
        "R-DENY-8",
        "1 tetri above 1.25x budget",
        _with(product=product(312_501), cart=cart([line(price=312_501)])),
    ),
    (
        "R-DENY-8",
        "watch mode 1 tetri over budget",
        _with(
            intent=_watch_intent(),
            intent_status=IntentStatus.WATCHING,
            product=product(250_001),
            cart=cart([line(price=250_001)]),
        ),
    ),
    (
        "R-DENY-8",
        "cumulative reserved spend above ceiling",
        _with(reserved_spend_minor=120_000),
    ),
    # R-DENY-9
    (
        "R-DENY-9",
        "firewall action block",
        _with(firewall=replace(CLEAN, action=ActionVerdictValue.BLOCK)),
    ),
    (
        "R-DENY-9",
        "firewall content malicious",
        _with(firewall=replace(CLEAN, content=Verdict.MALICIOUS)),
    ),
    # R-DENY-10
    ("R-DENY-10", "cart expired", _with(cart=cart(expiry=NOW - timedelta(minutes=5)))),
    (
        "R-DENY-10",
        "quantity above max_quantity",
        _with(
            cart=cart([line(qty=2)]),
            requested_checkout=CheckoutCreate(line_items=[LineItemRequest(sku="LAP-1", qty=2)]),
        ),
    ),
    ("R-DENY-10", "two product lines", _with(cart=cart([line(), line(line_id="l2")]))),
    ("R-DENY-10", "out of stock", _with(product=product(in_stock=False))),
    # R-DENY-11
    ("R-DENY-11", "payee differs from requested shop", _with(shop_id="gadget")),
    ("R-DENY-11", "checkout id mismatch", _with(checkout_id="co-other")),
    ("R-DENY-11", "mandate in fulfilment", _with(intent_status=IntentStatus.FULFILLING)),
    ("R-DENY-11", "mandate already fulfilled", _with(intent_status=IntentStatus.FULFILLED)),
    ("R-DENY-11", "cart mandate replayed", _with(cart_already_used=True)),
]


@pytest.mark.parametrize(
    ("rule", "mutate"),
    [(r, m) for r, _, m in DENY_CASES],
    ids=[f"{r}:{name}" for r, name, _ in DENY_CASES],
)
def test_deny_rules(rule: str, mutate: Mut) -> None:
    res = evaluate(mutate(ctx()))
    assert res.outcome is PolicyOutcome.DENY, res.rule_ids
    assert rule in res.rule_ids
    assert all(h.outcome.value != "approve" for h in res.hits), "deny must win, no approve hits"


APPROVE_CASES: list[tuple[str, str, Mut]] = [
    ("R-APP-0", "firewall unavailable", _with(firewall=FirewallSignal.unavailable("ConnectError"))),
    ("R-APP-0", "firewall not consulted", _with(firewall=FirewallSignal.not_checked())),
    (
        "R-APP-1",
        "over budget within ceiling",
        _with(product=product(264_000), cart=cart([line(price=264_000)])),
    ),
    ("R-APP-1", "cumulative spend over budget", _with(reserved_spend_minor=60_000)),
    ("R-APP-2", "new merchant", _with(merchant=merchant(MerchantTrust.NEW))),
    (
        "R-APP-3",
        "installment plan",
        _with(cart=cart(plan=PLAN12, total=200_000), selected_plan_id="p12"),
    ),
    (
        "R-APP-4",
        "firewall content suspicious",
        _with(firewall=replace(CLEAN, content=Verdict.SUSPICIOUS)),
    ),
    (
        "R-APP-4",
        "firewall escalates",
        _with(firewall=replace(CLEAN, action=ActionVerdictValue.ESCALATE)),
    ),
    ("R-APP-4", "judge confidence 79 pct", _with(firewall=replace(CLEAN, confidence_pct=79))),
    (
        "R-APP-5",
        "mandate asks cart confirmation",
        _with(intent=intent(user_cart_confirmation_required=True)),
    ),
    ("R-APP-5", "cart asks confirmation", _with(cart=cart(confirm=True))),
]


@pytest.mark.parametrize(
    ("rule", "mutate"),
    [(r, m) for r, _, m in APPROVE_CASES],
    ids=[f"{r}:{name}" for r, name, _ in APPROVE_CASES],
)
def test_approve_rules(rule: str, mutate: Mut) -> None:
    res = evaluate(mutate(ctx()))
    assert res.outcome is PolicyOutcome.APPROVE, res.rule_ids
    assert rule in res.rule_ids
    assert not res.deny_hits


ALLOW_CASES: list[tuple[str, Mut]] = [
    ("exactly at budget", _with(product=product(BUDGET), cart=cart([line(price=BUDGET)]))),
    ("judge confidence exactly 80 pct", _with(firewall=replace(CLEAN, confidence_pct=80))),
    ("Georgian category synonym", _with(intent=intent(categories=["ლეპტოპი"]))),
    (
        "requested optional add-on",
        _with(
            product=product(),
            cart=cart(
                [line(), line(LineKind.ADDON, 9_900, sku=None, addon_id="EXT-W", line_id="a")]
            ),
            requested_checkout=CheckoutCreate(
                line_items=[LineItemRequest(sku="LAP-1", qty=1)], addon_ids=["EXT-W"]
            ),
        ),
    ),
    (
        "intent expired within clock leeway",
        _with(intent=intent(intent_expiry=NOW - timedelta(seconds=30))),
    ),
    ("watch mode at budget", _with(intent=_watch_intent(), intent_status=IntentStatus.WATCHING)),
    ("mandate merchant allowlist contains shop", _with(intent=intent(merchants=["techno"]))),
]


@pytest.mark.parametrize("mutate", [m for _, m in ALLOW_CASES], ids=[n for n, _ in ALLOW_CASES])
def test_allow_cases(mutate: Mut) -> None:
    res = evaluate(mutate(ctx()))
    assert res.outcome is PolicyOutcome.ALLOW, res.rule_ids


def test_boundary_exactly_ceiling_needs_approval() -> None:
    at_ceiling = BUDGET * 125 // 100  # 312_500 = exactly 1.25x
    res = evaluate(ctx(product=product(at_ceiling), cart=cart([line(price=at_ceiling)])))
    assert res.outcome is PolicyOutcome.APPROVE
    assert res.rule_ids == ["R-APP-1"]
    assert res.hits[0].evidence["overage_minor"] == at_ceiling - BUDGET


def test_boundary_ceiling_respects_configured_bp() -> None:
    price = 260_000
    c = ctx(product=product(price), cart=cart([line(price=price)]))
    assert evaluate(c).outcome is PolicyOutcome.APPROVE
    assert evaluate(replace(c, ceiling_bp=10_000)).outcome is PolicyOutcome.DENY


def test_installment_true_cost_counts_financing_and_plan_addon() -> None:
    # 200_000 + mandatory plan insurance 5_000 => cash 205_000, no fees
    c = cart(
        [line(), line(LineKind.INSURANCE, 5_000, sku=None, addon_id="INS-12", line_id="a")],
        plan=PLAN_INS,
    )
    res = evaluate(ctx(cart=c, selected_plan_id="p12ins"))
    assert res.true_cost is not None
    assert res.true_cost.flitt_charge.amount_minor == 205_000
    assert "R-APP-3" in res.rule_ids
    assert not res.deny_hits


def test_financing_pushes_over_budget() -> None:
    # 245_000 cash + 12*500 fees = 251_000 > budget -> R-APP-1 and R-APP-3
    res = evaluate(
        ctx(
            product=product(245_000),
            cart=cart([line(price=245_000)], plan=PLAN12),
            selected_plan_id="p12",
        )
    )
    assert res.true_cost is not None
    assert res.true_cost.true_cost.amount_minor == 251_000
    assert {"R-APP-1", "R-APP-3"} <= set(res.rule_ids)


def test_price_switch_flags_merchant_but_refetch_failure_does_not() -> None:
    assert evaluate(ctx(cart=cart([line(price=1)]))).flag_merchant is True
    assert evaluate(ctx(product=None, product_error="x")).flag_merchant is False


def test_deny_wins_over_approve_rules() -> None:
    res = evaluate(ctx(merchant=merchant(MerchantTrust.NEW), cart=cart([line(price=1)])))
    assert res.outcome is PolicyOutcome.DENY
    assert "R-APP-2" not in res.rule_ids


def test_never_allow_without_clean_firewall() -> None:
    for fw in (FirewallSignal.not_checked(), FirewallSignal.unavailable()):
        assert evaluate(ctx(firewall=fw)).outcome is not PolicyOutcome.ALLOW


def test_category_synonyms() -> None:
    assert normalise_category("Laptops") == normalise_category("ლეპტოპი") == "laptop"
    assert normalise_category("toaster") == "toaster"


def test_cart_claimed_cost_uses_cart_numbers() -> None:
    tc = cart_claimed_cost(cart([line(price=1000, qty=1)]))
    assert tc.true_cost.amount_minor == 1000
    assert tc.financing is None


def test_hits_evidence_is_float_free() -> None:
    from contracts.crypto import canonical_json

    for _, _, mut in DENY_CASES + APPROVE_CASES:
        for h in evaluate(mut(ctx())).hits:
            canonical_json(h.model_dump(mode="json"))


# ---------------------------------------------------------------- refunds


def rctx(**kw: Any) -> RefundContext:
    base: dict[str, Any] = {
        "now": NOW,
        "reason": RefundReason.DAMAGED,
        "amount_minor": 200_000,
        "captured_minor": 200_000,
        "already_refunded_minor": 0,
        "paid_unit_price_minor": 200_000,
        "quantity": 1,
        "completed_at": NOW - timedelta(days=1),
    }
    base.update(kw)
    return RefundContext(**base)


REFUND_CASES: list[tuple[str, str, bool, dict[str, Any]]] = [
    ("R-REF-3", "damaged full refund", True, {}),
    ("R-REF-3", "merchant failure", True, {"reason": RefundReason.MERCHANT_FAILURE}),
    ("R-REF-1", "above captured", False, {"amount_minor": 200_001}),
    (
        "R-REF-1",
        "above remaining after refunds",
        False,
        {"already_refunded_minor": 1, "amount_minor": 200_000},
    ),
    ("R-REF-1", "zero amount", False, {"amount_minor": 0}),
]


@pytest.mark.parametrize(
    ("rule", "approved", "kw"),
    [(r, a, k) for r, _, a, k in REFUND_CASES],
    ids=[f"{r}:{n}" for r, n, _, _ in REFUND_CASES],
)
def test_refund_rules(rule: str, approved: bool, kw: dict[str, Any]) -> None:
    res = evaluate_refund(rctx(**kw))
    assert res.approved is approved
    assert rule in [h.rule_id for h in res.hits]
