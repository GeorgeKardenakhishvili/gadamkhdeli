"""Pure true-cost computation (ARCHITECTURE 1.1). Integer tetri only, no I/O."""

# pyright: reportArgumentType=false

from __future__ import annotations

from collections.abc import Sequence
from decimal import ROUND_HALF_UP, Decimal

from pydantic import ConfigDict

from contracts.common import Addon, Contract, InstallmentOffer, Money
from contracts.ucp import Product

__all__ = ["AddonCharge", "FinancingBreakdown", "TrueCostBreakdown", "true_cost", "true_cost_parts"]

_M = {"amount_minor": 0, "currency": "GEL"}


def _m(n: int) -> dict[str, object]:
    return {**_M, "amount_minor": n}


class AddonCharge(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "addon_id": "ins-1",
                    "title_ka": "დაზღვევა",
                    "amount": _m(12000),
                    "mandatory": True,
                }
            ]
        },
    )
    addon_id: str
    title_ka: str
    amount: Money
    mandatory: bool


class FinancingBreakdown(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "plan_id": "bnpl-12",
                    "months": 12,
                    "down_payment": _m(0),
                    "upfront_fee": _m(1000),
                    "monthly_fee_total": _m(30000),
                    "interest": _m(0),
                    "total": _m(31000),
                    "apr_bp": 0,
                }
            ]
        },
    )
    plan_id: str
    months: int
    down_payment: Money
    upfront_fee: Money
    monthly_fee_total: Money
    interest: Money
    total: Money
    apr_bp: int


class TrueCostBreakdown(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "unit_price": _m(250000),
                    "quantity": 1,
                    "items_total": _m(250000),
                    "delivery": _m(1500),
                    "addons": [
                        {
                            "addon_id": "ins-1",
                            "title_ka": "დაზღვევა",
                            "amount": _m(12000),
                            "mandatory": True,
                        }
                    ],
                    "addons_total": _m(12000),
                    "cash_part": _m(263500),
                    "financing": None,
                    "financing_cost": _m(0),
                    "true_cost": _m(263500),
                    "flitt_charge": _m(263500),
                }
            ]
        },
    )
    unit_price: Money
    quantity: int
    items_total: Money
    delivery: Money
    addons: list[AddonCharge]
    addons_total: Money
    cash_part: Money
    financing: FinancingBreakdown | None = None
    financing_cost: Money
    true_cost: Money
    flitt_charge: Money


def _interest(principal: int, apr_bp: int, months: int) -> int:
    if principal <= 0 or apr_bp == 0:
        return 0
    r = Decimal(apr_bp) / Decimal(10_000) / Decimal(12)
    payment = Decimal(principal) * r / (1 - (1 + r) ** -months)
    return int((payment * months - principal).quantize(Decimal(1), rounding=ROUND_HALF_UP))


def true_cost_parts(
    *,
    unit_price_minor: int,
    quantity: int,
    delivery_minor: int,
    addons: Sequence[Addon],
    addon_ids: Sequence[str] = (),
    plan: InstallmentOffer | None = None,
) -> TrueCostBreakdown:
    """cash_part = unit*qty + delivery + add-ons (selected, product-mandatory, plan-mandatory,
    each per unit); financing = upfront + months*monthly + amortised interest on
    (cash_part - down_payment). true_cost = cash_part + financing; Flitt charges cash_part."""
    by_id = {a.addon_id: a for a in addons}
    for aid in addon_ids:
        if aid not in by_id:
            raise ValueError(f"unknown addon: {aid}")
    chosen: set[str] = set(addon_ids) | {a.addon_id for a in addons if a.mandatory}
    if plan is not None:
        for aid in plan.mandatory_addons:
            if aid not in by_id:
                raise ValueError(f"unknown addon required by plan: {aid}")
        chosen |= set(plan.mandatory_addons)
    charges = [
        AddonCharge(
            addon_id=a.addon_id,
            title_ka=a.title_ka,
            amount=Money(amount_minor=a.price.amount_minor * quantity),
            mandatory=a.mandatory or (plan is not None and a.addon_id in plan.mandatory_addons),
        )
        for a in addons
        if a.addon_id in chosen
    ]
    items_total = unit_price_minor * quantity
    addons_total = sum(c.amount.amount_minor for c in charges)
    cash_part = items_total + delivery_minor + addons_total
    financing: FinancingBreakdown | None = None
    financing_cost = 0
    if plan is not None:
        if plan.down_payment_minor > cash_part:
            raise ValueError("down payment exceeds the cash part")
        monthly_total = plan.months * plan.monthly_fee_minor
        interest = _interest(cash_part - plan.down_payment_minor, plan.apr_bp, plan.months)
        financing_cost = plan.upfront_fee_minor + monthly_total + interest
        financing = FinancingBreakdown(
            plan_id=plan.plan_id,
            months=plan.months,
            down_payment=Money(amount_minor=plan.down_payment_minor),
            upfront_fee=Money(amount_minor=plan.upfront_fee_minor),
            monthly_fee_total=Money(amount_minor=monthly_total),
            interest=Money(amount_minor=interest),
            total=Money(amount_minor=financing_cost),
            apr_bp=plan.apr_bp,
        )
    return TrueCostBreakdown(
        unit_price=Money(amount_minor=unit_price_minor),
        quantity=quantity,
        items_total=Money(amount_minor=items_total),
        delivery=Money(amount_minor=delivery_minor),
        addons=charges,
        addons_total=Money(amount_minor=addons_total),
        cash_part=Money(amount_minor=cash_part),
        financing=financing,
        financing_cost=Money(amount_minor=financing_cost),
        true_cost=Money(amount_minor=cash_part + financing_cost),
        flitt_charge=Money(amount_minor=cash_part),
    )


def true_cost(
    product: Product,
    quantity: int = 1,
    plan_id: str | None = None,
    addon_ids: Sequence[str] = (),
) -> TrueCostBreakdown:
    """True total cost of buying ``quantity`` of ``product`` (cash if ``plan_id`` is None)."""
    plan: InstallmentOffer | None = None
    if plan_id is not None:
        plan = next((o for o in product.installment_offers() if o.plan_id == plan_id), None)
        if plan is None:
            raise ValueError(f"unknown plan: {plan_id}")
    return true_cost_parts(
        unit_price_minor=product.price.amount_minor,
        quantity=quantity,
        delivery_minor=product.delivery.amount_minor,
        addons=product.addons,
        addon_ids=addon_ids,
        plan=plan,
    )
