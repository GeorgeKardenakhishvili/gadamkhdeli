"""Deterministic true-cost ranking. All money math is ``contracts.pricing.true_cost``.

The LLM never adds, subtracts or compares amounts: it receives these computed numbers and the
Georgian breakdown text produced here.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from agent_svc.money import format_gel
from contracts.ap2 import IntentDraft
from contracts.pricing import TrueCostBreakdown, true_cost
from contracts.ucp import Product

UPGRADE_BAND_BP = 1_000  # D10: a clearly better product up to 10% over budget goes to the user
# Mirrors control's POLICY_OVER_BUDGET_CEILING (default 1.25, R-APP-1/R-DENY-8). Advisory only:
# control re-checks with its own setting (plus reserved spend), so drift can only cause a deny.
OVER_BUDGET_CEILING_BP = 12_500
SPEC_UPGRADE_KEYS = ("ram_gb", "storage_gb")


class BudgetBand(StrEnum):
    """Where a true cost sits relative to the mandate budget (computed here, never by the LLM)."""

    WITHIN = "within_budget"
    UPGRADE = "upgrade_band"  # over budget by at most UPGRADE_BAND_BP
    OVER = "over_budget_needs_approval"  # up to the 1.25x ceiling
    BEYOND = "beyond_ceiling"  # control denies


def budget_band(true_cost_minor: int, budget_minor: int) -> BudgetBand:
    over = true_cost_minor - budget_minor
    if over <= 0:
        return BudgetBand.WITHIN
    if over * 10_000 <= budget_minor * UPGRADE_BAND_BP:
        return BudgetBand.UPGRADE
    if true_cost_minor * 10_000 <= budget_minor * OVER_BUDGET_CEILING_BP:
        return BudgetBand.OVER
    return BudgetBand.BEYOND


@dataclass(frozen=True)
class Offer:
    shop_id: str
    sku: str
    plan_id: str | None
    addon_ids: tuple[str, ...]
    breakdown: TrueCostBreakdown
    budget_minor: int
    in_stock: bool = True

    @property
    def true_cost_minor(self) -> int:
        return self.breakdown.true_cost.amount_minor

    @property
    def within_budget(self) -> bool:
        return self.true_cost_minor <= self.budget_minor

    @property
    def over_budget_minor(self) -> int:
        return max(0, self.true_cost_minor - self.budget_minor)

    @property
    def band(self) -> BudgetBand:
        return budget_band(self.true_cost_minor, self.budget_minor)

    @property
    def over_budget_pct(self) -> float:
        """Percent over budget, one decimal (0.0 when within budget)."""
        if self.budget_minor <= 0:
            return 0.0
        return round(self.over_budget_minor * 1000 / self.budget_minor) / 10

    @property
    def key(self) -> tuple[str, str, str | None, tuple[str, ...]]:
        return (self.shop_id, self.sku, self.plan_id, self.addon_ids)

    def to_tool_dict(self) -> dict[str, object]:
        b = self.breakdown
        return {
            "shop_id": self.shop_id,
            "sku": self.sku,
            "plan_id": self.plan_id,
            "addon_ids": list(self.addon_ids),
            "in_stock": self.in_stock,
            "true_cost_minor": self.true_cost_minor,
            "flitt_charge_minor": b.flitt_charge.amount_minor,
            "financing_cost_minor": b.financing_cost.amount_minor,
            "within_budget": self.within_budget,
            "over_budget_minor": self.over_budget_minor,
            "over_budget_pct": self.over_budget_pct,
            "budget_band": self.band.value,
            "breakdown_ka": breakdown_ka(self),
        }


def plan_allowed(intent: IntentDraft, months: int) -> bool:
    return intent.allow_installments and months <= intent.max_installment_months


def offers_for(product: Product, shop_id: str, intent: IntentDraft) -> list[Offer]:
    """Cash plus every installment plan the mandate allows, each priced by true_cost()."""
    budget = intent.budget_max.amount_minor
    out = [
        Offer(shop_id, product.sku, None, (), true_cost(product), budget, product.in_stock),
    ]
    for plan in product.installment_offers():
        if not plan_allowed(intent, plan.months):
            continue
        try:
            b = true_cost(product, plan_id=plan.plan_id)
        except ValueError:
            continue
        out.append(Offer(shop_id, product.sku, plan.plan_id, (), b, budget, product.in_stock))
    return out


def rank(offers: Sequence[Offer]) -> list[Offer]:
    """In-stock first, then lowest true cost, then a stable key."""
    return sorted(
        offers,
        key=lambda o: (not o.in_stock, o.true_cost_minor, o.shop_id, o.sku, o.plan_id or ""),
    )


def best_within_budget(offers: Sequence[Offer]) -> Offer | None:
    ranked = [o for o in rank(offers) if o.in_stock and o.within_budget]
    return ranked[0] if ranked else None


Specs = Mapping[str, int | float]


def spec_gains(candidate: Specs, base: Specs) -> list[str]:
    """Improvements of ``candidate`` over ``base`` on RAM/storage, e.g. ['storage_gb: 512 → 1024'].
    Empty unless it is at least as good on every key and strictly better on one."""
    gains: list[str] = []
    for k in SPEC_UPGRADE_KEYS:
        c, b = candidate.get(k), base.get(k)
        if c is None or b is None or c < b:
            return []
        if c > b:
            gains.append(f"{k}: {b:g} → {c:g}")
    return gains


@dataclass(frozen=True)
class Upgrade:
    offer: Offer
    gains: list[str]
    best_in_budget: Offer


def upgrade_suggestion(
    offers: Sequence[Offer], specs: Mapping[tuple[str, str], Specs]
) -> Upgrade | None:
    """The cheapest in-stock offer in the 10% upgrade band that beats every in-stock in-budget
    offer on RAM/storage (never worse, strictly better somewhere). None when nothing fits the
    budget (then the plain over-budget rule applies) or no offer clearly beats them."""
    ranked = rank([o for o in offers if o.in_stock])
    affordable = [o for o in ranked if o.band is BudgetBand.WITHIN]
    if not affordable:
        return None
    for o in ranked:
        if o.band is not BudgetBand.UPGRADE:
            continue
        mine = specs.get((o.shop_id, o.sku), {})
        per_base = [spec_gains(mine, specs.get((a.shop_id, a.sku), {})) for a in affordable]
        if all(per_base):
            return Upgrade(o, per_base[0], affordable[0])
    return None


def breakdown_ka(offer: Offer) -> str:
    """e.g. 'gadget / GH-LEN-T14-16, განვადება 12 თვე: ფასი 2299.00 ₾ + მიწოდება 9.00 ₾ +
    განვადების ხარჯი +310.80 ₾ = სრული ღირებულება 2617.80 ₾ (ბიუჯეტს აჭარბებს 117.80 ₾-ით)'."""
    b = offer.breakdown
    head = f"{offer.shop_id} / {offer.sku}"
    if b.financing is not None:
        head += f", განვადება {b.financing.months} თვე ({b.financing.plan_id})"
    else:
        head += ", ნაღდი ანგარიშსწორება"
    parts = [f"ფასი {format_gel(b.items_total.amount_minor)}"]
    parts.append(f"მიწოდება {format_gel(b.delivery.amount_minor)}")
    if b.addons:
        names = ", ".join(a.addon_id for a in b.addons)
        parts.append(f"დამატებები ({names}) {format_gel(b.addons_total.amount_minor)}")
    if b.financing is not None:
        f = b.financing
        detail: list[str] = []
        if f.monthly_fee_total.amount_minor:
            detail.append(f"ყოველთვიური საკომისიო {format_gel(f.monthly_fee_total.amount_minor)}")
        if f.upfront_fee.amount_minor:
            detail.append(f"ერთჯერადი საკომისიო {format_gel(f.upfront_fee.amount_minor)}")
        if f.interest.amount_minor:
            detail.append(f"პროცენტი {format_gel(f.interest.amount_minor)}")
        extra = f" ({'; '.join(detail)})" if detail else ""
        parts.append(f"განვადების ხარჯი +{format_gel(f.total.amount_minor)}{extra}")
    text = f"{head}: {' + '.join(parts)} = სრული ღირებულება {format_gel(offer.true_cost_minor)}"
    if offer.within_budget:
        text += " (ბიუჯეტში ჯდება)"
    else:
        text += f" (ბიუჯეტს აჭარბებს {format_gel(offer.over_budget_minor)}-ით)"
    if not offer.in_stock:
        text += " — მარაგში არ არის"
    return text
