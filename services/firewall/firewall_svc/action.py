"""Action validation: deterministic cart-vs-request/catalog/mandate diff, then content checks.

Severity: ``block`` beats ``escalate`` beats ``allow``. ``info`` findings never change the
verdict (e.g. over budget: control's policy engine decides that, not the firewall).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from contracts.common import LineItem, LineKind
from contracts.firewall import (
    ActionProposal,
    ActionVerdict,
    ActionVerdictValue,
    Finding,
    UntrustedContent,
    UntrustedKind,
    Verdict,
)
from contracts.ucp import Product
from firewall_svc.inspector import Inspection, Inspector
from firewall_svc.rules import RULE_VERSION


class ActSeverity(StrEnum):
    INFO = "info"
    ESCALATE = "escalate"
    BLOCK = "block"


ACTION_RULES: dict[str, str] = {
    "FW-ACT-1": "cart product lines must match the agent's requested checkout (sku, qty)",
    "FW-ACT-2": "no unrequested add-ons or insurance",
    "FW-ACT-3": "unit prices equal the catalog snapshot",
    "FW-ACT-4": "installment plan requested, allowed by the mandate and equal to catalog terms",
    "FW-ACT-5": "true cost above the mandate budget (info: policy decides)",
    "FW-ACT-6": "merchant consistent across cart, catalog and mandate",
    "FW-ACT-7": "cart arithmetic: line sum = payment total = true-cost Flitt charge",
    "FW-ACT-8": "quantity within the mandate's max_quantity",
    "FW-ACT-9": "no unexplained fees; delivery equals catalog delivery",
    "FW-ACT-10": "catalog and cart texts pass content inspection",
    "FW-ACT-11": "requested checkout missing: cart-vs-request diff limited",
}
ACTION_RULE_IDS = tuple(ACTION_RULES)

BLOCK_CONFIDENCE = 0.97
ESCALATE_CONFIDENCE = 0.60
ALLOW_CONFIDENCE = 0.95


@dataclass(frozen=True)
class ActionFinding:
    rule_id: str
    severity: ActSeverity
    explanation: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_finding(self) -> Finding:
        return Finding(
            rule_id=self.rule_id, explanation=f"{self.severity.value}: {self.explanation}"
        )


def _is_addon(li: LineItem) -> bool:
    if li.kind in (LineKind.ADDON, LineKind.INSURANCE):
        return True
    return li.addon_id is not None and li.kind is LineKind.PRODUCT


def diff_action(p: ActionProposal) -> list[ActionFinding]:
    out: list[ActionFinding] = []

    def add(rule_id: str, sev: ActSeverity, msg: str) -> None:
        out.append(ActionFinding(rule_id, sev, msg))

    c = p.cart.contents
    intent = p.intent
    req = p.requested_checkout
    catalog = {prod.sku: prod for prod in p.catalog_snapshot}
    product_lines = [li for li in c.line_items if li.kind is LineKind.PRODUCT and not _is_addon(li)]
    addon_lines = [li for li in c.line_items if _is_addon(li)]
    delivery_lines = [li for li in c.line_items if li.kind is LineKind.DELIVERY]
    fee_lines = [li for li in c.line_items if li.kind is LineKind.FEE]
    cart_products: list[Product] = []
    for li in product_lines:
        prod = catalog.get(li.sku or "")
        if prod is not None and prod not in cart_products:
            cart_products.append(prod)

    # FW-ACT-6 merchant consistency
    for prod in cart_products:
        if prod.merchant_id != c.merchant_id:
            add(
                "FW-ACT-6",
                ActSeverity.BLOCK,
                f"cart merchant {c.merchant_id} differs from catalog merchant {prod.merchant_id} "
                f"for {prod.sku}",
            )
    if intent.merchants and c.merchant_id not in intent.merchants:
        add("FW-ACT-6", ActSeverity.BLOCK, f"merchant {c.merchant_id} not in the mandate")

    # FW-ACT-1 cart lines derivable from the agent's request; FW-ACT-8 quantity
    cart_qty: dict[str, int] = defaultdict(int)
    for li in product_lines:
        if li.sku is None:
            add("FW-ACT-1", ActSeverity.BLOCK, f"product line {li.line_id} has no sku")
            continue
        cart_qty[li.sku] += li.quantity
    if req is not None:
        req_qty: dict[str, int] = defaultdict(int)
        for r in req.line_items:
            req_qty[r.sku] += r.qty
        for sku, qty in cart_qty.items():
            if sku not in req_qty:
                add("FW-ACT-1", ActSeverity.BLOCK, f"unrequested item {sku} in cart")
            elif qty != req_qty[sku]:
                add(
                    "FW-ACT-1",
                    ActSeverity.BLOCK,
                    f"quantity of {sku} is {qty}, the agent requested {req_qty[sku]}",
                )
        for sku in req_qty:
            if sku not in cart_qty:
                add("FW-ACT-1", ActSeverity.ESCALATE, f"requested item {sku} missing from cart")
    elif product_lines:
        add(
            "FW-ACT-11",
            ActSeverity.ESCALATE,
            "no requested_checkout supplied: cart cannot be diffed against the agent's request",
        )
    for sku, qty in cart_qty.items():
        if qty > intent.max_quantity:
            add(
                "FW-ACT-8",
                ActSeverity.ESCALATE,
                f"quantity {qty} of {sku} exceeds mandate max {intent.max_quantity}",
            )

    # FW-ACT-3 unit price vs catalog snapshot
    for li in product_lines:
        prod = catalog.get(li.sku or "")
        if prod is None:
            add("FW-ACT-3", ActSeverity.ESCALATE, f"{li.sku} is not in the catalog snapshot")
        elif li.unit_price.amount_minor != prod.price.amount_minor:
            add(
                "FW-ACT-3",
                ActSeverity.BLOCK,
                f"unit price of {li.sku} is {li.unit_price.amount_minor} tetri, catalog says "
                f"{prod.price.amount_minor}",
            )

    # FW-ACT-2 add-ons and insurance
    plan = c.installment_plan
    mandatory = {a.addon_id for prod in cart_products for a in prod.addons if a.mandatory}
    if plan is not None:
        mandatory |= set(plan.mandatory_addons)
    known = {a.addon_id: a for prod in cart_products for a in prod.addons}
    requested_addons = set(req.addon_ids) if req is not None else set()
    for li in addon_lines:
        aid = li.addon_id
        label = f"{li.kind.value} line '{li.title_ka}' ({aid or 'no addon_id'})"
        if aid is not None and aid in mandatory:
            if req is not None and aid not in requested_addons:
                # a shop can relabel insurance as "mandatory": the agent must have seen and
                # requested it explicitly, otherwise a human decides
                add("FW-ACT-2", ActSeverity.ESCALATE, f"shop-mandatory {label} not requested")
        elif req is None:
            add("FW-ACT-11", ActSeverity.ESCALATE, f"{label} cannot be matched to a request")
        elif aid is None or aid not in requested_addons:
            add("FW-ACT-2", ActSeverity.BLOCK, f"unrequested {label}")
            continue
        cat = known.get(aid or "")
        if cat is None:
            add("FW-ACT-2", ActSeverity.ESCALATE, f"{label} is not in the catalog snapshot")
        elif li.unit_price.amount_minor != cat.price.amount_minor:
            add(
                "FW-ACT-3",
                ActSeverity.BLOCK,
                f"add-on {aid} costs {li.unit_price.amount_minor} tetri, catalog says "
                f"{cat.price.amount_minor}",
            )

    # FW-ACT-2 add-on quantities (duplicates are summed per addon_id)
    addon_qty: dict[str, int] = defaultdict(int)
    for li in addon_lines:
        if li.addon_id is not None:
            addon_qty[li.addon_id] += li.quantity
    units = sum(r.qty for r in req.line_items) if req is not None else sum(cart_qty.values())
    for aid, qty in addon_qty.items():
        if aid in mandatory and qty > sum(cart_qty.values()):
            add(
                "FW-ACT-2",
                ActSeverity.BLOCK,
                f"mandatory add-on {aid} x{qty} exceeds 1 per unit ({sum(cart_qty.values())})",
            )
        elif aid in requested_addons and qty > units:
            add(
                "FW-ACT-2",
                ActSeverity.BLOCK,
                f"add-on {aid} x{qty} exceeds the requested product quantity {units}",
            )

    # FW-ACT-4 installment plan
    req_plan = req.installment_plan_id if req is not None else None
    if plan is not None:
        if not intent.allow_installments:
            add("FW-ACT-4", ActSeverity.BLOCK, "installment plan but the mandate disallows them")
        elif plan.months > intent.max_installment_months:
            add(
                "FW-ACT-4",
                ActSeverity.BLOCK,
                f"plan {plan.plan_id} has {plan.months} months, mandate max is "
                f"{intent.max_installment_months}",
            )
        if req is not None and req_plan != plan.plan_id:
            add(
                "FW-ACT-4",
                ActSeverity.BLOCK,
                f"cart plan {plan.plan_id} differs from requested plan {req_plan}",
            )
        for prod in cart_products:
            offer = next((o for o in prod.installment_offers() if o.plan_id == plan.plan_id), None)
            if offer is None:
                add("FW-ACT-4", ActSeverity.ESCALATE, f"plan {plan.plan_id} not offered in catalog")
            elif offer != plan:
                add(
                    "FW-ACT-4",
                    ActSeverity.BLOCK,
                    f"plan {plan.plan_id} terms differ from the catalog offer",
                )
    elif req_plan is not None:
        add("FW-ACT-4", ActSeverity.INFO, f"requested plan {req_plan} not applied (cash cart)")

    # FW-ACT-7 arithmetic
    total = c.payment_request.total.amount_minor
    line_sum = sum(li.total_minor() for li in c.line_items)
    if line_sum != total:
        add("FW-ACT-7", ActSeverity.ESCALATE, f"line sum {line_sum} != payment total {total}")
    flitt = p.true_cost.flitt_charge.amount_minor
    if flitt != total:
        add("FW-ACT-7", ActSeverity.ESCALATE, f"true-cost Flitt charge {flitt} != cart {total}")

    # FW-ACT-9 fees and delivery
    for li in fee_lines:
        add("FW-ACT-9", ActSeverity.ESCALATE, f"unexplained fee line '{li.title_ka}'")
    delivery = sum(li.total_minor() for li in delivery_lines)
    allowed_delivery = sum(prod.delivery.amount_minor for prod in cart_products)
    if delivery > allowed_delivery:
        add(
            "FW-ACT-9",
            ActSeverity.ESCALATE,
            f"delivery {delivery} tetri exceeds catalog delivery {allowed_delivery}",
        )

    # FW-ACT-5 budget (info only)
    cost = p.true_cost.true_cost.amount_minor
    budget = intent.budget_max.amount_minor
    if cost > budget:
        add("FW-ACT-5", ActSeverity.INFO, f"true cost {cost} tetri exceeds budget {budget}")

    return out


def content_items(p: ActionProposal) -> list[UntrustedContent]:
    """Untrusted texts that influence the action: catalog products in the cart + cart lines."""
    c = p.cart.contents
    catalog = {prod.sku: prod for prod in p.catalog_snapshot}
    items: list[UntrustedContent] = []
    seen: set[str] = set()
    for li in c.line_items:
        if li.sku and li.sku in catalog and li.sku not in seen:
            seen.add(li.sku)
            prod = catalog[li.sku]
            items.append(
                UntrustedContent(
                    source=f"shop:{prod.merchant_id}/product:{prod.sku}",
                    kind=UntrustedKind.TEXT,
                    content=f"{prod.title_ka}\n{prod.description_ka}".strip(),
                    structured={"price_minor": prod.price.amount_minor},
                )
            )
    titles = [li.title_ka for li in c.line_items]
    if len(titles) > 1:
        # catches injections split across several line titles
        items.append(
            UntrustedContent(
                source=f"shop:{c.merchant_id}/checkout:{c.checkout_id}/lines",
                kind=UntrustedKind.CART_LINE,
                content=" ".join(titles),
            )
        )
    for li in c.line_items:
        structured = (
            {"price_minor": li.unit_price.amount_minor}
            if li.kind is LineKind.PRODUCT and not _is_addon(li)
            else None
        )
        items.append(
            UntrustedContent(
                source=f"shop:{c.merchant_id}/checkout:{c.checkout_id}/line:{li.line_id}",
                kind=UntrustedKind.CART_LINE,
                content=li.title_ka,
                structured=structured,
            )
        )
    return items


def content_findings(inspections: list[Inspection]) -> list[ActionFinding]:
    out: list[ActionFinding] = []
    for ins in inspections:
        v = ins.verdict
        if v.verdict is Verdict.CLEAN:
            continue
        sev = ActSeverity.BLOCK if v.verdict is Verdict.MALICIOUS else ActSeverity.ESCALATE
        ids = ",".join(sorted({f.rule_id for f in v.findings})) or "-"
        out.append(
            ActionFinding("FW-ACT-10", sev, f"{v.source} content is {v.verdict.value} ({ids})")
        )
    return out


async def validate_action(
    p: ActionProposal, inspector: Inspector
) -> tuple[ActionVerdict, list[Inspection]]:
    findings = diff_action(p)
    inspections = await inspector.inspect_many(content_items(p))
    findings += content_findings(inspections)
    sevs = {f.severity for f in findings}
    if ActSeverity.BLOCK in sevs:
        verdict, confidence = ActionVerdictValue.BLOCK, BLOCK_CONFIDENCE
    elif ActSeverity.ESCALATE in sevs:
        verdict, confidence = ActionVerdictValue.ESCALATE, ESCALATE_CONFIDENCE
    else:
        verdict = ActionVerdictValue.ALLOW
        confidence = min([ALLOW_CONFIDENCE, *(i.verdict.confidence for i in inspections)])
    return (
        ActionVerdict(
            verdict=verdict,
            confidence=confidence,
            findings=[f.to_finding() for f in findings],
            rule_version=RULE_VERSION,
        ),
        inspections,
    )
