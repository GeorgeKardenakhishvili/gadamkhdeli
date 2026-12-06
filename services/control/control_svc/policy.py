"""Policy engine (ARCHITECTURE section 6, decision D4). Pure functions only: no I/O, no clock.

Every fact the rules need (re-fetched catalog product, signature checks, firewall signal,
reserved spend, replay flag, ``now``) is computed by the caller and passed in a
``PolicyContext``. Control never trusts the agent's numbers: the true cost is recomputed here
from the re-fetched catalog with ``contracts.pricing.true_cost``.

Evaluation order: deny rules -> firewall -> approve rules -> allow. Any deny wins.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from contracts.ap2 import CartMandate, IntentMandate, IntentMode, IntentStatus, RefundReason
from contracts.common import InstallmentOffer, LineItem, LineKind, Money
from contracts.firewall import ActionVerdictValue, RuleHit, RuleOutcome, Verdict
from contracts.policy import MerchantRecord, MerchantStatus, MerchantTrust
from contracts.postpurchase import AssessmentStatus, ClaimAssessment, ClaimScreening, DamageType
from contracts.pricing import AddonCharge, TrueCostBreakdown, true_cost
from contracts.ucp import CheckoutCreate, Product

__all__ = [
    "HOLD_RULES",
    "DamageAutoContext",
    "DamageAutoResult",
    "FirewallSignal",
    "HoldCaptureContext",
    "HoldCaptureResult",
    "HoldPlan",
    "PolicyContext",
    "PolicyOutcome",
    "PolicyResult",
    "RefundContext",
    "RefundResult",
    "cart_claimed_cost",
    "evaluate",
    "evaluate_damage_auto",
    "evaluate_hold_capture",
    "evaluate_refund",
    "fmt_gel",
    "normalise_category",
]


class PolicyOutcome(StrEnum):
    ALLOW = "allow"
    APPROVE = "approve"
    DENY = "deny"


CATEGORY_SYNONYMS: dict[str, str] = {
    "laptop": "laptop",
    "laptops": "laptop",
    "notebook": "laptop",
    "notebooks": "laptop",
    "ლეპტოპი": "laptop",
    "ლეპტოპები": "laptop",
    "ნოუთბუქი": "laptop",
    "accessory": "accessory",
    "accessories": "accessory",
    "აქსესუარი": "accessory",
    "აქსესუარები": "accessory",
    "phone": "phone",
    "phones": "phone",
    "smartphone": "phone",
    "smartphones": "phone",
    "ტელეფონი": "phone",
}

LIVE_INTENT_STATUSES = frozenset({IntentStatus.ACTIVE, IntentStatus.WATCHING})
SPENT_INTENT_STATUSES = frozenset({IntentStatus.FULFILLING, IntentStatus.FULFILLED})


def normalise_category(cat: str) -> str:
    key = cat.strip().lower()
    return CATEGORY_SYNONYMS.get(key, key)


def fmt_gel(amount_minor: int) -> str:
    sign = "-" if amount_minor < 0 else ""
    a = abs(amount_minor)
    return f"{sign}{a // 100}.{a % 100:02d} GEL"


def _ka_gel(amount_minor: int) -> str:
    a = abs(amount_minor)
    return f"{a // 100}.{a % 100:02d} ₾"


@dataclass(frozen=True)
class FirewallSignal:
    """What control learned from the firewall. ``checked=False`` or ``available=False`` never
    leads to allow (R-APP-0)."""

    checked: bool = False
    available: bool = False
    action: ActionVerdictValue | None = None
    content: Verdict | None = None
    confidence_pct: int = 0
    findings: tuple[str, ...] = ()
    rule_version: str = ""

    @classmethod
    def not_checked(cls) -> FirewallSignal:
        return cls()

    @classmethod
    def unavailable(cls, reason: str = "") -> FirewallSignal:
        return cls(checked=True, available=False, findings=(reason,) if reason else ())

    def evidence(self) -> dict[str, Any]:
        return {
            "checked": self.checked,
            "available": self.available,
            "action": self.action.value if self.action else None,
            "content": self.content.value if self.content else None,
            "confidence_pct": self.confidence_pct,
            "findings": list(self.findings),
            "rule_version": self.rule_version,
        }


@dataclass(frozen=True)
class PolicyContext:
    now: datetime
    intent: IntentMandate
    intent_status: IntentStatus
    intent_signature_valid: bool
    shop_id: str
    checkout_id: str
    cart: CartMandate
    cart_signature_valid: bool
    merchant: MerchantRecord | None
    product: Product | None
    product_error: str | None = None
    requested_checkout: CheckoutCreate | None = None
    selected_plan_id: str | None = None
    reserved_spend_minor: int = 0
    cart_already_used: bool = False
    firewall: FirewallSignal = field(default_factory=FirewallSignal.not_checked)
    ceiling_bp: int = 12_500
    leeway_s: int = 60
    firewall_min_confidence_pct: int = 80


@dataclass(frozen=True)
class PolicyResult:
    outcome: PolicyOutcome
    hits: tuple[RuleHit, ...]
    true_cost: TrueCostBreakdown | None
    flag_merchant: bool = False

    @property
    def deny_hits(self) -> tuple[RuleHit, ...]:
        return tuple(h for h in self.hits if h.outcome is RuleOutcome.DENY)

    @property
    def approve_hits(self) -> tuple[RuleHit, ...]:
        return tuple(h for h in self.hits if h.outcome is RuleOutcome.APPROVE)

    @property
    def rule_ids(self) -> list[str]:
        return [h.rule_id for h in self.hits]


def _deny(rule_id: str, message_ka: str, **evidence: Any) -> RuleHit:
    return RuleHit(
        rule_id=rule_id, outcome=RuleOutcome.DENY, message_ka=message_ka, evidence=evidence
    )


def _approve(rule_id: str, message_ka: str, **evidence: Any) -> RuleHit:
    return RuleHit(
        rule_id=rule_id, outcome=RuleOutcome.APPROVE, message_ka=message_ka, evidence=evidence
    )


# ---------------------------------------------------------------- cart analysis


@dataclass
class _CartAnalysis:
    product_line: LineItem | None = None
    quantity: int = 0
    addon_ids: list[str] = field(default_factory=list)
    plan: InstallmentOffer | None = None
    price_issues: list[str] = field(default_factory=list)  # R-DENY-5 (price switch)
    diff_issues: list[str] = field(default_factory=list)  # R-DENY-6 (not requested/disclosed)
    qty_issues: list[str] = field(default_factory=list)  # R-DENY-10 (quantity sanity)
    true_cost: TrueCostBreakdown | None = None


def _money_in_cart(cart: CartMandate) -> Iterable[Money]:
    c = cart.contents
    for li in c.line_items:
        yield li.unit_price
    for it in c.payment_request.items:
        yield it.amount
    yield c.payment_request.total


def _analyse_cart(ctx: PolicyContext) -> _CartAnalysis:
    a = _CartAnalysis()
    c = ctx.cart.contents
    product_lines = [li for li in c.line_items if li.kind is LineKind.PRODUCT]
    if len(product_lines) != 1:
        a.qty_issues.append(f"expected exactly 1 product line, got {len(product_lines)}")
        return a
    pl = product_lines[0]
    a.product_line = pl
    a.quantity = pl.quantity
    a.plan = c.installment_plan
    p = ctx.product
    if p is None:
        return a
    if pl.sku != p.sku:
        a.diff_issues.append(f"cart sku {pl.sku} != re-fetched sku {p.sku}")
        return a
    if pl.unit_price.amount_minor != p.price.amount_minor:
        a.price_issues.append(
            f"unit price {pl.unit_price.amount_minor} != catalog {p.price.amount_minor}"
        )
    addons = {ad.addon_id: ad for ad in p.addons}
    delivery_total = 0
    for li in c.line_items:
        if li.kind is LineKind.PRODUCT:
            continue
        if li.kind is LineKind.DELIVERY:
            delivery_total += li.total_minor()
            continue
        if li.kind in (LineKind.ADDON, LineKind.INSURANCE):
            ad = addons.get(li.addon_id or "")
            if ad is None:
                a.diff_issues.append(f"add-on {li.addon_id!r} is not disclosed in the catalog")
                continue
            if li.unit_price.amount_minor != ad.price.amount_minor:
                a.price_issues.append(
                    f"add-on {ad.addon_id} price {li.unit_price.amount_minor} "
                    f"!= catalog {ad.price.amount_minor}"
                )
            if li.quantity != pl.quantity:
                a.price_issues.append(f"add-on {ad.addon_id} quantity {li.quantity} != product")
            a.addon_ids.append(ad.addon_id)
            continue
        a.diff_issues.append(f"unexpected {li.kind.value} line {li.line_id}")
    if delivery_total != p.delivery.amount_minor:
        a.price_issues.append(f"delivery {delivery_total} != catalog {p.delivery.amount_minor}")
    if a.plan is not None:
        offer = next((o for o in p.installment_offers() if o.plan_id == a.plan.plan_id), None)
        if offer is None:
            a.diff_issues.append(f"plan {a.plan.plan_id} is not offered in the catalog")
        elif offer != a.plan:
            a.price_issues.append(f"plan {a.plan.plan_id} terms differ from the catalog")
    if a.diff_issues:
        return a
    try:
        a.true_cost = true_cost(
            p,
            quantity=pl.quantity,
            plan_id=a.plan.plan_id if a.plan else None,
            addon_ids=a.addon_ids,
        )
    except ValueError as exc:
        a.diff_issues.append(f"true cost not computable: {exc}")
        return a
    if c.payment_request.total.amount_minor != a.true_cost.flitt_charge.amount_minor:
        a.price_issues.append(
            f"cart total {c.payment_request.total.amount_minor} "
            f"!= recomputed {a.true_cost.flitt_charge.amount_minor}"
        )
    return a


def _diff_vs_request(ctx: PolicyContext, a: _CartAnalysis) -> list[str]:
    """R-DENY-6: cart lines, add-ons or plan the agent did not request."""
    issues: list[str] = []
    if a.product_line is None:
        return issues
    req = ctx.requested_checkout
    cart_plan = a.plan.plan_id if a.plan else None
    if req is None:
        req_lines = {a.product_line.sku: a.product_line.quantity}
        req_addons: set[str] = set()
        req_plan = ctx.selected_plan_id
    else:
        req_lines = {}
        for li in req.line_items:
            req_lines[li.sku] = req_lines.get(li.sku, 0) + li.qty
        req_addons = set(req.addon_ids)
        req_plan = req.installment_plan_id
    cart_lines = {a.product_line.sku: a.product_line.quantity}
    if cart_lines != req_lines:
        issues.append(f"cart lines {cart_lines} != requested {req_lines}")
    if cart_plan != req_plan:
        issues.append(f"cart plan {cart_plan} != requested {req_plan}")
    if ctx.selected_plan_id is not None and ctx.selected_plan_id != cart_plan:
        issues.append(f"selected plan {ctx.selected_plan_id} != cart plan {cart_plan}")
    allowed = set(req_addons)
    if ctx.product is not None:
        allowed |= {ad.addon_id for ad in ctx.product.addons if ad.mandatory}
    if a.plan is not None:
        allowed |= set(a.plan.mandatory_addons)
    extra = sorted(set(a.addon_ids) - allowed)
    if extra:
        issues.append(f"add-ons not requested: {extra}")
    return issues


# ----------------------------------------------------------------- evaluation


def evaluate(ctx: PolicyContext) -> PolicyResult:
    hits: list[RuleHit] = []
    intent = ctx.intent
    cart = ctx.cart
    c = cart.contents
    a = _analyse_cart(ctx)
    flag = False

    # R-DENY-1: intent mandate live, unexpired, user-signed
    r1: list[str] = []
    if ctx.intent_status not in LIVE_INTENT_STATUSES:
        r1.append(f"status {ctx.intent_status.value}")
    if intent.is_expired(ctx.now, ctx.leeway_s):
        r1.append("intent_expiry passed")
    if intent.watch is not None and (ctx.now - intent.watch.watch_until).total_seconds() > (
        ctx.leeway_s
    ):
        r1.append("watch_until passed")
    if not ctx.intent_signature_valid:
        r1.append("user signature invalid")
    if r1:
        hits.append(_deny("R-DENY-1", "მანდატი არ არის აქტიური ან ვადა გაუვიდა", issues=r1))

    # R-DENY-2: merchant authorisation, pinned key, trust, mandate merchant allowlist
    r2: list[str] = []
    m = ctx.merchant
    if m is None:
        r2.append("merchant not in registry")
    else:
        if m.trust is MerchantTrust.FLAGGED:
            r2.append("merchant flagged")
        if m.status is MerchantStatus.SUSPENDED:
            r2.append("merchant suspended")
    if not ctx.cart_signature_valid:
        r2.append("merchant_authorization invalid for the pinned key")
    if intent.merchants and ctx.shop_id not in intent.merchants:
        r2.append("merchant not allowed by the mandate")
    if r2:
        hits.append(_deny("R-DENY-2", "მაღაზიის ხელმოწერა ან სტატუსი მიუღებელია", issues=r2))

    # R-DENY-3: currency
    bad_cur = sorted({mo.currency for mo in _money_in_cart(cart) if mo.currency != "GEL"})
    if ctx.product is not None and ctx.product.price.currency != "GEL":
        bad_cur.append(ctx.product.price.currency)
    if bad_cur:
        hits.append(_deny("R-DENY-3", "ვალუტა უნდა იყოს ლარი (GEL)", currencies=bad_cur))

    # R-DENY-4: category and sku allowlist
    if ctx.product is not None:
        r4: list[str] = []
        allowed = {normalise_category(x) for x in intent.categories}
        if normalise_category(ctx.product.category) not in allowed:
            r4.append(f"category {ctx.product.category} not in mandate")
        if intent.skus and ctx.product.sku not in intent.skus:
            r4.append(f"sku {ctx.product.sku} not in mandate")
        if r4:
            hits.append(_deny("R-DENY-4", "კატეგორია მანდატს არ შეესაბამება", issues=r4))

    # R-DENY-5: price vs control's own catalog re-fetch
    if ctx.product is None:
        hits.append(
            _deny(
                "R-DENY-5",
                "კატალოგის ფასის გადამოწმება ვერ მოხერხდა",
                issues=[f"catalog re-fetch failed: {ctx.product_error or 'unknown'}"],
            )
        )
    elif a.price_issues:
        flag = True
        hits.append(
            _deny(
                "R-DENY-5", "მაღაზიამ ფასი შეცვალა — შეთავაზება უარყოფილია", issues=a.price_issues
            )
        )

    # R-DENY-6: cart-vs-request diff, undisclosed add-ons
    r6 = a.diff_issues + _diff_vs_request(ctx, a)
    if r6:
        hits.append(_deny("R-DENY-6", "კალათაში დაუკვეთავი პოზიცია აღმოჩნდა", issues=r6))

    # R-DENY-7: installment limits
    if a.plan is not None and (
        not intent.allow_installments or a.plan.months > intent.max_installment_months
    ):
        hits.append(
            _deny(
                "R-DENY-7",
                "განვადების ვადა მანდატს აჭარბებს",
                plan_months=a.plan.months,
                max_months=intent.max_installment_months,
                allow_installments=intent.allow_installments,
            )
        )

    # R-DENY-8 and R-APP-1: budget, cumulative spend, ceiling
    budget = intent.budget_max.amount_minor
    total: int | None = None
    if a.true_cost is not None:
        total = a.true_cost.true_cost.amount_minor + ctx.reserved_spend_minor
        ev = {
            "true_cost_minor": a.true_cost.true_cost.amount_minor,
            "reserved_spend_minor": ctx.reserved_spend_minor,
            "total_minor": total,
            "budget_minor": budget,
            "ceiling_bp": ctx.ceiling_bp,
        }
        if total * 10_000 > budget * ctx.ceiling_bp:
            hits.append(_deny("R-DENY-8", "ფასი ბიუჯეტს მნიშვნელოვნად აჭარბებს", **ev))
        elif intent.mode is IntentMode.WATCH and total > budget:
            hits.append(_deny("R-DENY-8", "ფასი ბიუჯეტს აჭარბებს — ვაგრძელებთ თვალყურს", **ev))

    # R-DENY-10: cart expiry, quantity sanity, stock
    r10 = list(a.qty_issues)
    if c.is_expired(ctx.now, ctx.leeway_s):
        r10.append("cart_expiry passed")
    if a.quantity > intent.max_quantity:
        r10.append(f"quantity {a.quantity} > max_quantity {intent.max_quantity}")
    if ctx.product is not None and not ctx.product.in_stock:
        r10.append("out of stock")
    if r10:
        hits.append(_deny("R-DENY-10", "კალათის ვადა ან რაოდენობა მიუღებელია", issues=r10))

    # R-DENY-11: payee mismatch, replay, already fulfilled
    r11: list[str] = []
    if c.merchant_id != ctx.shop_id:
        r11.append(f"payee {c.merchant_id} != requested shop {ctx.shop_id}")
    if m is not None and m.shop_id != c.merchant_id:
        r11.append("payee != merchant on record")
    if c.checkout_id != ctx.checkout_id:
        r11.append("checkout_id mismatch")
    if ctx.product is not None and ctx.product.merchant_id != c.merchant_id:
        r11.append("catalog merchant != payee")
    if ctx.intent_status in SPENT_INTENT_STATUSES:
        r11.append("mandate already fulfilled or in fulfilment")
    if ctx.cart_already_used:
        r11.append("cart mandate already used")
    if r11:
        hits.append(_deny("R-DENY-11", "განმეორებითი ან არასწორი მიმღები", issues=r11))

    # Firewall (R-DENY-9 / R-APP-0 / R-APP-4)
    fw = ctx.firewall
    if (
        fw.checked
        and fw.available
        and (fw.action is ActionVerdictValue.BLOCK or fw.content is Verdict.MALICIOUS)
    ):
        hits.append(_deny("R-DENY-9", "უსაფრთხოების ფილტრმა შეთავაზება დაბლოკა", **fw.evidence()))

    any_deny = any(h.outcome is RuleOutcome.DENY for h in hits)
    if not any_deny:
        if not (fw.checked and fw.available):
            hits.append(
                _approve(
                    "R-APP-0",
                    "უსაფრთხოების შემოწმება მიუწვდომელია — საჭიროა დადასტურება",
                    reason="firewall_unavailable",
                    **fw.evidence(),
                )
            )
        elif (
            fw.action is ActionVerdictValue.ESCALATE
            or fw.content is Verdict.SUSPICIOUS
            or fw.confidence_pct < ctx.firewall_min_confidence_pct
        ):
            hits.append(_approve("R-APP-4", "უსაფრთხოების ფილტრმა ეჭვი გამოთქვა", **fw.evidence()))
        if total is not None and intent.mode is IntentMode.BUY_NOW and total > budget:
            hits.append(
                _approve(
                    "R-APP-1",
                    f"ბიუჯეტს {_ka_gel(total - budget)}-ით აჭარბებს, საჭიროა დადასტურება",
                    overage_minor=total - budget,
                    total_minor=total,
                    budget_minor=budget,
                    ceiling_bp=ctx.ceiling_bp,
                )
            )
        if m is not None and m.trust is not MerchantTrust.KNOWN:
            hits.append(
                _approve(
                    "R-APP-2", "ახალი ან გადაუმოწმებელი მაღაზია", shop_id=m.shop_id, trust=m.trust
                )
            )
        if a.plan is not None:
            hits.append(
                _approve(
                    "R-APP-3",
                    "არჩეულია განვადება — საჭიროა დადასტურება",
                    plan_id=a.plan.plan_id,
                    months=a.plan.months,
                )
            )
        if intent.user_cart_confirmation_required or c.user_cart_confirmation_required:
            hits.append(_approve("R-APP-5", "მანდატი კალათის დადასტურებას ითხოვს"))

    if any_deny:
        outcome = PolicyOutcome.DENY
    elif any(h.outcome is RuleOutcome.APPROVE for h in hits):
        outcome = PolicyOutcome.APPROVE
    else:
        outcome = PolicyOutcome.ALLOW
        hits.append(
            RuleHit(
                rule_id="R-ALLOW",
                outcome=RuleOutcome.ALLOW,
                message_ka="ყველა პირობა დაკმაყოფილებულია — შეძენა ავტორიზებულია",
                evidence={"total_minor": total, "budget_minor": budget},
            )
        )
    return PolicyResult(
        outcome=outcome, hits=tuple(hits), true_cost=a.true_cost, flag_merchant=flag
    )


def cart_claimed_cost(cart: CartMandate) -> TrueCostBreakdown:
    """Breakdown from the cart's own (untrusted) numbers. Display only, for denied carts whose
    true cost could not be recomputed from the catalog."""
    c = cart.contents
    items = sum(li.total_minor() for li in c.line_items if li.kind is LineKind.PRODUCT)
    qty = sum(li.quantity for li in c.line_items if li.kind is LineKind.PRODUCT)
    delivery = sum(li.total_minor() for li in c.line_items if li.kind is LineKind.DELIVERY)
    extra = [li for li in c.line_items if li.kind not in (LineKind.PRODUCT, LineKind.DELIVERY)]
    addons = [
        AddonCharge(
            addon_id=li.addon_id or li.line_id,
            title_ka=li.title_ka,
            amount=Money(amount_minor=li.total_minor()),
            mandatory=False,
        )
        for li in extra
    ]
    addons_total = sum(x.amount.amount_minor for x in addons)
    total = c.payment_request.total.amount_minor
    unit = items // qty if qty else 0
    return TrueCostBreakdown(
        unit_price=Money(amount_minor=unit),
        quantity=qty,
        items_total=Money(amount_minor=items),
        delivery=Money(amount_minor=delivery),
        addons=addons,
        addons_total=Money(amount_minor=addons_total),
        cash_part=Money(amount_minor=total),
        financing=None,
        financing_cost=Money(amount_minor=0),
        true_cost=Money(amount_minor=total),
        flitt_charge=Money(amount_minor=total),
    )


# -------------------------------------------------------------------- refunds


@dataclass(frozen=True)
class RefundContext:
    now: datetime
    reason: RefundReason
    amount_minor: int
    captured_minor: int
    already_refunded_minor: int
    paid_unit_price_minor: int
    quantity: int
    completed_at: datetime | None


@dataclass(frozen=True)
class RefundResult:
    approved: bool
    hits: tuple[RuleHit, ...]


def evaluate_refund(ctx: RefundContext) -> RefundResult:
    """R-REF-1 and R-REF-3 (R-REF-2 price protection was removed, D9).

    Refunds are never approval-gated (D4) but always capped and audited.
    """
    hits: list[RuleHit] = []
    remaining = ctx.captured_minor - ctx.already_refunded_minor
    if ctx.amount_minor <= 0 or ctx.amount_minor > remaining:
        hits.append(
            _deny(
                "R-REF-1",
                "დასაბრუნებელი თანხა გადახდილს აჭარბებს",
                amount_minor=ctx.amount_minor,
                remaining_minor=remaining,
                captured_minor=ctx.captured_minor,
            )
        )
    if hits:
        return RefundResult(approved=False, hits=tuple(hits))
    hits.append(
        RuleHit(
            rule_id="R-REF-3",
            outcome=RuleOutcome.ALLOW,
            message_ka="თანხის დაბრუნება დამტკიცებულია",
            evidence={"amount_minor": ctx.amount_minor, "reason": ctx.reason.value},
        )
    )
    return RefundResult(approved=True, hits=tuple(hits))


# ------------------------------------------------------- damage claims (D11)

_CONCRETE_DAMAGE = {
    DamageType.SCREEN_CRACK,
    DamageType.CASING_DENT,
    DamageType.SCRATCHES,
    DamageType.BROKEN_PART,
    DamageType.MISSING_PARTS,
    DamageType.LIQUID_DAMAGE,
    DamageType.OTHER,
}


@dataclass(frozen=True)
class DamageAutoContext:
    """Facts for R-REF-AUTO. The thresholds come from settings (code), never from a prompt.

    ``first_claim`` and ``now`` are control's own facts; the assessment and screening come from
    postpurchase and are advisory: they can only ever route a claim to the store, because every
    condition below must hold for money to move."""

    now: datetime
    amount_minor: int
    assessment: ClaimAssessment
    screening: ClaimScreening
    delivered_at: datetime | None
    first_claim: bool
    cap_minor: int
    min_match_pct: int
    min_damage_pct: int
    window_days: int
    leeway_s: int = 60


@dataclass(frozen=True)
class DamageAutoResult:
    auto_refund: bool
    hits: tuple[RuleHit, ...]


def _route(rule_id: str, message_ka: str, condition: str, **evidence: Any) -> RuleHit:
    """A failed R-REF-AUTO condition: no automatic refund, the claim goes to the store."""
    return _deny(rule_id, message_ka, condition=condition, **evidence)


def evaluate_damage_auto(ctx: DamageAutoContext) -> DamageAutoResult:
    """R-REF-AUTO: automatic sandbox refund of a damage claim only if ALL conditions hold.

    Every failed condition is listed (not just the first), so the UI can explain the routing.
    R-REF-1 (the captured-amount cap) is evaluated separately and still applies.
    """
    a = ctx.assessment
    hits: list[RuleHit] = []
    if a.status is not AssessmentStatus.OK or not a.summary_ka.strip():
        hits.append(
            _route(
                "R-REF-AUTO-ASSESS",
                "ფოტოს ავტომატური შემოწმება ვერ მოხერხდა",
                "assessment_available",
                assessment_status=a.status.value,
                summary_present=bool(a.summary_ka.strip()),
            )
        )
    if not a.matches_order or a.match_confidence < ctx.min_match_pct:
        hits.append(
            _route(
                "R-REF-AUTO-MATCH",
                "ფოტოზე შეკვეთილი ნივთი დამაჯერებლად არ ჩანს",
                "matches_order",
                matches_order=a.matches_order,
                match_confidence=a.match_confidence,
                min_pct=ctx.min_match_pct,
            )
        )
    if (
        not a.damage_visible
        or a.damage_confidence < ctx.min_damage_pct
        or a.damage_type not in _CONCRETE_DAMAGE
    ):
        hits.append(
            _route(
                "R-REF-AUTO-DAMAGE",
                "დაზიანება ფოტოზე დამაჯერებლად არ ჩანს",
                "damage_visible",
                damage_visible=a.damage_visible,
                damage_type=a.damage_type.value,
                damage_confidence=a.damage_confidence,
                min_pct=ctx.min_damage_pct,
            )
        )
    s = ctx.screening
    if not s.clean:
        hits.append(
            _route(
                "R-REF-AUTO-FW",
                "ფოტოს ან კომენტარის ტექსტი საეჭვოა ან ვერ შემოწმდა",
                "firewall_clean",
                checked=s.checked,
                note_flagged=s.note_flagged,
                image_text_flagged=s.image_text_flagged,
                summary_flagged=s.summary_flagged,
                firewall_rule_ids=list(s.rule_ids),
            )
        )
    if not ctx.first_claim:
        hits.append(
            _route(
                "R-REF-AUTO-FIRST",
                "ამ შეკვეთაზე დაზიანების განაცხადი უკვე იყო",
                "first_claim",
            )
        )
    window = timedelta(days=ctx.window_days)
    delivered = ctx.delivered_at
    if (
        delivered is None
        or delivered > ctx.now + timedelta(seconds=ctx.leeway_s)
        or ctx.now - delivered > window
    ):
        hits.append(
            _route(
                "R-REF-AUTO-WINDOW",
                f"მიწოდებიდან {ctx.window_days} დღეზე მეტი გავიდა ან მიწოდება არ დასტურდება",
                "delivered_within_window",
                delivered_at=delivered.isoformat() if delivered else None,
                window_days=ctx.window_days,
            )
        )
    if ctx.amount_minor > ctx.cap_minor:
        hits.append(
            _route(
                "R-REF-AUTO-CAP",
                f"თანხა ავტომატური დაბრუნების ზღვარს ({fmt_gel(ctx.cap_minor)}) აჭარბებს",
                "amount_within_cap",
                amount_minor=ctx.amount_minor,
                cap_minor=ctx.cap_minor,
            )
        )
    if hits:
        return DamageAutoResult(auto_refund=False, hits=tuple(hits))
    return DamageAutoResult(
        auto_refund=True,
        hits=(
            RuleHit(
                rule_id="R-REF-AUTO",
                outcome=RuleOutcome.ALLOW,
                message_ka="დაზიანება დადასტურდა, თანხა ავტომატურად ბრუნდება",
                evidence={
                    "match_confidence": a.match_confidence,
                    "damage_type": a.damage_type.value,
                    "damage_confidence": a.damage_confidence,
                    "amount_minor": ctx.amount_minor,
                    "cap_minor": ctx.cap_minor,
                    "window_days": ctx.window_days,
                },
            ),
        ),
    )


# ------------------------------------------------------------ D12 hold capture

HOLD_RULES = ("R-HOLD-AUTH", "R-HOLD-INTENT", "R-HOLD-CONFIRMED", "R-HOLD-AMOUNT", "R-HOLD-ONCE")


class HoldPlan(StrEnum):
    CAPTURE = "capture"  # sign a capture PaymentMandate now (no human at pay time)
    WAIT = "wait"  # the user has not authorised the hold yet: wait, then fall back
    REDIRECT = "redirect"  # D5 hosted-page checkout


@dataclass(frozen=True)
class HoldCaptureContext:
    """Facts for paying an authorised purchase from the intent's hold (D12).

    ``hold_*`` come from a fresh payments read (provider /status is the source of truth);
    ``authorized_by`` is "policy_allow" or "approval" (with ``approval_signed`` verified);
    ``purchase_captured`` = this purchase already has a capture mandate."""

    now: datetime
    intent_id: str
    amount_minor: int
    authorized_by: str
    approval_signed: bool
    hold_exists: bool
    hold_intent_id: str | None = None
    hold_status: str | None = None  # contracts.payments.HoldStatus value
    hold_status_fresh: bool = False
    hold_amount_minor: int = 0
    hold_captured_minor: int = 0
    hold_capture_payment_id: str | None = None
    hold_expires_at: datetime | None = None
    purchase_captured: bool = False
    leeway_s: int = 0


@dataclass(frozen=True)
class HoldCaptureResult:
    plan: HoldPlan
    hits: tuple[RuleHit, ...]

    @property
    def rule_ids(self) -> list[str]:
        return [h.rule_id for h in self.hits]


def _hold_ok(rule_id: str, message_ka: str, **evidence: Any) -> RuleHit:
    return RuleHit(
        rule_id=rule_id, outcome=RuleOutcome.ALLOW, message_ka=message_ka, evidence=evidence
    )


def _hold_no(rule_id: str, message_ka: str, **evidence: Any) -> RuleHit:
    """Capture refused by this rule: the purchase falls back to the D5 redirect."""
    return RuleHit(
        rule_id=rule_id, outcome=RuleOutcome.DENY, message_ka=message_ka, evidence=evidence
    )


def evaluate_hold_capture(ctx: HoldCaptureContext) -> HoldCaptureResult:
    """D12 deterministic capture rules. Called only for purchases control already authorised.

    R-HOLD-AUTH       capture only after a policy ALLOW or a signed, approved approval
    R-HOLD-INTENT     the hold exists and belongs to the purchase's intent
    R-HOLD-CONFIRMED  the hold is authorised per a fresh provider status and not expired
                      (created/processing = the user has not authorised it yet: WAIT)
    R-HOLD-AMOUNT     capture amount <= remaining hold (amount - captured)
    R-HOLD-ONCE       one capture per hold and per purchase (idempotent)
    Any failed rule means no capture: WAIT (only for a not-yet-authorised hold that would
    cover the amount) or REDIRECT. All rules are evaluated so the audit shows every reason.
    """
    hits: list[RuleHit] = []
    auth_ok = ctx.authorized_by == "policy_allow" or (
        ctx.authorized_by == "approval" and ctx.approval_signed
    )
    hits.append(
        _hold_ok("R-HOLD-AUTH", "ყიდვა ავტორიზებულია პოლიტიკით ან ხელმოწერილი დადასტურებით")
        if auth_ok
        else _hold_no(
            "R-HOLD-AUTH",
            "ავტომატური ჩამოჭრა მხოლოდ ავტორიზებული ყიდვისთვის",
            authorized_by=ctx.authorized_by,
        )
    )
    if not ctx.hold_exists or ctx.hold_intent_id != ctx.intent_id:
        hits.append(
            _hold_no(
                "R-HOLD-INTENT",
                "ამ მანდატისთვის დაბლოკილი თანხა არ არსებობს",
                hold_exists=ctx.hold_exists,
                hold_intent_id=ctx.hold_intent_id,
            )
        )
        return HoldCaptureResult(HoldPlan.REDIRECT, tuple(hits))
    hits.append(_hold_ok("R-HOLD-INTENT", "დაბლოკილი თანხა ამ მანდატს ეკუთვნის"))

    remaining = ctx.hold_amount_minor - ctx.hold_captured_minor
    pending = ctx.hold_status in ("created", "processing")
    expired = ctx.hold_expires_at is not None and (
        (ctx.now - ctx.hold_expires_at).total_seconds() > -ctx.leeway_s
    )
    confirmed = ctx.hold_status == "authorized" and ctx.hold_status_fresh and not expired
    hits.append(
        _hold_ok("R-HOLD-CONFIRMED", "თანხის დაბლოკვა დადასტურებულია (/status)")
        if confirmed
        else _hold_no(
            "R-HOLD-CONFIRMED",
            "თანხის დაბლოკვა ჯერ არ არის დადასტურებული"
            if pending
            else "დაბლოკილი თანხა აღარ არის ხელმისაწვდომი",
            hold_status=ctx.hold_status,
            fresh=ctx.hold_status_fresh,
            expired=expired,
        )
    )
    amount_ok = 0 < ctx.amount_minor <= remaining
    hits.append(
        _hold_ok(
            "R-HOLD-AMOUNT",
            "თანხა დაბლოკილის ფარგლებშია",
            amount_minor=ctx.amount_minor,
            remaining_minor=remaining,
        )
        if amount_ok
        else _hold_no(
            "R-HOLD-AMOUNT",
            f"თანხა ({_ka_gel(ctx.amount_minor)}) აჭარბებს დაბლოკილს ({_ka_gel(remaining)})",
            amount_minor=ctx.amount_minor,
            remaining_minor=remaining,
        )
    )
    once_ok = ctx.hold_capture_payment_id is None and not ctx.purchase_captured
    hits.append(
        _hold_ok("R-HOLD-ONCE", "დაბლოკილი თანხიდან ჯერ არაფერი ჩამოჭრილა")
        if once_ok
        else _hold_no(
            "R-HOLD-ONCE",
            "დაბლოკილი თანხიდან უკვე ჩამოიჭრა",
            capture_payment_id=ctx.hold_capture_payment_id,
            purchase_captured=ctx.purchase_captured,
        )
    )
    if all(h.outcome is RuleOutcome.ALLOW for h in hits):
        return HoldCaptureResult(HoldPlan.CAPTURE, tuple(hits))
    only_unconfirmed = [h.rule_id for h in hits if h.outcome is not RuleOutcome.ALLOW] == [
        "R-HOLD-CONFIRMED"
    ]
    if only_unconfirmed and pending and not expired:
        return HoldCaptureResult(HoldPlan.WAIT, tuple(hits))
    return HoldCaptureResult(HoldPlan.REDIRECT, tuple(hits))
