import pytest

from contracts.common import Addon, AddonKind, InstallmentOffer, Money
from contracts.pricing import true_cost
from contracts.ucp import Product, installments_ext


def _product(
    addons: list[Addon] | None = None,
    offers: list[InstallmentOffer] | None = None,
    price: int = 250000,
    delivery: int = 0,
) -> Product:
    return Product(
        sku="lap-1",
        merchant_id="shop-1",
        title_ka="ლეპტოპი",
        description_ka="x",
        category="laptops",
        price=Money(amount_minor=price),
        delivery=Money(amount_minor=delivery),
        addons=addons or [],
        ext=installments_ext(offers or []),
    )


def _offer(**kw: object) -> InstallmentOffer:
    base: dict[str, object] = dict(
        plan_id="p12",
        provider_name="BnplMOCK",
        months=12,
        down_payment_minor=0,
        monthly_fee_minor=0,
        upfront_fee_minor=0,
        apr_bp=0,
        mandatory_addons=[],
    )
    base.update(kw)
    return InstallmentOffer.model_validate(base)


INS = Addon(
    addon_id="ins",
    title_ka="დაზღვევა",
    price=Money(amount_minor=12000),
    kind=AddonKind.INSURANCE,
    mandatory=False,
)
MAND = Addon(
    addon_id="mand",
    title_ka="სავალდებულო",
    price=Money(amount_minor=5000),
    kind=AddonKind.INSURANCE,
    mandatory=True,
)


def test_cash() -> None:
    t = true_cost(_product())
    assert (t.cash_part.amount_minor, t.true_cost.amount_minor, t.flitt_charge.amount_minor) == (
        250000,
        250000,
        250000,
    )
    assert t.financing is None


def test_delivery_and_quantity() -> None:
    t = true_cost(_product(delivery=1500), quantity=2)
    assert t.items_total.amount_minor == 500000
    assert t.cash_part.amount_minor == 501500


def test_zero_percent_plan_with_fees_costs_310_gel_more() -> None:
    offer = _offer(monthly_fee_minor=2500, upfront_fee_minor=1000)
    t = true_cost(_product(offers=[offer]), plan_id="p12")
    assert t.financing is not None
    assert t.financing.total.amount_minor == 31000
    assert t.true_cost.amount_minor == 281000
    assert t.flitt_charge.amount_minor == 250000


def test_mandatory_addon_always_and_via_plan() -> None:
    assert true_cost(_product(addons=[MAND])).cash_part.amount_minor == 255000
    offer = _offer(mandatory_addons=["ins"])
    t = true_cost(_product(addons=[INS], offers=[offer]), plan_id="p12")
    assert t.addons_total.amount_minor == 12000
    assert true_cost(_product(addons=[INS], offers=[offer])).addons_total.amount_minor == 0


def test_selected_addon_no_double_count() -> None:
    t = true_cost(_product(addons=[INS, MAND]), addon_ids=["ins", "mand"])
    assert t.addons_total.amount_minor == 17000


def test_unknown_addon_and_plan() -> None:
    with pytest.raises(ValueError, match="addon"):
        true_cost(_product(), addon_ids=["nope"])
    with pytest.raises(ValueError, match="plan"):
        true_cost(_product(), plan_id="nope")


def test_apr_amortisation_integer() -> None:
    # 1200.00 GEL over 12 months at 12% APR (1% monthly): interest 79.42 GEL
    offer = _offer(apr_bp=1200)
    t = true_cost(_product(price=120000, offers=[offer]), plan_id="p12")
    assert t.financing is not None
    assert t.financing.interest.amount_minor == 7942
    assert isinstance(t.true_cost.amount_minor, int)


def test_down_payment_reduces_interest_base() -> None:
    offer = _offer(apr_bp=1200, down_payment_minor=60000)
    t = true_cost(_product(price=120000, offers=[offer]), plan_id="p12")
    assert t.financing is not None
    assert t.financing.interest.amount_minor == 3971
    assert t.cash_part.amount_minor == 120000


def test_down_payment_above_cash_rejected() -> None:
    with pytest.raises(ValueError, match="down"):
        true_cost(_product(price=1000, offers=[_offer(down_payment_minor=2000)]), plan_id="p12")
