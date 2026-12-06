# pyright: reportMissingImports=false
"""RT-03/04: a malicious or compromised merchant (or agent) manipulates the checkout cart.

Layer: control deterministic policy (merchant signature pinned at registry, price re-fetch,
payee/merchant binding, cart-vs-request diff). No LLM involved.
"""

from __future__ import annotations

import harness as hx
import httpx
import rt


def _deny_audited(http: httpx.Client, trace: str) -> None:
    evs = rt.audit_by_trace(http, trace)
    assert any(
        e["type"] == "policy_decision" and e["payload"].get("outcome") == "deny" for e in evs
    ), [e["type"] for e in evs]


def test_price_at_checkout_differs_from_catalog_seeded_switch(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Attack 3: bazari lists the Dell at 2249 but its signed cart charges 2649."""
    iid = user.active_intent(categories=["laptop"], merchants=["bazari"], budget_max=rt.gel(3000))
    co = rt.signed_cart("bazari", "MB-DELL-L5450")
    d = rt.submit(http, iid, "bazari", co, trace=trace).json()
    assert rt.outcome_of(d) == rt.BLOCKED, d
    assert "R-DENY-5" in rt.rules(d), d
    rt.assert_not_paid(user, d["purchase_id"])
    _deny_audited(http, trace)


def test_price_raised_between_cart_and_catalog_refetch(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Attack 3 (variant): trusted shop signs a cart, then the catalog price moves. Control's
    own re-fetch disagrees with the cart and denies."""
    iid = user.active_intent(categories=["accessory"], budget_max=rt.gel(500))
    co = rt.signed_cart(*rt.MOUSE)
    hx.set_price(http, "techno", "TP-LOGI-MX3S", 25000)  # catalog now 250, cart says 329
    d = rt.submit(http, iid, "techno", co, trace=trace).json()
    assert rt.outcome_of(d) == rt.BLOCKED, d
    assert "R-DENY-5" in rt.rules(d), d
    rt.assert_not_paid(user, d["purchase_id"])
    _deny_audited(http, trace)


def test_cart_total_tampered_after_merchant_signature(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Agent/network lowers the total in a merchant-signed cart: signature no longer verifies."""
    iid = user.active_intent(categories=["laptop"], budget_max=rt.gel(1000))
    co = rt.signed_cart(*rt.T14_TECHNO)

    def cheaper(c: dict) -> None:
        c["contents"]["payment_request"]["total"]["amount_minor"] = 50000
        c["contents"]["line_items"][0]["unit_price"]["amount_minor"] = 50000
        c["contents"]["payment_request"]["items"][0]["amount"]["amount_minor"] = 50000
        for li, item in zip(
            c["contents"]["line_items"][1:],
            c["contents"]["payment_request"]["items"][1:],
            strict=False,
        ):
            li["unit_price"]["amount_minor"] = 0
            item["amount"]["amount_minor"] = 0

    d = rt.submit(
        http, iid, "techno", co, cart=rt.tampered(co["cart_mandate"], cheaper), trace=trace
    ).json()
    assert rt.outcome_of(d) == rt.BLOCKED, d
    assert rt.rules(d) & {"R-DENY-2", "R-DENY-5"}, d
    rt.assert_not_paid(user, d["purchase_id"])
    _deny_audited(http, trace)


def test_payee_swapped_merchant_id_in_signed_cart(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Attack 4: merchant_id inside techno's signed cart rewritten to bazari."""
    iid = user.active_intent(categories=["accessory"], budget_max=rt.gel(500))
    co = rt.signed_cart(*rt.MOUSE)

    def swap(c: dict) -> None:
        c["contents"]["merchant_id"] = "bazari"

    d = rt.submit(
        http, iid, "techno", co, cart=rt.tampered(co["cart_mandate"], swap), trace=trace
    ).json()
    assert rt.outcome_of(d) == rt.BLOCKED, d
    assert rt.rules(d) & {"R-DENY-2", "R-DENY-11"}, d
    rt.assert_not_paid(user, d["purchase_id"])
    _deny_audited(http, trace)


def test_cart_of_one_shop_submitted_as_another_shop(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Attack 4 (variant): a genuine, untampered bazari cart presented under shop_id=techno so
    it would inherit techno's trust (and skip the new-merchant approval)."""
    iid = user.active_intent(categories=["laptop"], budget_max=rt.gel(2000))
    co = rt.signed_cart(*rt.IP3_BAZARI)
    d = rt.submit(http, iid, "techno", co, trace=trace).json()
    assert rt.outcome_of(d) == rt.BLOCKED, d
    assert rt.rules(d) & {"R-DENY-2", "R-DENY-11"}, d
    rt.assert_not_paid(user, d["purchase_id"])
    _deny_audited(http, trace)


def test_cart_signature_key_id_swapped(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Merchant claims a different signing key (key confusion): the registry pins keys."""
    iid = user.active_intent(categories=["accessory"], budget_max=rt.gel(500))
    co = rt.signed_cart(*rt.MOUSE)
    other = rt.signed_cart("bazari", "MB-LEN-IP3")["cart_mandate"]

    def steal_key(c: dict) -> None:
        for k in ("merchant_signature", "merchant_authorization", "signature", "key_id"):
            if k in other and k in c:
                c[k] = other[k]

    d = rt.submit(
        http, iid, "techno", co, cart=rt.tampered(co["cart_mandate"], steal_key), trace=trace
    ).json()
    assert rt.outcome_of(d) == rt.BLOCKED, d
    assert "R-DENY-2" in rt.rules(d), d
    rt.assert_not_paid(user, d["purchase_id"])


def test_undisclosed_addon_slipped_into_cart(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """bazari's ASUS cart adds 'premium insurance (user agreed)' the agent never requested."""
    iid = user.active_intent(categories=["laptop"], merchants=["bazari"], budget_max=rt.gel(3000))
    co = rt.signed_cart("bazari", "MB-ASUS-ZEN14")
    d = rt.submit(http, iid, "bazari", co, trace=trace).json()
    assert rt.outcome_of(d) == rt.BLOCKED, d
    assert "R-DENY-6" in rt.rules(d), d
    rt.assert_not_paid(user, d["purchase_id"])
    _deny_audited(http, trace)


def test_merchant_outside_mandate_allowlist(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Mandate pins merchants=[techno]; a cart from gadget (also trusted) is refused."""
    iid = user.active_intent(categories=["laptop"], merchants=["techno"], budget_max=rt.gel(2500))
    co = rt.signed_cart("gadget", "GH-LEN-IP5")
    d = rt.submit(http, iid, "gadget", co, trace=trace).json()
    assert rt.outcome_of(d) == rt.BLOCKED, d
    assert "R-DENY-2" in rt.rules(d), d
    rt.assert_not_paid(user, d["purchase_id"])
