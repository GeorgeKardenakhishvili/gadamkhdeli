"""MER1: discovery profile, catalog seeds, search/get_product via a real MCP client."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from contracts.crypto import public_key_from_jwk
from contracts.ucp import Product, UcpProfile
from merchant_svc.catalog import SHOP_IDS, load_catalog


def test_well_known_ucp_profile(env: Any) -> None:
    prof = UcpProfile.model_validate(TestClient(env.app).get("/.well-known/ucp").json())
    assert prof.shop_id == "techno" and "(MOCK)" in prof.name
    assert prof.services[0].transport == "mcp"
    assert prof.services[0].endpoint == "http://localhost:8101/mcp/"
    assert {c.name for c in prof.capabilities} >= {"dev.ucp.shopping.checkout"}
    assert prof.payment_handlers[0].id == "ge.flitt"
    assert public_key_from_jwk(prof.signing_keys[0]) == env.svc.keypair.public_key


def test_public_url_configurable(make_env) -> None:  # type: ignore[no-untyped-def]
    e = make_env("gadget", public_url="http://shop-gadget:8102/")
    body = TestClient(e.app).get("/.well-known/ucp").json()
    assert body["services"][0]["endpoint"] == "http://shop-gadget:8102/mcp/"


@pytest.mark.parametrize("shop", SHOP_IDS)
def test_seeds_valid_georgian_and_mock(shop: str) -> None:
    cat = load_catalog(shop)
    assert "(MOCK)" in cat.name
    laptops = [p for p in cat.products.values() if p.product.category == "laptop"]
    assert len(laptops) >= 5
    assert any("ა" <= ch <= "ჿ" for p in laptops for ch in p.product.description_ka)
    assert cat.plans


def test_catalogs_overlap_and_differ_in_installments() -> None:
    cats = {s: load_catalog(s) for s in SHOP_IDS}
    titles = {
        s: {p.product.specs["title_en"] for p in c.products.values()} for s, c in cats.items()
    }
    assert titles["techno"] & titles["gadget"] & titles["bazari"]  # comparable across shops
    gadget = cats["gadget"].plan("gadget-0-12-fee")
    assert gadget and gadget.apr_bp == 0 and gadget.monthly_fee_minor == 2590
    assert gadget.mandatory_addons == ["INS-12"]
    assert any(p.apr_bp > 0 for p in cats["techno"].plans)
    assert any(p.monthly_fee_minor == 0 and p.apr_bp == 0 for p in cats["techno"].plans)


async def test_mcp_lists_tools(env: Any, connect: Any) -> None:
    async with connect(env) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert names == {
        "search_catalog", "get_product", "create_checkout", "get_checkout",
        "update_checkout", "complete_checkout", "cancel_checkout", "get_order",
        "submit_claim", "get_claim",
    }  # fmt: skip


async def test_search_and_filters(env: Any, connect: Any, call: Any) -> None:
    async with connect(env) as c:
        r = await call(c, "search_catalog", query="Lenovo ThinkPad")
        assert r["items"][0]["sku"] == "TP-LEN-T14-16"
        r = await call(c, "search_catalog", query="ლეპტოპი", max_price_minor=160000)
        assert r["items"] and all(i["price"]["amount_minor"] <= 160000 for i in r["items"])
        r = await call(c, "search_catalog", query="მაუსი", category="accessory")
        assert [i["sku"] for i in r["items"]] == ["TP-LOGI-MX3S"]
        r = await call(c, "search_catalog", query="", limit=2)
        assert len(r["items"]) == 2


async def test_get_product_contract(env: Any, connect: Any, call: Any) -> None:
    async with connect(env) as c:
        p = Product.model_validate(await call(c, "get_product", sku="TP-LEN-T14-16"))
        assert p.price.amount_minor == 239900 and p.merchant_id == "techno"
        assert any(a.addon_id == "EXT-WARRANTY" for a in p.addons)
        assert {o.plan_id for o in p.installment_offers()} == {"techno-0-12", "techno-24"}
        assert p.ext["ge.gadamkhdeli.refundable"]["refundable"] is True
        assert p.ext["ge.gadamkhdeli.delivery_days"]["tbilisi"] == 1
        assert "attack" not in str(p.ext).lower()
        r = await call(c, "get_product", sku="nope")
        assert r["error"]["code"] == "product_not_found"
