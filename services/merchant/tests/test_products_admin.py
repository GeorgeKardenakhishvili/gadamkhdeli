"""MER-ADM: product/stock admin view for the demo dashboard (DEMO_MODE only)."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

LAP = {"sku": "TP-LEN-T14-16", "qty": 1}


def _client(env: Any) -> TestClient:
    return TestClient(env.app, headers={"x-service-token": env.settings.service_token})


def _row(c: TestClient, sku: str) -> dict[str, Any]:
    r = c.get("/admin/mock/products")
    assert r.status_code == 200, r.text
    return next(p for p in r.json() if p["sku"] == sku)


def test_products_lists_whole_catalog_with_stock_and_prices(env: Any) -> None:
    c = _client(env)
    rows = c.get("/admin/mock/products").json()
    assert len(rows) == len(env.svc.catalog.products)
    row = _row(c, LAP["sku"])
    seed = env.svc.catalog.products[LAP["sku"]]
    assert row["title_ka"] == seed.product.title_ka
    assert row["category"] == seed.product.category
    assert row["base_price_minor"] == seed.product.price.amount_minor
    assert row["price_minor"] == seed.product.price.amount_minor
    assert row["stock"] == row["seed_stock"] == seed.stock
    assert row["out_of_stock"] is False
    assert row["specs"] == seed.product.specs
    assert "attack" in row


def test_price_and_out_of_stock_overrides_show_in_list(env: Any) -> None:
    c = _client(env)
    c.post("/admin/mock/price", json={"sku": LAP["sku"], "amount_minor": 123400})
    c.post("/admin/mock/out-of-stock", json={"sku": LAP["sku"], "out_of_stock": True})
    row = _row(c, LAP["sku"])
    assert row["price_minor"] == 123400
    assert row["out_of_stock"] is True
    assert row["stock"] == 0


async def test_set_stock_is_net_of_sales_and_clears_out_of_stock(
    env: Any, connect: Any, call: Any
) -> None:
    c = _client(env)
    c.post("/admin/mock/out-of-stock", json={"sku": LAP["sku"], "out_of_stock": True})
    assert c.post("/admin/mock/stock", json={"sku": LAP["sku"], "stock": 3}).status_code == 204
    row = _row(c, LAP["sku"])
    assert row["stock"] == 3
    assert row["out_of_stock"] is False
    async with connect(env) as cl:
        assert (await call(cl, "get_product", sku=LAP["sku"]))["in_stock"] is True


async def test_stock_zero_makes_product_unavailable(env: Any, connect: Any, call: Any) -> None:
    c = _client(env)
    assert c.post("/admin/mock/stock", json={"sku": LAP["sku"], "stock": 0}).status_code == 204
    async with connect(env) as cl:
        assert (await call(cl, "get_product", sku=LAP["sku"]))["in_stock"] is False


def test_stock_validation(env: Any) -> None:
    c = _client(env)
    assert c.post("/admin/mock/stock", json={"sku": "nope", "stock": 1}).status_code == 404
    assert c.post("/admin/mock/stock", json={"sku": LAP["sku"], "stock": -1}).status_code == 422
    assert c.post("/admin/mock/stock", json={"sku": LAP["sku"], "stock": 10**7}).status_code == 422


def test_reset_restores_seed_prices_and_stock(env: Any) -> None:
    c = _client(env)
    c.post("/admin/mock/price", json={"sku": LAP["sku"], "amount_minor": 1})
    c.post("/admin/mock/stock", json={"sku": LAP["sku"], "stock": 0})
    assert c.post("/admin/mock/reset").status_code == 204
    row = _row(c, LAP["sku"])
    assert row["price_minor"] == row["base_price_minor"]
    assert row["stock"] == row["seed_stock"]


def test_product_admin_requires_token_and_demo_mode(env: Any, make_env: Any) -> None:
    bare = TestClient(env.app)
    assert bare.get("/admin/mock/products").status_code == 401
    assert bare.post("/admin/mock/stock", json={"sku": LAP["sku"], "stock": 1}).status_code == 401
    off = TestClient(make_env("techno", demo_mode=False).app)
    assert off.get("/admin/mock/products").status_code == 404
    assert off.post("/admin/mock/reset").status_code == 404
