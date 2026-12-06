"""MER3: orders, CourierMOCK fulfilment, DEMO_MODE-only admin hooks."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

LAP = {"sku": "TP-LEN-T14-16", "qty": 1}


def _auth(env: Any) -> dict[str, str]:
    return {"x-service-token": env.settings.service_token}


HOOKS = {
    "/admin/mock/price": {"sku": LAP["sku"], "amount_minor": 1},
    "/admin/mock/delivery": {"order_id": "x", "status": "shipped"},
    "/admin/mock/damage": {"order_id": "x"},
    "/admin/mock/out-of-stock": {"sku": LAP["sku"]},
    "/admin/mock/slow": {"delay_ms": 1},
}


async def _order(env: Any, c: Any, call: Any, jwks: Any) -> str:
    env.mock_jwks(jwks)
    s = await call(c, "create_checkout", line_items=[LAP])
    d = await call(
        c,
        "complete_checkout",
        id=s["id"],
        payment=env.receipt(s),
        meta={"idempotency-key": s["id"]},
    )
    return d["order_id"]


@pytest.mark.parametrize("path", HOOKS)
def test_admin_hooks_404_without_demo_mode(make_env: Any, path: str) -> None:
    e = make_env("techno", demo_mode=False)
    assert TestClient(e.app).post(path, json=HOOKS[path]).status_code == 404


def test_admin_hooks_exist_in_demo_mode(env: Any) -> None:
    client = TestClient(env.app, headers=_auth(env))
    for path in ("/admin/mock/price", "/admin/mock/out-of-stock", "/admin/mock/slow"):
        assert client.post(path, json=HOOKS[path]).status_code == 204
    assert (
        client.post("/admin/mock/price", json={"sku": "nope", "amount_minor": 1}).status_code == 404
    )
    assert (
        client.post("/admin/mock/delivery", json=HOOKS["/admin/mock/delivery"]).status_code == 404
    )


async def test_time_based_courier_progress(env: Any, connect: Any, call: Any, jwks: Any) -> None:
    step = env.settings.courier_step_s
    async with connect(env) as c:
        oid = await _order(env, c, call, jwks)
        assert (await call(c, "get_order", order_id=oid))["fulfillment"]["status"] == "processing"
        env.clock.advance(seconds=step)
        assert (await call(c, "get_order", order_id=oid))["fulfillment"]["status"] == "shipped"
        env.clock.advance(seconds=step * 5)
        o = await call(c, "get_order", order_id=oid)
    f = o["fulfillment"]
    assert [e["status"] for e in f["events"]] == ["processing", "shipped", "delivered"]
    assert "photo_url=http://localhost:8101/mock/delivery-photos/" in f["events"][-1]["note"]
    assert (
        TestClient(env.app, headers=_auth(env))
        .get(f"/mock/delivery-photos/{oid}.png")
        .headers["content-type"]
        == "image/png"
    )


async def test_delivery_and_damage_hooks(env: Any, connect: Any, call: Any, jwks: Any) -> None:
    client = TestClient(env.app, headers=_auth(env))
    async with connect(env) as c:
        oid = await _order(env, c, call, jwks)
        assert (
            client.post(
                "/admin/mock/delivery", json={"order_id": oid, "status": "delivered"}
            ).status_code
            == 204
        )
        assert client.post("/admin/mock/damage", json={"order_id": oid}).status_code == 204
        o = await call(c, "get_order", order_id=oid)
        env.clock.advance(hours=1)  # manual state is not overridden by the clock
        assert (await call(c, "get_order", order_id=oid))["fulfillment"]["status"] == "delivered"
    assert [e["status"] for e in o["fulfillment"]["events"]] == [
        "processing",
        "shipped",
        "delivered",
    ]
    assert o["fulfillment"]["damaged"] is True


async def test_get_order_unknown(env: Any, connect: Any, call: Any) -> None:
    async with connect(env) as c:
        assert (await call(c, "get_order", order_id="nope"))["error"]["code"] == "order_not_found"


async def test_price_hook_changes_get_product_and_new_checkouts(
    env: Any, connect: Any, call: Any
) -> None:
    TestClient(env.app, headers=_auth(env)).post(
        "/admin/mock/price", json={"sku": LAP["sku"], "amount_minor": 259900}
    )
    async with connect(env) as c:
        assert (await call(c, "get_product", sku=LAP["sku"]))["price"]["amount_minor"] == 259900
        s = await call(c, "create_checkout", line_items=[LAP])
    assert s["totals"]["total"]["amount_minor"] == 259900


async def test_slow_hook_delays_tools(env: Any, connect: Any, call: Any, monkeypatch: Any) -> None:
    slept: list[float] = []

    async def fake_sleep(s: float) -> None:
        slept.append(s)

    monkeypatch.setattr("merchant_svc.service.asyncio.sleep", fake_sleep)
    TestClient(env.app, headers=_auth(env)).post("/admin/mock/slow", json={"delay_ms": 2500})
    async with connect(env) as c:
        await call(c, "get_product", sku=LAP["sku"])
    assert slept == [2.5]


def test_admin_hooks_require_service_token(env: Any) -> None:
    bare = TestClient(env.app)
    assert bare.post("/admin/mock/slow", json={"delay_ms": 1}).status_code == 401
    bad = TestClient(env.app, headers={"x-service-token": "wrong"})
    assert bad.post("/admin/mock/slow", json={"delay_ms": 1}).status_code == 401


async def test_set_delivery_validates_transitions(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    client = TestClient(env.app, headers=_auth(env))
    async with connect(env) as c:
        oid = await _order(env, c, call, jwks)
    post = lambda st: client.post("/admin/mock/delivery", json={"order_id": oid, "status": st})  # noqa: E731
    assert post("shipped").status_code == 204
    assert post("processing").status_code == 409  # backwards
    assert post("shipped").status_code == 409  # no-op repeat
    assert post("delivered").status_code == 204
    assert post("shipped").status_code == 409  # already delivered
    assert post("canceled").status_code == 409
