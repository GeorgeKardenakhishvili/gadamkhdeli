from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from contracts.ucp import FulfillmentStatus
from postpurchase_svc.main import create_app
from postpurchase_svc.settings import Settings

TOKEN = "test-token"


def test_internal_orders_requires_service_token(make_env) -> None:  # type: ignore[no-untyped-def]
    env: Any = make_env()
    r = env.client.post("/internal/orders", json={}, headers={"x-service-token": "bad"})
    assert r.status_code == 401


def test_register_is_idempotent_and_audited(make_env) -> None:  # type: ignore[no-untyped-def]
    env: Any = make_env()
    env.watch()
    env.watch()
    assert any(e["type"] == "order_watch_created" for e in env.audit_events)
    assert len([e for e in env.audit_events if e["type"] == "order_watch_created"]) == 1


def test_tracking_initial_and_unknown(make_env) -> None:  # type: ignore[no-untyped-def]
    env: Any = make_env()
    env.watch()
    t = env.client.get("/v1/orders/ord-1/tracking").json()
    assert t["status"] == "processing"
    assert "price_protection" not in t  # removed (D9)
    assert env.client.get("/v1/orders/nope/tracking").status_code == 404


def test_delivery_tick_updates_tracking(make_env) -> None:  # type: ignore[no-untyped-def]
    env: Any = make_env()
    env.watch()
    env.gw.set_delivery(
        "ord-1", FulfillmentStatus.DELIVERED, "CourierMOCK: ჩაბარებულია photo_url=http://s/p.png"
    )
    asyncio.run(env.svc.delivery_tick())
    t = env.client.get("/v1/orders/ord-1/tracking").json()
    assert t["status"] == "delivered"
    assert t["events"][0]["status"] == "delivered"
    assert any(
        e["payload"].get("event") == "delivery_status" and e["payload"]["has_photo"]
        for e in env.audit_events
    )
    calls = env.gw.order_calls
    asyncio.run(env.svc.delivery_tick())  # delivered orders are no longer polled
    assert env.gw.order_calls == calls


def test_shop_down_retries_next_tick_without_crash(make_env) -> None:  # type: ignore[no-untyped-def]
    env: Any = make_env()
    env.watch()
    env.gw.set_delivery("ord-1", FulfillmentStatus.SHIPPED)
    env.gw.down = True
    asyncio.run(env.svc.delivery_tick())
    assert env.client.get("/v1/orders/ord-1/tracking").json()["status"] == "processing"
    env.gw.down = False
    asyncio.run(env.svc.delivery_tick())
    assert env.client.get("/v1/orders/ord-1/tracking").json()["status"] == "shipped"


def test_workers_run_in_lifespan_when_enabled(tmp_path: Path, make_gateway) -> None:  # type: ignore[no-untyped-def]
    gw = make_gateway()
    settings = Settings(
        data_dir=str(tmp_path),
        service_token=TOKEN,
        workers_enabled=True,
        delivery_poll_interval_s=0.01,
        control_url="http://127.0.0.1:9",
    )
    with TestClient(create_app(settings, gateway=gw)) as c:
        c.post(
            "/internal/orders",
            headers={"x-service-token": TOKEN},
            json={
                "order_id": "o",
                "shop_id": "shop-1",
                "sku": "lap-1",
                "qty": 1,
                "paid_unit_price": {"amount_minor": 100_000, "currency": "GEL"},
                "purchase_id": "p",
            },
        )
        gw.set_delivery("o", FulfillmentStatus.SHIPPED)
        import time

        for _ in range(100):
            if gw.order_calls:
                break
            time.sleep(0.02)
    assert gw.order_calls > 0
