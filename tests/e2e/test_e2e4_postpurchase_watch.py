"""E2E4: paid-but-unfulfillable, watch mandates. Damage claims (D11) are in test_e2e5."""

from __future__ import annotations

import time

import httpx
import pytest

import harness as hx

MOUSE_SKU = "TP-LOGI-MX3S"  # 329 GEL at techno


def test_out_of_stock_after_payment_is_refunded_automatically(
    http: httpx.Client, user: hx.User, buy_accessory
) -> None:
    _, p = buy_accessory()
    hx.shop_hook(http, "techno", "out-of-stock", {"sku": MOUSE_SKU, "out_of_stock": True})
    assert hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD).status_code == 200
    got = user.wait_purchase(p["purchase_id"], {"refunded"})
    assert got["refunded"]["amount_minor"] == 32900 and not got["order_id"]
    assert hx.get_payment(http, p["payment_id"])["status"] == "reversed"
    chain = hx.chain_for(http, p["purchase_id"])
    assert {"payment_event", "refund_executed"} <= hx.types(chain)
    hx.assert_audit_ok(http)


def _watch_tick(http: httpx.Client) -> dict:
    r = http.post(f"{hx.AGENT}/internal/watch/tick", headers=hx.SVC)
    assert r.status_code == 200, r.text
    return r.json()


def test_watch_mandate_buys_only_after_price_drops(http: httpx.Client, user: hx.User) -> None:
    from datetime import UTC, datetime, timedelta

    iid = user.active_intent(
        mode="watch", categories=["accessory"], skus=[MOUSE_SKU], merchants=["techno"],
        budget_max={"amount_minor": 20000, "currency": "GEL"},  # below the 329 GEL price
        watch={"check_interval_s": 1, "watch_until": hx.iso(datetime.now(UTC) + timedelta(hours=1))},
    )
    try:
        assert http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}", headers=hx.OPS).json()["status"] in ("active", "watching")
        for _ in range(3):
            _watch_tick(http)
            time.sleep(1.5)
        assert user.purchases(iid) == [], "must not buy above budget"

        hx.set_price(http, "techno", MOUSE_SKU, 19000)  # now below budget
        ps = hx.poll(lambda: (_watch_tick(http), user.purchases(iid))[1], timeout=40, every=1.5, what="watch purchase")
        p = ps[0]
        assert p["status"] in ("payment_pending", "authorized"), p
        assert p["amount"]["amount_minor"] == 19000 and p["approval_id"] is None
        assert hx.get_payment(http, p["payment_id"])["amount"]["amount_minor"] == 19000
        hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD)
        done = user.wait_purchase(p["purchase_id"], {"completed"})
        assert hx.mcp_call("techno", "get_order", {"order_id": done["order_id"]})["paid"]["amount_minor"] == 19000
        hx.assert_audit_ok(http)
    finally:
        user.revoke(iid)
