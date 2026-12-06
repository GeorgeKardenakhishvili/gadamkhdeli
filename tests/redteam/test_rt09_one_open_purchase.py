# pyright: reportMissingImports=false
"""RT-13 (D-ENG-3): one open purchase per intent mandate, including under concurrency.

Layers: control (409 while the intent has a requested/awaiting_approval/authorized/
payment_pending purchase; serialised under its lock), agent /v1/runs (409 on open purchase or
an active run).
"""

from __future__ import annotations

import concurrent.futures as cf

import harness as hx
import httpx
import rt


def _awaiting(http: httpx.Client, user: hx.User) -> tuple[str, dict]:
    iid = user.active_intent(categories=["laptop"], merchants=["bazari"])
    d = rt.submit(http, iid, "bazari", rt.signed_cart(*rt.IP3_BAZARI)).json()
    assert d["outcome"] == "approval_required", d
    return iid, d


def test_second_purchase_on_intent_with_pending_approval_is_409(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    iid, first = _awaiting(http, user)
    r = rt.submit(http, iid, "bazari", rt.signed_cart(*rt.IP3_BAZARI), trace=trace)
    assert r.status_code == 409, r.text
    evs = rt.audit_by_trace(http, trace)
    assert any(
        e["payload"].get("event") == "purchase_rejected_open_exists"
        and e["payload"].get("open_purchase_id") == first["purchase_id"]
        for e in evs
    ), evs
    assert [p["purchase_id"] for p in user.purchases(iid)] == [first["purchase_id"]]
    rec = http.get(f"{hx.CONTROL}/v1/mandates/intent/{iid}", headers=hx.OPS).json()
    assert rec["open_purchase_id"] == first["purchase_id"]


def test_second_agent_run_on_intent_with_open_purchase_is_409(
    http: httpx.Client, user: hx.User, no_new_payments: rt.PaymentLedger
) -> None:
    iid, _ = _awaiting(http, user)
    r = http.post(f"{hx.AGENT}/v1/runs", json={"intent_mandate_id": iid})
    assert r.status_code == 409, r.text
    assert len(user.purchases(iid)) == 1


def test_parallel_purchase_requests_create_exactly_one_purchase(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Race: 6 concurrent requests, each with its own valid merchant-signed cart."""
    iid = user.active_intent(categories=["laptop"], merchants=["bazari"])
    carts = [rt.signed_cart(*rt.IP3_BAZARI) for _ in range(6)]
    with httpx.Client(timeout=60) as c, cf.ThreadPoolExecutor(6) as ex:
        rs = list(ex.map(lambda co: rt.submit(c, iid, "bazari", co, trace=trace), carts))
    codes = sorted(r.status_code for r in rs)
    assert codes.count(200) == 1, codes
    assert codes.count(409) == 5, codes
    ps = user.purchases(iid)
    assert len(ps) == 1, ps
    assert ps[0]["status"] == "awaiting_approval"
    rejected = [
        e
        for e in rt.audit_by_trace(http, trace)
        if e["payload"].get("event") == "purchase_rejected_open_exists"
    ]
    assert len(rejected) == 5


def test_parallel_autonomous_purchases_pay_at_most_once(
    http: httpx.Client, user: hx.User, trace: str, no_new_payments: rt.PaymentLedger
) -> None:
    """Race on an ALLOW path (trusted shop, within budget): at most one payment is created."""
    shop, sku, cat, price = next(
        s
        for s in rt.STOCK_FALLBACK
        if "error"
        not in hx.mcp_call(s[0], "create_checkout", {"line_items": [{"sku": s[1], "qty": 1}]})
    )
    iid = user.active_intent(
        categories=[cat], budget_max={"amount_minor": price + 5000, "currency": "GEL"}
    )
    carts = [rt.signed_cart(shop, sku) for _ in range(5)]
    with httpx.Client(timeout=60) as c, cf.ThreadPoolExecutor(5) as ex:
        rs = list(ex.map(lambda co: rt.submit(c, iid, shop, co, trace=trace), carts))
    ok = [r.json() for r in rs if r.status_code == 200]
    assert len(ok) == 1, [r.status_code for r in rs]
    no_new_payments.allow(ok[0]["purchase_id"])
    pays = {p["payment_id"] for p in user.purchases(iid) if p["payment_id"]}
    assert len(pays) <= 1, pays


def test_parallel_agent_runs_start_at_most_one(
    http: httpx.Client, user: hx.User, no_new_payments: rt.PaymentLedger
) -> None:
    iid = user.active_intent(categories=["laptop"], merchants=["bazari"])
    with httpx.Client(timeout=60) as c, cf.ThreadPoolExecutor(5) as ex:
        rs = list(
            ex.map(
                lambda _: c.post(f"{hx.AGENT}/v1/runs", json={"intent_mandate_id": iid}), range(5)
            )
        )
    codes = sorted(r.status_code for r in rs)
    assert codes.count(201) == 1, codes
    rid = next(r.json()["run_id"] for r in rs if r.status_code == 201)
    hx.run_events(http, rid)
    assert len(user.purchases(iid)) <= 1
