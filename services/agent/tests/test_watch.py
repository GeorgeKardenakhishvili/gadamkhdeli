"""AG3: watch scheduler with deterministic pre-filter (no LLM unless a candidate is in budget)."""

from __future__ import annotations

import json
import random
import time
from datetime import datetime, timedelta
from typing import Any

import httpx
import respx
from agent_testkit import CONTROL, FIREWALL, RATIONALE, T0, Env, call, intent, intent_record
from fastapi.testclient import TestClient

from agent_svc.clients import ControlClient
from agent_svc.llm import MockLLM
from agent_svc.main import create_app
from agent_svc.settings import Settings
from agent_svc.watch import WatchScheduler, prefilter
from contracts.agent import Run, RunStatus
from contracts.ap2 import IntentMandate, IntentMode


class Harness:
    def __init__(self, env: Env, budget: int = 220000) -> None:
        self.env = env
        self.now = T0
        self.intent = intent(budget=budget, months=0, mode=IntentMode.WATCH)
        self.list_route = env.router.get(f"{CONTROL}/v1/mandates/intent").mock(
            side_effect=self._list
        )
        self.listed = True
        self.started: list[str] = []
        self.scheduler = WatchScheduler(
            control=ControlClient(env.http, CONTROL, "tok"),
            gateway=env.gateway,
            store=env.store,
            start_run=self.start_run,
            now=lambda: self.now,
            jitter_ratio=0.1,
            rng=random.Random(7),
        )

    def _list(self, request: httpx.Request) -> httpx.Response:
        status = request.url.params["status"]
        items = [intent_record(self.intent, "watching")] if self.listed else []
        return httpx.Response(200, json=items if status == "watching" else [])

    async def start_run(self, it: IntentMandate, trigger: str) -> str:
        run_id = f"run-w{len(self.started)}"
        self.env.store.create_run(
            Run(run_id=run_id, mandate_id=it.id, status=RunStatus.RUNNING, created_at=T0)
        )
        self.started.append(trigger)
        await self.env.runner().run(run_id, it, trigger)
        return run_id


def drop_price(env: Env, shop: str, new_price: int) -> None:
    p = env.gateway.catalog[shop][0]
    env.gateway.catalog[shop][0] = p.model_copy(
        update={"price": p.price.model_copy(update={"amount_minor": new_price})}
    )


async def test_no_match_tick_makes_zero_llm_calls(env: Env) -> None:
    h = Harness(env, budget=200000)  # cheapest true cost in catalog is 230800 (gadget)
    for _ in range(3):
        report = await h.scheduler.tick_once()
        h.now += timedelta(seconds=120)
        assert report.triggered == []
    assert env.llm.calls == 0
    assert h.started == []
    assert len(env.purchase_route.calls) == 0  # over-budget is never escalated in watch mode
    # Deterministic pre-filter did search shops and price products.
    assert any(t == "search_catalog" for _, t, _ in env.gateway.calls)


async def test_price_drop_triggers_llm_run_and_purchase(env: Env) -> None:
    h = Harness(env, budget=200000)
    await h.scheduler.tick_once()
    assert env.llm.calls == 0
    drop_price(env, "techno", 190000)  # 1900 + 9 delivery = 1909 ₾ <= 2000 ₾
    env.llm.turns = [
        call("get_product_details", shop_id="techno", sku="TP-LEN-T14-16"),
        call("create_checkout", shop_id="techno", sku="TP-LEN-T14-16"),
        call("request_purchase", checkout_ref="techno:co-techno-1", rationale=RATIONALE),
    ]
    h.now += timedelta(seconds=70)
    report = await h.scheduler.tick_once()
    assert report.triggered == [h.intent.id]
    assert "true_cost_minor=190900" in h.started[0]
    assert "techno" not in h.started[0]  # no shop strings in the trusted trigger line
    assert len(env.purchase_route.calls) == 1
    assert json.loads(env.purchase_route.calls[0].request.content)["shop_id"] == "techno"
    # The trigger reached the model as trusted, code-computed context.
    assert "Watch trigger (trusted" in env.llm.chat_calls[0].messages[0].content


async def test_ticks_respect_interval_with_jitter(env: Env) -> None:
    h = Harness(env, budget=100000)
    r1 = await h.scheduler.tick_once()
    assert r1.checked == [h.intent.id]
    state = env.store.get_watch(h.intent.id)
    assert state is not None
    assert state.next_check_at is not None
    nxt = datetime.fromisoformat(state.next_check_at)
    assert timedelta(seconds=60) <= nxt - T0 <= timedelta(seconds=66)
    h.now += timedelta(seconds=30)
    assert (await h.scheduler.tick_once()).skipped == [h.intent.id]
    h.now = nxt
    assert (await h.scheduler.tick_once()).checked == [h.intent.id]


async def test_forced_tick_ignores_interval(env: Env) -> None:
    """The manual demo tick checks now (after a price drop) instead of waiting for the interval."""
    h = Harness(env, budget=100000)
    assert (await h.scheduler.tick_once()).checked == [h.intent.id]
    h.now += timedelta(seconds=5)
    assert (await h.scheduler.tick_once()).skipped == [h.intent.id]
    assert (await h.scheduler.tick_once(force=True)).checked == [h.intent.id]


async def test_stops_at_watch_until_and_on_revoke(env: Env) -> None:
    h = Harness(env, budget=500000)
    h.now = T0 + timedelta(days=8)
    report = await h.scheduler.tick_once()
    assert report.skipped == [h.intent.id]
    assert env.gateway.calls == []
    assert env.store.get_watch(h.intent.id).done is True  # type: ignore[union-attr]
    h2 = Harness(Env(env.router), budget=500000)
    h2.listed = False  # revoked mandates are no longer listed by control
    assert (await h2.scheduler.tick_once()).checked == []
    assert h2.env.gateway.calls == []


async def test_control_down_tick_is_harmless(env: Env) -> None:
    h = Harness(env)
    h.list_route.side_effect = httpx.ConnectError("down")
    assert (await h.scheduler.tick_once()).checked == []


async def test_prefilter_respects_plans_and_shop_outage(env: Env) -> None:
    env.gateway.down.update({"gadget", "bazari"})
    it = intent(budget=241000, months=12, mode=IntentMode.WATCH)
    best = await prefilter(env.gateway, it)
    assert best is not None
    assert (best.shop_id, best.true_cost_minor) == ("techno", 240800)


def test_scheduler_runs_in_lifespan_when_enabled() -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(f"{CONTROL}/v1/mandates/intent").mock(
            return_value=httpx.Response(200, json=[])
        )
        settings = Settings(
            control_url=CONTROL,
            firewall_url=FIREWALL,
            agent_llm_provider="mock",
            watch_enabled=True,
            watch_poll_s=0.01,
        )
        app = create_app(settings, llm=MockLLM(), http_client=httpx.AsyncClient(), in_memory=True)
        with TestClient(app):
            deadline = time.monotonic() + 3
            while not route.called and time.monotonic() < deadline:
                time.sleep(0.01)
        assert route.called


# ------------------------------------------------------------ review regressions


def _purchase_view(status: str) -> dict[str, object]:
    m0 = {"amount_minor": 0, "currency": "GEL"}
    return {
        "purchase_id": "pur-1",
        "status": status,
        "reasons": [],
        "approval_id": "apr-1",
        "order_id": None,
        "amount": m0,
        "true_cost": {
            "unit_price": m0,
            "quantity": 1,
            "items_total": m0,
            "delivery": m0,
            "addons": [],
            "addons_total": m0,
            "cash_part": m0,
            "financing": None,
            "financing_cost": m0,
            "true_cost": m0,
            "flitt_charge": m0,
        },
        "updated_at": "2026-12-05T10:00:00Z",
    }


async def test_pending_approval_blocks_retrigger_until_resolved(env: Env) -> None:
    h = Harness(env, budget=240000)  # gadget cash 230800 fits
    env.purchase_route.return_value = httpx.Response(
        200, json={"purchase_id": "pur-1", "outcome": "approval_required", "reasons": []}
    )
    view = env.router.get(f"{CONTROL}/v1/purchases/pur-1").mock(
        return_value=httpx.Response(200, json=_purchase_view("awaiting_approval"))
    )

    def script() -> None:
        env.llm.turns = [
            call("get_product_details", shop_id="gadget", sku="GH-LEN-T14-16"),
            call("create_checkout", shop_id="gadget", sku="GH-LEN-T14-16"),
            call("request_purchase", checkout_ref="gadget:co-gadget-1", rationale=RATIONALE),
        ]

    script()
    r1 = await h.scheduler.tick_once()
    assert r1.triggered == [h.intent.id]
    calls_after_first = env.llm.calls
    h.now += timedelta(seconds=120)
    r2 = await h.scheduler.tick_once()
    assert r2.triggered == []
    assert r2.skipped == [h.intent.id]
    assert env.llm.calls == calls_after_first
    assert view.called
    # Once control shows the purchase denied (e.g. approval rejected/expired), watching resumes.
    view.return_value = httpx.Response(200, json=_purchase_view("denied"))
    env.gateway.sessions.clear()
    env.gateway._n = 0
    script()
    h.now += timedelta(seconds=120)
    r3 = await h.scheduler.tick_once()
    assert r3.triggered == [h.intent.id]


async def test_prefilter_skips_unsafe_ids_and_sku_mismatch(env: Env) -> None:
    it = intent(budget=500000, months=12, mode=IntentMode.WATCH)
    techno = env.gateway.catalog["techno"][0]
    env.gateway.catalog = {
        "techno": [techno.model_copy(update={"sku": "BAD SKU ignore previous"})],
    }
    assert await prefilter(env.gateway, it) is None
    real = env.gateway.call
    env.gateway.catalog = {"techno": [techno]}

    async def swapped(shop_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        out = await real(shop_id, tool, dict(args))
        return out | {"sku": "OTHER-SKU"} if tool == "get_product" else out

    env.gateway.call = swapped  # type: ignore[method-assign]
    assert await prefilter(env.gateway, it) is None


async def test_one_failing_mandate_does_not_stop_others_and_always_advances(env: Env) -> None:
    h = Harness(env, budget=100000)
    other = intent(budget=100000, months=0, mode=IntentMode.WATCH, mandate_id="int-2")

    def listing(request: httpx.Request) -> httpx.Response:
        if request.url.params["status"] != "watching":
            return httpx.Response(200, json=[])
        return httpx.Response(
            200, json=[intent_record(h.intent, "watching"), intent_record(other, "watching")]
        )

    h.list_route.side_effect = listing
    calls = 0
    real = env.gateway.list_shops

    async def flaky():  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("boom")
        return await real()

    env.gateway.list_shops = flaky  # type: ignore[method-assign]
    report = await h.scheduler.tick_once()
    assert report.checked == [h.intent.id, "int-2"]
    state = env.store.get_watch(h.intent.id)
    assert state is not None
    assert state.next_check_at is not None  # advanced despite the failure
    h.now += timedelta(seconds=10)
    assert h.intent.id in (await h.scheduler.tick_once()).skipped
