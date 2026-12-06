"""The real McpShopGateway against a real merchant process (spawned via uvicorn, not imported).

Only localhost is contacted. Firewall/control are httpx MockTransports. Skipped if the merchant
cannot start (e.g. the merchant package is not installed in this environment).
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from agent_testkit import RATIONALE, call, decision, firewall_handler, intent

from agent_svc.clients import AuditClient, ControlClient, FirewallClient
from agent_svc.llm import MockLLM
from agent_svc.runner import AgentRunner
from agent_svc.screening import Screener
from agent_svc.settings import Settings
from agent_svc.shops import McpShopGateway, ShopToolError, ShopUnavailableError
from agent_svc.store import Store, make_engine
from contracts.agent import Run, RunStatus
from contracts.common import utcnow


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def merchant_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    port = _free_port()
    data = tmp_path_factory.mktemp("merchant")
    env = os.environ | {
        "SHOP_ID": "gadget",
        "PORT": str(port),
        "DATA_DIR": str(data),
        "DEMO_MODE": "false",
        "COURIER_STEP_S": "0",
        "PUBLIC_URL": f"http://127.0.0.1:{port}",
    }
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, local test server
        [
            sys.executable,
            "-m",
            "uvicorn",
            "merchant_svc.main:app",
            "--port",
            str(port),
            "--host",
            "127.0.0.1",
            "--log-level",
            "warning",
        ],
        env=env,
        cwd=str(data),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                pytest.skip("merchant process exited at startup")
            try:
                if httpx.get(f"{url}/health", timeout=0.5).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        else:
            pytest.skip("merchant did not start in time")
        yield url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


async def test_gateway_discovers_and_calls_real_merchant(merchant_url: str) -> None:
    async with httpx.AsyncClient() as http:
        gw = McpShopGateway(http, [merchant_url, "http://127.0.0.1:1"], timeout_s=5)
        listing = await gw.list_shops()
        assert [s.shop_id for s in listing.shops] == ["gadget"]
        assert listing.unreachable == ["http://127.0.0.1:1"]
        found = await gw.call("gadget", "search_catalog", {"query": "Lenovo", "limit": 5})
        assert "GH-LEN-T14-16" in {i["sku"] for i in found["items"]}
        product = await gw.call("gadget", "get_product", {"sku": "GH-LEN-T14-16"})
        assert product["price"]["amount_minor"] == 229900
        with pytest.raises(ShopToolError):
            await gw.call("gadget", "get_product", {"sku": "NOPE"})
        with pytest.raises(ShopUnavailableError):
            await gw.call("nonexistent", "get_product", {"sku": "x"})


async def test_full_run_against_real_merchant(merchant_url: str, tmp_path: Path) -> None:
    purchases: list[dict[str, object]] = []

    def control(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/purchases":
            purchases.append(json.loads(request.content))
            return httpx.Response(200, json=decision("approval_required", rule="R-APP-3"))
        if request.url.path == "/v1/merchants":
            return httpx.Response(200, json=[])
        return httpx.Response(201, json={})

    fw = firewall_handler()
    mocked = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: fw(r) if r.url.host == "firewall.test" else control(r)
        )
    )
    async with httpx.AsyncClient() as http:
        llm = MockLLM(
            turns=[
                call("get_product_details", shop_id="gadget", sku="GH-LEN-T14-16"),
                call(
                    "create_checkout",
                    shop_id="gadget",
                    sku="GH-LEN-T14-16",
                    plan_id="gadget-0-12-fee",
                ),
            ]
        )
        store = Store(make_engine(None))
        settings = Settings(agent_llm_provider="mock", watch_enabled=False)
        runner = AgentRunner(
            settings=settings,
            llm=llm,
            gateway=McpShopGateway(http, [merchant_url], timeout_s=5),
            screener=Screener(FirewallClient(mocked, "http://firewall.test", "tok")),
            control=ControlClient(mocked, "http://control.test", "tok"),
            audit=AuditClient(mocked, "http://control.test", "tok", retry_delay_s=0),
            store=store,
        )

        # The checkout ref is only known after create_checkout: script the buy dynamically.
        def buy(messages):  # type: ignore[no-untyped-def]
            ref = json.loads(messages[-1].content)["checkout_ref"]
            return call("request_purchase", checkout_ref=ref, rationale=RATIONALE)

        llm.turns.append(buy)
        store.create_run(
            Run(run_id="r1", mandate_id="int-1", status=RunStatus.RUNNING, created_at=utcnow())
        )
        status = await runner.run("r1", intent(budget=300000))
    await mocked.aclose()
    assert status is RunStatus.WAITING_APPROVAL
    cart = purchases[0]["cart_mandate"]
    assert cart["merchant_authorization"]  # type: ignore[index]
    assert purchases[0]["requested_checkout"]["addon_ids"] == ["INS-12"]  # type: ignore[index]
    final = store.events("r1")[-1].text_ka
    assert "+310.80 ₾" in final
