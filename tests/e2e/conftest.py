"""e2e fixtures. The suite runs against an already-running compose stack (tests/e2e/up.sh)."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent))

import harness as hx  # noqa: E402


@pytest.fixture(scope="session")
def http() -> Iterator[httpx.Client]:
    with httpx.Client(timeout=30) as c:
        yield c


def _unavailable(msg: str) -> None:
    """Skip for ad-hoc local runs; FAIL under E2E_REQUIRED=1 (scripts/verify.sh), so a stack in
    the wrong mode can never turn the gate green by skipping everything."""
    if os.environ.get("E2E_REQUIRED") == "1":
        pytest.fail(f"E2E_REQUIRED=1: {msg}", pytrace=False)
    pytest.skip(msg)


@pytest.fixture(scope="session", autouse=True)
def stack(http: httpx.Client) -> None:
    """Skip everything with a clear message when the stack is down or not in e2e (mock) mode."""
    down = []
    for name, port in hx.PORTS.items():
        try:
            ok = http.get(f"http://localhost:{port}/health", timeout=3).status_code == 200
        except httpx.HTTPError:
            ok = False
        if not ok:
            down.append(f"{name}:{port}")
    if down:
        _unavailable(f"stack is down ({', '.join(down)}). Run tests/e2e/up.sh first")
    try:
        prov = subprocess.run(  # noqa: S603
            ["docker", "compose", "exec", "-T", "agent", "printenv", "AGENT_LLM_PROVIDER"],  # noqa: S607
            cwd=hx.ROOT, capture_output=True, text=True, timeout=30, check=False,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        prov = ""
    if prov != "mock-policy" and (prov or os.environ.get("E2E_REQUIRED") == "1"):
        _unavailable(f"agent runs AGENT_LLM_PROVIDER={prov or '?'}; e2e needs mock-policy (tests/e2e/up.sh)")
    try:
        vision = subprocess.run(  # noqa: S603
            ["docker", "compose", "exec", "-T", "postpurchase", "printenv", "VISION_PROVIDER"],  # noqa: S607
            cwd=hx.ROOT, capture_output=True, text=True, timeout=30, check=False,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        vision = ""
    if vision != "mock" and (vision or os.environ.get("E2E_REQUIRED") == "1"):
        _unavailable(f"postpurchase runs VISION_PROVIDER={vision or '?'}; e2e needs mock (tests/e2e/up.sh)")
    # Control discovers merchants in the background after /health turns green.
    deadline = time.monotonic() + 60
    want = {"techno", "gadget", "bazari"}
    while True:
        try:
            got = {m["shop_id"] for m in http.get(f"{hx.CONTROL}/v1/merchants", timeout=3).json()}
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            got = set()
        if want <= got:
            break
        if time.monotonic() > deadline:
            pytest.fail(f"control discovered {sorted(got)}; expected {sorted(want)} within 60s")
        time.sleep(1)


@pytest.fixture(autouse=True)
def clean_world(http: httpx.Client) -> Iterator[None]:
    """Known starting state: seed prices, in stock, default merchant trust (bazari = new)."""

    def reset() -> None:
        for shop, skus in hx.SEED_PRICES.items():
            for sku, price in skus.items():
                hx.set_price(http, shop, sku, price)
                hx.shop_hook(http, shop, "out-of-stock", {"sku": sku, "out_of_stock": False})
        hx.shop_hook(http, "techno", "out-of-stock", {"sku": "TP-LOGI-MX3S", "out_of_stock": False})
        hx.set_price(http, "techno", "TP-LOGI-MX3S", 32900)
        # Units available now (net of sales): the claim and refund suites buy many mice/laptops.
        for sku in ("TP-LOGI-MX3S", "TP-LEN-T14-16"):
            hx.shop_hook(http, "techno", "stock", {"sku": sku, "stock": 50})
        hx.shop_hook(http, "gadget", "stock", {"sku": "GH-LEN-IP5", "stock": 50})  # D12 hold suites
        for shop, trust in (("techno", "known"), ("gadget", "known"), ("bazari", "new")):
            r = http.post(
                f"{hx.CONTROL}/admin/mock/merchants/{shop}/trust", params={"trust": trust}, headers=hx.OPS
            )
            assert r.status_code == 200, r.text

    reset()
    yield
    reset()


@pytest.fixture
def user(http: httpx.Client) -> hx.User:
    return hx.User(http)


@pytest.fixture
def buy_accessory(http: httpx.Client, user: hx.User):  # noqa: ANN201
    """Agent-driven purchase of the only accessory (techno mouse, 329 GEL, trusted, cash)."""

    def _buy(budget_minor: int = 50000) -> tuple[str, dict]:
        iid = user.active_intent(
            categories=["accessory"], budget_max={"amount_minor": budget_minor, "currency": "GEL"}
        )
        hx.run_to_end(http, iid)
        ps = user.purchases(iid)
        assert len(ps) == 1, ps
        return iid, ps[0]

    return _buy
