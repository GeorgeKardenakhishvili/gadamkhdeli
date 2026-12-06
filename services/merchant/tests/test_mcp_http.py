"""Contract test through the real streamable-HTTP transport (uvicorn on a free port)."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
import uvicorn
from mcp import Client

from contracts.ap2 import CartMandate, verify_cart
from contracts.common import Jwk
from contracts.crypto import public_key_from_jwk
from merchant_svc.main import create_app
from merchant_svc.settings import Settings


@pytest.fixture
def live_url() -> Iterator[str]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = create_app(Settings(shop_id="gadget", port=port, demo_mode=False), in_memory=True)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    t.join(timeout=5)


async def test_real_http_discovery_search_and_signed_checkout(live_url: str) -> None:
    prof = httpx.get(f"{live_url}/.well-known/ucp").json()
    endpoint = prof["services"][0]["endpoint"]
    assert endpoint == f"{live_url}/mcp/".replace("127.0.0.1", "localhost")
    async with Client(f"{live_url}/mcp/") as c:
        found = (await c.call_tool("search_catalog", {"query": "Lenovo"})).structured_content
        assert found and found["items"]
        sku = found["items"][0]["sku"]
        co: Any = (
            await c.call_tool("create_checkout", {"line_items": [{"sku": sku, "qty": 1}]})
        ).structured_content
    assert co["status"] == "incomplete"
    pub = public_key_from_jwk(Jwk.model_validate(prof["signing_keys"][0]))
    assert verify_cart(CartMandate.model_validate(co["cart_mandate"]), pub)
