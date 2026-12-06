"""AG1 chat -> IntentDraft and the HTTP API (runs + SSE), through FastAPI TestClient."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import jsonschema
import pytest
import respx
from agent_testkit import (
    CONTROL,
    FIREWALL,
    RATIONALE,
    T0,
    FakeShopGateway,
    call,
    decision,
    firewall_handler,
    intent,
    intent_record,
)
from fastapi.testclient import TestClient

from agent_svc.chat import EXTRACTION_SCHEMA
from agent_svc.llm import LLMError, MockLLM
from agent_svc.main import create_app
from agent_svc.settings import Settings
from contracts.ap2 import IntentDraft

FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "chat_extraction_laptop.json").read_text()
)


class App:
    def __init__(self, router: respx.MockRouter) -> None:
        self.router = router
        self.llm = MockLLM()
        self.gateway = FakeShopGateway()
        self.settings = Settings(
            control_url=CONTROL,
            firewall_url=FIREWALL,
            agent_llm_provider="mock",
            watch_enabled=False,
            service_token="tok",
            service_token_agent="tok-agent-identity",
        )
        self.app = create_app(
            self.settings,
            llm=self.llm,
            gateway=self.gateway,
            http_client=httpx.AsyncClient(),
            in_memory=True,
            now=lambda: T0,
        )
        router.post(f"{CONTROL}/internal/audit/events").mock(return_value=httpx.Response(201))
        router.get(f"{CONTROL}/v1/merchants").mock(return_value=httpx.Response(200, json=[]))
        router.post(f"{FIREWALL}/v1/inspect").mock(side_effect=firewall_handler())
        self.created: list[dict[str, Any]] = []

        def create_intent(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            self.created.append(body)
            mandate = body | {"id": "int-9", "user_id": "demo-user", "created_at": T0.isoformat()}
            return httpx.Response(
                201,
                json={"mandate": mandate, "status": "draft", "updated_at": T0.isoformat()},
            )

        self.intent_route = router.post(f"{CONTROL}/v1/mandates/intent").mock(
            side_effect=create_intent
        )


@pytest.fixture
def api(router: respx.MockRouter) -> Iterator[tuple[App, TestClient]]:
    a = App(router)
    with TestClient(a.app) as client:
        yield a, client


# ------------------------------------------------------------------- chat


def test_recorded_extraction_fixture_conforms_to_real_schema() -> None:
    jsonschema.validate(FIXTURE["model_output"], EXTRACTION_SCHEMA)
    jsonschema.Draft202012Validator.check_schema(EXTRACTION_SCHEMA)
    # OpenAI strict mode: every property required, no extra properties.
    assert set(EXTRACTION_SCHEMA["required"]) == set(EXTRACTION_SCHEMA["properties"])
    assert EXTRACTION_SCHEMA["additionalProperties"] is False


def test_chat_turns_georgian_into_intent_draft_and_posts_to_control(
    api: tuple[App, TestClient],
) -> None:
    a, client = api
    a.llm.json_outputs = [FIXTURE["model_output"]]
    resp = client.post("/v1/chat", json={"session_id": "s1", "message": FIXTURE["message"]})
    assert resp.status_code == 200
    body = resp.json()
    draft = IntentDraft.model_validate(body["intent_draft"])
    assert draft.budget_max.amount_minor == 250000
    assert draft.categories == ["laptop"]
    assert draft.max_installment_months == 12
    assert draft.allow_installments is True
    assert draft.mode.value == "buy_now"
    assert "2500.00 ₾" in body["text_ka"]
    assert "ხელი მოაწეროთ" in body["text_ka"]
    assert resp.headers["x-intent-mandate-id"] == "int-9"
    assert resp.json()["intent_mandate_id"] == "int-9"
    # The agent passed the real tool schema to the LLM.
    assert a.llm.json_calls[0].schema is EXTRACTION_SCHEMA
    # Posted as a draft: no signature, and no sign/activate call was made.
    assert len(a.created) == 1
    assert "user_signature" not in a.created[0]
    assert not any("/sign" in str(c.request.url) for c in a.router.calls)


def test_control_calls_use_the_agent_identity_token(api: tuple[App, TestClient]) -> None:
    """Control identifies callers per service; the shared mesh token is for firewall/shops."""
    a, client = api
    a.llm.json_outputs = [FIXTURE["model_output"]]
    r = client.post("/v1/chat", json={"session_id": "s1", "message": FIXTURE["message"]})
    assert r.status_code == 200, r.text
    tokens = {
        (c.request.url.host, c.request.headers.get("x-service-token")) for c in a.router.calls
    }
    control_host = httpx.URL(CONTROL).host
    assert {t for h, t in tokens if h == control_host} == {"tok-agent-identity"}
    assert all(t == "tok" for h, t in tokens if h != control_host)


def test_chat_code_wins_over_llm_on_money(api: tuple[App, TestClient]) -> None:
    a, client = api
    a.llm.json_outputs = [FIXTURE["model_output"] | {"budget_gel": "25000"}]
    resp = client.post("/v1/chat", json={"session_id": "s2", "message": FIXTURE["message"]})
    assert resp.json()["intent_draft"]["budget_max"]["amount_minor"] == 250000


def test_chat_asks_clarifying_question_when_budget_missing(api: tuple[App, TestClient]) -> None:
    a, client = api
    a.llm.json_outputs = [
        {
            "category": "laptop",
            "budget_gel": None,
            "max_installment_months": None,
            "mode": "buy_now",
            "watch_days": None,
        },
        {
            "category": None,
            "budget_gel": "1800",
            "max_installment_months": None,
            "mode": "buy_now",
            "watch_days": None,
        },
    ]
    r1 = client.post("/v1/chat", json={"session_id": "s3", "message": "მინდა ლეპტოპი"})
    assert r1.json()["intent_draft"] is None
    assert "ბიუჯეტი" in r1.json()["text_ka"]
    assert a.created == []
    r2 = client.post("/v1/chat", json={"session_id": "s3", "message": "1800 ლარი"})
    draft = r2.json()["intent_draft"]
    assert draft["budget_max"]["amount_minor"] == 180000
    assert draft["categories"] == ["laptop"]
    assert draft["allow_installments"] is False


def test_chat_asks_for_category_and_works_without_llm(api: tuple[App, TestClient]) -> None:
    a, client = api
    a.llm.json_outputs = [LLMError("down")]
    r = client.post("/v1/chat", json={"session_id": "s4", "message": "2000 ₾ მაქვს"})
    assert r.json()["intent_draft"] is None
    assert "რა ნივთი" in r.json()["text_ka"]


def test_chat_watch_mode(api: tuple[App, TestClient]) -> None:
    _, client = api
    r = client.post(
        "/v1/chat",
        json={"session_id": "s5", "message": "თვალი ადევნე ლეპტოპს, როცა 2000 ₾ ჩამოვა, 10 დღე"},
    )
    draft = IntentDraft.model_validate(r.json()["intent_draft"])
    assert draft.mode.value == "watch"
    assert draft.watch is not None
    assert (draft.watch.watch_until - T0).days == 10
    assert "თვალს ვადევნებ" in r.json()["text_ka"]


def test_chat_control_down_is_problem_json(api: tuple[App, TestClient]) -> None:
    a, client = api
    a.intent_route.side_effect = httpx.ConnectError("down")
    r = client.post("/v1/chat", json={"session_id": "s6", "message": "ლეპტოპი 2500 ₾"})
    assert r.status_code == 502
    assert r.headers["content-type"].startswith("application/problem+json")


def _merchant(shop_id: str, trust: str, status: str = "active") -> dict[str, Any]:
    return {
        "shop_id": shop_id,
        "name": f"{shop_id} (MOCK)",
        "endpoint": f"http://{shop_id}:8101/mcp",
        "pinned_key": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
            "kid": f"{shop_id}-k1",
            "use": "sig",
        },
        "trust": trust,
        "status": status,
    }


def test_trusted_only_request_puts_control_trusted_shops_into_the_mandate(
    api: tuple[App, TestClient],
) -> None:
    """'Only from a trusted shop' becomes the signed mandate's merchant allowlist, taken from
    control's registry: the agent searches only those shops and control denies any other."""
    a, client = api
    a.router.get(f"{CONTROL}/v1/merchants").mock(
        return_value=httpx.Response(
            200,
            json=[
                _merchant("techno", "known"),
                _merchant("gadget", "known"),
                _merchant("bazari", "new"),
                _merchant("old", "known", status="suspended"),
            ],
        )
    )
    a.llm.json_outputs = [LLMError("offline")]
    r = client.post(
        "/v1/chat",
        json={"session_id": "t1", "message": "იყიდე ლეპტოპი 2500 ლარამდე სანდო მაღაზიიდან"},
    )
    assert r.status_code == 200, r.text
    assert a.created[0]["merchants"] == ["techno", "gadget"]
    assert r.json()["intent_draft"]["merchants"] == ["techno", "gadget"]
    assert "techno (MOCK)" in r.json()["text_ka"]


def test_trusted_only_with_no_trusted_shop_creates_no_mandate(api: tuple[App, TestClient]) -> None:
    a, client = api
    a.router.get(f"{CONTROL}/v1/merchants").mock(
        return_value=httpx.Response(200, json=[_merchant("bazari", "new")])
    )
    a.llm.json_outputs = [LLMError("offline")]
    r = client.post("/v1/chat", json={"session_id": "t2", "message": "ლეპტოპი 2500 ₾ სანდო"})
    assert r.status_code == 200
    assert r.json().get("intent_draft") is None
    assert a.created == []


def test_plain_request_keeps_any_registry_shop(api: tuple[App, TestClient]) -> None:
    a, client = api
    a.llm.json_outputs = [LLMError("offline")]
    r = client.post("/v1/chat", json={"session_id": "t3", "message": "ლეპტოპი 2500 ₾"})
    assert r.status_code == 200
    assert a.created[0]["merchants"] == []


# ------------------------------------------------------------------- runs


def test_run_streams_events_over_sse_until_terminal(api: tuple[App, TestClient]) -> None:
    a, client = api
    it = intent()
    a.router.get(f"{CONTROL}/v1/mandates/intent/int-1").mock(
        return_value=httpx.Response(200, json=intent_record(it))
    )
    a.router.post(f"{CONTROL}/v1/purchases").mock(
        return_value=httpx.Response(200, json=decision("authorized"))
    )
    a.llm.turns = [
        call("get_product_details", shop_id="gadget", sku="GH-LEN-T14-16"),
        call("create_checkout", shop_id="gadget", sku="GH-LEN-T14-16"),
        call("request_purchase", checkout_ref="gadget:co-gadget-1", rationale=RATIONALE),
    ]
    r = client.post("/v1/runs", json={"intent_mandate_id": "int-1"})
    assert r.status_code == 201
    run_id = r.json()["run_id"]
    assert r.json()["status"] == "running"
    with client.stream("GET", f"/v1/runs/{run_id}/events") as s:
        body = s.read().decode()
    events = [
        json.loads(line[len("data: ") :]) for line in body.splitlines() if line.startswith("data: ")
    ]
    types = [e["type"] for e in events]
    assert types[0] == "run_started"
    assert types[-1] == "run_finished"
    assert "purchase_decision" in types
    assert [e["seq"] for e in events] == list(range(len(events)))
    run = client.get(f"/v1/runs/{run_id}").json()
    assert run["status"] == "finished"
    assert run["purchase_id"] == "pur-1"
    assert "checkout_url" not in body
    # Resume from Last-Event-ID gets only later events.
    with client.stream(
        "GET", f"/v1/runs/{run_id}/events", headers={"last-event-id": str(len(events) - 2)}
    ) as s:
        tail = s.read().decode()
    assert tail.count("data: ") == 1


def test_run_refused_while_mandate_has_an_open_purchase(api: tuple[App, TestClient]) -> None:
    a, client = api
    rec = intent_record(intent(mandate_id="int-o")) | {"open_purchase_id": "pur-1"}
    a.router.get(f"{CONTROL}/v1/mandates/intent/int-o").mock(
        return_value=httpx.Response(200, json=rec)
    )
    r = client.post("/v1/runs", json={"intent_mandate_id": "int-o"})
    assert r.status_code == 409
    assert "დადასტურებას" in r.json()["detail"]


def test_run_requires_active_mandate(api: tuple[App, TestClient]) -> None:
    a, client = api
    a.router.get(f"{CONTROL}/v1/mandates/intent/int-d").mock(
        return_value=httpx.Response(200, json=intent_record(intent(mandate_id="int-d"), "draft"))
    )
    a.router.get(f"{CONTROL}/v1/mandates/intent/missing").mock(return_value=httpx.Response(404))
    r = client.post("/v1/runs", json={"intent_mandate_id": "int-d"})
    assert r.status_code == 409
    assert "ხელმოწერა" in r.json()["detail"]
    assert client.post("/v1/runs", json={"intent_mandate_id": "missing"}).status_code == 404
    assert client.get("/v1/runs/nope").status_code == 404
    assert client.get("/v1/runs/nope/events").status_code == 404


def test_watch_tick_route_requires_service_token(api: tuple[App, TestClient]) -> None:
    a, client = api
    a.router.get(f"{CONTROL}/v1/mandates/intent").mock(return_value=httpx.Response(200, json=[]))
    assert client.post("/internal/watch/tick").status_code == 401
    r = client.post("/internal/watch/tick", headers={"x-service-token": "tok"})
    assert r.status_code == 200
    assert r.json() == {"checked": [], "triggered": [], "skipped": []}
