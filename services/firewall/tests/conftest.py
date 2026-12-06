"""Shared fixtures for firewall tests. No network: MockLLM + in-memory audit sink."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from contracts.audit import AuditEventIn
from firewall_svc.llm import LLMClient, MockLLM
from firewall_svc.main import create_app
from firewall_svc.settings import Settings

SERVICE_TOKEN = "test-service-token"


class RecordingAudit:
    """In-memory AuditSink used by tests."""

    def __init__(self) -> None:
        self.events: list[AuditEventIn] = []

    async def emit(self, event: AuditEventIn) -> None:
        self.events.append(event)


def make_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "judge_llm_provider": "mock",
        "judge_timeout_s": 2.0,
        "openai_api_key": None,
        "anthropic_api_key": None,
        "service_token": SERVICE_TOKEN,
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


@pytest.fixture
def audit() -> RecordingAudit:
    return RecordingAudit()


@pytest.fixture
def make_client(audit: RecordingAudit) -> Callable[..., TestClient]:
    def _make(llm: LLMClient | None = None, **settings: object) -> TestClient:
        app = create_app(settings=make_settings(**settings), llm=llm or MockLLM(), audit=audit)
        return TestClient(app, headers={"x-service-token": SERVICE_TOKEN})

    return _make
