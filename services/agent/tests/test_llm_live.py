"""Optional live LLM smoke test. Skipped unless RUN_LLM=1 and a provider key is configured."""

from __future__ import annotations

import os

import pytest

from agent_svc.chat import EXTRACTION_SCHEMA, EXTRACTION_SYSTEM
from agent_svc.llm import ChatMessage, build_llm
from agent_svc.settings import Settings
from agent_svc.tools import tool_specs
from agent_svc.untrusted import TrustedText

pytestmark = pytest.mark.llm


def _settings() -> Settings:
    if os.environ.get("RUN_LLM") != "1":
        pytest.skip("live LLM test: set RUN_LLM=1")
    s = Settings()
    key = s.openai_api_key if s.agent_llm_provider == "openai" else s.anthropic_api_key
    if s.agent_llm_provider == "mock" or key is None:
        pytest.skip("no live provider key configured")
    return s


async def test_live_extraction_and_tool_call() -> None:
    s = _settings()
    llm = build_llm(s)
    out = await llm.complete_json(
        EXTRACTION_SYSTEM,
        [TrustedText("მინდა სამუშაო ლეპტოპი 2500 ₾-მდე, განვადებით მაქსიმუმ 12 თვე")],
        EXTRACTION_SCHEMA,
    )
    assert out["category"] == "laptop"
    turn = await llm.chat_with_tools(
        "You are a shopping agent. Call search_shops first.",
        [ChatMessage(role="user", content="მოძებნე ლეპტოპი")],
        tool_specs(),
    )
    assert turn.tool_calls
    assert turn.tool_calls[0].name == "search_shops"
