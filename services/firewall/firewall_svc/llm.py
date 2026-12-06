"""LLM port (D4a): provider-neutral JSON-schema completion for the firewall judge.

Untrusted content is passed as ``UntrustedBlock`` and rendered inside
``<untrusted source="...">`` in the *user* message. The system prompt is trusted text only.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

import anthropic
import openai

from firewall_svc.settings import Settings

if TYPE_CHECKING:
    import httpx2  # the transport used by the openai/anthropic SDKs


class LLMError(Exception):
    """Provider error, timeout, refusal or unparseable output. Callers fail closed."""


@dataclass(frozen=True)
class TrustedText:
    text: str


@dataclass(frozen=True)
class UntrustedBlock:
    source: str
    content: str


UserBlock = TrustedText | UntrustedBlock

_SOURCE_SAFE = re.compile(r"[^A-Za-z0-9:/_.\-@#]")


def _safe_source(source: str) -> str:
    return _SOURCE_SAFE.sub("", source)[:200] or "unknown"


def _neutralise(content: str) -> str:
    """Escape every ``&``, ``<`` and ``>`` so untrusted text can never open or close a tag."""
    return content.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_user_blocks(blocks: Sequence[UserBlock]) -> str:
    parts: list[str] = []
    for b in blocks:
        if isinstance(b, UntrustedBlock):
            parts.append(
                f'<untrusted source="{_safe_source(b.source)}">\n'
                f"{_neutralise(b.content)}\n</untrusted>"
            )
        else:
            parts.append(b.text)
    return "\n".join(parts)


class LLMClient(Protocol):
    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]: ...


def _schema_name(schema: dict[str, Any]) -> str:
    return str(schema.get("title", "output"))


def _parse_object(text: str | None) -> dict[str, Any]:
    if not text:
        raise LLMError("empty model output")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMError("model output is not JSON") from exc
    if not isinstance(data, dict):
        raise LLMError("model output is not a JSON object")
    return data  # type: ignore[return-value]


class OpenAILLM:
    """OpenAI chat completions with ``response_format=json_schema`` (strict).

    OpenAI caches stable prompt prefixes automatically; the system prompt goes first and
    ``prompt_cache_key`` pins requests to the same cache shard.
    """

    def __init__(
        self,
        api_key: str | None,
        model: str,
        timeout_s: float,
        base_url: str | None = None,
        cache_key: str = "gadamkhdeli-firewall-judge",
        http_client: httpx2.AsyncClient | None = None,
    ) -> None:
        self.model = model
        self.cache_key = cache_key
        self._client = (
            openai.AsyncOpenAI(
                api_key=api_key,
                base_url=base_url,
                timeout=timeout_s,
                max_retries=0,
                http_client=http_client,
            )
            if api_key
            else None
        )

    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]:
        if self._client is None:
            raise LLMError("OPENAI_API_KEY is not set")
        try:
            resp = await self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": render_user_blocks(user_blocks)},
                ],
                response_format={
                    "type": "json_schema",
                    "json_schema": {"name": _schema_name(schema), "schema": schema, "strict": True},
                },
                prompt_cache_key=self.cache_key,
            )
        except openai.OpenAIError as exc:
            raise LLMError(f"openai error: {type(exc).__name__}") from exc
        if not resp.choices:
            raise LLMError("no choices")
        msg = resp.choices[0].message
        if getattr(msg, "refusal", None):
            raise LLMError("model refused")
        return _parse_object(msg.content)


class AnthropicLLM:
    """Anthropic messages API; JSON output via a forced tool call, system prompt cached."""

    def __init__(
        self,
        api_key: str | None,
        model: str,
        timeout_s: float,
        http_client: httpx2.AsyncClient | None = None,
    ) -> None:
        self.model = model
        self._client = (
            anthropic.AsyncAnthropic(
                api_key=api_key, timeout=timeout_s, max_retries=0, http_client=http_client
            )
            if api_key
            else None
        )

    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]:
        if self._client is None:
            raise LLMError("ANTHROPIC_API_KEY is not set")
        name = _schema_name(schema)
        try:
            resp = await self._client.messages.create(
                model=self.model,
                max_tokens=1024,
                system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                messages=[{"role": "user", "content": render_user_blocks(user_blocks)}],
                tools=[
                    {
                        "name": name,
                        "description": "Return the classification result.",
                        "input_schema": schema,
                    }
                ],
                tool_choice={"type": "tool", "name": name},
            )
        except anthropic.AnthropicError as exc:
            raise LLMError(f"anthropic error: {type(exc).__name__}") from exc
        for block in resp.content:
            if block.type == "tool_use" and block.name == name:
                data = block.input
                if not isinstance(data, dict):
                    raise LLMError("tool input is not an object")
                return dict(data)  # type: ignore[arg-type]
        raise LLMError("no tool_use block in response")


@dataclass
class MockCall:
    system: str
    user_blocks: list[UserBlock]
    schema: dict[str, Any]


@dataclass
class MockLLM:
    """Deterministic scripted LLM (``JUDGE_LLM_PROVIDER=mock``).

    Each call pops the next scripted item (dict = output, Exception = raised). When the
    script is empty it returns ``default`` (clean, 0.95).
    """

    script: list[dict[str, Any] | Exception] = field(default_factory=list)
    default: dict[str, Any] = field(
        default_factory=lambda: {"verdict": "clean", "confidence": 0.95, "reasons": []}
    )
    delay_s: float = 0.0
    calls: list[MockCall] = field(default_factory=list)

    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]:
        self.calls.append(MockCall(system, list(user_blocks), schema))
        if self.delay_s:
            await asyncio.sleep(self.delay_s)
        item = self.script.pop(0) if self.script else self.default
        if isinstance(item, Exception):
            raise item
        return dict(item)


def build_llm(settings: Settings) -> LLMClient:
    provider = settings.judge_llm_provider
    if provider == "mock":
        return MockLLM()
    if provider == "anthropic":
        key = settings.anthropic_api_key.get_secret_value() if settings.anthropic_api_key else None
        return AnthropicLLM(key, settings.judge_model, settings.judge_timeout_s)
    key = settings.openai_api_key.get_secret_value() if settings.openai_api_key else None
    return OpenAILLM(key, settings.judge_model, settings.judge_timeout_s, settings.openai_base_url)
