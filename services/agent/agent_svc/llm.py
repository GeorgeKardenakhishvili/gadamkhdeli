"""LLM port (D4a): provider-neutral tool-calling chat + JSON-schema completion.

Everything above this port (untrusted wrapping, loop limits, true-cost math, policy) is
identical for every provider. The system prompt is trusted text only; untrusted content only
ever appears inside ``<untrusted source="...">`` blocks in user/tool messages.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import anthropic
import openai

from agent_svc.settings import Settings
from agent_svc.untrusted import UserBlock, render_user_blocks


class LLMError(Exception):
    """Provider error, timeout, refusal or unparseable output.

    ``retryable=False`` for errors a retry cannot fix (missing key, auth, bad request).
    """

    def __init__(self, message: str, *, retryable: bool = True) -> None:
        super().__init__(message)
        self.retryable = retryable


_FATAL_OPENAI = (
    openai.AuthenticationError,
    openai.PermissionDeniedError,
    openai.BadRequestError,
    openai.NotFoundError,
)
_FATAL_ANTHROPIC = (
    anthropic.AuthenticationError,
    anthropic.PermissionDeniedError,
    anthropic.BadRequestError,
    anthropic.NotFoundError,
)


def _openai_error(exc: Exception) -> LLMError:
    return LLMError(
        f"openai error: {type(exc).__name__}", retryable=not isinstance(exc, _FATAL_OPENAI)
    )


def _anthropic_error(exc: Exception) -> LLMError:
    return LLMError(
        f"anthropic error: {type(exc).__name__}", retryable=not isinstance(exc, _FATAL_ANTHROPIC)
    )


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    invalid_arguments: str | None = None


@dataclass(frozen=True)
class ToolTurn:
    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True)
class ChatMessage:
    role: Literal["user", "assistant", "tool"]
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None


class LLMClient(Protocol):
    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]: ...

    async def chat_with_tools(
        self, system: str, messages: Sequence[ChatMessage], tools: Sequence[ToolSpec]
    ) -> ToolTurn: ...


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


def _parse_args(raw: str | None) -> tuple[dict[str, Any], str | None]:
    if not raw:
        return {}, None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}, raw[:500]
    if not isinstance(data, dict):
        return {}, raw[:500]
    return data, None  # type: ignore[return-value]


# ------------------------------------------------------------------ OpenAI


def to_openai_messages(system: str, messages: Sequence[ChatMessage]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for m in messages:
        if m.role == "user":
            out.append({"role": "user", "content": m.content})
        elif m.role == "assistant":
            msg: dict[str, Any] = {"role": "assistant", "content": m.content or None}
            if m.tool_calls:
                msg["tool_calls"] = [
                    {
                        "id": c.id,
                        "type": "function",
                        "function": {
                            "name": c.name,
                            "arguments": json.dumps(c.arguments, ensure_ascii=False),
                        },
                    }
                    for c in m.tool_calls
                ]
            out.append(msg)
        else:
            out.append({"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content})
    return out


def to_openai_tools(tools: Sequence[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {"name": t.name, "description": t.description, "parameters": t.parameters},
        }
        for t in tools
    ]


class OpenAILLM:
    """OpenAI chat completions: function calling + ``response_format`` json_schema.

    OpenAI caches stable prompt prefixes automatically; the system prompt and tool list come
    first and ``prompt_cache_key`` pins requests to the same cache shard.
    """

    def __init__(
        self,
        api_key: str | None,
        model: str,
        timeout_s: float,
        *,
        client: Any = None,
        cache_key: str = "gadamkhdeli-agent",
    ) -> None:
        self.model = model
        self.cache_key = cache_key
        self._client: Any = client or (
            openai.AsyncOpenAI(api_key=api_key, timeout=timeout_s, max_retries=0)
            if api_key
            else None
        )

    def _require(self) -> Any:
        if self._client is None:
            raise LLMError("OPENAI_API_KEY is not set", retryable=False)
        return self._client

    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]:
        client = self._require()
        try:
            resp = await client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": render_user_blocks(user_blocks)},
                ],
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": str(schema.get("title", "output")),
                        "schema": schema,
                        "strict": True,
                    },
                },
                prompt_cache_key=self.cache_key,
            )
        except openai.OpenAIError as exc:
            raise _openai_error(exc) from exc
        if not resp.choices:
            raise LLMError("no choices")
        msg = resp.choices[0].message
        if getattr(msg, "refusal", None):
            raise LLMError("model refused")
        return _parse_object(msg.content)

    async def chat_with_tools(
        self, system: str, messages: Sequence[ChatMessage], tools: Sequence[ToolSpec]
    ) -> ToolTurn:
        client = self._require()
        try:
            resp = await client.chat.completions.create(
                model=self.model,
                messages=to_openai_messages(system, messages),
                tools=to_openai_tools(tools),
                tool_choice="auto",
                parallel_tool_calls=False,
                prompt_cache_key=self.cache_key,
            )
        except openai.OpenAIError as exc:
            raise _openai_error(exc) from exc
        if not resp.choices:
            raise LLMError("no choices")
        msg = resp.choices[0].message
        calls: list[ToolCall] = []
        for tc in msg.tool_calls or []:
            fn = getattr(tc, "function", None)
            if fn is None:
                continue
            args, invalid = _parse_args(fn.arguments)
            calls.append(
                ToolCall(id=tc.id, name=fn.name, arguments=args, invalid_arguments=invalid)
            )
        usage = getattr(resp, "usage", None)
        return ToolTurn(
            text=msg.content or "",
            tool_calls=tuple(calls),
            input_tokens=int(getattr(usage, "prompt_tokens", 0) or 0),
            output_tokens=int(getattr(usage, "completion_tokens", 0) or 0),
        )


# --------------------------------------------------------------- Anthropic


def to_anthropic_messages(messages: Sequence[ChatMessage]) -> list[dict[str, Any]]:
    """Map neutral messages to Anthropic blocks; consecutive same-role turns are merged."""
    out: list[dict[str, Any]] = []

    def push(role: str, blocks: list[dict[str, Any]]) -> None:
        if out and out[-1]["role"] == role:
            out[-1]["content"].extend(blocks)
        else:
            out.append({"role": role, "content": blocks})

    for m in messages:
        if m.role == "user":
            push("user", [{"type": "text", "text": m.content}])
        elif m.role == "assistant":
            blocks: list[dict[str, Any]] = []
            if m.content:
                blocks.append({"type": "text", "text": m.content})
            blocks.extend(
                {"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments}
                for c in m.tool_calls
            )
            push("assistant", blocks or [{"type": "text", "text": "..."}])
        else:
            push(
                "user",
                [{"type": "tool_result", "tool_use_id": m.tool_call_id, "content": m.content}],
            )
    return out


class AnthropicLLM:
    """Anthropic messages API: tool use; JSON via a forced tool; system prompt cached."""

    def __init__(
        self, api_key: str | None, model: str, timeout_s: float, *, client: Any = None
    ) -> None:
        self.model = model
        self._client: Any = client or (
            anthropic.AsyncAnthropic(api_key=api_key, timeout=timeout_s, max_retries=0)
            if api_key
            else None
        )

    def _require(self) -> Any:
        if self._client is None:
            raise LLMError("ANTHROPIC_API_KEY is not set", retryable=False)
        return self._client

    def _system(self, system: str) -> list[dict[str, Any]]:
        return [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}]

    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]:
        client = self._require()
        name = str(schema.get("title", "output"))
        try:
            resp = await client.messages.create(
                model=self.model,
                max_tokens=1024,
                system=self._system(system),
                messages=[{"role": "user", "content": render_user_blocks(user_blocks)}],
                tools=[{"name": name, "description": "Return the result.", "input_schema": schema}],
                tool_choice={"type": "tool", "name": name},
            )
        except anthropic.AnthropicError as exc:
            raise _anthropic_error(exc) from exc
        for block in resp.content:
            if block.type == "tool_use" and block.name == name and isinstance(block.input, dict):
                return dict(block.input)  # type: ignore[arg-type]
        raise LLMError("no tool_use block in response")

    async def chat_with_tools(
        self, system: str, messages: Sequence[ChatMessage], tools: Sequence[ToolSpec]
    ) -> ToolTurn:
        client = self._require()
        tool_defs: list[dict[str, Any]] = [
            {"name": t.name, "description": t.description, "input_schema": t.parameters}
            for t in tools
        ]
        if tool_defs:
            tool_defs[-1]["cache_control"] = {"type": "ephemeral"}
        try:
            resp = await client.messages.create(
                model=self.model,
                max_tokens=2048,
                system=self._system(system),
                messages=to_anthropic_messages(messages),
                tools=tool_defs,
            )
        except anthropic.AnthropicError as exc:
            raise _anthropic_error(exc) from exc
        texts: list[str] = []
        calls: list[ToolCall] = []
        for block in resp.content:
            if block.type == "text":
                texts.append(block.text)
            elif block.type == "tool_use":
                args = dict(block.input) if isinstance(block.input, dict) else {}  # type: ignore[arg-type]
                calls.append(ToolCall(id=block.id, name=block.name, arguments=args))
        usage = getattr(resp, "usage", None)
        return ToolTurn(
            text="\n".join(texts),
            tool_calls=tuple(calls),
            input_tokens=int(getattr(usage, "input_tokens", 0) or 0),
            output_tokens=int(getattr(usage, "output_tokens", 0) or 0),
        )


# -------------------------------------------------------------------- Mock

ScriptedTurn = ToolTurn | Exception | Callable[[Sequence[ChatMessage]], ToolTurn]


@dataclass
class MockChatCall:
    system: str
    messages: list[ChatMessage]
    tools: list[ToolSpec]


@dataclass
class MockJsonCall:
    system: str
    user_blocks: list[UserBlock]
    schema: dict[str, Any]


@dataclass
class MockLLM:
    """Deterministic scripted LLM (``AGENT_LLM_PROVIDER=mock``).

    ``turns`` are popped per ``chat_with_tools`` call (a ToolTurn, an Exception to raise, or a
    callable receiving the messages so far). When exhausted it returns ``default_turn``
    (a plain final text, which ends the loop). ``json_outputs`` work the same for
    ``complete_json``; when exhausted it raises LLMError so callers use their fallback.
    """

    turns: list[ScriptedTurn] = field(default_factory=list)
    json_outputs: list[dict[str, Any] | Exception] = field(default_factory=list)
    default_turn: ToolTurn = field(default_factory=lambda: ToolTurn(text="დასრულდა."))
    chat_calls: list[MockChatCall] = field(default_factory=list)
    json_calls: list[MockJsonCall] = field(default_factory=list)

    @property
    def calls(self) -> int:
        return len(self.chat_calls) + len(self.json_calls)

    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]:
        self.json_calls.append(MockJsonCall(system, list(user_blocks), schema))
        if not self.json_outputs:
            raise LLMError("mock: no scripted json output")
        item = self.json_outputs.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def chat_with_tools(
        self, system: str, messages: Sequence[ChatMessage], tools: Sequence[ToolSpec]
    ) -> ToolTurn:
        self.chat_calls.append(MockChatCall(system, list(messages), list(tools)))
        if not self.turns:
            return self.default_turn
        item = self.turns.pop(0)
        if isinstance(item, Exception):
            raise item
        if callable(item) and not isinstance(item, ToolTurn):
            return item(messages)
        return item

    def all_text_seen(self) -> str:
        """Every string the model was ever shown (for leak assertions in tests)."""
        parts: list[str] = []
        for c in self.chat_calls:
            parts.append(c.system)
            for m in c.messages:
                parts.append(m.content)
        for j in self.json_calls:
            parts.append(j.system)
            parts.append(render_user_blocks(j.user_blocks))
        return "\n".join(parts)


def build_llm(settings: Settings) -> LLMClient:
    provider = settings.agent_llm_provider
    if provider == "openai":
        key = settings.openai_api_key.get_secret_value() if settings.openai_api_key else None
        return OpenAILLM(key, settings.agent_model, settings.llm_timeout_s)
    if provider == "anthropic":
        key = settings.anthropic_api_key.get_secret_value() if settings.anthropic_api_key else None
        return AnthropicLLM(key, settings.agent_model, settings.llm_timeout_s)
    if provider == "mock-policy":
        from agent_svc.policy_mock import ShopperPolicyLLMMOCK

        return ShopperPolicyLLMMOCK()
    return MockLLM()
