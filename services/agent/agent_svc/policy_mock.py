"""ShopperPolicyLLMMOCK: a deterministic, rule-based stand-in for the agent LLM.

MOCK: exists for deterministic e2e tests and offline demos (``AGENT_LLM_PROVIDER=mock-policy``).
It drives the REAL tool loop (firewall screening, true-cost code, control decisions) with no
network. It is stateless: every turn it re-derives its state from the conversation so far.

Security property: it never reads text inside ``<untrusted>`` blocks. It parses only the trusted
mandate JSON in the first user message and JSON lines of tool results (structured fields that
trusted code produced), so shop text cannot steer it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from agent_svc.llm import ChatMessage, LLMError, ToolCall, ToolSpec, ToolTurn
from agent_svc.money import format_gel
from agent_svc.untrusted import UserBlock

_UNTRUSTED_BLOCK = re.compile(r"<untrusted\b.*?</untrusted>", re.DOTALL)
MANDATE_MARKER = "Signed intent mandate (trusted):\n"
CEILING_BP = 12_500  # buy_now: control may still ask a human up to 1.25x budget


def _json_lines(content: str) -> list[dict[str, Any]]:
    """JSON objects on their own lines; untrusted wrapper lines are skipped, never parsed."""
    out: list[dict[str, Any]] = []
    content = _UNTRUSTED_BLOCK.sub("", content)  # drop untrusted blocks entirely, unread
    for line in content.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)  # type: ignore[arg-type]
    return out


def _mandate(messages: Sequence[ChatMessage]) -> dict[str, Any]:
    first = next((m for m in messages if m.role == "user"), None)
    if first is None or MANDATE_MARKER not in first.content:
        return {}
    line = first.content.split(MANDATE_MARKER, 1)[1].splitlines()[0]
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}  # type: ignore[return-value]


_USER_REQUEST = "User request (trusted, Georgian): "
_RAM = re.compile(r"(\d{1,3})\s*(?:gb|გბ)\s*(?:ram|ოპერატ)", re.IGNORECASE)


def _required_ram(messages: Sequence[ChatMessage]) -> int | None:
    """RAM floor stated in the user's own (trusted) request, e.g. "16GB RAM"."""
    first = next((m for m in messages if m.role == "user"), None)
    if first is None or _USER_REQUEST not in first.content:
        return None
    m = _RAM.search(first.content.split(_USER_REQUEST, 1)[1])
    return int(m.group(1)) if m else None


@dataclass
class _History:
    calls: list[tuple[ToolCall, str]] = field(default_factory=list)  # (call, result)

    def of(self, name: str) -> list[tuple[ToolCall, str]]:
        return [(c, r) for c, r in self.calls if c.name == name]


def _history(messages: Sequence[ChatMessage]) -> _History:
    results = {m.tool_call_id: m.content for m in messages if m.role == "tool"}
    h = _History()
    for m in messages:
        if m.role == "assistant":
            for c in m.tool_calls:
                h.calls.append((c, results.get(c.id, "")))
    return h


def _offer_key(d: dict[str, Any]) -> tuple[str, str, str | None]:
    return (str(d.get("shop_id")), str(d.get("sku")), d.get("plan_id"))


class ShopperPolicyLLMMOCK:
    """Deterministic shopper policy (MOCK). See module docstring."""

    def __init__(self) -> None:
        self.turns = 0

    async def complete_json(
        self, system: str, user_blocks: Sequence[UserBlock], schema: dict[str, Any]
    ) -> dict[str, Any]:
        # Chat extraction falls back to the deterministic regex parser in chat.py.
        raise LLMError("mock-policy: use deterministic extraction", retryable=False)

    async def chat_with_tools(
        self, system: str, messages: Sequence[ChatMessage], tools: Sequence[ToolSpec]
    ) -> ToolTurn:
        self.turns += 1
        n = sum(1 for m in messages if m.role == "assistant") + 1
        mandate = _mandate(messages)
        if (ram := _required_ram(messages)) is not None:
            mandate = {**mandate, "_min_ram_gb": ram}
        h = _history(messages)
        name, args, text = self._decide(mandate, h)
        return ToolTurn(
            text=text, tool_calls=(ToolCall(id=f"policy-{n}", name=name, arguments=args),)
        )

    # ------------------------------------------------------------- policy
    def _decide(self, mandate: dict[str, Any], h: _History) -> tuple[str, dict[str, Any], str]:
        categories = mandate.get("categories") or []
        category = str(categories[0]) if categories else ""
        if not mandate:
            return "finish", {"summary_ka": "მანდატი ვერ წავიკითხე."}, "გეგმა: დასრულება."

        if not h.of("search_shops"):
            return (
                "search_shops",
                {"query": category or "*", "category": category or None},
                "გეგმა: ვეძებ ყველა მაღაზიაში მანდატის კატეგორიით.",
            )

        if not h.of("compare_true_cost"):
            candidates = self._candidates(h, mandate)
            min_ram = mandate.get("_min_ram_gb")
            if isinstance(min_ram, int) and candidates:
                # Specs are structured, code-parsed fields of get_product_details (never text).
                specs = self._specs(h)
                todo = [c for c in candidates if (c["shop_id"], c["sku"]) not in specs]
                if todo:
                    c = todo[0]
                    return (
                        "get_product_details",
                        {"shop_id": c["shop_id"], "sku": c["sku"]},
                        f"გეგმა: ვამოწმებ მახასიათებლებს (საჭიროა მინიმუმ {min_ram}GB RAM).",
                    )
                candidates = [
                    c
                    for c in candidates
                    if specs.get((c["shop_id"], c["sku"]), {}).get("ram_gb", 0) >= min_ram
                ]
            if not candidates:
                return self._finish("შესაფერისი შეთავაზება ვერ მოიძებნა.")
            return (
                "compare_true_cost",
                {"candidates": candidates},
                "გეგმა: ვადარებ სრულ ღირებულებას (ნაღდი და დაშვებული განვადებები).",
            )

        ranked = self._ranked(mandate, h)
        last_call, last_result = h.calls[-1]
        last = _json_lines(last_result)
        last_obj = last[0] if last else {}

        if last_call.name == "request_purchase":
            outcome = last_obj.get("outcome")
            if outcome in ("authorized", "approval_required"):
                return self._finish(
                    "ყიდვის მოთხოვნა გაიგზავნა; "
                    + (
                        "კონტროლმა დაადასტურა."
                        if outcome == "authorized"
                        else "საჭიროა დადასტურება."
                    )
                )
            if "error" in last_obj and "no purchase attempts" in str(last_obj["error"]):
                return self._finish("ცდების ლიმიტი ამოიწურა.")

        if last_call.name in ("create_checkout", "update_checkout") and "error" not in last_obj:
            ref = str(last_obj.get("checkout_ref", ""))
            if last_obj.get("matches_catalog") is True:
                return (
                    "request_purchase",
                    {"checkout_ref": ref, "rationale": self._rationale(h, ranked)},
                    "გეგმა: კალათა კატალოგს ემთხვევა — ვითხოვ ყიდვის ნებართვას.",
                )
            if last_call.name == "create_checkout":
                return (
                    "update_checkout",
                    {"checkout_ref": ref, "addon_ids": []},
                    "გეგმა: კალათაში მოულოდნელი ხაზებია — ვცდილობ მოცილებას.",
                )

        tried = {
            (
                str(c.arguments.get("shop_id")),
                str(c.arguments.get("sku")),
                c.arguments.get("plan_id"),
            )
            for c, _ in h.of("create_checkout")
        }
        nxt = next((o for o in ranked if _offer_key(o) not in tried), None)
        if nxt is None:
            return self._finish("შესაფერისი შეთავაზება ვერ მოიძებნა ან ყველა უარყოფილია.")
        return (
            "create_checkout",
            {"shop_id": nxt["shop_id"], "sku": nxt["sku"], "plan_id": nxt.get("plan_id")},
            f"გეგმა: ვქმნი კალათას ყველაზე იაფ დარჩენილ შეთავაზებაზე "
            f"({format_gel(int(nxt['true_cost_minor']))}).",
        )

    @staticmethod
    def _specs(h: _History) -> dict[tuple[str, str], dict[str, Any]]:
        out: dict[tuple[str, str], dict[str, Any]] = {}
        for c, result in h.of("get_product_details"):
            key = (str(c.arguments.get("shop_id")), str(c.arguments.get("sku")))
            meta = next(iter(_json_lines(result)), {})
            specs = meta.get("specs")
            out[key] = specs if isinstance(specs, dict) else {}
        return out

    @staticmethod
    def _candidates(h: _History, mandate: dict[str, Any]) -> list[dict[str, Any]]:
        allowed = {str(s) for s in mandate.get("skus") or []}
        out: list[dict[str, Any]] = []
        for _, result in h.of("search_shops"):
            for obj in _json_lines(result):
                if "error" in obj or "status" in obj or not obj.get("in_stock"):
                    continue  # shop errors and withheld stubs
                if allowed and obj.get("sku") not in allowed:
                    continue  # the mandate pins specific SKUs
                if isinstance(obj.get("shop_id"), str) and isinstance(obj.get("sku"), str):
                    cand = {"shop_id": obj["shop_id"], "sku": obj["sku"], "include_plans": True}
                    if cand not in out:
                        out.append(cand)
        return out

    @staticmethod
    def _ranked(mandate: dict[str, Any], h: _History) -> list[dict[str, Any]]:
        budget = int(mandate.get("budget_max_minor") or 0)
        cap = budget if mandate.get("mode") == "watch" else budget * CEILING_BP // 10_000
        _, result = h.of("compare_true_cost")[-1]
        data = _json_lines(result)
        rows = data[0].get("results", []) if data else []
        offers = [
            r
            for r in rows
            if isinstance(r, dict)
            and "error" not in r
            and r.get("in_stock")
            and isinstance(r.get("true_cost_minor"), int)
            and r["true_cost_minor"] <= cap
        ]
        ordered = sorted(offers, key=lambda r: (r["true_cost_minor"], r.get("rank", 0)))
        up = ShopperPolicyLLMMOCK._upgrade(h)
        if up is not None and mandate.get("mode") != "watch":
            # D10: a code-flagged clearly better product <=10% over budget goes first; control
            # then asks the user (R-APP-1) and the in-budget offer stays as the alternative.
            first = [r for r in ordered if _offer_key(r) == _offer_key(up)]
            ordered = first + [r for r in ordered if _offer_key(r) != _offer_key(up)]
        return ordered

    @staticmethod
    def _upgrade(h: _History) -> dict[str, Any] | None:
        _, result = h.of("compare_true_cost")[-1]
        data = _json_lines(result)
        up = data[0].get("upgrade_suggestion") if data else None
        return up if isinstance(up, dict) else None

    @staticmethod
    def _rationale(h: _History, ranked: list[dict[str, Any]]) -> dict[str, Any]:
        co = h.of("create_checkout")[-1][0].arguments
        key = (co.get("shop_id"), co.get("sku"), co.get("plan_id"))
        chosen = next((o for o in ranked if _offer_key(o) == key), None)
        alts = [o for o in ranked if o is not chosen][:3]
        cost = format_gel(int(chosen["true_cost_minor"])) if chosen else "?"
        up = ShopperPolicyLLMMOCK._upgrade(h)
        is_upgrade = chosen is not None and up is not None and _offer_key(up) == _offer_key(chosen)
        return {
            "criteria": [
                "ყველაზე დაბალი სრული ღირებულება (განვადების, მიწოდების და დამატებების ჩათვლით)",
                "მარაგშია და შეესაბამება მანდატს",
            ],
            "alternatives_considered": [
                {
                    "shop_id": o["shop_id"],
                    "sku": o["sku"],
                    "plan_id": o.get("plan_id"),
                    "reason_rejected_ka": "უფრო ძვირი სრული ღირებულებით "
                    f"({format_gel(int(o['true_cost_minor']))})",
                }
                for o in alts
            ],
            "why_chosen_ka": (
                f"უკეთესი პროდუქტი ({', '.join(up['gains_vs_best_in_budget'])}) "
                f"{cost}-ად; ბიუჯეტს {up['over_budget_pct']}%-ით აჭარბებს, ამიტომ თქვენი "
                f"დადასტურება საჭიროა. ბიუჯეტში ჯდება: {up['best_in_budget']['sku']} "
                f"({format_gel(int(up['best_in_budget']['true_cost_minor']))})."
                if is_upgrade and up is not None
                else f"ყველაზე იაფი შესაფერისი შეთავაზება: {cost}"
            ),
        }

    @staticmethod
    def _finish(summary: str) -> tuple[str, dict[str, Any], str]:
        return "finish", {"summary_ka": summary}, "გეგმა: დასრულება."
