"""Export every contract model as one JSON Schema document.

Usage: python -m contracts.export_schema <outdir>   (writes contracts.schema.json)
"""

from __future__ import annotations

import importlib
import inspect
import json
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel
from pydantic.json_schema import models_json_schema

from contracts.common import Contract, Mandate

_BASES: set[type[BaseModel]] = {Contract, Mandate}
MODULES = [
    "common", "crypto", "ucp", "ap2", "pricing", "payments", "audit", "firewall",
    "policy", "postpurchase", "agent", "events", "http",
]  # fmt: skip


def all_models() -> list[type[BaseModel]]:
    out: dict[str, type[BaseModel]] = {}
    for name in MODULES:
        mod = importlib.import_module(f"contracts.{name}")
        for _, obj in inspect.getmembers(mod, inspect.isclass):
            if (
                issubclass(obj, BaseModel)
                and obj.__module__.startswith("contracts.")
                and obj not in _BASES
            ):
                out[f"{obj.__module__}.{obj.__name__}"] = obj
    return list(out.values())


def _strip_ref_siblings(node: Any) -> Any:
    """json2ts duplicates a type when a $ref has sibling keys (e.g. a default). Keep only $ref."""
    if isinstance(node, dict):
        if "$ref" in node:
            return {"$ref": node["$ref"]}
        return {k: _strip_ref_siblings(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_strip_ref_siblings(v) for v in node]
    return node


def _drop_property_titles(node: Any) -> Any:
    """Auto titles on properties make json2ts emit alias types (Sku1, TitleKa2...). Drop them."""
    if isinstance(node, dict):
        props = node.get("properties")
        out = {k: _drop_property_titles(v) for k, v in node.items() if k != "properties"}
        if isinstance(props, dict):
            out["properties"] = {
                name: {k: v for k, v in _drop_property_titles(p).items() if k != "title"}
                for name, p in props.items()
            }
        return out
    if isinstance(node, list):
        return [_drop_property_titles(v) for v in node]
    return node


def build_schema() -> dict[str, Any]:
    models = all_models()
    _, schema = models_json_schema(
        [(m, "serialization") for m in models], ref_template="#/$defs/{model}"
    )
    schema = _drop_property_titles(_strip_ref_siblings(schema))
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "Contracts"
    return schema


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m contracts.export_schema <outdir>", file=sys.stderr)
        return 2
    out = Path(argv[0])
    out.mkdir(parents=True, exist_ok=True)
    (out / "contracts.schema.json").write_text(
        json.dumps(build_schema(), indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
