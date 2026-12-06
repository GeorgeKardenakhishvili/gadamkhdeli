import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError

import contracts
from contracts.common import Mandate
from contracts.export_schema import all_models, build_schema
from contracts.http import PROBLEM_CONTENT_TYPE, SERVICE_TOKEN_HEADER, TRACE_HEADER, ProblemDetails

MODELS = all_models()


def test_header_constants() -> None:
    assert TRACE_HEADER == "x-trace-id"
    assert SERVICE_TOKEN_HEADER == "x-service-token"
    assert contracts.TRACE_HEADER == TRACE_HEADER
    assert PROBLEM_CONTENT_TYPE == "application/problem+json"


def test_problem_details_extensions_and_defaults() -> None:
    p = ProblemDetails(
        title="Bad", status=422, detail="d", instance="/x", trace_id="t",
        errors=[{"loc": ["a"]}], reason_codes=["R-DENY-1"],
    )  # fmt: skip
    body = p.model_dump(mode="json")
    assert body["type"] == "about:blank"
    assert body["errors"] == [{"loc": ["a"]}]
    assert body["reason_codes"] == ["R-DENY-1"]
    p.title = "changed"  # not frozen
    assert ProblemDetails(title="t", status=500).detail is None


@pytest.mark.parametrize("model", MODELS, ids=lambda m: m.__name__)
def test_every_model_has_a_valid_example(model: type[BaseModel]) -> None:
    schema = model.model_json_schema()
    examples = schema.get("examples")
    assert examples, f"{model.__name__} has no json_schema_extra example"
    for ex in examples:
        inst = model.model_validate(ex)
        # round-trips through JSON
        assert model.model_validate_json(inst.model_dump_json()) == inst


@pytest.mark.parametrize("model", MODELS, ids=lambda m: m.__name__)
def test_forbid_extra_unless_problem_details(model: type[BaseModel]) -> None:
    if model is ProblemDetails:
        assert model.model_config.get("extra") == "allow"
        return
    assert model.model_config.get("extra") == "forbid"
    ex = model.model_json_schema()["examples"][0]
    with pytest.raises(ValidationError):
        model.model_validate({**ex, "unexpected_field_xyz": 1})


def test_mandate_models_are_frozen() -> None:
    mandates = [m for m in MODELS if issubclass(m, Mandate)]
    assert len(mandates) >= 10
    for m in mandates:
        assert m.model_config.get("frozen") is True, m.__name__


def test_no_float_fields_in_money_like_models() -> None:
    for name in ("Money", "InstallmentOffer", "PaymentMandateContents"):
        schema = next(m for m in MODELS if m.__name__ == name).model_json_schema()
        assert "number" not in json.dumps(schema)


def test_schema_export_is_single_document() -> None:
    schema = build_schema()
    assert {"Money", "PaymentMandate", "PurchaseAgentView", "ProblemDetails"} <= set(
        schema["$defs"]
    )


def test_export_cli(tmp_path: Path) -> None:
    out = tmp_path / "schema"
    subprocess.run(  # noqa: S603
        [sys.executable, "-m", "contracts.export_schema", str(out)],
        check=True,
    )
    data = json.loads((out / "contracts.schema.json").read_text())
    assert "TrueCostBreakdown" in data["$defs"]


def test_version_bumped() -> None:
    assert contracts.__version__ == "0.10.0"
