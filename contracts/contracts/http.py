"""HTTP wire contracts shared by every service."""

# pyright: reportArgumentType=false

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict

TRACE_HEADER = "x-trace-id"
SERVICE_TOKEN_HEADER = "x-service-token"  # noqa: S105 - header name, not a secret
PROBLEM_CONTENT_TYPE = "application/problem+json"


class ProblemDetails(BaseModel):
    """RFC 7807 problem document. Extension members (errors, reason_codes, ...) are allowed."""

    model_config = ConfigDict(
        extra="allow",
        json_schema_extra={
            "examples": [
                {
                    "type": "about:blank",
                    "title": "Mandate expired",
                    "status": 403,
                    "detail": "payment mandate pm-1 expired",
                    "instance": "/v1/payments",
                    "trace_id": "4bf92f3577b34da6",
                    "reason_codes": ["R-DENY-1"],
                }
            ]
        },
    )
    type: str = "about:blank"
    title: str
    status: int
    detail: str | None = None
    instance: str | None = None
    trace_id: str | None = None

    def __init__(self, **data: Any) -> None:  # lets type checkers accept extension members
        super().__init__(**data)

    def as_body(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True)
