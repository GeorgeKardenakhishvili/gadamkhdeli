"""Service platform plumbing: JSON logs, trace propagation, RFC 7807 errors, service auth.

Each service owns its copy of this module (services never import each other's code);
only the wire-level contracts (header names, ProblemDetails) come from ``contracts``.
"""

from __future__ import annotations

import contextvars
import hmac
import json
import logging
import sys
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from contracts.http import SERVICE_TOKEN_HEADER, TRACE_HEADER, ProblemDetails

trace_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("trace_id", default="-")
PROBLEM_JSON = "application/problem+json"


class ServiceError(Exception):
    """Typed domain error mapped to RFC 7807 at the HTTP edge."""

    status: int = 400
    type_: str = "about:blank"
    title: str = "Bad request"

    def __init__(self, detail: str, *, status: int | None = None, **extra: Any) -> None:
        super().__init__(detail)
        self.detail = detail
        if status is not None:
            self.status = status
        self.extra = extra


class NotFoundError(ServiceError):
    status = 404
    type_ = "https://gadamkhdeli.ge/problems/not-found"
    title = "Not found"


class ConflictError(ServiceError):
    status = 409
    type_ = "https://gadamkhdeli.ge/problems/conflict"
    title = "Conflict"


class UnauthorizedError(ServiceError):
    status = 401
    type_ = "https://gadamkhdeli.ge/problems/unauthorized"
    title = "Unauthorized"


class ForbiddenError(ServiceError):
    status = 403
    type_ = "https://gadamkhdeli.ge/problems/forbidden"
    title = "Forbidden"


class UpstreamError(ServiceError):
    status = 502
    type_ = "https://gadamkhdeli.ge/problems/upstream"
    title = "Upstream service failed"


class UpstreamRejectedError(UpstreamError):
    """The upstream answered definitively (4xx): the request did not and will not take effect.
    Distinct from a timeout/5xx, whose outcome is unknown."""


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "service": self.service,
            "logger": record.name,
            "msg": record.getMessage(),
            "trace_id": trace_id_var.get(),
        }
        extra = getattr(record, "extra_fields", None)
        if isinstance(extra, dict):
            payload.update(extra)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(service: str, level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    for noisy in ("uvicorn.access",):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def log_event(logger: logging.Logger, msg: str, **fields: Any) -> None:
    logger.info(msg, extra={"extra_fields": fields})


def current_trace_id() -> str:
    return trace_id_var.get()


def outbound_headers(service_token: str | None = None) -> dict[str, str]:
    """Headers for service-to-service calls: propagate trace, authenticate caller."""
    headers = {TRACE_HEADER: trace_id_var.get()}
    if service_token:
        headers[SERVICE_TOKEN_HEADER] = service_token
    return headers


def _problem(status: int, title: str, detail: str, type_: str, request: Request, **extra: Any):
    body = ProblemDetails(
        type=type_,
        title=title,
        status=status,
        detail=detail,
        instance=str(request.url.path),
        trace_id=trace_id_var.get(),
        **extra,
    )
    return JSONResponse(
        body.model_dump(mode="json", exclude_none=True),
        status_code=status,
        media_type=PROBLEM_JSON,
    )


def install_platform(app: FastAPI, service: str) -> None:
    """Wire trace middleware, access logs and RFC 7807 handlers onto ``app``."""
    logger = logging.getLogger(f"{service}.http")

    @app.middleware("http")
    async def trace_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        trace_id = request.headers.get(TRACE_HEADER) or uuid.uuid4().hex
        token = trace_id_var.set(trace_id)
        start = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            trace_id_var.reset(token)
        response.headers[TRACE_HEADER] = trace_id
        if request.url.path not in ("/health", "/ready"):
            logger.info(
                "request",
                extra={
                    "extra_fields": {
                        "trace_id": trace_id,
                        "method": request.method,
                        "path": request.url.path,
                        "status": response.status_code,
                        "ms": round((time.perf_counter() - start) * 1000, 1),
                    }
                },
            )
        return response

    @app.exception_handler(ServiceError)
    async def service_error_handler(request: Request, exc: ServiceError) -> JSONResponse:
        return _problem(exc.status, exc.title, exc.detail, exc.type_, request, **exc.extra)

    @app.exception_handler(HTTPException)
    async def http_error_handler(request: Request, exc: HTTPException) -> JSONResponse:
        return _problem(exc.status_code, "HTTP error", str(exc.detail), "about:blank", request)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return _problem(
            422,
            "Validation failed",
            "Request body or parameters are invalid",
            "https://gadamkhdeli.ge/problems/validation",
            request,
            errors=json.loads(json.dumps(exc.errors(), default=str)),
        )

    @app.exception_handler(Exception)
    async def unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled error")
        return _problem(500, "Internal error", "Unexpected error", "about:blank", request)


def require_service_token(expected: str) -> Callable[..., None]:
    """FastAPI dependency factory: constant-time check of the caller's service token."""

    def dependency(
        x_service_token: str | None = Header(default=None, alias=SERVICE_TOKEN_HEADER),
    ) -> None:
        if not x_service_token or not hmac.compare_digest(x_service_token, expected):
            raise UnauthorizedError("missing or invalid service token")

    return dependency
