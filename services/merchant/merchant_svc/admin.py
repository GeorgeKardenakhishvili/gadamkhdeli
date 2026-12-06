"""Demo hooks. Mounted only when DEMO_MODE=true (404 otherwise).

Two credentials: the courier/catalogue hooks take the mesh service token; the MOCK store
console (claims list/get/photo/accept/dispute) takes only the separate STORE_CONSOLE_TOKEN
(header ``x-store-console-token``), held by the shops and the web server. The mesh token is
refused there, so the agent, postpurchase or any other mesh service cannot accept a claim."""

from __future__ import annotations

import hmac
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, Header, Response
from pydantic import BaseModel, ConfigDict, Field

from contracts.postpurchase import StoreDecisionKind
from contracts.ucp import FulfillmentStatus
from merchant_svc.platform import (
    ConflictError,
    NotFoundError,
    UnauthorizedError,
    require_service_token,
)
from merchant_svc.service import MerchantError, MerchantService

STORE_CONSOLE_HEADER = "x-store-console-token"


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PriceBody(_Body):
    sku: str
    amount_minor: int = Field(ge=0)


class DeliveryBody(_Body):
    order_id: str
    status: FulfillmentStatus


class DamageBody(_Body):
    order_id: str
    damaged: bool = True


class OutOfStockBody(_Body):
    sku: str
    out_of_stock: bool = True


class StockBody(_Body):
    sku: str
    stock: int = Field(ge=0, le=100_000)


class AcceptBody(_Body):
    pass


class DisputeBody(_Body):
    reason_ka: str = Field(min_length=3, max_length=1000)


class SlowBody(_Body):
    delay_ms: int = Field(ge=0, le=60_000)


def _wrap(fn):  # type: ignore[no-untyped-def]
    try:
        fn()
    except MerchantError as e:
        if e.code == "invalid_transition":
            raise ConflictError(e.message) from e
        raise NotFoundError(e.message) from e
    return Response(status_code=204)


def admin_router(svc: MerchantService, service_token: str) -> APIRouter:
    r = APIRouter(
        prefix="/admin/mock",
        tags=["demo"],
        dependencies=[Depends(require_service_token(service_token))],
    )

    @r.post("/price", status_code=204)
    def price(b: PriceBody) -> Response:
        return _wrap(lambda: svc.set_price(b.sku, b.amount_minor))

    @r.post("/delivery", status_code=204)
    def delivery(b: DeliveryBody) -> Response:
        return _wrap(lambda: svc.set_delivery(b.order_id, b.status))

    @r.post("/damage", status_code=204)
    def damage(b: DamageBody) -> Response:
        return _wrap(lambda: svc.set_damage(b.order_id, b.damaged))

    @r.post("/out-of-stock", status_code=204)
    def oos(b: OutOfStockBody) -> Response:
        return _wrap(lambda: svc.set_out_of_stock(b.sku, b.out_of_stock))

    @r.get("/products")
    def products() -> list[dict[str, Any]]:
        """Shop staff catalog view: seed vs current price, stock, sold, attack tag."""
        return svc.admin_products()

    @r.post("/stock", status_code=204)
    def stock(b: StockBody) -> Response:
        return _wrap(lambda: svc.set_stock(b.sku, b.stock))

    @r.post("/reset", status_code=204)
    def reset() -> Response:
        return _wrap(svc.reset_catalog)

    @r.post("/slow", status_code=204)
    def slow(b: SlowBody) -> Response:
        return _wrap(lambda: svc.set_delay_ms(b.delay_ms))

    return r


def require_store_console_token(expected: str) -> Callable[..., None]:
    def dependency(
        x_store_console_token: str | None = Header(default=None, alias=STORE_CONSOLE_HEADER),
    ) -> None:
        if not x_store_console_token or not hmac.compare_digest(x_store_console_token, expected):
            raise UnauthorizedError("missing or invalid store console token")

    return dependency


def store_console_router(svc: MerchantService, console_token: str) -> APIRouter:
    """MOCK store console (D11): the shop's staff see the dispute packet and decide."""
    r = APIRouter(
        prefix="/admin/mock",
        tags=["store-console"],
        dependencies=[Depends(require_store_console_token(console_token))],
    )

    @r.get("/claims")
    def claims() -> list[dict[str, Any]]:
        """Shop staff inbox: claims with packet + decision state, photo bytes omitted."""
        return svc.claims()

    def _decide(fn):  # type: ignore[no-untyped-def]
        try:
            return fn()
        except MerchantError as e:
            if e.code == "invalid_transition":
                raise ConflictError(e.message) from e
            raise NotFoundError(e.message) from e

    @r.get("/claims/{store_claim_id}")
    def claim(store_claim_id: str) -> dict[str, Any]:
        return _decide(lambda: svc.claim(store_claim_id))

    @r.get("/claims/{store_claim_id}/photo")
    def claim_photo(store_claim_id: str) -> Response:
        data, media = _decide(lambda: svc.claim_photo(store_claim_id))
        return Response(data, media_type=media, headers={"X-Content-Type-Options": "nosniff"})

    @r.post("/claims/{store_claim_id}/accept")
    def accept(store_claim_id: str, _: AcceptBody | None = None) -> dict[str, Any]:
        return _decide(lambda: svc.decide_claim(store_claim_id, StoreDecisionKind.ACCEPTED))

    @r.post("/claims/{store_claim_id}/dispute")
    def dispute(store_claim_id: str, b: DisputeBody) -> dict[str, Any]:
        return _decide(
            lambda: svc.decide_claim(store_claim_id, StoreDecisionKind.DISPUTED, b.reason_ka)
        )

    return r
