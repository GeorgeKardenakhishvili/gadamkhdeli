"""UCP-shaped merchant contracts: discovery profile, catalog, checkout, orders."""

# pyright: reportArgumentType=false

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import ConfigDict, Field

from contracts.ap2 import (
    _CART_CONTENTS_EX,
    _RC_CONTENTS_EX,
    SIG,
    T0,
    T1,
    CartMandate,
    PaymentReceipt,
)
from contracts.common import (
    MONEY_EX,
    Addon,
    Contract,
    InstallmentOffer,
    Jwk,
    LineItem,
    Mandate,
    Money,
    UtcDatetime,
)

__all__ = [
    "INSTALLMENTS_EXT_KEY",
    "Addon",
    "CatalogQuery",
    "CatalogSearchResult",
    "CheckoutCreate",
    "CheckoutSession",
    "CheckoutStatus",
    "CheckoutTotals",
    "CheckoutUpdate",
    "CompleteCheckout",
    "Fulfillment",
    "FulfillmentEvent",
    "FulfillmentStatus",
    "InstallmentOffer",
    "LineItem",
    "LineItemRequest",
    "Order",
    "PaymentHandler",
    "Product",
    "ProductSummary",
    "UcpCapability",
    "UcpMeta",
    "UcpProfile",
    "UcpService",
    "installments_ext",
]

INSTALLMENTS_EXT_KEY = "ge.gadamkhdeli.installments"
_ADDON_EX = {
    "addon_id": "ins-1",
    "title_ka": "დაზღვევა 12 თვე",
    "price": {"amount_minor": 12000, "currency": "GEL"},
    "kind": "insurance",
    "mandatory": False,
}
_OFFER_EX = {
    "plan_id": "bnpl-12",
    "provider_name": "BnplRailMOCK",
    "months": 12,
    "down_payment_minor": 0,
    "monthly_fee_minor": 2500,
    "upfront_fee_minor": 1000,
    "apr_bp": 0,
    "mandatory_addons": [],
}
_LINE_EX = _CART_CONTENTS_EX["line_items"][0]  # type: ignore[index]


class UcpService(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "name": "dev.ucp.shopping",
                    "transport": "mcp",
                    "endpoint": "http://shop-1:8101/mcp",
                }
            ]
        },
    )
    name: str = "dev.ucp.shopping"
    transport: str = "mcp"
    endpoint: str


class UcpCapability(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"name": "dev.ucp.shopping.checkout", "version": "2026-08-25"}]
        },
    )
    name: str
    version: str = "2026-08-25"


class PaymentHandler(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {"id": "ge.flitt", "version": "1", "available_instruments": ["card"], "config": {}}
            ]
        },
    )
    id: str
    version: str = "1"
    available_instruments: list[str] = Field(default_factory=list)
    config: dict[str, Any] = Field(default_factory=dict)


class UcpProfile(Contract):
    """Served at /.well-known/ucp."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "ucp_version": "2026-08-25",
                    "shop_id": "shop-1",
                    "name": "Mtatsminda Tech (MOCK)",
                    "services": [
                        {
                            "name": "dev.ucp.shopping",
                            "transport": "mcp",
                            "endpoint": "http://shop-1:8101/mcp",
                        }
                    ],
                    "capabilities": [
                        {"name": "dev.ucp.shopping.checkout", "version": "2026-08-25"}
                    ],
                    "payment_handlers": [
                        {
                            "id": "ge.flitt",
                            "version": "1",
                            "available_instruments": ["card"],
                            "config": {},
                        }
                    ],
                    "signing_keys": [
                        {
                            "kty": "OKP",
                            "crv": "Ed25519",
                            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                            "kid": "shop-1-k1",
                            "use": "sig",
                            "alg": "EdDSA",
                        }
                    ],
                }
            ]
        },
    )
    ucp_version: str = "2026-08-25"
    shop_id: str
    name: str
    services: list[UcpService]
    capabilities: list[UcpCapability]
    payment_handlers: list[PaymentHandler] = Field(default_factory=list)
    signing_keys: list[Jwk] = Field(default_factory=list)


_PRODUCT_EX: dict[str, Any] = {
    "sku": "lap-1",
    "merchant_id": "shop-1",
    "title_ka": "ლეპტოპი",
    "description_ka": "სამუშაო ლეპტოპი 16GB RAM",
    "category": "laptops",
    "price": MONEY_EX,
    "delivery": {"amount_minor": 1500, "currency": "GEL"},
    "specs": {"ram_gb": "16"},
    "addons": [_ADDON_EX],
    "in_stock": True,
    "ext": {INSTALLMENTS_EXT_KEY: [_OFFER_EX]},
}


class Product(Contract):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [_PRODUCT_EX]})
    sku: str
    merchant_id: str
    title_ka: str
    description_ka: str = ""
    category: str
    price: Money
    delivery: Money = Money(amount_minor=0)
    specs: dict[str, str] = Field(default_factory=dict)
    addons: list[Addon] = Field(default_factory=list)
    in_stock: bool = True
    ext: dict[str, Any] = Field(default_factory=dict)

    def installment_offers(self) -> list[InstallmentOffer]:
        raw = self.ext.get(INSTALLMENTS_EXT_KEY, [])
        return [InstallmentOffer.model_validate(o) for o in raw]


def installments_ext(offers: list[InstallmentOffer]) -> dict[str, Any]:
    """Build the ``ext`` mapping for a product from installment offers."""
    return {INSTALLMENTS_EXT_KEY: [o.model_dump(mode="json") for o in offers]}


class ProductSummary(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "sku": "lap-1",
                    "merchant_id": "shop-1",
                    "title_ka": "ლეპტოპი",
                    "category": "laptops",
                    "price": MONEY_EX,
                    "in_stock": True,
                }
            ]
        },
    )
    sku: str
    merchant_id: str
    title_ka: str
    category: str
    price: Money
    in_stock: bool = True


class CatalogQuery(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "query": "ლეპტოპი",
                    "category": "laptops",
                    "max_price_minor": 250000,
                    "limit": 10,
                }
            ]
        },
    )
    query: str
    category: str | None = None
    max_price_minor: int | None = Field(default=None, ge=0)
    limit: int = Field(default=10, ge=1, le=50)


class CatalogSearchResult(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "items": [
                        {
                            "sku": "lap-1",
                            "merchant_id": "shop-1",
                            "title_ka": "ლეპტოპი",
                            "category": "laptops",
                            "price": MONEY_EX,
                            "in_stock": True,
                        }
                    ]
                }
            ]
        },
    )
    items: list[ProductSummary]


# ------------------------------------------------------------------- checkout


class CheckoutStatus(StrEnum):
    INCOMPLETE = "incomplete"
    COMPLETE_IN_PROGRESS = "complete_in_progress"
    COMPLETED = "completed"
    CANCELED = "canceled"


class UcpMeta(Contract):
    """MCP call metadata: ``ucp-agent`` and (for complete/cancel) ``idempotency-key``."""

    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True,
        json_schema_extra={
            "examples": [{"ucp-agent": "gadamkhdeli-agent/1", "idempotency-key": "idem-1"}]
        },
    )
    ucp_agent: str = Field(alias="ucp-agent")
    idempotency_key: str | None = Field(default=None, alias="idempotency-key")


class LineItemRequest(Contract):
    model_config = ConfigDict(
        extra="forbid", json_schema_extra={"examples": [{"sku": "lap-1", "qty": 1}]}
    )
    sku: str
    qty: int = Field(ge=1, le=1000)


class CheckoutCreate(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "line_items": [{"sku": "lap-1", "qty": 1}],
                    "installment_plan_id": None,
                    "addon_ids": [],
                }
            ]
        },
    )
    line_items: list[LineItemRequest] = Field(min_length=1)
    installment_plan_id: str | None = None
    addon_ids: list[str] = Field(default_factory=list)


class CheckoutUpdate(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"line_items": None, "installment_plan_id": None, "addon_ids": []}]
        },
    )
    line_items: list[LineItemRequest] | None = None
    installment_plan_id: str | None = None
    addon_ids: list[str] | None = None


class CheckoutTotals(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "items_total": MONEY_EX,
                    "addons_total": {"amount_minor": 0, "currency": "GEL"},
                    "delivery_total": {"amount_minor": 1500, "currency": "GEL"},
                    "total": {"amount_minor": 251500, "currency": "GEL"},
                }
            ]
        },
    )
    items_total: Money
    addons_total: Money
    delivery_total: Money
    total: Money = Field(description="Cash part charged through Flitt")


class CheckoutSession(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "id": "co-1",
                    "merchant_id": "shop-1",
                    "status": "incomplete",
                    "line_items": [_LINE_EX],
                    "totals": {
                        "items_total": MONEY_EX,
                        "addons_total": {"amount_minor": 0, "currency": "GEL"},
                        "delivery_total": {"amount_minor": 0, "currency": "GEL"},
                        "total": MONEY_EX,
                    },
                    "installment_plan": None,
                    "expires_at": T1,
                    "cart_mandate": {
                        "contents": _CART_CONTENTS_EX,
                        "merchant_authorization": SIG,
                        "key_id": "shop-1-k1",
                    },
                    "order_id": None,
                    "created_at": T0,
                }
            ]
        },
    )
    id: str
    merchant_id: str
    status: CheckoutStatus
    line_items: list[LineItem]
    totals: CheckoutTotals
    installment_plan: InstallmentOffer | None = None
    expires_at: UtcDatetime
    cart_mandate: CartMandate | None = None
    order_id: str | None = None
    created_at: UtcDatetime


class CompleteCheckout(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "id": "co-1",
                    "payment": {
                        "contents": _RC_CONTENTS_EX,
                        "control_signature": SIG,
                        "key_id": "control-k1",
                    },
                }
            ]
        },
    )
    id: str
    payment: PaymentReceipt


# ---------------------------------------------------------------------- orders


class FulfillmentStatus(StrEnum):
    PROCESSING = "processing"
    SHIPPED = "shipped"
    OUT_FOR_DELIVERY = "out_for_delivery"
    DELIVERED = "delivered"
    CANCELED = "canceled"


class FulfillmentEvent(Mandate):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [{"status": "shipped", "at": T0, "note": "CourierMOCK picked up"}]
        },
    )
    status: FulfillmentStatus
    at: UtcDatetime
    note: str = ""


class Fulfillment(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "status": "shipped",
                    "damaged": False,
                    "events": [{"status": "shipped", "at": T0, "note": ""}],
                }
            ]
        },
    )
    status: FulfillmentStatus = FulfillmentStatus.PROCESSING
    damaged: bool = False
    events: list[FulfillmentEvent] = Field(default_factory=list)


class Order(Contract):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "order_id": "ord-1",
                    "checkout_id": "co-1",
                    "merchant_id": "shop-1",
                    "lines": [_LINE_EX],
                    "paid": MONEY_EX,
                    "created_at": T0,
                    "fulfillment": {"status": "processing", "damaged": False, "events": []},
                }
            ]
        },
    )
    order_id: str
    checkout_id: str
    merchant_id: str
    lines: list[LineItem]
    paid: Money
    created_at: UtcDatetime
    fulfillment: Fulfillment
