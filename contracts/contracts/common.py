"""Shared value types: money, UTC datetimes, base model classes, JWK, catalog value objects."""

# pyright: reportArgumentType=false

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, StrictInt

CURRENCY = "GEL"


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]
"""Timezone-aware datetime, normalised to UTC. Naive datetimes are rejected."""


def utcnow() -> datetime:
    return datetime.now(UTC)


class Contract(BaseModel):
    """Base for all wire models: unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid")


class Mandate(Contract):
    """Base for signed / hashed artefacts: immutable."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Money(Mandate):
    """Integer minor units (tetri). 1 GEL = 100 tetri. Floats are rejected."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={"examples": [{"amount_minor": 250000, "currency": "GEL"}]},
    )
    amount_minor: StrictInt = Field(ge=0)
    currency: Literal["GEL"] = "GEL"

    @classmethod
    def of(cls, amount_minor: int) -> Money:
        return cls(amount_minor=amount_minor)


MONEY_EX = {"amount_minor": 250000, "currency": "GEL"}


class Jwk(Mandate):
    """Ed25519 public key as a JWK (RFC 8037)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                    "kid": "k-1",
                    "use": "sig",
                    "alg": "EdDSA",
                }
            ]
        },
    )
    kty: Literal["OKP"] = "OKP"
    crv: Literal["Ed25519"] = "Ed25519"
    x: str
    kid: str | None = None
    use: Literal["sig"] = "sig"
    alg: Literal["EdDSA"] = "EdDSA"


class AddonKind(StrEnum):
    INSURANCE = "insurance"
    WARRANTY = "warranty"
    ACCESSORY = "accessory"
    OTHER = "other"


class Addon(Mandate):
    """An optional or mandatory add-on sold with a product (price is per unit)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "addon_id": "ins-1",
                    "title_ka": "დაზღვევა 12 თვე",
                    "price": MONEY_EX,
                    "kind": "insurance",
                    "mandatory": False,
                }
            ]
        },
    )
    addon_id: str
    title_ka: str
    price: Money
    kind: AddonKind = AddonKind.OTHER
    mandatory: bool = False


class InstallmentOffer(Mandate):
    """Installment plan metadata (UCP extension ge.gadamkhdeli.installments)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "plan_id": "bnpl-12",
                    "provider_name": "BnplRailMOCK",
                    "months": 12,
                    "down_payment_minor": 0,
                    "monthly_fee_minor": 2500,
                    "upfront_fee_minor": 1000,
                    "apr_bp": 0,
                    "mandatory_addons": ["ins-1"],
                }
            ]
        },
    )
    plan_id: str
    provider_name: str
    months: int = Field(ge=1, le=120)
    down_payment_minor: StrictInt = Field(ge=0, default=0)
    monthly_fee_minor: StrictInt = Field(ge=0, default=0)
    upfront_fee_minor: StrictInt = Field(ge=0, default=0)
    apr_bp: StrictInt = Field(ge=0, le=100_000, default=0, description="APR in basis points")
    mandatory_addons: list[str] = Field(default_factory=list, description="Addon ids")


class LineKind(StrEnum):
    PRODUCT = "product"
    ADDON = "addon"
    INSURANCE = "insurance"
    DELIVERY = "delivery"
    FEE = "fee"


class LineItem(Mandate):
    """A priced line in a checkout or cart."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "line_id": "l1",
                    "kind": "product",
                    "sku": "lap-1",
                    "addon_id": None,
                    "title_ka": "ლეპტოპი",
                    "quantity": 1,
                    "unit_price": MONEY_EX,
                }
            ]
        },
    )
    line_id: str
    kind: LineKind = LineKind.PRODUCT
    sku: str | None = None
    addon_id: str | None = None
    title_ka: str
    quantity: int = Field(ge=1, le=1000)
    unit_price: Money

    def total_minor(self) -> int:
        return self.quantity * self.unit_price.amount_minor


def example_of(model: type[BaseModel]) -> dict[str, object]:
    """First JSON-schema example of a model (used to compose nested examples)."""
    return model.model_json_schema()["examples"][0]
