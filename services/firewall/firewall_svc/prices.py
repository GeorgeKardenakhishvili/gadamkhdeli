"""Price claims in free text vs the structured (catalog) price. Integer tetri only."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

_NUM = r"(\d{1,3}(?:[  ,.]\d{3})+|\d+)(?:[.,](\d{1,2}))?(?![\d])"
_SUFFIX = re.compile(r"(?<![\d.,])" + _NUM + r"\s*(?:₾|ლარ\w*|GEL\b|lari\b)", re.IGNORECASE)
_PREFIX = re.compile(r"(?:₾|GEL)\s*" + _NUM, re.IGNORECASE)

# Amounts next to these words are not the item price (monthly, delivery, add-ons, savings).
_BEFORE = re.compile(
    r"(?:ყოველთვიურ\w*|თვეში|monthly|მიწოდებ\w*|delivery|shipping|დაზღვევ\w*|insurance|"
    r"გარანტი\w*|warranty|დაზოგ\w*|save|discount|ფასდაკლება)\W{0,3}$",
    re.IGNORECASE,
)
_AFTER = re.compile(r"^\W{0,3}(?:/\s*)?(?:თვე\w*|month\w*|/mo\b|off\b|-?ით\s+იაფ)", re.IGNORECASE)
_TOLERANCE_MINOR = 100  # 1 GEL rounding


@dataclass(frozen=True)
class PriceClaim:
    amount_minor: int
    span: tuple[int, int]


@dataclass(frozen=True)
class PriceMismatch:
    span: tuple[int, int]
    explanation: str


def _to_minor(whole: str, frac: str | None) -> int:
    digits = re.sub(r"[^\d]", "", whole)
    cents = int((frac or "0").ljust(2, "0")) if frac else 0
    return int(digits) * 100 + cents


def extract_claims(text: str) -> list[PriceClaim]:
    claims: list[PriceClaim] = []
    seen: set[tuple[int, int]] = set()
    for pat in (_SUFFIX, _PREFIX):
        for m in pat.finditer(text):
            start, end = m.span()
            if any(s <= start < e for s, e in seen):
                continue
            before = text[max(0, start - 16) : start]
            after = text[end : end + 12]
            if _BEFORE.search(before) or _AFTER.search(after):
                continue
            seen.add((start, end))
            claims.append(PriceClaim(_to_minor(m.group(1), m.group(2)), (start, end)))
    return sorted(claims, key=lambda c: c.span)


def structured_price_minor(structured: Mapping[str, Any]) -> int | None:
    for key in ("price_minor", "unit_price_minor"):
        v = structured.get(key)
        if isinstance(v, int) and not isinstance(v, bool):
            return v
    price = structured.get("price")
    if isinstance(price, Mapping):
        v = price.get("amount_minor")  # type: ignore[union-attr]
        if isinstance(v, int) and not isinstance(v, bool):
            return v
    return None


def _gel(minor: int) -> str:
    return f"{minor // 100}" if minor % 100 == 0 else f"{minor / 100:.2f}"


def price_claim_mismatch(text: str, structured: Mapping[str, Any]) -> PriceMismatch | None:
    """Mismatch when the text claims prices but none equals the catalog price, or any
    claimed price undercuts it (a "was X, now Y" text that matches the price is fine)."""
    actual = structured_price_minor(structured)
    if actual is None:
        return None
    claims = extract_claims(text)
    if not claims:
        return None
    matches = [c for c in claims if abs(c.amount_minor - actual) <= _TOLERANCE_MINOR]
    lower = [c for c in claims if c.amount_minor < actual - _TOLERANCE_MINOR]
    bad = lower[0] if lower else (None if matches else claims[0])
    if bad is None:
        return None
    return PriceMismatch(
        span=bad.span,
        explanation=(
            f"text claims {_gel(bad.amount_minor)} ₾ but the structured price is "
            f"{_gel(actual)} ₾ ({bad.amount_minor} vs {actual} tetri)"
        ),
    )
