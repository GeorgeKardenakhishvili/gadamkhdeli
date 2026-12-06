"""Money formatting and parsing. Integer tetri only (1 ₾ = 100 tetri); no floats.

Parsing is linear-time by construction: every number starts at a non-digit boundary, grouped
thousands are bounded to 5 groups and plain numbers to 15 digits, so a match attempt does a
bounded amount of work. Callers additionally cap the message length (chat.MAX_MESSAGE_CHARS).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

_MAX_DIGITS = 15  # 10^13 ₾ is far above any cap; longer digit runs are not amounts
# A number starting at a boundary (not after a digit or a decimal/grouping mark): grouped
# thousands with a leading 1-9 ("2 500", "2,500", "2.500", "1.250.000"), optional 1-2 digit
# decimals; or a plain number of at most 15 digits ("2500", "2.50").
_NUM = (
    r"(?<![\d.,])"
    r"(?:[1-9]\d{0,2}(?:[  .,]\d{3}){1,5}(?:[.,]\d{1,2})?|\d{1,15}(?:[.,]\d{1,2})?)"
    r"(?![\d.,]\d)(?!\d)"
)
_GEL = r"₾|ლარ|ლ\.|გელ|gels?\b|lar(?:i|is|istvis|ad|amde|s)?\b"
_TETRI = r"თეთრ|tetri\b"
_FOREIGN = (
    r"\$|€|£|₽|¥|₺|₴|აშშ|დოლარ|ევრო|რუბლ|ფუნტ|იენ|იუან|ლირ|"
    r"usd\b|eur\b|euro|dollar|bucks?\b|rub\b|yen\b|yuan\b|gbp\b|try\b"
)
_FOREIGN_ANYWHERE = re.compile(_FOREIGN, re.IGNORECASE)
# A minus sign only when attached to the number and not part of a range ("2000-2500").
_SIGN = r"(?:(?<![\w])(?P<{0}>[-−])(?=\d))?"
_AMOUNT_WITH_UNIT = re.compile(
    rf"(?:{_SIGN.format('neg')}(?P<num>{_NUM})\s*(?P<unit>{_GEL}|{_TETRI}|{_FOREIGN}))"
    rf"|(?:(?P<pre>₾|\$|€|£|₽|¥|გელ|gel\b)\s*{_SIGN.format('neg2')}(?P<num2>{_NUM}))",
    re.IGNORECASE,
)
_BARE_NUMBER = re.compile(rf"\s*(?:{_NUM})\s*[.!]?\s*")


@dataclass(frozen=True)
class BudgetParse:
    """What the user's own words say about money. minor is set only when usable."""

    minor: int | None = None
    issue: str | None = None  # "negative" | "zero" | "foreign"
    unit: str | None = None  # the foreign unit as written, for the reply


def mentions_foreign_currency(message: str) -> bool:
    return _FOREIGN_ANYWHERE.search(message) is not None


def _decimal(num: str) -> Decimal | None:
    """A finite Decimal for a bounded numeric string, else None (never raises)."""
    s = num.strip().replace(" ", "").replace(" ", "")
    if sum(ch.isdigit() for ch in s) > _MAX_DIGITS or not re.fullmatch(r"[\d.,]+", s):
        return None
    m = re.fullmatch(r"([1-9]\d{0,2}(?:[.,]\d{3})+)(?:([.,])(\d{1,2}))?", s)
    if m:  # grouped thousands, optional decimal part
        whole = re.sub(r"[.,]", "", m.group(1))
        s = whole + (f".{m.group(3)}" if m.group(3) else "")
    else:
        s = s.replace(",", ".")
    try:
        value = Decimal(s)
    except InvalidOperation:
        return None
    return value if value.is_finite() else None


def _to_minor(value: Decimal) -> int | None:
    try:
        if value <= 0 or value != value.quantize(Decimal("0.01")):
            return None
        return int(value * 100)
    except InvalidOperation:
        return None


def parse_budget(message: str) -> BudgetParse:
    """Deterministic budget extraction from the user's own words (code beats the LLM)."""
    for m in _AMOUNT_WITH_UNIT.finditer(message):
        num = m.group("num") or m.group("num2")
        unit = (m.group("unit") or m.group("pre") or "").casefold()
        negative = bool(m.group("neg") or m.group("neg2"))
        if re.fullmatch(_FOREIGN, unit, re.IGNORECASE):
            return BudgetParse(issue="foreign", unit=unit)
        value = _decimal(num)
        if value is None:
            continue
        if negative:
            return BudgetParse(issue="negative")
        if re.fullmatch(_TETRI, unit, re.IGNORECASE):
            value = value / 100
        if value == 0:
            return BudgetParse(issue="zero")
        minor = _to_minor(value)
        if minor is None:
            continue
        return BudgetParse(minor=minor)
    return BudgetParse()


def bare_number(message: str) -> Decimal | None:
    """A reply that is only a number ("2500", "12", "0")."""
    if len(message) > 40 or not _BARE_NUMBER.fullmatch(message):
        return None
    return _decimal(message.strip().rstrip(".!"))


def bare_number_minor(message: str) -> int | None:
    """A bare number read as lari, when a budget question is pending."""
    value = bare_number(message)
    return _to_minor(value) if value is not None else None


def format_gel(minor: int) -> str:
    """250000 -> '2500.00 ₾'."""
    sign = "-" if minor < 0 else ""
    m = abs(minor)
    return f"{sign}{m // 100}.{m % 100:02d} ₾"


def gel_text_to_minor(text: str) -> int | None:
    """Parse an amount stated in lari ('2500', '2 500', '2,500', '2499.99') into tetri."""
    value = _decimal(text)
    return _to_minor(value) if value is not None else None


def find_budget_minor(message: str) -> int | None:
    """Deterministic budget in lari/tetri, or None (see parse_budget for the reasons)."""
    return parse_budget(message).minor
