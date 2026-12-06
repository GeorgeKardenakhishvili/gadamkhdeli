"""Trusted/untrusted channel separation for prompts.

Untrusted text (shop output, already screened by the firewall) is only ever rendered as
``<untrusted source="shop:<id>/product:<sku>">...</untrusted>`` inside user/tool messages.
The wrapper cannot be closed or re-opened from inside, and identifiers coming from shops are
restricted to a safe alphabet before they are shown to the model outside a wrapper.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from contracts.ucp import Product, ProductSummary

WITHHELD_STUB = "[withheld by firewall]"
MAX_UNTRUSTED_CHARS = 2000
TRUNCATED = " [truncated]"

_SOURCE_SAFE = re.compile(r"[^A-Za-z0-9:/_.\-@#]")
_TAG = re.compile(r"<\s*(/?)\s*(untrusted)", re.IGNORECASE)
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")


@dataclass(frozen=True)
class TrustedText:
    text: str


@dataclass(frozen=True)
class UntrustedBlock:
    source: str
    content: str


UserBlock = TrustedText | UntrustedBlock


def safe_source(source: str) -> str:
    return _SOURCE_SAFE.sub("", source)[:200] or "unknown"


def neutralise(content: str) -> str:
    """Stop untrusted text from closing or opening its own wrapper."""
    return _TAG.sub(lambda m: f"&lt;{m.group(1)}{m.group(2)}", content)


def cap_untrusted(content: str, limit: int = MAX_UNTRUSTED_CHARS) -> str:
    """Per-item cap applied before wrapping, so truncation never cuts a closing tag."""
    return content if len(content) <= limit else content[:limit] + TRUNCATED


def wrap_untrusted(source: str, content: str) -> str:
    body = neutralise(cap_untrusted(content))
    return f'<untrusted source="{safe_source(source)}">{body}</untrusted>'


def safe_truncate(text: str, limit: int) -> str:
    """Truncate a tool result without ever leaving an <untrusted> block unclosed: if the cut
    lands inside a block, the whole partial block is dropped."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    last_open = cut.rfind("<untrusted ")
    if last_open != -1 and cut.find("</untrusted>", last_open) == -1:
        cut = cut[:last_open]
    return cut + "\n[truncated]"


def product_ids_safe(p: Product | ProductSummary) -> bool:
    """Every shop-supplied identifier of a product (sku, category, add-on and plan ids) must
    be safe before the product is used by screening, ranking or the watch pre-filter."""
    ids: list[object] = [p.sku, p.category]
    if isinstance(p, Product):
        ids += [a.addon_id for a in p.addons]
        try:
            offers = p.installment_offers()
        except ValueError:
            return False
        for o in offers:
            ids.append(o.plan_id)
            ids += list(o.mandatory_addons)
    return all(is_safe_id(i) for i in ids)


def render_user_blocks(blocks: Sequence[UserBlock]) -> str:
    return "\n".join(
        wrap_untrusted(b.source, b.content) if isinstance(b, UntrustedBlock) else b.text
        for b in blocks
    )


def is_safe_id(value: object) -> bool:
    """Shop-supplied identifiers (sku, plan_id, addon_id, checkout id) shown outside a wrapper
    must match a conservative pattern so they cannot carry instructions."""
    return isinstance(value, str) and bool(_SAFE_ID.match(value))


def product_source(shop_id: str, sku: str) -> str:
    return f"shop:{shop_id}/product:{sku}"
