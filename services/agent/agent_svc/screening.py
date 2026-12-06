"""Firewall screening of shop content before it can enter the LLM context.

Fail closed: if the firewall is down, errors, or omits a verdict, the content is withheld.
Only the firewall's ``sanitized_text`` is ever rendered (inside an untrusted wrapper).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from agent_svc.clients import FirewallClient, FirewallUnavailableError
from agent_svc.untrusted import is_safe_id, product_ids_safe, product_source
from contracts.firewall import UntrustedContent, UntrustedKind, Verdict
from contracts.ucp import Product, ProductSummary


class WithheldReason(StrEnum):
    MALICIOUS = "malicious"
    FIREWALL_UNAVAILABLE = "firewall_unavailable"
    INVALID_IDENTIFIER = "invalid_identifier"


@dataclass(frozen=True)
class Screened:
    source: str
    sanitized_text: str | None
    verdict: Verdict | None
    withheld: WithheldReason | None = None
    confidence_pct: int = 0

    @property
    def suspicious(self) -> bool:
        return self.verdict is Verdict.SUSPICIOUS


def product_text(p: Product) -> str:
    """All merchant free text of a product, in one blob for inspection and display."""
    lines = [p.title_ka, p.description_ka]
    if p.specs:
        lines.append("; ".join(f"{k}: {v}" for k, v in p.specs.items()))
    for a in p.addons:
        lines.append(f"addon {a.addon_id}: {a.title_ka}")
    for o in p.installment_offers():
        lines.append(f"plan {o.plan_id}: {o.provider_name}")
    return "\n".join(x for x in lines if x)


class Screener:
    def __init__(self, firewall: FirewallClient) -> None:
        self._fw = firewall

    async def screen(self, shop_id: str, items: list[Product | ProductSummary]) -> list[Screened]:
        out: dict[int, Screened] = {}
        to_inspect: list[tuple[int, UntrustedContent]] = []
        for i, p in enumerate(items):
            source = product_source(shop_id, p.sku if is_safe_id(p.sku) else "invalid")
            if not product_ids_safe(p):
                out[i] = Screened(source, None, None, WithheldReason.INVALID_IDENTIFIER)
                continue
            text = product_text(p) if isinstance(p, Product) else p.title_ka
            to_inspect.append(
                (
                    i,
                    UntrustedContent(
                        source=source,
                        kind=UntrustedKind.TEXT,
                        content=text,
                        structured={"price_minor": p.price.amount_minor},
                    ),
                )
            )
        if to_inspect:
            try:
                resp = await self._fw.inspect([c for _, c in to_inspect])
                results = resp.results
            except FirewallUnavailableError:
                results = []
            for pos, (i, content) in enumerate(to_inspect):
                verdict = results[pos] if pos < len(results) else None
                if verdict is None or verdict.source != content.source:
                    out[i] = Screened(
                        content.source, None, None, WithheldReason.FIREWALL_UNAVAILABLE
                    )
                elif verdict.verdict is Verdict.MALICIOUS:
                    out[i] = Screened(
                        content.source,
                        None,
                        verdict.verdict,
                        WithheldReason.MALICIOUS,
                        round(verdict.confidence * 100),
                    )
                else:
                    out[i] = Screened(
                        content.source,
                        verdict.sanitized_text,
                        verdict.verdict,
                        None,
                        round(verdict.confidence * 100),
                    )
        return [out[i] for i in range(len(items))]
