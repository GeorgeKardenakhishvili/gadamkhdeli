"""Dispute packet (D11): built for claims control routes to the store; rendered for humans."""

from __future__ import annotations

import html
import json
from datetime import datetime

from contracts.common import Money
from contracts.firewall import RuleHit
from contracts.postpurchase import (
    AuditRef,
    ClaimAssessment,
    ClaimProduct,
    ClaimPurchaseFacts,
    ClaimScreening,
    DisputePacket,
)
from contracts.ucp import FulfillmentEvent, FulfillmentStatus
from contracts.ucp import Product as UcpProduct


def claim_product(sku: str, p: UcpProduct | None) -> ClaimProduct:
    """Catalog data for the vision model and the packet (merchant text: untrusted)."""
    if p is None:
        return ClaimProduct(sku=sku)
    specs = {k: v for k, v in list(p.specs.items())[:20]}
    low = {k.lower(): v for k, v in specs.items()}
    image = p.ext.get("image_url")
    return ClaimProduct(
        sku=p.sku,
        title_ka=p.title_ka[:300],
        category=p.category,
        brand=low.get("brand", "") or low.get("ბრენდი", ""),
        colour=low.get("colour", "") or low.get("color", "") or low.get("ფერი", ""),
        specs=specs,
        image_url=image if isinstance(image, str) and image.startswith("http") else None,
    )


def delivered_at(events: list[FulfillmentEvent]) -> datetime | None:
    at = [e.at for e in events if e.status == FulfillmentStatus.DELIVERED]
    return at[-1] if at else None


def build_packet(
    *,
    claim_id: str,
    order_id: str,
    shop_id: str,
    product: ClaimProduct,
    qty: int,
    paid_unit_minor: int,
    purchase: ClaimPurchaseFacts | None,
    delivery_status: FulfillmentStatus,
    events: list[FulfillmentEvent],
    photo_sha256: str,
    media_type: str,
    note_ka: str,
    assessment: ClaimAssessment,
    screening: ClaimScreening,
    reasons: list[RuleHit],
    refs: list[AuditRef],
    now: datetime,
) -> DisputePacket:
    return DisputePacket(
        claim_id=claim_id,
        order_id=order_id,
        shop_id=shop_id,
        product=product,
        qty=qty,
        paid_unit_price=Money(amount_minor=paid_unit_minor),
        claimed_amount=Money(amount_minor=paid_unit_minor * qty),
        purchase=purchase,
        delivery_status=delivery_status,
        delivered_at=delivered_at(events),
        delivery_events=events,
        photo_sha256=photo_sha256,
        photo_media_type=media_type,  # pyright: ignore[reportArgumentType]
        note_ka=note_ka[:2000],
        assessment=assessment,
        screening=screening,
        routing_reasons=reasons,
        audit_refs=refs,
        built_at=now,
    )


def _gel(m: Money) -> str:
    return f"{m.amount_minor // 100}.{m.amount_minor % 100:02d} ₾"


def render_html(p: DisputePacket) -> str:
    """Self-contained HTML for human review (print to PDF from the browser). Every value is
    escaped: the note, the image text and the model summary are untrusted."""
    e = html.escape
    a, s = p.assessment, p.screening
    rows = [
        ("Claim", p.claim_id),
        ("Order", p.order_id),
        ("Shop", p.shop_id),
        ("SKU", f"{p.product.sku} - {p.product.title_ka}"),
        ("Amount", f"{p.qty} x {_gel(p.paid_unit_price)} = {_gel(p.claimed_amount)}"),
        ("Delivery", f"{p.delivery_status.value} (delivered at {p.delivered_at or '-'})"),
        ("Photo SHA-256", p.photo_sha256),
        ("Customer note (untrusted)", p.note_ka or "-"),
    ]
    if p.purchase:
        f = p.purchase
        rows += [
            ("Purchase", f"{f.purchase_id} ({f.purchase_status})"),
            ("Cart mandate", f"{f.cart_mandate_id} sha256={f.cart_mandate_hash}"),
            ("Payment mandate", f"{f.payment_mandate_id} sha256={f.payment_mandate_hash}"),
            ("Payment", f"{f.payment_status or '-'} via {f.payment_provider or '-'}"),
            ("Captured / refunded", f"{_gel(f.captured)} / {_gel(f.refunded)}"),
        ]
    rows += [
        ("AI assessment (advisory)", f"{a.status.value}, model {a.model}"),
        ("Matches order", f"{a.matches_order} ({a.match_confidence}%)"),
        ("Damage", f"{a.damage_visible} {a.damage_type.value} ({a.damage_confidence}%)"),
        ("Text in image (untrusted)", a.text_in_image or "-"),
        ("AI summary (untrusted)", a.summary_ka or "-"),
        (
            "Firewall",
            f"checked={s.checked} clean={s.clean} note={s.note_flagged} "
            f"image_text={s.image_text_flagged} summary={s.summary_flagged} "
            f"rules={','.join(s.rule_ids) or '-'}",
        ),
    ]
    table = "".join(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in rows)
    reasons = "".join(
        f"<li><code>{e(h.rule_id)}</code> {e(h.message_ka)} "
        f"<small>{e(json.dumps(h.evidence, ensure_ascii=False))}</small></li>"
        for h in p.routing_reasons
    )
    events = "".join(
        f"<li>{e(ev.at.isoformat())} {e(ev.status.value)} {e(ev.note)}</li>"
        for ev in p.delivery_events
    )
    refs = "".join(
        f"<li>#{r.seq} {e(r.type)} {e(r.event)} <code>{e(r.hash)}</code></li>" for r in p.audit_refs
    )
    return (
        "<!doctype html><html lang='ka'><head><meta charset='utf-8'>"
        f"<title>Dispute packet {e(p.claim_id)}</title>"
        "<style>body{font-family:sans-serif;max-width:860px;margin:2em auto}"
        "th{text-align:left;padding-right:1em;vertical-align:top}td{word-break:break-all}"
        "</style></head><body>"
        f"<h1>Dispute packet {e(p.claim_id)}</h1><table>{table}</table>"
        f"<h2>Why it was routed to the store</h2><ul>{reasons}</ul>"
        f"<h2>Delivery timeline</h2><ul>{events}</ul>"
        f"<h2>Audit chain references</h2><ul>{refs}</ul>"
        f"<p><small>Built {e(p.built_at.isoformat())}</small></p></body></html>"
    )
