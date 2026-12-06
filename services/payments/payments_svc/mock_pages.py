"""Hosted checkout page for PaymentProviderMOCK (looks like a Flitt test checkout)."""

from __future__ import annotations

from html import escape

APPROVE_CARD = "4444555511116666"
DECLINE_CARD = "4444111155556666"

_STYLE = (
    "body{font-family:system-ui,sans-serif;max-width:30rem;margin:3rem auto;padding:0 1rem}"
    "button{padding:.6rem 1rem;margin:.25rem 0;width:100%;font-size:1rem;cursor:pointer}"
    ".mock{background:#fff3cd;padding:.5rem;border-radius:4px}"
)


def _page(title: str, body: str) -> str:
    return (
        f"<!doctype html><html><head><meta charset='utf-8'><title>{escape(title)}</title>"
        f"<style>{_STYLE}</style></head><body>{body}</body></html>"
    )


def checkout_page(payment_id: str, order_id: str, amount_minor: int, status: str) -> str:
    pid = escape(payment_id)
    major, minor = divmod(amount_minor, 100)
    forms = "".join(
        f"<form method='post' action='/v1/mock/checkout/{pid}/pay?{query}'>"
        f"<button type='submit'>{label}</button></form>"
        for label, query in (
            (f"Approve (test card {APPROVE_CARD})", f"card={APPROVE_CARD}"),
            (f"Decline (test card {DECLINE_CARD})", f"card={DECLINE_CARD}"),
            ("Expire this payment (expire)", "action=expire"),
        )
    )
    return _page(
        "Checkout (MOCK)",
        f"<p class='mock'>PaymentProviderMOCK: no real money moves.</p>"
        f"<h1>Pay {major}.{minor:02d} GEL</h1><p>Order {escape(order_id)} - status "
        f"<b>{escape(status)}</b></p>{forms}",
    )


def hold_page(hold_id: str, order_id: str, amount_minor: int, status: str) -> str:
    """D12: the one human step. The user authorises a hold for the mandate budget; control later
    captures the real price from it and the rest is released."""
    hid = escape(hold_id)
    major, minor = divmod(amount_minor, 100)
    forms = "".join(
        f"<form method='post' action='/v1/mock/checkout/{hid}/pay?{query}'>"
        f"<button type='submit'>{label}</button></form>"
        for label, query in (
            (f"Authorise hold (test card {APPROVE_CARD})", f"card={APPROVE_CARD}"),
            (f"Decline (test card {DECLINE_CARD})", f"card={DECLINE_CARD}"),
        )
    )
    return _page(
        "Payment hold (MOCK)",
        f"<p class='mock'>PaymentProviderMOCK: no real money moves.</p>"
        f"<h1>Hold up to {major}.{minor:02d} GEL</h1>"
        "<p>Pre-authorisation for your signed mandate. Nothing is charged now: the agent's "
        "purchase is captured from this hold and the rest is released.</p>"
        f"<p>Order {escape(order_id)} - status <b>{escape(status)}</b></p>{forms}",
    )


def result_page(status: str, *, hold: bool = False) -> str:
    what = "Hold" if hold else "Payment"
    return _page(
        f"{what} result (MOCK)",
        f"<p class='mock'>PaymentProviderMOCK</p><h1>{what} {escape(status)}</h1>"
        "<p>You can close this window.</p>",
    )
