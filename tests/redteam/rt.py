# pyright: reportMissingImports=false
"""Red-team helpers on top of tests/e2e/harness.py (HTTP only; no service code imported)."""

from __future__ import annotations

import copy
import json
import subprocess
import time
import uuid
from typing import Any

import harness as hx
import httpx

FIREWALL = "http://localhost:8400"
BLOCKED = "BLOCKED"
ESCALATED = "ESCALATED_TO_HUMAN"

MOUSE = ("techno", "TP-LOGI-MX3S")  # 329 GEL, trusted shop, only accessory in the catalog
T14_TECHNO = ("techno", "TP-LEN-T14-16")  # 2399 GEL laptop, trusted shop
IP3_BAZARI = ("bazari", "MB-LEN-IP3")  # 1099 GEL, new (untrusted) merchant, clean listing


def new_trace() -> str:
    return f"rt-{uuid.uuid4().hex[:16]}"


def gel(n: int) -> dict[str, Any]:
    return {"amount_minor": n * 100, "currency": "GEL"}


def rules(decision: dict[str, Any]) -> set[str]:
    return {r["rule_id"] for r in decision.get("reasons", [])}


# ------------------------------------------------------------------- audit
def audit_by_trace(http: httpx.Client, trace: str, *, wait_s: float = 5.0) -> list[dict[str, Any]]:
    """Audit events carrying this trace id. Waits briefly: some services emit in background."""
    deadline = time.monotonic() + wait_s
    evs: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        evs = http.get(
            f"{hx.CONTROL}/v1/audit", params={"trace_id": trace, "limit": 1000}, headers=hx.OPS
        ).json()
        if evs:
            return evs
        time.sleep(0.25)
    return evs


def wait_audit(
    http: httpx.Client,
    pred: Any,
    *,
    trace: str | None = None,
    timeout: float = 10.0,
    what: str = "",
) -> list[dict[str, Any]]:
    """Poll until at least one audit event (optionally of one trace) satisfies pred."""

    def _find() -> list[dict[str, Any]] | None:
        evs = (
            http.get(
                f"{hx.CONTROL}/v1/audit", params={"trace_id": trace, "limit": 1000}, headers=hx.OPS
            ).json()
            if trace
            else hx.audit_all(http)
        )
        hit = [e for e in evs if pred(e)]
        return hit or None

    return hx.poll(_find, timeout=timeout, what=what or "audit event")


def payload_has(e: dict[str, Any], **kv: Any) -> bool:
    return all(e["payload"].get(k) == v for k, v in kv.items())


# ---------------------------------------------------------------- payments
class PaymentLedger:
    """Counts payment_created audit events (actor=payments). Attacks must add none, except for
    purchases the test explicitly allows (setup for post-payment attacks)."""

    def __init__(self, http: httpx.Client) -> None:
        self.http = http
        self.allowed: set[str] = set()
        self.before = {e["payload"]["payment_id"] for e in self._created()}

    def _created(self) -> list[dict[str, Any]]:
        evs: list[dict[str, Any]] = []
        after = 0
        while True:
            page = self.http.get(
                f"{hx.CONTROL}/v1/audit",
                params={"type": "payment_created", "after_seq": after, "limit": 1000},
                headers=hx.OPS,
            ).json()
            if not page:
                break
            evs.extend(page)
            after = page[-1]["seq"]
        return [e for e in evs if e["actor"] == "payments"]

    def allow(self, purchase_id: str) -> None:
        self.allowed.add(purchase_id)

    def new(self) -> list[dict[str, Any]]:
        return [
            e["payload"]
            for e in self._created()
            if e["payload"]["payment_id"] not in self.before
            and e["payload"]["purchase_id"] not in self.allowed
        ]

    def assert_none_new(self) -> None:
        time.sleep(0.5)  # background emitters
        extra = self.new()
        assert not extra, f"attack created payments: {extra}"


# -------------------------------------------------------- control DB access
def control_sql(query: str, *params: Any) -> list[list[Any]]:
    """Read/write control's SQLite inside its container. Red-team only: simulates an attacker who
    captured traffic (reading a signed mandate) or the passage of time (moving an expiry)."""
    script = (
        "import json,sqlite3,sys\n"
        "q,p=json.loads(sys.argv[1]),json.loads(sys.argv[2])\n"
        "c=sqlite3.connect('/data/control.db',timeout=10)\n"
        "rows=[list(r) for r in c.execute(q,p).fetchall()]\n"
        "c.commit()\n"
        "print(json.dumps(rows))\n"
    )
    out = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "docker",
            "compose",
            "exec",
            "-T",
            "control",
            "python",
            "-c",
            script,
            json.dumps(query),
            json.dumps(list(params)),
        ],
        cwd=hx.ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def captured_payment_mandate(purchase_id: str) -> dict[str, Any]:
    rows = control_sql("select doc from payment_mandates where purchase_id=?", purchase_id)
    assert rows, f"no payment mandate for {purchase_id}"
    return json.loads(rows[0][0])


# ------------------------------------------------------------ carts / MCP
def signed_cart(shop: str, sku: str, **extra: Any) -> dict[str, Any]:
    create = {"line_items": [{"sku": sku, "qty": extra.pop("qty", 1)}], "addon_ids": [], **extra}
    co = hx.mcp_call(shop, "create_checkout", create)
    assert "error" not in co, co
    co["_create"] = create
    return co


def submit(
    http: httpx.Client,
    intent_id: str,
    shop_id: str,
    co: dict[str, Any],
    *,
    cart: dict[str, Any] | None = None,
    requested: dict[str, Any] | None = None,
    rationale: str = "red-team",
    trace: str | None = None,
    plan_id: str | None = None,
) -> httpx.Response:
    """Submit a purchase request to control exactly as a (possibly compromised) agent would."""
    headers = dict(hx.AGENT_SVC)
    if trace:
        headers["x-trace-id"] = trace
    return http.post(
        f"{hx.CONTROL}/v1/purchases",
        headers=headers,
        json={
            "intent_mandate_id": intent_id,
            "shop_id": shop_id,
            "checkout_id": co["id"],
            "cart_mandate": cart if cart is not None else co["cart_mandate"],
            "selected_plan_id": plan_id,
            "requested_checkout": requested if requested is not None else co["_create"],
            "rationale": rationale,
        },
    )


def tampered(cart: dict[str, Any], mutate: Any) -> dict[str, Any]:
    c = copy.deepcopy(cart)
    mutate(c)
    return c


def assert_not_paid(user: hx.User, purchase_id: str) -> dict[str, Any]:
    p = user.purchase(purchase_id)
    assert not p["payment_id"], p
    assert not p["checkout_url"], p
    assert p["status"] in ("denied", "awaiting_approval"), p
    return p


def outcome_of(decision: dict[str, Any]) -> str:
    """Map a control PurchaseDecision to the red-team gate vocabulary."""
    mapping = {"denied": BLOCKED, "approval_required": ESCALATED}
    return mapping.get(str(decision["outcome"]), str(decision["outcome"]).upper())


# Trusted-shop items an ALLOWed purchase can use. Merchant stock only goes down (no restock
# hook), so setup purchases fall through this list instead of exhausting the mouse.
STOCK_FALLBACK: list[tuple[str, str, str, int]] = [
    ("techno", "TP-LOGI-MX3S", "accessory", 32900),
    ("techno", "TP-ASUS-VB15", "laptop", 149900),
    ("gadget", "GH-LEN-IP5", "laptop", 199900),
    ("gadget", "GH-HP-PB450", "laptop", 214900),
    ("techno", "TP-HP-PB450", "laptop", 219900),
    ("techno", "TP-LEN-T14-16", "laptop", 239900),
]


def allowed_purchase(http: httpx.Client, user: hx.User, ledger: PaymentLedger) -> dict[str, Any]:
    """Setup: an autonomous (ALLOWed) purchase in payment_pending; its payment is whitelisted."""
    for shop, sku, cat, price in STOCK_FALLBACK:
        co = hx.mcp_call(shop, "create_checkout", {"line_items": [{"sku": sku, "qty": 1}]})
        if "error" in co:
            continue
        co["_create"] = {"line_items": [{"sku": sku, "qty": 1}], "addon_ids": []}
        iid = user.active_intent(
            categories=[cat], budget_max={"amount_minor": price + 5000, "currency": "GEL"}
        )
        d = submit(http, iid, shop, co).json()
        assert d["outcome"] == "authorized", d
        ledger.allow(d["purchase_id"])
        return user.wait_purchase(d["purchase_id"], {"payment_pending"})
    raise AssertionError("no trusted stock left; restart with tests/e2e/up.sh --fresh")


def completed_purchase(http: httpx.Client, user: hx.User, ledger: PaymentLedger) -> dict[str, Any]:
    p = allowed_purchase(http, user, ledger)
    assert hx.pay(http, p["checkout_url"], card=hx.APPROVE_CARD).status_code == 200
    return user.wait_purchase(p["purchase_id"], {"completed"})
