"""MER2: UCP checkout state machine, merchant-signed CartMandate, receipt verification, idempotency."""

from __future__ import annotations

from typing import Any

import httpx
import respx

from contracts.ap2 import CartMandate, verify_cart
from contracts.crypto import generate_keypair

LAP = {"sku": "TP-LEN-T14-16", "qty": 1}


async def _create(call: Any, c: Any, **kw: Any) -> dict[str, Any]:
    r = await call(c, "create_checkout", line_items=kw.pop("line_items", [LAP]), **kw)
    assert "error" not in r, r
    return r


def _cart_ok(env: Any, session: dict[str, Any]) -> bool:
    return verify_cart(
        CartMandate.model_validate(session["cart_mandate"]), env.svc.keypair.public_key
    )


async def test_create_is_incomplete_with_signed_cart(env: Any, connect: Any, call: Any) -> None:
    async with connect(env) as c:
        s = await _create(call, c)
    assert s["status"] == "incomplete" and s["merchant_id"] == "techno"
    assert s["totals"]["total"]["amount_minor"] == 239900  # delivery 0 in Tbilisi at techno
    cm = s["cart_mandate"]
    assert cm["key_id"] == env.svc.keypair.key_id
    assert cm["contents"]["payment_request"]["total"]["amount_minor"] == 239900
    assert cm["contents"]["checkout_id"] == s["id"]
    assert _cart_ok(env, s)


async def test_cart_signature_detects_tampering(env: Any, connect: Any, call: Any) -> None:
    async with connect(env) as c:
        s = await _create(call, c)
    cm = s["cart_mandate"]
    cm["contents"]["line_items"][0]["unit_price"]["amount_minor"] = 1
    assert not _cart_ok(env, s)


async def test_update_issues_new_signed_cart(env: Any, connect: Any, call: Any) -> None:
    async with connect(env) as c:
        s = await _create(call, c)
        u = await call(
            c,
            "update_checkout",
            id=s["id"],
            addon_ids=["EXT-WARRANTY"],
            line_items=[{"sku": LAP["sku"], "qty": 2}],
        )
    assert u["cart_mandate"]["contents"]["id"] != s["cart_mandate"]["contents"]["id"]
    assert u["totals"]["total"]["amount_minor"] == 2 * 239900 + 2 * 12000
    assert _cart_ok(env, u)
    assert u["expires_at"] == s["expires_at"]


async def test_invalid_transitions_return_error_envelope(env: Any, connect: Any, call: Any) -> None:
    async with connect(env) as c:
        s = await _create(call, c)
        assert (await call(c, "cancel_checkout", id=s["id"]))["status"] == "canceled"
        assert (await call(c, "cancel_checkout", id=s["id"]))["status"] == "canceled"  # idempotent
        e = await call(c, "update_checkout", id=s["id"], addon_ids=[])
        assert e["error"]["code"] == "invalid_transition"
        e = await call(c, "get_checkout", id="co-missing")
        assert e["error"]["code"] == "checkout_not_found"
        e = await call(c, "create_checkout", line_items=[{"sku": "nope", "qty": 1}])
        assert e["error"]["code"] == "product_not_found"
        e = await call(c, "create_checkout", line_items=[{"sku": LAP["sku"], "qty": 0}])
        assert e["error"]["code"] == "invalid_request"
        e = await call(c, "create_checkout", line_items=[LAP], addon_ids=["NOPE"])
        assert e["error"]["code"] == "unknown_addon"


async def test_cart_expiry_cancels(env: Any, connect: Any, call: Any, jwks: Any) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c)
        env.clock.advance(seconds=env.settings.cart_ttl_s + 1)
        assert (await call(c, "get_checkout", id=s["id"]))["status"] == "canceled"
        e = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(s),
            meta={"idempotency-key": "k1"},
        )
        assert e["error"]["code"] == "paid_unfulfillable"
        assert e["error"]["reason"] == "expired"
        assert e["error"]["receipt_id"] == "rc-1"
        s2 = await _create(call, c)
        env.clock.advance(seconds=env.settings.cart_ttl_s + 1)
        e = await call(c, "update_checkout", id=s2["id"], addon_ids=[])
        assert e["error"]["code"] == "invalid_transition"


async def test_complete_creates_order_and_caches_jwks(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    route = env.mock_jwks(jwks)
    async with connect(env) as c:
        s1 = await _create(call, c)
        s2 = await _create(call, c)
        d1 = await call(
            c,
            "complete_checkout",
            id=s1["id"],
            payment=env.receipt(s1),
            meta={"idempotency-key": "k1"},
        )
        d2 = await call(
            c,
            "complete_checkout",
            id=s2["id"],
            payment=env.receipt(s2),
            meta={"idempotency-key": "k2"},
        )
        assert d1["status"] == "completed" and d1["order_id"]
        assert d2["order_id"] != d1["order_id"]
        order = await call(c, "get_order", order_id=d1["order_id"])
    assert order["paid"]["amount_minor"] == 239900
    assert order["fulfillment"]["status"] == "processing"
    assert route.call_count == 1  # JWKS cached


async def test_invalid_receipt_signature_cancels(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c)
        forged = env.receipt(s, key=generate_keypair())  # unknown kid and wrong key
        e = await call(
            c, "complete_checkout", id=s["id"], payment=forged, meta={"idempotency-key": "k"}
        )
        assert e["error"]["code"] == "invalid_receipt"
        assert (await call(c, "get_checkout", id=s["id"]))["status"] == "incomplete"


async def test_receipt_signed_with_right_kid_wrong_key_rejected(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    env.mock_jwks(jwks)
    other = generate_keypair()
    forged_key = other.model_copy(update={"key_id": env.control_key.key_id})
    async with connect(env) as c:
        s = await _create(call, c)
        e = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(s, key=forged_key),
            meta={"idempotency-key": "k"},
        )
    assert e["error"]["code"] == "invalid_receipt"


async def test_receipt_amount_mismatch_rejected(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c)
        e = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(s, amount=100),
            meta={"idempotency-key": "k"},
        )
    assert e["error"]["code"] == "invalid_receipt"


async def test_missing_idempotency_key(env: Any, connect: Any, call: Any, jwks: Any) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c)
        e = await call(c, "complete_checkout", id=s["id"], payment=env.receipt(s))
    assert e["error"]["code"] == "missing_idempotency_key"


async def test_complete_idempotent_per_key(env: Any, connect: Any, call: Any, jwks: Any) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c)
        rc = env.receipt(s)
        a = await call(
            c, "complete_checkout", id=s["id"], payment=rc, meta={"idempotency-key": "same"}
        )
        b = await call(
            c, "complete_checkout", id=s["id"], payment=rc, meta={"idempotency-key": "same"}
        )
        assert a == b and a["status"] == "completed"
        assert env.svc._sold(LAP["sku"]) == 1  # stock reserved once
        other = await _create(call, c)
        e = await call(
            c,
            "complete_checkout",
            id=other["id"],
            payment=env.receipt(other),
            meta={"idempotency-key": "same"},
        )
        assert e["error"]["code"] == "idempotency_conflict"
        e = await call(
            c, "complete_checkout", id=s["id"], payment=rc, meta={"idempotency-key": "different"}
        )
        assert e["error"]["code"] == "invalid_transition"  # already completed


async def test_idempotent_error_is_replayed(env: Any, connect: Any, call: Any, jwks: Any) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c)
        bad = env.receipt(s, amount=1)
        a = await call(
            c, "complete_checkout", id=s["id"], payment=bad, meta={"idempotency-key": "z"}
        )
        b = await call(
            c, "complete_checkout", id=s["id"], payment=bad, meta={"idempotency-key": "z"}
        )
    assert a == b and a["error"]["code"] == "invalid_receipt"


async def test_control_unavailable_is_retryable(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    jwks.get(f"{env.settings.control_url}/.well-known/jwks.json").mock(
        side_effect=httpx.ConnectError("down")
    )
    async with connect(env) as c:
        s = await _create(call, c)
        e = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(s),
            meta={"idempotency-key": "r"},
        )
        assert e["error"]["code"] == "control_unavailable"
        assert (await call(c, "get_checkout", id=s["id"]))["status"] == "incomplete"
        jwks.clear()
        env.mock_jwks(jwks)
        ok = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(s),
            meta={"idempotency-key": "r"},
        )
    assert ok["status"] == "completed"


async def test_out_of_stock_hook_cancels_on_complete(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c)
        env.svc.set_out_of_stock(LAP["sku"], True)
        e = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(s),
            meta={"idempotency-key": "o"},
        )
        assert e["error"]["code"] == "paid_unfulfillable"
        assert e["error"]["reason"] == "out_of_stock"
        assert e["error"]["receipt_id"] == "rc-1"
        assert (await call(c, "get_checkout", id=s["id"]))["status"] == "canceled"
        assert (await call(c, "get_product", sku=LAP["sku"]))["in_stock"] is False
        e = await call(c, "create_checkout", line_items=[LAP])
        assert e["error"]["code"] == "out_of_stock"


async def test_installment_plan_mandatory_addon_resolves(
    make_env: Any, connect: Any, call: Any
) -> None:
    g = make_env("gadget")
    async with connect(g) as c:
        s = await _create(
            call,
            c,
            line_items=[{"sku": "GH-LEN-T14-16", "qty": 1}],
            installment_plan_id="gadget-0-12-fee",
        )
    ins = [li for li in s["line_items"] if li["kind"] == "insurance"]
    assert ins
    assert ins[0]["addon_id"] == "INS-12"
    assert s["installment_plan"]["monthly_fee_minor"] == 2590
    assert s["totals"]["total"]["amount_minor"] == 229900 + 900  # cash part only, no financing
    assert verify_cart(CartMandate.model_validate(s["cart_mandate"]), g.svc.keypair.public_key)
    assert s["cart_mandate"]["contents"]["installment_plan"]["plan_id"] == "gadget-0-12-fee"
    async with connect(g) as c:
        e = await call(c, "create_checkout", line_items=[LAP], installment_plan_id="nope")
    assert e["error"]["code"] == "unknown_plan"


@respx.mock
async def test_unreachable_control_does_not_break_non_payment_tools(
    env: Any, connect: Any, call: Any
) -> None:
    async with connect(env) as c:
        assert (await call(c, "search_catalog", query="Dell"))["items"]


async def test_receipt_for_checkout_a_rejected_on_checkout_b(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        a = await _create(call, c)
        b = await _create(call, c)  # same total
        assert a["totals"] == b["totals"]
        e = await call(
            c,
            "complete_checkout",
            id=b["id"],
            payment=env.receipt(a),
            meta={"idempotency-key": "x"},
        )
        assert e["error"]["code"] == "invalid_receipt"
        assert (await call(c, "get_checkout", id=b["id"]))["status"] == "incomplete"


async def test_receipt_before_update_rejected_after_update(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c, addon_ids=[])
        old = env.receipt(s)
        # Same total, different cart: a new cart mandate id is issued on every update.
        u = await call(c, "update_checkout", id=s["id"], addon_ids=[])
        assert u["totals"] == s["totals"]
        assert u["cart_mandate"]["contents"]["id"] != s["cart_mandate"]["contents"]["id"]
        e = await call(
            c, "complete_checkout", id=s["id"], payment=old, meta={"idempotency-key": "u1"}
        )
        assert e["error"]["code"] == "invalid_receipt"
        ok = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(u),
            meta={"idempotency-key": "u2"},
        )
    assert ok["status"] == "completed"


async def test_unexpected_error_resets_checkout_to_incomplete(
    env: Any, connect: Any, call: Any, jwks: Any, monkeypatch: Any
) -> None:
    env.mock_jwks(jwks)

    def boom(*_a: Any) -> None:
        raise RuntimeError("db down")

    async with connect(env) as c:
        s = await _create(call, c)
        monkeypatch.setattr(env.svc, "_create_order", boom)
        e = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(s),
            meta={"idempotency-key": "b"},
        )
        assert e["error"]["code"] == "internal_error"
        assert (await call(c, "get_checkout", id=s["id"]))["status"] == "incomplete"
        assert env.svc._sold(LAP["sku"]) == 0


async def test_malformed_jwks_is_control_unavailable(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    jwks.get(f"{env.settings.control_url}/.well-known/jwks.json").mock(
        return_value=httpx.Response(200, json={"keys": [{"kid": "k"}, 5]})
    )
    async with connect(env) as c:
        s = await _create(call, c)
        e = await call(
            c,
            "complete_checkout",
            id=s["id"],
            payment=env.receipt(s),
            meta={"idempotency-key": "m"},
        )
    assert e["error"]["code"] == "control_unavailable"


async def test_jwks_unknown_kid_refetch_rate_limited(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    route = env.mock_jwks(jwks)
    async with connect(env) as c:
        s = await _create(call, c)
        for i in range(3):
            forged = env.receipt(s, key=generate_keypair())
            e = await call(
                c,
                "complete_checkout",
                id=s["id"],
                payment=forged,
                meta={"idempotency-key": f"f{i}"},
            )
            assert e["error"]["code"] == "invalid_receipt"
    assert route.call_count == 1


async def test_create_checkout_idempotency_key(env: Any, connect: Any, call: Any) -> None:
    async with connect(env) as c:
        a = await call(c, "create_checkout", line_items=[LAP], meta={"idempotency-key": "ck"})
        b = await call(c, "create_checkout", line_items=[LAP], meta={"idempotency-key": "ck"})
        assert a["id"] == b["id"]
        e = await call(
            c,
            "create_checkout",
            line_items=[{"sku": LAP["sku"], "qty": 2}],
            meta={"idempotency-key": "ck"},
        )
        assert e["error"]["code"] == "idempotency_conflict"
        other = await call(c, "create_checkout", line_items=[LAP])
        assert other["id"] != a["id"]


def test_key_file_created_0600(tmp_path: Any) -> None:
    import stat

    from merchant_svc.keys import load_keypair

    kp = load_keypair(None, str(tmp_path), "techno")
    path = tmp_path / "merchant_techno_key.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert load_keypair(None, str(tmp_path), "techno").public_key == kp.public_key
