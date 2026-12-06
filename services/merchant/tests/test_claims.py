"""Damage claims forwarded by postpurchase: stored for the shop's staff, no automated judgement."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from fastapi.testclient import TestClient

LAP = {"sku": "TP-LEN-T14-16", "qty": 1}
PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c63"
    "60000002000001e221bc330000000049454e44ae426082"
)


async def _order(env: Any, c: Any, call: Any, jwks: Any) -> str:
    env.mock_jwks(jwks)
    s = await call(c, "create_checkout", line_items=[LAP])
    d = await call(
        c,
        "complete_checkout",
        id=s["id"],
        payment=env.receipt(s),
        meta={"idempotency-key": s["id"]},
    )
    return d["order_id"]


def _evidence(order_id: str, photo: bytes = PNG, **over: Any) -> dict[str, Any]:
    ev = {
        "claim_id": "clm-1",
        "order_id": order_id,
        "kind": "damaged",
        "sku": LAP["sku"],
        "qty": 1,
        "paid_unit_price": {"amount_minor": 239900, "currency": "GEL"},
        "delivery_status": "delivered",
        "delivery_events": [],
        "note_ka": "ეკრანი გატეხილია",
        "note_flagged": False,
        "photo_media_type": "image/png",
        "photo_sha256": hashlib.sha256(photo).hexdigest(),
        "photo_b64": base64.b64encode(photo).decode(),
        "filed_at": "2026-12-05T10:00:00Z",
    }
    return {**ev, **over}


async def test_claim_is_stored_with_photo_and_listed_for_staff(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    async with connect(env) as c:
        oid = await _order(env, c, call, jwks)
        r = await call(c, "submit_claim", evidence=_evidence(oid))
        assert r["status"] == "received"
        assert r["store_claim_id"].startswith("sc-")
        again = await call(c, "submit_claim", evidence=_evidence(oid))
        assert again["store_claim_id"] == r["store_claim_id"]  # idempotent per claim_id
    client = _console(env)
    inbox = client.get("/admin/mock/claims").json()
    assert len(inbox) == 1
    assert inbox[0]["order_id"] == oid
    assert "photo_b64" not in inbox[0]
    photo = client.get(f"/admin/mock/claims/{r['store_claim_id']}/photo")
    assert photo.status_code == 200
    assert photo.content == PNG
    assert photo.headers["content-type"] == "image/png"
    assert photo.headers["x-content-type-options"] == "nosniff"


async def test_claim_rejects_unknown_order_and_tampered_photo(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    async with connect(env) as c:
        oid = await _order(env, c, call, jwks)
        r = await call(c, "submit_claim", evidence=_evidence("ord-nope"))
        assert r["error"]["code"] == "order_not_found"
        bad = _evidence(oid, photo_sha256="0" * 64)
        assert (await call(c, "submit_claim", evidence=bad))["error"]["code"] == "invalid_request"
        junk = _evidence(oid, photo_b64="not base64!!")
        assert (await call(c, "submit_claim", evidence=junk))["error"]["code"] == "invalid_request"
        html = b"<html><script>alert(1)</script>"
        disguised = _evidence(oid, photo=html, claim_id="clm-2")
        assert (await call(c, "submit_claim", evidence=disguised))["error"][
            "code"
        ] == "invalid_request"
        as_html = _evidence(oid, claim_id="clm-3", photo_media_type="text/html")
        assert (await call(c, "submit_claim", evidence=as_html))["error"][
            "code"
        ] == "invalid_request"


async def test_claim_evidence_must_match_the_order(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    async with connect(env) as c:
        oid = await _order(env, c, call, jwks)
        overrides: list[dict[str, Any]] = [
            {"sku": "TP-MBA-M3"},
            {"qty": 5},
            {"paid_unit_price": {"amount_minor": 1, "currency": "GEL"}},
        ]
        for over in overrides:
            r = await call(c, "submit_claim", evidence=_evidence(oid, **over))
            assert r["error"]["code"] == "invalid_request", over


def test_claim_inbox_needs_store_console_token(env: Any) -> None:
    assert TestClient(env.app).get("/admin/mock/claims").status_code == 401


# ------------------------------------------------------------ D11 store console


def _packet(order_id: str, claim_id: str = "clm-1", photo: bytes = PNG) -> dict[str, Any]:
    from contracts.common import example_of
    from contracts.postpurchase import DisputePacket

    p: dict[str, Any] = dict(example_of(DisputePacket))
    product: dict[str, Any] = dict(p["product"])  # type: ignore[arg-type]
    return {
        **p,
        "claim_id": claim_id,
        "order_id": order_id,
        "shop_id": "techno",
        "product": {**product, "sku": LAP["sku"]},
        "photo_sha256": hashlib.sha256(photo).hexdigest(),
    }


async def _filed(env: Any, connect: Any, call: Any, jwks: Any) -> tuple[str, str]:
    async with connect(env) as c:
        oid = await _order(env, c, call, jwks)
        r = await call(c, "submit_claim", evidence=_evidence(oid, packet=_packet(oid)))
        assert r["status"] == "received", r
    return oid, r["store_claim_id"]


def _console(env: Any) -> TestClient:
    return TestClient(env.app, headers={"x-store-console-token": env.settings.store_console_token})


async def test_console_lists_claim_with_packet_and_status(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    _oid, sc = await _filed(env, connect, call, jwks)
    [c] = _console(env).get("/admin/mock/claims").json()
    assert c["store_claim_id"] == sc
    assert c["status"] == "received"
    assert c["packet"]["claim_id"] == "clm-1"
    assert c["packet"]["assessment"]["status"] == "ok"
    assert c["photo_url"] == f"/admin/mock/claims/{sc}/photo"
    assert "photo_b64" not in c
    one = _console(env).get(f"/admin/mock/claims/{sc}").json()
    assert one["store_claim_id"] == sc
    assert _console(env).get("/admin/mock/claims/sc-nope").status_code == 404


async def test_store_accepts_claim_and_mcp_returns_signed_decision(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    from contracts.postpurchase import StoreClaimStatus, verify_store_decision

    oid, sc = await _filed(env, connect, call, jwks)
    async with connect(env) as c:
        before = await call(c, "get_claim", claim_id="clm-1")
        assert before["status"] == "received"
        assert before["decision"] is None
    r = _console(env).post(f"/admin/mock/claims/{sc}/accept", json={})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "accepted"
    again = _console(env).post(f"/admin/mock/claims/{sc}/accept", json={})
    assert again.status_code == 200  # idempotent
    assert (
        _console(env)
        .post(f"/admin/mock/claims/{sc}/dispute", json={"reason_ka": "სხვა ნივთია"})
        .status_code
        == 409
    )
    async with connect(env) as c:
        st = StoreClaimStatus.model_validate(await call(c, "get_claim", claim_id="clm-1"))
    assert st.status.value == "accepted"
    assert st.decision is not None
    assert st.decision.contents.claim_id == "clm-1"
    assert st.decision.contents.order_id == oid
    assert st.decision.contents.merchant_id == "techno"
    assert st.decision.key_id == env.svc.keypair.key_id
    assert verify_store_decision(st.decision, env.svc.keypair.public_key)
    # The shop signs the exact amount it accepts: the paid line total.
    assert st.decision.contents.claimed_amount.amount_minor == 239_900  # min(packet, line)


async def test_store_disputes_claim_with_reason(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    _, sc = await _filed(env, connect, call, jwks)
    console = _console(env)
    assert console.post(f"/admin/mock/claims/{sc}/dispute", json={}).status_code == 422
    r = console.post(f"/admin/mock/claims/{sc}/dispute", json={"reason_ka": "ფოტოზე სხვა ნივთია"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "disputed"
    assert r.json()["reason_ka"] == "ფოტოზე სხვა ნივთია"
    assert console.post(f"/admin/mock/claims/{sc}/accept", json={}).status_code == 409
    async with connect(env) as c:
        st = await call(c, "get_claim", claim_id="clm-1")
    assert st["status"] == "disputed"
    assert st["decision"]["contents"]["decision"] == "disputed"
    assert st["reason_ka"] == "ფოტოზე სხვა ნივთია"


async def test_packet_must_match_the_evidence(env: Any, connect: Any, call: Any, jwks: Any) -> None:
    async with connect(env) as c:
        oid = await _order(env, c, call, jwks)
        bad = _evidence(oid, packet=_packet(oid, claim_id="clm-other"))
        assert (await call(c, "submit_claim", evidence=bad))["error"]["code"] == "invalid_request"
        bad2 = _evidence(oid, packet=_packet(oid, photo=b"other"))
        assert (await call(c, "submit_claim", evidence=bad2))["error"]["code"] == "invalid_request"
        unknown = await call(c, "get_claim", claim_id="clm-none")
        assert unknown["error"]["code"] == "claim_not_found"


def test_console_decisions_need_token_and_demo_mode(make_env: Any) -> None:
    env = make_env("techno")
    assert TestClient(env.app).post("/admin/mock/claims/sc-1/accept", json={}).status_code == 401
    off = make_env("techno", demo_mode=False)
    hdr = {"x-store-console-token": off.settings.store_console_token}
    r = TestClient(off.app, headers=hdr).post("/admin/mock/claims/sc-1/accept", json={})
    assert r.status_code == 404


async def test_mesh_service_token_cannot_use_the_store_console(
    env: Any, connect: Any, call: Any, jwks: Any
) -> None:
    """Agent, postpurchase and every other mesh service hold x-service-token; only the shop and
    the web server hold STORE_CONSOLE_TOKEN (reviewer must-fix 3)."""
    _, sc = await _filed(env, connect, call, jwks)
    mesh = TestClient(env.app, headers={"x-service-token": env.settings.service_token})
    assert mesh.post(f"/admin/mock/claims/{sc}/accept", json={}).status_code == 401
    r = mesh.post(f"/admin/mock/claims/{sc}/dispute", json={"reason_ka": "სხვა ნივთია"})
    assert r.status_code == 401
    assert mesh.get("/admin/mock/claims").status_code == 401
    assert mesh.get(f"/admin/mock/claims/{sc}").status_code == 401
    assert mesh.get(f"/admin/mock/claims/{sc}/photo").status_code == 401
    # Mesh token in the console header is refused too.
    wrong = TestClient(env.app, headers={"x-store-console-token": env.settings.service_token})
    assert wrong.post(f"/admin/mock/claims/{sc}/accept", json={}).status_code == 401
    assert _console(env).get(f"/admin/mock/claims/{sc}").json()["status"] == "received"
    # ...while the courier/catalogue hooks still take the mesh token.
    assert mesh.get("/admin/mock/products").status_code == 200


def test_store_console_token_must_differ_from_mesh_token(make_env: Any) -> None:
    import pytest

    with pytest.raises(RuntimeError, match="STORE_CONSOLE_TOKEN"):
        make_env("techno", store_console_token="dev-internal-token")
