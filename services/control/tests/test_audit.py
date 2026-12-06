"""CTL1: append-only hash-chained audit log."""

from __future__ import annotations

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from sqlalchemy import text
from sqlmodel import Session

from contracts.audit import GENESIS_HASH, AuditEvent, AuditEventType, compute_event_hash
from contracts.crypto import public_key_from_private, sign, verify

SVC = {"x-service-token": "test-token"}  # agent identity
PAY_SVC = {"x-service-token": "test-payments-token"}
FW_SVC = {"x-service-token": "test-firewall-token"}
OPS = {"x-service-token": "test-web-token"}


def _post(world: Any, **payload: Any) -> dict[str, Any]:
    body = {"actor": "agent", "type": "tool_call", "trace_id": "t-1", "payload": payload}
    r = world.client.post("/internal/audit/events", json=body, headers=SVC)
    assert r.status_code == 201, r.text
    return r.json()


def test_append_links_hash_chain(world: Any) -> None:
    base = world.svc.audit.length()
    a = _post(world, tool="search_shops")
    b = _post(world, tool="get_product")
    assert b["seq"] == a["seq"] + 1 == base + 2
    assert b["prev_hash"] == a["hash"]
    ev = AuditEvent.model_validate(b)
    assert ev.hash == compute_event_hash(a["hash"], ev)
    first = world.client.get("/v1/audit?limit=1").json()[0]
    assert first["seq"] == 1
    assert first["prev_hash"] == GENESIS_HASH


def test_ingest_requires_service_token(world: Any) -> None:
    body = {"actor": "agent", "type": "tool_call", "payload": {}}
    assert world.client.post("/internal/audit/events", json=body).status_code == 401
    bad = {"x-service-token": "nope"}
    assert world.client.post("/internal/audit/events", json=body, headers=bad).status_code == 401


def test_ingest_rejects_float_payload(world: Any) -> None:
    body = {"actor": "firewall", "type": "firewall_verdict", "payload": {"confidence": 0.9}}
    r = world.client.post("/internal/audit/events", json=body, headers=FW_SVC)
    assert r.status_code == 422
    assert world.client.get("/audit/verify").json()["ok"] is True


def test_verify_ok_on_clean_chain(world: Any) -> None:
    for i in range(5):
        _post(world, i=i)
    res = world.client.get("/audit/verify").json()
    assert res == {"ok": True, "length": world.svc.audit.length(), "first_bad_seq": None}


def test_tampered_payload_reports_first_bad_seq(world: Any) -> None:
    for i in range(5):
        _post(world, i=i)
    target = world.svc.audit.length() - 2
    with Session(world.svc.engine) as s:
        doc = s.execute(
            text("SELECT doc FROM audit_events WHERE seq = :s"), {"s": target}
        ).scalar_one()
        body = json.loads(doc)
        body["payload"]["i"] = 999
        s.execute(
            text("UPDATE audit_events SET doc = :d WHERE seq = :s"),
            {"d": json.dumps(body), "s": target},
        )
        s.commit()
    res = world.client.get("/audit/verify").json()
    assert res["ok"] is False
    assert res["first_bad_seq"] == target


def test_tampered_hash_column_detected(world: Any) -> None:
    _post(world, a=1)
    _post(world, a=2)
    target = world.svc.audit.length() - 1
    with Session(world.svc.engine) as s:
        s.execute(
            text("UPDATE audit_events SET hash = :h WHERE seq = :s"), {"h": "f" * 64, "s": target}
        )
        s.commit()
    res = world.svc.audit.verify()
    assert not res.ok
    assert res.first_bad_seq == target


def test_deleted_row_detected_as_gap(world: Any) -> None:
    for i in range(3):
        _post(world, i=i)
    n = world.svc.audit.length()
    with Session(world.svc.engine) as s:
        s.execute(text("DELETE FROM audit_events WHERE seq = :s"), {"s": n - 1})
        s.commit()
    res = world.svc.audit.verify()
    assert not res.ok
    assert res.first_bad_seq == n


def test_demo_tamper_endpoint_turns_verify_red(world: Any) -> None:
    _post(world, x=1)
    seq = world.svc.audit.length()
    r = world.client.post(f"/admin/mock/audit/tamper/{seq}", headers=OPS)
    assert r.status_code == 200
    res = world.client.get("/audit/verify").json()
    assert res["ok"] is False
    assert res["first_bad_seq"] == seq


def test_tamper_endpoint_absent_without_demo_mode(world_factory: Any) -> None:
    w = world_factory(demo_mode=False)
    assert w.client.post("/admin/mock/audit/tamper/1", headers=OPS).status_code == 404
    assert w.client.post("/v1/dev/sign", json={"payload": {}}, headers=OPS).status_code == 404


def test_filters_by_trace_subject_type(world: Any) -> None:
    world.client.post(
        "/internal/audit/events",
        json={
            "actor": "agent",
            "type": "tool_call",
            "trace_id": "tr-A",
            "payload": {"run_id": "r1"},
        },
        headers=SVC,
    )
    world.client.post(
        "/internal/audit/events",
        json={
            "actor": "payments",
            "type": "payment_event",
            "trace_id": "tr-B",
            "payload": {"purchase_id": "pur-9"},
        },
        headers=PAY_SVC,
    )
    by_trace = world.client.get("/v1/audit?trace_id=tr-A").json()
    assert [e["payload"]["run_id"] for e in by_trace] == ["r1"]
    by_subject = world.client.get("/v1/audit?subject=pur-9").json()
    assert len(by_subject) == 1
    assert by_subject[0]["actor"] == "payments"
    by_type = world.client.get("/v1/audit?type=payment_event").json()
    assert all(e["type"] == "payment_event" for e in by_type)
    assert len(by_type) == 1


async def test_concurrent_appends_stay_linear(world: Any) -> None:
    audit = world.svc.audit
    base = audit.length()
    await asyncio.gather(
        *(audit.append("agent", AuditEventType.TOOL_CALL, {"i": i}) for i in range(60))
    )
    events = audit.all_events()
    assert [e.seq for e in events] == list(range(1, base + 61))
    assert audit.verify().ok


def test_concurrent_http_appends_stay_linear(world: Any) -> None:
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda i: _post(world, i=i), range(40)))
    res = world.client.get("/audit/verify").json()
    assert res["ok"] is True


def test_no_update_or_delete_routes_on_audit(world: Any) -> None:
    for route in world.client.app.routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", set()) or set()
        if "audit" in path and "mock" not in path:
            assert not methods & {"PUT", "PATCH", "DELETE"}, path


async def test_audit_stream_subscribers_receive_new_events(world: Any) -> None:
    q = world.svc.audit.subscribe()
    ev = await world.svc.audit.append("control", AuditEventType.OTHER, {"x": 1})
    got = q.get_nowait()
    assert got.seq == ev.seq
    world.svc.audit.unsubscribe(q)


def test_jwks_serves_control_key(world: Any) -> None:
    jwks = world.client.get("/.well-known/jwks.json").json()
    [jwk] = jwks["keys"]
    assert jwk["kid"] == world.svc.key.key_id
    assert jwk["x"] == public_key_from_private(world.svc.key.private_key)
    assert verify(jwk["x"], {"a": 1}, sign(world.svc.key.private_key, {"a": 1}))


def test_signing_key_persisted_when_env_unset(tmp_path: Any) -> None:
    from control_svc.keys import load_signing_key

    a = load_signing_key("", str(tmp_path))
    b = load_signing_key("", str(tmp_path))
    assert a == b
    assert (tmp_path / "control_key.json").exists()


@pytest.mark.parametrize("bad", ["", "   "])
def test_user_session_header_required_for_key_registration(world: Any, bad: str) -> None:
    r = world.client.post(
        "/v1/users/keys",
        json={"user_id": "demo-user", "public_key_jwk": {"x": "abc"}},
        headers={"x-user-session": bad} if bad else {},
    )
    assert r.status_code == 401


# ------------------------------------------------- slow SSE subscribers (fan-out)


async def test_full_subscriber_queue_is_dropped_not_raised(world: Any) -> None:
    audit = world.svc.audit
    stalled = audit.subscribe(maxsize=1)
    healthy = audit.subscribe()
    first = await audit.append("control", AuditEventType.OTHER, {"n": 1})
    second = await audit.append("control", AuditEventType.OTHER, {"n": 2})  # stalled is full
    assert second.seq == first.seq + 1
    assert not audit.is_subscribed(stalled)
    assert audit.is_subscribed(healthy)
    assert [healthy.get_nowait().seq, healthy.get_nowait().seq] == [first.seq, second.seq]
    assert stalled.get_nowait().seq == first.seq  # what it had is kept; it resumes by seq
    await audit.append("control", AuditEventType.OTHER, {"n": 3})
    assert stalled.empty()  # no longer fed
    assert audit.verify().ok
    audit.unsubscribe(healthy)


async def test_fan_out_failure_never_reaches_the_appender(world: Any) -> None:
    class Broken(asyncio.Queue[Any]):
        def put_nowait(self, item: Any) -> None:
            raise RuntimeError("boom")

    audit = world.svc.audit
    broken: asyncio.Queue[Any] = Broken()
    audit._subscribers.add(broken)
    ev = await audit.append("control", AuditEventType.OTHER, {"x": 1})
    assert ev.seq == audit.length()
    assert not audit.is_subscribed(broken)


def test_http_ingest_succeeds_while_a_stream_subscriber_is_stalled(world: Any) -> None:
    stalled = world.svc.audit.subscribe(maxsize=1)
    for i in range(3):
        _post(world, i=i)  # asserts 201 each time; used to 500 after the commit
    assert not world.svc.audit.is_subscribed(stalled)
    assert world.client.get("/audit/verify").json()["ok"] is True


def test_audit_stream_requires_operator_token(world: Any) -> None:
    assert world.client.get("/v1/audit/stream", headers={"x-service-token": ""}).status_code == 401
    assert world.client.get("/v1/audit/stream", headers=SVC).status_code == 403


# ------------------------------------------------- SSE stream: replay, drop, resume


async def _collect(audit: Any, after: int, n: int, **kw: Any) -> list[int]:
    """Take ``n`` audit rows from AuditLog.stream (pings skipped), as seqs."""
    out: list[int] = []

    async def never() -> bool:
        return False

    agen = audit.stream(after, never, **kw)
    try:
        async for kind, ev in agen:
            if kind == "audit":
                out.append(ev.seq)
                if len(out) == n:
                    break
    finally:
        await agen.aclose()
    return out


async def test_stream_replays_every_page_not_just_the_first(world: Any) -> None:
    audit = world.svc.audit
    for i in range(7):
        await audit.append("control", AuditEventType.OTHER, {"i": i})
    total = audit.length()
    got = await _collect(audit, 0, total, page=3)
    assert got == list(range(1, total + 1))


async def test_dropped_subscriber_stream_closes_and_resume_has_no_gap_or_duplicate(
    world: Any,
) -> None:
    audit = world.svc.audit
    base = audit.length()

    async def never() -> bool:
        return False

    agen = audit.stream(base, never, page=1000, ping_s=0.05)
    seen: list[int] = []
    # Start the stream: it subscribes, replays nothing, and idles (first item is a ping).
    assert await agen.__anext__() == ("ping", None)
    [q] = list(audit._subscribers)
    for i in range(q.maxsize + 5):  # the client stalls while appends overflow its queue
        await audit.append("control", AuditEventType.OTHER, {"n": i})
    assert not audit.is_subscribed(q)  # dropped by the appender, appends still succeeded
    async for kind, ev in agen:  # drains what it had, then ends instead of hanging
        if kind == "audit":
            seen.append(ev.seq)
    assert len(seen) < audit.length() - base  # it really lost the tail
    # Client reconnects with Last-Event-ID = last seq it saw: no gap, no duplicate.
    resumed = await _collect(audit, seen[-1], audit.length() - seen[-1])
    combined = seen + resumed
    assert combined == list(range(base + 1, audit.length() + 1))


async def test_stream_does_not_duplicate_events_appended_during_replay(world: Any) -> None:
    audit = world.svc.audit
    for i in range(3):
        await audit.append("control", AuditEventType.OTHER, {"i": i})

    async def never() -> bool:
        return False

    agen = audit.stream(0, never, page=1)
    seqs = []
    kind, ev = await agen.__anext__()  # subscribed; replay in progress
    seqs.append(ev.seq)
    late = await audit.append("control", AuditEventType.OTHER, {"late": 1})  # in DB AND queue
    async for kind, ev in agen:
        if kind == "audit":
            seqs.append(ev.seq)
            if ev.seq == late.seq:
                break
    await agen.aclose()
    assert seqs == list(range(1, late.seq + 1))
