from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from postpurchase_svc.main import create_app
from postpurchase_svc.platform import NotFoundError, install_platform, require_service_token


def _app() -> FastAPI:
    app = FastAPI()
    install_platform(app, "test")

    @app.get("/missing")
    def missing() -> None:
        raise NotFoundError("thing 42 not found")

    @app.get("/internal/ping", dependencies=[Depends(require_service_token("s3cr3t-token"))])
    def ping() -> dict[str, bool]:
        return {"pong": True}

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("kaput")

    return app


def test_trace_id_is_propagated() -> None:
    resp = TestClient(create_app()).get("/health", headers={"x-trace-id": "trace-abc"})
    assert resp.headers["x-trace-id"] == "trace-abc"


def test_trace_id_generated_when_absent() -> None:
    resp = TestClient(create_app()).get("/ready")
    assert resp.status_code == 200
    assert len(resp.headers["x-trace-id"]) == 32


def test_domain_error_is_problem_json() -> None:
    resp = TestClient(_app()).get("/missing", headers={"x-trace-id": "t1"})
    assert resp.status_code == 404
    assert resp.headers["content-type"].startswith("application/problem+json")
    body = resp.json()
    assert body["title"] == "Not found"
    assert body["detail"] == "thing 42 not found"
    assert body["trace_id"] == "t1"
    assert body["instance"] == "/missing"


def test_service_token_required() -> None:
    client = TestClient(_app())
    assert client.get("/internal/ping").status_code == 401
    assert client.get("/internal/ping", headers={"x-service-token": "wrong"}).status_code == 401
    ok = client.get("/internal/ping", headers={"x-service-token": "s3cr3t-token"})
    assert ok.json() == {"pong": True}


def test_unhandled_error_is_masked() -> None:
    resp = TestClient(_app(), raise_server_exceptions=False).get("/boom")
    assert resp.status_code == 500
    assert "kaput" not in resp.text
