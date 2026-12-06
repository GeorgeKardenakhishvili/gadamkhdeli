from fastapi.testclient import TestClient

from merchant_svc.main import create_app
from merchant_svc.settings import Settings


def test_health_ok() -> None:
    client = TestClient(create_app(Settings(), in_memory=True))
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
