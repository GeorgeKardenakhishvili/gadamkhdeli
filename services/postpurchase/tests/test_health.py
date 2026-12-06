import pytest
from fastapi.testclient import TestClient

from postpurchase_svc.main import create_app


def test_health_ok() -> None:
    client = TestClient(create_app())
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


@pytest.mark.parametrize(
    "tokens",
    [
        {"service_token": "dev-internal-token", "service_token_postpurchase": "real-pp-id"},
        {
            "service_token": "real-mesh-token",
            "service_token_postpurchase": "dev-postpurchase-token",
        },
    ],
)
def test_flitt_mode_refuses_dev_tokens(tokens: dict[str, str]) -> None:
    from postpurchase_svc.settings import Settings

    s = Settings(_env_file=None, payment_provider="flitt", data_dir=":memory:", **tokens)  # type: ignore[call-arg]
    with pytest.raises(RuntimeError, match="PAYMENT_PROVIDER=flitt"):
        create_app(s)
