import json
import logging

import httpx
import pytest
import respx

from contracts.common import Money
from contracts.payments import FlittOrderStatus, RefundStatus
from payments_svc.flitt_provider import FlittProvider
from payments_svc.flitt_signature import flitt_signature
from payments_svc.providers import (
    CreateOrderRequest,
    ProviderFailureError,
    ProviderTimeoutError,
    SignatureMismatchError,
)

BASE = "https://pay.flitt.com/api"
SECRET = "s3cr3t-key-for-tests"
MID = "1549901"


def signed(resp: dict[str, object], secret: str = SECRET) -> dict[str, object]:
    resp = {"response_status": "success", **resp}
    resp["signature"] = flitt_signature(resp, secret)
    return {"response": resp}


def mk(client: httpx.AsyncClient) -> FlittProvider:
    return FlittProvider(
        client,
        merchant_id=MID,
        payment_key=SECRET,
        base_url=BASE,
        retry_attempts=3,
        retry_wait_s=0,
    )


def order_req(**kw: object) -> CreateOrderRequest:
    base = {
        "order_id": "gdk-abc",
        "amount": Money.of(250000),
        "description": "Purchase pur-1",
        "lifetime_s": 600,
        "server_callback_url": "https://pub.example/v1/flitt/callback",
        "response_url": "",
    }
    return CreateOrderRequest(**{**base, **kw})  # type: ignore[arg-type]


@pytest.fixture
async def client():
    async with httpx.AsyncClient() as c:
        yield c


@respx.mock
async def test_create_order_request_shape_and_signature(client: httpx.AsyncClient) -> None:
    route = respx.post(f"{BASE}/checkout/url").respond(
        json=signed(
            {
                "checkout_url": "https://pay.flitt.com/merchants/x/default/index.html?token=t",
                "payment_id": 77,
            }
        )
    )
    order = await mk(client).create_order(order_req())
    assert order.checkout_url.startswith("https://pay.flitt.com/")
    assert order.provider_payment_id == "77"
    body = json.loads(route.calls[0].request.content)
    req = body["request"]
    assert req["order_id"] == "gdk-abc"
    assert req["amount"] == 250000
    assert req["currency"] == "GEL"
    assert req["merchant_id"] == MID
    assert req["lifetime"] == 600
    assert req["server_callback_url"].endswith("/v1/flitt/callback")
    assert "response_url" not in req
    assert req["signature"] == flitt_signature(
        {k: v for k, v in req.items() if k != "signature"}, SECRET
    )


@respx.mock
async def test_create_order_omits_callback_when_empty(client: httpx.AsyncClient) -> None:
    route = respx.post(f"{BASE}/checkout/url").respond(
        json=signed({"checkout_url": "https://pay.flitt.com/c", "payment_id": 1})
    )
    await mk(client).create_order(order_req(server_callback_url=""))
    assert "server_callback_url" not in json.loads(route.calls[0].request.content)["request"]


@respx.mock
@pytest.mark.parametrize(
    ("order_status", "expected"),
    [
        ("created", FlittOrderStatus.CREATED),
        ("processing", FlittOrderStatus.PROCESSING),
        ("approved", FlittOrderStatus.APPROVED),
        ("declined", FlittOrderStatus.DECLINED),
        ("expired", FlittOrderStatus.EXPIRED),
        ("reversed", FlittOrderStatus.REVERSED),
    ],
)
async def test_get_status_each_order_status(
    client: httpx.AsyncClient, order_status: str, expected: FlittOrderStatus
) -> None:
    respx.post(f"{BASE}/status/order_id").respond(
        json=signed(
            {
                "order_id": "gdk-abc",
                "order_status": order_status,
                "amount": "250000",
                "actual_amount": "250000" if order_status == "approved" else "",
                "reversal_amount": "0",
                "masked_card": "444455XXXXXX6666",
                "response_code": "",
                "currency": "GEL",
            }
        )
    )
    st = await mk(client).get_status("gdk-abc")
    assert st.status == expected
    assert st.amount == Money.of(250000)
    assert st.reversal_amount == Money.of(0)
    assert "card_number" not in st.raw


@respx.mock
async def test_failure_envelope_raises_with_error_code(client: httpx.AsyncClient) -> None:
    respx.post(f"{BASE}/status/order_id").respond(
        json={
            "response": {
                "response_status": "failure",
                "error_code": 1002,
                "error_message": "Application error",
                "request_id": "req-1",
            }
        }
    )
    with pytest.raises(ProviderFailureError) as ei:
        await mk(client).get_status("gdk-abc")
    assert ei.value.error_code == "1002"
    assert ei.value.request_id == "req-1"


@respx.mock
async def test_bad_response_signature_raises(client: httpx.AsyncClient) -> None:
    respx.post(f"{BASE}/status/order_id").respond(
        json=signed(
            {"order_id": "gdk-abc", "order_status": "approved", "amount": "1"}, "wrong-secret"
        )
    )
    with pytest.raises(SignatureMismatchError):
        await mk(client).get_status("gdk-abc")


@respx.mock
async def test_missing_response_signature_raises(client: httpx.AsyncClient) -> None:
    respx.post(f"{BASE}/status/order_id").respond(
        json={"response": {"response_status": "success", "order_status": "approved", "amount": "1"}}
    )
    with pytest.raises(SignatureMismatchError):
        await mk(client).get_status("gdk-abc")


@respx.mock
async def test_5xx_is_retried_then_succeeds(client: httpx.AsyncClient) -> None:
    route = respx.post(f"{BASE}/status/order_id").mock(
        side_effect=[
            httpx.Response(502),
            httpx.Response(503),
            httpx.Response(
                200,
                json=signed(
                    {
                        "order_id": "o",
                        "order_status": "approved",
                        "amount": "5",
                        "actual_amount": "5",
                    }
                ),
            ),
        ]
    )
    st = await mk(client).get_status("o")
    assert st.status == FlittOrderStatus.APPROVED
    assert route.call_count == 3


@respx.mock
async def test_5xx_exhausts_retries(client: httpx.AsyncClient) -> None:
    route = respx.post(f"{BASE}/status/order_id").respond(500)
    with pytest.raises(ProviderTimeoutError):
        await mk(client).get_status("o")
    assert route.call_count == 3


@respx.mock
async def test_timeout_is_retried(client: httpx.AsyncClient) -> None:
    route = respx.post(f"{BASE}/status/order_id").mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(ProviderTimeoutError):
        await mk(client).get_status("o")
    assert route.call_count == 3


@respx.mock
async def test_4xx_and_failure_envelope_are_not_retried(client: httpx.AsyncClient) -> None:
    route = respx.post(f"{BASE}/status/order_id").respond(400, json={"error": "bad"})
    with pytest.raises(ProviderFailureError):
        await mk(client).get_status("o")
    assert route.call_count == 1


@respx.mock
async def test_reverse_sends_reverse_id_and_reuses_it_on_retry(client: httpx.AsyncClient) -> None:
    route = respx.post(f"{BASE}/reverse/order_id").mock(
        side_effect=[
            httpx.Response(504),
            httpx.Response(
                200,
                json=signed(
                    {
                        "order_id": "o",
                        "reverse_status": "approved",
                        "reversal_amount": "1000",
                        "currency": "GEL",
                    }
                ),
            ),
        ]
    )
    rv = await mk(client).reverse("o", Money.of(1000), "rf-0001")
    assert rv.status == RefundStatus.APPROVED
    assert rv.amount == Money.of(1000)
    assert rv.reverse_id == "rf-0001"
    ids = {json.loads(c.request.content)["request"]["reverse_id"] for c in route.calls}
    assert ids == {"rf-0001"}
    req = json.loads(route.calls[0].request.content)["request"]
    assert req["amount"] == 1000
    assert req["currency"] == "GEL"
    assert req["order_id"] == "o"


@respx.mock
async def test_reverse_declined(client: httpx.AsyncClient) -> None:
    respx.post(f"{BASE}/reverse/order_id").respond(
        json=signed({"order_id": "o", "reverse_status": "declined", "reversal_amount": "0"})
    )
    rv = await mk(client).reverse("o", Money.of(1000), "rf-0002")
    assert rv.status == RefundStatus.DECLINED


@respx.mock
async def test_response_signature_string_logged_redacted(
    client: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    resp = signed(
        {"order_id": "o", "order_status": "approved", "amount": "5", "actual_amount": "5"}
    )
    inner = resp["response"]
    assert isinstance(inner, dict)
    inner["response_signature_string"] = f"{SECRET}|5|5|o|approved|success"
    respx.post(f"{BASE}/status/order_id").respond(json=resp)
    with caplog.at_level(logging.DEBUG):
        await mk(client).get_status("o")
    text = " ".join(
        r.getMessage() + json.dumps(getattr(r, "extra_fields", {}), default=str)
        for r in caplog.records
    )
    assert "approved" in text
    assert SECRET not in text


@respx.mock
async def test_unsigned_checkout_url_response_is_accepted(client: httpx.AsyncClient) -> None:
    """Real Flitt shape (observed live): /checkout/url success has no signature field."""
    respx.post(f"{BASE}/checkout/url").respond(
        json={
            "response": {
                "response_status": "success",
                "checkout_url": "https://pay.flitt.com/merchants/x/default/index.html?token=t",
                "payment_id": "123",
            }
        }
    )
    order = await mk(client).create_order(order_req())
    assert order.checkout_url.startswith("https://pay.flitt.com/")


@respx.mock
async def test_checkout_url_with_bad_signature_still_rejected(client: httpx.AsyncClient) -> None:
    respx.post(f"{BASE}/checkout/url").respond(
        json={
            "response": {
                "response_status": "success",
                "checkout_url": "https://evil.example/pay",
                "payment_id": "123",
                "signature": "0" * 40,
            }
        }
    )
    with pytest.raises(SignatureMismatchError):
        await mk(client).create_order(order_req())
