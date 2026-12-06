import hashlib

from payments_svc.flitt_signature import (
    flitt_signature,
    redact_signature_string,
    signature_string,
    verify_flitt_signature,
)

DOCS_PARAMS = {
    "order_id": "TestOrder2",
    "merchant_id": 1549901,
    "order_desc": "Test payment",
    "amount": 1000,
    "currency": "GEL",
    "server_callback_url": "http://myshop/callback/",
}
DOCS_STRING = "test|1000|GEL|1549901|Test payment|TestOrder2|http://myshop/callback/"
DOCS_SHA1 = "cd0edb710cbbdb6c2a4d965cdb91fdfabc343215"


def test_docs_example_string_and_hash() -> None:
    assert signature_string(DOCS_PARAMS, "test") == DOCS_STRING
    assert hashlib.sha1(DOCS_STRING.encode()).hexdigest()  # noqa: S324 == DOCS_SHA1
    assert flitt_signature(DOCS_PARAMS, "test") == DOCS_SHA1


def test_param_order_does_not_matter() -> None:
    shuffled = dict(reversed(list(DOCS_PARAMS.items())))
    assert flitt_signature(shuffled, "test") == DOCS_SHA1


def test_empty_and_null_values_are_skipped() -> None:
    params = {**DOCS_PARAMS, "lang": "", "merchant_data": None, "x": []}
    assert flitt_signature(params, "test") == DOCS_SHA1


def test_zero_is_kept() -> None:
    assert signature_string({"a": 0, "b": "x"}, "k") == "k|0|x"
    assert signature_string({"a": "0", "b": "x"}, "k") == "k|0|x"


def test_signature_fields_are_excluded() -> None:
    params = {**DOCS_PARAMS, "signature": "zzz", "response_signature_string": "qqq"}
    assert flitt_signature(params, "test") == DOCS_SHA1


def test_nested_values_are_sent_as_strings() -> None:
    s = signature_string({"merchant_data": {"a": 1}}, "k")
    assert s == 'k|{"a":1}'


def test_sorted_by_name_not_value() -> None:
    assert signature_string({"b": "1", "a": "2"}, "k") == "k|2|1"


def test_verify_roundtrip_and_tamper() -> None:
    signed = {**DOCS_PARAMS, "signature": DOCS_SHA1}
    assert verify_flitt_signature(signed, "test")
    assert not verify_flitt_signature({**signed, "amount": 1001}, "test")
    assert not verify_flitt_signature(signed, "other-secret")
    assert not verify_flitt_signature(DOCS_PARAMS, "test")  # no signature


def test_verify_response_with_response_signature_string() -> None:
    resp = {
        "response_status": "success",
        "order_status": "approved",
        "response_signature_string": "ignored",
    }
    resp["signature"] = flitt_signature(resp, "test")
    assert verify_flitt_signature(resp, "test")


def test_redact_signature_string_hides_secret() -> None:
    assert redact_signature_string(DOCS_STRING, "test") == (
        "***|1000|GEL|1549901|Test payment|TestOrder2|http://myshop/callback/"
    )
    assert "supersecretkey" not in redact_signature_string(
        "supersecretkey|1|x|supersecretkey", "supersecretkey"
    )
