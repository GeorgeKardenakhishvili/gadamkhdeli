from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from contracts.common import Money
from contracts.crypto import (
    b64u_decode,
    b64u_encode,
    canonical_json,
    generate_keypair,
    public_jwk,
    public_key_from_jwk,
    sha256_hex,
    sign,
    verify,
)


def test_canonical_json_golden_bytes() -> None:
    assert canonical_json({"b": 1, "a": "ა", "c": [True, None]}) == (
        b'{"a":"\xe1\x83\x90","b":1,"c":[true,null]}'
    )


def test_canonical_json_rejects_floats() -> None:
    with pytest.raises(TypeError):
        canonical_json({"x": 1.5})


def test_canonical_json_models_and_datetimes_are_utc_z() -> None:
    out = canonical_json(
        {"at": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC), "m": Money(amount_minor=5)}
    )
    assert out == b'{"at":"2026-01-02T03:04:05Z","m":{"amount_minor":5,"currency":"GEL"}}'


def test_canonical_json_rejects_naive_datetime() -> None:
    with pytest.raises(ValueError, match="naive"):
        canonical_json({"at": datetime(2026, 1, 1)})


def test_sha256_known_vector() -> None:
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256_hex({"a": 1}) == sha256_hex(b'{"a":1}')


def test_sign_verify_roundtrip_and_tamper() -> None:
    kp = generate_keypair()
    payload = {"amount": 100, "nonce": "n1"}
    sig = sign(kp.private_key, payload)
    assert verify(kp.public_key, payload, sig)
    assert not verify(kp.public_key, {"amount": 101, "nonce": "n1"}, sig)
    raw = bytearray(b64u_decode(sig))
    raw[0] ^= 0x01  # flip one bit: always a different signature
    assert not verify(kp.public_key, payload, b64u_encode(bytes(raw)))
    assert not verify(kp.public_key, payload, "not base64 !!")


def test_wrong_key_fails() -> None:
    a, b = generate_keypair(), generate_keypair()
    assert not verify(b.public_key, {"x": 1}, sign(a.private_key, {"x": 1}))


def test_key_order_does_not_matter() -> None:
    kp = generate_keypair()
    assert verify(kp.public_key, {"b": 2, "a": 1}, sign(kp.private_key, {"a": 1, "b": 2}))


def test_jwk_roundtrip() -> None:
    kp = generate_keypair()
    jwk = public_jwk(kp.public_key, kid=kp.key_id)
    assert (jwk.kty, jwk.crv, jwk.kid) == ("OKP", "Ed25519", kp.key_id)
    assert public_key_from_jwk(jwk) == kp.public_key


def test_money_rejects_float_negative_currency() -> None:
    for bad in (
        {"amount_minor": 1.5},
        {"amount_minor": -1},
        {"amount_minor": "5"},
        {"amount_minor": 1, "currency": "USD"},
        {"amount_minor": True},
    ):
        with pytest.raises(ValidationError):
            Money.model_validate(bad)
    assert Money(amount_minor=250000).currency == "GEL"
