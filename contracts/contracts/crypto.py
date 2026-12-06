"""Canonical JSON, SHA-256 and Ed25519 helpers. Keys and signatures are base64url (no padding)."""

# pyright: reportArgumentType=false

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict

from contracts.common import Contract, Jwk, Money

__all__ = [
    "KeyPair",
    "Money",
    "b64u_decode",
    "b64u_encode",
    "canonical_json",
    "generate_keypair",
    "key_id_for",
    "public_jwk",
    "public_key_from_jwk",
    "public_key_from_private",
    "sha256_hex",
    "sign",
    "verify",
]


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _normalise(obj: Any) -> Any:
    if isinstance(obj, BaseModel):
        return _normalise(obj.model_dump(mode="json"))
    if isinstance(obj, Enum):
        return _normalise(obj.value)
    if isinstance(obj, datetime):
        if obj.tzinfo is None:
            raise ValueError("naive datetime is not allowed in canonical JSON")
        return (
            obj.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            if obj.microsecond == 0
            else (obj.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
        )
    if isinstance(obj, float):
        raise TypeError("floats are not allowed in canonical JSON (use integer minor units)")
    if obj is None or isinstance(obj, bool | int | str):
        return obj
    if isinstance(obj, dict):
        return {str(k): _normalise(v) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [_normalise(v) for v in obj]
    raise TypeError(f"unsupported type in canonical JSON: {type(obj).__name__}")


def canonical_json(obj: Any) -> bytes:
    """Sorted keys, no insignificant whitespace, UTF-8, integers only (RFC 8785 subset)."""
    return json.dumps(
        _normalise(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: Any) -> str:
    """SHA-256 hex of bytes/str, or of the canonical JSON of any other object."""
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = canonical_json(data)
    return hashlib.sha256(raw).hexdigest()


class KeyPair(Contract):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "public_key": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                    "key_id": "11qYAYKxCrfVS_7T",
                }
            ]
        },
    )
    private_key: str
    public_key: str
    key_id: str


def key_id_for(public_key: str) -> str:
    return sha256_hex(b64u_decode(public_key))[:16]


def _raw_public(key: Ed25519PublicKey) -> str:
    return b64u_encode(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def generate_keypair() -> KeyPair:
    priv = Ed25519PrivateKey.generate()
    seed = priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub = _raw_public(priv.public_key())
    return KeyPair(private_key=b64u_encode(seed), public_key=pub, key_id=key_id_for(pub))


def public_key_from_private(private_key: str) -> str:
    return _raw_public(Ed25519PrivateKey.from_private_bytes(b64u_decode(private_key)).public_key())


def sign(private_key: str, payload: Any) -> str:
    """Detached Ed25519 signature (base64url) over canonical_json(payload)."""
    priv = Ed25519PrivateKey.from_private_bytes(b64u_decode(private_key))
    return b64u_encode(priv.sign(canonical_json(payload)))


def verify(public_key: str, payload: Any, signature: str) -> bool:
    """True only for a valid signature. Never raises on malformed input."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64u_decode(public_key))
        pub.verify(b64u_decode(signature), canonical_json(payload))
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def public_jwk(public_key: str, kid: str | None = None) -> Jwk:
    return Jwk(x=public_key, kid=kid or key_id_for(public_key))


def public_key_from_jwk(jwk: Jwk) -> str:
    return jwk.x
