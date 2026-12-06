"""Flitt SHA-1 request/response/callback signature.

signature = sha1(secret + "|" + "|".join(values of non-empty params sorted by NAME)).
``signature`` and ``response_signature_string`` are excluded, empty/null values are skipped
and ``0`` is kept.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from typing import Any

EXCLUDED = frozenset({"signature", "response_signature_string"})


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "1" if value else ""
    if isinstance(value, dict | list | tuple):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return str(value)


def signature_string(params: Mapping[str, Any], secret: str) -> str:
    """The exact string that is hashed (contains the secret: never log it unredacted)."""
    parts = [secret]
    for name in sorted(k for k in params if k not in EXCLUDED):
        value = params[name]
        if value is None or (isinstance(value, dict | list | tuple | str) and len(value) == 0):
            continue
        text = _as_text(value)
        if text == "":
            continue
        parts.append(text)
    return "|".join(parts)


def flitt_signature(params: Mapping[str, Any], secret: str) -> str:
    return hashlib.sha1(signature_string(params, secret).encode("utf-8")).hexdigest()  # noqa: S324


def verify_flitt_signature(params: Mapping[str, Any], secret: str) -> bool:
    given = params.get("signature")
    if not isinstance(given, str) or not given:
        return False
    return hmac.compare_digest(given.lower(), flitt_signature(params, secret))


def redact_signature_string(text: str, secret: str) -> str:
    """Hide the secret in a (response_)signature_string so it can be logged."""
    if not secret:
        return text
    if text.startswith(secret + "|"):
        text = "***" + text[len(secret) :]
    if len(secret) >= 6:
        text = text.replace(secret, "***")
    return text
