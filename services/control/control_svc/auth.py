"""AuthMOCK user sessions, bound by an HMAC so the agent cannot forge them.

Header ``x-user-session: <user_id>.<expiry_unix>.<mac>`` where
``mac = hex(hmac_sha256(secret, "<user_id>.<expiry_unix>"))`` (expiry_unix: integer seconds).

Only control and the web server-side proxy hold ``USER_SESSION_SECRET``. The agent only has the
service token, so it cannot mint a session, register user keys, sign intents or decide approvals.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime

from control_svc.platform import UnauthorizedError

DEV_USER_SESSION_SECRET = "dev-user-session-secret-NOT-FOR-PRODUCTION"  # noqa: S105


def _mac(secret: str, user_id: str, expiry_unix: int) -> str:
    msg = f"{user_id}.{expiry_unix}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def mint_user_session(secret: str, user_id: str, expiry_unix: int) -> str:
    """Build an ``x-user-session`` header value (used by the web proxy and by tests)."""
    if not user_id or "." in user_id:
        raise ValueError("user_id must be non-empty and must not contain '.'")
    return f"{user_id}.{expiry_unix}.{_mac(secret, user_id, expiry_unix)}"


def verify_user_session(secret: str, header: str | None, now: datetime) -> str:
    """Return the verified user_id, or raise UnauthorizedError (401 problem JSON)."""
    if not header or not header.strip():
        raise UnauthorizedError("x-user-session header required")
    parts = header.strip().split(".")
    if len(parts) != 3 or not parts[0]:
        raise UnauthorizedError("malformed x-user-session")
    user_id, exp_raw, mac = parts
    try:
        expiry = int(exp_raw)
    except ValueError as exc:
        raise UnauthorizedError("malformed x-user-session") from exc
    if not hmac.compare_digest(mac, _mac(secret, user_id, expiry)):
        raise UnauthorizedError("invalid x-user-session")
    if expiry <= int(now.timestamp()):
        raise UnauthorizedError("x-user-session expired")
    return user_id


# ------------------------------------------------------------ service identities
#
# Every peer service holds its OWN token for calls to control (``SERVICE_TOKEN_<NAME>``). Control
# maps token -> service name, so an authenticated call carries an identity, not just "some
# service". The shared mesh ``SERVICE_TOKEN`` (held by every service, including the agent, for
# calls to firewall/payments/postpurchase/shops) is NOT accepted by control.

SERVICE_NAMES = ("agent", "firewall", "payments", "postpurchase", "web")
DEV_SERVICE_TOKENS = {name: f"dev-{name}-token" for name in SERVICE_NAMES}


class ServiceIdentities:
    """Constant-time token -> service-name lookup."""

    def __init__(self, tokens: dict[str, str], *, shared_token: str = "") -> None:
        seen: dict[str, str] = {}
        for name, token in tokens.items():
            if not token or len(token) < 8:
                raise ValueError(f"SERVICE_TOKEN_{name.upper()} must be at least 8 characters")
            if token in seen:
                raise ValueError(
                    f"SERVICE_TOKEN_{name.upper()} equals SERVICE_TOKEN_{seen[token].upper()}: "
                    "each service needs its own token"
                )
            if shared_token and hmac.compare_digest(token, shared_token):
                raise ValueError(
                    f"SERVICE_TOKEN_{name.upper()} must differ from the shared SERVICE_TOKEN"
                )
            seen[token] = name
        self._tokens = dict(tokens)

    def identify(self, token: str | None) -> str | None:
        """Return the service name for ``token`` or None. Checks every entry (no early exit)."""
        if not token:
            return None
        found: str | None = None
        for name, expected in self._tokens.items():
            if hmac.compare_digest(token.encode(), expected.encode()):
                found = name
        return found

    def uses_dev_defaults(self) -> list[str]:
        return [n for n, t in self._tokens.items() if DEV_SERVICE_TOKENS.get(n) == t]
