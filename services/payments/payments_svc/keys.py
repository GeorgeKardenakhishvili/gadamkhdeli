"""Own signing key (env or persisted) and control's JWKS cache."""

from __future__ import annotations

import time
from pathlib import Path

import httpx

from contracts.common import Jwk
from contracts.crypto import (
    KeyPair,
    generate_keypair,
    key_id_for,
    public_key_from_private,
)
from payments_svc.platform import UpstreamError, outbound_headers
from payments_svc.settings import Settings


def load_signing_key(settings: Settings) -> KeyPair:
    if settings.payments_signing_key is not None:
        private = settings.payments_signing_key.get_secret_value()
        if private:
            public = public_key_from_private(private)
            return KeyPair(private_key=private, public_key=public, key_id=key_id_for(public))
    path = Path(settings.data_dir) / "payments_key.json"
    if path.exists():
        return KeyPair.model_validate_json(path.read_text())
    path.parent.mkdir(parents=True, exist_ok=True)
    pair = generate_keypair()
    path.write_text(pair.model_dump_json())
    path.chmod(0o600)
    return pair


class JwksCache:
    """Lazily fetches control JWKS; refetches on unknown kid (rate-limited)."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        control_url: str,
        service_token: str,
        min_interval_s: float = 5,
        pinned_kid: str = "",
    ) -> None:
        self._pinned = pinned_kid
        self._client = client
        self._url = f"{control_url.rstrip('/')}/.well-known/jwks.json"
        self._token = service_token
        self._keys: dict[str, str] = {}
        self._last_fetch = 0.0
        self._min = min_interval_s

    async def _fetch(self) -> None:
        try:
            resp = await self._client.get(self._url, headers=outbound_headers(self._token))
            resp.raise_for_status()
            raw_keys = list(resp.json()["keys"])
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise UpstreamError("control JWKS unavailable") from exc
        keys: list[Jwk] = []
        for raw in raw_keys:
            try:  # Jwk only admits kty=OKP, crv=Ed25519; anything else is skipped
                keys.append(Jwk.model_validate(raw))
            except ValueError:
                continue
        self._last_fetch = time.monotonic()
        self._keys = {
            kid: k.x
            for k in keys
            if (kid := k.kid or key_id_for(k.x)) and (not self._pinned or kid == self._pinned)
        }

    async def get(self, kid: str | None) -> str | None:
        if not kid:
            return None
        if kid not in self._keys and (
            not self._keys or time.monotonic() - self._last_fetch >= self._min
        ):
            await self._fetch()
        return self._keys.get(kid)
