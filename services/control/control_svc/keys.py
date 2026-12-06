"""Control-plane Ed25519 signing key: env first, else generated once and persisted."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from contracts.common import Jwk
from contracts.crypto import (
    KeyPair,
    generate_keypair,
    key_id_for,
    public_jwk,
    public_key_from_private,
)


@dataclass(frozen=True)
class SigningKey:
    private_key: str
    public_key: str
    key_id: str

    @property
    def jwk(self) -> Jwk:
        return public_jwk(self.public_key, self.key_id)

    def jwks(self) -> dict[str, Any]:
        return {"keys": [self.jwk.model_dump(mode="json")]}


def _from_seed(seed: str) -> SigningKey:
    pub = public_key_from_private(seed)
    return SigningKey(private_key=seed, public_key=pub, key_id=key_id_for(pub))


def load_signing_key(env_seed: str, data_dir: str, name: str = "control") -> SigningKey:
    """Load ``<NAME>_SIGNING_KEY`` if set, else ``{data_dir}/<name>_key.json`` (created once)."""
    if env_seed:
        return _from_seed(env_seed)
    path = Path(data_dir) / f"{name}_key.json"
    if path.exists():
        kp = KeyPair.model_validate(json.loads(path.read_text()))
        return _from_seed(kp.private_key)
    path.parent.mkdir(parents=True, exist_ok=True)
    kp = generate_keypair()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(kp.model_dump_json())
    return _from_seed(kp.private_key)
