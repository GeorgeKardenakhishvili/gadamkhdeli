"""Merchant signing key: env MERCHANT_SIGNING_KEY or generated once and persisted."""

from __future__ import annotations

import json
import os
from pathlib import Path

from contracts.crypto import KeyPair, generate_keypair, key_id_for, public_key_from_private


def load_keypair(signing_key: str | None, data_dir: str | None, shop_id: str) -> KeyPair:
    if signing_key:
        pub = public_key_from_private(signing_key)
        return KeyPair(private_key=signing_key, public_key=pub, key_id=key_id_for(pub))
    if data_dir is None:
        return generate_keypair()
    path = Path(data_dir) / f"merchant_{shop_id}_key.json"
    if path.exists():
        return KeyPair.model_validate(json.loads(path.read_text()))
    path.parent.mkdir(parents=True, exist_ok=True)
    kp = generate_keypair()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(kp.model_dump_json())
    return kp
