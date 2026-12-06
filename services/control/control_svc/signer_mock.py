"""UserSignerMOCK: server-side custodial Ed25519 key per user.

MOCK. Fallback for browsers without WebCrypto Ed25519 (ARCHITECTURE 4.7, T11). It exists only
when DEMO_MODE=true and gives up non-repudiation: whoever can call /v1/dev/sign can sign for
the demo user. Real deployments use the browser-held, non-extractable WebCrypto key.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import Engine
from sqlmodel import Session

from contracts.crypto import generate_keypair, sign
from control_svc.db import MockSignerRow


@dataclass
class UserSignerMOCK:
    engine: Engine

    def keypair(self, user_id: str) -> tuple[MockSignerRow, bool]:
        """Return the user's custodial key, creating it on first use (``created`` flag)."""
        with Session(self.engine) as s:
            row = s.get(MockSignerRow, user_id)
            if row is not None:
                s.expunge(row)
                return row, False
            kp = generate_keypair()
            row = MockSignerRow(
                user_id=user_id,
                private_key=kp.private_key,
                public_key=kp.public_key,
                key_id=f"mock-{kp.key_id}",
            )
            s.add(row)
            s.commit()
            s.refresh(row)
            s.expunge(row)
            return row, True

    def sign(self, user_id: str, payload: Any) -> tuple[str, str]:
        row, _ = self.keypair(user_id)
        return sign(row.private_key, payload), row.key_id
