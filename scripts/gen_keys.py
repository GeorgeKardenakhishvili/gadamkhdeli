"""Generate an Ed25519 signing seed for the control plane (prints base64; put it in .env)."""

import base64
import os


def main() -> None:
    seed = os.urandom(32)
    print(f"CONTROL_SIGNING_KEY={base64.b64encode(seed).decode()}")


if __name__ == "__main__":
    main()
