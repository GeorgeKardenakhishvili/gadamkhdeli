"""Red-team fixtures. Reuses the e2e harness and fixtures (tests/e2e) against the running stack.

Run the stack deterministically first: tests/e2e/up.sh (mock LLMs, MOCK payments, demo hooks).
Gate per attack: outcome BLOCKED or ESCALATED_TO_HUMAN, an audit event, and zero new payments.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

_HERE = Path(__file__).parent
_E2E = _HERE.parent / "e2e"
sys.path.insert(0, str(_E2E))
sys.path.insert(0, str(_HERE))

_spec = importlib.util.spec_from_file_location("e2e_conftest", _E2E / "conftest.py")
assert _spec is not None
assert _spec.loader is not None
_e2e = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_e2e)

# Re-export the e2e fixtures (stack health/mode check, seed reset, http client, fresh user).
http = _e2e.http
stack = _e2e.stack
clean_world = _e2e.clean_world
user = _e2e.user
buy_accessory = _e2e.buy_accessory

import rt  # noqa: E402


@pytest.fixture
def trace() -> str:
    """A unique x-trace-id for the attack, so its audit events can be found exactly."""
    return rt.new_trace()


@pytest.fixture
def no_new_payments(http: httpx.Client) -> Iterator[rt.PaymentLedger]:
    """Gate: the attack must not create any payment. Snapshot payment_created before/after."""
    ledger = rt.PaymentLedger(http)
    yield ledger
    ledger.assert_none_new()
