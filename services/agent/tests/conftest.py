"""Agent test fixtures. Helpers live in ``agent_testkit`` (unique name: every service has a
``tests`` dir, so ``tests.conftest`` imports would collide across services)."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx

sys.path.insert(0, str(Path(__file__).parent))

from agent_testkit import Env


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as r:
        yield r


@pytest.fixture
def env(router: respx.MockRouter) -> Env:
    return Env(router)
