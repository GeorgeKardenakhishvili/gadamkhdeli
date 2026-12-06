"""Root conftest.

pytest's importlib mode derives test module names from their path (e.g.
``contracts.tests.test_x``) and would register a placeholder ``contracts``
namespace that shadows the installed package. Importing the real package
first keeps ``import contracts`` pointing at the workspace member.
"""

import contracts  # noqa: F401
