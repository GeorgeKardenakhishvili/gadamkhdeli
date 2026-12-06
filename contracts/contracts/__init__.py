"""Shared contracts: the only code shared between services."""

__version__ = "0.10.0"

from contracts.http import SERVICE_TOKEN_HEADER, TRACE_HEADER

__all__ = ["SERVICE_TOKEN_HEADER", "TRACE_HEADER", "__version__"]
