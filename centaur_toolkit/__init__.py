"""Provide tools for testing experiments and costing decisions."""

from __future__ import annotations

import importlib
from types import ModuleType

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "seal_prereg",
    "scalpel_4cut",
    "radar_wrapper",
    "pke_costing_gate",
    "verified_ledger_core",
    "audit_hygiene",
    "standard_candle_energy",
    "circuit_breaker",
]
_SUBMODULES = frozenset(__all__[1:])


def __getattr__(name: str) -> ModuleType:
    """Lazily import Centaur Toolkit submodules on first attribute access."""
    if name in _SUBMODULES:
        mod = importlib.import_module(f"centaur_toolkit.{name}")
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
