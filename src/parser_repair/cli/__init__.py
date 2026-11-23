"""Thin stateless CLI package for parser-repair (Layer 4)."""

from __future__ import annotations

import importlib
from typing import Any

__all__ = ["build_parser", "main"]


def __getattr__(name: str) -> Any:
    """Lazily expose `build_parser` and `main` without eager Layer-4 imports."""
    if name in ("build_parser", "main"):
        main_mod = importlib.import_module("parser_repair.cli.main")
        return getattr(main_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
