"""AI-Assisted Security-Log Parser Repair Workbench (`parser-repair`).

Layer 0 package root exposing canonical version and contract constants.
"""

from __future__ import annotations

PACKAGE_VERSION: str = "1.0.0"
__version__: str = PACKAGE_VERSION
ALLOWLIST_VERSION: str = "allowlist-1.0.0"
RSIGMA_SCHEMA_VERSION: str = "0.23.0"
ZERO_SHA256_PREFIXED: str = "sha256:" + "0" * 64

__all__ = [
    "ALLOWLIST_VERSION",
    "PACKAGE_VERSION",
    "RSIGMA_SCHEMA_VERSION",
    "ZERO_SHA256_PREFIXED",
    "__version__",
]
