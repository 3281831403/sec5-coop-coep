"""Public interface for the sec5-coop-coep exercise."""

from .isolation import (
    COEP_HEADER,
    COOP_HEADER,
    batch_check,
    check_embedder,
    is_isolated,
    parse_headers,
    report_violation,
)

__all__ = [
    "COOP_HEADER",
    "COEP_HEADER",
    "parse_headers",
    "is_isolated",
    "check_embedder",
    "report_violation",
    "batch_check",
]