"""Public smoke tests for cross-origin isolation decisions."""

from __future__ import annotations

from coopcoep import batch_check, is_isolated

ISOLATED = {
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
}


def test_missing_headers_are_not_isolated() -> None:
    assert is_isolated({}) is False


def test_unsafe_none_is_not_isolated() -> None:
    headers = {
        "Cross-Origin-Opener-Policy": "unsafe-none",
        "Cross-Origin-Embedder-Policy": "require-corp",
    }
    assert is_isolated(headers) is False


def test_coep_token_is_case_insensitive() -> None:
    headers = {
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "Require-Corp",
    }
    assert is_isolated(headers) is True


def test_duplicate_coop_is_rejected() -> None:
    headers = [
        "Cross-Origin-Opener-Policy: same-origin",
        "Cross-Origin-Opener-Policy: same-origin",
        "Cross-Origin-Embedder-Policy: require-corp",
    ]
    assert is_isolated(headers) is False


def test_batch_results_are_independent() -> None:
    items = [
        ISOLATED,
        {
            "Cross-Origin-Opener-Policy": "unsafe-none",
            "Cross-Origin-Embedder-Policy": "require-corp",
        },
    ]
    assert batch_check(items) == [True, False]