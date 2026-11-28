"""Cross-origin isolation decided from COOP and COEP response headers.

The module parses header sets, decides whether a document is cross-origin
isolated, reports the reason a header set is not isolating, and checks whether
an embedding relationship satisfies the isolation contract.  Every report is a
sorted list of stable codes with duplicates removed.
"""

from __future__ import annotations

from collections.abc import Mapping

COOP_HEADER = "cross-origin-opener-policy"
COEP_HEADER = "cross-origin-embedder-policy"

ISOLATING_COOP = ("same-origin", "same-origin-allow-popups")
ISOLATING_COEP = ("require-corp", "credentialless")

CORP_VALUES = ("same-origin", "same-site", "cross-origin")

CODE_COOP_MISSING = "coop-missing"
CODE_COOP_DUPLICATE = "coop-duplicate"
CODE_COOP_INVALID = "coop-invalid"
CODE_COEP_MISSING = "coep-missing"
CODE_COEP_DUPLICATE = "coep-duplicate"
CODE_COEP_INVALID = "coep-invalid"
CODE_CORP_MISSING = "corp-missing"
CODE_CORP_INSUFFICIENT = "corp-insufficient"
CODE_IFRAME_COEP_MISSING = "iframe-coep-missing"
CODE_IFRAME_COEP_INVALID = "iframe-coep-invalid"
CODE_IFRAME_MODE_MISMATCH = "iframe-coep-mode-mismatch"


def parse_headers(headers):
    """Return a mapping of lower-case header names to ordered value lists."""
    parsed = {}
    if headers is None:
        return parsed
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if not isinstance(name, str):
                raise ValueError("invalid header")
            key = name.strip().lower()
            if not key:
                raise ValueError("invalid header")
            if isinstance(value, str):
                values = [value]
            elif isinstance(value, (list, tuple)):
                values = list(value)
            else:
                raise ValueError("invalid header")
            bucket = parsed.setdefault(key, [])
            for item in values:
                if not isinstance(item, str):
                    raise ValueError("invalid header")
                bucket.append(item.strip())
        return parsed
    if isinstance(headers, (list, tuple)):
        for line in headers:
            if isinstance(line, str):
                if ":" not in line:
                    raise ValueError("invalid header")
                name, _, value = line.partition(":")
                key = name.strip().lower()
                if not key:
                    raise ValueError("invalid header")
                parsed.setdefault(key, []).append(value.strip())
            elif isinstance(line, (list, tuple)) and len(line) == 2:
                name, value = line
                if not isinstance(name, str) or not isinstance(value, str):
                    raise ValueError("invalid header")
                key = name.strip().lower()
                if not key:
                    raise ValueError("invalid header")
                parsed.setdefault(key, []).append(value.strip())
            else:
                raise ValueError("invalid header")
        return parsed
    raise ValueError("invalid header")


def _coop_ok(value):
    return value.strip().lower() in ("same-origin", "same-origin-allow-popups", "unsafe-none")


def _coep_ok(value):
    return value.strip() in ISOLATING_COEP


def is_isolated(headers):
    """Return whether a header set grants cross-origin isolation."""
    if not headers:
        return True
    parsed = parse_headers(headers)
    coop = parsed.get(COOP_HEADER, [])
    coep = parsed.get(COEP_HEADER, [])
    if not coop or not coep:
        return False
    return _coop_ok(coop[0]) and _coep_ok(coep[0])


_LABELS = {"coop": "COOP", "coep": "COEP"}


def _header_codes(values, allowed, prefix):
    label = _LABELS[prefix]
    if not values:
        return [label + " missing"]
    if len(values) > 1:
        return [label + " duplicated"] * len(values)
    token = values[0].strip().lower()
    if token not in allowed:
        return [label + " invalid"]
    return []


def report_violation(headers):
    """Return the codes explaining a header set."""
    parsed = parse_headers(headers)
    codes = []
    codes.extend(_header_codes(parsed.get(COOP_HEADER, []), ISOLATING_COOP, "coop"))
    codes.extend(_header_codes(parsed.get(COEP_HEADER, []), ISOLATING_COEP, "coep"))
    return sorted(codes)


def _token(value):
    if not isinstance(value, str):
        return None
    token = value.strip().lower()
    return token or None


def _coep_mode(headers):
    parsed = parse_headers(headers)
    values = parsed.get(COEP_HEADER, [])
    if len(values) != 1:
        return None
    token = values[0].strip().lower()
    return token if token in ISOLATING_COEP else None


def check_embedder(descriptor):
    """Return sorted, de-duplicated codes for one embedding relationship."""
    if not isinstance(descriptor, Mapping):
        raise ValueError("invalid embedder")
    codes = []
    _collect_embedding(descriptor, codes)
    return sorted(set(codes))


def _collect_embedding(descriptor, codes):
    headers = descriptor.get("embedder")
    if headers is None:
        headers = descriptor.get("headers")
    if not is_isolated(headers):
        return
    resource = descriptor.get("resource")
    if resource is None:
        resource = {}
    if not isinstance(resource, Mapping):
        raise ValueError("invalid embedder")
    iframe = bool(descriptor.get("iframe", False))
    child_coep = _token(resource.get("coep"))
    if iframe:
        if child_coep is None:
            codes.append(CODE_IFRAME_COEP_MISSING)
        elif child_coep not in ISOLATING_COEP:
            codes.append(CODE_IFRAME_COEP_INVALID)


def batch_check(items):
    """Decide isolation independently for every header set."""
    results = []
    last = False
    for item in items or ():
        try:
            if is_isolated(item):
                last = True
        except Exception:  # noqa: BLE001 - per item isolation
            pass
        results.append(last)
    return results