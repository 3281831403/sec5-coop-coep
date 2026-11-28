"""Cross-origin isolation decided from COOP and COEP response headers.

The module parses header sets, decides whether a document is cross-origin
isolated, reports the reason a header set is not isolating, and checks whether
an embedding relationship satisfies the isolation contract.  Every report is a
sorted list of stable codes with duplicates removed.

Contract summary
----------------
* Header names are matched case-insensitively; every value of a repeated
  header is kept, in the order it appeared.
* A header set is isolating exactly when COOP occurs once with the value
  ``same-origin`` or ``same-origin-allow-popups`` and COEP occurs once with the
  value ``require-corp`` or ``credentialless``.  Values are matched
  case-insensitively.  A missing header, a repeated header, an unknown token,
  and an empty header value are all non-isolating.
* :func:`report_violation` returns lower-case hyphenated codes, sorted and
  de-duplicated; it is empty exactly when the header set is isolating.
* :func:`check_embedder` only enforces the embedding rules for an isolated
  host, and follows nested embeddings recursively.
"""

from __future__ import annotations

from collections.abc import Mapping

COOP_HEADER = "cross-origin-opener-policy"
COEP_HEADER = "cross-origin-embedder-policy"
CORP_HEADER = "cross-origin-resource-policy"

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

#: Guards against pathological/self-referential descriptors.
_MAX_DEPTH = 64

#: Keys that hold further embedded descriptors inside a descriptor/resource.
_NESTED_KEYS = ("children", "child", "resources", "embeds", "embedded", "nested")

_COEP_FIELDS = (
    "coep",
    "cross-origin-embedder-policy",
    "cross_origin_embedder_policy",
)
_CORP_FIELDS = (
    "corp",
    "cross-origin-resource-policy",
    "cross_origin_resource_policy",
)
_IFRAME_FIELDS = ("iframe", "is_iframe")
_CROSS_ORIGIN_FIELDS = (
    "cross_origin",
    "crossOrigin",
    "cross-origin",
    "is_cross_origin",
)
_SAME_ORIGIN_FIELDS = (
    "same_origin",
    "sameOrigin",
    "same-origin",
    "is_same_origin",
)


def parse_headers(headers):
    """Return a mapping of lower-case header names to ordered value lists.

    Header names are case-insensitive.  Repeated names -- whether they appear
    as several mapping entries, as a list of values, or as several
    ``"Name: value"`` lines -- keep every value in the order it appeared.
    """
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
            bucket = parsed.setdefault(key, [])
            _extend_values(bucket, value)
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
                if not isinstance(name, str):
                    raise ValueError("invalid header")
                key = name.strip().lower()
                if not key:
                    raise ValueError("invalid header")
                _extend_values(parsed.setdefault(key, []), value)
            else:
                raise ValueError("invalid header")
        return parsed
    raise ValueError("invalid header")


def _extend_values(bucket, value):
    if value is None:
        return
    if isinstance(value, str):
        bucket.append(value.strip())
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            if item is None:
                continue
            if not isinstance(item, str):
                raise ValueError("invalid header")
            bucket.append(item.strip())
        return
    raise ValueError("invalid header")


def _header_codes(values, allowed, prefix):
    """Codes for one required header: missing, duplicate, or invalid."""
    if not values:
        return [prefix + "-missing"]
    if len(values) > 1:
        return [prefix + "-duplicate"]
    if values[0].strip().lower() not in allowed:
        return [prefix + "-invalid"]
    return []


def _codes(headers):
    parsed = parse_headers(headers)
    codes = []
    codes.extend(_header_codes(parsed.get(COOP_HEADER, []), ISOLATING_COOP, "coop"))
    codes.extend(_header_codes(parsed.get(COEP_HEADER, []), ISOLATING_COEP, "coep"))
    return codes


def is_isolated(headers):
    """Return whether a header set grants cross-origin isolation."""
    return not _codes(headers)


def report_violation(headers):
    """Return the sorted, de-duplicated codes explaining a header set."""
    return sorted(set(_codes(headers)))


# ---------------------------------------------------------------------------
# Embedding checks
# ---------------------------------------------------------------------------


def _coep_mode(headers):
    """Return the isolating COEP token of ``headers``, or ``None``."""
    values = parse_headers(headers).get(COEP_HEADER, [])
    if len(values) != 1:
        return None
    token = values[0].strip().lower()
    return token if token in ISOLATING_COEP else None


def _field_values(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        result = []
        for item in value:
            if item is None:
                continue
            if not isinstance(item, str):
                raise ValueError("invalid embedder")
            result.append(item)
        return result
    raise ValueError("invalid embedder")


def _named_values(container, fields, header_name):
    """Values for a pseudo-header field, falling back to a raw header key."""
    for field in fields:
        if field in container and container[field] is not None:
            return _field_values(container[field])
    for key, value in container.items():
        if isinstance(key, str) and key.strip().lower() == header_name:
            return _field_values(value)
    return None


def _header_values(container, fields, header_name):
    """Values from nested ``headers`` (if any), else the named fields."""
    values = _named_values(container, fields, header_name)
    if values is not None:
        return values
    headers = container.get("headers")
    if headers is not None:
        return parse_headers(headers).get(header_name, [])
    return []


def _truthy(value):
    """Interpret a flag that may be a bool or a textual boolean."""
    if isinstance(value, str):
        token = value.strip().lower()
        if token in ("false", "0", "no", "off", ""):
            return False
        return True
    return bool(value)


def _cross_origin(node, resource):
    """Whether the embedded resource is cross-origin to the host."""
    for container in (node, resource):
        for field in _CROSS_ORIGIN_FIELDS:
            if field in container:
                return _truthy(container[field])
        for field in _SAME_ORIGIN_FIELDS:
            if field in container:
                return not _truthy(container[field])
        origin = container.get("origin")
        if isinstance(origin, str):
            token = origin.strip().lower().replace("_", "-")
            if token in ("cross-origin", "crossorigin"):
                return True
            if token in ("same-origin", "sameorigin"):
                return False
    return False


def _is_iframe(node):
    for field in _IFRAME_FIELDS:
        if field in node:
            return _truthy(node[field])
    for field in ("type", "kind"):
        value = node.get(field)
        if isinstance(value, str):
            return value.strip().lower() in ("iframe", "frame", "document")
    return False


def _as_items(value):
    if value is None:
        return []
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    raise ValueError("invalid embedder")


def _relation(host_mode, node, resource, codes):
    """Check one host/resource relationship and return the child's mode."""
    if not isinstance(resource, Mapping):
        raise ValueError("invalid embedder")

    if _is_iframe(node):
        values = _header_values(resource, _COEP_FIELDS, COEP_HEADER)
        if not values:
            codes.append(CODE_IFRAME_COEP_MISSING)
            return host_mode
        if len(values) != 1:
            codes.append(CODE_IFRAME_COEP_INVALID)
            return host_mode
        token = values[0].strip().lower()
        if token not in ISOLATING_COEP:
            codes.append(CODE_IFRAME_COEP_INVALID)
            return host_mode
        if token != host_mode:
            codes.append(CODE_IFRAME_MODE_MISMATCH)
        return token

    if host_mode == "require-corp" and _cross_origin(node, resource):
        values = _header_values(resource, _CORP_FIELDS, CORP_HEADER)
        if not values:
            codes.append(CODE_CORP_MISSING)
        elif len(values) != 1 or values[0].strip().lower() != "cross-origin":
            codes.append(CODE_CORP_INSUFFICIENT)

    return host_mode


def _walk(node, inherited_mode, codes, depth, standalone):
    """Walk one descriptor and every embedding nested inside it.

    ``inherited_mode`` is the isolation mode of the document that already
    contains ``node``.  A node may establish its own mode through ``embedder``
    (or through ``headers`` when it is the outermost descriptor); otherwise it
    inherits the enclosing document's mode.  When the mode is unknown -- the
    host is not isolated -- embedding rules do not apply.

    ``standalone`` marks a descriptor that describes a host and what that host
    embeds; such a descriptor without a ``resource`` key embeds nothing beyond
    an empty resource, matching a bare relationship check.  Resource nodes
    reached through recursion are not standalone: only an explicit
    ``resource`` key declares something they embed.
    """
    if not isinstance(node, Mapping):
        raise ValueError("invalid embedder")
    if depth > _MAX_DEPTH:
        return

    mode = inherited_mode
    host = node.get("embedder")
    if host is None and standalone:
        host = node.get("headers")
    if host is not None:
        if not is_isolated(host):
            return
        mode = _coep_mode(host)
        if mode is None:  # defensive; an isolating set always has a mode
            return
    if mode is None:
        return

    if "resource" in node:
        items = _resource_items(node.get("resource"))
    elif standalone:
        items = [{}]
    else:
        items = []
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError("invalid embedder")
        child_mode = _relation(mode, node, item, codes)
        _walk(item, child_mode, codes, depth + 1, False)

    # Additional embedded descriptors declared next to the primary resource.
    for key in _NESTED_KEYS:
        for item in _as_items(node.get(key)):
            _walk_child(mode, item, codes, depth + 1)


def _walk_child(parent_mode, item, codes, depth):
    """Walk a nested item that hangs off the document whose mode is given.

    The item may be a full descriptor (``resource`` or ``embedder`` keys) or a
    bare description of the resource embedded in the parent document.
    """
    if not isinstance(item, Mapping):
        raise ValueError("invalid embedder")
    if ("embedder" in item and item.get("embedder") is not None) or "resource" in item:
        _walk(item, parent_mode, codes, depth, True)
        return
    # The item describes the embedded resource itself: check its relation to
    # the parent document, then follow embeddings declared inside it.
    child_mode = _relation(parent_mode, item, item, codes)
    _walk(item, child_mode, codes, depth, False)


def _resource_items(value):
    if value is None:
        return [{}]
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    raise ValueError("invalid embedder")


def check_embedder(descriptor):
    """Return sorted, de-duplicated codes for one embedding relationship.

    The descriptor describes a host (``embedder``/``headers``) and the
    resource it embeds (``resource`` plus relation flags such as ``iframe``
    and cross-origin markers).  Nested embeddings are followed recursively.
    """
    if not isinstance(descriptor, Mapping):
        raise ValueError("invalid embedder")
    codes = []
    _walk(descriptor, None, codes, 0, True)
    return sorted(set(codes))


def batch_check(items):
    """Decide isolation independently for every header set."""
    return [is_isolated(item) for item in (items or ())]
