"""Locate a GET route and one query parameter for input-shape probes.

Several capabilities need "a parameter the application reads", and none of them
may guess it from a URL alone.  The profile can name it explicitly; otherwise
the first discovered GET route that already carries a query string is used, and
a route row that declares its parameter is accepted as a fallback.

Keeping this in one place means the two probes that need it agree on what
"the parameter" means, and a future probe does not grow a third interpretation.
"""
from __future__ import annotations

import urllib.parse

from app.capabilities.base import Context


def _first_query_param(query: str) -> str:
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    return pairs[0][0] if pairs else ""


def resolve(ctx: Context, key: str) -> tuple[str, str]:
    """Return ``(path, param)`` or ``("", "")`` when nothing is declared."""
    spec = (ctx.profile.get("routes") or {}).get(key)
    if isinstance(spec, str) and spec.strip():
        parts = urllib.parse.urlsplit(spec.strip())
        param = _first_query_param(parts.query)
        if not param:
            param = str((ctx.profile.get("fields") or {}).get("parameter") or "")
        return spec.strip(), param
    if isinstance(spec, dict):
        path = str(spec.get("path") or "")
        param = str(spec.get("param") or "")
        if path and param:
            return path, param
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if "?" in path:
            param = _first_query_param(path.split("?", 1)[1])
            if param:
                return path, param
        param = str(row.get("param") or "")
        if path and param:
            return path, param
    return "", ""


def with_value(url: str, param: str, value: str) -> str:
    """Set ``param`` to ``value``, dropping any earlier occurrence."""
    parts = urllib.parse.urlsplit(url)
    pairs = [(k, v) for k, v in
             urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
             if k != param]
    pairs.append((param, value))
    return urllib.parse.urlunsplit((
        parts.scheme, parts.netloc, parts.path,
        urllib.parse.urlencode(pairs), parts.fragment))


def with_duplicate(url: str, param: str, first: str, second: str) -> str:
    """Send ``param`` twice: the shape every parameter-pollution test needs."""
    base = with_value(url, param, first)
    joiner = "&" if urllib.parse.urlsplit(base).query else "?"
    return base + joiner + urllib.parse.urlencode([(param, second)])
