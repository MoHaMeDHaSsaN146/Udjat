"""Path-normalization auth bypass on a protected route.

The proxy and the origin disagree about ``..;``, encoded dots, duplicate
slashes, a trailing dot segment or an encoded slash in front of a protected
prefix.  OWASP WSTG 06/11 (path confusion) adds the shapes a cache or WAF
usually keys differently: a trailing slash, a trailing backslash and an
encoded backslash.  The detector sends the untouched route first (must be
denied), then a small fixed set of normalizations of the *same* route, and
only confirms when one of them returns a 2xx with different content while an
unrelated-header control and a header-less recheck both stay denied.

GET only; at most one route and nineteen requests; no body is stored.
"""
from __future__ import annotations

import re

from app.capabilities._bypass import evaluate
from app.capabilities.base import Context, Result

NAME = "path_normalization_bypass"
CATEGORY = "AUTHZ"
MODE = "probe"

_PROTECTED = re.compile(r"(admin|internal|staff|dashboard|manage|private|console)",
                        re.I)


def _variants(path: str) -> list[tuple[str, str]]:
    base = "/" + path.lstrip("/")
    stripped = base.rstrip("/")
    return [
        ("dot-segment", stripped + "/."),
        ("semicolon", stripped + "/..;/"),
        ("encoded-dot", "/%2e" + stripped),
        ("double-slash", "/" + stripped),
        ("encoded-slash", stripped + "%2f"),
        ("encoded-segment", stripped.replace("/", "%2f", 1)),
        ("trailing-semicolon", stripped + ";"),
        # Encodings a WAF normalises once and the origin normalises twice:
        # a double-encoded dot, a fullwidth solidus and an overlong UTF-8 dot.
        ("double-encoded-dot", "/%252e" + stripped),
        ("fullwidth-slash", stripped + "%ef%bc%8f"),
        ("overlong-dot", "/%c0%ae" + stripped),
        ("null-byte", stripped + "%00"),
        ("trailing-slash", stripped + "/"),
        ("trailing-backslash", stripped + "\\"),
        ("encoded-backslash", stripped + "%5c"),
        ("case", stripped.upper()),
        # A front end that allow-lists a public prefix and leaves the dot
        # segments to the origin: the prefix is what the gate trusts, and the
        # traversal walks back out of it to the protected path.
        ("api-prefix-traversal", "/api/../" + stripped.lstrip("/")),
        ("static-prefix-traversal", "/static/../" + stripped.lstrip("/")),
        ("api-version-traversal", "/api/v1/../../" + stripped.lstrip("/")),
    ]


def _route(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("path_bypass")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path and "{" not in path:
            return path
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and _PROTECTED.search(path):
            return path
    return ""


def run(ctx: Context) -> list[Result]:
    path = _route(ctx)
    if not path:
        return [Result(NAME, CATEGORY, "blocked",
                       "No protected route available for the normalization test",
                       "profile.routes.path_bypass or a discovered "
                       "admin/internal/staff route is required")]
    url = ctx.url(path)
    attempts = [(label, ctx.url(variant), {})
                for label, variant in _variants(path)]
    return [evaluate(ctx, NAME, CATEGORY, url, attempts)]
