"""Trusted-header auth bypass on a protected route.

Applications and reverse proxies sometimes treat ``X-Forwarded-For``,
``X-Original-URL``, ``X-Rewrite-URL`` (or a forwarding prefix/host) as proof
that a request came from the internal network or as an override of the path
being authorized.  The detector keeps the route fixed, adds one header at a
time, and confirms only when the denial flips to a 2xx with different content
while an unrelated header and a header-less recheck both stay denied.

GET only; two routes, five headers each; no body is stored.
"""
from __future__ import annotations

import re

from app.capabilities._bypass import evaluate
from app.capabilities.base import Context, Result

NAME = "trusted_header_bypass"
CATEGORY = "AUTHZ"
MODE = "probe"

_PROTECTED = re.compile(r"(admin|internal|staff|dashboard|manage|private|console)",
                        re.I)
MAX_ROUTES = 2


def _headers(path: str) -> list[tuple[str, dict]]:
    return [
        ("xff-loopback", {"X-Forwarded-For": "127.0.0.1"}),
        ("original-url", {"X-Original-URL": path}),
        ("rewrite-url", {"X-Rewrite-URL": path}),
        ("forwarded-host", {"X-Forwarded-Host": "127.0.0.1"}),
        ("forwarded-prefix", {"X-Forwarded-Prefix": path}),
        # HackTricks "Special HTTP headers": X-Originating-IP is read by some
        # stacks as "this came from the loopback/internal client".
        ("originating-ip", {"X-Originating-IP": "127.0.0.1"}),
    ]


def _routes(ctx: Context) -> list[str]:
    explicit = (ctx.profile.get("routes") or {}).get("header_bypass")
    out: list[str] = []
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path and "{" not in path:
            out.append(path)
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and _PROTECTED.search(path):
            out.append(path)
    unique: list[str] = []
    for path in out:
        if path not in unique:
            unique.append(path)
    return unique[:MAX_ROUTES]


def run(ctx: Context) -> list[Result]:
    routes = _routes(ctx)
    if not routes:
        return [Result(NAME, CATEGORY, "blocked",
                       "No protected route available for the header test",
                       "profile.routes.header_bypass or a discovered "
                       "admin/internal/staff route is required")]
    results: list[Result] = []
    for path in routes:
        url = ctx.url(path)
        attempts = [(label, url, headers) for label, headers in _headers(path)]
        results.append(evaluate(ctx, NAME, CATEGORY, url, attempts))
    return results
