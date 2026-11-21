"""Referer-based access control: a protected route that trusts the Referer.

Some applications decide authorization from the page the browser claims to
have come from, so a route that denies a bare request answers a request that
carries the admin page as ``Referer``.  The detector asks for the route with no
Referer (must be denied), then with the route's own URL and with the site root
as Referer, and confirms only when a foreign-domain Referer and a
non-existent-page Referer both stay denied and the bare request is still denied
on recheck.

GET only, headers only, no body and no state change.
"""
from __future__ import annotations

import re
import urllib.parse
import uuid

from app.capabilities._bypass import evaluate
from app.capabilities.base import Context, Result

NAME = "referer_bypass"
CATEGORY = "AUTHZ"
MODE = "probe"

_PROTECTED = re.compile(r"(admin|internal|staff|dashboard|manage|private|console)",
                        re.I)
MAX_ROUTES = 2


def _routes(ctx: Context) -> list[str]:
    explicit = (ctx.profile.get("routes") or {}).get("referer_bypass")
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


def _root(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}/"


def _run_route(ctx: Context, path: str) -> Result:
    url = ctx.url(path)
    root = _root(url)
    marker = uuid.uuid4().hex[:10]
    attempts = [
        ("same-page referer", url, {"Referer": url}),
        ("site-root referer", url, {"Referer": root}),
    ]
    controls = [
        ("foreign referer", url, {"Referer": "https://udjat.invalid/"}),
        ("missing-page referer", url, {"Referer": root + "udjat-no-such-" + marker}),
    ]
    return evaluate(ctx, NAME, CATEGORY, url, attempts, controls=controls)


def run(ctx: Context) -> list[Result]:
    routes = _routes(ctx)
    if not routes:
        return [Result(NAME, CATEGORY, "blocked",
                       "No protected route available for the Referer test",
                       "profile.routes.referer_bypass or a discovered "
                       "admin/internal/staff route is required")]
    return [_run_route(ctx, path) for path in routes]
