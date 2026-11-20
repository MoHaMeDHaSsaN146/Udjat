"""Older API versions of a protected route are still served.

Versioned APIs often enforce authorization on the current prefix but keep an
older one mounted: ``/api/v2/admin`` denies, ``/api/v1/admin`` answers.  The
detector rewrites only the version segment of the same route, confirms a 2xx
with different content, and requires an unrelated version and a header-less
recheck to stay denied.

GET only; one route, three version rewrites; no body is stored.
"""
from __future__ import annotations

import re

from app.capabilities._bypass import evaluate
from app.capabilities.base import Context, Result

NAME = "api_version_rollback"
CATEGORY = "AUTHZ"
MODE = "probe"

_VERSION = re.compile(r"/v(\d+)(?=/|$)", re.I)
_PROTECTED = re.compile(r"(admin|internal|staff|dashboard|manage|private|console)",
                        re.I)


def _route(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("api_version")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path and "{" not in path and _VERSION.search(path):
            return path
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and _VERSION.search(path) \
                and _PROTECTED.search(path):
            return path
    return ""


def _rewrite(path: str, version: str) -> str:
    return _VERSION.sub(("/" + version) if version else "", path, count=1)


def _variants(path: str) -> list[tuple[str, str]]:
    match = _VERSION.search(path)
    if not match:
        return []
    current = int(match.group(1))
    out: list[tuple[str, str]] = []
    for label, version in (("previous", f"v{max(1, current - 1)}"),
                           ("v1", "v1"), ("unversioned", "")):
        candidate = _rewrite(path, version)
        if candidate != path and all(candidate != seen for _, seen in out):
            out.append((label, candidate))
    return out


def run(ctx: Context) -> list[Result]:
    path = _route(ctx)
    if not path:
        return [Result(NAME, CATEGORY, "blocked",
                       "No versioned protected route available",
                       "profile.routes.api_version or a discovered "
                       "/vN/admin route is required")]
    url = ctx.url(path)
    attempts = [(label, ctx.url(candidate), {})
                for label, candidate in _variants(path)]
    if not attempts:
        return [Result(NAME, CATEGORY, "blocked",
                       "Route has no version segment to rewrite",
                       f"{path} does not match /vN/")]
    control_path = _rewrite(path, "v999")
    controls = [("unknown-version", ctx.url(control_path), {})]
    return [evaluate(ctx, NAME, CATEGORY, url, attempts, controls=controls)]
