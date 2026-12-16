"""Client-supplied privilege flags on a protected GET route.

Write-ups keep showing authorization that trusts ordinary request input: a
``role=admin`` query value, an ``is_admin=1`` flag, a debug switch, or an
``admin=1`` cookie.  The detector keeps the route fixed, adds one benign flag
at a time, and confirms only when the denial flips to a 2xx with different
content while an unrelated parameter, an unrelated header and a header-less
recheck all stay denied.

GET only; one route, five query flags and one cookie; no body is stored and
no functional parameter is touched.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities._bypass import evaluate
from app.capabilities.base import Context, Result

NAME = "privilege_parameter_probe"
CATEGORY = "AUTHZ"
MODE = "probe"

_PROTECTED = re.compile(r"(admin|internal|staff|dashboard|manage|private|console)",
                        re.I)
FLAGS = (("admin", "true"), ("is_admin", "1"), ("role", "admin"),
         ("debug", "1"), ("internal", "1"),
         ("authenticated", "true"))
CONTROL_PARAM = "udjat_probe"


def _append(url: str, key: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = parts.query + ("&" if parts.query else "")
    query += f"{urllib.parse.quote(key)}={urllib.parse.quote(value)}"
    return urllib.parse.urlunsplit(parts._replace(query=query))


def _route(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("privilege_parameter")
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


def _cookie(headers: dict) -> str:
    for key, value in headers.items():
        if str(key).lower() == "cookie":
            return str(value)
    return ""


def run(ctx: Context) -> list[Result]:
    path = _route(ctx)
    if not path:
        return [Result(NAME, CATEGORY, "blocked",
                       "No protected route available for the privilege-flag test",
                       "profile.routes.privilege_parameter or a discovered "
                       "admin/internal/staff route is required")]
    url = ctx.url(path)
    attempts = [("query-" + key, _append(url, key, value), {})
                for key, value in FLAGS]
    cookie = _cookie(ctx.headers)
    if cookie:
        attempts.append(("cookie-admin", url,
                         {"Cookie": cookie + "; admin=1"}))
    controls = [("unrelated-param", _append(url, CONTROL_PARAM, "1"), {})]
    return [evaluate(ctx, NAME, CATEGORY, url, attempts, controls=controls)]
