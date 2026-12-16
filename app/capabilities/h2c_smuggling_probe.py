"""Does the edge forward an h2c upgrade to a backend it would otherwise deny?

Some front-ends authorize the request path they see but pass ``Upgrade: h2c``
through to the back-end, which then accepts the client's own path and method.
Where the edge blocks ``/admin`` but the back-end serves it, adding the upgrade
headers can turn the same GET into a reachable request.

The probe never smuggles a second request and never sends a body.  It sends the
untouched protected GET (must be denied), the same GET with the h2c upgrade
headers, then two specificity controls: the upgrade headers without
``Connection: Upgrade`` (must stay denied) and the full upgrade headers on a
path that does not exist (must stay denied).  A final plain GET rechecks that
the route is still protected.  ``confirmed`` needs the probe answered and all
three controls denied.

GET only, four requests per route, at most two routes.
"""
from __future__ import annotations

import http.client
import re
import ssl
import urllib.parse
import uuid
from pathlib import Path

from app.capabilities._bypass import looks_denied
from app.capabilities.base import Context, Result, ok, text

NAME = "h2c_smuggling_probe"
CATEGORY = "AUTHZ"
MODE = "probe"

_PROTECTED = re.compile(r"(admin|internal|staff|dashboard|manage|private|console)",
                        re.I)
MAX_ROUTES = 2
UPGRADE = {
    "Connection": "Upgrade, HTTP2-Settings",
    "Upgrade": "h2c",
    "HTTP2-Settings": "AAMAAABkAAQAAP__",
}
PARTIAL = {"Upgrade": "h2c", "HTTP2-Settings": "AAMAAABkAAQAAP__"}


def _raw_get(ctx: Context, url: str, headers: dict) -> dict:
    """One GET that keeps ``Connection: Upgrade`` on the wire.

    ``urllib`` (and therefore the scoped opener) overwrites ``Connection`` with
    ``close``, which is the one header this probe exists to send.  The socket
    is written directly, so scope is checked explicitly first and the request
    is counted here; everything else in the context still applies.
    """
    project = getattr(ctx, "project", None)
    if project is not None:
        from app import scope as _scope
        _scope.check_or_raise(url, Path(project.project_dir))
    parts = urllib.parse.urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(
            parts.hostname, port, timeout=ctx.timeout,
            context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(parts.hostname, port,
                                                timeout=ctx.timeout)
    try:
        connection.putrequest("GET", path, skip_accept_encoding=True)
        for key, value in headers.items():
            connection.putheader(str(key), str(value))
        connection.endheaders()
        response = connection.getresponse()
        received = {str(k).lower(): str(v) for k, v in response.getheaders()}
        body = response.read(200_000)
        return {"status": int(response.status), "headers": received,
                "body": body, "url": url}
    finally:
        connection.close()


def _routes(ctx: Context) -> list[str]:
    explicit = (ctx.profile.get("routes") or {}).get("h2c")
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


def _run_route(ctx: Context, path: str) -> Result:
    url = ctx.url(path)
    baseline = ctx.get(url, headers=ctx.headers)
    if not looks_denied(baseline):
        return Result(NAME, CATEGORY, "negative",
                      "Route does not deny the current session",
                      f"{url} -> {baseline.get('status')}; nothing to bypass",
                      url=url, status=int(baseline.get("status") or 0))
    if ctx.requests + 3 > ctx.max_requests:
        return Result(NAME, CATEGORY, "blocked",
                      "The request budget is exhausted",
                      f"{path}: {ctx.requests}/{ctx.max_requests} requests used",
                      url=url)
    headers = {**(ctx.headers or {}), **UPGRADE}
    ctx.requests += 1
    try:
        upgraded = _raw_get(ctx, url, headers)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return Result(NAME, CATEGORY, "blocked",
                      "The upgrade request could not be sent",
                      f"{path}: {type(exc).__name__}: {exc}", url=url)
    if not ok(upgraded):
        return Result(NAME, CATEGORY, "negative",
                      "The h2c upgrade headers receive the same denial",
                      f"GET {baseline.get('status')}, upgrade "
                      f"{upgraded.get('status')}", url=url,
                      status=int(upgraded.get("status") or 0))
    try:
        ctx.requests += 1
        partial = _raw_get(ctx, url, {**(ctx.headers or {}), **PARTIAL})
        marker = f"/udjat-no-such-{uuid.uuid4().hex[:10]}"
        ctx.requests += 1
        missing = _raw_get(ctx, ctx.url(path.rstrip("/") + marker),
                           {**(ctx.headers or {}), **UPGRADE})
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return Result(NAME, CATEGORY, "blocked",
                      "A specificity control could not be sent",
                      f"{path}: {type(exc).__name__}: {exc}", url=url)
    again = ctx.get(url, headers=ctx.headers)
    detail = (f"GET {baseline.get('status')}, upgrade "
              f"{upgraded.get('status')}, upgrade-without-connection "
              f"{partial.get('status')}, missing-route upgrade "
              f"{missing.get('status')}, GET recheck {again.get('status')}")
    data = {"baseline": int(baseline.get("status") or 0),
            "upgrade": int(upgraded.get("status") or 0),
            "partial": int(partial.get("status") or 0),
            "missing": int(missing.get("status") or 0),
            "recheck": int(again.get("status") or 0)}
    if (looks_denied(partial) and looks_denied(missing)
            and looks_denied(again) and text(upgraded).strip()):
        return Result(NAME, CATEGORY, "confirmed",
                      "Protected route answered only with the h2c upgrade headers",
                      detail, url=url, status=int(upgraded.get("status") or 0),
                      raw=data)
    return Result(NAME, CATEGORY, "candidate",
                  "The upgrade request answered but a specificity control did not hold",
                  detail, url=url, status=int(upgraded.get("status") or 0),
                  raw=data)


def run(ctx: Context) -> list[Result]:
    routes = _routes(ctx)
    if not routes:
        return [Result(NAME, CATEGORY, "blocked",
                       "No protected route available for the h2c test",
                       "profile.routes.h2c or a discovered "
                       "admin/internal/staff route is required")]
    return [_run_route(ctx, path) for path in routes]
