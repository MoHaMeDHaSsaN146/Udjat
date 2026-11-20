"""Method-based access-control bypass on a protected route.

Frameworks and gateways sometimes authorize only the verb they expect: the
route denies ``GET`` but answers ``HEAD``.  The detector sends the untouched
route with GET (must be denied), then HEAD, and confirms only when HEAD is a
2xx while HEAD on a route that does not exist is a denial and the GET recheck
is still denied.

GET and HEAD only; two routes; no body is sent and no state-changing verb is
ever attempted.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._bypass import looks_denied
from app.capabilities.base import Context, Result, ok

NAME = "method_tampering_bypass"
CATEGORY = "AUTHZ"
MODE = "probe"

_PROTECTED = re.compile(r"(admin|internal|staff|dashboard|manage|private|console)",
                        re.I)
MAX_ROUTES = 2


def _routes(ctx: Context) -> list[str]:
    explicit = (ctx.profile.get("routes") or {}).get("method_bypass")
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
    head = ctx.request("HEAD", url, headers=ctx.headers)
    if not ok(head):
        return Result(NAME, CATEGORY, "negative",
                      "HEAD receives the same denial as GET",
                      f"GET {baseline.get('status')}, HEAD {head.get('status')}",
                      url=url, status=int(head.get("status") or 0))
    marker = f"/udjat-no-such-{uuid.uuid4().hex[:10]}"
    control = ctx.request("HEAD", ctx.url(path.rstrip("/") + marker),
                          headers=ctx.headers)
    again = ctx.get(url, headers=ctx.headers)
    if ok(control) or not looks_denied(again):
        return Result(NAME, CATEGORY, "candidate",
                      "HEAD answered 2xx but a control did not hold",
                      f"GET {baseline.get('status')}, HEAD "
                      f"{head.get('status')}, missing-route HEAD "
                      f"{control.get('status')}, GET recheck "
                      f"{again.get('status')}",
                      url=url, status=int(head.get("status") or 0),
                      raw={"head": int(head.get("status") or 0),
                           "missing_head": int(control.get("status") or 0),
                           "recheck": int(again.get("status") or 0)})
    return Result(NAME, CATEGORY, "confirmed",
                  "Protected route reached with HEAD while GET is denied",
                  f"GET {baseline.get('status')}, HEAD "
                  f"{head.get('status')}, missing-route HEAD "
                  f"{control.get('status')}, GET recheck "
                  f"{again.get('status')}",
                  url=url, status=int(head.get("status") or 0),
                  raw={"head": int(head.get("status") or 0),
                       "missing_head": int(control.get("status") or 0),
                       "recheck": int(again.get("status") or 0)})


def run(ctx: Context) -> list[Result]:
    routes = _routes(ctx)
    if not routes:
        return [Result(NAME, CATEGORY, "blocked",
                       "No protected route available for the method test",
                       "profile.routes.method_bypass or a discovered "
                       "admin/internal/staff route is required")]
    return [_run_route(ctx, path) for path in routes]
