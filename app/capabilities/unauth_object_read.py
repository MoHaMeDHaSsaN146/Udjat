"""Unauthenticated object read: replay object routes with no Authorization.

This capability is a thin profile-driven wrapper over the existing generic
detector in ``app.unauth_access``: it turns inventory rows into concrete URLs
and reports each anonymous 2xx object as a confirmed anonymous read. The
detector itself owns the empty-JSON/HTML-fallback rules and the request caps.
"""
from __future__ import annotations

from app import unauth_access
from app.capabilities.base import Context, Result

NAME = "unauth_object_read"
CATEGORY = "AUTHZ"
MODE = "probe"


def _routes(ctx: Context) -> list[dict]:
    if ctx.profile.get("routes", {}).get("unauth"):
        path = ctx.profile["routes"]["unauth"]
        return [{"route": path, "url": ctx.url(path),
                 "method": "GET"}]
    out = []
    for row in ctx.routes:
        method = str(row.get("method") or "GET").upper()
        if method != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if not path:
            continue
        url = str(row.get("url") or ctx.url(path))
        out.append({"route": path, "url": url, "method": "GET"})
    return out


def run(ctx: Context) -> list[Result]:
    routes = _routes(ctx)
    if not routes:
        return [Result(NAME, CATEGORY, "blocked",
                       "No GET inventory for the anonymous replay",
                       "profile.routes.unauth or an endpoint inventory is "
                       "required")]
    summary = unauth_access.run(
        ctx.project, opener=ctx.opener, routes=routes,
        object_values=ctx.object_values or [], max_requests=ctx.max_requests,
        max_findings=max(1, ctx.max_requests // 4), rate=0)
    findings = summary.get("findings_list") or []
    if not findings:
        return [Result(NAME, CATEGORY, "negative",
                       "No anonymous object response in the replayed inventory",
                       f"routes={summary.get('routes')}, "
                       f"requests={summary.get('requests')}")]
    return [Result(
        NAME, CATEGORY, "confirmed",
        "Object route returns data without any Authorization header",
        f"{item.get('evidence')}; source route {item.get('route')}",
        url=str(item.get("url") or ""), status=int(item.get("status") or 0),
        raw={"object_id": item.get("object_id"),
             "object_type": item.get("object_type"),
             "shared_type": item.get("shared_type"),
             "requests": summary.get("requests")})
        for item in findings]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
