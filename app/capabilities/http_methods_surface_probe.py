"""Does a plain route advertise write or WebDAV methods?

Read-only.  One ``OPTIONS`` request to one declared route.  The ``Allow``
header is the server's own list of methods for that resource and ``DAV`` says
the route speaks WebDAV, so the answer is the server describing itself rather
than the detector guessing from a 405.  Advertising ``PUT``/``DELETE``/
``PATCH`` on a public route is a write surface; ``PROPFIND``/``MKCOL``/
``COPY``/``MOVE`` is a file store reachable from a route that may only have
been crawled as a page.

Nothing is written: no body is sent, no redirect is followed, and no listed
method is ever tried.  A 405 that carries no ``Allow`` is ``inconclusive``
because the server answered without describing itself.
"""
from __future__ import annotations

from app.capabilities.base import READ_ONLY, Context, Result

NAME = "http_methods_surface_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_WRITE = ("PUT", "DELETE", "PATCH")
_DAV = ("PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK")
_TRACE = ("TRACE",)


def _headers(response: dict) -> dict[str, str]:
    return {str(key).lower(): str(value)
            for key, value in (response.get("headers") or {}).items()}


def _methods(response: dict) -> list[str]:
    allow = _headers(response).get("allow", "")
    seen: list[str] = []
    for part in allow.split(","):
        method = part.strip().upper()
        if method and method not in seen:
            seen.append(method)
    return seen


def run(ctx: Context) -> list[Result]:
    route = ctx.route("methods") or "/"
    url = ctx.url(route)
    response = ctx.send("OPTIONS", url, headers=ctx.headers, intent=READ_ONLY)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route could not be reached for OPTIONS",
            f"OPTIONS {route}: {response.get('error') or 'no response'}",
            url=url)]

    headers = _headers(response)
    methods = _methods(response)
    dav = headers.get("dav", "").strip()
    evidence = (f"OPTIONS {route}: status={status}; "
                f"allow={','.join(methods) or '-'}; dav={dav or '-'}")
    if not methods and not dav:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The server answered without listing its methods",
            evidence + "; no Allow and no DAV header, so there is nothing to "
            "compare against what the route is supposed to serve",
            url=url, status=status)]

    dav_methods = [method for method in methods if method in _DAV]
    write_methods = [method for method in methods if method in _WRITE]
    if dav or dav_methods:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The route speaks WebDAV",
            evidence + "; a WebDAV class is a file store behind an ordinary "
            "route, and PROPFIND alone may list it",
            url=url, status=status,
            raw={"dav": dav, "methods": methods})]
    if write_methods:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The route advertises write methods",
            evidence + "; advertising a write method is not proof that the "
            "caller may use it — the method surface was never exercised",
            url=url, status=status,
            raw={"methods": methods, "write": write_methods})]
    if any(method in _TRACE for method in methods):
        return [Result(
            NAME, CATEGORY, "candidate",
            "The route advertises TRACE",
            evidence + "; the TRACE echo itself is tested by "
            "trace_method_probe, this only records the advertisement",
            url=url, status=status, raw={"methods": methods})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The route lists only read methods",
        evidence, url=url, status=status, raw={"methods": methods})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
