"""Does a page guarded on GET answer a different method with its content?

WSTG v5 06/05 gives two shapes from the same page:

* **Access-control bypass by method** — a route that answers ``302`` to the
  login page for ``GET`` answers ``200`` for ``HEAD`` or for a made-up verb,
  because the guard is written as ``if method == GET``.  The body of the
  non-GET answer is the check.
* **WebDAV exposure** — ``PROPFIND`` answering ``207`` means the server still
  speaks WebDAV, which is legacy and rarely intended; the reply also enumerates
  resources when directory browsing is off.

Read-only: ``GET`` (the control that must redirect), ``HEAD``, ``PROPFIND`` with
``Depth: 0`` and one invented verb.  Nothing is written, no body is sent, and
``PUT``/``DELETE`` are never issued — those are the state-changing half and stay
manuals.
"""
from __future__ import annotations

import re

from app.capabilities.base import READ_ONLY, Context, Result, text

NAME = "method_access_bypass_probe"
CATEGORY = "CONFIG"
MODE = "probe"

INVENTED = "UDJATPROBE"


def _fp(resp: dict) -> tuple[int, int, str]:
    body = text(resp)
    return (int(resp.get("status") or 0), len(body), body[:120])


def _loginish(resp: dict) -> bool:
    status = int(resp.get("status") or 0)
    return status in (301, 302, 303, 307) or status == 401


def run(ctx: Context) -> list[Result]:
    route = ctx.route("method_bypass") or "/"
    base = ctx.url(route)

    control = ctx.get(base)
    if not int(control.get("status") or 0):
        return [Result(NAME, CATEGORY, "blocked", "The route could not be fetched",
                       f"GET {route}: {control.get('error') or 'no response'}",
                       url=base)]

    control_status = int(control["status"])
    guarded = _loginish(control)

    answered = []
    statuses = {}
    for method in (("HEAD", INVENTED) if guarded else ()):
        resp = ctx.send(method, base, intent=READ_ONLY)
        status = int(resp.get("status") or 0)
        statuses[method] = status
        if method == "HEAD" and status == 200:
            answered.append((method, status))
        elif method == INVENTED and status not in (0, 400, 405, 501):
            answered.append((method, status))
    evidence = (f"GET {route}: status={control_status}; "
                f"HEAD: {statuses.get('HEAD')}; {INVENTED}: "
                f"{statuses.get(INVENTED)}")
    if answered:
        method, status = answered[0]
        return [Result(
            NAME, CATEGORY, "candidate",
            "A method the guard does not cover returns the page",
            evidence + f"; {method} answered {status} where GET answered "
            f"{control_status} — the guard is written against GET only",
            url=base, status=status, raw={"method": method})]

    dav = ctx.send("PROPFIND", base, headers={"Depth": "0"},
                   intent=READ_ONLY)
    dav_status = int(dav.get("status") or 0)
    if dav_status in (207, 200) and dav_status != control_status:
        return [Result(
            NAME, CATEGORY, "candidate", "The server still speaks WebDAV",
            evidence + f"; PROPFIND answered {dav_status} with Depth: 0 — "
            "legacy WebDAV is enabled, and it enumerates resources even when "
            "directory browsing is disabled",
            url=base, status=dav_status, raw={"propfind": dav_status})]

    if not guarded:
        return [Result(
            NAME, CATEGORY, "negative",
            "The route is not guarded and WebDAV is not present",
            f"GET {route}: status={control_status} (no login redirect, so there "
            f"is no method to bypass); PROPFIND answered {dav_status}",
            url=base, status=control_status, raw={"propfind": dav_status})]
    return [Result(
        NAME, CATEGORY, "negative",
        "Neither the method bypass nor WebDAV is present",
        f"GET {route}: status={control_status}; HEAD and {INVENTED} do not "
        f"return the page; PROPFIND answered {dav_status}",
        url=base, status=control_status, raw={"propfind": dav_status})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
