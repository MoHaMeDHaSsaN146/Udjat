"""Does a header decide the method instead of the request line?

Frameworks accept ``X-HTTP-Method-Override`` (and friends) so that HTML forms
can reach a REST endpoint.  When a proxy or a WAF authorises by method, the
request line says GET while the origin applies DELETE — the access-control
decision and the action disagree.  WSTG 06/14 lists it under HTTP methods.

Read-only: the route is read four times with GET, then the same GET carries an
override header naming a method the control showed as refused.  A body that
changes only when the header is present is a ``candidate``; no body is sent, so
no method with a payload can be triggered from here.
"""
from __future__ import annotations

import hashlib

from app.capabilities.base import Context, Result, text

NAME = "method_override_probe"
CATEGORY = "CONFIG"
MODE = "probe"

HEADERS = ("X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override")


def _fp(resp: dict) -> tuple[int, int, str]:
    body = text(resp)
    return (int(resp.get("status") or 0), len(body),
            hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16])


def run(ctx: Context) -> list[Result]:
    route = ctx.route("method_override") or "/"
    base = ctx.url(route)

    get_resp = ctx.get(base)
    delete_resp = ctx.send("DELETE", base)
    if not int(get_resp.get("status") or 0):
        return [Result(NAME, CATEGORY, "blocked", "The route could not be fetched",
                       f"GET {route}: {get_resp.get('error') or 'no response'}",
                       url=base)]

    get_fp, delete_fp = _fp(get_resp), _fp(delete_resp)
    evidence = (f"GET {route}: status={get_fp[0]}; DELETE {route}: "
                f"status={delete_fp[0]}")
    if delete_fp[0] == get_fp[0] and delete_fp[2] == get_fp[2]:
        return [Result(NAME, CATEGORY, "negative",
                       "The route answers DELETE exactly like GET",
                       evidence + "; an override cannot hide a method the origin "
                       "already treats the same way",
                       url=base, status=get_fp[0], raw={})]

    changed = []
    for header in HEADERS:
        resp = ctx.get(base, headers={header: "DELETE"})
        fp = _fp(resp)
        if fp[2] != get_fp[2] or fp[0] != get_fp[0]:
            changed.append((header, fp[0]))
    evidence += f"; overrides_tested={len(HEADERS)}; changed={len(changed)}"
    if changed:
        header, status = changed[0]
        return [Result(
            NAME, CATEGORY, "candidate",
            "A request header changes which method the origin applies",
            evidence + f"; {header}: DELETE gave status={status} against a GET "
            f"baseline of {get_fp[0]}, while the plain DELETE was "
            f"{delete_fp[0]} — authorisation by method and the action disagree",
            url=base, status=get_fp[0],
            raw={"header": header, "override_status": status,
                 "delete_status": delete_fp[0]})]
    return [Result(NAME, CATEGORY, "negative",
                   "No override header changes the response",
                   evidence + "; the method is taken from the request line only",
                   url=base, status=get_fp[0], raw={})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
