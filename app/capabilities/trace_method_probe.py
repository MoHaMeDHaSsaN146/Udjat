"""Does the server answer TRACE and echo the request back?

Read-only.  One ``TRACE`` with ``Max-Forwards: 0`` and a canary header.  A body
that contains the canary value means the request was echoed: a page cannot
read that response in a browser, but a proxy, a legacy client or a
request-smuggling primitive can, which is why TRACE is the transport half of
Cross-Site Tracing.

The probe sends no body, follows nothing and never chains the echo into
another request.  A server that answers 405/501 is reported ``negative``; one
that answers 200 without echoing is ``negative`` too, because a status alone
does not prove the header came back.
"""
from __future__ import annotations

import uuid

from app.capabilities.base import READ_ONLY, Context, Result, text

NAME = "trace_method_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_CANARY = "X-Udjat-Trace"
_REFUSED = (405, 501)


def run(ctx: Context) -> list[Result]:
    route = ctx.route("trace") or "/"
    url = ctx.url(route)
    token = "udjat" + uuid.uuid4().hex[:10]
    response = ctx.send("TRACE", url,
                        headers={**ctx.headers, _CANARY: token},
                        intent=READ_ONLY)
    status = int(response.get("status") or 0)
    body = text(response)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route could not be reached for TRACE",
            f"TRACE {route}: {response.get('error') or 'no response'}",
            url=url)]
    if status in _REFUSED:
        return [Result(
            NAME, CATEGORY, "negative",
            "TRACE is refused",
            f"TRACE {route}: status={status}", url=url, status=status)]

    echoed = token in body
    evidence = (f"TRACE {route}: status={status}; canary_echo="
                f"{'yes' if echoed else 'no'}; body_bytes={len(body)}")
    if 200 <= status < 300 and echoed:
        return [Result(
            NAME, CATEGORY, "candidate",
            "TRACE echoes the request back",
            evidence + f"; the response repeated the {_CANARY} value, so the "
            "method is enabled and reflects caller headers",
            url=url, status=status, raw={"header": _CANARY})]
    if 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "negative",
            "TRACE answered without echoing the request",
            evidence + "; a 2xx alone does not show that a header came back",
            url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "TRACE did not produce an echo",
        evidence, url=url, status=status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
