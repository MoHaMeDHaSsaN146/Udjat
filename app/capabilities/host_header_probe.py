"""Is an attacker-chosen host reflected into a link the page hands out?

Read-only. The declared route is read four times: plain, with the canary in
``X-Forwarded-Host``, and with the same canary in an unrelated control header.
A canary that appears in the body or in ``Location`` only for the forwarding
header is a ``candidate``; one that also appears for the control is a page that
reflects any header and is reported ``inconclusive``. The ``Host`` override is
read as a third shape. No redirect is followed and no reset is sent.
"""
from __future__ import annotations

import uuid

from app.capabilities.base import Context, Result, text

NAME = "host_header_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_HINTS = (r"reset|account|invite|share|link|redirect|login",)


def _reflects(response: dict, canary: str) -> bool:
    if canary in text(response):
        return True
    location = str((response.get("headers") or {}).get("location") or "")
    return canary in location


def run(ctx: Context) -> list[Result]:
    route = ctx.route("host_header", _HINTS) or "/"
    url = ctx.url(route)
    canary = "udjat" + uuid.uuid4().hex[:8] + ".invalid"

    baseline = ctx.get(url, headers=ctx.headers)
    if int(baseline.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The declared route could not be reached",
            f"GET {route}: {baseline.get('error') or 'no response'}", url=url)]
    if _reflects(baseline, canary):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The canary is already present without any header",
            f"GET {route} carries {canary} in its baseline answer", url=url)]

    forwarded = ctx.get(url, headers={**ctx.headers,
                                      "X-Forwarded-Host": canary})
    control = ctx.get(url, headers={**ctx.headers, "X-Udjat-Control": canary})
    host = ctx.get(url, headers={**ctx.headers, "Host": canary})

    shapes = {"x-forwarded-host": forwarded, "host": host}
    fired = [name for name, response in shapes.items()
             if _reflects(response, canary)]
    control_hit = _reflects(control, canary)
    evidence = (f"GET {route}: baseline={baseline.get('status')}/"
                f"{'canary' if _reflects(baseline, canary) else 'clean'}, "
                f"xfh={forwarded.get('status')}/"
                f"{'canary' if _reflects(forwarded, canary) else 'clean'}, "
                f"host={host.get('status')}/"
                f"{'canary' if _reflects(host, canary) else 'clean'}, "
                f"control={control.get('status')}/"
                f"{'canary' if control_hit else 'clean'}")

    if fired and control_hit:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The canary is reflected through an unrelated header too",
            evidence + "; a page that prints any caller header cannot show "
            "which one the application trusted", url=url)]
    if not fired:
        return [Result(
            NAME, CATEGORY, "negative",
            "Neither host shape was reflected",
            evidence, url=url)]
    first = shapes[fired[0]]
    location = str((first.get("headers") or {}).get("location") or "")
    return [Result(
        NAME, CATEGORY, "candidate",
        "An attacker-chosen host reached a link on the page",
        evidence + f"; reflected via {', '.join(fired)}"
        + (" in the Location header" if canary in location else
           " in the response body")
        + ", and not through the control header", url=url,
        status=int(first.get("status") or 0),
        raw={"shapes": fired, "in_location": canary in location})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
