"""Is an ESI marker inside a word processed by the edge?

Edge Side Includes are evaluated by a cache in front of the application.  The
cheapest proof that the edge parses ESI is a marker that changes the text around
it: ``udjat<!--esi-->mark`` comes back as ``udjatmark`` when the tag is consumed,
and comes back byte-identical when it is not.

This probe sends only that marker.  It never sends ``<esi:include>``, never a
URL, never a cookie variable — those fetch remote content or read the request's
own headers, and both are a separate, manual step.

* the two halves join -> the edge evaluates ESI -> ``candidate``;
* the tag comes back literally -> ``negative``;
* the marker is not reflected at all -> ``inconclusive``.

GET only, one request, no body stored.
"""
from __future__ import annotations

import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "esi_marker_probe"
CATEGORY = "INPVAL"
MODE = "probe"

MARKER = "<!--esi-->"


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "esi_marker")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No query parameter available for the ESI test",
            "profile.routes.esi_marker (path + param) or a discovered GET route "
            "with a query string is required")]
    url = ctx.url(path)
    token = uuid.uuid4().hex[:8]
    payload = f"udjat{token}{MARKER}mark{token}"
    joined = f"udjat{token}mark{token}"
    response = ctx.get(with_value(url, param, payload), headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The parameter could not be reached",
            f"{param}: {response.get('error') or 'no response'}", url=url)]
    body = text(response)
    evidence = (f"{param}: status={status}, literal={MARKER in body}, "
                f"joined={joined in body}")
    if joined in body:
        return [Result(
            NAME, CATEGORY, "candidate",
            "An ESI marker inside a word was consumed by the edge",
            evidence + "; the cache evaluates ESI, so a tag that fetches a URL "
            "would be evaluated too — that step is manual and out of scope here",
            url=with_value(url, param, payload), status=status,
            raw={"param": param, "esi": True})]
    if MARKER in body:
        return [Result(
            NAME, CATEGORY, "negative",
            "The marker comes back literally; the edge does not evaluate ESI",
            evidence, url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The marker is not reflected, so nothing can be read",
        evidence, url=url, status=status)]
