"""Is this response passing through an edge that speaks ESI?

Edge Side Includes let a surrogate assembler a page from fragments, which means
an ``<esi:include>`` that reaches the edge is a server-side fetch performed with
the surrogate's network position.  Detecting that surface does **not** require
sending a directive: an ESI-aware edge advertises itself in the response it
already returns — ``Surrogate-Control``, ``X-ESI``, ``Edge-Control``, or a
``<esi:include>``/``<!--esi`` fragment left in the body by a partial assembly.

Read-only and deliberately inert: one GET, no directive injected.  A hit is a
``candidate`` that says the edge exists; whether it *evaluates* what a client
sends is the operator's manual step, because sending the tag would be an
outbound fetch on the target's behalf.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "esi_surface_probe"
CATEGORY = "CONFIG"
MODE = "probe"

# Header names an ESI-capable edge uses to describe its assembly behaviour.
_SIGNAL_HEADERS = ("surrogate-control", "x-esi", "edge-control", "x-esi-version")

# A fragment that survived into the body: either an include/eval directive or
# the comment form older assemblers accepted.
_DIRECTIVE = re.compile(r"<esi:(?:include|eval|vars|assign)\b|<!--esi\b", re.I)

_MAX_HEADER = 160


def _signal(value: str) -> str:
    """First line of a header value, bounded — enough to identify the vendor."""
    return str(value).strip().splitlines()[0][:_MAX_HEADER]


def run(ctx: Context) -> list[Result]:
    route = ctx.route("esi") or "/"
    url = ctx.url(route)
    response = ctx.get(url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be fetched",
            f"GET {route}: {response.get('error') or 'no response'}", url=url)]

    headers = response.get("headers") or {}
    found: list[str] = []
    for name in _SIGNAL_HEADERS:
        value = str(headers.get(name) or "").strip()
        if value:
            found.append(f"{name}: {_signal(value)}")
    if _DIRECTIVE.search(text(response)):
        found.append("esi-directive in body")

    evidence = f"GET {route}: status={status}; signals={len(found)}"
    if not found:
        return [Result(
            NAME, CATEGORY, "negative",
            "No ESI signal in the response",
            evidence + "; the page is not served by an ESI-aware edge that "
            "advertises itself", url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "candidate",
        "The response comes from an ESI-aware edge",
        evidence + "; " + "; ".join(found) + "; an <esi:include> that reaches "
        "this edge is a fetch the client did not make, so whether it evaluates "
        "client input is the manual step",
        url=url, status=status,
        raw={"signals": found})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
