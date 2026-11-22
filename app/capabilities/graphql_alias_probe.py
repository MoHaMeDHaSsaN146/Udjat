"""Does one GraphQL request evaluate the same field under three aliases?

Aliases multiply the resolver work in a single operation.  At scale that is a
denial-of-service primitive, so this probe never builds that load: it compares
one alias with three, and reports only whether the endpoint accepted the
amplification and how much the response grew.  Three `__typename` selections
are the cheapest possible field; no nested field, fragment or list is used.

* one alias and three aliases both answer, and the response grows with the
  alias count -> ``candidate`` (amplification accepted; the cost curve is not
  measured here)
* the three-alias query is rejected or returns one field -> ``negative``
* the one-alias baseline does not answer -> ``blocked``

Two POSTs; the response size and elapsed time are recorded, no body is stored.
"""
from __future__ import annotations

import time

from app.capabilities.base import Context, READ_ONLY, Result, payload, text

NAME = "graphql_alias_probe"
CATEGORY = "INFO"
MODE = "probe"
INTENT = READ_ONLY

_ALIASES = ("a", "b", "c")
_BASELINE = "{ a: __typename }"
_AMPLIFIED = "{ " + " ".join(f"{alias}: __typename" for alias in _ALIASES) + " }"


def _route(ctx: Context) -> str:
    return ctx.route("graphql", (r"(?i)graphql",), methods=("POST", "GET"))


def _fields(response: dict) -> set[str]:
    node = payload(response)
    if isinstance(node, dict):
        data = node.get("data")
        if isinstance(data, dict):
            return set(data)
    return set()


def run(ctx: Context) -> list[Result]:
    route = _route(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No GraphQL route available",
            "profile.routes.graphql or a discovered route whose path names "
            "GraphQL is required; the probe never guesses an endpoint")]
    url = ctx.url(route)
    started = time.monotonic()
    base = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                    json_body={"query": _BASELINE})
    base_ms = round((time.monotonic() - started) * 1000, 2)
    if int(base.get("status") or 0) in (401, 403, 429):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The GraphQL route answered a gate",
            f"status={base.get('status')}", url=url,
            status=int(base.get("status") or 0))]
    if not 200 <= int(base.get("status") or 0) < 300 or not _fields(base):
        return [Result(
            NAME, CATEGORY, "negative",
            "The one-alias baseline did not return data",
            f"status={base.get('status')}; the endpoint did not execute a "
            "single-aliased __typename selection", url=url,
            status=int(base.get("status") or 0))]
    base_bytes = len(text(base).encode())
    started = time.monotonic()
    amplified = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                         json_body={"query": _AMPLIFIED})
    amp_ms = round((time.monotonic() - started) * 1000, 2)
    status = int(amplified.get("status") or 0)
    fields = _fields(amplified)
    amp_bytes = len(text(amplified).encode())
    evidence = (f"one alias={base_bytes}B/{base_ms}ms; three aliases="
                f"{amp_bytes}B/{amp_ms}ms; status={status}; "
                f"fields={sorted(fields)}")
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The amplified query could not be sent",
                       f"{amplified.get('error') or 'no response'}", url=url)]
    if 400 <= status < 500:
        return [Result(
            NAME, CATEGORY, "negative",
            "The endpoint rejected the three-alias selection",
            evidence, url=url, status=status)]
    if set(_ALIASES) <= fields and amp_bytes >= base_bytes * 1.5:
        return [Result(
            NAME, CATEGORY, "candidate",
            "Three aliases were evaluated in one request",
            evidence + "; the response grew with the alias count, so resolver "
            "work scales per request — only three aliases were sent, the "
            "amplification factor is not exercised", url=url, status=status,
            raw={"aliases": list(_ALIASES), "base_bytes": base_bytes,
                 "amplified_bytes": amp_bytes, "base_ms": base_ms,
                 "amplified_ms": amp_ms})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The three-alias selection did not amplify the response",
        evidence + "; either the aliases were collapsed or the route answered "
        "without evaluating them", url=url, status=status)]
