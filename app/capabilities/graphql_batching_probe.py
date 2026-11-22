"""Does the GraphQL endpoint execute an array of operations in one request?

Query batching turns one HTTP request into N resolver runs.  It is not a
finding by itself; it is the primitive that lets a rate limit, a cost limit or
an audit log count one request while the server does N.  The probe sends one
operation, then the same operation twice inside a JSON array, and compares.

* single works, array executes both entries -> ``candidate``
* single works, array is rejected -> ``negative``
* single does not answer with data -> ``blocked`` (the route is wrong, not the
  batching)

Two POSTs, a fixed `{__typename}` selection, no introspection dump and nothing
stored.
"""
from __future__ import annotations

from app.capabilities.base import Context, READ_ONLY, Result, payload, text

NAME = "graphql_batching_probe"
CATEGORY = "INFO"
MODE = "probe"
INTENT = READ_ONLY

_QUERY = "{__typename}"
_BATCH = [{"query": _QUERY}, {"query": _QUERY}]


def _route(ctx: Context) -> str:
    return ctx.route("graphql", (r"(?i)graphql",), methods=("POST", "GET"))


def _answered(response: dict) -> bool:
    if not 200 <= int(response.get("status") or 0) < 300:
        return False
    return "__typename" in text(response)


def run(ctx: Context) -> list[Result]:
    route = _route(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No GraphQL route available",
            "profile.routes.graphql or a discovered route whose path names "
            "GraphQL is required; the probe never guesses an endpoint")]
    url = ctx.url(route)
    single = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                      json_body={"query": _QUERY})
    if int(single.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The GraphQL route was unreachable",
            f"{single.get('error') or 'no response'}", url=url)]
    if int(single.get("status") or 0) in (401, 403, 429):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The GraphQL route answered a gate",
            f"POST {route}: status={single.get('status')}", url=url,
            status=int(single.get("status") or 0))]
    if not _answered(single):
        return [Result(
            NAME, CATEGORY, "negative",
            "A single GraphQL operation did not return data",
            f"POST {route}: status={single.get('status')}; "
            "the endpoint did not execute a plain __typename selection",
            url=url, status=int(single.get("status") or 0))]
    batched = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                       json_body=_BATCH)
    status = int(batched.get("status") or 0)
    node = payload(batched)
    executed = (isinstance(node, list) and len(node) == len(_BATCH)
                and all(isinstance(item, dict) and "data" in item
                        for item in node))
    evidence = (f"single=200/__typename; array status={status}; "
                f"entries={len(node) if isinstance(node, list) else 'not-a-list'}")
    if executed:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The endpoint executed a batched array of GraphQL operations",
            evidence + "; one request carried two operations, so a per-request "
            "limit undercounts the work — the batch size itself is not "
            "exercised further",
            url=url, status=status, raw={"batch": len(_BATCH)})]
    if 400 <= status < 500:
        return [Result(
            NAME, CATEGORY, "negative",
            "The endpoint rejected the batched array",
            evidence, url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The batched response did not carry one result per operation",
        evidence + "; a 2xx that is not a list is neither acceptance nor a "
        "rejection", url=url, status=status)]
