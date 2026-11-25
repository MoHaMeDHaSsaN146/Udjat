"""Does a GraphQL endpoint answer the introspection query?

Introspection is a development feature: it publishes every type, field,
argument and enum the schema has.  Disabled in production, it is one POST away
from a complete map of the API.  The probe sends the smallest standard query
(``{__schema{queryType{name}}}``) and reads the answer:

* a ``data.__schema`` object with a ``queryType`` -> ``confirmed``;
* a 200 whose ``errors`` mention introspection being disabled -> ``negative``;
* a non-JSON or non-GraphQL answer -> ``negative`` with the status recorded.

One POST with ``READ_ONLY`` intent: an introspection query cannot mutate, and
no field from the schema is executed.  No GET fallback is sent — a GET with a
query string is the same request in a different envelope and adds nothing.
"""
from __future__ import annotations

from app.capabilities.base import Context, READ_ONLY, Result, payload, text

NAME = "graphql_introspection_probe"
CATEGORY = "API"
MODE = "probe"
INTENT = READ_ONLY
ANONYMOUS = True

_QUERY = "{__schema{queryType{name} types{name}}}"


def run(ctx: Context) -> list[Result]:
    path = ctx.route("graphql", (r"(?i)graphql",), methods=("POST", "GET"))
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No GraphQL endpoint is known",
            "profile.routes.graphql or a discovered route whose path mentions "
            "graphql is required")]
    url = ctx.url(path)
    response = ctx.send("POST", url, json_body={"query": _QUERY},
                        headers=ctx.headers, intent=INTENT)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The GraphQL endpoint could not be reached",
            f"POST {path}: {response.get('error') or 'no response'}", url=url)]
    node = payload(response)
    if isinstance(node, dict):
        data = node.get("data")
        if isinstance(data, dict) and isinstance(data.get("__schema"), dict):
            schema = data["__schema"]
            query_type = str((schema.get("queryType") or {}).get("name") or "")
            types = schema.get("types") or []
            return [Result(
                NAME, CATEGORY, "confirmed",
                "The endpoint answers the introspection query",
                f"POST {path}: status={status}; data.__schema present; "
                f"queryType={query_type or 'unknown'}; {len(types)} types named",
                url=url, status=status,
                raw={"query_type": query_type, "types": len(types)})]
        errors = node.get("errors") or []
        message = "; ".join(str((e or {}).get("message") or "")[:80]
                            for e in errors if isinstance(e, dict))
        return [Result(
            NAME, CATEGORY, "negative",
            "The endpoint answers, but not with a schema",
            f"POST {path}: status={status}; errors: {message or 'none'}",
            url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "The answer is not a GraphQL JSON document",
        f"POST {path}: status={status}; body starts with "
        f"{text(response)[:60]!r}", url=url, status=status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
