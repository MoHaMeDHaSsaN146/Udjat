"""GraphQL depth: does the server cap a recursive selection?

Alias amplification and batching are already measured.  The third cost axis is
nesting: one field selected eight levels deep makes the executor walk the same
resolver chain eight times per object.  A server without a depth or complexity
limit accepts it; a server with one rejects it with a message that names the
limit.

The probe builds the query from the target's own schema, not from a hard-coded
field: it introspects once, finds a cycle of object types whose fields take no
required arguments, and repeats that cycle to a fixed depth.  Introspection
being disabled is a real block — without a schema there is no valid nested
query to send, and guessing one would be noise.  The depth is capped at 8 and
only two requests are made; the cost curve beyond that is not exercised.
"""
from __future__ import annotations

from app.capabilities.base import Context, READ_ONLY, Result, payload, text

NAME = "graphql_depth_probe"
CATEGORY = "API"
MODE = "probe"
INTENT = READ_ONLY

_INTROSPECTION = (
    "query UdjatSchema { __schema { queryType { name } types { name kind "
    "fields { name args { name defaultValue } type { kind name ofType { kind "
    "name ofType { kind name } } } } } } }"
)
_DEPTH = 8
_LIMIT_WORDS = ("depth", "complexity", "too deep", "max depth", "nesting",
                "query is too complex", "exceeds")


def _route(ctx: Context) -> str:
    return ctx.route("graphql", (r"(?i)graphql",), methods=("POST", "GET"))


def _unwrap(node: dict) -> tuple[str, str]:
    while isinstance(node, dict) and node.get("kind") in ("NON_NULL", "LIST"):
        node = node.get("ofType") or {}
    if not isinstance(node, dict):
        return "", ""
    return str(node.get("kind") or ""), str(node.get("name") or "")


def _schema(response: dict) -> dict:
    node = payload(response)
    if not isinstance(node, dict):
        return {}
    data = node.get("data")
    if not isinstance(data, dict):
        return {}
    schema = data.get("__schema")
    return schema if isinstance(schema, dict) else {}


def _cycle(schema: dict) -> tuple[list[str], list[str]]:
    """Return (prefix fields from Query, cycle fields), or ([], []).

    Only fields with no required arguments are followed: a field that demands
    an id cannot be nested without inventing one, and inventing it is exactly
    the target-specific guess this probe avoids.
    """
    query_name = str((schema.get("queryType") or {}).get("name") or "")
    types = {
        str(t.get("name")): t for t in (schema.get("types") or [])
        if isinstance(t, dict) and t.get("kind") == "OBJECT"
    }
    if not query_name or query_name not in types:
        return [], []

    def usable(field: dict) -> tuple[bool, str]:
        args = field.get("args") or []
        if any(not arg.get("defaultValue") for arg in args):
            return False, ""
        kind, name = _unwrap(field.get("type") or {})
        return (kind == "OBJECT" and name in types), name

    def walk(type_name: str, path: list[str], fields: list[str]):
        for field in (types.get(type_name, {}).get("fields") or []):
            ok, target = usable(field)
            if not ok:
                continue
            name = str(field.get("name") or "")
            if not name:
                continue
            if target in path:
                start = path.index(target)
                return fields[:start], fields[start:] + [name]
            found = walk(target, path + [target], fields + [name])
            if found[0] or found[1]:
                return found
        return [], []

    return walk(query_name, [query_name], [])


def _query(prefix: list[str], cycle: list[str], depth: int) -> str:
    # ``depth`` counts nested fields, not repetitions of a possibly longer
    # cycle: a two-field cycle repeated eight times would be sixteen levels.
    repeats = max(1, depth // max(1, len(cycle)))
    selection = "__typename"
    for name in reversed(cycle * repeats):
        selection = f"{name} {{ {selection} }}"
    for name in reversed(prefix):
        selection = f"{name} {{ {selection} }}"
    return "{ " + selection + " }"


def _errors(response: dict) -> list[str]:
    node = payload(response)
    if not isinstance(node, dict):
        return []
    out = []
    for item in node.get("errors") or []:
        if isinstance(item, dict):
            out.append(str(item.get("message") or ""))
    return out


def run(ctx: Context) -> list[Result]:
    route = _route(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No GraphQL route available",
            "profile.routes.graphql or a discovered route whose path names "
            "GraphQL is required; the probe never guesses an endpoint")]
    url = ctx.url(route)

    schema_response = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                               json_body={"query": _INTROSPECTION})
    status = int(schema_response.get("status") or 0)
    if status in (401, 403, 429):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The GraphQL route answered a gate before introspection",
            f"status={status}", url=url, status=status)]
    if not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The introspection request did not answer",
            f"status={status}; error={schema_response.get('error', '-')}",
            url=url, status=status)]

    schema = _schema(schema_response)
    errors = _errors(schema_response)
    if not schema:
        return [Result(
            NAME, CATEGORY, "blocked",
            "Introspection is disabled, so no valid nested query can be built",
            f"status={status}; errors={errors[:3]}", url=url, status=status)]

    prefix, cycle = _cycle(schema)
    if not cycle:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The schema has no recursive object field without required arguments",
            "a depth probe needs a cycle it can repeat; building one from "
            "required arguments would be a guess", url=url, status=status)]

    shallow = _query(prefix, cycle, 1)
    deep = _query(prefix, cycle, _DEPTH)
    base = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                    json_body={"query": shallow})
    base_status = int(base.get("status") or 0)
    base_errors = _errors(base)
    if not 200 <= base_status < 300 or base_errors:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The one-level selection did not execute, so depth cannot be compared",
            f"status={base_status}; errors={base_errors[:3]}; query={shallow[:200]}",
            url=url, status=base_status)]

    deep_response = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                             json_body={"query": deep})
    deep_status = int(deep_response.get("status") or 0)
    deep_errors = _errors(deep_response)
    evidence = (f"depth 1: status={base_status} errors=0; "
                f"depth {_DEPTH}: status={deep_status} "
                f"errors={len(deep_errors)}; cycle={'->'.join(cycle)}; "
                f"prefix={'->'.join(prefix) or '(root)'}; "
                f"bytes={len(text(deep_response).encode())}")

    if deep_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The deep selection could not be sent",
            f"{deep_response.get('error') or 'no response'}", url=url)]
    if deep_errors:
        joined = " ".join(deep_errors).lower()
        if any(word in joined for word in _LIMIT_WORDS):
            return [Result(
                NAME, CATEGORY, "negative",
                "The server rejected the deep selection with a depth/complexity limit",
                evidence + f"; message={deep_errors[0][:160]!r}", url=url,
                status=deep_status)]
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The deep selection failed for a reason unrelated to depth",
            evidence + f"; message={deep_errors[0][:160]!r}", url=url,
            status=deep_status)]
    if 400 <= deep_status < 500:
        return [Result(
            NAME, CATEGORY, "negative",
            "The server refused the deep selection at the HTTP layer",
            evidence, url=url, status=deep_status)]
    return [Result(
        NAME, CATEGORY, "candidate",
        f"A {_DEPTH}-level recursive selection was accepted without a depth error",
        evidence + "; the executor walked the cycle at every level, so nesting "
        "is not capped at this depth — the cost curve beyond it is not measured",
        url=url, status=deep_status,
        raw={"depth": _DEPTH, "cycle": cycle, "prefix": prefix,
             "query": deep})]
