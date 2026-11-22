"""Does a GraphQL endpoint leak schema names through field suggestions?

Introspection can be disabled and the API still answers a misspelled field with
``Did you mean 'productInformation'?`` — the Apollo-style suggestion feature.
That error is a schema oracle: it names valid fields without introspection and
works on the endpoints ``graphql_depth_probe`` has to give up on.

The probe sends one valid selection (``{ __typename }``) to prove the endpoint
executes, then one intentionally unknown field.  A suggestion in the error, or
a ``suggestions`` array in the payload, is a ``candidate``.  A generic
``Cannot query field`` error is ``negative``.  Both are read-only queries; no
mutation is built, and nothing from the schema is executed.

Two POSTs, no introspection required.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, READ_ONLY, Result, payload, text

NAME = "graphql_suggestion_probe"
CATEGORY = "API"
MODE = "probe"
INTENT = READ_ONLY

_UNKNOWN_FIELD = "udjatNoSuchField"
_SUGGEST = re.compile(
    r"""did you mean\s+['"]?([A-Za-z_][A-Za-z0-9_]*)""", re.I)


def _route(ctx: Context) -> str:
    return ctx.route("graphql", (r"(?i)graphql",), methods=("POST", "GET"))


def _messages(response: dict) -> list[str]:
    node = payload(response)
    if not isinstance(node, dict):
        return []
    out: list[str] = []
    for item in node.get("errors") or []:
        if isinstance(item, dict):
            message = str(item.get("message") or "")
            if message:
                out.append(message)
            extensions = item.get("extensions")
            if isinstance(extensions, dict):
                for suggested in extensions.get("suggestions") or []:
                    if isinstance(suggested, str) and suggested:
                        out.append(f"did you mean '{suggested}'")
    return out


def _suggestions(messages: list[str], response: dict) -> list[str]:
    found: list[str] = []
    for message in messages:
        for match in _SUGGEST.findall(message):
            if match not in found:
                found.append(match)
    node = payload(response)
    if isinstance(node, dict):
        for suggested in node.get("suggestions") or []:
            if isinstance(suggested, str) and suggested not in found:
                found.append(suggested)
    return found


def run(ctx: Context) -> list[Result]:
    route = _route(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No GraphQL route available",
            "profile.routes.graphql or a discovered route whose path names "
            "GraphQL is required; the probe never guesses an endpoint")]
    url = ctx.url(route)

    control = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                       json_body={"query": "{ __typename }"})
    status = int(control.get("status") or 0)
    if status in (401, 403, 429):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The GraphQL route answered a gate before the control query",
            f"{route}: status={status}", url=url, status=status)]
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The GraphQL route could not be reached",
            f"{route}: {control.get('error') or 'no response'}", url=url)]
    control_messages = _messages(control)
    if not 200 <= status < 300 or control_messages:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The control query did not execute, so a suggestion cannot be read",
            f"{route}: status={status}; errors={control_messages[:2]}",
            url=url, status=status)]

    probe = ctx.send("POST", url, headers=ctx.headers, intent=INTENT,
                     json_body={"query": "{ " + _UNKNOWN_FIELD + " }"})
    probe_status = int(probe.get("status") or 0)
    if probe_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The unknown-field query could not be sent",
            f"{route}: {probe.get('error') or 'no response'}", url=url)]
    messages = _messages(probe)
    suggestions = _suggestions(messages, probe)
    evidence = (f"{route}: control={status}, probe={probe_status}, "
                f"errors={len(messages)}, suggestions={len(suggestions)}")
    if suggestions:
        return [Result(
            NAME, CATEGORY, "candidate",
            "GraphQL field suggestions leak schema names",
            evidence + f"; example fields: {', '.join(suggestions[:5])}; "
            "the endpoint names valid fields even though no schema was "
            "requested",
            url=url, status=probe_status,
            raw={"suggestions": suggestions[:20]})]
    if any("cannot query field" in message.lower()
           or "unknown field" in message.lower() for message in messages):
        return [Result(
            NAME, CATEGORY, "negative",
            "The unknown field is rejected without a suggestion",
            evidence + f"; message={messages[0][:160]!r}", url=url,
            status=probe_status)]
    if not messages:
        return [Result(
            NAME, CATEGORY, "negative",
            "The endpoint accepted an unknown field silently",
            evidence + f"; bytes={len(text(probe))}", url=url,
            status=probe_status)]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The error message is not a field-suggestion error",
        evidence + f"; message={messages[0][:160]!r}", url=url,
        status=probe_status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
