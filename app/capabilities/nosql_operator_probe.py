"""Does a NoSQL operator in one query parameter widen the result set?

Read-only, three GETs against a search route. The baseline searches for a
random token; the control searches for the token with a suffix that cannot
match; the probe adds ``param[$ne]=<token>``, the bracket form a PHP/Express
query parser turns into an operator document instead of a string.

A ``candidate`` needs a countable result set and all three relations:

* the baseline returns at least one result,
* the control returns none,
* the operator returns strictly more results than the baseline.

That shows the operator changed how the value was interpreted, without
extracting anything and without touching an authentication route (a login
operator test is AUTHN-critical and stays a manual check). A response without
a countable list or ``count``/``total`` field is ``blocked`` — not guessed
from body length.
"""
from __future__ import annotations

import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, payload

NAME = "nosql_operator_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_COUNT_KEYS = ("count", "total", "totalCount", "total_count", "numFound",
               "num_found")
_LIST_KEYS = ("items", "results", "data", "rows", "records", "docs")
_GATE = (401, 403, 429)


def _measure(resp: dict) -> tuple[int, str]:
    """Return ``(count, where)`` or ``(-1, "")`` when the shape is uncountable."""
    node = payload(resp)
    if isinstance(node, list):
        return len(node), "list"
    if isinstance(node, dict):
        for key in _COUNT_KEYS:
            value = node.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return int(value), key
        for key in _LIST_KEYS:
            value = node.get(key)
            if isinstance(value, list):
                return len(value), f"{key}[]"
    return -1, ""


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "nosql")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No query parameter available for the NoSQL operator test",
            "profile.routes.nosql (path + param) or a discovered GET route "
            "with a query string is required")]
    url = ctx.url(path)
    token = "udjat" + uuid.uuid4().hex[:10]

    attempts: list[tuple[str, int, int, str]] = []
    for label, target in (
            ("baseline", with_value(url, param, token)),
            ("operator", with_value(url, param + "[$ne]", token)),
            ("operator-regex", with_value(url, param + "[$regex]", ".*")),
            ("control", with_value(url, param, token + "-nosuch"))):
        response = ctx.get(target, headers=ctx.headers)
        status = int(response.get("status") or 0)
        if status == 0:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The search route could not be reached",
                f"{label}: {response.get('error') or 'no response'}", url=url)]
        if status in _GATE:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The search route answered a gate",
                f"{label}: status={status}", url=url, status=status)]
        count, where = _measure(response)
        attempts.append((label, status, count, where))

    baseline, operator, operator_regex, control = attempts
    if baseline[2] < 0 or operator[2] < 0 or operator_regex[2] < 0 \
            or control[2] < 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The response does not expose a countable result set",
            ", ".join(f"{label}={status}" for label, status, _c, _w in attempts)
            + "; no list or count/total field to compare", url=url)]
    widened = max(operator[2], operator_regex[2])
    evidence = (f"{param}: baseline={baseline[2]}, operator[$ne]={operator[2]}, "
                f"operator[$regex]={operator_regex[2]}, control={control[2]} "
                f"({operator[3] or baseline[3]})")
    if baseline[2] <= 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The baseline search returned nothing",
            evidence + "; an empty result set cannot show widening", url=url)]
    if control[2] > 0:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The control search also matched, so the count does not track the query",
            evidence, url=url)]
    if widened > baseline[2]:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A bracket operator widened the search beyond the literal token",
            evidence + "; the control matches nothing and an operator matches "
            "more than the baseline, so the value reached a query parser as an "
            "operator; no document was extracted",
            url=url, status=operator[1],
            raw={"param": param, "counts": {"baseline": baseline[2],
                                            "operator": operator[2],
                                            "operator_regex": operator_regex[2],
                                            "control": control[2]}})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The operator did not widen the result set",
        evidence + "; the value was treated literally", url=url,
        status=operator[1], raw={"param": param})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
