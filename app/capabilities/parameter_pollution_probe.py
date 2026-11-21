"""HTTP parameter pollution, read from the response the application returns.

A parameter is sent three times: with value A, with value B, and twice in one
request.  What the third response echoes tells you how the stack parses a
duplicate name:

* both values present  -> the components concatenate or split the pair, which
  is the precondition for a filter and a handler disagreeing -> ``candidate``;
* only the second      -> last-occurrence semantics, one value used;
* only the first       -> first-occurrence semantics, one value used.

The last two are ``negative`` on purpose.  The OWASP test case says a single
input used by a single component is not a vulnerability, and a detector that
called every duplicate parameter a finding would be wrong on most stacks.
``candidate`` is the honest ceiling without a security control to bypass.

GET only, three requests, no body stored.
"""
from __future__ import annotations

import uuid

from app.capabilities._query import resolve, with_duplicate, with_value
from app.capabilities.base import Context, Result, text

NAME = "parameter_pollution_probe"
CATEGORY = "INPVAL"
MODE = "probe"


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "parameter_pollution")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No query parameter available for the pollution test",
            "profile.routes.parameter_pollution (path + param) or a discovered "
            "GET route with a query string is required")]
    url = ctx.url(path)
    token_a = "udjat-hpp-a-" + uuid.uuid4().hex[:8]
    token_b = "udjat-hpp-b-" + uuid.uuid4().hex[:8]
    first = ctx.get(with_value(url, param, token_a), headers=ctx.headers)
    second = ctx.get(with_value(url, param, token_b), headers=ctx.headers)
    both = ctx.get(with_duplicate(url, param, token_a, token_b),
                   headers=ctx.headers)
    if int(both.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The parameter could not be reached",
            f"{param}: {both.get('error') or 'no response'}", url=url)]

    body_first = text(first)
    body_second = text(second)
    body_both = text(both)
    if token_a not in body_first or token_b not in body_second:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The parameter is not reflected, so its parsing cannot be read",
            f"{param}: single values were not echoed "
            f"(first={first.get('status')}, second={second.get('status')}); "
            f"duplicate={both.get('status')}",
            url=url, status=int(both.get("status") or 0))]

    saw_a = token_a in body_both
    saw_b = token_b in body_both
    evidence = (f"{param}: duplicate request echoed "
                f"first={saw_a} second={saw_b}; "
                f"status={first.get('status')}/{second.get('status')}/"
                f"{both.get('status')}")
    if saw_a and saw_b:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A duplicate parameter reaches the application as more than one value",
            evidence + "; the two values are concatenated or split across "
            "components, which is the precondition for a filter bypass",
            url=with_duplicate(url, param, token_a, token_b),
            status=int(both.get("status") or 0),
            raw={"param": param, "first_wins": saw_a, "second_wins": saw_b})]
    if saw_b and not saw_a:
        return [Result(
            NAME, CATEGORY, "negative",
            "The last occurrence wins; a single value is used",
            evidence + "; last-occurrence semantics", url=url,
            status=int(both.get("status") or 0))]
    if saw_a and not saw_b:
        return [Result(
            NAME, CATEGORY, "negative",
            "The first occurrence wins; a single value is used",
            evidence + "; first-occurrence semantics", url=url,
            status=int(both.get("status") or 0))]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "Neither value reached the duplicate response",
        evidence + "; the parameter may be dropped when repeated", url=url,
        status=int(both.get("status") or 0))]
