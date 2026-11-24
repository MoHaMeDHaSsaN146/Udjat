"""Does the application concatenate a repeated parameter instead of choosing one?

When a request carries ``?q=a&q=b`` every stack must pick a winner: PHP takes the
last, ASP.NET joins with a comma, some frameworks take the first, and a few pass
both values into the same variable.  The last case is the dangerous one — a
value the framework hands to a filter as one string can be split by whatever
component reads it next.

Read-only: two GETs of the same route, the first with one value, the second with
the same value plus a distinct second one.  Nothing is submitted, no body is
written.  A ``candidate`` means the second response carries both markers at
once, which is the concatenation shape; a framework that picks one value is
``negative`` and says which value it kept.
"""
from __future__ import annotations

import secrets
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "hpp_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_DEFAULT_PARAM = "q"


def _param(ctx: Context) -> tuple[str, str]:
    """(route, parameter) — the profile wins, else the first discovered one."""
    route = ctx.route("hpp") or "/"
    explicit = ctx.field("hpp_param") or ctx.setting("hpp_param") or ""
    if explicit:
        return route, str(explicit)
    for row in ctx.routes:
        query = str(row.get("query") or "")
        for name in urllib.parse.parse_qs(query):
            return str(row.get("path") or route), name
        if "?" in str(row.get("path") or ""):
            base, _, query = str(row["path"]).partition("?")
            for name in urllib.parse.parse_qs(query):
                return base, name
    return route, _DEFAULT_PARAM


def _with(url: str, param: str, values: list[str]) -> str:
    separator = "&" if "?" in url else "?"
    pairs = "&".join(f"{urllib.parse.quote(param)}="
                     f"{urllib.parse.quote(value, safe='')}" for value in values)
    return f"{url}{separator}{pairs}"


def run(ctx: Context) -> list[Result]:
    route, param = _param(ctx)
    base_url = ctx.url(route)
    first = "udjat" + secrets.token_hex(4)
    second = "udjat" + secrets.token_hex(4)

    single = ctx.get(_with(base_url, param, [first]))
    repeated = ctx.get(_with(base_url, param, [first, second]))
    statuses = (int(single.get("status") or 0), int(repeated.get("status") or 0))
    if 0 in statuses:
        return [Result(
            NAME, CATEGORY, "blocked", "The route could not be fetched twice",
            f"GET {route}?{param}=…: statuses={statuses}; "
            f"{single.get('error') or repeated.get('error') or 'no response'}",
            url=base_url)]

    single_body = text(single)
    repeated_body = text(repeated)
    evidence = (f"GET {route}?{param}=<a> and ?{param}=<a>&{param}=<b>: "
                f"statuses={statuses}; single_reflects_a={first in single_body}; "
                f"repeated_reflects_a={first in repeated_body}; "
                f"repeated_reflects_b={second in repeated_body}")
    if first not in repeated_body and second not in repeated_body:
        return [Result(
            NAME, CATEGORY, "negative",
            "The response does not echo the parameter",
            evidence + "; without a reflection there is nothing to compare, "
            "so this route cannot show the concatenation shape",
            url=base_url, status=statuses[0])]
    if first in repeated_body and second in repeated_body:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A repeated parameter is concatenated instead of resolved",
            evidence + "; both values appear in one response, so a filter that "
            "reads the joined string and a component that splits it again can "
            "disagree about the value",
            url=base_url, status=statuses[0],
            raw={"param": param, "shape": "concatenated"})]
    kept = "second" if second in repeated_body else "first"
    return [Result(
        NAME, CATEGORY, "negative",
        f"The application kept the {kept} value",
        evidence + f"; one value wins, which is an unambiguous parse",
        url=base_url, status=statuses[0], raw={"param": param, "kept": kept})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
