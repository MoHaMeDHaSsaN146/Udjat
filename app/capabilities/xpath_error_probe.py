"""Does a quote in a parameter reach an XPath parser?

Error-based only. Three GETs with the same parameter: the value as it was, a
random token, and that token with a single quote. A parser error that appears
for the quote and **not** for the other two is a ``candidate``: the value
reached an XPath expression. No boolean, arithmetic or node-selection payload is
sent, nothing is extracted, and the probe never tries to prove what the
expression selects.

A marker that also appears for the plain token is a generic error page, and is
reported as ``inconclusive`` — the quote is not what caused it.

GET only, three requests, no body stored.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "xpath_error_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_MARKER = re.compile(
    r"(?i)(xpathexception|invalid\s+xpath|xpath\s+syntax|xmlxpath|"
    r"system\.xml\.xpath|javax\.xml\.xpath|jaxen|xpathfactory|"
    r"simplexmlelement::xpath|msxml.*xpath)")
_GATE = (301, 302, 303, 307, 308, 401, 403, 429)


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "xpath")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No query parameter available for the XPath test",
            "profile.routes.xpath (path + param) or a discovered GET route "
            "with a query string is required")]
    url = ctx.url(path)
    token = uuid.uuid4().hex[:8]
    attempts: list[tuple[str, int, str]] = []
    for label, value in (("baseline", f"udjat{token}"),
                         ("control", f"udjat{token}mark"),
                         ("quote", f"udjat{token}'")):
        response = ctx.get(with_value(url, param, value), headers=ctx.headers)
        status = int(response.get("status") or 0)
        body = text(response)
        if status == 0:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The parameter could not be reached",
                f"{param}: {response.get('error') or 'no response'}", url=url)]
        if status in _GATE or status >= 500 and not _MARKER.search(body):
            if label == "baseline":
                return [Result(
                    NAME, CATEGORY, "blocked",
                    "The parameter answered a redirect or a gate",
                    f"{param}: status={status}", url=url, status=status)]
            attempts.append((label, status, "gate"))
            continue
        attempts.append((label, status,
                         "marker" if _MARKER.search(body) else "plain"))
    seen = {label: state for label, _status, state in attempts}
    evidence = (f"{param}: " +
                ", ".join(f"{label}={status}/{state}"
                          for label, status, state in attempts))
    if seen.get("quote") == "marker" and seen.get("control") != "marker" \
            and seen.get("baseline") != "marker":
        return [Result(
            NAME, CATEGORY, "candidate",
            "A single quote produced an XPath parser error",
            evidence + "; the same marker is absent from the control and the "
            "baseline, so the quote is what reached the parser — the "
            "expression itself is not explored",
            url=with_value(url, param, f"udjat{token}'"), status=0,
            raw={"param": param, "marker": "quote-only"})]
    if seen.get("control") == "marker" or seen.get("baseline") == "marker":
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The parser error appears without the quote too",
            evidence + "; a page that always carries the marker cannot show "
            "what the quote changed", url=url)]
    return [Result(
        NAME, CATEGORY, "negative",
        "No XPath parser error followed the quote",
        evidence, url=url)]
