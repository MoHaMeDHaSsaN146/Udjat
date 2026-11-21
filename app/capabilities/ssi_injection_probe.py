"""Server-side includes: does a directive in user input get evaluated?

When a page is assembled by a server that still honours SSI, a value containing
``<!--#echo var="DATE_LOCAL" -->`` is executed rather than printed, and the same
mechanism reaches ``#include`` and ``#exec``.  This probe sends only the
``echo`` form and reads what comes back: an evaluated date proves the directive
ran, and that is the whole finding.

The probe is framed (``udjat`` before the directive, ``mark`` after it) so the
check reads the exact span the directive occupied instead of searching the page
for a date that may already be there.

GET only, one request, no body stored.  ``#include``/``#exec`` are never sent:
they read files or run commands.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "ssi_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_DIRECTIVE = '<!--#echo var="DATE_LOCAL" -->'
_ESCAPED = ("&lt;!--#echo var=&quot;DATE_LOCAL&quot; --&gt;")
_LOOKS_LIKE_TIME = re.compile(
    r"(\d{1,2}:\d{2}|mon|tue|wed|thu|fri|sat|sun|jan|feb|mar|apr|may|jun|"
    r"jul|aug|sep|oct|nov|dec|\d{4})", re.I)


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "ssi_injection")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No query parameter available for the SSI test",
            "profile.routes.ssi_injection (path + param) or a discovered GET "
            "route with a query string is required")]
    url = ctx.url(path)
    token = uuid.uuid4().hex[:6]
    payload = f"udjat{token}{_DIRECTIVE}mark{token}"
    response = ctx.get(with_value(url, param, payload), headers=ctx.headers)
    if int(response.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The parameter could not be reached",
            f"{param}: {response.get('error') or 'no response'}", url=url)]
    body = text(response)
    evidence = (f"{param}: status={response.get('status')}, "
                f"literal={_DIRECTIVE in body}, escaped={_ESCAPED in body}, "
                f"frame={('udjat' + token) in body}")
    if _DIRECTIVE in body or _ESCAPED in body:
        return [Result(
            NAME, CATEGORY, "negative",
            "The directive comes back as text; SSI is not evaluated",
            evidence, url=url, status=int(response.get("status") or 0))]
    start = body.find("udjat" + token)
    end = body.find("mark" + token, start + 1) if start >= 0 else -1
    if start >= 0 and end > start:
        between = body[start + len("udjat" + token):end]
        if between.strip() and len(between) < 200 and _LOOKS_LIKE_TIME.search(between):
            return [Result(
                NAME, CATEGORY, "candidate",
                "A server-side include directive was evaluated in user input",
                evidence + f"; the directive position now holds {between[:60]!r}",
                url=with_value(url, param, payload),
                status=int(response.get("status") or 0),
                raw={"param": param, "evaluated": between[:120]})]
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The directive is gone but the replacement is not recognisable",
            evidence + f"; between={between[:60]!r}",
            url=url, status=int(response.get("status") or 0))]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The framed payload does not come back, so nothing can be read",
        evidence, url=url, status=int(response.get("status") or 0))]
