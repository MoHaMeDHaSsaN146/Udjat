"""Does a CRLF payload write a second status line into one response?

Read-only and bounded to one response. The canary payload is a complete
status line plus a header, encoded into one parameter; the probe reads the
single reply and reports a ``candidate`` only when that status line comes
back. It never sends a second request and never waits for a queued response,
so a shared cache or an upstream connection is never poisoned.
"""
from __future__ import annotations

import urllib.parse
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "response_splitting_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_SPLIT = "%0d%0a%0d%0aHTTP/1.1%20200%20OK%0d%0aContent-Type:%20text/html"


def _raw_value_url(url: str, param: str, value: str) -> str:
    """Set ``param`` to an already-encoded value, keeping the other pairs."""
    parts = urllib.parse.urlsplit(url)
    pairs = [(key, item) for key, item in
             urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
             if key != param]
    query = urllib.parse.urlencode(pairs)
    if query:
        query += "&"
    query += urllib.parse.quote(param, safe="") + "=" + value
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "split")
    if not path or not param:
        return [Result(NAME, CATEGORY, "blocked",
                       "No parameter available for the splitting test",
                       "profile.routes.split (path + param) is required")]
    url = ctx.url(path)
    token = uuid.uuid4().hex[:8]
    baseline = ctx.get(with_value(url, param, f"udjat{token}"),
                       headers=ctx.headers)
    if int(baseline.get("status") or 0) == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The parameter could not be reached",
                       f"{param}: {baseline.get('error')}")]
    injected_url = _raw_value_url(url, param, f"udjat{token}{_SPLIT}")
    injected = ctx.get(injected_url, headers=ctx.headers)
    status = int(injected.get("status") or 0)
    body = text(injected)
    baseline_body = text(baseline)
    evidence = (f"{param}: baseline={baseline.get('status')}, "
                f"injected={status}")
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The injected request did not complete",
                       f"{param}: {injected.get('error')}", url=url)]
    if "HTTP/1.1 200 OK" in body and "HTTP/1.1 200 OK" not in baseline_body:
        return [Result(NAME, CATEGORY, "candidate",
                       "A CRLF payload wrote a second status line",
                       evidence + "; the injected status line is present in "
                       "the same response and absent from the baseline",
                       url=injected_url, status=status,
                       raw={"param": param, "signal": "second-status-line"})]
    duplicated = sum(1 for key in (injected.get("headers") or {})
                     if key == "content-length")
    if duplicated > 1:
        return [Result(NAME, CATEGORY, "inconclusive",
                       "The response carries duplicate framing headers",
                       evidence + "; duplicate Content-Length is a transport "
                       "artefact here, not proof of a split", url=url)]
    return [Result(NAME, CATEGORY, "negative",
                   "The payload did not create a second status line",
                   evidence, url=url, status=status, raw={"param": param})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
