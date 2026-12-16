"""Does an encoded CRLF in one parameter reach the response header block?

Read-only. Three GETs carry the same parameter: the baseline token, the token
plus a visible marker, and the token followed by an encoded CRLF and a canary
header. A canary header that appears **only** in the third response is a
``candidate``: the value was written into the header block rather than merely
echoed in the body.

The probe never sends a body, never injects a header other than the canary,
and never sends a second request to prove response splitting. A canary that
also appears for the plain marker is a page that always emits it, and is
reported ``inconclusive``.
"""
from __future__ import annotations

import urllib.parse
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "crlf_reflection_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_CANARY = "X-Udjat-Crlf"
_GATE = (301, 302, 303, 307, 308, 401, 403, 429)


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


def _canary(resp: dict) -> str:
    headers = {str(key).lower(): str(value)
               for key, value in (resp.get("headers") or {}).items()}
    return headers.get(_CANARY.lower(), "")


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "crlf")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No query parameter available for the CRLF test",
            "profile.routes.crlf (path + param) or a discovered GET route "
            "with a query string is required")]
    url = ctx.url(path)
    token = uuid.uuid4().hex[:8]
    baseline_url = with_value(url, param, f"udjat{token}")
    control_url = with_value(url, param, f"udjat{token}mark")
    injected_url = _raw_value_url(
        url, param, f"udjat{token}%0d%0a{_CANARY}:%20mark")

    attempts: list[tuple[str, int, str]] = []
    for label, target in (("baseline", baseline_url),
                          ("control", control_url),
                          ("injected", injected_url)):
        response = ctx.get(target, headers=ctx.headers)
        status = int(response.get("status") or 0)
        if status == 0:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The parameter could not be reached",
                f"{param}: {response.get('error') or 'no response'}", url=url)]
        if status in _GATE and label == "baseline":
            return [Result(
                NAME, CATEGORY, "blocked",
                "The parameter answered a redirect or a gate",
                f"{param}: status={status}", url=url, status=status)]
        marker = "mark" in _canary(response).lower()
        attempts.append((label, status, "canary" if marker else "plain"))

    states = {label: state for label, _status, state in attempts}
    evidence = (f"{param}: " +
                ", ".join(f"{label}={status}/{state}"
                          for label, status, state in attempts))
    if states.get("injected") == "canary" and states.get("control") != "canary" \
            and states.get("baseline") != "canary":
        return [Result(
            NAME, CATEGORY, "candidate",
            "An encoded CRLF produced a new response header",
            evidence + f"; the {_CANARY} header is absent from the control "
            "and the baseline, so the CRLF is what wrote it — splitting "
            "itself is not attempted",
            url=injected_url, status=int(attempts[-1][1]),
            raw={"param": param, "canary": _CANARY})]
    if states.get("control") == "canary" or states.get("baseline") == "canary":
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The canary header appears without the CRLF too",
            evidence + "; a response that always emits the header cannot "
            "show what the CRLF changed", url=url)]
    return [Result(
        NAME, CATEGORY, "negative",
        "No canary header followed the encoded CRLF",
        evidence, url=url, raw={"param": param})]
