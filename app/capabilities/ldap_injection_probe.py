"""Does a filter character reach an LDAP parser instead of being matched literally?

Read-only. Three GETs carry the same search parameter: a baseline token that
matches nothing, the same token broken by a filter parenthesis/star, and a
control that keeps the token but adds an inert suffix. The probe calls it a
``candidate`` only when the broken form turns into an LDAP error or widens the
result count while the control stays at the baseline. The probe never
authenticates and never enumerates directory entries.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "ldap_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_ERROR_RE = re.compile(
    r"(?i)ldap|javax\.naming|namingexception|invalid\s+dn|"
    r"filter[^\n]{0,40}(invalid|error|syntax)|bad\s+search\s+filter")
_COUNT_RE = re.compile(
    r'"(?:count|total|results|matches|hits)"\s*:\s*(\d+)', re.I)


def _count(resp: dict) -> int | None:
    match = _COUNT_RE.search(text(resp))
    return int(match.group(1)) if match else None


def _errored(resp: dict) -> bool:
    return int(resp.get("status") or 0) >= 500 and bool(
        _ERROR_RE.search(text(resp)))


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "ldap")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No search parameter available for the LDAP test",
            "profile.routes.ldap (path + param) or a discovered GET route "
            "with a query string is required")]
    url = ctx.url(path)
    token = "udjat" + uuid.uuid4().hex[:8]
    baseline_url = with_value(url, param, token)
    control_url = with_value(url, param, token + "zz")
    injected_url = with_value(url, param, token + "*)(uid=*)")

    attempts: list[tuple[str, dict]] = []
    for label, target in (("baseline", baseline_url),
                          ("control", control_url),
                          ("injected", injected_url)):
        response = ctx.get(target, headers=ctx.headers)
        if int(response.get("status") or 0) == 0:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The search parameter could not be reached",
                f"{param}: {response.get('error') or 'no response'}", url=url)]
        attempts.append((label, response))

    state = dict(attempts)
    base, control, injected = state["baseline"], state["control"], state["injected"]
    counts = {label: _count(resp) for label, resp in attempts}
    evidence = (f"{param}: " + ", ".join(
        f"{label}={resp.get('status')}"
        + (f"/{counts[label]}" if counts[label] is not None else "")
        for label, resp in attempts))

    control_noise = _errored(control)
    if control_noise or (counts["control"] is not None
                         and counts["control"] != counts["baseline"]):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The inert control changed the response on its own",
            evidence + "; a route whose answer moves for a plain suffix "
            "cannot show what the filter break changed", url=url)]

    if _errored(injected) and not _errored(base):
        return [Result(
            NAME, CATEGORY, "candidate",
            "A filter character produced an LDAP error",
            evidence + "; the broken form alone raised a directory error, "
            "so the value reached a filter parser", url=injected_url,
            status=int(injected.get("status") or 0),
            raw={"param": param, "signal": "error"})]

    if (counts["injected"] is not None and counts["baseline"] is not None
            and counts["injected"] > counts["baseline"]):
        return [Result(
            NAME, CATEGORY, "candidate",
            "A filter break widened the result count",
            evidence + "; the baseline token matches nothing and only the "
            "broken form returns more, so the star was evaluated",
            url=injected_url, status=int(injected.get("status") or 0),
            raw={"param": param, "signal": "count"})]

    return [Result(
        NAME, CATEGORY, "negative",
        "The filter break did not change the answer",
        evidence, url=url, raw={"param": param})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
