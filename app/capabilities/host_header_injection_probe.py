"""Does the application trust the ``Host`` header enough to echo it?

A host header reaches more places than the URL bar: absolute redirects, a
password-reset link built from the request, a ``Set-Cookie`` domain, a cache
key.  When the value comes back in the response the application is using the
attacker's host as its own, which is the first half of reset poisoning and of
cache poisoning.

Read-only and bounded: one untouched baseline request, then one request per
candidate header, each carrying a hostname under ``.invalid`` — reserved, so it
can never resolve to anything.  The verdict is ``candidate``: an echo proves the
value is trusted, not that a reset mail goes out with it.  The change is only
held for the request, the connection still goes to the real target.
"""
from __future__ import annotations

import secrets

from app.capabilities.base import Context, Result, text

NAME = "host_header_injection_probe"
CATEGORY = "CONFIG"
MODE = "probe"

# Header names that front-ends commonly honour in place of Host.  Each one is a
# separate request so the evidence names the header that was trusted.
_CANDIDATES = ("Host", "X-Forwarded-Host", "X-Host")

# Where an echo matters: the body, and the two headers a browser acts on.
_VALUE_HEADERS = ("location", "set-cookie")


def _canary() -> str:
    return f"udjat-{secrets.token_hex(5)}.invalid"


def _echo(response: dict, canary: str) -> list[str]:
    """Locations in one response where the canary appears."""
    found: list[str] = []
    if canary in text(response):
        found.append("body")
    headers = response.get("headers") or {}
    for name in _VALUE_HEADERS:
        if canary in str(headers.get(name) or ""):
            found.append(name)
    return found


def run(ctx: Context) -> list[Result]:
    route = ctx.route("host_header") or "/"
    url = ctx.url(route)
    baseline = ctx.get(url)
    if int(baseline.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be fetched",
            f"GET {route}: {baseline.get('error') or 'no response'}", url=url)]

    canary = _canary()
    hits: list[tuple[str, list[str]]] = []
    statuses: list[str] = []
    for header in _CANDIDATES:
        response = ctx.get(url, headers={header: canary})
        status = int(response.get("status") or 0)
        statuses.append(f"{header}={status}")
        where = _echo(response, canary)
        if where:
            hits.append((header, where))

    evidence = (f"GET {route}: baseline={int(baseline.get('status') or 0)}; "
                f"canary={canary.split('.')[0]}.invalid; "
                + "; ".join(statuses))
    if not hits:
        return [Result(
            NAME, CATEGORY, "negative",
            "No candidate host header is reflected",
            evidence + "; the application answers without repeating the "
            "supplied host", url=url,
            status=int(baseline.get("status") or 0))]
    detail = "; ".join(f"{header} echoed in {', '.join(where)}"
                       for header, where in hits)
    return [Result(
        NAME, CATEGORY, "candidate",
        "The application echoes a host header it was given",
        evidence + "; " + detail + "; an absolute link built from this value "
        "points at the attacker's host, which is the reset-poisoning and "
        "cache-poisoning precondition",
        url=url, status=int(baseline.get("status") or 0),
        raw={"canary": canary,
             "hits": [{"header": h, "where": w} for h, w in hits]})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
