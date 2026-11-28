"""Does a redirect parameter carry an attacker-chosen host?

An open redirect is not a redirect that leaves the site: it is a redirect whose
*target* the caller chooses.  The probe sends a reserved ``.invalid`` canary in
a redirect-shaped parameter and reads the answer's ``Location`` (and a
``<meta http-equiv=refresh>`` fallback) for that host.  The baseline is the same
route with the parameter removed: a page that already points at the canary
without the parameter is not a redirect it controls.

* ``Location`` carries the canary, the baseline does not -> ``confirmed``;
* only a meta-refresh or a script assignment carries it -> ``candidate``;
* the parameter is ignored or the value is rejected -> ``negative``;
* the route cannot be reached -> ``blocked``.

GET only, at most three requests per parameter, and no redirect is followed.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities.base import Context, Result, text

NAME = "open_redirect_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

_PARAMS = ("next", "url", "redirect", "return", "returnUrl", "return_url",
           "continue", "dest", "destination", "target", "goto", "r", "u")
_HINTS = (r"redirect|login|logout|return|continue|next|goto|link",)
_META = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*url=([^"'>\s]+)""",
    re.I)
_JS = re.compile(r"""(?:location(?:\.href)?|window\.location)\s*=\s*["']([^"']+)["']""",
                 re.I)


def _sink(response: dict, canary: str) -> str:
    """Where the canary landed: ``location``, ``meta``, ``script`` or ``''``."""
    headers = {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()}
    if canary in headers.get("location", ""):
        return "location"
    body = text(response)[:200000]
    if any(canary in hit for hit in _META.findall(body)):
        return "meta"
    if any(canary in hit for hit in _JS.findall(body)):
        return "script"
    return ""


def run(ctx: Context) -> list[Result]:
    path = (ctx.profile.get("routes") or {}).get("open_redirect")
    if not path:
        path = ctx.route("open_redirect", _HINTS)
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No redirect-shaped route is available",
            "profile.routes.open_redirect or a GET route whose path mentions "
            "redirect/login/return is required")]
    # ``base_url`` may already be the route itself (the lab and the single-route
    # callers do that); only join when it is not.
    base = ctx.base_url.rstrip("/")
    if not base.endswith(str(path).rstrip("/")):
        base = ctx.url(path)
    baseline = ctx.get(base, headers=ctx.headers)
    if int(baseline.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route could not be reached",
            f"GET {path}: {baseline.get('error') or 'no response'}", url=base)]
    if int(baseline.get("status") or 0) >= 400:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The declared route does not exist",
            f"GET {path}: baseline {baseline.get('status')}; a redirect "
            f"cannot be tested on a missing route", url=base,
            status=int(baseline.get("status") or 0))]

    token = uuid.uuid4().hex[:10]
    canary = f"https://udjat{token}.invalid/"
    # A transport that follows redirects turns the .invalid canary into a DNS
    # failure (status 0) and the Location header is lost.  The fallback keeps
    # the proof inside the same origin: a path only our parameter can produce.
    local = f"{base.split('?')[0].rstrip('/')}/udjat-{token}"
    followed = ""
    seen: list[str] = []
    for param in _PARAMS:
        probe = ctx.get(f"{base}{'&' if '?' in base else '?'}{param}={canary}",
                        headers=ctx.headers)
        status = int(probe.get("status") or 0)
        where = _sink(probe, canary)
        if status == 0 and not followed:
            probe = ctx.get(f"{base}{'&' if '?' in base else '?'}{param}={local}",
                            headers=ctx.headers)
            landed = str(probe.get("url") or "")
            if token in landed:
                followed = param
                where = "location"
                status = int(probe.get("status") or 0)
        seen.append(f"{param}={status}/{where or 'clean'}")
        if not where:
            continue
        if followed == param:
            return [Result(
                NAME, CATEGORY, "candidate",
                "The parameter controls the redirect target, but the transport "
                "followed it",
                f"GET {path}: baseline clean; " + ", ".join(seen)
                + f"; the request landed on /udjat-{token}, so the parameter "
                  "set the target; the host allow-list is unproven because the "
                  ".invalid canary could not be observed", url=local,
                status=status, raw={"param": param, "sink": "followed"})]
        if _sink(baseline, canary):
            return [Result(
                NAME, CATEGORY, "inconclusive",
                "The canary is already in the baseline answer",
                f"GET {path}: baseline carries the canary; " + ", ".join(seen),
                url=base)]
        if where == "location":
            return [Result(
                NAME, CATEGORY, "confirmed",
                "A redirect parameter controls the Location host",
                f"GET {path}: baseline clean; " + ", ".join(seen)
                + f"; Location points at {canary}", url=probe.get("url") or base,
                status=status,
                raw={"param": param, "sink": where})]
        return [Result(
            NAME, CATEGORY, "candidate",
            "A redirect parameter reaches a client-side navigation sink",
            f"GET {path}: baseline clean; " + ", ".join(seen)
            + f"; the canary appears in a {where} sink, not in Location",
            url=probe.get("url") or base, status=status,
            raw={"param": param, "sink": where})]
    return [Result(
        NAME, CATEGORY, "negative",
        "No redirect parameter carried the canary",
        f"GET {path}: baseline clean; " + ", ".join(seen), url=base,
        status=int(baseline.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
