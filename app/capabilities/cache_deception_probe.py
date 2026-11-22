"""Does a private page become cacheable when a static suffix is appended?

Web cache deception is the mirror of cache poisoning: instead of injecting a
value into a cached response, the attacker makes the cache store a *private*
response by appending something a cache rule treats as static (a ``.css``
suffix, a matrix parameter, and so on).  The origin still maps the URL to the
account page, so the cache keeps the account page under a URL the attacker can
fetch anonymously.

The first request of the real test writes that entry.  A cache entry outlives
the request and can be served to another user, so this capability is **gated**:
without ``allow_state_change`` it returns a dossier and sends nothing.  With
approval it never guesses a route: it uses the declared account route (or the
same route ``authenticated_cache_probe`` already uses) and only three suffix
shapes from the Academy's own taxonomy (path mapping, delimiter, encoded
delimiter).  It reads no third-party data — the only session it replays is the
operator's own — and stops at the first suffix that is served anonymously.

GET only; no cookie is ever sent on the anonymous replay.
"""
from __future__ import annotations

import re

from app.capabilities.base import (Context, ReadyRequest, Result, denied,
                                   dossier, text)

NAME = "cache_deception_probe"
CATEGORY = "CONFIG"
MODE = "gated"

_ACCOUNT_HINT = re.compile(
    r"(account|profile|dashboard|settings|orders|billing|invoices|me\b)", re.I)
_SUFFIXES = ("/udjatwcd.css", ";udjatwcd.css", "%3budjatwcd.css")
_CACHE_STATUS = ("x-cache", "cf-cache-status", "x-proxy-cache", "age",
                 "x-varnish")


def _route(ctx: Context) -> str:
    routes = ctx.profile.get("routes") or {}
    for key in ("cache_deception", "authenticated_cache"):
        explicit = routes.get(key)
        if explicit:
            path = explicit if isinstance(explicit, str) else str(
                explicit.get("path") or "")
            if path and "{" not in path:
                return path
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and _ACCOUNT_HINT.search(path):
            return path
    return ""


def _tokens(body: str) -> set[str]:
    return {token for token in re.findall(r"[a-z0-9]{4,}", body.lower())}


def _similarity(left: str, right: str) -> float:
    """Word-set Jaccard; a random per-response token barely moves the number."""
    a, b = _tokens(left), _tokens(right)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _cacheable(headers: dict) -> tuple[bool, str]:
    control = str(headers.get("cache-control") or "").lower()
    age = str(headers.get("age") or "")
    statuses = [f"{key}={headers[key]}" for key in _CACHE_STATUS
                if key in headers]
    match = re.search(r"(?:s-)?max-age\s*=\s*(\d+)", control)
    if "no-store" in control or "private" in control:
        return False, f"cache-control={control or '-'}"
    if "public" in control or "s-maxage" in control:
        return True, f"cache-control={control}"
    if match and int(match.group(1)) > 0:
        return True, f"cache-control={control}"
    if statuses:
        return True, "; ".join(statuses)
    return False, "no shared-cache signal"


def run(ctx: Context) -> list[Result]:
    path = _route(ctx)
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No private GET route available for the cache-deception test",
            "profile.routes.cache_deception, profile.routes."
            "authenticated_cache or a discovered account/profile route is "
            "required; the probe never guesses one")]
    if not ctx.headers:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No authenticated session was supplied",
            "a cache-deception test needs one session that reaches the private "
            "page; an anonymous baseline cannot show that the page is private")]
    url = ctx.url(path)

    if not ctx.allow_state_change:
        requests = [ReadyRequest("GET", url, headers=ctx.headers)]
        for suffix in _SUFFIXES:
            requests.append(ReadyRequest("GET", ctx.url(path + suffix),
                                         headers=ctx.headers))
            requests.append(ReadyRequest("GET", ctx.url(path + suffix),
                                         headers={}))
        return [dossier(
            NAME, CATEGORY, ctx,
            "Cache deception needs an operator-approved cached private page",
            [f"GET {path} with the session; keep the body as the baseline",
             "for each suffix (.css path, ; delimiter, %3b): GET the suffixed "
             "URL with the session, then GET it with no cookie",
             "a suffix is exploitable only if the anonymous replay returns the "
             "account page AND the response carries a shared-cache signal",
             "the first suffixed request may store the page in a shared cache; "
             "use a cache-busting query and a test account"],
            "The suffixed request can write a cache entry that outlives the "
            "request and is served to other users; cache writes are "
            "state-changing, so approval is required",
            requests=requests,
            expected="The anonymous replay returns the account page (same "
                     "markers as the authenticated baseline) and the response "
                     "shows a cache status or a positive shared lifetime.",
            false_positive="A 200 with the login page, a generic shell or a "
                           "different body is not the private page; compare "
                           "word overlap with the authenticated baseline, not "
                           "the status code.",
            limits=["Only the operator's own session is replayed.",
                    "Three suffix shapes, never a directory brute force.",
                    "Never run this against a route serving another user's "
                    "data."])]

    baseline = ctx.get(url, headers=ctx.headers)
    status = int(baseline.get("status") or 0)
    if denied(baseline) or status == 0 or not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The authenticated baseline did not render",
            f"{path}: status={status}; error={baseline.get('error') or '-'}",
            url=url, status=status)]
    base_body = text(baseline)

    anonymous = ctx.get(url, headers={})
    anon_status = int(anonymous.get("status") or 0)
    if 200 <= anon_status < 300 and _similarity(base_body, text(anonymous)) >= 0.9:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route serves the same page without a session",
            f"{path}: authenticated={status}, anonymous={anon_status}, "
            "word overlap>=0.9; there is no private content to cache",
            url=url, status=status)]

    checked: list[str] = []
    for suffix in _SUFFIXES:
        variant = path + suffix
        variant_url = ctx.url(variant)
        authed = ctx.get(variant_url, headers=ctx.headers)
        authed_status = int(authed.get("status") or 0)
        overlap = _similarity(base_body, text(authed))
        checked.append(f"{suffix}: auth={authed_status}, overlap={overlap:.2f}")
        if not (200 <= authed_status < 300) or overlap < 0.8:
            continue
        cacheable, cache_signal = _cacheable(
            {str(k).lower(): str(v) for k, v in
             (authed.get("headers") or {}).items()})
        if not cacheable:
            checked[-1] += f", not cacheable ({cache_signal})"
            continue
        replay = ctx.get(variant_url, headers={})
        replay_status = int(replay.get("status") or 0)
        replay_overlap = _similarity(base_body, text(replay))
        checked[-1] += (f", anon={replay_status}, anon overlap="
                        f"{replay_overlap:.2f}")
        if 200 <= replay_status < 300 and replay_overlap >= 0.8:
            return [Result(
                NAME, CATEGORY, "candidate",
                "A private page is served anonymously from a static-looking URL",
                f"{variant}: authenticated {authed_status} -> anonymous "
                f"{replay_status}; word overlap {replay_overlap:.2f}; "
                f"{cache_signal}; checks: {'; '.join(checked)}",
                url=variant_url, status=replay_status, critical=True,
                raw={"suffix": suffix,
                     "authenticated_status": authed_status,
                     "anonymous_status": replay_status,
                     "overlap": round(replay_overlap, 3),
                     "cache_signal": cache_signal})]

    return [Result(
        NAME, CATEGORY, "negative",
        "No suffix produced an anonymously readable cached copy",
        f"{path}: {'; '.join(checked)}", url=url, status=status,
        critical=True, raw={"checks": checked})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
