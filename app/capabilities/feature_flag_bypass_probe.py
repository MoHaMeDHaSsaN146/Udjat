"""Can the client pick which feature flags are on?

WSTG 06/22: a flag evaluated on the client (a query parameter, a header, a
cookie the app trusts) lets a user reach functionality that is meant to be
disabled.  The observable is blunt and safe — the same GET answers differently
when a flag-shaped value is supplied.

Read-only: a baseline GET, then the same GET with one invented flag name in a
header and once in the query string.  A body/status change for an invented name
means a value the client controls reached the flag evaluation; identical
responses are ``negative``.  Nothing is toggled server-side: the flag name does
not exist, so no real feature is enabled.
"""
from __future__ import annotations

import hashlib
import secrets

from app.capabilities.base import Context, Result, text

NAME = "feature_flag_bypass_probe"
CATEGORY = "CONFIG"
MODE = "probe"

FLAG_HEADER = "X-Feature-Flag"
FLAG_QUERY = "feature_flag"


def _fingerprint(resp: dict) -> tuple[int, int, str]:
    body = text(resp)
    return (int(resp.get("status") or 0), len(body),
            hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16])


def run(ctx: Context) -> list[Result]:
    route = ctx.route("feature_flag") or "/"
    base = ctx.url(route)
    canary = "udjat-" + secrets.token_hex(3).upper()

    baseline = ctx.get(base)
    header = ctx.get(base, headers={FLAG_HEADER: canary})
    query = ctx.get(f"{base}{'&' if '?' in base else '?'}{FLAG_QUERY}={canary}")
    if not int(baseline.get("status") or 0):
        return [Result(NAME, CATEGORY, "blocked", "The route could not be fetched",
                       f"GET {route}: {baseline.get('error') or 'no response'}",
                       url=base)]

    base_fp = _fingerprint(baseline)
    header_fp = _fingerprint(header)
    query_fp = _fingerprint(query)
    changed = []
    if header_fp != base_fp:
        changed.append(f"header {FLAG_HEADER}")
    if query_fp != base_fp:
        changed.append(f"query {FLAG_QUERY}")
    evidence = (f"GET {route}: baseline status/len={base_fp[0]}/{base_fp[1]}; "
                f"header status/len={header_fp[0]}/{header_fp[1]}; "
                f"query status/len={query_fp[0]}/{query_fp[1]}; "
                f"canary={canary}")
    if changed:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A client-supplied feature flag changes the response",
            evidence + f"; changed via {', '.join(changed)} — a flag name the "
            "application has never seen still reaches the evaluation, so the "
            "client decides what is on",
            url=base, status=base_fp[0],
            raw={"changed": changed, "canary": canary})]
    return [Result(
        NAME, CATEGORY, "negative",
        "An invented flag value changes nothing",
        evidence + "; all three responses are byte-identical, so flag "
        "evaluation is not reachable from the client",
        url=base, status=base_fp[0], raw={"changed": []})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
