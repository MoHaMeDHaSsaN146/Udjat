"""Is a route that should need the second factor reachable with the first one?

Read-only. The operator supplies the session that exists *before* the OTP step;
the probe compares one GET of the post-authentication route with and without
it. Only a route that denies the anonymous caller and answers the pre-OTP
session is a ``candidate``. No code is guessed, no OTP is submitted and no
session is created — the probe reads two responses and stops.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, text

NAME = "mfa_step_skip_probe"
CATEGORY = "AUTHN"
MODE = "probe"

_HINTS = (r"dashboard|account|profile|admin|home|settings",)
_DENIED = (401, 403, 302, 303, 307)


def _denies(resp: dict) -> bool:
    status = int(resp.get("status") or 0)
    if status in _DENIED:
        return True
    location = str((resp.get("headers") or {}).get("location") or "").lower()
    return status in (301, 308) and ("login" in location or "auth" in location)


def run(ctx: Context) -> list[Result]:
    route = ctx.route("post_mfa", _HINTS)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No post-authentication route in the inventory",
            "profile.routes.post_mfa is required; the probe does not crawl "
            "for a protected page")]
    if not ctx.headers:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No pre-OTP session was supplied",
            "ctx.headers must carry the operator's pre-OTP session; the probe "
            "never logs in on its own")]
    url = ctx.url(route)
    anonymous = ctx.get(url)
    if int(anonymous.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The post-authentication route could not be reached",
            f"GET {route}: {anonymous.get('error') or 'no response'}", url=url)]
    pre = ctx.get(url, headers=ctx.headers)
    if int(pre.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The pre-OTP request did not complete",
            f"GET {route}: {pre.get('error') or 'no response'}", url=url)]

    evidence = (f"GET {route}: anonymous={anonymous.get('status')}, "
                f"pre-otp={pre.get('status')}")
    if not _denies(anonymous):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The route answers without any session",
            evidence + "; a public page cannot show what the second factor "
            "guards", url=url)]
    if _denies(pre):
        return [Result(
            NAME, CATEGORY, "negative",
            "The pre-OTP session is still denied",
            evidence, url=url, status=int(pre.get("status") or 0))]
    if int(pre.get("status") or 0) >= 400:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The pre-OTP session got an error the anonymous call did not",
            evidence + "; a different error is not access", url=url)]
    markers = [word for word in ("logout", "sign out", "dashboard", "profile")
               if word in text(pre).lower() and word not in
               text(anonymous).lower()]
    return [Result(
        NAME, CATEGORY, "candidate",
        "The post-authentication route accepts a pre-OTP session",
        evidence + "; the anonymous caller is denied and the session that has "
        "not passed the second factor is served"
        + (f" (page markers: {', '.join(markers)})" if markers else ""),
        url=url, status=int(pre.get("status") or 0), critical=True,
        raw={"anonymous_status": int(anonymous.get("status") or 0),
             "pre_otp_status": int(pre.get("status") or 0)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
