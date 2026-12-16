"""Is the failed-login counter shared across usernames and source addresses?

Gated. AUTHN attempts are critical, so without ``allow_state_change`` the
module returns a dossier and sends nothing. With it, one failed attempt per
declared username is sent, each from a different ``X-Forwarded-For`` value.
When every attempt is answered identically — no 429, no lockout marker — the
counter is not shared and distributed guessing is not slowed down. A single
attempt per pair, never a retry.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, ReadyRequest, Result, dossier, text

NAME = "credential_stuffing_probe"
CATEGORY = "AUTHN"
MODE = "gated"

_THROTTLE = re.compile(r"(?i)too many|rate.?limit|locked|try again later|"
                       r"captcha|slow down")


def _usernames(ctx: Context) -> list[str]:
    rows = ctx.setting("stuffing_usernames") or []
    if isinstance(rows, str):
        rows = [part.strip() for part in rows.split(",")]
    return [str(row) for row in rows if str(row).strip()]


def run(ctx: Context) -> list[Result]:
    route = ctx.route("login", (r"login|signin|sign-in|auth|session",),
                      methods=("POST",))
    users = _usernames(ctx)
    if not route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No login route in the inventory",
                       "profile.routes.login is required")]
    if len(users) < 2:
        return [Result(NAME, CATEGORY, "blocked",
                       "Fewer than two declared usernames",
                       "profile.settings.stuffing_usernames needs at least "
                       "two operator-declared names")]
    user_field = ctx.field("username", "username")
    pass_field = ctx.field("password", "password")
    url = ctx.url(route)
    requests = [
        ReadyRequest("POST", url,
                     headers={**ctx.headers, "X-Forwarded-For":
                              f"198.51.100.{index + 10}",
                              "Content-Type": "application/json"},
                     body={user_field: user, pass_field: "udjat-not-a-password"})
        for index, user in enumerate(users)]
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Distributed failed logins need operator approval", [
                "send one failed attempt per declared username",
                "rotate X-Forwarded-For across the attempts",
                "stop at the first 429 or lockout marker",
                "confirm the accounts are the operator's own test accounts"],
            "AUTHN failed logins are critical: set allow_state_change for a "
            "declared test account", requests=requests,
            expected="Every attempt answers the same generic rejection, with "
                     "no 429 and no lockout text, across different addresses.",
            false_positive="A WAF that blocks the whole run (403/429) is a "
                           "control, not a gap; note which address tripped it.",
            limits=["One attempt per username; never repeat a pair.",
                    "Rotating X-Forwarded-For is only meaningful where the "
                    "edge trusts it."])]

    answers: list[tuple[str, int, bool]] = []
    for index, user in enumerate(users):
        response = ctx.send(
            "POST", url,
            headers={"X-Forwarded-For": f"198.51.100.{index + 10}"},
            json_body={user_field: user, pass_field: "udjat-not-a-password"})
        status = int(response.get("status") or 0)
        answers.append((user, status, bool(_THROTTLE.search(text(response)))
                        or status == 429))
        if status == 0:
            return [Result(NAME, CATEGORY, "blocked",
                           "The login route could not be reached",
                           f"POST {route}: {response.get('error')}")]
        if answers[-1][2]:
            return [Result(
                NAME, CATEGORY, "negative",
                "A throttle answered before every address was tried",
                f"POST {route}: {len(answers)} attempt(s), stopped at "
                f"{user} -> {status}", url=url, critical=True,
                raw={"attempts": len(answers)})]
    if len({status for _user, status, _hit in answers}) == 1:
        return [Result(
            NAME, CATEGORY, "candidate",
            "Failed logins are answered identically across usernames and "
            "addresses",
            f"POST {route}: {len(answers)} attempts -> status "
            f"{answers[0][1]}, no throttle marker on any of them", url=url,
            critical=True, raw={"attempts": len(answers)})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The answers differ between attempts",
        f"POST {route}: statuses {[status for _u, status, _h in answers]}",
        url=url, critical=True, raw={"attempts": len(answers)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
