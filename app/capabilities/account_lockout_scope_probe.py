"""Is the account lockout tied to the account, or only to the caller's address?

Gated. One declared username is tried once from each of several source
addresses. If the same account keeps answering after the first failures, from
different addresses, the lockout is address-scoped and a distributed attempt
is not slowed down. Without ``allow_state_change`` the module sends nothing.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, ReadyRequest, Result, dossier, text

NAME = "account_lockout_scope_probe"
CATEGORY = "AUTHN"
MODE = "gated"

_LOCK = re.compile(r"(?i)locked|too many|temporarily blocked|try again later")
_ADDRESSES = ("198.51.100.21", "198.51.100.22", "198.51.100.23")


def run(ctx: Context) -> list[Result]:
    route = ctx.route("login", (r"login|signin|sign-in|auth|session",),
                      methods=("POST",))
    user = ctx.value("test_username") or str(
        ctx.setting("test_username") or "")
    if not route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No login route in the inventory",
                       "profile.routes.login is required")]
    if not user:
        return [Result(NAME, CATEGORY, "blocked",
                       "No operator-declared test account",
                       "profile.objects.test_username is required")]
    user_field = ctx.field("username", "username")
    pass_field = ctx.field("password", "password")
    url = ctx.url(route)
    requests = [
        ReadyRequest("POST", url,
                     headers={**ctx.headers, "X-Forwarded-For": address,
                              "Content-Type": "application/json"},
                     body={user_field: user, pass_field: "udjat-not-a-password"})
        for address in _ADDRESSES]
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Lockout scope needs one account and several addresses", [
                "send one failed attempt for the declared account per address",
                "record the status and any lockout text after each attempt",
                "stop as soon as a lockout marker appears",
                "confirm the account is the operator's own test account"],
            "failed logins are critical AUTHN attempts; approval is required",
            requests=requests,
            expected="The account answers the same rejection from every "
                     "address instead of locking after the first failures.",
            false_positive="A lockout applied to the account but reported only "
                           "on the next valid login is still a control.",
            limits=["One attempt per address, never a retry.",
                    "A real lockout may outlive the run; unlock the account "
                    "before finishing."])]

    answers: list[tuple[str, int, bool]] = []
    for address in _ADDRESSES:
        response = ctx.send("POST", url,
                            headers={"X-Forwarded-For": address},
                            json_body={user_field: user,
                                       pass_field: "udjat-not-a-password"})
        status = int(response.get("status") or 0)
        locking = status == 429 or bool(_LOCK.search(text(response)))
        answers.append((address, status, locking))
        if status == 0:
            return [Result(NAME, CATEGORY, "blocked",
                           "The login route could not be reached",
                           f"POST {route}: {response.get('error')}")]
        if locking:
            return [Result(
                NAME, CATEGORY, "negative",
                "The account locked before every address was tried",
                f"POST {route}: {len(answers)} attempt(s), locked at "
                f"{address} -> {status}", url=url, critical=True,
                raw={"attempts": len(answers)})]
    return [Result(
        NAME, CATEGORY, "candidate",
        "The account kept answering after failures from several addresses",
        f"POST {route} for {user}: {len(answers)} addresses, statuses "
        f"{[status for _a, status, _l in answers]}, no lockout marker; the "
        "lockout is address-scoped or absent", url=url, critical=True,
        raw={"attempts": len(answers), "addresses": list(_ADDRESSES)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
