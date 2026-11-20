"""OTP reset flow: is the one-time code disclosed by the reset response?

Generic detector for a password-reset endpoint that issues a short numeric
code. It sends exactly one reset request for an operator-declared test account
and inspects the *response* for the code. It never guesses, never calls the
check endpoint more than once and never changes a password.

A password reset is AUTHN, so the capability is gated: without
``allow_state_change`` it returns a dossier and sends nothing.
"""
from __future__ import annotations

import re

from app.capabilities.base import (Context, ReadyRequest, Result, dossier, ok,
                                   payload)

NAME = "otp_reset_flow"
CATEGORY = "AUTHN"
MODE = "gated"

_CODE_RE = re.compile(r"^\d{4,8}$")
_CODE_KEY_RE = re.compile(r"(?i)otp|one[-_ ]?time|code|token")


def _declared_code(body) -> str:
    """A code in a code-named JSON field, never a substring of free text."""
    if not isinstance(body, dict):
        return ""
    for key, value in body.items():
        if not isinstance(key, str) or not _CODE_KEY_RE.search(key):
            continue
        if isinstance(value, str) and _CODE_RE.match(value.strip()):
            return value.strip()
        if isinstance(value, int) and 1000 <= value <= 99_999_999:
            return str(value)
    return ""


def run(ctx: Context) -> list[Result]:
    reset_route = ctx.route(
        "otp_reset",
        (r"forget|forgot|reset.{0,12}password|password.{0,12}reset",),
        methods=("POST",),
    )
    email = ctx.value("test_email") or str(ctx.setting("test_email") or "")
    if not reset_route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No password-reset route in the inventory",
                       "profile.routes.otp_reset is required")]
    if not email:
        return [Result(NAME, CATEGORY, "blocked",
                       "No operator-declared test account for the reset flow",
                       "profile.objects.test_email is required; the capability "
                       "never uses a discovered victim address")]
    email_field = ctx.field("email", "email")
    steps = [
        f"POST {ctx.url(reset_route)} with {email_field}={email}",
        "read the delivery channel (mail catcher / mailbox) for the OTP",
        "submit the OTP to the check endpoint for the same test account",
        "confirm the password change, then restore the account's password",
    ]
    manual = ReadyRequest("POST", ctx.url(reset_route),
                          headers={**ctx.headers,
                                   "Content-Type": "application/json"},
                          body={email_field: email})
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "OTP reset flow needs an operator-approved test account", steps,
            "state-changing reset request withheld: set allow_state_change "
            "with a declared test account",
            requests=[manual],
            expected=("The reset response itself carries a code-named numeric "
                      "field (otp/code/token) for the declared test account, "
                      "instead of only saying \"sent\"."),
            false_positive=("A 200 with {\"sent\": true} and no code is not a "
                            "disclosure; the code may arrive by mail/SMS, so "
                            "check the delivery channel before concluding."),
            limits=["Only the operator-declared test account; never a "
                    "discovered victim address.",
                    "One reset request per run; the account is locked/rate "
                    "limited after repeated resets.",
                    "Restore the account's password after the manual check."])]
    response = ctx.send("POST", ctx.url(reset_route), json_body={
        email_field: email})
    if not ok(response):
        return [Result(NAME, CATEGORY, "blocked",
                       "Reset endpoint did not accept the test account",
                       f"POST {reset_route} -> {response.get('status')}",
                       url=ctx.url(reset_route),
                       status=int(response.get("status") or 0))]
    code = _declared_code(payload(response))
    if code:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "Password-reset response discloses the one-time code",
            f"POST {reset_route} for the declared test account -> "
            f"{response.get('status')}; response contains a code-named "
            "numeric OTP field; the code value is not stored",
            url=ctx.url(reset_route),
            status=int(response.get("status") or 0),
            critical=True,
            raw={"otp_field_disclosed": True, "test_account_declared": True})]
    return [Result(
        NAME, CATEGORY, "candidate",
        "Reset endpoint accepted an unauthenticated test-account request",
        f"POST {reset_route} -> {response.get('status')}; no code in the "
        "response. The delivery channel and the check endpoint still need "
        "operator inspection; no guessing was performed",
        url=ctx.url(reset_route), status=int(response.get("status") or 0),
        critical=True,
        raw={"otp_field_disclosed": False, "test_account_declared": True})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
