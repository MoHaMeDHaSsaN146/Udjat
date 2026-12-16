"""Is the password-reset link built from a caller-supplied host?

Gated. A reset request sends mail, so it changes state: without
``allow_state_change`` the module returns a dossier. With it, one reset is
requested for the operator's declared test address and the canary host is
placed in ``X-Forwarded-Host``; a canary that appears in the response body or
``Location`` means the link host is attacker-controlled. The mailbox is not
read and the link is not opened.
"""
from __future__ import annotations

import uuid

from app.capabilities.base import Context, ReadyRequest, Result, dossier, text

NAME = "password_reset_host_probe"
CATEGORY = "AUTHN"
MODE = "gated"


def _has_canary(resp: dict, canary: str) -> bool:
    if canary in text(resp):
        return True
    return canary in str((resp.get("headers") or {}).get("location") or "")


def run(ctx: Context) -> list[Result]:
    route = ctx.route("reset",
                      (r"forgot|reset.{0,12}password|password.{0,12}reset",),
                      methods=("POST",))
    email = ctx.value("test_email") or str(ctx.setting("test_email") or "")
    if not route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No password-reset route in the inventory",
                       "profile.routes.reset is required")]
    if not email:
        return [Result(NAME, CATEGORY, "blocked",
                       "No operator-declared test address",
                       "profile.objects.test_email is required; the probe "
                       "never uses a discovered victim address")]
    canary = "udjat" + uuid.uuid4().hex[:8] + ".invalid"
    email_field = ctx.field("email", "email")
    url = ctx.url(route)
    manual = ReadyRequest("POST", url,
                          headers={**ctx.headers,
                                   "X-Forwarded-Host": canary,
                                   "Content-Type": "application/json"},
                          body={email_field: email})
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Reset-link host needs one approved reset request", [
                "POST the reset route for the declared test address",
                "place the canary domain in X-Forwarded-Host",
                "read the response and the delivered mail for the link host",
                "do not open the link"],
            "a reset request sends mail and is state-changing",
            requests=[manual],
            expected="The reset link (in the response or the mailbox) uses "
                     "the canary host instead of the application's own.",
            false_positive="A host echo that never reaches a generated link "
                           "is not poisoning; confirm in the delivered mail.",
            limits=["One reset request; repeated resets lock the account.",
                    "Only the operator's own test address."])]

    response = ctx.send("POST", url,
                        headers={"X-Forwarded-Host": canary},
                        json_body={email_field: email})
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The reset route did not answer",
                       f"POST {route}: {response.get('error')}")]
    if _has_canary(response, canary):
        return [Result(NAME, CATEGORY, "candidate",
                       "The reset flow used a caller-supplied host",
                       f"POST {route}: {status}; the canary host appears in "
                       "the response, so the link is built from the header",
                       url=url, critical=True, status=status,
                       raw={"host": "x-forwarded-host"})]
    return [Result(NAME, CATEGORY, "negative",
                   "The canary host did not appear in the reset response",
                   f"POST {route}: {status}; the mailbox still needs a check "
                   "before the link host is confirmed", url=url,
                   critical=True, status=status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
