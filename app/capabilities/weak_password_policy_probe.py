"""Does registration accept a password any policy should refuse?

Gated. Account creation is state-changing, so without ``allow_state_change``
the module returns a dossier and sends nothing. With it, exactly one
registration is attempted with an operator-declared username and a weak
password from a fixed, published list; a 2xx without a policy rejection is a
``candidate``. The account is created — if it exists, delete it afterwards.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, ReadyRequest, Result, dossier, ok, text

NAME = "weak_password_policy_probe"
CATEGORY = "AUTHN"
MODE = "gated"

WEAK = ("password", "12345678", "qwerty123")
_REJECT = re.compile(r"(?i)too weak|weak password|at least|policy|complexity|"
                     r"not allowed|requirements")


def run(ctx: Context) -> list[Result]:
    route = ctx.route("register",
                      (r"register|signup|sign-up|create.{0,10}account",),
                      methods=("POST",))
    username = ctx.value("test_username") or str(
        ctx.setting("test_username") or "")
    if not route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No registration route in the inventory",
                       "profile.routes.register is required")]
    if not username:
        return [Result(NAME, CATEGORY, "blocked",
                       "No operator-declared test username",
                       "profile.objects.test_username is required")]
    password = WEAK[0]
    body = {ctx.field("username", "username"): username,
            ctx.field("password", "password"): password,
            ctx.field("email", "email"): f"{username}@udjat.invalid"}
    url = ctx.url(route)
    manual = ReadyRequest("POST", url,
                          headers={**ctx.headers,
                                   "Content-Type": "application/json"},
                          body=body)
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Weak password policy needs one approved registration", [
                "register the declared test username with a weak password",
                "record the status and any policy message",
                "if the account was created, delete it afterwards"],
            "account creation is a state change; approval is required",
            requests=[manual],
            expected="The registration is accepted without a password-policy "
                     "rejection, so the policy is absent or trivial.",
            false_positive="A 2xx that renders the form again with a policy "
                           "message is a rejection; require a session or a "
                           "confirmation without that text.",
            limits=["One registration only; never create several accounts.",
                    "Delete the account when the check is finished."])]

    response = ctx.send("POST", url, json_body=body)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The registration route did not answer",
                       f"POST {route}: {response.get('error')}")]
    rejected = bool(_REJECT.search(text(response)))
    if ok(response) and not rejected:
        return [Result(NAME, CATEGORY, "candidate",
                       "Registration accepted a weak password",
                       f"POST {route}: {status} for the declared test user "
                       "with an eight-character dictionary password, no "
                       "policy message", url=url, critical=True,
                       status=status, raw={"policy_message": False})]
    return [Result(NAME, CATEGORY, "negative",
                   "Registration refused the weak password",
                   f"POST {route}: {status}"
                   + (" with a policy message" if rejected else ""),
                   url=url, critical=True, status=status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
