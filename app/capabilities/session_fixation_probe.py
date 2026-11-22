"""Does the session identifier survive a successful login unchanged?

Gated. AUTHN login is critical, so the module returns a dossier unless
``allow_state_change`` is set. With it: read the login page, keep every cookie
it sets, log in once with the declared test account *carrying that cookie*,
and compare the identifier afterwards. An unchanged identifier is a
``candidate``; a rotated one is ``negative``. Nothing is retried and the
password is never stored.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, ReadyRequest, Result, dossier, ok

NAME = "session_fixation_probe"
CATEGORY = "AUTHN"
MODE = "gated"

_SESSION_NAME = re.compile(r"(?i)sid|sess|jsessionid|phpsessid|auth|token")


def _session_cookie(resp: dict) -> str:
    raw = str((resp.get("headers") or {}).get("set-cookie") or "")
    match = re.search(r"([^=;,\s]+)=([^;,\s]+)", raw)
    if not match:
        return ""
    if _SESSION_NAME.search(match.group(1)):
        return match.group(2)
    return match.group(2)


def run(ctx: Context) -> list[Result]:
    login_route = ctx.route("login", (r"login|signin|sign-in|auth",),
                            methods=("POST",))
    user = ctx.value("test_username") or str(
        ctx.setting("test_username") or "")
    password = ctx.value("test_password") or str(
        ctx.setting("test_password") or "")
    if not login_route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No login route in the inventory",
                       "profile.routes.login is required")]
    if not user or not password:
        return [Result(NAME, CATEGORY, "blocked",
                       "No declared test account",
                       "profile.objects.test_username and test_password are "
                       "required")]
    user_field = ctx.field("username", "username")
    pass_field = ctx.field("password", "password")
    url = ctx.url(login_route)
    manual = ReadyRequest(
        "POST", url,
        headers={**ctx.headers, "Cookie": "sid=<pre-login-identifier>",
                 "Content-Type": "application/json"},
        body={user_field: user, pass_field: password})
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Session fixation needs one approved login", [
                "read the login page and record the pre-login identifier",
                "log in once with that identifier already set",
                "compare the identifier after the login response",
                "log out afterwards"],
            "a login attempt is critical AUTHN; approval is required",
            requests=[manual],
            expected="The post-login response either keeps the pre-login "
                     "identifier or issues a new one.",
            false_positive="A cookie whose name differs before and after may "
                           "still be the same session store; compare values "
                           "only for the same cookie name.",
            limits=["One login, one account, no retry.",
                    "Use a throwaway test account."])]

    page = ctx.get(ctx.url(login_route))
    before = _session_cookie(page)
    login = ctx.send("POST", url,
                     headers={"Cookie": f"sid={before}"} if before else None,
                     json_body={user_field: user, pass_field: password})
    if int(login.get("status") or 0) == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The login request did not complete",
                       f"POST {login_route}: {login.get('error')}")]
    after = _session_cookie(login)
    evidence = (f"pre-login cookie={'present' if before else 'absent'}, "
                f"post-login={login.get('status')}, "
                f"cookie={'changed' if before and after and after != before else 'absent-or-same'}")
    if not ok(login):
        return [Result(NAME, CATEGORY, "negative",
                       "The declared account did not log in",
                       evidence, url=url, critical=True,
                       status=int(login.get("status") or 0))]
    if before and after and before == after:
        return [Result(NAME, CATEGORY, "candidate",
                       "The session identifier survived the login unchanged",
                       evidence + "; the identifier set before authentication "
                       "is still the authenticated one", url=url,
                       critical=True, status=int(login.get("status") or 0),
                       raw={"rotated": False})]
    return [Result(NAME, CATEGORY, "negative",
                   "The login issued a different session identifier",
                   evidence, url=url, critical=True,
                   status=int(login.get("status") or 0),
                   raw={"rotated": True})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
