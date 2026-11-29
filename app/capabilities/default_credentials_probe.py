"""Does the login accept one of the operator's declared default pairs?

Gated. Without ``allow_state_change`` the capability returns a dossier and
sends nothing: a login attempt creates a session, can lock the account and is
AUTHN, so it is critical by the classification rule. When the operator sets
it, at most three *declared* pairs are tried once each, in order, and the run
stops at the first accepted pair. The probe never generates usernames or
passwords and never retries a pair.
"""
from __future__ import annotations

import base64
import re
import urllib.parse

from app.capabilities.base import (Context, ReadyRequest, Result, dossier, ok,
                                   payload, text)

NAME = "default_credentials_probe"
CATEGORY = "AUTHN"
MODE = "gated"

_BAD_MARKERS = re.compile(
    r"(?i)invalid|incorrect|denied|failed|wrong|try again|not found")


def _declared_pairs(ctx: Context) -> list[tuple[str, str]]:
    rows = ctx.setting("default_credentials") or []
    pairs: list[tuple[str, str]] = []
    if isinstance(rows, list):
        for row in rows[:3]:
            if isinstance(row, str) and ":" in row:
                user, password = row.split(":", 1)
            elif isinstance(row, dict):
                user = str(row.get("username") or "")
                password = str(row.get("password") or "")
            else:
                continue
            if user and password:
                pairs.append((user, password))
    return pairs


def _accepted(resp: dict) -> bool:
    cookie = str((resp.get("headers") or {}).get("set-cookie") or "")
    # A framework that logs in by redirecting answers 302 + Set-Cookie and sends
    # the browser to the dashboard; the cookie is the acceptance signal and the
    # Location says the flow moved on rather than back to the form.
    status = int(resp.get("status") or 0)
    if status in (301, 302, 303, 307) and cookie:
        location = str((resp.get("headers") or {}).get("location") or "")
        if not re.search(r"(login|signin|sign-in|auth|error|failed)", location, re.I):
            return True
    if not ok(resp):
        return False
    node = payload(resp)
    token = False
    if isinstance(node, dict):
        token = any(str(key).lower() in ("token", "access_token", "session")
                    for key in node)
    body = text(resp)
    if _BAD_MARKERS.search(body) and not cookie and not token:
        return False
    return bool(cookie or token)


def run(ctx: Context) -> list[Result]:
    route = ctx.route("login", (r"login|signin|sign-in|auth|session",),
                      methods=("POST",))
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No login route in the inventory",
            "profile.routes.login is required; the probe does not guess a "
            "login endpoint")]
    pairs = _declared_pairs(ctx)
    if not pairs:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No declared default pairs",
            "profile.settings.default_credentials is required (max 3 "
            "username:password entries); the probe never generates them")]
    user_field = ctx.field("username", "username")
    pass_field = ctx.field("password", "password")
    url = ctx.url(route)
    requests = [ReadyRequest("POST", url,
                             headers={**ctx.headers,
                                      "Content-Type": "application/json"},
                             body={user_field: user, pass_field: password})
                for user, password in pairs]
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Default credentials need an operator-approved login attempt",
            [f"POST {route} once per declared pair, in order",
             "stop at the first accepted pair; never retry a rejected one",
             "confirm the account is the operator's own test account",
             "log out and rotate the password if the pair works"],
            "AUTHN login attempts are critical: set allow_state_change only "
            "for a declared test account",
            requests=requests,
            expected="A 2xx that sets a session cookie or returns a token, "
                     "without an 'invalid credentials' marker.",
            false_positive="A 2xx that re-renders the login form with an error "
                           "banner is a rejection; require a cookie or token.",
            limits=["At most three pairs, one attempt each.",
                    "Repeated attempts can lock the account or trigger alerts.",
                    "Never run this against a discovered user account."])]

    # HTTP Basic: a manager console answers 401 with a Basic challenge, not a
    # JSON login form.  The same declared pairs are tried once each.
    basic = ctx.get(url, headers=ctx.headers)
    challenge = str((basic.get("headers") or {}).get("www-authenticate") or "")
    if int(basic.get("status") or 0) == 401 and "basic" in challenge.lower():
        for user, password in pairs:
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            response = ctx.get(url, headers={**ctx.headers,
                                            "Authorization": "Basic " + token})
            status = int(response.get("status") or 0)
            if ok(response) and not _BAD_MARKERS.search(text(response)):
                return [Result(
                    NAME, CATEGORY, "candidate",
                    "A declared default pair was accepted over HTTP Basic",
                    f"GET {route}: {user} -> {status}; the Basic challenge was "
                    "answered with a declared pair; credential values are not "
                    "stored", url=url, status=status, critical=True,
                    raw={"transport": "basic", "accepted_username": user})]
        return [Result(
            NAME, CATEGORY, "negative",
            "No declared default pair was accepted over HTTP Basic",
            f"GET {route}: {len(pairs)} Basic attempt(s), every pair rejected",
            url=url, critical=True, raw={"transport": "basic",
                                         "attempts": len(pairs)})]

    attempted: list[str] = []
    form = str(ctx.setting("default_credentials_format") or "json").lower() == "form"
    for user, password in pairs:
        if form:
            body = urllib.parse.urlencode({user_field: user,
                                           pass_field: password}).encode()
            response = ctx.send(
                "POST", url, body=body,
                headers={**ctx.headers,
                         "Content-Type": "application/x-www-form-urlencoded"})
        else:
            response = ctx.send("POST", url, json_body={user_field: user,
                                                        pass_field: password})
        attempted.append(f"{user}:{response.get('status')}")
        if _accepted(response):
            return [Result(
                NAME, CATEGORY, "candidate",
                "A declared default pair was accepted",
                f"POST {route}: {len(attempted)} attempt(s); "
                f"{user} -> {response.get('status')} with a session cookie or "
                "token; credential values are not stored", url=url,
                status=int(response.get("status") or 0), critical=True,
                raw={"attempts": len(attempted),
                     "accepted_username": user})]
    return [Result(
        NAME, CATEGORY, "negative",
        "No declared default pair was accepted",
        f"POST {route}: {len(attempted)} attempt(s), statuses "
        f"{[item.split(':', 1)[1] for item in attempted]}", url=url,
        critical=True, raw={"attempts": len(attempted)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
