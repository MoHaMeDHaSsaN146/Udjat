"""Do the page's state-changing forms carry a token at all?

Read-only: the route is fetched once, its forms are parsed, and each form that
carries a state-changing field is checked for a hidden field that looks like an
anti-CSRF token.  Nothing is submitted, so no account state moves — the finding
is the *structure* of the form, not a forged request.  The session cookie's
``SameSite`` attribute is read from the same response because a form without a
token is only exploitable when the browser will attach the cookie cross-site; a
``SameSite=Lax`` or ``Strict`` cookie is reported as the mitigation that makes
the missing token harmless for cross-site POSTs.

A GET form that writes state is included, because a top-level navigation is not
a cross-site POST: ``SameSite=Lax`` does not stop it, and the action still runs
with the victim's cookie.  A GET form whose fields only describe a search or a
filter is not state-changing and stays negative; the distinction is the field
name, never the method alone.

Exploitation (a forged submit that actually succeeds) is manual and out of
scope for this probe, which is why the category is ``CONFIG`` rather than the
critical ``AUTHN`` class.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "csrf_form_surface_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_FORM = re.compile(r"(?is)<form\b([^>]*)>(.*?)</form>")
_METHOD = re.compile(r"(?i)\bmethod\s*=\s*['\"]?([a-z]+)")
_ACTION = re.compile(r"(?i)\baction\s*=\s*['\"]?([^'\"\s>]+)")
_INPUT = re.compile(r"(?is)<input\b([^>]*)>")
_NAME = re.compile(r"(?i)\bname\s*=\s*['\"]?([^'\"\s>]+)")
_TYPE = re.compile(r"(?i)\btype\s*=\s*['\"]?([a-z]+)")
# A hidden field is an anti-CSRF guard when its name belongs to the token
# vocabulary: the csrf/xsrf family, `__RequestVerificationToken`, or any
# `<prefix>_token` field (`csrf_token`, `user_token`, Laravel's `_token`).
# The suffix rule is deliberately broad, but it is applied only to hidden
# fields, so a visible search field named `token` is not read as protection.
_TOKEN_NAME = re.compile(
    r"(?i)(?:csrf|xsrf)|(?:^|[_\-])token$|__requestverificationtoken")
_STATE_FIELD = re.compile(
    r"(?i)(?:^|[_\-])(?:password|passwd|pwd|email|e-?mail|role|admin|delete"
    r"|remove|transfer|amount|credit|account|username|user)(?:$|[_\-])")
_SAMESITE = re.compile(r"(?i)\bsamesite\s*=\s*([a-z]+)")


def _fields(body: str) -> tuple[list[str], list[str]]:
    """(all field names, hidden field names) for one form body."""
    names: list[str] = []
    hidden: list[str] = []
    for attrs in _INPUT.findall(body):
        match = _NAME.search(attrs)
        if not match:
            continue
        name = match.group(1)
        names.append(name)
        kind = (_TYPE.search(attrs) or [None, "text"])[1].lower()
        if kind == "hidden":
            hidden.append(name)
    return names, hidden


def _forms(markup: str) -> list[tuple[str, str, list[str], list[str]]]:
    """(method, action, hidden names, all names) for every form on the page."""
    found = []
    for attrs, body in _FORM.findall(markup):
        method = (_METHOD.search(attrs) or [None, "get"])[1].lower()
        action = (_ACTION.search(attrs) or [None, ""])[1]
        names, hidden = _fields(body)
        found.append((method, action, hidden, names))
    return found


def _samesite(resp: dict) -> str:
    cookie = str((resp.get("headers") or {}).get("set-cookie") or "")
    match = _SAMESITE.search(cookie)
    return match.group(1).lower() if match else ""


def _state_changing(names: list[str]) -> bool:
    return any(_STATE_FIELD.search(name) for name in names)


def run(ctx: Context) -> list[Result]:
    route = ctx.route("csrf") or "/"
    resp = ctx.get(ctx.url(route))
    status = int(resp.get("status") or 0)
    if not status:
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be fetched",
            f"GET {route}: {resp.get('error') or 'no response'}",
            url=ctx.url(route))]

    forms = _forms(text(resp))
    stateful = [(method, action, hidden, names) for
                method, action, hidden, names in forms
                if method in ("get", "post") and _state_changing(names)]
    posting = [f for f in forms if f[0] == "post"]
    unguarded = [f for f in stateful
                 if not any(_TOKEN_NAME.search(name) for name in f[2])]
    same_site = _samesite(resp)
    evidence = (f"GET {route}: status={status}; forms={len(forms)}; "
                f"state_changing={len(stateful)}; posting={len(posting)}; "
                f"without_token={len(unguarded)}; "
                f"same_site={same_site or 'absent'}")
    if unguarded:
        actions = ", ".join(action or "(self)" for _, action, _, _ in unguarded[:4])
        methods = {method.upper() for method, _, _, _ in unguarded}
        evidence += f"; actions={actions}; methods={','.join(sorted(methods))}"
        verdict, title = "candidate", "A state-changing form has no anti-CSRF token"
        if methods == {"POST"} and same_site in ("lax", "strict"):
            evidence += (f"; the session cookie carries SameSite={same_site}, "
                         "which blocks a cross-site POST for most browsers — "
                         "report the missing token, not exploitable CSRF")
        elif "GET" in methods:
            evidence += ("; a GET action is a top-level navigation, which "
                         "SameSite=Lax does not block, so the missing token is "
                         "the relevant fact")
    elif stateful:
        verdict, title = "negative", "Every state-changing form carries a token"
    else:
        verdict, title = "negative", "The page has no state-changing form"
    return [Result(NAME, CATEGORY, verdict, title, evidence,
                   url=ctx.url(route), status=status,
                   raw={"forms": len(forms), "posting": len(posting),
                        "state_changing": len(stateful),
                        "without_token": len(unguarded),
                        "same_site": same_site})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
