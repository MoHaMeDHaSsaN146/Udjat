"""Do the page's state-changing forms carry a token at all?

Read-only: the route is fetched once, its forms are parsed, and each POST form
is checked for a hidden field that looks like an anti-CSRF token. Nothing is
submitted, so no account state moves — the finding is the *structure* of the
form, not a forged request. The session cookie's ``SameSite`` attribute is read
from the same response because a form without a token is only exploitable when
the browser will attach the cookie cross-site; a ``SameSite=Lax`` or ``Strict``
cookie is reported as the mitigation that makes the missing token harmless for
cross-site POSTs.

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
_HIDDEN = re.compile(r"(?is)<input\b([^>]*\btype\s*=\s*['\"]?hidden[^>]*)>")
_NAME = re.compile(r"(?i)\bname\s*=\s*['\"]?([^'\"\s>]+)")
_TOKEN_NAME = re.compile(
    r"(?i)^(_?csrf[-_]?token|csrfmiddlewaretoken|authenticity_token|_token"
    r"|__requestverificationtoken|xsrf[-_]?token|_xsrf|nonce)$")
_SAMESITE = re.compile(r"(?i)\bsamesite\s*=\s*([a-z]+)")


def _forms(markup: str) -> list[tuple[str, str, list[str]]]:
    """(method, action, hidden field names) for every form on the page."""
    found = []
    for attrs, body in _FORM.findall(markup):
        method = (_METHOD.search(attrs) or [None, "get"])[1].lower()
        action = (_ACTION.search(attrs) or [None, ""])[1]
        names = []
        for field in _HIDDEN.findall(body):
            match = _NAME.search(field)
            if match:
                names.append(match.group(1))
        found.append((method, action, names))
    return found


def _samesite(resp: dict) -> str:
    cookie = str((resp.get("headers") or {}).get("set-cookie") or "")
    match = _SAMESITE.search(cookie)
    return match.group(1).lower() if match else ""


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
    posting = [f for f in forms if f[0] == "post"]
    unguarded = [f for f in posting
                 if not any(_TOKEN_NAME.match(name) for name in f[2])]
    same_site = _samesite(resp)
    evidence = (f"GET {route}: status={status}; forms={len(forms)}; "
                f"posting={len(posting)}; without_token={len(unguarded)}; "
                f"same_site={same_site or 'absent'}")
    if unguarded:
        actions = ", ".join(action or "(self)" for _, action, _ in unguarded[:4])
        evidence += f"; actions={actions}"
        verdict, title = "candidate", "A state-changing form has no anti-CSRF token"
        if same_site in ("lax", "strict"):
            evidence += ("; the session cookie carries SameSite="
                         f"{same_site}, which blocks a cross-site POST for most "
                         "browsers — report the missing token, not exploitable CSRF")
    elif posting:
        verdict, title = "negative", "Every state-changing form carries a token"
    else:
        verdict, title = "negative", "The page has no state-changing form"
    return [Result(NAME, CATEGORY, verdict, title, evidence,
                   url=ctx.url(route), status=status,
                   raw={"forms": len(forms), "posting": len(posting),
                        "without_token": len(unguarded),
                        "same_site": same_site})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
