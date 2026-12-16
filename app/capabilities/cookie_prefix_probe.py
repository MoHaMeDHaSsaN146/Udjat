"""Do the ``__Host-`` and ``__Secure-`` cookie prefixes survive the rules?

A prefix is a promise the *browser* enforces: ``__Host-`` requires ``Secure``,
``Path=/`` and no ``Domain``; ``__Secure-`` requires ``Secure``.  A server can
set a prefixed name that breaks every one of those rules — the browser then
drops the cookie, so whatever the application believed it had stored does not
exist, and any code path that trusts the prefix for integrity (a session
cookie that a sibling subdomain must not be able to overwrite) is trusting a
name rather than a guarantee.

Read-only: one GET, no body, no cookie jar change on the target.  The verdict
is ``candidate`` because a decorative prefix is only interesting when the name
carries something worth protecting; the finding names the prefix, the rule it
broke, and the cookie's attributes, never the value.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result

NAME = "cookie_prefix_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_HOST = "__host-"
_SECURE = "__secure-"


def _pairs(raw: str) -> dict[str, str]:
    """``name=value; Path=/; Secure`` -> attributes, keys lowercased."""
    out: dict[str, str] = {}
    for part in str(raw).split(";"):
        chunk = part.strip()
        if not chunk:
            continue
        key, _, value = chunk.partition("=")
        out[key.strip().lower()] = value.strip()
    return out


def _name(raw: str) -> str:
    return str(raw).split(";", 1)[0].split("=", 1)[0].strip()


def _violations(cookie: str) -> list[str]:
    """Rule names broken by one prefixed cookie; empty for a conforming one."""
    name = _name(cookie).lower()
    attrs = _pairs(cookie)
    broken: list[str] = []
    if name.startswith(_HOST):
        if "secure" not in attrs:
            broken.append("host-prefix-without-secure")
        path = attrs.get("path")
        if path != "/":
            broken.append("host-prefix-without-root-path")
        if "domain" in attrs:
            broken.append("host-prefix-with-domain")
    elif name.startswith(_SECURE):
        if "secure" not in attrs:
            broken.append("secure-prefix-without-secure")
    return broken


def _describe(cookie: str) -> str:
    """Cookie name plus its attribute names, never the value."""
    attrs = sorted(key for key in _pairs(cookie) if key != _name(cookie))
    return f"{_name(cookie)}[{','.join(attrs)}]"


def run(ctx: Context) -> list[Result]:
    route = ctx.route("cookie_prefix") or "/"
    url = ctx.url(route)
    response = ctx.get(url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be fetched",
            f"GET {route}: {response.get('error') or 'no response'}", url=url)]
    cookies = response.get("set_cookies") or []
    prefixed = [cookie for cookie in cookies
                if _name(cookie).lower().startswith((_HOST, _SECURE))]
    evidence = (f"GET {route}: status={status}; set_cookie={len(cookies)}; "
                f"prefixed={len(prefixed)}")
    if not cookies:
        return [Result(
            NAME, CATEGORY, "negative",
            "The response sets no cookie at all",
            evidence + "; nothing to check, and a page that sets a cookie on a "
            "later step is reported when that step is probed",
            url=url, status=status)]
    if not prefixed:
        return [Result(
            NAME, CATEGORY, "negative",
            "No cookie uses a security prefix",
            evidence + "; without a __Host-/__Secure- name there is no prefix "
            "rule to break (a session cookie that should have used one is a "
            "design note, not this check)",
            url=url, status=status)]
    broken: list[tuple[str, list[str]]] = []
    for cookie in prefixed:
        reasons = _violations(cookie)
        if reasons:
            broken.append((cookie, reasons))
    if not broken:
        return [Result(
            NAME, CATEGORY, "negative",
            "Every prefixed cookie satisfies its prefix rules",
            evidence + "; " + ", ".join(_describe(c) for c in prefixed),
            url=url, status=status)]
    detail = "; ".join(f"{_describe(cookie)} breaks {', '.join(reasons)}"
                       for cookie, reasons in broken)
    return [Result(
        NAME, CATEGORY, "candidate",
        "A security-prefixed cookie ignores its prefix rules",
        evidence + "; " + detail + "; a browser discards such a cookie, so the "
        "prefix protects nothing",
        url=url, status=status,
        raw={"cookies": len(cookies), "prefixed": len(prefixed),
             "broken": [{"name": _name(cookie), "rules": reasons}
                        for cookie, reasons in broken]})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
