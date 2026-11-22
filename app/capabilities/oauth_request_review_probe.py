"""Does a captured authorization request drop the parameters that bind it?

Offline: the authorize URL is supplied in the profile and parsed here. No
request is sent, no code is exchanged and no login page is fetched. The probe
reports a ``candidate`` for a missing ``state``, a code flow without PKCE, an
implicit response type, a plaintext or loopback-less ``http`` redirect, and a
redirect whose host is smuggled through userinfo or a wildcard.
"""
from __future__ import annotations

import urllib.parse

from app.capabilities.base import Context, Result

NAME = "oauth_request_review_probe"
CATEGORY = "IDENT"
MODE = "review"

_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def review(url: str) -> list[str]:
    """Every binding the request drops, as short sentences."""
    parts = urllib.parse.urlsplit(str(url or "").strip())
    values = urllib.parse.parse_qs(parts.query, keep_blank_values=True)

    def first(key: str) -> str:
        return (values.get(key) or [""])[0]

    problems: list[str] = []
    if not first("state"):
        problems.append("no state parameter, so the callback is not bound to "
                        "the request")
    response_type = first("response_type").lower()
    if "token" in response_type or "id_token" in response_type:
        problems.append(f"implicit response_type={response_type}")
    if response_type == "code" and not first("code_challenge"):
        problems.append("authorization code flow without PKCE")
    redirect = first("redirect_uri")
    parsed = urllib.parse.urlsplit(redirect)
    host = (parsed.hostname or "").lower()
    if not redirect:
        problems.append("no redirect_uri")
    else:
        if parsed.scheme == "http" and host not in _LOOPBACK:
            problems.append("redirect_uri is plaintext http")
        if parsed.username or parsed.password or "@" in parsed.netloc:
            problems.append("redirect_uri carries userinfo before the host")
        if "*" in redirect or ".." in parsed.path:
            problems.append("redirect_uri is a wildcard or traversal shape")
    scope = first("scope").lower()
    if "offline_access" in scope and not first("code_challenge"):
        problems.append("offline_access requested without PKCE")
    return problems


def run(ctx: Context) -> list[Result]:
    url = ctx.value("oauth_authorize_url") or str(
        ctx.setting("oauth_authorize_url") or "")
    if not url:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No captured authorization request in the profile",
            "profile.objects.oauth_authorize_url is required; the probe does "
            "not start a login flow")]
    if "?" not in url:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The supplied URL carries no authorization parameters",
            "expected an authorize URL with a query string", raw={"offline": True})]
    problems = review(url)
    if problems:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The authorization request drops a binding parameter",
            "; ".join(problems), raw={"offline": True, "problems": problems})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The authorization request carries state, PKCE and a bound redirect",
        "offline review only; code exchange and client binding are not "
        "attempted", raw={"offline": True})]


__all__ = ["run", "review", "NAME", "CATEGORY", "MODE"]
