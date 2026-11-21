"""Does the authorization endpoint redirect to a redirect_uri we chose?

Read-only, two GETs. The first asks the authorize endpoint for a code with a
``redirect_uri`` on ``.invalid`` — a reserved TLD that can never resolve, so
nothing is ever contacted. The second repeats the request with a redirect_uri
on the target's own host, purely to show whether the endpoint redirects at all.

A ``candidate`` needs the server's own ``Location`` to name the ``.invalid``
host: that is an unvalidated redirect target, not a guess. The probe never
logs in, never sends credentials, never follows the redirect and never
exchanges a code, so it cannot obtain a token. A 200 login page, a validation
error, or a redirect that stays on the target host is ``negative``; an
unreachable endpoint is ``blocked``.

What this does *not* prove: that an attacker can steal a code (that needs a
victim's authenticated consent). The result says so and stays a candidate.
"""
from __future__ import annotations

import urllib.parse
import uuid

from app.capabilities.base import Context, Result

NAME = "oauth_redirect_probe"
CATEGORY = "AUTHN"
MODE = "probe"

_REDIRECT = (301, 302, 303, 307, 308)
_GATE = (401, 403, 429)


def _endpoint(ctx: Context) -> str:
    route = ctx.route(
        "oauth_authorize",
        (r"authorize|oauth|openid|connect",),
        methods=("GET",))
    return route or ""


def _client_id(ctx: Context) -> str:
    return (ctx.field("oauth_client_id") or ctx.value("oauth_client_id")
            or str(ctx.setting("oauth_client_id") or ""))


def _with_query(url: str, values: dict[str, str]) -> str:
    parts = urllib.parse.urlsplit(url)
    pairs = [(key, value) for key, value in
             urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
             if key not in values]
    pairs.extend(values.items())
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path,
         urllib.parse.urlencode(pairs), parts.fragment))


def _location_host(resp: dict) -> str:
    location = str((resp.get("headers") or {}).get("location") or "").strip()
    if not location:
        return ""
    return (urllib.parse.urlsplit(location).hostname or "").lower()


def run(ctx: Context) -> list[Result]:
    route = _endpoint(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No authorization endpoint declared",
            "profile.routes.oauth_authorize or a discovered authorize route "
            "is required")]
    client_id = _client_id(ctx)
    if not client_id:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No OAuth client identifier available",
            "profile.fields.oauth_client_id is required; every authorize "
            "request needs a registered client")]

    canary = f"udjat-{uuid.uuid4().hex[:8]}.invalid"
    external_uri = f"https://{canary}/callback"
    local_uri = ctx.base_url.rstrip("/") + "/oauth/callback"
    state = uuid.uuid4().hex[:8]
    base = ctx.url(route)

    def authorize(redirect_uri: str) -> dict:
        return ctx.get(_with_query(base, {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid",
            "state": state,
        }), headers=ctx.headers)

    external = authorize(external_uri)
    status = int(external.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The authorization endpoint could not be reached",
            f"{external.get('error') or 'no response'}", url=base)]
    if status in _GATE:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The authorization endpoint answered a gate",
            f"status={status}", url=base, status=status)]
    control = authorize(local_uri)
    control_status = int(control.get("status") or 0)
    control_host = _location_host(control)

    host = _location_host(external)
    evidence = (f"external redirect_uri host={canary}; response={status}; "
                f"Location host={host or 'absent'}; same-host control="
                f"{control_status}/{control_host or 'no-location'}; "
                "no login attempted, no redirect followed, no code exchanged")
    if status in _REDIRECT and host == canary:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The authorization endpoint redirects to an arbitrary external host",
            evidence + "; the server itself emitted a Location naming the "
            ".invalid host, so the redirect_uri is not bound to a registered "
            "callback — code theft still needs a victim's consent",
            url=base, status=status,
            raw={"route": route, "canary_host": canary,
                 "control": {"status": control_status,
                             "location_host": control_host},
                 "login_attempted": False,
                 "followed_redirect": False})]
    if status in _REDIRECT and host and host != canary:
        return [Result(
            NAME, CATEGORY, "negative",
            "The endpoint redirected, but not to the supplied host",
            evidence + "; the redirect_uri was replaced or normalised",
            url=base, status=status,
            raw={"location_host": host, "route": route})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The endpoint did not redirect to the supplied external host",
        evidence + "; a login page or validation error is not an open redirect",
        url=base, status=status, raw={"route": route})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
