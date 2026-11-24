"""Is the WebAuthn relying-party id the site the user is actually on?

Passkeys are bound to an RP ID, and the browser refuses a credential whose RP ID
is not a suffix of the current host.  A front end that asks for an RP ID it does
not own either fails (the browser blocks it) or, worse, was configured with a
parent domain, so every subdomain in that tree can mint assertions for the
credential — the shape WSTG 08/40 cares about.

Read-only: two GETs.  The page is read for the WebAuthn call sites, and the
declared options route is read for the ``rp.id`` it advertises.  A missing page
or a route that answers 405/404 is ``negative``/``blocked``, never a finding.
"""
from __future__ import annotations

import json
import urllib.parse

from app.capabilities.base import Context, Result, payload, text

NAME = "webauthn_rp_probe"
# CONFIG, not AUTHN: AGENTS.md makes every AUTHN-category check critical and
# therefore dossier-only. What is measured here is a binding declared in a
# response (rp.id against the current host), not a credential being accepted.
CATEGORY = "CONFIG"
MODE = "probe"

_MARKERS = ("navigator.credentials.create", "navigator.credentials.get",
            "PublicKeyCredential", "startAuthentication", "startRegistration")


def _registrable(host: str) -> str:
    parts = [p for p in host.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def _rp_id(resp: dict) -> str:
    node = payload(resp)
    if isinstance(node, dict):
        rp = node.get("rp") or (node.get("publicKey") or {}).get("rp")
        if isinstance(rp, dict) and isinstance(rp.get("id"), str):
            return rp["id"].strip().lower()
    return ""


def run(ctx: Context) -> list[Result]:
    route = ctx.route("webauthn") or "/"
    page = ctx.get(ctx.url(route))
    status = int(page.get("status") or 0)
    if not status:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be fetched",
                       f"GET {route}: {page.get('error') or 'no response'}",
                       url=ctx.url(route))]

    body = text(page)
    markers = [m for m in _MARKERS if m in body]
    if not markers:
        return [Result(NAME, CATEGORY, "negative",
                       "The page does not use WebAuthn",
                       f"GET {route}: status={status}; no WebAuthn call site in "
                       f"{len(body)} bytes", url=ctx.url(route), status=status)]

    options_route = ctx.route("webauthn_options") or ""
    rp_id = ""
    if options_route:
        options = ctx.get(ctx.url(options_route))
        rp_id = _rp_id(options)
    host = urllib.parse.urlsplit(ctx.base_url).hostname or ""
    evidence = (f"GET {route}: status={status}; markers={len(markers)}; "
                f"host={host}; rp_id={rp_id or 'not advertised'}")
    if not rp_id:
        return [Result(NAME, CATEGORY, "negative",
                       "WebAuthn is used but no RP ID is advertised to compare",
                       evidence + "; declare webauthn_options to check the binding",
                       url=ctx.url(route), status=status,
                       raw={"markers": markers})]
    if host == rp_id or host.endswith("." + rp_id):
        return [Result(NAME, CATEGORY, "negative",
                       "The RP ID is the site's own domain",
                       evidence + "; the credential cannot be asserted from a "
                       "sibling host", url=ctx.url(route), status=status,
                       raw={"rp_id": rp_id})]
    if _registrable(host) == _registrable(rp_id):
        return [Result(NAME, CATEGORY, "candidate",
                       "The RP ID is a parent or sibling of this host",
                       evidence + f"; the browser will refuse this host, and if "
                       f"{rp_id} is reachable, it can mint assertions for the "
                       "same credentials",
                       url=ctx.url(route), status=status, raw={"rp_id": rp_id})]
    return [Result(NAME, CATEGORY, "negative",
                   "The RP ID belongs to a different registrable domain",
                   evidence + "; the browser blocks the call, so this is a "
                   "configuration error rather than a credential scope",
                   url=ctx.url(route), status=status, raw={"rp_id": rp_id})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
