"""Does the response let an arbitrary origin read it with the caller's cookies?

A CORS misconfiguration is two headers that must be read together: an
``Access-Control-Allow-Origin`` that echoes the caller's ``Origin`` and an
``Access-Control-Allow-Credentials: true``.  Either alone is harmless; together
they let any site the victim visits read the response with the victim's session.

The probe sends a reserved ``.invalid`` origin, a ``null`` origin, and the
site's own origin as the control.  It reads the two headers; it never sends a
preflight with a method, never sets a cookie and never follows a redirect.

* the canary origin is echoed **and** credentials are allowed -> ``confirmed``;
* the canary is echoed without credentials -> ``candidate``;
* a literal ``*`` with credentials -> ``candidate`` (browsers reject it, so the
  intent is reported, not an exploit);
* a fixed origin, or no header at all -> ``negative``.

GET only, at most four requests.
"""
from __future__ import annotations

import urllib.parse
import uuid

from app.capabilities.base import Context, Result

NAME = "cors_misconfig_probe"
CATEGORY = "CONFIG"
MODE = "probe"
ANONYMOUS = True

_HINTS = (r"api|graphql|account|user|profile|me|data",)


def _headers(response: dict) -> tuple[str, str]:
    headers = {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()}
    return (headers.get("access-control-allow-origin", ""),
            headers.get("access-control-allow-credentials", "").lower())


def run(ctx: Context) -> list[Result]:
    path = (ctx.profile.get("routes") or {}).get("cors")
    if not path:
        path = ctx.route("cors", _HINTS) or "/"
    base = ctx.base_url.rstrip("/")
    if not base.endswith(str(path).rstrip("/")):
        base = ctx.url(path)

    baseline = ctx.get(base, headers=ctx.headers)
    if int(baseline.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route could not be reached",
            f"GET {path}: {baseline.get('error') or 'no response'}", url=base)]

    token = uuid.uuid4().hex[:10]
    canary = f"https://udjat{token}.invalid"
    parts = urllib.parse.urlsplit(base)
    own = f"{parts.scheme}://{parts.netloc}"

    seen: list[str] = []
    shapes = [("canary", canary), ("null", "null")]
    if own:
        shapes.append(("own", own))
    for label, origin in shapes:
        response = ctx.get(base, headers={**ctx.headers, "Origin": origin})
        allow, creds = _headers(response)
        status = int(response.get("status") or 0)
        echo = bool(allow) and (allow == origin or allow == "*")
        seen.append(f"{label}={status}/{allow or '-'}/{creds or '-'}")
        if label == "canary" and echo:
            if allow == "*":
                return [Result(
                    NAME, CATEGORY, "candidate",
                    "Every origin is allowed with a wildcard",
                    f"GET {path}: baseline={baseline.get('status')}; "
                    + ", ".join(seen)
                    + "; Access-Control-Allow-Origin is *, which browsers refuse "
                      "to combine with credentials, so the intent is reported",
                    url=base, status=status,
                    raw={"allow_origin": "*", "allow_credentials": creds})]
            with_creds = creds == "true"
            return [Result(
                NAME, CATEGORY, "confirmed" if with_creds else "candidate",
                ("An arbitrary origin is echoed with credentials"
                 if with_creds else
                 "An arbitrary origin is echoed without credentials"),
                f"GET {path}: baseline={baseline.get('status')}; " + ", ".join(seen)
                + f"; Access-Control-Allow-Origin echoed {allow}"
                + (" and Allow-Credentials is true" if with_creds else
                   " but Allow-Credentials is not true"),
                url=base, status=status,
                raw={"origin": origin, "allow_origin": allow,
                     "allow_credentials": creds})]
        if label == "null" and allow == "null":
            return [Result(
                NAME, CATEGORY, "candidate",
                "The null origin is allowed",
                f"GET {path}: " + ", ".join(seen)
                + "; a sandboxed iframe sends Origin: null, so this is a weaker "
                  "form of the same misconfiguration", url=base, status=status,
                raw={"allow_origin": "null", "allow_credentials": creds})]
    return [Result(
        NAME, CATEGORY, "negative",
        "No caller-chosen origin was allowed",
        f"GET {path}: baseline={baseline.get('status')}; " + ", ".join(seen),
        url=base, status=int(baseline.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
