"""Review the claims of a captured JWT without touching its signature.

Read-only and offline: no request is sent. The captured token is split into
header and payload (base64url decoded, never verified, never logged), and the
structure is checked for the claim shapes that make a forged token worth
testing by hand:

* ``alg: none`` — the token is presented without a signature
* ``jku`` / ``x5u`` naming a host other than the target — an external key
  source the verifier may fetch
* a ``kid`` carrying path, URL or query metacharacters — a key-id lookup that
  is not a plain identifier
* a missing ``exp``, or a lifetime longer than 30 days
* a missing ``aud`` — the token is not bound to this service

Any hit is a ``candidate``; a token with none is ``negative``. Forging a token
and replaying it is AUTHN-critical and is **not** done here — the result names
the claim to verify and stops. No token, or a string that is not a three-part
JWS, is ``blocked``.
"""
from __future__ import annotations

import base64
import json
import re
import urllib.parse

from app.capabilities.base import Context, Result

NAME = "jwt_claims_probe"
CATEGORY = "AUTHN"
MODE = "probe"

_MAX_LIFETIME = 30 * 24 * 3600
_KID_META = re.compile(r"(?:\.\.|[/\\$'\"`;]|%2e|%2f)", re.I)


def _part(token_part: str):
    try:
        raw = token_part + "=" * (-len(token_part) % 4)
        value = json.loads(base64.urlsafe_b64decode(raw.encode()))
    except (ValueError, UnicodeError):
        return None
    return value if isinstance(value, dict) else None


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


def run(ctx: Context) -> list[Result]:
    token = ctx.value("token") or str(ctx.setting("token") or "")
    if not token:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No captured JWT to review",
            "profile.objects.token or profile.settings.token is required")]

    parts = str(token).split(".")
    if len(parts) != 3:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The captured value is not a three-part JWS",
            f"segments={len(parts)}; an opaque or encrypted token is not "
            "reviewed by this claim check")]
    header = _part(parts[0])
    claims = _part(parts[1])
    if header is None or claims is None:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The JWT header or payload is not readable JSON",
            "base64url decode failed; the token is not a plain JWS")]

    risks: list[tuple[str, str]] = []
    alg = str(header.get("alg") or "")
    if alg.strip().lower() == "none":
        risks.append(("alg-none",
                      "the token is presented without a signature (alg=none)"))
    target_host = _host(ctx.base_url)
    for key in ("jku", "x5u"):
        value = str(header.get(key) or "")
        if not value:
            continue
        host = _host(value)
        if not host or host != target_host:
            risks.append((f"external-{key}",
                          f"{key} names a key source outside the target host"))
    kid = str(header.get("kid") or "")
    if kid and _KID_META.search(kid):
        risks.append(("kid-meta",
                      "kid carries path, URL or query metacharacters"))

    exp = claims.get("exp")
    if exp is None:
        risks.append(("no-exp", "the payload has no exp claim"))
    elif isinstance(exp, (int, float)) and not isinstance(exp, bool):
        issued = claims.get("iat")
        if isinstance(issued, (int, float)) and not isinstance(issued, bool):
            lifetime = int(exp) - int(issued)
            if lifetime > _MAX_LIFETIME:
                risks.append(("long-lived",
                              f"lifetime is {lifetime}s, over 30 days"))
    if "aud" not in claims:
        risks.append(("no-aud", "the payload has no aud claim"))

    codes = [code for code, _reason in risks]
    if not risks:
        return [Result(
            NAME, CATEGORY, "negative",
            "The JWT claims carry no risky shape",
            f"alg={alg or 'absent'}; exp present; aud present; no external "
            "key source and a plain kid",
            raw={"alg": alg, "risk_codes": []})]

    evidence = (f"alg={alg or 'absent'}; claims: " +
                "; ".join(f"{code} ({reason})" for code, reason in risks) +
                "; the signature was not modified, no token was forged and "
                "no request was sent")
    return [Result(
        NAME, CATEGORY, "candidate",
        f"JWT structure carries {len(risks)} claim(s) worth manual verification",
        evidence,
        raw={"alg": alg,
             "risk_codes": codes,
             "has_kid": bool(kid),
             "requires_manual_verification": True})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
