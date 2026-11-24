"""Does the application's own JWT leave the key source to the attacker?

Three header claims decide where a verifier gets its key: ``jku`` (a URL),
``jwk`` (an embedded key) and ``kid`` (a key id the server resolves, sometimes
as a file path).  A token an application issues with any of them is a token
whose verification depends on data the client can influence, and ``alg: none``
means the verifier was told to skip the signature entirely.

Read-only by construction: the token is read from a response the target already
sent — a ``Set-Cookie`` value or a JWT-shaped string in the body — and only the
header segment is decoded.  Nothing is forged, re-signed, replayed or presented
to an endpoint, which is why this is CONFIG and not a critical AUTHN check; the
reasoning a reviewer needs is in ``techniques/CLASSIFICATION.md``.

The token itself is never printed: the evidence names the claim, the algorithm
and the shape of ``kid``.
"""
from __future__ import annotations

import base64
import json
import re

from app.capabilities.base import Context, Result, text

NAME = "jwt_key_source_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_PATH_CHARS = re.compile(r"[/\\.]|%2f|%5c", re.I)


def _decode(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _tokens(response: dict) -> list[str]:
    """JWT-shaped strings from the cookies and the body, in that order."""
    found: list[str] = []
    for cookie in response.get("set_cookies") or []:
        for match in _TOKEN.finditer(str(cookie)):
            found.append(match.group(0))
    for match in _TOKEN.finditer(text(response)):
        found.append(match.group(0))
    seen: set[str] = set()
    unique = [token for token in found if not (token in seen or seen.add(token))]
    return unique[:10]


def _findings(header: dict) -> tuple[list[str], list[str]]:
    """(violations, shapes) for one decoded header."""
    broken: list[str] = []
    shapes: list[str] = []
    alg = str(header.get("alg") or "").lower()
    if alg in ("none", ""):
        broken.append(f"alg={alg or 'missing'}")
    if isinstance(header.get("jku"), str) and header["jku"]:
        broken.append("jku claim")
    if isinstance(header.get("jwk"), dict) and header["jwk"]:
        broken.append("embedded jwk claim")
    kid = header.get("kid")
    if isinstance(kid, str) and kid:
        if _PATH_CHARS.search(kid):
            broken.append("kid contains a path character")
        shapes.append(f"kid_length={len(kid)}")
    shapes.append(f"alg={alg or 'missing'}")
    return broken, shapes


def run(ctx: Context) -> list[Result]:
    route = ctx.route("jwt") or "/"
    url = ctx.url(route)
    response = ctx.get(url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be fetched",
            f"GET {route}: {response.get('error') or 'no response'}", url=url)]

    tokens = _tokens(response)
    if not tokens:
        return [Result(
            NAME, CATEGORY, "negative",
            "The response carries no JWT",
            f"GET {route}: status={status}; tokens=0; a token issued on a "
            "later step is reported when that step is probed",
            url=url, status=status)]

    hits: list[tuple[str, list[str]]] = []
    shapes: list[str] = []
    for token in tokens:
        header = _decode(token.split(".", 1)[0])
        if not header:
            shapes.append("undecodable header")
            continue
        broken, found = _findings(header)
        shapes.extend(found)
        if broken:
            hits.append((header.get("alg"), broken))

    evidence = (f"GET {route}: status={status}; tokens={len(tokens)}; "
                + "; ".join(dict.fromkeys(shapes)))
    if not hits:
        return [Result(
            NAME, CATEGORY, "negative",
            "The token's key source is not client-shaped",
            evidence + "; no jku/jwk claim, no path-shaped kid, and no "
            "alg=none", url=url, status=status)]
    detail = "; ".join(f"token {index}: {', '.join(broken)}"
                       for index, (_alg, broken) in enumerate(hits, 1))
    return [Result(
        NAME, CATEGORY, "candidate",
        "The issued JWT lets the client influence key resolution",
        evidence + "; " + detail + "; a verifier that honours this claim takes "
        "its key from data the client controls",
        url=url, status=status,
        raw={"tokens": len(tokens),
             "violations": [broken for _alg, broken in hits],
             "shapes": list(dict.fromkeys(shapes))})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
