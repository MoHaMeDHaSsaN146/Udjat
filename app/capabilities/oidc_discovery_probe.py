"""The OpenID discovery document advertises the identity provider's surface.

`/.well-known/openid-configuration` is public by design, so the finding is not
its existence but what it enables: the enabled grant types, the endpoints and
the issuer.  The probe reads it once and reports the weak grant types
(`implicit`, `password`) when present; it never contacts an endpoint it lists.
"""
from __future__ import annotations

import json
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "oidc_discovery_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_WEAK = ("implicit", "password")


def run(ctx: Context) -> list[Result]:
    parts = urllib.parse.urlsplit(ctx.base_url)
    prefix = parts.path.rstrip("/")
    url = f"{parts.scheme}://{parts.netloc}{prefix}/.well-known/openid-configuration"
    response = ctx.get(url)
    status = int(response.get("status") or 0)
    body = text(response)[:200000]
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The discovery document could not be read",
                       f"{url}: {response.get('error') or 'no response'}")]
    if status != 200:
        return [Result(NAME, CATEGORY, "negative", "No OIDC discovery document",
                       f"{url}: {status}", url=url, status=status)]
    try:
        data = json.loads(body)
    except ValueError:
        return [Result(NAME, CATEGORY, "negative",
                       "The answer is not a JSON discovery document",
                       f"{url}: {status}; body starts {body[:60]!r}",
                       url=url, status=status)]
    if not isinstance(data, dict) or "issuer" not in data:
        return [Result(NAME, CATEGORY, "negative",
                       "The JSON is not an OIDC discovery document",
                       f"{url}: keys={list(data)[:5] if isinstance(data, dict) else '-'}",
                       url=url, status=status)]
    grants = [str(g) for g in (data.get("grant_types_supported") or [])]
    weak = [g for g in grants if g.lower() in _WEAK]
    evidence = (f"{url}: issuer={data.get('issuer')}; "
                f"endpoints={sum(1 for k in data if k.endswith('_endpoint'))}; "
                f"grants={', '.join(grants) or 'not listed'}")
    if weak:
        return [Result(NAME, CATEGORY, "candidate",
                       "The identity provider advertises a deprecated grant type",
                       evidence + f"; weak grants: {', '.join(weak)}; the document "
                       "also names every endpoint for the next step",
                       url=url, status=status, raw={"weak": weak,
                                                    "issuer": data.get("issuer")})]
    return [Result(NAME, CATEGORY, "negative",
                   "The discovery document lists no deprecated grant type",
                   evidence, url=url, status=status)]
