"""Does the host publish an Agent2Agent (A2A) agent card?

A2A is a second protocol on the same origin: an agent card advertises the
agent's skills, its endpoint and, if any, its security schemes.  A published
card is public by design, so the finding is the surface itself — which skills
are callable and whether the card declares authentication — not a vulnerability.

Two well-known paths are read once each: the current
``/.well-known/agent-card.json`` and the legacy ``/.well-known/agent.json``.
No endpoint the card lists is contacted.  GET only, two requests.
"""
from __future__ import annotations

import json
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "a2a_agent_card_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

PATHS = ("/.well-known/agent-card.json", "/.well-known/agent.json")


def _is_card(data) -> bool:
    if not isinstance(data, dict):
        return False
    if not str(data.get("name") or "").strip():
        return False
    return any(key in data for key in ("skills", "capabilities", "url",
                                       "preferredTransport", "protocolVersion"))


def run(ctx: Context) -> list[Result]:
    parts = urllib.parse.urlsplit(ctx.base_url)
    prefix = parts.path.rstrip("/")
    attempts: list[str] = []
    for path in PATHS:
        url = f"{parts.scheme}://{parts.netloc}{prefix}{path}"
        response = ctx.get(url)
        status = int(response.get("status") or 0)
        if status == 0:
            attempts.append(f"{path}: {response.get('error') or 'no response'}")
            continue
        if status != 200:
            attempts.append(f"{path}: {status}")
            continue
        body = text(response)[:200000]
        try:
            data = json.loads(body)
        except ValueError:
            attempts.append(f"{path}: 200 but not JSON")
            continue
        if not _is_card(data):
            attempts.append(f"{path}: JSON but not an agent card")
            continue
        skills = data.get("skills") if isinstance(data.get("skills"), list) else []
        capabilities = (data.get("capabilities")
                        if isinstance(data.get("capabilities"), dict) else {})
        schemes = data.get("securitySchemes")
        schemes = schemes if isinstance(schemes, (dict, list)) else []
        evidence = (f"{url}: name={data.get('name')!r}; "
                    f"protocol={data.get('protocolVersion') or 'not stated'}; "
                    f"skills={len(skills)}; "
                    f"capabilities={', '.join(sorted(capabilities)[:6]) or 'none'}; "
                    f"securitySchemes={len(schemes)}")
        title = "The host publishes an A2A agent card"
        if not schemes:
            title += " with no declared security scheme"
        return [Result(
            NAME, CATEGORY, "confirmed", title,
            evidence + "; the card only advertises the surface — no listed "
            "endpoint was contacted and no skill was invoked",
            url=url, status=status,
            raw={"path": path, "skills": len(skills),
                 "capabilities": sorted(capabilities),
                 "security_schemes": len(schemes),
                 "protocol_version": data.get("protocolVersion") or ""})]
    if not attempts:
        attempts.append("no path answered")
    return [Result(
        NAME, CATEGORY, "negative", "No A2A agent card is published",
        "; ".join(attempts), url=ctx.url(PATHS[0]))]
