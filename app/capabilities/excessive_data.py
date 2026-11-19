"""Excessive data exposure: does a peer object response carry PII fields?

Generic: request an object route with a peer session and count PII-shaped field
names (email, phone, number, full name, address, SSN, date of birth). Field
names are reported; values are never stored. GET only.
"""
from __future__ import annotations

import re

from app.capabilities.base import (Context, Result, denied, field_names, fill,
                                   ok, payload)

NAME = "excessive_data"
CATEGORY = "AUTHZ"
MODE = "probe"

_PII_RE = re.compile(
    r"(?i)^(?:e[-_]?mail|phone|mobile|number|full[-_]?name|first[-_]?name|"
    r"last[-_]?name|name|address|ssn|social[-_]?security|dob|birth)")


def run(ctx: Context) -> list[Result]:
    template = ctx.route(
        "excessive_data",
        (r"order|account|profile|user|invoice|customer|ticket",),
    )
    object_id = ctx.object_id("order") or ctx.value("object_id")
    if not template or not object_id:
        return [Result(NAME, CATEGORY, "blocked",
                       "No object route and identifier for the PII check",
                       "profile.routes.excessive_data and "
                       "profile.objects.order are required")]
    concrete = fill(template, object_id) if "{" in template or "<" in template else template
    if not concrete:
        return [Result(NAME, CATEGORY, "blocked",
                       "Route does not carry exactly one identifier placeholder",
                       f"route={template!r}")]
    url = ctx.url(concrete)
    peer = ctx.get(url, headers=ctx.peer_headers)
    if denied(peer):
        return [Result(NAME, CATEGORY, "negative",
                       "Peer session is denied the object",
                       f"peer GET -> {peer.get('status')}", url=url,
                       status=int(peer.get("status") or 0))]
    if not ok(peer):
        return [Result(NAME, CATEGORY, "blocked",
                       "Peer response is neither an object nor a denial",
                       f"peer GET -> {peer.get('status')}", url=url,
                       status=int(peer.get("status") or 0))]
    body = payload(peer)
    if not isinstance(body, (dict, list)):
        return [Result(NAME, CATEGORY, "blocked",
                       "Peer response is not JSON",
                       "field names cannot be judged from a non-JSON body",
                       url=url, status=int(peer.get("status") or 0))]
    hits = sorted(name for name in field_names(body) if _PII_RE.match(name))
    if not hits:
        return [Result(NAME, CATEGORY, "negative",
                       "Peer object response has no PII-shaped field",
                       "no email/phone/name/address field was found",
                       url=url, status=int(peer.get("status") or 0))]
    return [Result(
        NAME, CATEGORY, "confirmed",
        "Peer object response exposes another user's PII fields",
        f"peer GET -> {peer.get('status')}; JSON fields "
        f"{', '.join(hits[:8])} belong to the object owner; values are not "
        "stored",
        url=url, status=int(peer.get("status") or 0),
        raw={"fields": hits[:20], "route": template,
             "object_id": str(object_id)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
