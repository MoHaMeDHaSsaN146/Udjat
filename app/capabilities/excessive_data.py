"""Excessive data exposure: does a peer object response carry PII?

Generic: request an object route with a peer session and look for personal data
two ways, because either can be the only visible one:

* a field name shaped like PII (email, phone, name, address, SSN, date of
  birth), or
* a value shaped like PII (an address, an international phone number, an SSN)
  sitting under a generic key, e.g. ``contacts[].value`` in a type/value pair.

Values that belong to the requesting session itself are excluded: returning
your own email is not an exposure. Field names, value kinds and paths are
reported; values are never stored. GET only.
"""
from __future__ import annotations

import re

from app.capabilities.base import (Context, Result, denied, field_names, fill,
                                   ok, payload, scalar_paths)

NAME = "excessive_data"
CATEGORY = "AUTHZ"
MODE = "probe"
NEEDS_PEER = True

_PII_RE = re.compile(
    r"(?i)^(?:e[-_]?mail|phone|mobile|number|full[-_]?name|first[-_]?name|"
    r"last[-_]?name|name|address|ssn|social[-_]?security|dob|birth)")
_PII_VALUES = (
    ("email", re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")),
    ("phone", re.compile(r"^\+?\d[\d\s().-]{6,}\d$")),
    ("ssn", re.compile(r"^\d{3}-\d{2}-\d{4}$")),
)
_VALUE_KIND_MAX = 8


def _pii_values(body, exclude: set[str]) -> list[tuple[str, str]]:
    """(path, kind) for PII-shaped string values, never the value itself."""
    hits: list[tuple[str, str]] = []
    for path, value in scalar_paths(body):
        cleaned = value.strip()
        if not cleaned or cleaned.lower() in exclude:
            continue
        for kind, pattern in _PII_VALUES:
            if not pattern.match(cleaned):
                continue
            if kind == "phone" and sum(ch.isdigit() for ch in cleaned) < 8:
                continue
            hits.append((path, kind))
            break
    return hits[:_VALUE_KIND_MAX]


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
    names = sorted(name for name in field_names(body) if _PII_RE.match(name))
    own = {str(ctx.value("peer_subject")).strip().lower(),
           str(ctx.value("peer_email")).strip().lower()} - {""}
    values = _pii_values(body, own)
    if not names and not values:
        return [Result(NAME, CATEGORY, "negative",
                       "Peer object response has no PII-shaped field or value",
                       "no email/phone/name/address field and no PII-shaped "
                       "value was found",
                       url=url, status=int(peer.get("status") or 0))]
    parts = []
    if names:
        parts.append(f"fields {', '.join(names[:8])}")
    if values:
        parts.append("PII-shaped values at "
                     + ", ".join(f"{path} ({kind})" for path, kind in values))
    return [Result(
        NAME, CATEGORY, "confirmed",
        "Peer object response exposes another user's personal data",
        f"peer GET -> {peer.get('status')}; {'; '.join(parts)} belong to the "
        "object owner; values are not stored",
        url=url, status=int(peer.get("status") or 0),
        raw={"fields": names[:20],
             "value_paths": [{"path": path, "kind": kind}
                             for path, kind in values],
             "route": template, "object_id": str(object_id)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
