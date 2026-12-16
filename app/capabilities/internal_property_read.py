"""Internal property exposure: does an object response carry server-only fields?

Generic: read one object as its owner and look for field names that describe
server-side state (conversion/transcoding parameters, role, admin flags,
credit, debug or private markers). A profile may declare the exact internal
field, which raises the verdict from candidate to confirmed. GET only.
"""
from __future__ import annotations

import re

from app.capabilities.base import (Context, Result, field_names, fill, ok,
                                   payload)

NAME = "internal_property_read"
CATEGORY = "CONFIG"
MODE = "probe"

_INTERNAL_RE = re.compile(
    r"(?i)(internal|conversion|transcod|processing|pipeline|storage|tier|"
    r"quota|capacity|is[-_]?admin|role|permission|secret|token|"
    r"credit|balance|margin|flag|debug|private|server)")


def run(ctx: Context) -> list[Result]:
    template = ctx.route(
        "internal_property",
        (r"video|media|profile|document|asset|image|account",),
    )
    object_id = ctx.object_id("video") or ctx.value("object_id")
    if not template or not object_id:
        return [Result(NAME, CATEGORY, "blocked",
                       "No object route and identifier for the internal-field check",
                       "profile.routes.internal_property and "
                       "profile.objects.video are required")]
    concrete = fill(template, object_id) if "{" in template or "<" in template else template
    if not concrete:
        return [Result(NAME, CATEGORY, "blocked",
                       "Route does not carry exactly one identifier placeholder",
                       f"route={template!r}")]
    url = ctx.url(concrete)
    owner = ctx.get(url, headers=ctx.headers)
    if not ok(owner):
        return [Result(NAME, CATEGORY, "blocked",
                       "Owner cannot read the object",
                       f"GET -> {owner.get('status')}", url=url,
                       status=int(owner.get("status") or 0))]
    body = payload(owner)
    if not isinstance(body, (dict, list)):
        return [Result(NAME, CATEGORY, "blocked",
                       "Object response is not JSON",
                       "field names cannot be judged from a non-JSON body",
                       url=url, status=int(owner.get("status") or 0))]
    names = field_names(body)
    declared = (ctx.profile.get("fields") or {}).get("internal_fields") or []
    if isinstance(declared, str):
        declared = [declared]
    declared_hits = [name for name in declared if name in names]
    if declared_hits:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "Object response exposes the declared internal property",
            f"GET -> {owner.get('status')}; declared field(s) "
            f"{', '.join(declared_hits)} are present in the JSON body",
            url=url, status=int(owner.get("status") or 0),
            raw={"fields": declared_hits, "route": template,
                 "declared": True})]
    heuristic = sorted(name for name in names if _INTERNAL_RE.search(name))
    if heuristic:
        return [Result(
            NAME, CATEGORY, "candidate",
            "Object response carries internal-looking field names",
            f"GET -> {owner.get('status')}; heuristic fields "
            f"{', '.join(heuristic[:8])}; these describe server-side state "
            "(storage/processing/role/etc.) but no profile declaration "
            "proves the field is outside the public contract, so this stays "
            "a review candidate",
            url=url, status=int(owner.get("status") or 0),
            raw={"fields": heuristic[:20], "route": template,
                 "declared": False})]
    return [Result(NAME, CATEGORY, "negative",
                   "No internal-looking field in the object response",
                   "the JSON body exposes only ordinary object fields",
                   url=url, status=int(owner.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
