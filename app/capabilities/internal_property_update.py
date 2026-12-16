"""Internal property update: is a server-only field writable through the object PUT?

Generic mass-assignment check. It writes one inert marker into the declared
internal field and reads the object back; the marker is not a command, path or
credential. State-changing, so gated behind ``allow_state_change``.
"""
from __future__ import annotations

from app.capabilities.base import (Context, ReadyRequest, Result, dossier,
                                   fill, ok, text)

NAME = "internal_property_update"
CATEGORY = "CONFIG"
MODE = "gated"


def run(ctx: Context) -> list[Result]:
    template = ctx.route("internal_property_update",
                         (r"video|media|profile|document|asset",),
                         methods=("PUT",))
    field = ctx.field("internal_field", "conversion_params")
    object_id = ctx.object_id("video") or ctx.value("object_id")
    marker = str(ctx.setting("marker", "udjat-capability-marker"))
    if not template or not object_id:
        return [Result(NAME, CATEGORY, "blocked",
                       "No writable object route for the internal-field check",
                       "profile.routes.internal_property_update and "
                       "profile.objects.video are required")]
    concrete = fill(template, object_id) if "{" in template or "<" in template else template
    if not concrete:
        return [Result(NAME, CATEGORY, "blocked",
                       "Route does not carry exactly one identifier placeholder",
                       f"route={template!r}")]
    url = ctx.url(concrete)
    steps = [
        f"PUT {url} with {field}={marker!r}",
        "GET the object and confirm the server stored the marker",
        "restore the original value when the target is shared",
    ]
    manual = ReadyRequest("PUT", url,
                          headers={**ctx.headers,
                                   "Content-Type": "application/json"},
                          body={field: marker})
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Internal property update needs an object write", steps,
            "state-changing object update withheld", requests=[manual],
            expected=(f"A GET of the same object afterwards contains the inert "
                      f"marker {marker!r} in {field!r}: the server stored a "
                      "client-supplied internal value."),
            false_positive=("A 2xx that ignores the field and returns the old "
                            "value is not mass assignment; compare the "
                            "read-back with the pre-write body."),
            limits=["This writes server state; capture the original value "
                    "before the PUT and restore it afterwards.",
                    "Use the declared test object, never another user's "
                    "asset."])]
    written = ctx.send("PUT", url, headers=ctx.headers,
                       json_body={field: marker})
    if not ok(written):
        return [Result(NAME, CATEGORY, "blocked",
                       "Object update was rejected",
                       f"PUT -> {written.get('status')}", url=url,
                       status=int(written.get("status") or 0))]
    read_back = ctx.get(url, headers=ctx.headers)
    if not ok(read_back):
        return [Result(NAME, CATEGORY, "candidate",
                       "Update succeeded but the read-back failed",
                       f"GET -> {read_back.get('status')}", url=url,
                       status=int(read_back.get("status") or 0))]
    if marker in text(read_back):
        return [Result(
            NAME, CATEGORY, "confirmed",
            "Internal property accepted a client-supplied value",
            f"PUT -> {written.get('status')}; read-back contains the inert "
            f"marker in {field!r}",
            url=url, status=int(written.get("status") or 0), critical=True,
            raw={"field": field, "marker": marker,
                 "steps": steps})]
    return [Result(NAME, CATEGORY, "candidate",
                   "Update answered 2xx but the marker is absent on read-back",
                   f"PUT -> {written.get('status')}; read-back does not echo "
                   f"{field!r}",
                   url=url, status=int(written.get("status") or 0),
                   raw={"field": field, "marker": marker})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
