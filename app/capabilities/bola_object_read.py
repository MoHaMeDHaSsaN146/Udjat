"""BOLA object read: replay one object URL with an owner and a peer session.

Generic: the route is a template with one object placeholder, and the profile
(or inventory) supplies the object id. A peer 2xx that returns the owner's
marker and the owner's JSON shape is a BOLA candidate; 401/403/404 is a
negative. GET only; no body is stored.
"""
from __future__ import annotations

from app.capabilities.base import (Context, Result, denied, fill, ok,
                                   similar, text)

NAME = "bola_object_read"
CATEGORY = "AUTHZ"
MODE = "probe"


def run(ctx: Context) -> list[Result]:
    template = ctx.route(
        "bola_object",
        (r"vehicle|car|account|profile|device", r"location|details|info|profile"),
    )
    if not template:
        return [Result(NAME, CATEGORY, "blocked",
                       "No object route with a replayable identifier",
                       "profile.routes.bola_object or an inventory route with "
                       "a vehicle/account object was not found")]
    object_id = ctx.object_id("vehicle") or ctx.value("object_id")
    if not object_id:
        return [Result(NAME, CATEGORY, "blocked",
                       "No owner object identifier available",
                       "profile.objects.vehicle or a stored object id is required")]
    concrete = fill(template, object_id)
    if not concrete:
        return [Result(NAME, CATEGORY, "blocked",
                       "Route does not carry exactly one identifier placeholder",
                       f"route={template!r}; a BOLA replay needs one placeholder")]
    url = ctx.url(concrete)
    owner = ctx.get(url, headers=ctx.headers)
    peer = ctx.get(url, headers=ctx.peer_headers)
    if not ok(owner):
        return [Result(NAME, CATEGORY, "blocked",
                       "Owner cannot read the object; peer comparison invalid",
                       f"owner GET -> {owner.get('status')}", url=url,
                       status=int(owner.get("status") or 0))]
    if denied(peer):
        return [Result(NAME, CATEGORY, "negative",
                       "Peer session is denied the owner object",
                       f"owner -> 200, peer -> {peer.get('status')}", url=url,
                       status=int(peer.get("status") or 0))]
    if not ok(peer):
        return [Result(NAME, CATEGORY, "blocked",
                       "Peer response is neither an object nor a denial",
                       f"peer GET -> {peer.get('status')}", url=url,
                       status=int(peer.get("status") or 0))]
    if object_id not in text(peer) or not similar(owner, peer, object_id):
        return [Result(NAME, CATEGORY, "blocked",
                       "Peer 2xx does not return the owner object",
                       "identifier or JSON shape differs from the owner view",
                       url=url, status=int(peer.get("status") or 0))]
    return [Result(
        NAME, CATEGORY, "confirmed",
        "Peer session reads an object owned by the other session",
        f"GET {concrete} -> owner 200, peer 200 with identifier "
        f"{object_id!r} and the same JSON shape; GET-only replay",
        url=url, status=int(peer.get("status") or 0),
        raw={"object_id": object_id, "route": template,
             "statuses": {"owner": int(owner.get("status") or 0),
                          "peer": int(peer.get("status") or 0)}})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
