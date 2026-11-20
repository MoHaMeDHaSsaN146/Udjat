"""BOLA query read: replay an id-named query parameter with a peer session.

Some APIs put the object id in the query string instead of the path. The
technique is the same as ``bola_object_read`` (exact JSON identity plus a
random-id soft-404 control); only the URL construction differs. GET only.
"""
from __future__ import annotations

import urllib.parse

from app.capabilities.base import (Context, Result, absent_id, carries_value,
                                   denied, ok, similar)

NAME = "bola_query_read"
CATEGORY = "AUTHZ"
MODE = "probe"


def run(ctx: Context) -> list[Result]:
    route = ctx.route(
        "bola_query",
        (r"report|ticket|invoice|order|document|case|claim|receipt",),
    )
    field = ctx.field("query_id", "report_id")
    object_id = ctx.object_id("report") or ctx.value("object_id")
    if not route or not object_id:
        return [Result(NAME, CATEGORY, "blocked",
                       "No query-identified object route available",
                       "profile.routes.bola_query and profile.objects.report "
                       "are required")]
    separator = "&" if "?" in route else "?"
    concrete = (route + separator + field + "="
                + urllib.parse.quote(str(object_id), safe=""))
    url = ctx.url(concrete)
    owner = ctx.get(url, headers=ctx.headers)
    if not ok(owner):
        return [Result(NAME, CATEGORY, "blocked",
                       "Owner cannot read the query object",
                       f"owner GET -> {owner.get('status')}", url=url,
                       status=int(owner.get("status") or 0))]
    control_path = (route + separator + field + "="
                    + urllib.parse.quote(absent_id("query"), safe=""))
    control = ctx.get(ctx.url(control_path), headers=ctx.headers)
    if ok(control) and similar(owner, control):
        return [Result(
            NAME, CATEGORY, "blocked",
            "Query route answers an identifier that cannot exist",
            "control GET with a random id returned the owner's JSON shape, so "
            "a peer 200 cannot prove object access",
            url=ctx.url(control_path), status=int(control.get("status") or 0))]
    peer = ctx.get(url, headers=ctx.peer_headers)
    if denied(peer):
        return [Result(NAME, CATEGORY, "negative",
                       "Peer session is denied the query object",
                       f"owner -> 200, peer -> {peer.get('status')}", url=url,
                       status=int(peer.get("status") or 0))]
    if not ok(peer):
        return [Result(NAME, CATEGORY, "blocked",
                       "Peer response is neither an object nor a denial",
                       f"peer GET -> {peer.get('status')}", url=url,
                       status=int(peer.get("status") or 0))]
    if not carries_value(peer, str(object_id)) or not similar(owner, peer):
        return [Result(NAME, CATEGORY, "blocked",
                       "Peer 2xx does not return the owner query object",
                       "identifier is not an exact JSON value or the shape "
                       "differs from the owner view",
                       url=url, status=int(peer.get("status") or 0))]
    return [Result(
        NAME, CATEGORY, "confirmed",
        "Peer session reads a query-identified object owned by the other session",
        f"GET {concrete} -> owner 200, peer 200 with identifier "
        f"{object_id!r} and the same JSON shape; GET-only replay",
        url=url, status=int(peer.get("status") or 0),
        raw={"object_id": str(object_id), "field": field, "route": route,
             "statuses": {"owner": int(owner.get("status") or 0),
                          "peer": int(peer.get("status") or 0)}})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
