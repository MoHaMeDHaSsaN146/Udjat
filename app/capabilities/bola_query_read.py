"""BOLA query read: replay an id-named object lookup with a peer session.

Some APIs put the object id in the query string, others accept it only as a
JSON body on the same path. The transport is taken from the server's own 405
``Allow: POST``, not guessed. Identity is proven by an exact JSON scalar plus
the owner's shape, or by the response naming the owner's declared account while
the peer session is a different declared account. A random-id control sent as
the owner must not return the owner's shape unless that ownership field is the
proof. No body is stored.
"""
from __future__ import annotations

from app.capabilities.base import (Context, IdentityRead, Result, absent_id,
                                   carries_value, denied, ok,
                                   owner_attribution, similar)

NAME = "bola_query_read"
CATEGORY = "AUTHZ"
MODE = "probe"
NEEDS_PEER = True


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
    plan = IdentityRead(ctx, route, field=field, kind="query",
                        path_field=field)
    url = plan.url_for(object_id)
    owner = plan.read(object_id, ctx.headers)
    if not ok(owner):
        return [Result(NAME, CATEGORY, "blocked",
                       "Owner cannot read the query object",
                       f"owner {plan.label or 'GET'} -> {owner.get('status')}",
                       url=url, status=int(owner.get("status") or 0))]
    control = plan.read(absent_id("query"), ctx.headers)
    unbound = ok(control) and similar(owner, control)
    peer = plan.read(object_id, ctx.peer_headers)
    if denied(peer):
        return [Result(NAME, CATEGORY, "negative",
                       "Peer session is denied the query object",
                       f"owner -> 200, peer {plan.label} -> {peer.get('status')}",
                       url=url, status=int(peer.get("status") or 0))]
    if not ok(peer):
        return [Result(NAME, CATEGORY, "blocked",
                       "Peer response is neither an object nor a denial",
                       f"peer {plan.label} -> {peer.get('status')}", url=url,
                       status=int(peer.get("status") or 0))]
    attributed = owner_attribution(ctx, owner, peer)
    replay = (not unbound and carries_value(peer, str(object_id))
              and similar(owner, peer))
    if replay or attributed:
        if replay:
            proof = (f"identifier {object_id!r} is an exact JSON value and "
                     "the JSON shape matches the owner view")
            if attributed:
                proof += (", and the response names the owner's account while "
                          "the peer session is a different declared account")
        else:
            proof = ("the response names the owner's account while the peer "
                     "session is a different declared account")
        extra = ("; the route also answers an unknown identifier, so the "
                 "ownership field is the proof" if unbound else "")
        return [Result(
            NAME, CATEGORY, "confirmed",
            "Peer session reads a query-identified object owned by the other session",
            f"{plan.label} {route} ({field}={object_id!r}) -> owner 200, peer "
            f"200: {proof}{extra}; read-only replay",
            url=url, status=int(peer.get("status") or 0),
            raw={"object_id": str(object_id), "field": field, "route": route,
                 "transport": plan.label, "object_bound": not unbound,
                 "attribution": attributed or "",
                 "statuses": {"owner": int(owner.get("status") or 0),
                              "peer": int(peer.get("status") or 0)}})]
    if unbound:
        return [Result(
            NAME, CATEGORY, "blocked",
            "Query route answers an identifier that cannot exist",
            "control request with a random id returned the owner's JSON shape "
            "and the response does not attribute the object to a declared "
            "owner, so a peer 200 cannot prove object access",
            url=plan.url_for(absent_id("query")),
            status=int(control.get("status") or 0))]
    return [Result(NAME, CATEGORY, "blocked",
                   "Peer 2xx does not return the owner query object",
                   "identifier is not an exact JSON value or the shape "
                   "differs from the owner view",
                   url=url, status=int(peer.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
