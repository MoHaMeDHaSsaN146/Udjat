"""BOLA object read: replay one object URL with an owner and a peer session.

Generic: the route is a template with one object placeholder, and the profile
(or inventory) supplies the object id. The read follows the transport the
target itself advertises (path GET, path POST, or a declared GraphQL query), so
a POST-only object API is not reported as unreachable. Identity is proven two
ways, and the response must satisfy one of them:

* the identifier is an exact JSON scalar and the peer view has the owner's
  shape, or
* the response names its owner (declared ``owner`` field) as the owner's
  declared account while the peer session is a different declared account.

A random-id control sent as the owner must not return the owner's shape unless
the ownership field itself is the proof — otherwise the route is not
object-bound and a 200 proves nothing. A 2xx that carries neither the object
nor its owner (GraphQL's ``null`` denial) is a negative, not a blocked
transport. No body is stored.
"""
from __future__ import annotations

from app.capabilities.base import (Context, IdentityRead, Result, absent_id,
                                   carries_value, denied, fill, ok,
                                   owner_attribution, similar)

NAME = "bola_object_read"
CATEGORY = "AUTHZ"
MODE = "probe"
NEEDS_PEER = True


def reader(ctx: Context, template: str) -> IdentityRead:
    routes = ctx.profile.get("routes") or {}
    fields = ctx.profile.get("fields") or {}
    return IdentityRead(
        ctx, template,
        field=str(fields.get("path_id") or "id"),
        kind="path",
        path_field=str(fields.get("object_body_id") or "id"),
        graphql_route=str(routes.get("bola_object_graphql") or ""),
        graphql_query=str(fields.get("graphql_object_query") or ""),
        graphql_variable=str(fields.get("graphql_object_variable") or "id"),
    )


def run(ctx: Context) -> list[Result]:
    template = ctx.route(
        "bola_object",
        (r"vehicle|car|account|profile|device", r"location|details|info|profile"),
        methods=("GET",),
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
    if not fill(template, object_id):
        return [Result(NAME, CATEGORY, "blocked",
                       "Route does not carry exactly one identifier placeholder",
                       f"route={template!r}; a BOLA replay needs one placeholder")]
    plan = reader(ctx, template)
    url = plan.url_for(object_id)
    owner = plan.read(object_id, ctx.headers)
    if not ok(owner):
        return [Result(NAME, CATEGORY, "blocked",
                       "Owner cannot read the object; peer comparison invalid",
                       f"owner {plan.label or 'GET'} -> {owner.get('status')}",
                       url=url, status=int(owner.get("status") or 0))]
    control = plan.read(absent_id("object"), ctx.headers)
    unbound = ok(control) and similar(owner, control)
    peer = plan.read(object_id, ctx.peer_headers)
    if denied(peer):
        return [Result(NAME, CATEGORY, "negative",
                       "Peer session is denied the owner object",
                       f"owner -> 200, peer {plan.label} -> {peer.get('status')}",
                       url=url, status=int(peer.get("status") or 0))]
    if not ok(peer):
        return [Result(NAME, CATEGORY, "blocked",
                       "Peer response is neither an object nor a denial",
                       f"peer {plan.label} -> {peer.get('status')}", url=url,
                       status=int(peer.get("status") or 0))]
    attributed = owner_attribution(ctx, owner, peer)
    if not attributed and not carries_value(peer, object_id):
        # GraphQL answers an unauthorized object with 200 and `null`; that is
        # a denial, not an unreadable transport.  No identifier and no owner
        # attribution in the body means the peer did not receive the object.
        return [Result(
            NAME, CATEGORY, "negative",
            "Peer response does not contain the requested object",
            f"peer {plan.label} -> {peer.get('status')} but neither "
            f"{object_id!r} nor the declared owner appears in the body; a "
            "null object is a denial",
            url=url, status=int(peer.get("status") or 0),
            raw={"object_id": object_id, "route": template,
                 "transport": plan.label})]
    replay = (not unbound and carries_value(peer, object_id)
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
            "Peer session reads an object owned by the other session",
            f"{plan.label} {template} -> owner 200, peer 200: {proof}{extra}; "
            "read-only replay",
            url=url, status=int(peer.get("status") or 0),
            raw={"object_id": object_id, "route": template,
                 "transport": plan.label, "object_bound": not unbound,
                 "attribution": attributed or "",
                 "statuses": {"owner": int(owner.get("status") or 0),
                              "peer": int(peer.get("status") or 0)}})]
    if unbound:
        return [Result(
            NAME, CATEGORY, "blocked",
            "Object route answers an identifier that cannot exist",
            "control request with a random id returned the owner's JSON shape "
            "and the response does not attribute the object to a declared "
            "owner, so a peer 200 cannot prove object access",
            url=plan.url_for(absent_id("object")),
            status=int(control.get("status") or 0))]
    return [Result(NAME, CATEGORY, "blocked",
                   "Peer 2xx does not return the owner object",
                   "identifier is not an exact JSON value or the shape "
                   "differs from the owner view",
                   url=url, status=int(peer.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
