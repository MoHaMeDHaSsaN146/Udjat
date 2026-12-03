"""GraphQL object read: the same node fetched by its owner and by a peer.

The REST replay lives in ``bola_object_read``.  This is its GraphQL branch, and
it exists because a GraphQL-only service answers 404/405 to every REST shape,
so the REST probe reports ``blocked`` for a route that is right there.  The
operation is declared by the profile:

* ``fields.graphql_object_query`` — the query, either with one ``{id}``
  placeholder (inline argument) or with a variable;
* ``fields.graphql_object_variable`` — the variable name (default ``id``);
* ``objects.order`` / ``objects.graphql_object_id`` — the owner's object id.

Three things make a peer 200 mean "object read" rather than "GraphQL answered":

1. a control read with an identifier that cannot exist must not return the
   owner's shape (otherwise the field is not object-bound);
2. the peer body must carry the identifier as an exact JSON scalar and have the
   owner's shape, or name the owner's declared account while the peer session
   is a different declared account;
3. ``{"data": {"node": null}, "errors": [...]}`` is a denial, not a read.

No body is stored, nothing is mutated, and the intent is ``read_only`` so the
request passes the mutation audit as a read.
"""
from __future__ import annotations

from app.capabilities.base import (Context, Result, absent_id, carries_value,
                                   denied, fill, ok, owner_attribution,
                                   payload, similar)

NAME = "graphql_object_read_probe"
CATEGORY = "AUTHZ"
MODE = "probe"
NEEDS_PEER = True
INTENT = "read_only"


def _denial(resp: dict) -> bool:
    """A GraphQL denial: explicit errors with no data, or a null node."""
    node = payload(resp)
    if not isinstance(node, dict):
        return False
    errors = node.get("errors")
    data = node.get("data")
    if not errors:
        return False
    if data is None:
        return True
    if isinstance(data, dict) and data:
        return all(value is None for value in data.values())
    return False


def _send(ctx: Context, endpoint: str, query: str, variable: str,
          ident: str, headers: dict) -> dict:
    rendered = fill(query, ident)
    if rendered:
        body = {"query": rendered}
    else:
        body = {"query": query, "variables": {variable: ident}}
    return ctx.send("POST", ctx.url(endpoint), headers=headers,
                    intent=INTENT, json_body=body)


def _result(verdict: str, title: str, evidence: str, url: str,
            status: int, **extra) -> list[Result]:
    return [Result(NAME, CATEGORY, verdict, title, evidence, url=url,
                   status=status, **extra)]


def run(ctx: Context) -> list[Result]:
    endpoint = (ctx.field("graphql_route")
                or ctx.route("graphql", (r"graphql|gql",), methods=("POST",)))
    query = ctx.field("graphql_object_query")
    variable = ctx.field("graphql_object_variable", "id")
    object_id = (ctx.object_id("order") or ctx.object_id("object")
                 or ctx.value("graphql_object_id"))
    if not endpoint:
        return _result("blocked", "No GraphQL endpoint in the inventory",
                       "profile.routes.graphql is required; the probe does not "
                       "guess an endpoint", "", 0)
    if not query:
        return _result("blocked", "No GraphQL object query declared",
                       "profile.fields.graphql_object_query is required: a "
                       "generic query cannot know the object's field shape",
                       "", 0)
    if not object_id:
        return _result("blocked", "No owner object identifier available",
                       "profile.objects.order or a stored object id is needed",
                       "", 0)
    if not ctx.peer_headers:
        return _result("blocked", "No peer session was supplied",
                       "a peer account is required; the probe never creates one",
                       "", 0)

    url = ctx.url(endpoint)
    owner = _send(ctx, endpoint, query, variable, object_id, ctx.headers)
    if not ok(owner) or _denial(owner):
        note = " (GraphQL errors)" if _denial(owner) else ""
        return _result("blocked", "The owner read did not return the object",
                       f"owner POST {endpoint} -> {owner.get('status')}{note}",
                       url, int(owner.get("status") or 0))

    control_id = absent_id("graphql-object")
    control = _send(ctx, endpoint, query, variable, control_id, ctx.headers)
    unbound = bool(ok(control) and not _denial(control)
                   and similar(owner, control))

    peer = _send(ctx, endpoint, query, variable, object_id, ctx.peer_headers)
    if denied(peer) or _denial(peer):
        note = " (GraphQL errors)" if _denial(peer) else ""
        return _result("negative", "The peer session is denied the object",
                       f"owner -> {owner.get('status')}, peer -> "
                       f"{peer.get('status')}{note}",
                       url, int(peer.get("status") or 0))
    if not ok(peer):
        return _result("blocked",
                       "The peer response is neither an object nor a denial",
                       f"peer POST {endpoint} -> {peer.get('status')}",
                       url, int(peer.get("status") or 0))

    carries = carries_value(peer, object_id)
    attributed = owner_attribution(ctx, owner, peer)
    if not carries and not attributed:
        return _result(
            "negative", "The peer response does not contain the object",
            f"peer -> {peer.get('status')} but neither {object_id!r} nor the "
            "declared owner appears in the body; a null node is a denial",
            url, int(peer.get("status") or 0))

    if carries and not attributed:
        if unbound:
            return _result(
                "blocked", "The peer 2xx does not prove object access",
                "the operation answers an identifier that cannot exist, so an "
                "identifier echo cannot prove a replay",
                url, int(peer.get("status") or 0))
        if not similar(owner, peer):
            return _result(
                "blocked", "The peer 2xx does not prove object access",
                "the peer JSON shape differs from the owner view",
                url, int(peer.get("status") or 0))

    proof = []
    if carries:
        proof.append(f"identifier {object_id!r} is an exact JSON scalar in the "
                     "peer response with the owner's shape")
    if attributed:
        proof.append("the response names the owner's account while the peer "
                     "session is a different declared account")
    inline = bool(fill(query, object_id))
    transport = "inline id" if inline else variable
    return _result(
        "confirmed",
        "Peer session reads a GraphQL object owned by the other session",
        f"POST {endpoint} ({transport}) -> owner {owner.get('status')}, peer "
        f"{peer.get('status')}: " + "; ".join(proof),
        url, int(peer.get("status") or 0),
        raw={"route": endpoint, "object_id": object_id, "variable": variable,
             "inline_id": inline, "object_bound": not unbound,
             "attribution": attributed or "",
             "statuses": {"owner": int(owner.get("status") or 0),
                          "peer": int(peer.get("status") or 0),
                          "control": int(control.get("status") or 0)}})


__all__ = ["run", "NAME", "CATEGORY", "MODE", "NEEDS_PEER"]
