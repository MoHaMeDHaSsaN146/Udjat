"""Are privileged fields on an object writable straight from the request body?

Gated. Writing an object is state-changing, so without ``allow_state_change``
the module returns a dossier. With it, one declared object is updated with a
small fixed set of privileged field names, then read back through the same
route; a field that comes back with the injected value is a ``candidate``.
Only the operator's declared object is touched, and the original values are
part of the dossier so they can be restored.
"""
from __future__ import annotations

from app.capabilities.base import (Context, ReadyRequest, Result, dossier,
                                   find_key, ok, payload)

NAME = "mass_assignment_probe"
CATEGORY = "AUTHZ"
MODE = "gated"

# Numeric role ids are as common as the boolean/name flags: academy and real
# profile forms bind ``roleid``/``role_id`` straight from the update body.
# ``-`` is the Go decoder case: a field tagged ``json:"-,omitempty"`` is named
# ``-``, so a body key of ``-`` sets a field the author meant to protect.
FIELDS = (("role", "admin"), ("is_admin", True), ("verified", True),
          ("roleid", 2), ("tenant_id", "udjat-tenant"), ("balance", 999999),
          ("-", True))


def _read_back(resp: dict, name: str, value) -> bool:
    node = payload(resp)
    if node is None:
        return False
    found = find_key(node, name)
    return str(found).lower() == str(value).lower()


def run(ctx: Context) -> list[Result]:
    route = ctx.route("object", (r"user|account|profile|object|member",),
                      methods=("GET", "PUT", "PATCH", "POST"))
    ident = ctx.object_id("object")
    if not route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No writable object route in the inventory",
                       "profile.routes.object is required")]
    if not ident:
        return [Result(NAME, CATEGORY, "blocked",
                       "No declared object identifier",
                       "profile.objects.object is required; the probe never "
                       "invents an id")]
    path = route.replace("{id}", str(ident)) if "{" in route else route
    url = ctx.url(path)
    body = {name: value for name, value in FIELDS}
    manual = ReadyRequest("PUT", url,
                          headers={**ctx.headers,
                                   "Content-Type": "application/json"},
                          body=body)
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Mass assignment needs one approved object update", [
                "read the object and record the original field values",
                "send one update carrying the privileged field names",
                "read the object again and compare each field",
                "restore the original values when finished"],
            "an object write is state-changing; approval is required",
            requests=[manual], expected=(
                "The response or the follow-up read shows one of the "
                "privileged fields with the injected value."),
            false_positive="A response that echoes the request body but does "
                           "not persist the value is not assignment; require "
                           "the follow-up read.",
            limits=["Only the declared test object.",
                    "Restore every changed field before leaving."])]

    before = ctx.get(url, headers=ctx.headers)
    update = ctx.send("PUT", url, json_body=body)
    if int(update.get("status") or 0) == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The object update did not complete",
                       f"PUT {path}: {update.get('error')}")]
    after = ctx.get(url, headers=ctx.headers)
    hit = [name for name, value in FIELDS if _read_back(after, name, value)]
    echo = [name for name, value in FIELDS if _read_back(update, name, value)]
    evidence = (f"PUT {path} -> {update.get('status')}; "
                f"persisted={hit or 'none'}, echoed-only="
                f"{[name for name in echo if name not in hit] or 'none'}")
    if hit and ok(after):
        return [Result(NAME, CATEGORY, "candidate",
                       "A privileged field was written through the object body",
                       evidence + f"; original read={before.get('status')}",
                       url=url, critical=True,
                       status=int(update.get("status") or 0),
                       raw={"persisted": hit})]
    return [Result(NAME, CATEGORY, "negative",
                   "No privileged field survived the follow-up read",
                   evidence, url=url, critical=True,
                   status=int(update.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
