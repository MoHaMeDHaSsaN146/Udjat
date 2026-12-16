"""Admin route BFLA: is an admin-looking route reachable by a restricted user?

The safe half is an ``OPTIONS`` request with the peer (non-admin) session: 2xx
or 405 means the route exists and did not reject the session; 401/403 is a
negative. The destructive half (DELETE) runs only when the caller explicitly
allows state changes and the profile opts in; otherwise the exact request is
returned as manual steps.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, denied, fill, ok

NAME = "admin_bfla"
CATEGORY = "AUTHZ"
MODE = "gated"
NEEDS_PEER = True


def run(ctx: Context) -> list[Result]:
    template = ctx.route(
        "admin_route",
        (r"(?:^|/)admin(?:/|$)", r"delete|remove|destroy|users|videos"),
        methods=("DELETE", "GET"),
    )
    object_id = ctx.object_id("video") or ctx.value("test_object_id")
    if not template or not object_id:
        return [Result(NAME, CATEGORY, "blocked",
                       "No admin route and test object for the BFLA check",
                       "profile.routes.admin_route and "
                       "profile.objects.test_object_id are required")]
    concrete = fill(template, object_id) if "{" in template or "<" in template else template
    if not concrete:
        return [Result(NAME, CATEGORY, "blocked",
                       "Route does not carry exactly one identifier placeholder",
                       f"route={template!r}")]
    url = ctx.url(concrete)
    probe = ctx.send("OPTIONS", url, headers=ctx.peer_headers)
    probe_status = int(probe.get("status") or 0)
    steps = [
        f"DELETE {url} with the restricted session",
        "verify the owner can no longer read the object",
        "this is destructive and must be approved per object",
    ]
    if denied(probe):
        return [Result(NAME, CATEGORY, "negative",
                       "Admin route rejects the restricted session",
                       f"OPTIONS -> {probe_status}", url=url,
                       status=probe_status)]
    if probe_status == 404:
        return [Result(NAME, CATEGORY, "blocked",
                       "Admin route is not present",
                       "OPTIONS -> 404", url=url, status=probe_status)]
    reachable = 200 <= probe_status < 300 or probe_status == 405
    if not reachable:
        return [Result(NAME, CATEGORY, "blocked",
                       "Admin route answered neither allow nor deny",
                       f"OPTIONS -> {probe_status}", url=url,
                       status=probe_status)]
    if not (ctx.allow_state_change and ctx.setting("confirm_delete", False)):
        return [Result(
            NAME, CATEGORY, "candidate",
            "Admin route is reachable by the restricted session",
            f"OPTIONS {concrete} as the restricted session -> {probe_status}; "
            "the destructive method was not sent. Manual steps: "
            + " | ".join(steps),
            url=url, status=probe_status,
            raw={"requires_manual_verification": True, "steps": steps})]
    deleted = ctx.send("DELETE", url, headers=ctx.peer_headers)
    if not ok(deleted):
        return [Result(NAME, CATEGORY, "blocked",
                       "Restricted session could not complete the delete",
                       f"DELETE -> {deleted.get('status')}", url=url,
                       status=int(deleted.get("status") or 0))]
    after = ctx.get(url, headers=ctx.headers)
    if after.get("status") == 404:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "Restricted session deleted another user's object",
            f"OPTIONS -> {probe_status}; DELETE as restricted -> 200; owner "
            "GET afterwards -> 404",
            url=url, status=int(deleted.get("status") or 0), critical=True,
            raw={"probe_status": probe_status, "steps": steps})]
    return [Result(NAME, CATEGORY, "blocked",
                   "Delete answered 2xx but the object is still readable",
                   f"owner GET after delete -> {after.get('status')}",
                   url=url, status=int(deleted.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
