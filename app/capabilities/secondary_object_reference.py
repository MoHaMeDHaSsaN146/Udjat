"""Secondary feature accepts another user's object reference.

HackerOne #2442008 is the pattern: the primary upload/report endpoint checked
ownership, but a secondary editing feature (a summary/attachment preview)
accepted an attachment id from another account.  The vulnerable operation is a
write: creating the summary stores or reveals the referenced object, so this
capability is **dossier-only**.  It never sends the request, even when the
target is a local lab, because the effect outlives the request.

The module finds a write route with one object placeholder (or the declared
``routes.secondary_object``), renders the ready-to-run request with
``<peer-object-id>`` in place of the victim object, and states the controls
that separate a real cross-account reference from a false positive.
"""
from __future__ import annotations

import re

from app.capabilities.base import (
    Context,
    ReadyRequest,
    Result,
    dossier,
    fill,
)

NAME = "secondary_object_reference"
CATEGORY = "AUTHZ"
MODE = "dossier"
INTENT = "state_changing"

_WRITE = frozenset({"POST", "PUT", "PATCH"})
_PLACEHOLDER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")
_HINT = re.compile(
    r"(summary|attachment|comment|note|report|upload|file|document|draft|"
    r"message|ticket)", re.I)


def _route(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("secondary_object")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path and len(_PLACEHOLDER.findall(path)) == 1:
            return path
    for row in ctx.routes:
        method = str(row.get("method") or "").upper()
        path = str(row.get("path") or row.get("route") or "")
        if method in _WRITE and path and _HINT.search(path) \
                and len(_PLACEHOLDER.findall(path)) == 1:
            return path
    return ""


def _body(ctx: Context) -> dict:
    declared = (ctx.profile.get("fields") or {}).get("secondary_body")
    if isinstance(declared, dict) and declared:
        return {str(key): ("<peer-object-id>" if str(value) in
                           ("{id}", "<id>", ":id") else value)
                for key, value in declared.items()}
    field = str((ctx.profile.get("fields") or {}).get("secondary_id_field")
                or "attachment_ids")
    return {field: ["<peer-object-id>"]}


def run(ctx: Context) -> list[Result]:
    template = _route(ctx)
    if not template:
        return [Result(NAME, CATEGORY, "blocked",
                       "No secondary write route with one object reference",
                       "profile.routes.secondary_object or an inventory "
                       "POST/PUT/PATCH route with one placeholder is required")]
    method = "POST"
    for row in ctx.routes:
        if str(row.get("path") or row.get("route") or "") == template:
            method = str(row.get("method") or "POST").upper()
            if method not in _WRITE:
                method = "POST"
            break
    url = ctx.url(_PLACEHOLDER.sub("<peer-object-id>", template))
    body = _body(ctx)
    steps = [
        "Create a throwaway object (report, summary, draft or attachment) with "
        "the operator's own declared test account and note its id.",
        "Confirm the primary endpoint refuses the same object id from a second "
        "declared test account; this is the control, not the finding.",
        "Edit the secondary feature and substitute the peer account's object "
        "id for your own, keeping the same session and request shape.",
        "Compare the secondary response with the primary refusal: a summary "
        "that previews or stores the peer object is the cross-account "
        "reference; a generic success without the object is not enough.",
        "Stop at the preview/stored reference. Do not publish, delete, or "
        "overwrite the peer object; restore the throwaway object and rotate "
        "the test session if the feature exposes it.",
    ]
    return [dossier(
        NAME, CATEGORY, ctx,
        "Secondary feature accepts another account's object reference",
        steps,
        "the operation is state-changing: a summary/attachment edit can store "
        "or reveal another account's object, and that effect outlives the "
        "request",
        requests=[ReadyRequest(method, url, headers=dict(ctx.headers),
                               body=body)],
        expected=("The secondary endpoint accepts the peer object id and its "
                  "response/preview contains the peer object, while the "
                  "primary endpoint with the same id is refused."),
        false_positive=("The secondary endpoint returns a generic success or "
                        "an empty preview without the peer object; the id is "
                        "a public/shared object; or the server normalizes the "
                        "id back to the caller's own object. Those are not "
                        "cross-account references."),
        limits=[
            "State-changing: use only declared test accounts and a disposable "
            "object; never run this against production data.",
            "The reference may persist in a summary, draft or attachment "
            "table; record how to delete it before starting.",
            "The response may be cached or indexed; do not publish the "
            "summary while testing.",
            "A numeric id alone is not proof of another user's object; map it "
            "to the peer account first.",
        ],
    )]


__all__ = ["run", "NAME", "CATEGORY", "MODE", "INTENT"]
