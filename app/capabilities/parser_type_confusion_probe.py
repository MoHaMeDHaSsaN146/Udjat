"""Does one object identifier survive several numeric parser forms?

Parser-differential probe, read-only. One object route is read with the stored
identifier, then with the same identifier written the ways an upstream filter
and a downstream framework can disagree about: zero-padded, floating point,
exponent, explicit plus and whitespace-prefixed. Every request is a GET of the
same route and the probe never writes anything.

A ``candidate`` needs all three of:

* the canonical read succeeds and returns the object,
* a random-suffix control is refused (so the route is object-bound),
* at least two alternate spellings return the canonical object's own shape.

That shows the identifier is re-parsed rather than compared as a string — the
condition a filter bypass needs — without claiming that any filter was
bypassed. A route that answers the control too is ``blocked`` (it is not
object-bound); fewer than two coerced forms is ``negative``.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, absent_id, fill, ok, similar

NAME = "parser_type_confusion_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_GATE = (401, 403, 429)


def _variants(ident: str) -> list[tuple[str, str]]:
    width = len(ident) + 1
    return [
        ("zero-padded", ident.zfill(width)),
        ("float", f"{ident}.0"),
        ("exponent", f"{ident}e0"),
        ("plus", f"+{ident}"),
        ("space", f" {ident}"),
    ]


def run(ctx: Context) -> list[Result]:
    template = ctx.route(
        "object_id",
        (r"vehicle|car|account|profile|device|item|order", r"\{id\}"),)
    if not template:
        template = ctx.route("bola_object")
    if not template:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No object route with one identifier placeholder",
            "profile.routes.object_id (or bola_object) is required")]
    ident = ctx.value("object_id") or ctx.object_id("object")
    if not ident:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No numeric object identifier available",
            "profile.objects.object_id or a stored object id is required")]
    ident = str(ident).strip()
    if not re.fullmatch(r"\d+", ident):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The stored identifier is not numeric",
            f"identifier={ident!r}; numeric re-parsing needs a decimal id")]
    if not fill(template, ident):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route does not carry exactly one identifier placeholder",
            f"route={template!r}")]

    def read(value: str) -> dict:
        target = fill(template, value)
        if not target:
            return {"status": 0, "headers": {}, "body": b"", "url": "",
                    "error": "unfillable template"}
        return ctx.get(ctx.url(target), headers=ctx.headers)

    canonical = read(ident)
    canonical_status = int(canonical.get("status") or 0)
    if canonical_status in _GATE:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The object route answered a gate",
            f"canonical GET -> {canonical_status}", url=canonical.get("url", ""),
            status=canonical_status)]
    if not ok(canonical):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The canonical identifier does not return an object",
            f"GET {ident} -> {canonical_status}",
            url=canonical.get("url", ""), status=canonical_status)]

    control = read(ident + absent_id("x").replace("-", "")[:4])
    control_status = int(control.get("status") or 0)
    if ok(control) and similar(canonical, control, ident):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route answers an identifier that cannot exist",
            f"control GET -> {control_status} with the canonical object's "
            "shape, so a coerced 200 cannot show re-parsing",
            url=control.get("url", ""), status=control_status)]

    accepted: list[str] = []
    attempts: list[tuple[str, str, int]] = []
    for label, value in _variants(ident):
        response = read(value)
        status = int(response.get("status") or 0)
        coerced = ok(response) and similar(canonical, response, ident)
        attempts.append((label, value, status))
        if coerced:
            accepted.append(label)

    evidence = ("canonical=200, control=%d/%s, " % (
        control_status, "refused" if not ok(control) else "not-object-bound")
        + ", ".join(f"{label}={status}" for label, _value, status in attempts))
    if len(accepted) >= 2 and not ok(control):
        return [Result(
            NAME, CATEGORY, "candidate",
            "Several numeric spellings of one identifier return the same object",
            evidence + f"; coerced forms: {', '.join(accepted)}; the control "
            "is refused, so the route is object-bound and the identifier is "
            "re-parsed",
            url=canonical.get("url", ""), status=canonical_status,
            raw={"route": template, "identifier": ident,
                 "coerced_forms": accepted,
                 "control_status": control_status})]
    if ok(control):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The control is answered, so coercion cannot be isolated",
            evidence + "; the route is not object-bound", url=control.get("url", ""),
            status=control_status)]
    if accepted:
        return [Result(
            NAME, CATEGORY, "negative",
            "Only one alternate spelling was accepted, below the two-form bar",
            evidence + f"; accepted: {', '.join(accepted)}",
            url=canonical.get("url", ""), status=canonical_status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "No alternate numeric spelling returned the object",
        evidence, url=canonical.get("url", ""), status=canonical_status,
        raw={"route": template, "identifier": ident})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
