"""SSRF URL fetch: does a URL-accepting field make the server fetch our canary?

Generic: the profile names a JSON field that accepts a URL (webhook, callback,
import, mechanic API). The capability sends one callback URL and confirms only
when the response returns the canary body served by that callback. A 2xx
without the canary is a blind candidate, not a confirmation. Gated because the
target may create a record from the request.
"""
from __future__ import annotations

from app.capabilities.base import (Context, ReadyRequest, Result, dossier, ok,
                                   text)

NAME = "ssrf_url_fetch"
CATEGORY = "CONFIG"
MODE = "gated"

_URL_FIELD_RE = ("url", "uri", "endpoint", "callback", "webhook", "api",
                 "target", "host", "feed", "import")


def run(ctx: Context) -> list[Result]:
    route = ctx.route("ssrf",
                      (r"contact|webhook|callback|fetch|import|proxy|url|"
                       r"mechanic|integration",),
                      methods=("POST", "GET"))
    field = ctx.field("url_field", "")
    if not field:
        declared = ctx.profile.get("fields") or {}
        field = next((name for name in declared
                      if any(token in name.lower() for token in _URL_FIELD_RE)),
                     "")
    callback = ctx.value("callback_url") or str(ctx.setting("callback_url") or "")
    canary = str(ctx.setting("callback_canary", "udjat-ssrf-canary"))
    if not route or not field or not callback:
        return [Result(NAME, CATEGORY, "blocked",
                       "No URL-accepting field and callback for the SSRF check",
                       "profile needs routes.ssrf, fields.url_field and "
                       "objects.callback_url")]
    method = str(ctx.setting("method", "POST")).upper()
    steps = [
        f"{method} {ctx.url(route)} with {field}={callback}",
        f"serve {canary!r} from the callback and confirm it is returned",
        "use only a callback host you control",
    ]
    body = {field: callback}
    body.update(ctx.profile.get("ssrf_extra") or {})
    manual = ReadyRequest(method, ctx.url(route),
                          headers={**ctx.headers,
                                   "Content-Type": "application/json"},
                          body=body)
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "SSRF callback needs an operator-approved request", steps,
            "state-changing callback request withheld",
            requests=[manual],
            expected=(f"The response body, or the callback host log, shows "
                      f"the canary {canary!r} that only the callback serves: "
                      "the target fetched an operator-supplied URL."),
            false_positive=("A 2xx that echoes the URL back without the "
                            "canary is not proof, and a generic fetch error "
                            "is not a negative by itself; confirm the "
                            "inbound request in the callback log."),
            limits=["Send exactly one request; the callback host must be one "
                    "you control.",
                    "The request may create a webhook/import record on the "
                    "target; delete it afterwards."])]
    response = ctx.send(method, ctx.url(route), headers=ctx.headers,
                        json_body=body)
    if canary and canary in text(response):
        return [Result(
            NAME, CATEGORY, "confirmed",
            "Target fetched the callback URL and returned its body",
            f"{method} {route} -> {response.get('status')}; response contains "
            "the canary served only by the callback host",
            url=ctx.url(route), status=int(response.get("status") or 0),
            critical=True,
            raw={"field": field, "callback": callback, "canary_seen": True})]
    if ok(response):
        return [Result(
            NAME, CATEGORY, "candidate",
            "Target accepted the callback URL but returned no canary",
            f"{method} {route} -> {response.get('status')}; blind SSRF remains "
            "unverified; check the callback log for an inbound request",
            url=ctx.url(route), status=int(response.get("status") or 0),
            critical=True,
            raw={"field": field, "callback": callback, "canary_seen": False})]
    return [Result(NAME, CATEGORY, "blocked",
                   "Target rejected the callback request",
                   f"{method} {route} -> {response.get('status')}",
                   url=ctx.url(route),
                   status=int(response.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
