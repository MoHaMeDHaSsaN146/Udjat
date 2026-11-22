"""Does a value the application logs reappear, verbatim, in its log view?

Read-only. The canary is sent once to a declared input route and then looked
up in a declared log-viewer route, with a second canary that was never sent as
the control. A canary present in the view while the control is absent is a
``candidate``: the value was written to the log as data, not escaped. Without
a declared viewer the effect has no remote oracle, and the module says so
instead of guessing.
"""
from __future__ import annotations

import uuid

from app.capabilities.base import Context, READ_ONLY, Result, text

NAME = "log_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"
INTENT = READ_ONLY


def run(ctx: Context) -> list[Result]:
    sink = ctx.route("log_sink", (r"login|search|track|feedback",),
                     methods=("GET", "POST"))
    viewer = ctx.route("log_viewer", (r"logs?|audit|events|admin/log",))
    if not sink:
        return [Result(NAME, CATEGORY, "blocked",
                       "No input route that the application logs",
                       "profile.routes.log_sink is required")]
    if not viewer:
        return [Result(NAME, CATEGORY, "blocked",
                       "No log viewer route, so the effect has no remote oracle",
                       "profile.routes.log_viewer is required; a value that is "
                       "only written to a file cannot be observed from outside")]
    canary = "udjat" + uuid.uuid4().hex[:10]
    control = "udjat" + uuid.uuid4().hex[:10]
    injection = f"{canary}\nudjat-log-line"
    sink_url = ctx.url(sink)
    send = ctx.send("POST" if "POST" in (ctx.profile.get("methods") or [])
                    else "GET", sink_url, intent=INTENT,
                    json_body={"q": injection} if "POST" in
                    (ctx.profile.get("methods") or []) else None,
                    headers=ctx.headers)
    if int(send.get("status") or 0) == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The log sink did not answer",
                       f"{sink}: {send.get('error')}")]
    view = ctx.get(ctx.url(viewer), headers=ctx.headers)
    if int(view.get("status") or 0) == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "The log viewer could not be read",
                       f"GET {viewer}: {view.get('error')}")]
    body = text(view)
    if canary in body and control not in body:
        return [Result(NAME, CATEGORY, "candidate",
                       "The injected line appears verbatim in the log view",
                       f"{sink} -> {send.get('status')}, then {viewer} -> "
                       f"{view.get('status')}; the sent canary is present and "
                       "the never-sent control is not", url=ctx.url(viewer),
                       status=int(view.get("status") or 0))]
    if control in body:
        return [Result(NAME, CATEGORY, "inconclusive",
                       "The viewer carries values that were never sent",
                       f"{viewer} contains the control canary, so the view is "
                       "not a faithful record of this run", url=ctx.url(viewer))]
    return [Result(NAME, CATEGORY, "negative",
                   "The sent canary is absent from the log view",
                   f"{sink} -> {send.get('status')}, {viewer} -> "
                   f"{view.get('status')}; no marker", url=ctx.url(viewer))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
