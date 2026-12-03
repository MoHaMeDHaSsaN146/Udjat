"""A harmless echo proves command reachability when stderr is discarded.

``command_injection_probe`` sends only unbalanced syntax and reads the shell's
error text.  That is the safe default, but PHP's ``shell_exec`` returns stdout,
not stderr, so a page can be command-injectable while the syntax error is
invisible.  This module asks the same question with the smallest command that
has no side effect: ``echo`` followed by a per-run marker.

Running a command is critical even when the command is ``echo``, so the module
is gated.  Without ``ctx.allow_critical`` it returns a ready-to-run dossier and
sends nothing.  With explicit operator approval it tries the common separators
(``;``, ``|``, ``&&``), checks the marker, and first sends the marker **without**
a command as a reflection control: a page that echoes its input cannot confirm
execution.  No file, account or service is touched.
"""
from __future__ import annotations

import re
import urllib.parse
import uuid

from app.capabilities.base import (Context, ReadyRequest, Result, dossier,
                                   text)

NAME = "command_echo_probe"
CATEGORY = "INPVAL"
MODE = "gated"
CRITICAL = True

_SEPARATORS = (";", "|", "&&")
_MAX_PARAMS = 2


def _page_url(ctx: Context) -> str:
    raw = str(ctx.setting("command_path") or ctx.route("command") or "").strip()
    if not raw:
        return ctx.base_url
    if raw.lower().startswith(("http://", "https://")):
        return raw
    return ctx.url(raw)


def _params(ctx: Context) -> list[str]:
    raw = ctx.setting("command_params") or []
    if isinstance(raw, str):
        raw = [raw]
    names = [str(p) for p in raw if str(p)]
    if not names:
        for row in ctx.routes:
            if str(row.get("method") or "GET").upper() != "GET":
                continue
            param = str(row.get("param") or "")
            if param:
                names.append(param)
    if not names:
        names = [name for name, _ in urllib.parse.parse_qsl(
            urllib.parse.urlsplit(ctx.base_url).query, keep_blank_values=True)]
    return list(dict.fromkeys(names))[:_MAX_PARAMS]


def _with_param(url: str, name: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = [(k, v) for k, v in
             urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
             if k != name]
    query.append((name, value))
    return urllib.parse.urlunsplit((
        parts.scheme, parts.netloc, parts.path,
        urllib.parse.urlencode(query), parts.fragment))


def _method(ctx: Context) -> str:
    return str(ctx.setting("command_method") or "GET").upper()


def _extra(ctx: Context) -> dict:
    raw = ctx.setting("command_extra") or {}
    if not isinstance(raw, dict):
        return {}
    return {str(key): str(value) for key, value in raw.items()}


def _send(ctx: Context, url: str, param: str, value: str) -> dict:
    if _method(ctx) != "POST":
        return ctx.get(_with_param(url, param, value), headers=ctx.headers)
    body = dict(_extra(ctx))
    body[param] = value
    return ctx.send(
        "POST", url,
        body=urllib.parse.urlencode(body).encode(),
        headers={**ctx.headers,
                 "Content-Type": "application/x-www-form-urlencoded"})


def _curl(ctx: Context, url: str, param: str, value: str) -> str:
    if _method(ctx) != "POST":
        return f"curl -i {_with_param(url, param, value)!r}"
    body = dict(_extra(ctx))
    body[param] = value
    return ("curl -i -X POST " + repr(url) + " --data "
            + repr(urllib.parse.urlencode(body)))


def run(ctx: Context) -> list[Result]:
    page = _page_url(ctx)
    params = _params(ctx)
    if not params:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No command-shaped parameter is available",
            "profile.routes.command / settings.command_params, or a GET row "
            "with a param, is required; the probe does not guess a field")]
    param = params[0]
    marker = "UDJAT_ECHO_" + uuid.uuid4().hex[:10].upper()
    if not ctx.allow_critical:
        command = f"127.0.0.1; echo {marker}"
        return [dossier(
            NAME, CATEGORY, ctx,
            "A harmless echo needs one approved command",
            ["send the marker without a command as a reflection control",
             "send the same marker after a shell separator",
             "confirm the marker is in the response and the control was not"],
            "running any command is critical; explicit operator approval is "
            "required before this module sends one",
            requests=[ReadyRequest(
                _method(ctx), page,
                headers={"Content-Type": "application/x-www-form-urlencoded"}
                if _method(ctx) == "POST" else {},
                body=urllib.parse.urlencode(
                    {**_extra(ctx), param: command})
                if _method(ctx) == "POST" else None)],
            expected=("The marker appears only in the separator response; the "
                      "control response does not contain it."),
            false_positive=("A page that reflects the submitted marker will "
                            "show it in the control too; do not report that "
                            "page as command execution."),
            limits=["Only `echo` is sent; no file, account or service change.",
                    "The control request carries the marker with no command."])]

    control = _send(ctx, page, param, "udjat-" + marker)
    control_status = int(control.get("status") or 0)
    if control_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The command page could not be reached",
            f"{page}: {control.get('error') or 'no response'}", url=page)]
    if marker in text(control):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page reflects the marker without a command",
            "the control request carried the marker but no separator or "
            "command, and the marker came back; reflection and execution "
            "cannot be told apart", url=page, status=control_status)]

    seen: list[str] = []
    for separator in _SEPARATORS:
        payload = f"127.0.0.1{separator} echo {marker}"
        response = _send(ctx, page, param, payload)
        status = int(response.get("status") or 0)
        seen.append(f"{separator!r}={status}")
        if status == 0:
            continue
        if marker in text(response):
            return [Result(
                NAME, CATEGORY, "confirmed",
                "A harmless echo ran after a shell separator",
                f"{_method(ctx)} {page} parameter={param!r}; separator="
                f"{separator!r}; status={status}; the unique echo marker is "
                "in the response and the no-command control did not contain "
                "it; only `echo` ran, with no file or account change",
                url=_with_param(page, param, payload), status=status,
                critical=True,
                raw={"parameter": param, "separator": separator,
                     "marker": marker})]
    return [Result(
        NAME, CATEGORY, "negative",
        "A harmless echo did not run after a separator",
        f"{_method(ctx)} {page} parameter={param!r}; control={control_status}; "
        + "; ".join(seen) + "; no marker in any response", url=page,
        status=control_status, critical=True)]


__all__ = ["run", "NAME", "CATEGORY", "MODE", "CRITICAL"]
