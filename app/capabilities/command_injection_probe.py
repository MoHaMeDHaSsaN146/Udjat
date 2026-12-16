"""Does a parameter reach a shell?  Ask it for a syntax error, not for output.

Executing a command to prove command injection is a state change: even
``sleep`` runs a process, and ``id`` is already exploitation.  This probe never
sends a valid command.  It sends an *unbalanced* shell construct — an open
quote, an open subshell, an open backtick — which a shell rejects with a
syntax error before running anything.  If the response grows a shell error that
the benign baseline did not have, the value reached a shell.

The verdict is ``candidate``: an application can echo a shell-looking error of
its own, and only a human can tell a wrapper's message from the interpreter's.
The baseline is the control, and a payload whose error text also appears in the
baseline is ignored.

The route may take the value in a query string or in a form body.  A profile
sets ``settings.command_method: POST`` (and optionally
``settings.command_extra`` for the page's submit field); the default remains
GET, so an existing profile is unchanged.  One baseline plus four payloads; no
command output is ever read.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, READ_ONLY, Result, text

NAME = "command_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

#: Unbalanced on purpose: a shell refuses these before executing anything.
PAYLOADS = (
    ("open-single-quote", "'"),
    ("open-double-quote", '"'),
    ("open-subshell", "$("),
    ("open-backtick", "`"),
)

_SHELL_ERROR = re.compile(
    r"(syntax error|unexpected eof|unterminated|unexpected token|"
    r"command not found|not recognized as an internal or external command|"
    r"sh: \d+:|bash: |cmd\.exe|the syntax of the command is incorrect)",
    re.I)

_MAX_PARAMS = 2
_BODY = 6000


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
        from urllib.parse import parse_qsl, urlsplit
        names = [name for name, _ in parse_qsl(
            urlsplit(ctx.base_url).query, keep_blank_values=True)]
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


def _page_url(ctx: Context) -> str:
    """The form page, not necessarily the project origin."""
    raw = str(ctx.setting("command_path") or ctx.route("command") or "").strip()
    if not raw:
        return ctx.base_url
    if raw.lower().startswith(("http://", "https://")):
        return raw
    return ctx.url(raw)


def _probe(ctx: Context, url: str, param: str, value: str) -> dict:
    """Send one value the way the profile declares; default is GET.

    The payload is unbalanced on purpose, so the POST is still a read-only
    observation: no valid command is sent.  ``intent=READ_ONLY`` records that
    in the mutation gate instead of asking for state-change approval.
    """
    if _method(ctx) != "POST":
        return ctx.get(_with_param(url, param, value))
    body = dict(_extra(ctx))
    body[param] = value
    return ctx.send(
        "POST", url,
        body=urllib.parse.urlencode(body).encode(),
        headers={**ctx.headers,
                 "Content-Type": "application/x-www-form-urlencoded"},
        intent=READ_ONLY)


def _error(body: str) -> str:
    match = _SHELL_ERROR.search(body[:_BODY])
    return match.group(0) if match else ""


def run(ctx: Context) -> list[Result]:
    params = _params(ctx)
    if not params:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No parameter is available to probe",
            "profile.routes needs a GET row with a param, or "
            "settings.command_params, or a query string on the base URL")]
    param = params[0]
    base = _page_url(ctx)
    method = _method(ctx)
    baseline = _probe(ctx, base, param, "udjat-probe")
    baseline_status = int(baseline.get("status") or 0)
    if baseline_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The baseline request failed",
            f"{method} {param}: {baseline.get('error') or 'no response'}")]
    baseline_error = _error(text(baseline))

    hits: list[str] = []
    seen: list[str] = []
    for label, payload in PAYLOADS:
        response = _probe(ctx, base, param, payload)
        status = int(response.get("status") or 0)
        body = text(response)
        error = _error(body)
        seen.append(f"{label}={status}{(' [' + error + ']') if error else ''}")
        if status == 0:
            continue
        if error and error.lower() != baseline_error.lower():
            hits.append(f"{label} -> {error!r}")

    evidence = (f"method={method}; parameter={param!r}; "
                f"baseline={baseline_status}; " + "; ".join(seen))
    if hits:
        return [Result(
            NAME, CATEGORY, "candidate",
            "An unbalanced shell construct produced a shell syntax error",
            evidence + "; the shell rejected the value before running anything, "
            "so the parameter reaches a command line: " + "; ".join(hits),
            url=_with_param(base, param, PAYLOADS[0][1]),
            status=int(baseline.get("status") or 0),
            raw={"parameter": param, "hits": hits})]
    return [Result(
        NAME, CATEGORY, "negative",
        "No shell syntax error was produced by an unbalanced construct",
        evidence + "; the baseline is the control and it carries no shell error",
        url=base, status=baseline_status)]
