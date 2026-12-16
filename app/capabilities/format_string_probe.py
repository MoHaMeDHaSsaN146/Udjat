"""Does a printf-style conversion reach a C format function unchanged?

Format-string bugs in web handlers come from the same place they always do: a
string built with ``sprintf(buf, user_input)``.  The leak is observable without
a crash — ``%s`` prints a stack remnant, ``%x`` prints a hex word, ``%n`` either
writes or is refused, and ``%d`` on a pointer-ish slot prints a small integer.

Read-only: two GETs of the declared route with one random parameter.  The
control request uses an inert marker so the page has a chance to echo
*something*; the probe request uses three conversions.  A response that
contains conversion output (``%s`` → text the control never had, ``%x`` → a hex
word in the marker's place, ``%p`` → ``0x…``) while the control stays clean is a
``candidate``.  A response that echoes the literal conversion string is
``negative`` — the handler escaped it, or the value never reached printf.
"""
from __future__ import annotations

import re
import secrets

from app.capabilities.base import Context, Result, text

NAME = "format_string_probe"
CATEGORY = "INPVAL"
MODE = "probe"

CONVERSIONS = "%s%s%x%p"
_HEX_WORD = re.compile(r"\b0x[0-9a-fA-F]{6,16}\b")
_NULL = re.compile(r"\((?:null|nil)\)")


def _route(ctx: Context) -> tuple[str, str]:
    route = ctx.route("format") or "/"
    param = str(ctx.field("format_param") or ctx.setting("format_param") or "")
    if param:
        return route, param
    for row in ctx.routes:
        query = str(row.get("query") or "")
        match = re.search(r"([A-Za-z_][A-Za-z0-9_]{0,30})=", query)
        if match:
            return str(row.get("path") or route).split("?")[0], match.group(1)
    return route, "q"


def run(ctx: Context) -> list[Result]:
    route, param = _route(ctx)
    base = ctx.url(route)
    marker = "udjat" + secrets.token_hex(3)

    control = ctx.get(f"{base}{'&' if '?' in base else '?'}{param}={marker}")
    probe = ctx.get(f"{base}{'&' if '?' in base else '?'}"
                    f"{param}={CONVERSIONS.replace('%', '%25')}")
    statuses = (int(control.get("status") or 0), int(probe.get("status") or 0))
    if 0 in statuses:
        return [Result(NAME, CATEGORY, "blocked", "The route could not be fetched",
                       f"GET {route}?{param}=…: statuses={statuses}; "
                       f"{control.get('error') or probe.get('error') or 'no response'}",
                       url=base)]

    control_body = text(control)
    probe_body = text(probe)
    hexes = _HEX_WORD.findall(probe_body)
    nulls = _NULL.findall(probe_body)
    evidence = (f"GET {route}?{param}=<marker> and ?{param}=%s%s%x%p: "
                f"statuses={statuses}; control_hex={len(_HEX_WORD.findall(control_body))}; "
                f"probe_hex={len(hexes)}; probe_null={len(nulls)}; "
                f"probe_literal={'%s%s%x' in probe_body}")
    if (hexes or nulls) and not _HEX_WORD.findall(control_body):
        return [Result(
            NAME, CATEGORY, "candidate",
            "A printf conversion produced output the control never had",
            evidence + f"; first={hexes[0] if hexes else '(null)'} — the "
            "conversion reached a format function instead of being escaped",
            url=base, status=statuses[1],
            raw={"param": param, "hex_words": len(hexes), "nulls": len(nulls)})]
    if "%s%s%x" in probe_body:
        verdict, title = "negative", "The conversion string was echoed literally"
    else:
        verdict, title = "negative", "No conversion output in the response"
    return [Result(NAME, CATEGORY, verdict, title, evidence, url=base,
                   status=statuses[1], raw={"param": param})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
