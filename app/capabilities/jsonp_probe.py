"""A JSON endpoint that wraps its response in a caller-chosen function name.

JSONP exists so an old browser can read cross-origin data with ``<script>``.
The callback parameter is therefore attacker-controlled code: the endpoint
evaluates whatever function name is supplied.  The proof is mechanical — send a
random callback name and see whether the body comes back wrapped in exactly
that name, with a JavaScript content type.

GET only, two requests (one control without the parameter).
"""
from __future__ import annotations

import re
import uuid

from app.capabilities.base import Context, Result, text

NAME = "jsonp_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_JSON_HINT = re.compile(r"(api|json|data|feed|list|search|callback)", re.I)


def _endpoint(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("jsonp")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path:
            return path
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and _JSON_HINT.search(path):
            return path
    return ""


def _with_callback(url: str, name: str) -> str:
    separator = "&" if "?" in url else "?"
    return f"{url}{separator}callback={name}"


def run(ctx: Context) -> list[Result]:
    path = _endpoint(ctx)
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No JSON endpoint is available for the JSONP test",
            "profile.routes.jsonp or a discovered GET route naming an "
            "api/json/data endpoint is required")]
    url = ctx.url(path)
    name = "udjat" + uuid.uuid4().hex[:10]
    probe = ctx.get(_with_callback(url, name),
                    headers={"Accept": "application/javascript, */*"})
    status = int(probe.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The endpoint could not be reached",
            f"{path}: {probe.get('error') or 'no response'}", url=url)]
    body = text(probe).lstrip()
    headers = {str(k).lower(): str(v) for k, v in
               (probe.get("headers") or {}).items()}
    ctype = headers.get("content-type", "")
    wrapped = bool(re.match(rf"^{re.escape(name)}\s*\(", body)) or bool(
        re.match(rf"^(/\*\*/|\)\]\}}')\s*{re.escape(name)}\s*\(", body))
    evidence = (f"{path}: status={status}, content-type={ctype or '-'}, "
                f"callback={name}, wrapped={wrapped}, bytes={len(body)}")
    if wrapped:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "The endpoint reflects an arbitrary callback name",
            evidence + "; a page on another origin can include this URL as a "
            "script and the body executes with the caller's function name, so "
            "the data is readable cross-origin and the parameter is code",
            url=_with_callback(url, name), status=status,
            raw={"callback": name, "content_type": ctype})]
    if "javascript" in ctype.lower() and body:
        fixed = re.match(r"^[A-Za-z_$][\w$.]*\s*\(", body)
        if fixed:
            return [Result(
                NAME, CATEGORY, "candidate",
                "The endpoint wraps the data in a fixed function call",
                evidence + f"; the wrapper is {fixed.group(0)[:-1]!r}, not the "
                "supplied name — a page can define that function and read the "
                "data, but cannot choose arbitrary code",
                url=url, status=status,
                raw={"wrapper": fixed.group(0)[:-1]})]
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "A JavaScript response, but the callback was not reflected",
            evidence + "; the endpoint may wrap only allowlisted names",
            url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "The endpoint does not wrap the response in the callback",
        evidence + "; no JSONP surface observed",
        url=url, status=status)]
