"""A JSON document a browser will execute as a script from another origin.

Before JSON hijacking was understood, an endpoint that returned a bare array or
object was includable with ``<script src>``: the browser evaluated it as a
JavaScript literal, and a page on another origin could read the values by
redefining ``Array`` or ``Object``.  The defences are well known — a prefix that
is not valid JavaScript (``)]}'``, ``while(1);``), a non-script content type with
``nosniff``, or a per-request token.

This probe fetches one JSON endpoint and reports whether any of those defences
is present:

* JSON, no prefix, no ``nosniff`` -> ``candidate`` (readable cross-origin);
* a prefix, or ``X-Content-Type-Options: nosniff`` -> ``negative``;
* not JSON at all -> ``negative``.

GET only, one request, no body stored.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "xssi_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_JSON_HINT = re.compile(r"(api|json|data|feed|list|search)", re.I)
_PREFIXES = (")]}'", ")]}'", "while(1);", "while(1)", "for(;;);", "for(;;)",
             "{}&&", "/**/")


def _endpoint(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("xssi")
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


def run(ctx: Context) -> list[Result]:
    path = _endpoint(ctx)
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No JSON endpoint available for the XSSI test",
            "profile.routes.xssi or a discovered GET route whose path names an "
            "api/json/data endpoint is required")]
    url = ctx.url(path)
    headers = dict(ctx.headers)
    headers.setdefault("Accept", "application/json")
    response = ctx.get(url, headers=headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The endpoint could not be reached",
            f"{path}: {response.get('error') or 'no response'}", url=url)]
    headers_out = {str(k).lower(): str(v) for k, v in
                   (response.get("headers") or {}).items()}
    ctype = headers_out.get("content-type", "")
    nosniff = "nosniff" in headers_out.get("x-content-type-options", "").lower()
    body = text(response).lstrip()
    prefix = next((p for p in _PREFIXES if body.startswith(p)), "")
    looks_json = body[:1] in ("{", "[")
    evidence = (f"{path}: status={status}, content-type={ctype or '-'}, "
                f"nosniff={nosniff}, prefix={prefix or '-'}, "
                f"json_literal={looks_json}, bytes={len(body)}")
    if prefix:
        return [Result(
            NAME, CATEGORY, "negative",
            "An anti-XSSI prefix protects the document",
            evidence, url=url, status=status)]
    if "json" not in ctype.lower() or not looks_json:
        return [Result(
            NAME, CATEGORY, "negative",
            "The response is not a bare JSON document",
            evidence, url=url, status=status)]
    if nosniff:
        return [Result(
            NAME, CATEGORY, "negative",
            "nosniff stops the browser from executing the document as a script",
            evidence, url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "candidate",
        "A bare JSON document with no prefix and no nosniff",
        evidence + "; another origin can include it with <script src> and read "
        "the values through a redefined Array/Object",
        url=url, status=status,
        raw={"content_type": ctype, "bytes": len(body)})]
