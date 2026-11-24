"""Does a stylesheet import another sheet by a path relative to itself?

Path-relative stylesheet import (PRSSI) is a browser quirk: a relative
``@import`` resolves against the page URL, not the stylesheet URL, when the
sheet is linked from a path the attacker can extend.  Read-only: one GET of one
stylesheet, and the body is parsed for import targets only.

A ``candidate`` is a stylesheet that contains at least one relative import —
one that is neither absolute (``/x.css``) nor a full URL.  Whether it is
exploitable depends on a page that links the sheet from a manipulable path, so
the probe reports the shape and never claims execution.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "prssi_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_IMPORT = re.compile(
    r"@import\s+(?:url\(\s*)?(?:['\"])?([^'\")\s;]{1,300})", re.I)
_CSS_ROUTE = re.compile(r"\.css(?:[?#]|$)", re.I)


def _relative(target: str) -> bool:
    lowered = target.strip().lower()
    if not lowered or lowered.startswith(("/", "#")):
        return False
    return not lowered.startswith(("http://", "https://", "//", "data:"))


def _stylesheet(ctx: Context) -> str:
    declared = ctx.route("prssi")
    if declared:
        return declared
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if _CSS_ROUTE.search(path):
            return path
    return ""


def run(ctx: Context) -> list[Result]:
    route = _stylesheet(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No stylesheet route is declared or discovered",
            "profile.routes.prssi (a .css path) or a discovered .css asset is "
            "required; the probe does not guess asset names")]
    url = ctx.url(route)
    response = ctx.get(url, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The stylesheet could not be fetched",
            f"GET {route}: {response.get('error') or 'no response'}", url=url)]
    if not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The stylesheet route did not return a sheet",
            f"GET {route}: status={status}", url=url, status=status)]

    body = text(response)
    content_type = str((response.get("headers") or {}).get("content-type") or "")
    if "css" not in content_type.lower():
        return [Result(
            NAME, CATEGORY, "negative",
            "The route does not answer as a stylesheet",
            f"GET {route}: status={status}; content-type={content_type or '-'}",
            url=url, status=status)]

    imports: list[str] = []
    for match in _IMPORT.finditer(body):
        target = match.group(1).strip().strip("'\"")
        if target and target not in imports:
            imports.append(target)
        if len(imports) >= 50:
            break
    relative = [target for target in imports if _relative(target)]
    evidence = (f"GET {route}: status={status}; imports={len(imports)}; "
                f"relative={len(relative)}")
    if relative:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A stylesheet imports another sheet by a relative path",
            evidence + f"; first={relative[0][:80]!r}; a relative import "
            "resolves against the page URL when the sheet is linked from an "
            "extendable path, so the importer can be moved",
            url=url, status=status,
            raw={"imports": len(imports), "relative": len(relative)})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The stylesheet imports nothing by a relative path",
        evidence, url=url, status=status, raw={"imports": len(imports)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
