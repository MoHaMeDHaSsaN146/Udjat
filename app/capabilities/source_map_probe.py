"""Do the shipped scripts reference a readable source map?

A production bundle is minified, but a trailing ``//# sourceMappingURL=``
comment can point at the map the build produced.  If that file is served, the
map's ``sourcesContent`` carries the original, unminified source; without it,
``sources`` still names the project's files and directories.  This is the
JavaScript half of source-code disclosure that ``backup-file-probe`` and
``vcs_exposure_probe`` do not cover.

The probe reads one page, follows up to six same-origin scripts and up to three
map references.  It never follows a cross-origin URL, never fetches a map for a
script it did not receive, and stores counts rather than source names.  A map
embedded as a ``data:`` URI is decoded in memory (bounded), never fetched: the
bundle already carries it, so there is no second request to make.

Verdicts: a JSON map with ``version`` and a non-empty ``sources`` list is a
``candidate`` (with ``sourcesContent`` it is the stronger form); a 200 that is
not a map is ``negative`` for that asset; no reference at all is ``negative``.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse

from app.capabilities.base import Context, Result, payload, text

NAME = "source_map_probe"
CATEGORY = "INFO"
MODE = "probe"

_SCRIPT = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
_MAP_REF = re.compile(r"sourceMappingURL\s*=\s*([^\s'\"*]+)")
_MAX_SCRIPTS = 6
_MAX_MAPS = 3
_MAX_INLINE = 2_000_000


def _page(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("source_map")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path:
            return path
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and path.count("/") <= 2:
            return path
    return "/"


def _same_origin(base: str, target: str) -> bool:
    left = urllib.parse.urlsplit(base)
    right = urllib.parse.urlsplit(target)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)


def _scripts(body: str, page_url: str) -> list[str]:
    out: list[str] = []
    for raw in _SCRIPT.findall(body):
        src = raw.strip()
        if src.lower().startswith(("data:", "blob:", "javascript:")):
            continue
        absolute = urllib.parse.urljoin(page_url, src)
        if _same_origin(page_url, absolute) and absolute not in out:
            out.append(absolute)
        if len(out) >= _MAX_SCRIPTS:
            break
    return out


def _inline_map(ref: str) -> tuple[bool, dict, int]:
    """Decode a ``data:`` source map; return (is_map, node, decoded_bytes)."""
    header, _, data = ref.partition(",")
    if not data or len(data) > _MAX_INLINE:
        return False, {}, 0
    try:
        if ";base64" in header.lower():
            raw = base64.b64decode(data, validate=False)
        else:
            raw = urllib.parse.unquote_to_bytes(data)
    except (ValueError, binascii.Error):
        return False, {}, 0
    if len(raw) > _MAX_INLINE:
        return False, {}, 0
    try:
        node = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeError):
        return False, {}, len(raw)
    if not isinstance(node, dict):
        return False, {}, len(raw)
    sources = node.get("sources")
    if not isinstance(sources, list) or not sources:
        return False, {}, len(raw)
    if "version" not in node and "mappings" not in node:
        return False, {}, len(raw)
    return True, node, len(raw)


def _looks_like_map(response: dict) -> tuple[bool, dict]:
    node = payload(response)
    if not isinstance(node, dict):
        return False, {}
    sources = node.get("sources")
    if not isinstance(sources, list) or not sources:
        return False, {}
    if "version" not in node and "mappings" not in node:
        return False, {}
    return True, node


def run(ctx: Context) -> list[Result]:
    page = _page(ctx)
    page_url = ctx.url(page)
    response = ctx.get(page_url, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page could not be fetched",
            f"{page}: {response.get('error') or 'no response'}", url=page_url)]
    if not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page answered without a document to inspect",
            f"{page}: status={status}", url=page_url, status=status)]

    scripts = _scripts(text(response), page_url)
    if not scripts:
        return [Result(
            NAME, CATEGORY, "negative",
            "The page has no same-origin script to inspect",
            f"{page}: status={status}, scripts=0", url=page_url, status=status)]

    fetched = 0
    refs: list[tuple[str, str, bool]] = []
    for script in scripts:
        asset = ctx.get(script, headers=ctx.headers)
        if int(asset.get("status") or 0) == 0:
            continue
        fetched += 1
        body = text(asset)
        for raw in _MAP_REF.findall(body)[:1]:
            ref = raw.strip().strip("'\"")
            if ref.lower().startswith("data:"):
                refs.append((script, ref, True))
                continue
            absolute = urllib.parse.urljoin(script, ref)
            if _same_origin(page_url, absolute):
                refs.append((script, absolute, False))
        if len(refs) >= _MAX_MAPS:
            break

    if not refs:
        return [Result(
            NAME, CATEGORY, "negative",
            "No source map reference in the shipped scripts",
            f"{page}: scripts_fetched={fetched}, references=0",
            url=page_url, status=status)]

    checked: list[str] = []
    for script, map_url, inline in refs[:_MAX_MAPS]:
        if inline:
            is_map, node, map_bytes = _inline_map(map_url)
            map_status = 200
            name = "inline"
        else:
            mapped = ctx.get(map_url, headers=ctx.headers)
            map_status = int(mapped.get("status") or 0)
            is_map, node = _looks_like_map(mapped)
            map_bytes = len(text(mapped))
            name = map_url.rsplit("/", 1)[-1][:40]
        if not is_map:
            checked.append(f"{name}: status={map_status}, not a map")
            continue
        sources = [item for item in (node.get("sources") or [])
                   if isinstance(item, str)]
        content = node.get("sourcesContent")
        embedded = [item for item in (content or [])
                    if isinstance(item, str) and item.strip()]
        checked.append(f"{name}: status={map_status}, sources={len(sources)}, "
                       f"embedded={len(embedded)}")
        if sources:
            strong = bool(embedded)
            return [Result(
                NAME, CATEGORY, "candidate",
                ("A source map exposes the original source"
                 if strong else
                 "A source map exposes the project's source file list"),
                f"{page}: scripts_fetched={fetched}; {checked[-1]}; "
                f"map_bytes={map_bytes}; the map is readable without "
                "a session",
                url=map_url if not inline else page_url, status=map_status,
                raw={"sources": len(sources), "embedded": len(embedded),
                     "inline": inline,
                     "script": script.rsplit("/", 1)[-1][:40]})]

    return [Result(
        NAME, CATEGORY, "negative",
        "Referenced maps were not readable source maps",
        f"{page}: scripts_fetched={fetched}; {'; '.join(checked)}",
        url=page_url, status=status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
