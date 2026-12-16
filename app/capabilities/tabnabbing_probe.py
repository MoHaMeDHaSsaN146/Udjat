"""A link that opens a new tab and hands it a reference to this page.

``target="_blank"`` without ``rel="noopener"`` leaves ``window.opener`` set in
the new tab, so the destination can navigate this page (a phishing form, a
credential prompt).  Modern browsers imply ``noopener`` for ``_blank`` anchors,
but the attribute is still the only thing that protects older engines, embedded
webviews and ``window.open`` calls, and a missing ``rel`` on a
user-controlled link is a finding regardless of the engine.

The check is static: one GET, then the anchors are read from the HTML.  Only
cross-origin destinations count, and ``rel="noreferrer"`` counts as protection
because it implies ``noopener``.  A page with no ``_blank`` anchor is
``inconclusive`` rather than negative — the probe cannot prove the absence of
links it cannot see (client-rendered markup).
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "tabnabbing_probe"
CATEGORY = "CLIENT"
MODE = "probe"

_ANCHOR = re.compile(r"<a\b([^>]*)>", re.I)
_ATTR = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))""")


def _attrs(raw: str) -> dict:
    out = {}
    for match in _ATTR.finditer(raw):
        value = match.group(3) or match.group(4) or match.group(5) or ""
        out[match.group(1).lower()] = value.strip()
    return out


def _external(href: str, host: str) -> bool:
    if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
        return False
    if href.startswith("//"):
        target = href[2:].split("/", 1)[0]
        return target.split(":")[0].lower() != host.lower()
    if href.lower().startswith(("http://", "https://")):
        target = urllib.parse.urlsplit(href).hostname or ""
        return target.lower() != host.lower()
    return False


def run(ctx: Context) -> list[Result]:
    url = str((ctx.profile.get("routes") or {}).get("tabnabbing") or ctx.base_url)
    url = ctx.url(url)
    response = ctx.get(url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page could not be reached",
            f"{url}: {response.get('error') or 'no response'}", url=url)]
    host = urllib.parse.urlsplit(url).hostname or ""
    body = text(response)
    anchors = list(_ANCHOR.finditer(body))
    blank = []
    for match in anchors:
        attrs = _attrs(match.group(1))
        if attrs.get("target", "").lower() != "_blank":
            continue
        rel = attrs.get("rel", "").lower()
        protected = "noopener" in rel or "noreferrer" in rel
        blank.append((attrs.get("href", ""), protected, rel))
    open_blank = [row for row in blank if not row[1] and _external(row[0], host)]
    evidence = (f"anchors={len(anchors)}, blank={len(blank)}, "
                f"unprotected_external={len(open_blank)}")
    if open_blank:
        sample = open_blank[0][0][:80]
        return [Result(
            NAME, CATEGORY, "confirmed",
            "A cross-origin link opens a new tab without noopener",
            evidence + f"; sample href={sample!r}; the destination page can "
            f"rewrite this tab through window.opener",
            url=url, status=status,
            raw={"unprotected": len(open_blank), "blank": len(blank)})]
    if not blank:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "No _blank anchor was found in the served HTML",
            evidence + "; links rendered by client-side code are not visible to "
            "a static read, so their absence is not proven",
            url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "Every _blank link carries noopener or noreferrer",
        evidence, url=url, status=status)]
