"""Third-party scripts without Subresource Integrity can change under you.

A `<script src="https://cdn/...">` with no `integrity` attribute runs whatever
the CDN serves today.  The probe reads one page and counts the cross-origin
script/stylesheet tags that lack an integrity hash; same-origin assets are not
judged, because the origin already controls them.  GET only, one request.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "sri_probe"
CATEGORY = "CONFIG"
MODE = "probe"
ANONYMOUS = True

_TAG = re.compile(r"<(script|link)\b[^>]*>", re.I)
_SRC = re.compile(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', re.I)


def run(ctx: Context) -> list[Result]:
    response = ctx.get(ctx.base_url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {response.get('error') or 'no response'}")]
    host = urllib.parse.urlsplit(ctx.base_url).netloc
    missing: list[str] = []
    external = 0
    for tag in _TAG.finditer(text(response)[:300000]):
        raw = tag.group(0)
        if raw.lower().startswith("<link") and 'stylesheet' not in raw.lower():
            continue
        src = _SRC.search(raw)
        if not src:
            continue
        url = urllib.parse.urlsplit(src.group(1))
        if url.netloc and url.netloc != host:
            external += 1
            if "integrity=" not in raw.lower():
                missing.append(url.netloc)
    evidence = f"{ctx.base_url}: external={external}; without_integrity={len(missing)}"
    if missing:
        return [Result(NAME, CATEGORY, "candidate",
                       "Cross-origin assets load without an integrity hash",
                       evidence + "; " + ", ".join(sorted(set(missing))[:6]),
                       url=ctx.base_url, status=status,
                       raw={"hosts": sorted(set(missing))[:20]})]
    return [Result(NAME, CATEGORY, "negative",
                   "No cross-origin asset lacks an integrity hash", evidence,
                   url=ctx.base_url, status=status)]
