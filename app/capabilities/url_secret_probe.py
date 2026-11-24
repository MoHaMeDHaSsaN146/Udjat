"""Links on the page carry a token in the query string.

A token in a URL leaks through the Referer header, proxy logs and browser
history.  The probe reads one page, parses the query strings of its links and
reports the *parameter names* that look like credentials — the values are
never stored.  GET only, one request.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "url_secret_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_LINK = re.compile(r'(?:href|src|action)\s*=\s*["\']([^"\']+)["\']', re.I)
_SECRET = re.compile(r"(api[_-]?key|access[_-]?token|token|secret|password|"
                     r"passwd|auth|signature|sig|key)", re.I)


def run(ctx: Context) -> list[Result]:
    response = ctx.get(ctx.base_url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {response.get('error') or 'no response'}")]
    links = _LINK.findall(text(response)[:300000])
    hits: list[str] = []
    for link in links:
        parts = urllib.parse.urlsplit(link)
        if not parts.query:
            continue
        for name, _value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
            if _SECRET.search(name):
                hit = f"{parts.path or '/'}?{name}=…"
                if hit not in hits:
                    hits.append(hit)
    evidence = f"{ctx.base_url}: links={len(links)}; secret-shaped params={len(hits)}"
    if hits:
        return [Result(NAME, CATEGORY, "candidate",
                       "Links carry credential-shaped parameters in the query",
                       evidence + "; " + ", ".join(hits[:8]) + "; the value is "
                       "not stored, but it reaches Referer and proxy logs",
                       url=ctx.base_url, status=status, raw={"params": hits[:20]})]
    return [Result(NAME, CATEGORY, "negative",
                   "No credential-shaped query parameter on the page links",
                   evidence, url=ctx.base_url, status=status)]
