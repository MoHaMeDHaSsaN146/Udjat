"""An HTTPS page that pulls a script or posts a form over plain HTTP.

Mixed content is blocked or downgraded by modern browsers, and a form action
over HTTP sends the credentials in clear text before the browser can help.
The probe reads one HTTPS page and reports the http:// references; it does not
fetch them.  On an http page the check is blocked: there is nothing to mix.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "mixed_content_probe"
CATEGORY = "CONFIG"
MODE = "probe"
ANONYMOUS = True

_REF = re.compile(r'<(script|link|form|iframe)\b[^>]*?(?:src|href|action)\s*=\s*["\'](http://[^"\']+)["\']', re.I)


def _mixed(body: str) -> list[tuple[str, str]]:
    hits = []
    for kind, url in _REF.findall(body):
        host = urllib.parse.urlsplit(url).netloc
        hits.append((kind.lower(), host))
    return hits


def run(ctx: Context) -> list[Result]:
    if not ctx.base_url.startswith("https://"):
        return [Result(NAME, CATEGORY, "blocked",
                       "The page is not served over HTTPS",
                       f"{ctx.base_url}: mixed content needs an https page")]
    response = ctx.get(ctx.base_url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {response.get('error') or 'no response'}")]
    hits = _mixed(text(response)[:300000])
    evidence = f"{ctx.base_url}: http references={len(hits)}"
    if hits:
        return [Result(NAME, CATEGORY, "candidate",
                       "The HTTPS page references a plain-HTTP resource",
                       evidence + "; " + ", ".join(f"{k}->{h}" for k, h in hits[:8]),
                       url=ctx.base_url, status=status,
                       raw={"refs": [f"{k}->{h}" for k, h in hits[:20]]})]
    return [Result(NAME, CATEGORY, "negative",
                   "No plain-HTTP reference on the page", evidence,
                   url=ctx.base_url, status=status)]
