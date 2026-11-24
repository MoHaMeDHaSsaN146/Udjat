"""robots.txt names the paths the owner wanted unlisted.

It is a public file, so reading it is not a bypass: the finding is that the
Disallow list discloses admin, staging or backup paths that are not linked
anywhere.  The probe reads `/robots.txt` once and reports the entries, without
requesting any of them.
"""
from __future__ import annotations

import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "robots_disclosure_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_SENSITIVE = ("admin", "internal", "staging", "backup", "private", "config",
              "debug", "test", "old", "api/", "db", "sql", "secret")


def run(ctx: Context) -> list[Result]:
    parts = urllib.parse.urlsplit(ctx.base_url)
    url = f"{parts.scheme}://{parts.netloc}/robots.txt"
    response = ctx.get(url)
    status = int(response.get("status") or 0)
    body = text(response)[:8000]
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "robots.txt could not be read",
                       f"{url}: {response.get('error') or 'no response'}")]
    if status != 200 or "<html" in body[:200].lower():
        return [Result(NAME, CATEGORY, "negative",
                       "No robots.txt is served", f"{url}: {status}",
                       url=url, status=status)]
    entries = [line.split(":", 1)[1].strip() for line in body.splitlines()
               if line.lower().startswith("disallow:") and ":" in line]
    entries = [e for e in entries if e and e != "/"]
    sensitive = [e for e in entries if any(k in e.lower() for k in _SENSITIVE)]
    if sensitive:
        return [Result(NAME, CATEGORY, "candidate",
                       "robots.txt lists unlinked sensitive paths",
                       f"{url}: {len(entries)} Disallow entries, "
                       f"{len(sensitive)} sensitive: {', '.join(sensitive[:10])}",
                       url=url, status=status, raw={"paths": sensitive[:20]})]
    return [Result(NAME, CATEGORY, "negative",
                   "robots.txt lists no sensitive path",
                   f"{url}: {len(entries)} Disallow entries, none sensitive",
                   url=url, status=status)]
