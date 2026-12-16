"""robots.txt and sitemap.xml name the paths the owner wanted unlisted.

Both are public files, so reading them is not a bypass: the finding is that the
list discloses admin, staging or backup paths that are not linked anywhere.
The probe reads `/robots.txt` and `/sitemap.xml` and reports the entries,
without requesting any of them.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "robots_disclosure_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_SENSITIVE = ("admin", "internal", "staging", "backup", "private", "config",
              "debug", "test", "old", "api/", "db", "sql", "secret")
_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


def _sensitive(entries: list[str]) -> list[str]:
    return [e for e in entries if any(k in e.lower() for k in _SENSITIVE)]


def run(ctx: Context) -> list[Result]:
    parts = urllib.parse.urlsplit(ctx.base_url)
    root = f"{parts.scheme}://{parts.netloc}"
    # A site mounted under a prefix serves its metadata under that prefix; a
    # root-only read returns 404 and the disclosure is missed (lab gap).
    robots_path = str(ctx.setting("robots_path") or "/robots.txt")
    if not robots_path.startswith("/"):
        robots_path = "/" + robots_path
    robots_url = root + robots_path
    prefix = robots_path.rsplit("/", 1)[0]
    response = ctx.get(robots_url)
    status = int(response.get("status") or 0)
    body = text(response)[:8000]
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "robots.txt could not be read",
                       f"{robots_url}: {response.get('error') or 'no response'}")]
    entries: list[str] = []
    if status == 200 and "<html" not in body[:200].lower():
        entries = [line.split(":", 1)[1].strip() for line in body.splitlines()
                   if line.lower().startswith("disallow:") and ":" in line]
        entries = [e for e in entries if e and e != "/"]
    sensitive = _sensitive(entries)
    sitemap_url, sitemap_status, sitemap_hits = "", 0, []
    if not sensitive:
        sitemap_url = root + prefix + "/sitemap.xml"
        sitemap = ctx.get(sitemap_url)
        sitemap_status = int(sitemap.get("status") or 0)
        if sitemap_status == 200:
            paths = [urllib.parse.urlsplit(u).path for u in
                     _LOC.findall(text(sitemap)[:200000])]
            sitemap_hits = _sensitive(paths)
    evidence = (f"robots: status={status}, entries={len(entries)}, "
                f"sensitive={len(sensitive)}")
    if sitemap_url:
        evidence += f"; sitemap: status={sitemap_status}, sensitive={len(sitemap_hits)}"
    hits = sensitive or sitemap_hits
    if hits:
        return [Result(NAME, CATEGORY, "candidate",
                       "A public metadata file lists unlinked sensitive paths",
                       evidence + "; " + ", ".join(hits[:10]),
                       url=sitemap_url or robots_url, status=200,
                       raw={"paths": hits[:20]})]
    return [Result(NAME, CATEGORY, "negative",
                   "Neither robots.txt nor sitemap.xml lists a sensitive path",
                   evidence, url=robots_url, status=status)]
