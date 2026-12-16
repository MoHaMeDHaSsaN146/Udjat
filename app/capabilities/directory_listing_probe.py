"""A directory whose contents are listed instead of denied.

The listing itself is the signal: an autoindex page names the files, so an
attacker reads the inventory without guessing.  The signature is product
specific — Apache prints ``Index of /``, nginx ``Directory listing for``, IIS
``[To Parent Directory]``, and most others ``Parent Directory</a>`` — and a
200 that carries none of them is not a listing.

GET only, at most three requests.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "directory_listing_probe"
CATEGORY = "CONFIG"
MODE = "probe"

SIGNATURES = (
    re.compile(r"<title>\s*index of\s*/", re.I),
    re.compile(r"<title>\s*directory listing for", re.I),
    re.compile(r"\[to parent directory\]", re.I),
    re.compile(r"parent directory\s*</a>", re.I),
    re.compile(r"directory listing for\s*/", re.I),
)

_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,6}$")


def _directory(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("directory_listing")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path:
            return path if path.endswith("/") else path + "/"
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if not path.startswith("/") or "{" in path:
            continue
        parent = path.rsplit("/", 1)[0]
        if parent and not _EXTENSION.search(parent.rsplit("/", 1)[-1] or ""):
            return parent + "/"
    return ""


def run(ctx: Context) -> list[Result]:
    directory = _directory(ctx)
    if not directory:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No directory path is available for the listing test",
            "profile.routes.directory_listing, or at least one discovered GET "
            "route whose parent directory can be derived, is required")]
    url = ctx.url(directory)
    response = ctx.get(url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The directory could not be reached",
            f"{directory}: {response.get('error') or 'no response'}", url=url)]
    body = text(response)
    match = next((pattern.pattern for pattern in SIGNATURES
                  if pattern.search(body)), "")
    links = len(re.findall(r"<a\s+href=", body, re.I))
    evidence = (f"{directory}: status={status}, bytes={len(body)}, "
                f"links={links}, signature={match or '-'}")
    if 200 <= status < 300 and match:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "The directory lists its contents",
            evidence + f"; {links} entries are readable, and every file name "
            f"is disclosed to an unauthenticated visitor",
            url=url, status=status,
            raw={"directory": directory, "entries": links})]
    if 200 <= status < 300 and links >= 3 and not _EXTENSION.search(
            directory.rstrip("/").rsplit("/", 1)[-1]):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "A page with several links answered, but no listing signature",
            evidence + "; this may be a normal index page, not a file listing",
            url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "The directory does not list its contents",
        evidence + "; no autoindex signature in the response",
        url=url, status=status)]
