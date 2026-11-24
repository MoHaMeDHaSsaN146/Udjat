"""Does a service worker pull code from an origin the site does not control?

A service worker outlives the page it was installed from: whatever it fetches
runs later, on every navigation in its scope, with a cache it owns.  When the
worker calls ``importScripts('https://elsewhere/…')`` the other origin decides
what runs — WSTG 15/18 lists this as the persistent-XSS path.

Read-only: four GETs for the usual worker file names, then the body of whichever
answered as JavaScript.  The finding is the imported URL's origin: same-origin
imports are ``negative`` (bundlers do it constantly), a different origin is a
``candidate`` with the URL.  No worker is registered and nothing is cached.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "service_worker_import_probe"
CATEGORY = "CLIENT"
MODE = "probe"

PATHS = ("/sw.js", "/service-worker.js", "/serviceworker.js", "/sw.min.js")
_IMPORT = re.compile(r"importScripts\s*\(\s*['\"]([^'\"]+)['\"]")


def _origin(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


def run(ctx: Context) -> list[Result]:
    site = _origin(ctx.base_url)
    found = []
    for path in PATHS:
        resp = ctx.get(ctx.url(path))
        if int(resp.get("status") or 0) not in (200, 304):
            continue
        body = text(resp)
        if "addEventListener" not in body and "importScripts" not in body:
            continue
        found.append((path, body))
    if not found:
        return [Result(
            NAME, CATEGORY, "negative", "No service worker script is served",
            f"GET {', '.join(PATHS)}: none answered 200 with worker code",
            url=ctx.url("/"))]

    cross, same = [], []
    for path, body in found:
        for ref in _IMPORT.findall(body):
            absolute = urllib.parse.urljoin(ctx.url(path), ref)
            (same if _origin(absolute) == site else cross).append((path, absolute))
    evidence = (f"workers={[p for p, _ in found]}; imports_same_origin={len(same)}; "
                f"imports_cross_origin={len(cross)}")
    if cross:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A service worker imports code from another origin",
            evidence + f"; first={cross[0][1]} imported by {cross[0][0]} — that "
            "origin decides what runs on every page in the worker's scope",
            url=ctx.url(cross[0][0]), status=200,
            raw={"cross_origin": [u for _, u in cross][:10]})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The worker imports only same-origin scripts",
        evidence + "; every importScripts target shares the site's origin",
        url=ctx.url(found[0][0]), status=200, raw={"cross_origin": []})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
