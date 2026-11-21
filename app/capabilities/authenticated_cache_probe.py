"""Is an authenticated page storable by a shared cache?

A page that renders account data and carries no cache directive can be stored
by a proxy, a CDN or the browser, and then served to the next person who asks
for the same URL.  The check is one GET with the session the operator already
has; it reads only the response headers.

Verdicts:

* ``no-store`` or ``private`` present -> the page is not shared -> ``negative``;
* ``public``, ``s-maxage`` or a positive ``max-age`` without ``private``
  -> a shared cache may store it -> ``candidate``;
* no cache directive at all -> the cache decides for itself -> ``candidate``;
* a future ``Expires`` with no ``Cache-Control`` -> ``candidate``;
* ``max-age=0`` with revalidation -> ``negative``;
* a denial or a redirect to login -> ``blocked`` (the session is not valid for
  this route, so nothing can be judged).

GET only, one request, no body stored.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, denied, text

NAME = "authenticated_cache_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_ACCOUNT_HINT = re.compile(
    r"(account|profile|dashboard|settings|orders|billing|invoices|admin|me\b)",
    re.I)
_MAX_AGE = re.compile(r"max-age\s*=\s*(\d+)")


def _route(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("authenticated_cache")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path and "{" not in path:
            return path
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and _ACCOUNT_HINT.search(path):
            return path
    return ""


def run(ctx: Context) -> list[Result]:
    path = _route(ctx)
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No authenticated page available for the cache test",
            "profile.routes.authenticated_cache or a discovered GET route whose "
            "path names an account/profile/dashboard is required")]
    url = ctx.url(path)
    response = ctx.get(url, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page could not be reached",
            f"{path}: {response.get('error') or 'no response'}", url=url)]
    headers = {str(k).lower(): str(v) for k, v in
               (response.get("headers") or {}).items()}
    location = headers.get("location", "")
    if denied(response) or (300 <= status < 400 and "login" in location.lower()):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The session does not reach this page",
            f"{path}: status={status}, location={location[:80]!r}; a denial "
            f"cannot say anything about caching", url=url, status=status)]
    if not (200 <= status < 300):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The page answered with a status that is not a rendered document",
            f"{path}: status={status}, bytes={len(text(response))}",
            url=url, status=status)]

    cache_control = headers.get("cache-control", "").strip()
    pragma = headers.get("pragma", "")
    expires = headers.get("expires", "")
    age = headers.get("age", "")
    evidence = (f"{path}: status={status}; cache-control={cache_control or '-'}; "
                f"pragma={pragma or '-'}; expires={expires or '-'}; "
                f"age={age or '-'}; bytes={len(text(response))}")
    low = cache_control.lower()
    if "no-store" in low or "private" in low:
        return [Result(
            NAME, CATEGORY, "negative",
            "The page is marked private or unstorable",
            evidence, url=url, status=status)]
    match = _MAX_AGE.search(low)
    if match and int(match.group(1)) == 0 and "public" not in low \
            and "s-maxage" not in low:
        return [Result(
            NAME, CATEGORY, "negative",
            "The page must be revalidated before reuse",
            evidence, url=url, status=status)]
    if "public" in low or "s-maxage" in low:
        return [Result(
            NAME, CATEGORY, "candidate",
            "An authenticated page is marked shareable",
            evidence + "; a shared cache may store this response and serve it "
            "to another user", url=url, status=status,
            raw={"route": path, "cache_control": cache_control})]
    if match and int(match.group(1)) > 0:
        return [Result(
            NAME, CATEGORY, "candidate",
            "An authenticated page carries a positive lifetime without private",
            evidence + "; without 'private' a shared cache may store it",
            url=url, status=status,
            raw={"route": path, "cache_control": cache_control})]
    if not cache_control and expires:
        return [Result(
            NAME, CATEGORY, "candidate",
            "An authenticated page has an expiry and no cache directive",
            evidence + "; the cache decides for itself whether to store it",
            url=url, status=status,
            raw={"route": path, "cache_control": cache_control})]
    if not cache_control:
        return [Result(
            NAME, CATEGORY, "candidate",
            "An authenticated page has no cache directive at all",
            evidence + "; a heuristic cache may store it", url=url,
            status=status, raw={"route": path, "cache_control": ""})]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The cache directive does not settle whether a shared cache stores it",
        evidence, url=url, status=status)]
