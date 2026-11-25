"""Does a URL parameter rewrite the response headers of a static asset?

Storage endpoints and image/CDN proxies accept query parameters that set the
headers of the response they return — ``response-content-type``,
``response-content-disposition`` and ``response-cache-control`` on S3-style
signed URLs, and the origin's own ``Cache-Control``/``X-*`` headers forwarded
by an image transform.  When such a parameter is reachable by an anonymous
caller, an ``image/png`` that a page embeds can be served as ``text/html``, or
its ``Content-Security-Policy`` can be dropped from the cached copy — the
browser then treats content the application considered inert as a document.

The probe only asks whether the parameter is honoured.  It sends the asset
three times, each with a different override name, and compares the response's
own headers with the baseline it read first:

* a ``content-type`` that became the requested one -> ``confirmed``;
* a ``content-disposition`` that the baseline did not carry -> ``confirmed``;
* a ``cache-control`` that echoes a field-name exclusion -> ``candidate``
  (the primitive is present; whether a browser cache then drops a security
  header is not something one response can prove);
* nothing changed -> ``negative``.

Read-only: GET only, four requests, no payload is stored and no asset is
modified.  A document that is already ``text/html`` proves nothing, so it is
reported as ``negative`` — the baseline has to be a non-HTML asset.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result

NAME = "response_header_override_probe"
CATEGORY = "CONFIG"
MODE = "probe"
ANONYMOUS = True

_HINTS = (r"\.(png|jpe?g|gif|webp|svg|pdf|txt|css|js|zip)$", r"assets?/",
          r"static/", r"media/", r"download", r"upload", r"files?/")

_ATTEMPTS = (
    ("content-type", "response-content-type", "text/html"),
    ("content-disposition", "response-content-disposition",
     "attachment; filename=udjat.txt"),
    ("cache-control", "response-cache-control",
     'no-cache="Content-Security-Policy"'),
)


def _route(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("header_override")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        return path if path and "{" not in path else ""
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and any(
                re.search(hint, path, re.I) for hint in _HINTS):
            return path
    return ""


def _with(url: str, name: str, value: str) -> str:
    separator = "&" if "?" in url else "?"
    return f"{url}{separator}{name}={value.replace(' ', '%20')}"


def _header(resp: dict, name: str) -> str:
    return str((resp.get("headers") or {}).get(name) or "")


def run(ctx: Context) -> list[Result]:
    route = _route(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No static asset route is available to test a header override",
            "profile.routes.header_override or a discovered asset route "
            "(/assets/app.js, /download/..., /files/...) is required")]
    url = ctx.url(route)
    baseline = ctx.get(url)
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The asset could not be fetched",
            f"GET {route}: {baseline.get('error') or 'no response'}", url=url)]
    base_type = _header(baseline, "content-type").lower()
    base_disposition = _header(baseline, "content-disposition").lower()
    base_cache = _header(baseline, "cache-control").lower()
    if "text/html" in base_type:
        return [Result(
            NAME, CATEGORY, "negative",
            "The asset is already an HTML document",
            f"GET {route}: content-type={base_type}; an override cannot be "
            "told apart from the page's own type", url=url, status=status)]

    seen: list[str] = []
    candidate = ""
    for label, parameter, value in _ATTEMPTS:
        response = ctx.get(_with(url, parameter, value))
        attempt_status = int(response.get("status") or 0)
        ctype = _header(response, "content-type").lower()
        disposition = _header(response, "content-disposition").lower()
        cache = _header(response, "cache-control").lower()
        changed = []
        if ctype and ctype != base_type:
            changed.append(f"content-type={ctype}")
        if disposition and disposition != base_disposition:
            changed.append("content-disposition")
        if cache and cache != base_cache:
            changed.append(f"cache-control={cache[:40]}")
        seen.append(f"{label}={attempt_status}"
                    f"{'[' + ','.join(changed) + ']' if changed else ''}")
        if not changed:
            continue
        if label == "content-type" and "text/html" in ctype:
            return [Result(
                NAME, CATEGORY, "confirmed",
                "A URL parameter rewrites the asset's content type",
                f"GET {route}: baseline content-type={base_type}; "
                f"{parameter}={value} answered {attempt_status} with "
                f"content-type={ctype}; the same bytes are now a document, "
                "so an embedded image becomes script in the page's origin",
                url=_with(url, parameter, value), status=attempt_status,
                raw={"parameter": parameter, "baseline": base_type,
                     "content_type": ctype})]
        if label == "content-disposition" and not base_disposition:
            return [Result(
                NAME, CATEGORY, "confirmed",
                "A URL parameter sets the asset's content disposition",
                f"GET {route}: baseline had no content-disposition; "
                f"{parameter}={value} answered {attempt_status} with "
                f"{disposition[:60]!r}; a caller who can name the disposition "
                "also controls how the browser handles the response",
                url=_with(url, parameter, value), status=attempt_status,
                raw={"parameter": parameter, "disposition": disposition})]
        if label == "cache-control" and "no-cache" in cache:
            candidate = (f"GET {route}: baseline cache-control={base_cache or 'none'}; "
                         f"{parameter} is echoed as {cache[:60]!r}; a field-name "
                         "argument lets a cache reuse the body without the named "
                         "header, which one response cannot prove")
    if candidate:
        return [Result(NAME, CATEGORY, "candidate",
                       "A URL parameter controls the response cache directives",
                       candidate + "; " + "; ".join(seen), url=url,
                       status=status, raw={"attempts": seen})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The asset ignored every response-header parameter",
        f"GET {route}: baseline content-type={base_type}; "
        + "; ".join(seen) + "; the response headers are the server's own",
        url=url, status=status, raw={"attempts": seen})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
