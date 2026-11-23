"""Does a served script build a request path from a location value?

Client-side path traversal (CSPT, also called on-site request forgery) is not a
server-side file read.  The front end takes a value it does not control -- a
fragment, a query parameter, a path segment -- glues it onto an API prefix and
hands the result to ``fetch``/``XMLHttpRequest``/``axios``.  The browser
resolves ``../`` before the request leaves, so ``/api/notes/<value>`` can become
``/api/<other-endpoint>``: a same-origin request that carries the victim's
cookies and any token the page would normally add.

This module is a static reader, not a browser.  It fetches the page, follows up
to six same-origin scripts (plus inline blocks), and looks for the three parts
that must coexist:

* a **source** -- ``location.hash``/``search``/``pathname``, ``document.URL``
  or ``window.name``;
* a **sink** -- ``fetch``, ``XMLHttpRequest.open``, ``axios`` or ``$.ajax``;
* a **path prefix** joined to the value by ``+`` or a template literal, in the
  same bounded window as the sink.

A sanitizer in that window (``parseInt``/``Number``, ``encodeURIComponent``, a
numeric allow-list) makes the pattern a non-candidate: encoding stops the
browser from collapsing the dots, and a numeric cast cannot carry them.  The
verdict is deliberately ``candidate``: static analysis can show that the code
*can* build a traversed URL, never that this deployment is exploitable.  The
operator gets the script, line, sink, source and prefix to confirm in a browser
with a harmless canary.

GET only; one page + at most six scripts; no request is ever built from the
source value, and no script text is stored.  ``bypass_probes`` runs eight
modules against one shared 160-request context, so a ``blocked`` verdict with
"request budget exhausted" means the module never got to look — it is not a
clean result.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "client_side_path_traversal_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

MAX_SCRIPTS = 6
MAX_SCRIPT_BYTES = 220_000
MAX_INLINE_CHARS = 60_000
MAX_RESULTS = 3

_SCRIPT_SRC = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
_INLINE = re.compile(
    r"<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", re.I | re.S)

_SOURCE = re.compile(
    r"\b(?:window\.|document\.)?location\s*\.\s*(hash|search|pathname)\b"
    r"|\bdocument\.URL\b|\bwindow\.name\b", re.I)
_SINK = re.compile(
    r"\b(fetch|axios(?:\.[a-z]+)?|\$\.(?:get|ajax|post))\s*\("
    # XHR's open() takes an HTTP method as its first argument; window.open()
    # takes a URL and is not a network sink.
    r"|\.\s*open\s*\(\s*['\"](?:GET|POST|PUT|DELETE|PATCH|HEAD)['\"]",
    re.I)
_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{1,260})", re.S)
_FUNCTION = re.compile(
    r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{([^{}]{0,1200})\}", re.S)
_ARROW = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*([^;\n]{1,260})", re.S)

_PREFIX_TEMPLATE = re.compile(r"`[^`]{0,200}?/[^`$]{0,120}?\$\{")
_PREFIX_CONCAT = re.compile(r"""['"](/[^'"]{0,120})['"]\s*\+""")
_SANITIZER = re.compile(
    r"\b(?:parseInt|parseFloat|Number)\s*\(|encodeURIComponent|encodeURI"
    r"|/\^?\\d\+\$?/|\^?\[\s*0-9\s*\]\+", re.I)
_WINDOW = 340


def _page(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("cspt")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path:
            return path
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and path.count("/") <= 2:
            return path
    return "/"


def _origin(url: str) -> tuple[str, str]:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme, parts.netloc


def _scripts(body: str, page_url: str) -> list[tuple[str, str]]:
    """(label, url-or-inline-text) for same-origin external and inline blocks."""
    out: list[tuple[str, str]] = []
    for raw in _SCRIPT_SRC.findall(body):
        src = raw.strip()
        if src.lower().startswith(("data:", "blob:", "javascript:")):
            continue
        absolute = urllib.parse.urljoin(page_url, src)
        if _origin(absolute) == _origin(page_url):
            out.append((absolute, absolute))
        if len(out) >= MAX_SCRIPTS:
            break
    if len(out) < MAX_SCRIPTS:
        for index, inline in enumerate(_INLINE.findall(body), 1):
            snippet = inline[:MAX_INLINE_CHARS]
            if snippet.strip():
                out.append((f"inline#{index}", snippet))
            if len(out) >= MAX_SCRIPTS:
                break
    return out


def _source_kind(expr: str) -> str:
    match = _SOURCE.search(expr or "")
    if not match:
        return ""
    if match.group(1):
        return match.group(1).lower()
    return "url"


def _tainted_names(body: str) -> set[str]:
    """Variable names that can carry a location value, one hop deep."""
    functions: set[str] = set()
    for name, chunk in _FUNCTION.findall(body):
        if _SOURCE.search(chunk):
            functions.add(name)
    for name, chunk in _ARROW.findall(body):
        if _SOURCE.search(chunk) or any(
                re.search(rf"\b{re.escape(fn)}\s*\(", chunk)
                for fn in functions):
            functions.add(name)

    names: set[str] = set()
    for name, expr in _ASSIGN.findall(body):
        if _SOURCE.search(expr):
            names.add(name)
        elif any(re.search(rf"\b{re.escape(fn)}\s*\(", expr)
                 for fn in functions):
            names.add(name)
    # One propagation hop: `const b = a` where a is tainted.
    for name, expr in _ASSIGN.findall(body):
        if name in names:
            continue
        for other in names:
            if re.search(rf"\b{re.escape(other)}\b", expr):
                names.add(name)
                break
    return names


def _is_safe(window: str) -> bool:
    # ``new URLSearchParams(location.search)`` is how the value is READ; it is
    # not a guard on the sink.  Only an actual cast/encoding/allow-list in the
    # same window removes the claim.
    return bool(_SANITIZER.search(window))


def _prefix(window: str) -> str:
    match = _PREFIX_TEMPLATE.search(window)
    if match:
        return match.group(0)[:120]
    match = _PREFIX_CONCAT.search(window)
    if match:
        return match.group(1)[:120]
    return ""


def _sink_label(raw: str) -> str:
    low = raw.lower()
    if "open" in low and "fetch" not in low:
        return "XMLHttpRequest.open"
    return low.strip("( ")


def _scan(label: str, body: str, tainted: set[str]) -> Result | None:
    for match in _SINK.finditer(body):
        start = max(0, match.start() - 240)
        window = body[start:match.start() + _WINDOW]
        if not _prefix(window):
            continue
        if _is_safe(window):
            continue
        direct = _source_kind(window)
        named = next((name for name in tainted
                      if re.search(rf"\b{re.escape(name)}\b", window)), "")
        if not direct and not named:
            continue
        return Result(
            NAME, CATEGORY, "candidate",
            "A script can build a request path from a location value",
            f"{label}: {match.group(0).strip('(')[:40]} at line "
            f"{body.count(chr(10), 0, match.start()) + 1} joins a path prefix "
            f"with {('location.' + direct) if direct else named}; the browser "
            "resolves ../ before sending, so the request can leave as a "
            "different same-origin path. Static analysis only: confirm in a "
            "browser with a harmless ../ canary; no traversal was sent.",
            url=label.split("#", 1)[0] if not label.startswith("inline") else "",
            raw={"script": label, "sink": _sink_label(match.group(0)),
                 "source": direct or "assigned location value",
                 "variable": named,
                 "line": body.count(chr(10), 0, match.start()) + 1,
                 "prefix": _prefix(window)[:120],
                 "scan_bytes": len(body)})
    return None


def run(ctx: Context) -> list[Result]:
    path = _page(ctx)
    page_url = ctx.url(path)
    page = ctx.get(page_url, headers=ctx.headers)
    status = int(page.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be fetched",
            f"{path}: {page.get('error') or 'no response'}", url=page_url)]
    if not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page answered without a document to inspect",
            f"{path}: status={status}", url=page_url, status=status)]

    scripts = _scripts(text(page), page_url)
    if not scripts:
        return [Result(
            NAME, CATEGORY, "negative",
            "The page ships no same-origin script to inspect",
            f"{path}: status={status}, scripts=0", url=page_url,
            status=status)]

    found: list[Result] = []
    checked: list[str] = []
    for label, source in scripts:
        if label.startswith("inline"):
            body = source
        else:
            asset = ctx.get(source, headers=ctx.headers)
            asset_status = int(asset.get("status") or 0)
            checked.append(f"{label.rsplit('/', 1)[-1][:32]}={asset_status}")
            if not 200 <= asset_status < 300:
                continue
            raw = asset.get("body") or b""
            body = raw[:MAX_SCRIPT_BYTES].decode("utf-8", "replace")
        result = _scan(label, body, _tainted_names(body))
        if result is not None:
            found.append(result)
            if len(found) >= MAX_RESULTS:
                break

    if found:
        return found
    return [Result(
        NAME, CATEGORY, "negative",
        "No served script joins a location value to a network sink",
        f"{path}: scripts_checked={len(checked)}; "
        + ("; ".join(checked) if checked else "inline only")
        + "; the pattern needs a location source, a request sink and a path "
          "prefix in one window, with no numeric/encoding guard",
        url=page_url, status=status,
        raw={"scripts_checked": len(checked), "checked": checked})]


__all__ = ["run", "NAME", "CATEGORY", "MODE", "ANONYMOUS"]
