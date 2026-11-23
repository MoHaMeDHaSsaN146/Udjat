"""Does a static prefix escape its directory through an nginx/Apache alias?

An ``alias``/``ScriptAlias`` whose location has no trailing slash is matched as
a string prefix: ``location /static`` + ``alias /srv/app/static/`` turns
``/static../robots.txt`` into ``/srv/app/static/../robots.txt``, one directory
above the intended root.  Requesting ``/static/../robots.txt`` proves nothing
(the client or the server normalises it); the off-by-slash shape keeps ``..``
inside a single segment, so it survives URI normalisation and only becomes a
traversal after the prefix is stripped.

The detector never guesses a sensitive file.  It discovers a static prefix from
a real asset the site already serves (``/static/app.css`` -> ``/static``), then
tries to reach a public file that lives outside that root (``/robots.txt``,
``/favicon.ico``, ``/sitemap.xml``).  A ``confirmed`` needs all of:

* the direct file is served (2xx, non-HTML, non-empty);
* the same file is *not* served under the static prefix (so it really is
  outside the root);
* a traversal variant returns the direct file's bytes;
* a random file under the same traversal shape does not, so a catch-all that
  answers every path cannot be mistaken for a traversal.

A 2xx with different bytes is a ``candidate``, not a confirmation.  When no
public file can be compared the verdict is ``inconclusive``, never ``negative``:
an untested prefix is not a clean one.

GET only, at most four prefixes and 24 requests; bodies are compared and
hashed, never stored.  ``bypass_probes`` runs eight modules against one
shared 160-request context, so an earlier module can exhaust the budget and
leave this one ``blocked`` with "request budget exhausted" — that is a
missing verdict, not a clean prefix.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse
import uuid

from app.capabilities.base import Context, Result, text

NAME = "static_alias_traversal_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

MAX_PREFIXES = 4
MAX_PROBES = 24
MAX_BODY = 400_000

_EXTENSIONS = frozenset({
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".txt",
    ".xml", ".json",
})
_OUTSIDE_FILES = ("/robots.txt", "/favicon.ico", "/sitemap.xml")


def _digest(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()[:12]


def _body(resp: dict | None) -> bytes:
    raw = (resp or {}).get("body") or b""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    return raw[:MAX_BODY]


def _prefixes(ctx: Context) -> list[str]:
    """Static prefixes the site itself demonstrates with a real asset."""
    out: list[str] = []
    explicit = (ctx.profile.get("routes") or {}).get("static_alias")
    values = explicit if isinstance(explicit, (list, tuple)) else [explicit]
    for value in values:
        path = value if isinstance(value, str) else str(
            (value or {}).get("path") or "")
        if path and "{" not in path:
            out.append("/" + path.strip("/").split("/", 1)[0])
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if not path or "{" in path:
            continue
        name = path.rsplit("/", 1)[-1]
        if "." not in name or "." + name.rsplit(".", 1)[-1].lower() not in _EXTENSIONS:
            continue
        parent = path.rsplit("/", 1)[0] or "/"
        if parent != "/":
            out.append(parent)
        first = "/" + path.strip("/").split("/", 1)[0]
        if first != "/":
            out.append(first)
    unique: list[str] = []
    for prefix in out:
        prefix = prefix.rstrip("/") or "/"
        if prefix != "/" and prefix not in unique:
            unique.append(prefix)
    return unique[:MAX_PREFIXES]


def _outside_file(fetch, ctx: Context) -> tuple[str, bytes, str] | None:
    for path in _OUTSIDE_FILES:
        response = fetch(ctx.url(path))
        status = int(response.get("status") or 0)
        body = _body(response)
        ctype = str((response.get("headers") or {}).get("content-type") or "")
        if not (200 <= status < 300) or len(body) < 8:
            continue
        if "html" in ctype.lower():
            continue
        return path, body, ctype
    return None


def _compare(left: bytes, right: bytes) -> bool:
    if not left or not right:
        return False
    if left.strip() == right.strip():
        return True
    return _digest(left) == _digest(right)


def _variant_paths(prefix: str, file_path: str) -> list[tuple[str, str]]:
    return [
        ("off-by-slash", f"{prefix}..{file_path}"),
        ("encoded-slash", f"{prefix}..%2f{file_path.lstrip('/')}"),
        ("encoded-dot", f"{prefix}%2e%2e{file_path}"),
    ]


def run(ctx: Context) -> list[Result]:
    # One hard request budget for the whole run, including the reference
    # files, the in-root check, the random control and every variant.
    remaining = [MAX_PROBES]

    def fetch(url: str) -> dict:
        if remaining[0] <= 0:
            return {}
        remaining[0] -= 1
        return ctx.get(url, headers=ctx.headers)

    prefixes = _prefixes(ctx)
    if not prefixes:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No static prefix is demonstrated by the inventory",
            "profile.routes.static_alias or a discovered GET asset such as "
            "/static/app.css is required; the probe never invents a directory")]
    outside = _outside_file(fetch, ctx)
    if outside is None:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "No public file outside the static root is available to compare",
            "tried /robots.txt, /favicon.ico and /sitemap.xml; without a "
            "reference file a traversal cannot be told apart from a catch-all",
            url=ctx.url("/robots.txt"))]

    file_path, expected, ctype = outside
    evidence: list[str] = []
    candidates: list[Result] = []
    indeterminate = False
    for prefix in prefixes:
        inside = fetch(ctx.url(prefix + file_path))
        inside_status = int(inside.get("status") or 0)
        inside_same = (200 <= inside_status < 300
                       and _compare(_body(inside), expected))
        if inside_same:
            indeterminate = True
            evidence.append(
                f"{prefix}: the reference file is also served from the static "
                f"root ({inside_status}); no escape can be isolated")
            continue

        control_name = f"udjat-{uuid.uuid4().hex[:10]}.txt"
        control = fetch(ctx.url(f"{prefix}../{control_name}"))
        control_body = _body(control)
        catch_all = (200 <= int(control.get("status") or 0) < 300
                     and _compare(control_body, expected))
        if catch_all:
            indeterminate = True
            evidence.append(
                f"{prefix}: the random control returns the reference file; "
                "the route is a catch-all")
            continue

        tried = 0
        for label, variant in _variant_paths(prefix, file_path):
            if tried >= 3:
                break
            tried += 1
            response = fetch(ctx.url(variant))
            status = int(response.get("status") or 0)
            body = _body(response)
            same = 200 <= status < 300 and _compare(body, expected)
            evidence.append(
                f"{prefix} {label}: status={status}, bytes={len(body)}, "
                f"digest={_digest(body)}, match={str(same).lower()}")
            if same:
                return [Result(
                    NAME, CATEGORY, "confirmed",
                    "A static prefix escapes its directory through an alias",
                    f"{variant} returned the same {len(expected)} bytes "
                    f"(sha256:{_digest(expected)}) as {file_path} directly, "
                    f"while {prefix}{file_path} is not served "
                    f"(status={inside_status}) and the random control "
                    f"{control_name} does not; the alias prefix has no "
                    "trailing slash, so ../ is resolved after it is stripped",
                    url=ctx.url(variant), status=status,
                    raw={"prefix": prefix, "file": file_path,
                         "variant": label, "direct_status": 200,
                         "direct_digest": _digest(expected),
                         "variant_digest": _digest(body),
                         "inside_status": inside_status,
                         "control_status": int(control.get("status") or 0),
                         "content_type": ctype})]
            if 200 <= status < 300 and body and _compare(body, control_body):
                # The random control and the traversal-shaped path return the
                # same page: the route is a generic catch-all, so a 200 here
                # says nothing about an alias.  Comparing against the
                # reference file alone missed this shape (candidate noise).
                indeterminate = True
                evidence.append(
                    f"{prefix} {label}: same page as the random control "
                    f"(status={status}, bytes={len(body)}); a catch-all")
                continue
            if 200 <= status < 300 and body:
                candidates.append(Result(
                    NAME, CATEGORY, "candidate",
                    "A static prefix answers a traversal-shaped path",
                    f"{variant}: status={status}, {len(body)} bytes "
                    f"(sha256:{_digest(body)}) differ from {file_path} "
                    f"(sha256:{_digest(expected)}); it may be a different "
                    "file or a soft-404, so it is not a confirmation",
                    url=ctx.url(variant), status=status,
                    raw={"prefix": prefix, "file": file_path,
                         "variant": label,
                         "digest": _digest(body),
                         "inside_status": inside_status}))

    if candidates:
        return candidates[:2]
    if indeterminate:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "A catch-all or an in-root reference file hides the alias",
            f"reference={file_path}; " + "; ".join(evidence[-6:]),
            url=ctx.url(file_path), status=200,
            raw={"prefixes": prefixes, "file": file_path,
                 "checks": evidence[-8:]})]
    return [Result(
        NAME, CATEGORY, "negative",
        "No static prefix escaped to the reference file",
        f"reference={file_path} ({len(expected)} bytes, "
        f"sha256:{_digest(expected)}); " + "; ".join(evidence[-6:]),
        url=ctx.url(file_path), status=200,
        raw={"prefixes": prefixes, "file": file_path,
             "checks": evidence[-8:]})]


__all__ = ["run", "NAME", "CATEGORY", "MODE", "ANONYMOUS"]
