"""Does a file parameter climb out of its directory and read a public file?

Traversal is usually "proved" by asking for ``../../../../etc/passwd`` and
looking for ``root:``.  That reads a system file the operator may not be
allowed to touch, and a 200 with a long body proves nothing on its own.

This probe uses a file the site already serves as the oracle: it reads
``/robots.txt`` directly, then asks the same parameter for the same file
through one to six parent segments (plain, URL-encoded, double-encoded).  A
traversal that returns *the same bytes* is a read — the control is a random
name at the same depth, which must not return them, so a catch-all page cannot
be mistaken for a read.

Nothing sensitive is requested: the target is a public file, and the body is
hashed and compared, never stored.

GET only; at most fourteen requests.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse
import uuid

from app.capabilities.base import Context, Result, text

NAME = "traversal_read_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

_PARAM_HINTS = ("file", "page", "path", "template", "doc", "view", "include",
                "load", "read", "src", "lang", "module", "download")
_PUBLIC = ("/robots.txt", "/sitemap.xml", "/favicon.ico")


def _param(ctx: Context) -> str:
    raw = ctx.setting("file_params") or []
    if isinstance(raw, str):
        raw = [raw]
    names = [str(p) for p in raw if str(p)]
    if names:
        return names[0]
    for row in ctx.routes:
        query = str(row.get("query") or "")
        for name in _PARAM_HINTS:
            if re.search(rf"(^|&){name}=", query, re.I):
                return name
    return ""


def _digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()[:16]


def run(ctx: Context) -> list[Result]:
    param = _param(ctx)
    if not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No file parameter is known",
            "settings.file_params or a discovered query parameter whose name "
            "looks like a file reference is required")]

    base = ctx.base_url.split("?")[0].rstrip("/")
    # The oracle is a file at the site root; ``base`` may be the route itself.
    parts = urllib.parse.urlsplit(base)
    origin = f"{parts.scheme}://{parts.netloc}"
    public = ""
    direct = b""
    for candidate in _PUBLIC:
        response = ctx.get(origin + candidate)
        body = response.get("body") or b""
        if int(response.get("status") or 0) == 200 and len(body) > 8:
            public, direct = candidate, body
            break
    if not public:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No public file is served to use as the oracle",
            f"{base}: robots.txt, sitemap.xml and favicon.ico all failed; "
            "traversal needs a file whose bytes can be compared", url=base)]

    want = _digest(direct)
    name = public.lstrip("/")
    random_name = f"udjat-{uuid.uuid4().hex[:8]}.txt"
    control = ctx.get(f"{base}/?{param}=" + "../../../../" + random_name)
    control_hit = _digest(control.get("body") or b"") == want

    seen: list[str] = []
    for depth in range(1, 7):
        for label, value in (
            ("plain", "../" * depth + name),
            ("encoded", "%2e%2e%2f" * depth + name),
            ("double", "%252e%252e%252f" * depth + name),
        ):
            response = ctx.get(f"{base}/?{param}={value}")
            body = response.get("body") or b""
            status = int(response.get("status") or 0)
            hit = _digest(body) == want
            seen.append(f"{label}{depth}={status}/{'same' if hit else 'diff'}")
            if hit and not control_hit:
                return [Result(
                    NAME, CATEGORY, "confirmed",
                    "The file parameter climbs out and reads a public file",
                    f"{base}: direct {public} sha={want}; " + ", ".join(seen)
                    + f"; the control {random_name} did not return those bytes",
                    url=base, status=status,
                    raw={"param": param, "depth": depth, "variant": label})]
            if hit and control_hit:
                return [Result(
                    NAME, CATEGORY, "inconclusive",
                    "Every name returns the same bytes, traversal included",
                    f"{base}: direct {public} sha={want}; the random control "
                    "also returned them, so the parameter is ignored", url=base)]
    return [Result(
        NAME, CATEGORY, "negative",
        "No traversal spelling returned the public file",
        f"{base}: direct {public} sha={want}; " + ", ".join(seen), url=base)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
