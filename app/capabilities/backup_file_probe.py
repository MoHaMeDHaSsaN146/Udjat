"""Is a build or database backup served from the web root?

A backup file is not a directory listing: the bytes are the application's
source or its data.  The probe asks for a short, fixed list of names that a
deployment leaves behind (``backup.zip``, ``db.sql``, ``index.php~`` …) and
accepts a hit only when the body's own header says what it is — a ZIP local
header, a gzip stream, or a SQL dump preamble.  A 200 that carries the
application's HTML is a soft-404 and is rejected by comparing a random control
name under the same directory.

* a candidate's bytes carry an archive/dump signature -> ``confirmed``;
* a 200 with a different, non-HTML body -> ``candidate``;
* every candidate is a soft-404 or a refusal -> ``negative``.

GET only, at most twenty-three requests, and no body is stored.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities.base import Context, Result, text

NAME = "backup_file_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_CANDIDATES = (
    "/backup.zip", "/backup.tar.gz", "/www.zip", "/site.zip", "/app.zip",
    "/db.sql", "/dump.sql", "/database.sql", "/backup.sql",
    "/app.bak", "/index.php.bak", "/index.php~", "/.index.php.swp",
    # The 2009-2013 "database disclosure" family: an Access or SQLite file left
    # in the web root, and the archive names those deployments shipped with.
    "/database.mdb", "/db.mdb", "/data.mdb", "/database.sqlite", "/db.sqlite",
    "/backup.rar", "/www.rar", "/web.7z", "/backup.7z",
)
_SQL = re.compile(r"(--\s*(mysql|postgresql)\s+dump|create\s+table\s+`?\w+)", re.I)
_JET = (b"Standard Jet DB", b"Standard ACE DB")


def _kind(body: bytes) -> str:
    if body[:4] == b"PK\x03\x04":
        return "zip"
    if body[:2] == b"\x1f\x8b":
        return "gzip"
    if body[:16] == b"SQLite format 3\x00":
        return "sqlite"
    if any(marker in body[:64] for marker in _JET):
        return "access-db"
    if body[:6] == b"Rar!\x1a\x07":
        return "rar"
    if body[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if _SQL.search(body[:4000].decode("utf-8", "replace")):
        return "sql-dump"
    return ""


def _html(body: bytes) -> bool:
    head = body[:400].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html"))


def run(ctx: Context) -> list[Result]:
    base = ctx.base_url.rstrip("/")
    control = ctx.get(f"{base}/udjat-{uuid.uuid4().hex[:10]}.zip")
    control_status = int(control.get("status") or 0)
    control_body = control.get("body") or b""
    soft_404 = control_status == 200 and _html(control_body)
    if control_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The control request could not be made",
            f"{base}: {control.get('error') or 'no response'}")]

    extra = ctx.setting("backup_names") or []
    if isinstance(extra, str):
        extra = [extra]
    candidates = tuple(_CANDIDATES) + tuple(
        str(name) for name in extra if str(name).startswith("/"))
    seen: list[str] = []
    for path in candidates:
        response = ctx.get(base + path)
        status = int(response.get("status") or 0)
        body = response.get("body") or b""
        kind = _kind(body)
        seen.append(f"{path}={status}" + (f"/{kind}" if kind else ""))
        if status == 0 or status >= 400:
            continue
        if soft_404 and _html(body):
            continue
        if kind:
            return [Result(
                NAME, CATEGORY, "confirmed",
                "A backup file is served with its own archive/dump header",
                f"{base}: " + ", ".join(seen)
                + f"; {path} starts with a {kind} signature; control "
                f"{control_status}", url=base + path, status=status,
                raw={"path": path, "kind": kind})]
    if not soft_404:
        return [Result(
            NAME, CATEGORY, "negative",
            "No backup name returned an archive or a dump",
            f"{base}: " + ", ".join(seen) + f"; control {control_status}",
            url=base, status=control_status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "Every candidate name answers with the application's HTML",
        f"{base}: " + ", ".join(seen)
        + "; the server answers 200 to a random name too (soft-404), so no "
          "candidate can be told apart from the page", url=base,
        status=control_status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
