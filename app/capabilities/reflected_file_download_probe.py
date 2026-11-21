"""A download whose filename is taken from the request, extension included.

A ``Content-Disposition: attachment`` response is saved, not rendered — unless
the filename is attacker-controlled.  When the value that reaches the
``filename=`` parameter comes from the request, the caller chooses the extension
too, and an ``.html`` file that the user opens runs in the origin the user
trusts.  The same shape carries an ``.svg`` or a ``.hta``.

The probe asks for one file with a marker and an ``.html`` extension, then reads
the response header:

* ``attachment`` and the marker inside ``filename=`` -> ``candidate``;
* ``attachment`` with a fixed filename -> ``negative``;
* no ``attachment`` at all -> ``negative`` (this is not a download).

GET only, one request, no body stored.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result

NAME = "reflected_file_download_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_DOWNLOAD_HINT = re.compile(r"(download|export|file|attachment|report)", re.I)
_FILENAME = re.compile(r"filename\*?\s*=\s*\"?([^\";]+)", re.I)


def _endpoint(ctx: Context) -> tuple[str, str]:
    path, param = resolve(ctx, "reflected_download")
    if path and param:
        return path, param
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        candidate = str(row.get("path") or row.get("route") or "")
        param = str(row.get("param") or "")
        if candidate and param and _DOWNLOAD_HINT.search(candidate):
            return candidate, param
    return "", ""


def run(ctx: Context) -> list[Result]:
    path, param = _endpoint(ctx)
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No download endpoint available for the filename test",
            "profile.routes.reflected_download (path + param) or a discovered "
            "GET route whose path names a download/export is required")]
    url = ctx.url(path)
    marker = "udjat-rfd-" + uuid.uuid4().hex[:8]
    payload = marker + ".html"
    response = ctx.get(with_value(url, param, payload), headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The download endpoint could not be reached",
            f"{param}: {response.get('error') or 'no response'}", url=url)]
    headers = {str(k).lower(): str(v) for k, v in
               (response.get("headers") or {}).items()}
    disposition = headers.get("content-disposition", "")
    filename = _FILENAME.search(disposition)
    chosen = filename.group(1).strip() if filename else ""
    evidence = (f"{param}: status={status}, disposition={disposition[:80]!r}, "
                f"filename={chosen[:60]!r}")
    if "attachment" not in disposition.lower():
        return [Result(
            NAME, CATEGORY, "negative",
            "The response is not a download",
            evidence, url=url, status=status)]
    if marker in chosen:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The download filename is taken from the request",
            evidence + "; the caller chooses the extension, so a saved .html "
            "opens in the origin the user trusts",
            url=with_value(url, param, payload), status=status,
            raw={"filename": chosen[:120]})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The download filename is fixed by the server",
        evidence, url=url, status=status)]
