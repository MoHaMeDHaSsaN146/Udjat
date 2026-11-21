"""A spreadsheet export that keeps a formula at the start of a cell.

CSV injection is not about the HTTP response: a cell whose text begins with
``=``, ``+``, ``-`` or ``@`` is evaluated as a formula when the file is opened in
a spreadsheet, and the formula can reach the user's shell or exfiltrate the
neighbouring cells.  The export endpoint is the detector's surface, and the
proof is that the marker comes back at a cell boundary without a guard prefix.

The probe sends one framed value that starts with ``=`` and reads the exported
document:

* the frame comes back at the start of a cell -> ``candidate`` (the file is
  armed; whether a spreadsheet is used is the operator's context);
* the frame comes back prefixed with an apostrophe, a tab or a space ->
  ``negative`` (the export guards the cell);
* the frame is absent -> ``inconclusive`` (the field is not exported, or the
  export is not CSV).

GET only, one request, no body stored.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "csv_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_EXPORT_HINT = re.compile(r"(export|csv|download|report|sheet)", re.I)


def _endpoint(ctx: Context) -> tuple[str, str]:
    path, param = resolve(ctx, "csv_export")
    if path and param:
        return path, param
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        candidate = str(row.get("path") or row.get("route") or "")
        param = str(row.get("param") or "")
        if candidate and param and _EXPORT_HINT.search(candidate):
            return candidate, param
    return "", ""


def _cells(body: str) -> list[str]:
    """Split the export into cells, keeping a guard character intact.

    A leading space, tab or apostrophe is what stops a spreadsheet from
    evaluating a cell, so the raw text is preserved and only the quotes around
    a quoted field are removed — a quoted ``"=1+1"`` is still a formula, but a
    space in front of it is a guard and must not be stripped away before the
    guard test sees it.  Only the first 2000 cells are inspected: a huge export
    does not need a full parse to answer the question.
    """
    out: list[str] = []
    for line in body.splitlines()[:500]:
        for cell in line.split(","):
            value = cell
            stripped = value.strip()
            if len(stripped) >= 2 and stripped[0] == stripped[-1] \
                    and stripped[0] in "\"'":
                value = stripped[1:-1]
            out.append(value)
            if len(out) >= 2000:
                return out
    return out


def run(ctx: Context) -> list[Result]:
    path, param = _endpoint(ctx)
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No export endpoint available for the CSV test",
            "profile.routes.csv_export (path + param) or a discovered GET route "
            "whose path names an export/download/report is required")]
    url = ctx.url(path)
    marker = "udjat-csv-" + uuid.uuid4().hex[:8]
    payload = "=" + marker
    response = ctx.get(with_value(url, param, payload), headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The export endpoint could not be reached",
            f"{param}: {response.get('error') or 'no response'}", url=url)]
    body = text(response)
    cells = _cells(body)
    if not any(marker in cell for cell in cells):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The marker does not appear in the export",
            f"{param}: status={status}, "
            f"content-type={(response.get('headers') or {}).get('content-type', '-')}, "
            f"bytes={len(body)}; the field may not be exported", url=url,
            status=status)]
    guarded = [c for c in cells if marker in c and c[:1] in ("'", "\t", " ")]
    armed = [c for c in cells if marker in c and c.startswith("=")]
    evidence = (f"{param}: status={status}, cells={len(cells)}, "
                f"armed={len(armed)}, guarded={len(guarded)}")
    if armed:
        return [Result(
            NAME, CATEGORY, "candidate",
            "An exported cell starts with a formula character",
            evidence + "; opening the file in a spreadsheet evaluates the cell",
            url=with_value(url, param, payload), status=status,
            raw={"param": param, "cell": armed[0][:120]})]
    if guarded:
        return [Result(
            NAME, CATEGORY, "negative",
            "The export guards the cell with a prefix",
            evidence + f"; sample={guarded[0][:80]!r}", url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The marker is present but not at a cell boundary",
        evidence, url=url, status=status)]
