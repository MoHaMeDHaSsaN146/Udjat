"""Does a field that ends up in a generated document interpret markup?

Many applications render user-controlled text into a PDF, a print view, an
image or an email body.  When the renderer treats that text as markup, the same
input can carry a local-file reference, an internal URL or a script — but
proving *that* half is out of bounds here (it reads files and reaches internal
services).

This probe stops at the safe half: it sends one plain marker and one marker
wrapped in ``<b>``, then reads the generated document and reports whether the
tag survived as markup.  Nothing else is sent: no ``file://``, no URL, no
external resource, no style sheet.

* raw ``<b>marker</b>`` in the document -> the renderer interprets markup
  -> ``candidate`` (the dangerous half is a manual step, never automatic);
* escaped entity -> the renderer treats the value as text -> ``negative``;
* marker present but the tag gone -> cannot tell a renderer from a sanitizer
  -> ``inconclusive``;
* marker absent (binary/compressed document, or the field never reaches it)
  -> ``inconclusive``.

GET only, two requests, no body stored.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "document_render_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_DOCUMENT_HINT = re.compile(
    r"(export|download|pdf|print|report|preview|invoice|receipt|statement)", re.I)


def _endpoint(ctx: Context) -> tuple[str, str]:
    path, param = resolve(ctx, "document_render")
    if path and param:
        return path, param
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        candidate = str(row.get("path") or row.get("route") or "")
        param = str(row.get("param") or "")
        if candidate and param and _DOCUMENT_HINT.search(candidate):
            return candidate, param
    return "", ""


def run(ctx: Context) -> list[Result]:
    path, param = _endpoint(ctx)
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No document-generating endpoint available for the render test",
            "profile.routes.document_render (path + param) or a discovered GET "
            "route whose path names an export/download/print/report is required")]
    url = ctx.url(path)
    marker = "udjat-render-" + uuid.uuid4().hex[:10]
    plain = ctx.get(with_value(url, param, marker), headers=ctx.headers)
    if int(plain.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The document endpoint could not be reached",
            f"{param}: {plain.get('error') or 'no response'}", url=url)]
    plain_body = text(plain)
    if marker not in plain_body:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The marker does not appear in the generated document",
            f"{param}: status={plain.get('status')}, "
            f"content-type={(plain.get('headers') or {}).get('content-type', '-')}, "
            f"bytes={len(plain_body)}; the field may not reach the document, or "
            f"the format hides text (compressed PDF)", url=url,
            status=int(plain.get("status") or 0))]

    markup = f"<b>{marker}</b>"
    probe = ctx.get(with_value(url, param, markup), headers=ctx.headers)
    body = text(probe)
    escaped = f"&lt;b&gt;{marker}&lt;/b&gt;"
    evidence = (f"{param}: status={probe.get('status')}, "
                f"content-type={(probe.get('headers') or {}).get('content-type', '-')}, "
                f"raw={markup in body}, escaped={escaped in body}, "
                f"marker={marker in body}")
    if markup in body:
        return [Result(
            NAME, CATEGORY, "candidate",
            "Markup supplied as data survives into the generated document",
            evidence + "; the renderer interpreted the tag instead of escaping "
            "it. Reading local files or internal URLs is deliberately not "
            "attempted here and needs a manual step.",
            url=with_value(url, param, markup),
            status=int(probe.get("status") or 0),
            raw={"param": param, "rendered": True})]
    if escaped in body:
        return [Result(
            NAME, CATEGORY, "negative",
            "The markup is escaped; the value is treated as text",
            evidence, url=url, status=int(probe.get("status") or 0))]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The tag is gone but the marker remains; a renderer and a sanitizer "
        "look the same from here",
        evidence, url=url, status=int(probe.get("status") or 0))]
