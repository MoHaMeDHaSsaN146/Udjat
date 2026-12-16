"""Does a value reach a server-built XML document without escaping?

Applications build XML themselves: a record in an XML store, a request to a
backend service, an invoice envelope.  When a value is interpolated without
escaping, two things become observable without writing anything:

* a ``<`` makes the element malformed and the parser answers with its own error
  (``SAXParseException``, "not well-formed", ``XMLSyntaxError``);
* a well-formed fragment the caller wrote appears as *markup* in the document
  the server returns.

This is tag injection, not XXE: no entity is declared, no DTD is sent, and no
external resource is referenced.  GET only, three requests (one baseline, two
payloads), no body stored.  ``confirmed`` needs a parser error or the injected
element; a page that escapes ``<`` into ``&lt;`` is ``negative``.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "xml_tag_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

PAYLOADS = (
    ("lt", "udjat<x"),
    ("element", "udjat</v><udjat>marker</udjat><v>"),
)
_PARSER = re.compile(
    r"(saxparseexception|xmlexception|xmlsyntaxerror|xml\.etree|"
    r"not well[- ]formed|unexpected element|parse error|"
    r"jaxb|org\.xml\.sax|simplexml|libxml)", re.I)
_ELEMENT = "<udjat>marker</udjat>"


def _param(ctx: Context) -> str:
    raw = ctx.setting("xml_params") or []
    if isinstance(raw, str):
        raw = [raw]
    names = [str(p) for p in raw if str(p)]
    if names:
        return names[0]
    spec = (ctx.profile.get("routes") or {}).get("xml")
    if isinstance(spec, dict) and spec.get("param"):
        return str(spec["param"])
    return ""


def _with(url: str, name: str, value: str) -> str:
    import urllib.parse

    parts = urllib.parse.urlsplit(url)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(
        parts.query, keep_blank_values=True) if k != name]
    query.append((name, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(query), ""))


def run(ctx: Context) -> list[Result]:
    route = ctx.route("xml", (r"xml|soap|record|feed|export|import|invoice",))
    param = _param(ctx)
    if not route or not param:
        return [Result(NAME, CATEGORY, "blocked",
                       "No XML-shaped route and parameter to probe",
                       "profile.routes.xml {path, param} or "
                       "settings.xml_params is required")]
    base = ctx.url(route)
    baseline = ctx.get(_with(base, param, "udjat-plain"))
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The baseline failed",
                       f"{param}: {baseline.get('error') or 'no response'}")]
    base_error = (_PARSER.search(text(baseline)) or [None])[0]
    seen, errors, elements = [], [], []
    encoded = False
    for label, payload in PAYLOADS:
        response = ctx.get(_with(base, param, payload))
        code = int(response.get("status") or 0)
        body = text(response)
        error = (_PARSER.search(body) or [None])[0]
        seen.append(f"{label}={code}{(' [' + error + ']') if error else ''}")
        if code and error and str(error).lower() != str(base_error or "").lower():
            errors.append(f"{label} -> {error}")
        if _ELEMENT in body:
            elements.append(label)
    evidence = f"parameter={param!r}; baseline={status}; " + "; ".join(seen)
    if errors or elements:
        what = ("the parser rejected the injected markup: " + "; ".join(errors)
                if errors else "the injected element came back as markup")
        return [Result(NAME, CATEGORY, "confirmed",
                       "A value reaches an XML document without escaping",
                       evidence + f"; {what} — the value is interpolated into "
                       "markup the server builds, so it can add or override "
                       "elements", url=_with(base, param, "<"), status=status,
                       raw={"parameter": param, "parser_errors": errors,
                            "elements": elements})]
    if encoded:
        return [Result(NAME, CATEGORY, "negative",
                       "The value is entity-encoded, so it stays text",
                       evidence + "; the marker came back as &lt;", url=base,
                       status=status)]
    return [Result(NAME, CATEGORY, "negative",
                   "No parser error and no injected element",
                   evidence + "; the markup did not change the document",
                   url=base, status=status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
