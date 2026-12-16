"""Does a value reach an XSLT transform the server runs?

An application that applies a stylesheet to XML — a report, a feed, a print
view — sometimes takes the stylesheet, or a fragment of it, from the caller.
When it does, the transform itself is the oracle: ``system-property()`` reports
the processor's own vendor and version, which no static page can produce.

The probe sends one benign stylesheet string and two ``system-property``
lookups, and compares the bodies.  It never calls ``document()``, never reads a
file, never references an external URL and never writes an output file: the
claim is "the caller's XSLT is executed", not "the transform can read /etc".

GET only, three requests, no body stored.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "xslt_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

PAYLOADS = (
    ("vendor", "<xsl:value-of select=\"system-property('xsl:vendor')\"/>"),
    ("version", "<xsl:value-of select=\"system-property('xsl:version')\"/>"),
)
_VENDORS = ("libxslt", "saxon", "xalan", "msxml", "microsoft", "xsltproc",
            "transformix")
_VERSION = re.compile(r"\b1\.[0-9]\b")


def _param(ctx: Context) -> str:
    raw = ctx.setting("xslt_params") or []
    if isinstance(raw, str):
        raw = [raw]
    names = [str(p) for p in raw if str(p)]
    if names:
        return names[0]
    spec = (ctx.profile.get("routes") or {}).get("xslt")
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
    route = ctx.route("xslt", (r"xslt|transform|report|feed|print|export",))
    param = _param(ctx)
    if not route or not param:
        return [Result(NAME, CATEGORY, "blocked",
                       "No XSLT-shaped route and parameter to probe",
                       "profile.routes.xslt {path, param} or "
                       "settings.xslt_params is required")]
    base = ctx.url(route)
    baseline = ctx.get(_with(base, param, "udjat-plain"))
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The baseline failed",
                       f"{param}: {baseline.get('error') or 'no response'}")]
    base_body = text(baseline).lower()
    base_vendor = [v for v in _VENDORS if v in base_body]
    seen, hits = [], []
    for label, payload in PAYLOADS:
        response = ctx.get(_with(base, param, payload))
        code = int(response.get("status") or 0)
        body = text(response).lower()
        vendor = [v for v in _VENDORS if v in body and v not in base_vendor]
        seen.append(f"{label}={code}{(' [' + vendor[0] + ']') if vendor else ''}")
        if vendor:
            hits.append(f"{label} -> {vendor[0]}")
    evidence = f"parameter={param!r}; baseline={status}; " + "; ".join(seen)
    if hits:
        return [Result(NAME, CATEGORY, "confirmed",
                       "The caller's XSLT is executed by the server",
                       evidence + "; system-property() reported the processor's "
                       "own vendor, which only a running transform produces: "
                       + "; ".join(hits), url=_with(base, param, PAYLOADS[0][1]),
                       status=status,
                       raw={"parameter": param, "vendors": hits})]
    return [Result(NAME, CATEGORY, "negative",
                   "No processor reported itself",
                   evidence + "; the stylesheet did not run, or its output was "
                   "escaped", url=base, status=status)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
