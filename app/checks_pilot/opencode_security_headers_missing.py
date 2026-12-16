"""Pilot: missing response security headers (confirmation-only).

Technique source: WSTG-CONF (security misconfiguration). ONE request
(GET inputs.url).

Checks presence of: Content-Security-Policy, X-Frame-Options (or a
CSP frame-ancestors directive), X-Content-Type-Options, and — when the
URL is HTTPS — Strict-Transport-Security. Verdicts: >=2 missing →
confirmed; exactly 1 → inconclusive (single gap, operator judgement);
0 → not_found. 401/403/429/3xx/5xx → inconclusive (the page was not
really served, absence of headers on an error page proves nothing).
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, gate_unavailable, result


def check_security_headers_missing(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    code, hdrs, _body = c._http("GET", url, follow_redirects=False,
                                capture=exchanges)
    if gate_unavailable(code):
        return result(finding, "inconclusive",
                      f"page unavailable (HTTP {code}); header absence on "
                      "an error/redirect/login page is not evidence",
                      exchanges, f"url={url}; status={code}")
    https = url.lower().startswith("https://")
    csp = (hdrs.get("content-security-policy") or "").strip()
    frame_ok = bool(hdrs.get("x-frame-options")) or \
        "frame-ancestors" in csp.lower()
    present = {
        "Content-Security-Policy": bool(csp),
        "X-Frame-Options/CSP-frame-ancestors": frame_ok,
        "X-Content-Type-Options": bool(hdrs.get("x-content-type-options")),
        "Strict-Transport-Security (https)": (not https) or
        bool(hdrs.get("strict-transport-security")),
    }
    missing = [name for name, ok in present.items() if not ok]
    present_names = [name for name, ok in present.items() if ok]
    evidence = (f"url={url}; status={code}; missing={len(missing)}/"
                f"{len(present)}; " +
                ("missing: " + ", ".join(missing) if missing
                 else "none missing") +
                "; present: " + (", ".join(present_names) or "none"))
    if len(missing) >= 2:
        return result(finding, "confirmed",
                      f"{len(missing)} security headers absent "
                      f"({', '.join(missing)}); policy gap observed on a "
                      "live 2xx response",
                      exchanges, evidence)
    if missing:
        return result(finding, "inconclusive",
                      f"single header gap ({missing[0]}); one absence is a "
                      "hardening note, not a confirmed policy failure",
                      exchanges, evidence)
    return result(finding, "not_found",
                  "all checked security headers present on this response",
                  exchanges, evidence)
