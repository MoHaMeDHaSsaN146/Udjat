"""Pilot: verbose error / stack-trace disclosure marker scan.

Technique source: WSTG-ERR. ONE request (GET inputs.url); the body is
scanned for a tight list of strong framework error markers. Confirmed
when a marker is present (evidence = marker name and status only — no
surrounding source lines are quoted, so this check cannot itself leak
code). No markers → not_found. 5xx without a marker → inconclusive
(server fault, disclosure not proven). 429/0 → inconclusive.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result

TRACE_MARKERS = (
    "traceback (most recent call last)",
    "fatal error:",
    "unhandled exception.",
    "system.web.httpunhandledexception",
    "java.lang.nullpointerexception",
    "stack trace:",
)


def check_verbose_error_disclosure(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, _hdrs, body = c._http("GET", url, follow_redirects=False,
                                    capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    low = (body or "").lower()
    hits = [m for m in TRACE_MARKERS if m in low]
    evidence = f"url={url}; status={code}; markers_matched={len(hits)}"
    if hits:
        return result(finding, "confirmed",
                      f"framework error marker disclosed in the response "
                      f"({hits[0]!r}); evidence names the marker only, "
                      "no source lines quoted",
                      exchanges, evidence + f"; first_marker={hits[0]!r}")
    if code == 429:
        return result(finding, "inconclusive",
                      "rate-limited; no verdict", exchanges, evidence)
    if code >= 500:
        return result(finding, "inconclusive",
                      f"server fault (HTTP {code}) without a disclosed "
                      "stack marker; disclosure not proven",
                      exchanges, evidence)
    return result(finding, "not_found",
                  f"no strong error marker in the HTTP {code} response "
                  "body",
                  exchanges, evidence)
