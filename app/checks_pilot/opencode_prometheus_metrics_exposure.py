"""Pilot: Prometheus metrics endpoint exposure.

ONE request (GET <base>/metrics). Confirmed when the response is
HTTP 200 and the body is exposition-format metrics: at least one
"# HELP" documentation line together with at least one "# TYPE" line.
Soft-404 200s are not_found; 401/403 access-controlled; 404/410
absent; redirects and 5xx/429 inconclusive. Metric values and label
sets are never quoted — structure counts only.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

_HELP_RE = re.compile(r"(?m)^# HELP\s+\S+")
_TYPE_RE = re.compile(r"(?m)^# TYPE\s+\S+")


def check_prometheus_metrics_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/metrics"
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, hdrs, body = c._http("GET", url, follow_redirects=False,
                                   capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    helps = len(_HELP_RE.findall(body or ""))
    types = len(_TYPE_RE.findall(body or ""))
    ctype = (hdrs.get("content-type") or "").split(";")[0].strip()
    evidence = (f"url={url}; status={code}; help_lines={helps}; "
                f"type_lines={types}; content-type="
                f"{ctype or 'unspecified'}; metric values not quoted")
    if code == 200 and helps and types:
        return result(finding, "confirmed",
                      f"exposition-format metrics served ({helps} #HELP, "
                      f"{types} #TYPE lines); values not read further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without exposition-format structure — "
                      "soft-404 or unrelated content",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — endpoint access-controlled",
                      exchanges, evidence)
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such endpoint served",
                      exchanges, evidence)
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually", exchanges, evidence)
    return result(finding, "inconclusive",
                  f"HTTP {code}; failed probes are not evidence — rerun",
                  exchanges, evidence)
