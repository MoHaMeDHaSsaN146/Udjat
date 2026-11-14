"""Pilot: Apache mod_status server-status page exposure.

ONE request (GET <base>/server-status). Confirmed when the response is
HTTP 200 and the body is a live mod_status report: the "Apache Server
Status" heading together with the "Server uptime" statistic. Soft-404
200s are not_found; 401/403 access-controlled; 404/410 absent;
redirects and 5xx/429 inconclusive. Worker/request rows are never
quoted — heading markers only.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result


def check_server_status_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/server-status"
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
    heading = "apache server status" in low
    uptime = "server uptime" in low
    evidence = (f"url={url}; status={code}; status_heading="
                f"{'yes' if heading else 'no'}; uptime_stat="
                f"{'yes' if uptime else 'no'}; worker rows not quoted")
    if code == 200 and heading and uptime:
        return result(finding, "confirmed",
                      "mod_status page served: Apache Server Status "
                      "heading with the uptime statistic; request rows "
                      "not read further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without mod_status structure — soft-404 "
                      "or unrelated page",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — page access-controlled (often "
                      "restricted to localhost)",
                      exchanges, evidence)
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such path served", exchanges,
                      evidence)
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually", exchanges, evidence)
    return result(finding, "inconclusive",
                  f"HTTP {code}; failed probes are not evidence — rerun",
                  exchanges, evidence)
