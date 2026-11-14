"""Pilot: Apache mod_info server-info page exposure.

ONE request (GET <base>/server-info). Confirmed when the response is
HTTP 200 and the body is a mod_info report: the "Apache Server
Information" heading together with the "Server compiled with"
configuration summary. Distinct from mod_status (server-status):
this page discloses build configuration, not live workers. Soft-404
200s are not_found; 401/403 access-controlled; 404/410 absent;
redirects and 5xx/429 inconclusive. Configuration values not quoted.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result


def check_apache_server_info_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/server-info"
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
    heading = "apache server information" in low
    compiled = "server compiled with" in low
    evidence = (f"url={url}; status={code}; info_heading="
                f"{'yes' if heading else 'no'}; compiled_summary="
                f"{'yes' if compiled else 'no'}; values not quoted")
    if code == 200 and heading and compiled:
        return result(finding, "confirmed",
                      "mod_info page served: Apache Server Information "
                      "heading with the compiled-with summary; build "
                      "values not read further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without mod_info structure — soft-404 "
                      "or unrelated page",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — page access-controlled",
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
