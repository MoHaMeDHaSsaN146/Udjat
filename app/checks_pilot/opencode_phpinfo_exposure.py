"""Pilot: phpinfo() page exposure.

ONE request (GET <base>/phpinfo.php). Confirmed when the response is
HTTP 200 and the body is a genuine phpinfo() report: the literal
"phpinfo()" marker together with a "PHP Version" heading. Soft-404
200s are not_found; 401/403 access-controlled; 404/410 absent;
redirects and 5xx/429 inconclusive. No configuration value from the
report is quoted in evidence.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result


def check_phpinfo_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/phpinfo.php"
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
    marker = "phpinfo()" in low
    version_heading = "php version" in low
    evidence = (f"url={url}; status={code}; phpinfo_marker="
                f"{'yes' if marker else 'no'}; version_heading="
                f"{'yes' if version_heading else 'no'}; configuration "
                "values not quoted")
    if code == 200 and marker and version_heading:
        return result(finding, "confirmed",
                      "phpinfo() report served: function marker and PHP "
                      "Version heading present; configuration not read "
                      "further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without phpinfo() structure — soft-404 "
                      "or unrelated page",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — path access-controlled", exchanges,
                      evidence)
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
