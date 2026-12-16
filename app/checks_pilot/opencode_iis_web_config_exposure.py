"""Pilot: IIS web.config file exposure.

ONE request (GET <base>/web.config). Confirmed when the response is
HTTP 200 and the body is an XML configuration document: a
<configuration> root plus a <system.web> or <system.webServer> section.
Soft-404 200s are not_found; 401/403 access-controlled; 404/410 absent;
redirects and 5xx/429 inconclusive. Configuration values are never
quoted in evidence — structure markers only.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result


def check_iis_web_config_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/web.config"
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
    root = "<configuration" in low
    section = "<system.web" in low
    evidence = (f"url={url}; status={code}; configuration_root="
                f"{'yes' if root else 'no'}; section="
                f"{'yes' if section else 'no'}; values not quoted")
    if code == 200 and root and section:
        return result(finding, "confirmed",
                      "IIS configuration served: <configuration> root "
                      "with a system.web/system.webServer section; "
                      "values not read further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without IIS configuration structure — "
                      "soft-404 or unrelated XML",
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
