"""Pilot: Java WEB-INF descriptor exposure (web.xml).

ONE request (GET <base>/WEB-INF/web.xml). Confirmed when the response
is HTTP 200 and the body is a servlet descriptor: a <web-app> root
plus a <servlet> or <filter> mapping. Soft-404 200s are not_found;
401/403 access-controlled; 404/410 absent; redirects and 5xx/429
inconclusive. Descriptor values are never quoted — structure markers
only.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result


def check_java_web_inf_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/WEB-INF/web.xml"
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
    root = "<web-app" in low
    mapping = "<servlet" in low or "<filter" in low
    evidence = (f"url={url}; status={code}; web_app_root="
                f"{'yes' if root else 'no'}; servlet_or_filter="
                f"{'yes' if mapping else 'no'}; values not quoted")
    if code == 200 and root and mapping:
        return result(finding, "confirmed",
                      "servlet descriptor served: <web-app> root with a "
                      "servlet/filter mapping; values not read further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without servlet-descriptor structure — "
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
