"""Pilot: authenticated response without anti-caching headers.

ONE request (GET inputs.url, with the operator session cookie when
provided). Confirmed when the response SETS a cookie (i.e. it carries
private/session material) yet declares neither Cache-Control
(no-store/private) nor Pragma: no-cache — shared caches may replay the
response. A response with no Set-Cookie is not_found (nothing private
to cache); a properly marked response is not_found. Non-served pages
are inconclusive. Cookie NAME only in evidence — values never recorded.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, gate_unavailable, result


def check_auth_response_cacheable(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    headers = {}
    cookie = (inputs.get("cookie") or "").strip()
    if cookie:
        headers = {"Cookie": cookie}
    exchanges = []
    try:
        code, hdrs, _body = c._http("GET", url, headers=headers,
                                    follow_redirects=False,
                                    capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    if gate_unavailable(code):
        return result(finding, "inconclusive",
                      f"page unavailable (HTTP {code}); no caching verdict",
                      exchanges, f"url={url}; status={code}")
    raw_cookie = (hdrs.get("set-cookie") or "").strip()
    cookie_name = raw_cookie.split("=", 1)[0].strip() if raw_cookie else \
        "(none)"
    cache_control = (hdrs.get("cache-control") or "").strip()
    pragma = (hdrs.get("pragma") or "").strip()
    cc_low = cache_control.lower()
    protected = "no-store" in cc_low or "private" in cc_low or \
        "no-cache" in pragma.lower()
    evidence = (f"url={url}; status={code}; set_cookie_name={cookie_name}; "
                f"cache_control={cache_control or 'absent'}; "
                f"pragma={pragma or 'absent'}; cookie value not recorded")
    if not raw_cookie:
        return result(finding, "not_found",
                      "response sets no cookie — no private material for "
                      "a cache to retain here",
                      exchanges, evidence)
    if protected:
        return result(finding, "not_found",
                      "cookie-setting response carries explicit "
                      "anti-caching headers (no-store/private/no-cache)",
                      exchanges, evidence)
    return result(finding, "confirmed",
                  f"response sets cookie '{cookie_name}' without "
                  "Cache-Control no-store/private or Pragma no-cache — "
                  "shared caches may retain it",
                  exchanges, evidence)
