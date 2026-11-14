"""Pilot: HTTP-to-HTTPS redirect missing (forced-https baseline).

ONE request (GET inputs.url, no-follow). The URL must be an http://
origin. Confirmed when a non-redirect status (2xx/4xx) is served on the
HTTP origin with no Location upgrade — the site does not force TLS.
A 30x whose Location is https:// is not_found (forced TLS works).
A 30x elsewhere, 429 or 5xx is inconclusive.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result


def check_https_redirect_missing(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    if not url.lower().startswith("http://"):
        return c.CheckResult("error",
                             "pass the http:// URL — the check observes "
                             "whether the HTTP origin upgrades to HTTPS",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, hdrs, _body = c._http("GET", url, follow_redirects=False,
                                    capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    location = (hdrs.get("location") or "").strip()
    evidence = f"url={url}; status={code}; location={location[:120] or 'absent'}"
    if 300 <= code < 400:
        if location.lower().startswith("https://"):
            return result(finding, "not_found",
                          "HTTP origin redirects to HTTPS — forced TLS "
                          "observed",
                          exchanges, evidence)
        return result(finding, "inconclusive",
                      f"redirect to a non-HTTPS location (HTTP {code}); "
                      "upgrade policy unclear — inspect the hop",
                      exchanges, evidence)
    if code == 429 or code >= 500:
        return result(finding, "inconclusive",
                      f"HTTP {code}; failed probes are not evidence — rerun",
                      exchanges, evidence)
    return result(finding, "confirmed",
                  f"HTTP origin serves HTTP {code} without upgrading to "
                  "HTTPS — no forced-TLS redirect on this URL",
                  exchanges, evidence)
