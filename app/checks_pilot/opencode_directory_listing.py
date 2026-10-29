"""Pilot: web-root autoindex / directory-listing exposure.

Technique source: WSTG-CONF. ONE request (GET inputs.url, no-follow).
Confirmed only on HTTP 200 plus a known autoindex signature:
  - "Index of /"            (Apache / nginx autoindex)
  - "Directory listing for" (several servers)
  - IIS: "To Parent Directory" AND >=3 anchor links
Listed files are NEVER fetched. A 200 without a signature (soft-404 or
normal page) is not_found. 401/403/404/410 → not_found. 429/5xx/0 →
inconclusive.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

_APACHE_SIG = "index of /"
_NGINX_SIG = "directory listing for"
_IIS_PARENT = "to parent directory"
_ANCHOR_RE = re.compile(r"<a\s+[^>]*href=", re.IGNORECASE)
_MIN_ANCHORS = 3


def check_directory_listing(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the directory URL is required (url)",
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
    anchors = len(_ANCHOR_RE.findall(low))
    signature = ""
    if _APACHE_SIG in low:
        signature = _APACHE_SIG
    elif _NGINX_SIG in low:
        signature = _NGINX_SIG
    elif _IIS_PARENT in low and anchors >= _MIN_ANCHORS:
        signature = f"{_IIS_PARENT}+{anchors} anchors"
    evidence = f"url={url}; status={code}; anchors={anchors}; " \
               f"signature={signature or 'none'}; listed files not fetched"
    if code == 200 and signature:
        return result(finding, "confirmed",
                      f"autoindex signature observed ({signature}); "
                      "directory contents listed, no file fetched",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without an autoindex signature — normal "
                      "page or soft-404, no listing observed",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — listing access-controlled",
                      exchanges, evidence)
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such directory served",
                      exchanges, evidence)
    return result(finding, "inconclusive",
                  f"HTTP {code} (rate-limit/server fault); failed probes "
                  "are not negative evidence — rerun",
                  exchanges, evidence)
