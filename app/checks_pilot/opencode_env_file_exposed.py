"""Pilot: exposed .env file anonymous read (confirmation-only).

Technique source: nuclei ".env" exposure detection, reframed. ONE request
(GET <base>/.env).

Confirmed only when the response is HTTP 200, does NOT look like an HTML
fallback page, and contains at least three KEY= assignment lines. Values
are NEVER read into evidence — only the count of key lines and the key
names themselves. Redirects are inconclusive; 401/403 are not_found.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

_KEY_RE = re.compile(r"(?m)^([A-Z][A-Z0-9_]{1,40})=")
_HTML_RE = re.compile(r"(?i)<!doctype|<html")
_MIN_KEYS = 3


def check_env_file_exposed(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/.env"
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    code, hdrs, body = c._http("GET", url, follow_redirects=False,
                               capture=exchanges)
    ctype = (hdrs.get("content-type") or "").split(";")[0].strip()
    if code == 200:
        keys = _KEY_RE.findall(body)
        looks_html = bool(_HTML_RE.search(body[:2000]))
        if len(keys) >= _MIN_KEYS and not looks_html:
            sample = ",".join(keys[:3])
            return result(finding, "confirmed",
                          f".env served anonymously: {len(keys)} key "
                          "assignments visible; values not recorded",
                          exchanges,
                          f"url={url}; status=200; key_lines={len(keys)}; "
                          f"key_names={sample}; content-type="
                          f"{ctype or 'unspecified'}")
        if looks_html:
            return result(finding, "not_found",
                          "HTTP 200 returned an HTML page — SPA/soft-404 "
                          "fallback, no env file observed",
                          exchanges, f"url={url}; status=200; html_fallback")
        return result(finding, "not_found",
                      f"HTTP 200 with only {len(keys)} key line(s) "
                      f"(<{_MIN_KEYS} required) — no env file observed",
                      exchanges, f"url={url}; status=200; key_lines={len(keys)}")
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually before ruling exposure out",
                      exchanges,
                      f"url={url}; status={code}; location="
                      f"{(hdrs.get('location') or '')[:120]}")
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — path access-controlled; not "
                      "anonymously exposed",
                      exchanges, f"url={url}; status={code}")
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such path served",
                      exchanges, f"url={url}; status={code}")
    return result(finding, "inconclusive",
                  f"HTTP {code} (rate-limit/server fault); failed probes "
                  "are not negative evidence — rerun",
                  exchanges, f"url={url}; status={code}")
