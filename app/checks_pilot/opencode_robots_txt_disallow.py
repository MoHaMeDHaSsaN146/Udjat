"""Pilot: robots.txt sensitive Disallow entry disclosure.

ONE request (GET <base>/robots.txt). Parses Disallow lines and confirms
when at least one disallowed path names a sensitive area (admin,
backup, .git, .env, config, private, staging, .svn, dump, upload,
debug, internal). A clean robots.txt (no sensitive entries) or 404 is
not_found. Matched path snippets are public-by-design robots content
and are quoted capped; no listed resource is ever fetched.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

_DISALLOW_RE = re.compile(r"(?im)^disallow:\s*(\S+)")
SENSITIVE_TOKENS = ("admin", "backup", ".git", ".env", "config", "private",
                    "staging", ".svn", "dump", "upload", "debug",
                    "internal")


def check_robots_txt_disallow(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/robots.txt"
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
    paths = _DISALLOW_RE.findall(body or "")
    matched = [p for p in paths
               if any(t in p.lower() for t in SENSITIVE_TOKENS)]
    evidence = (f"url={url}; status={code}; disallow_lines={len(paths)}; "
                f"sensitive_matches={len(matched)}; sampled=" +
                "; ".join(p[:80] for p in matched[:3]))
    if code == 200 and matched:
        return result(finding, "confirmed",
                      f"robots.txt disallows {len(matched)} sensitive-"
                      "looking path(s); disclosure signal only — listed "
                      "resources not fetched",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      f"robots.txt served ({len(paths)} disallow lines) "
                      "without sensitive-area entries",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — robots.txt access-controlled",
                      exchanges, evidence)
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no robots.txt served", exchanges,
                      evidence)
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually", exchanges, evidence)
    return result(finding, "inconclusive",
                  f"HTTP {code}; failed probes are not evidence — rerun",
                  exchanges, evidence)
