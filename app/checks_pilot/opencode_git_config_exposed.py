"""Pilot: exposed .git/config anonymous read (confirmation-only).

Technique source: nuclei "exposed-git-config" style detection, reframed
as a two-signal presence check. ONE request (GET <base>/.git/config).

Confirmed only when the response is HTTP 200 AND both core-repository
markers are present in the body. A 200 without markers is treated as a
soft-404/SPA fallback (not_found). Redirects are inconclusive (the file
may live behind the hop); 401/403 are not_found (access-controlled, not
anonymously exposed). File contents are never quoted in evidence — only
the matched marker names and the content type.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result

MARKERS = ("[core]", "repositoryformatversion")


def check_git_config_exposed(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/.git/config"
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    code, hdrs, body = c._http("GET", url, follow_redirects=False,
                               capture=exchanges)
    ctype = (hdrs.get("content-type") or "").split(";")[0].strip()
    if code == 200:
        hits = [m for m in MARKERS if m in body]
        if len(hits) == len(MARKERS):
            return result(finding, "confirmed",
                          "git config served anonymously: both repository "
                          "markers present; contents not read further",
                          exchanges,
                          f"url={url}; status=200; markers={','.join(hits)}; "
                          f"content-type={ctype or 'unspecified'}")
        return result(finding, "not_found",
                      "HTTP 200 without repository markers — soft-404 or "
                      "SPA fallback, no exposed git config observed",
                      exchanges,
                      f"url={url}; status=200; markers matched={len(hits)}"
                      f"/{len(MARKERS)}; content-type={ctype or 'unspecified'}")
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
