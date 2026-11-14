"""Pilot: Subversion working-copy database exposure (.svn/wc.db).

ONE request (GET <base>/.svn/wc.db). Confirmed when the response is
HTTP 200 AND the body starts with the SQLite container magic
("SQLite format 3") — the working-copy database is served verbatim.
Soft-404 200s are not_found; 401/403 access-controlled; 404/410 absent;
redirects and 5xx/429 inconclusive. No database content is read.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result

_SQLITE_MAGIC = "SQLite format 3"


def check_svn_wc_db_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/.svn/wc.db"
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, hdrs, body = c._http("GET", url, follow_redirects=False,
                                   capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    evidence = (f"url={url}; status={code}; sqlite_magic="
                f"{'present' if body.startswith(_SQLITE_MAGIC) else 'absent'}; "
                "database content not read")
    if code == 200 and body.startswith(_SQLITE_MAGIC):
        return result(finding, "confirmed",
                      "working-copy database served verbatim: SQLite "
                      "container magic at offset 0; no content read",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without the SQLite magic — soft-404 or "
                      "unrelated content",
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
