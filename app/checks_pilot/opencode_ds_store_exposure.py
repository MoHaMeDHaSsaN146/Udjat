"""Pilot: macOS Finder metadata file exposure (.DS_Store).

ONE request (GET <base>/.DS_Store). Confirmed when the response is
HTTP 200 AND the body starts with the DS_Store container magic
("Bud1") — the directory-metadata file is served verbatim. Soft-404
200s are not_found; 401/403 access-controlled; 404/410 absent;
redirects and 5xx/429 inconclusive. No directory entries are decoded
or listed from the file.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result

_DS_MAGIC = "Bud1"


def check_ds_store_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/.DS_Store"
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
    evidence = (f"url={url}; status={code}; ds_store_magic="
                f"{'present' if body.startswith(_DS_MAGIC) else 'absent'}; "
                "directory entries not decoded")
    if code == 200 and body.startswith(_DS_MAGIC):
        return result(finding, "confirmed",
                      ".DS_Store served verbatim: Finder container magic "
                      "at offset 0; entries not decoded",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without the DS_Store magic — soft-404 "
                      "or unrelated content",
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
