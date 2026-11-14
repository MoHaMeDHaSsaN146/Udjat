"""Pilot: Node package manifest exposure (package.json).

ONE request (GET <base>/package.json). Confirmed when the response is
HTTP 200 and the body is a package manifest: a "name" field together
with "dependencies" or "devDependencies". Soft-404 200s are not_found;
401/403 access-controlled; 404/410 absent; redirects and 5xx/429
inconclusive. Dependency names and versions are never quoted — field
presence only.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result


def check_package_manifest_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/package.json"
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
    has_name = '"name"' in body
    has_deps = '"dependencies"' in body or '"devDependencies"' in body
    evidence = (f"url={url}; status={code}; name_field="
                f"{'yes' if has_name else 'no'}; dependencies_field="
                f"{'yes' if has_deps else 'no'}; entries not quoted")
    if code == 200 and has_name and has_deps:
        return result(finding, "confirmed",
                      "package manifest served: name plus dependencies "
                      "structure present; dependency list not read "
                      "further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without package-manifest structure — "
                      "soft-404 or unrelated JSON",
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
