"""Pilot confirmation-only check: subdomain takeover via dangling DNS (H1 #665398).

Staging area: not wired into CHECK_FUNCS or any live route.
One read-only GET of the dangling canonical name; confirmation stops at the
cloud provider's not-found marker. DNS records are never modified and the
subdomain is never claimed.
"""
from __future__ import annotations

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

DEFAULT_MARKER = "404 Web Site not found"  # Azure App Service marker


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_subdomain_takeover_dangling(finding: dict, inputs: dict,
                                      project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    cname = (inputs.get("cname") or "").strip()
    if not cname:
        return _result("error",
                       "cname is required: the dangling canonical target host",
                       "", target)
    url = cname if cname.startswith(("http://", "https://")) else f"https://{cname}/"
    marker = (inputs.get("marker") or DEFAULT_MARKER).strip()
    try:
        check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    capture: list[checks.HTTPExchange] = []
    try:
        code, _hdrs, body = checks._http("GET", url, follow_redirects=False,
                                         capture=capture)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc} - rerun",
                       "", target, "GET " + url)
    request_line = capture[0].request_line if capture else "GET " + url
    excerpt = capture[0].response_excerpt if capture else ""
    if code == 404 and marker in body:
        return _result(
            "confirmed",
            "dangling canonical name answers the provider not-found marker - "
            "the record points at an unclaimed resource (detection stops here; "
            "nothing is claimed)",
            f"status={code}; marker=matched; url={url}",
            target, request_line, excerpt[:300])
    if 200 <= code < 300 and marker in body:
        return _result(
            "confirmed",
            "provider not-found marker served without a 404 status - dangling "
            "record likely (detection stops here)",
            f"status={code}; marker=matched; url={url}",
            target, request_line, excerpt[:300])
    return _result("not_found",
                   "canonical name is live or serves no provider marker",
                   f"status={code}; marker=absent", target, request_line)


CHECK_TAKEOVER = check_subdomain_takeover_dangling
