"""Pilot confirmation-only check: version-control history disclosure."""
from __future__ import annotations

import re
import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line,
        response_excerpt=response_excerpt[:checks.EXCERPT_CAP],
    )


def _absolute(url: str) -> str:
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must be absolute http(s)")
    return url.strip()


def _endpoint(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def check_info_git_history(finding: dict, inputs: dict,
                           project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    head_url = _endpoint(base, "/.git/HEAD")
    log_url = _endpoint(base, "/.git/logs/HEAD")
    try:
        head_code, _headers, head = checks._http(
            "GET", head_url, follow_redirects=False)
        log_code, _headers, log = checks._http(
            "GET", log_url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    ref_ok = head_code == 200 and bool(
        re.search(r"ref:\s*refs/", head, re.IGNORECASE))
    hashes = re.findall(r"\b[0-9a-f]{40}\b", log.lower()) if log_code == 200 else []
    evidence = (f"head={head_code}; ref-pointer={ref_ok}; log={log_code}; "
                f"commit-hashes={len(hashes)}; head-bytes={len(head)}; "
                f"log-bytes={len(log)}")
    excerpt = (f"GET /.git/HEAD -> {head_code}, ref-pointer={ref_ok}\n"
               f"GET /.git/logs/HEAD -> {log_code}, "
               f"commit-hashes={len(hashes)}")
    if ref_ok and log_code == 200 and hashes:
        return _result(
            "confirmed",
            "Git metadata and commit history are readable from the web root; "
            "the repository was not downloaded and no credential was extracted",
            evidence, target, f"GET {log_url}", excerpt,
        )
    return _result(
        "not_found",
        "Git metadata or readable commit history was not confirmed",
        evidence, target, f"GET {log_url}", excerpt,
    )
