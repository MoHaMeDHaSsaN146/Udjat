"""Pilot confirmation-only check: source disclosure via backup files."""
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


def _backup_dir(robots: str) -> str:
    for line in robots.splitlines():
        match = re.match(r"\s*disallow:\s*(\S+)", line, re.IGNORECASE)
        if match and "backup" in match.group(1).lower():
            return match.group(1)
    return "/backup/"


def check_info_backup_source(finding: dict, inputs: dict,
                             project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    source_file = (inputs.get("source_file") or "ProductTemplate.java.bak").strip()
    try:
        robots_code, _headers, robots = checks._http(
            "GET", _endpoint(base, "/robots.txt"), follow_redirects=False)
        backup_dir = _backup_dir(robots) if robots_code == 200 else "/backup/"
        if not backup_dir.endswith("/"):
            backup_dir += "/"
        dir_url = _endpoint(base, backup_dir)
        dir_code, _headers, _body = checks._http(
            "GET", dir_url, follow_redirects=False)
        source_url = _endpoint(dir_url, source_file)
        code, headers, body = checks._http(
            "GET", source_url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    low = body.lower()
    ctype = (headers.get("content-type") or "").lower()
    source_markers = [m for m in ("class producttemplate", "import java", "package")
                      if m in low]
    evidence = (f"robots={robots_code}; dir={dir_code}; source={code}; "
                f"content-type={ctype[:60]!r}; markers={source_markers}; "
                f"source-bytes={len(body)}")
    excerpt = (f"HTTP {code}\ncontent-type: {ctype[:120]}\n"
               f"markers: {', '.join(source_markers) or 'none'}")
    if code == 200 and source_markers:
        return _result(
            "confirmed",
            "source code is served from a backup file; source-code markers are "
            "present and no credential value was extracted",
            evidence, target, f"GET {source_url}", excerpt,
        )
    return _result(
        "not_found",
        "the backup directory or Java source file is not readable as source code",
        evidence, target, f"GET {source_url}", excerpt,
    )
