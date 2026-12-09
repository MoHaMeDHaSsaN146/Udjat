"""wayback_urls: archived URLs per host (3-tier fallback, passive).

Tier 1: `waymore` (Wayback + OTX + CommonCrawl in one pass).
Tier 2: `waybackurls` binary if present.
Tier 3: direct CDX API query (stdlib, zero install — always works).
Passive — queries third parties, never touches the target, so no scope
check (same class as subdomain_enum). Writes findings (kind=wayback_url)
AND endpoint rows (source=wayback via endpoint_source) so the Fuzzer and
param_discovery get historical paths. Capped per host with an explicit
truncation note — never silent on either side.
"""

from __future__ import annotations
from app.budget_http import provider_urlopen

import json
import logging
import urllib.parse
import urllib.request
from pathlib import Path

from app import db, origins
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

PER_HOST_CAP = 500
CDX_TIMEOUT = 60


def _same_root(host: str, root: str) -> bool:
    h = host.lower()
    return h == root or h.endswith("." + root)


def _same_origin(url: str, project: Project) -> bool:
    """True when an archived URL belongs to the project's declared origin.

    Wayback indexes a host, not a service. On 2026-11-06 it returned the old
    IIS history for 192.168.1.4:80 while the project was PracticeC on :3000;
    those paths were then probed against the SPA, which answers 200 for every
    unknown route. Port 80 history is not evidence about the :3000 origin.
    """
    declared = origins.base_url(project)
    if not declared:
        return True
    try:
        found = urllib.parse.urlsplit(url)
        base = urllib.parse.urlsplit(declared)
    except ValueError:
        return False
    if (found.hostname or "").lower() != (base.hostname or "").lower():
        return False

    def port(parts) -> int:
        return parts.port or (443 if parts.scheme == "https" else 80)

    return found.scheme == base.scheme and port(found) == port(base)


def split_url(url: str) -> tuple[str, str] | None:
    """Absolute URL -> (host, path) or None when unusable."""
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return parts.hostname.lower(), path


def _via_waymore(host: str, workdir: Path) -> list[str] | None:
    """Wayback+OTX+CommonCrawl. None = missing/failed (fall through)."""
    out = workdir / f"waymore-{host.replace('.', '_')}.txt"
    res = _shell.run(["waymore", "-i", host, "-mode", "U", "-oU", str(out)],
                     timeout=900)
    if res.missing_binary:
        return None
    if res.returncode != 0 or not out.exists():
        log.debug("waymore failed for %s (rc=%d)", host, res.returncode)
        return None
    try:
        urls = [l.strip() for l in out.read_text(encoding="utf-8",
                                                 errors="replace").splitlines()
                if l.strip().startswith("http")]
    except OSError as exc:
        log.debug("waymore output unreadable for %s: %s", host, exc)
        return None
    return urls


def _via_waybackurls(host: str) -> list[str] | None:
    res = _shell.run(["waybackurls", host], timeout=600)
    if res.missing_binary:
        return None
    if res.returncode != 0:
        log.debug("waybackurls failed for %s (rc=%d)", host, res.returncode)
        return None
    return [l.strip() for l in res.stdout.splitlines() if l.strip().startswith("http")]


def _via_cdx(host: str) -> list[str] | None:
    """Direct CDX API (stdlib). None on failure, [] for a real empty answer."""
    qs = urllib.parse.urlencode({"url": host + "/*", "output": "json",
                                 "fl": "original", "collapse": "urlkey",
                                 "limit": 5000})
    req = urllib.request.Request(
        "http://web.archive.org/cdx/search/cdx?" + qs,
        headers={"User-Agent": "Udjat wayback"})
    try:
        with provider_urlopen(req, timeout=CDX_TIMEOUT) as resp:
            data = json.loads(resp.read(5_000_000).decode("utf-8", "replace"))
    except (OSError, ValueError, TimeoutError) as exc:
        log.debug("CDX query failed for %s: %s", host, exc)
        return None
    if not isinstance(data, list):
        return None
    urls = [row[0] for row in data[1:] if isinstance(row, list) and row
            and isinstance(row[0], str)]
    return urls


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower()
    hosts = db.list_hostnames(project.db_path) or [root]
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    failed_hosts = 0
    for host in hosts:
        urls = _via_waymore(host, workdir)
        source = "waymore"
        if urls is None:
            urls = _via_waybackurls(host)
            source = "waybackurls"
        if urls is None:
            urls = _via_cdx(host)
            source = "cdx-api"
            if urls is None:
                failed_hosts += 1
                urls = []
        kept = 0
        skipped_foreign = 0
        skipped_origin = 0
        in_scope_total = 0
        for url in urls:
            if not _same_origin(url, project):
                skipped_origin += 1
                continue
            split = split_url(url)
            if split is None:
                continue
            h, path = split
            if not _same_root(h, root):
                skipped_foreign += 1
                continue  # Hard Rule 6: archive may list other domains
            in_scope_total += 1
            key = (h, path)
            if key in seen:
                continue
            seen.add(key)
            if kept >= PER_HOST_CAP:
                continue
            kept += 1
            findings.append(Finding(
                hostname=h, category="INFO", kind="wayback_url",
                value=f"{h}{path}"[:400], endpoint_path=path,
                endpoint_source="wayback",
                raw_json=json.dumps({"url": url[:400], "via": source})))
        if in_scope_total > kept:
            log.info("wayback_urls: %s truncated — %d in-scope URLs, kept %d",
                     host, in_scope_total, kept)
        if skipped_foreign:
            log.debug("wayback_urls: %s skipped %d foreign-domain URLs",
                      host, skipped_foreign)
        if skipped_origin:
            log.info("wayback_urls: %s skipped %d URLs outside declared origin",
                     host, skipped_origin)
    if failed_hosts:
        from app.runtime import mark_outcome
        mark_outcome("partial",
                     f"wayback_urls: every archive source failed for "
                     f"{failed_hosts} of {len(hosts)} host(s)")
    log.info("wayback_urls: %d archived endpoints", len(findings))
    return findings
