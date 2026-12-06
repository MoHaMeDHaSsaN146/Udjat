"""cms_scan: droopescan enumeration for CMS hosts already fingerprinted.

Runs only when tech_fingerprint persisted a matching CMS row (Drupal, Joomla,
SilverStripe, Moodle). WordPress is wpscan's job. droopescan has no proxy
flag, but it uses requests.Session with trust_env left on, so the shell
profile injects the same loopback gateway through HTTP(S)_PROXY and refuses
the command when no gateway is declared.

Findings: kind=tech for a discovered version (feeds tech_stack/watchlist),
kind=cms_url for same-host URLs the scanner reports, and kind=cms_note for
other [+] lines.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.models import Finding, Project
from app.scope import urlopen as target_urlopen

log = logging.getLogger(__name__)

MAX_HOSTS = 5
TIMEOUT = 300
MAX_ROWS = 60
UA = "Mozilla/5.0 (Udjat cms_scan)"
SAFE = re.compile(r"[^a-z0-9_.-]+")

_CMS = ("drupal", "joomla", "silverstripe", "moodle")
_VERSION_RE = re.compile(
    r"(?i)\bversion(?:\s+found)?\s*[:\-]?\s*([0-9][0-9A-Za-z._-]{0,30})")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
_NOTE_RE = re.compile(r"^\s*\[[+!]\]\s*(.+)$")


def _cms_kind(rows: list[dict]) -> str | None:
    for row in rows:
        name = str(row.get("software_name") or "").lower()
        for cms in _CMS:
            if cms in name:
                return cms
    return None


def _base_for(host: str) -> str | None:
    for scheme in ("https", "http"):
        req = urllib.request.Request(f"{scheme}://{host}/",
                                     headers={"User-Agent": UA})
        try:
            with target_urlopen(req, timeout=12):
                return f"{scheme}://{host}"
        except urllib.error.HTTPError:
            return f"{scheme}://{host}"
        except (OSError, ValueError, TimeoutError):
            continue
    return None


def parse_droopescan_output(text: str, host: str,
                            cms: str) -> list[dict]:
    """Pure parser: droopescan text -> tech version, same-host URLs, notes."""
    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for line in (text or "").splitlines():
        version = _VERSION_RE.search(line)
        if version:
            value = f"{cms.title()} {version.group(1)}"
            key = ("tech", value)
            if key not in seen:
                seen.add(key)
                rows.append({"kind": "tech", "value": value[:300],
                             "raw": {"source": "droopescan", "cms": cms,
                                     "version": version.group(1)}})
        for url in _URL_RE.findall(line):
            if host.lower() not in url.lower():
                continue
            key = ("cms_url", url)
            if key not in seen:
                seen.add(key)
                rows.append({"kind": "cms_url", "value": url[:300],
                             "url": url,
                             "raw": {"source": "droopescan", "url": url}})
        note = _NOTE_RE.match(line)
        if note and "found" in note.group(1).lower():
            value = note.group(1).strip()[:300]
            key = ("cms_note", value)
            if key not in seen:
                seen.add(key)
                rows.append({"kind": "cms_note", "value": value,
                             "raw": {"source": "droopescan"}})
        if len(rows) >= MAX_ROWS:
            break
    return rows


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
    candidates: list[tuple[str, str]] = []
    for host in hosts:
        try:
            rows = db.tech_for_host(project.db_path, host)
        except (OSError, ValueError):
            rows = []
        cms = _cms_kind(rows)
        if cms:
            candidates.append((host, cms))
    candidates = candidates[:MAX_HOSTS]
    findings: list[Finding] = []
    attempted = 0
    for host, cms in candidates:
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("cms_scan: out-of-scope host skipped: %s", exc)
            continue
        base = _base_for(host)
        if base is None:
            continue
        attempted += 1
        argv = ["droopescan", "scan", cms, "-u", base, "-e", "p,v"]
        res = _shell.run(argv, timeout=TIMEOUT)
        if res.returncode in (126, 127) or res.timed_out:
            log.warning("cms_scan: %s skipped (rc=%d): %s", host,
                        res.returncode, (res.stderr or "")[:200])
            continue
        for row in parse_droopescan_output(res.stdout, host, cms):
            if row["kind"] == "tech":
                findings.append(Finding(
                    hostname=host, category="INFO", kind="tech",
                    value=row["value"], raw_json=json.dumps(row["raw"])))
            elif row["kind"] == "cms_url":
                findings.append(Finding(
                    hostname=host, category="INFO", kind="cms_url",
                    value=row["value"], service_url=row["url"],
                    raw_json=json.dumps(row["raw"])))
            else:
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="cms_note",
                    value=row["value"], raw_json=json.dumps(row["raw"])))
    (workdir / f"cms_scan-{SAFE.sub('-', 'cms')}.txt").write_text(
        f"cms_hosts={len(candidates)} attempted={attempted} "
        f"findings={len(findings)}\n", encoding="utf-8")
    log.info("cms_scan: %d CMS hosts, %d findings",
             len(candidates), len(findings))
    return findings
