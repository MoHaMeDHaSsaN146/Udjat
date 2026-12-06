"""wpscan: read-only WordPress enumeration, only on hosts already fingerprinted
as WordPress.

The collector never guesses credentials: `--passwords`, `--wordlist`,
`--username`, `--password` and `--api-token` are forbidden by the shell
profile. It uses passive plugin/theme detection, user enumeration, and the
version banner. Every request rides the metered loopback gateway; without a
gateway the command is refused instead of running unmetered.

Findings: kind=tech for the core version (feeds tech_stack and the watchlist),
kind=wpscan_user (IDENT), kind=wpscan_vuln (CONFIG) for vulnerable components
when a WPScan API token was configured by the operator, and kind=wpscan
(CONFIG) for interesting findings.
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
HOST_DEADLINE = 240
UA = "Mozilla/5.0 (Udjat wpscan)"
SAFE = re.compile(r"[^a-z0-9_.-]+")


def _is_wordpress(rows: list[dict]) -> bool:
    return any("wordpress" in str(row.get("software_name") or "").lower()
               for row in rows)


def _base_for(host: str) -> str | None:
    """First scheme that answers at all; WPScan handles the rest."""
    for scheme in ("https", "http"):
        req = urllib.request.Request(f"{scheme}://{host}/",
                                     headers={"User-Agent": UA})
        try:
            with target_urlopen(req, timeout=12):
                return f"{scheme}://{host}"
        except urllib.error.HTTPError:
            # 401/403/404 still proves something is listening on this scheme.
            return f"{scheme}://{host}"
        except (OSError, ValueError, TimeoutError):
            continue
    return None


def _vulnerable_components(host: str, data: dict) -> list[dict]:
    """Flatten plugin/theme vulnerability lists (empty without an API token)."""
    out: list[dict] = []
    for kind in ("plugins", "themes"):
        section = data.get(kind)
        if not isinstance(section, dict):
            continue
        for slug, info in section.items():
            if not isinstance(info, dict):
                continue
            vulns = info.get("vulnerabilities")
            if not isinstance(vulns, list):
                continue
            version = str(info.get("version") or "")
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                title = str(vuln.get("title") or vuln.get("name") or "")[:200]
                if not title:
                    continue
                out.append({
                    "category": "CONFIG",
                    "kind": "wpscan_vuln",
                    "value": (f"WordPress {kind[:-1]} {slug} {version}: "
                              f"{title}").strip()[:300],
                    "raw": {"host": host, "component": slug,
                            "component_type": kind[:-1], "version": version,
                            "title": title,
                            "cve": vuln.get("cve") or vuln.get("references")},
                })
    return out


def parse_wpscan_report(data: object) -> list[dict]:
    """Pure parser: WPScan JSON -> finding dicts (no Finding construction)."""
    if not isinstance(data, dict) or data.get("error"):
        return []
    out: list[dict] = []
    version = data.get("version")
    if isinstance(version, dict):
        number = str(version.get("number") or "").strip()
        if number:
            out.append({
                "category": "INFO", "kind": "tech",
                "value": f"WordPress {number}"[:300],
                "raw": {"source": "wpscan", "version": number,
                        "status": version.get("status"),
                        "release_date": version.get("release_date")},
            })
    users = data.get("users")
    if isinstance(users, dict):
        for login, info in users.items():
            if not str(login or "").strip():
                continue
            out.append({
                "category": "IDENT", "kind": "wpscan_user",
                "value": f"WordPress user enumerated: {login}"[:300],
                "raw": {"host": info.get("url") if isinstance(info, dict) else None,
                        "login": str(login), "source": "wpscan"},
            })
    interesting = data.get("interesting_findings")
    if isinstance(interesting, list):
        for item in interesting:
            if not isinstance(item, dict):
                continue
            text = str(item.get("to_s") or item.get("url") or "").strip()
            if not text:
                continue
            out.append({
                "category": "CONFIG", "kind": "wpscan",
                "value": text[:300],
                "raw": {"type": item.get("type"), "url": item.get("url"),
                        "source": "wpscan"},
            })
    return out


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
    candidates: list[str] = []
    for host in hosts:
        try:
            rows = db.tech_for_host(project.db_path, host)
        except (OSError, ValueError):
            rows = []
        if _is_wordpress(rows):
            candidates.append(host)
    candidates = candidates[:MAX_HOSTS]
    findings: list[Finding] = []
    attempted = 0
    for host in candidates:
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("wpscan: out-of-scope host skipped: %s", exc)
            continue
        base = _base_for(host)
        if base is None:
            continue
        out = workdir / f"wpscan-{SAFE.sub('-', host.lower())}.json"
        argv = ["wpscan", "--url", base, "--format", "json",
                "--output", str(out), "--stealthy", "--disable-tls-checks",
                "--enumerate", "vp,vt,u", "--request-timeout", "10",
                "--connect-timeout", "5"]
        attempted += 1
        res = _shell.run(argv, timeout=HOST_DEADLINE)
        if res.returncode in (126, 127) or res.timed_out:
            log.warning("wpscan: %s skipped (rc=%d): %s", host,
                        res.returncode, (res.stderr or "")[:200])
            continue
        if not out.exists():
            log.debug("wpscan: no report for %s (rc=%d)", host, res.returncode)
            continue
        try:
            report = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            log.debug("wpscan: report unreadable for %s: %s", host, exc)
            continue
        for row in _vulnerable_components(host, report) + parse_wpscan_report(report):
            findings.append(Finding(
                hostname=host, category=row["category"], kind=row["kind"],
                value=row["value"], raw_json=json.dumps(row["raw"])))
    (workdir / "wpscan.txt").write_text(
        f"wordpress_hosts={len(candidates)} attempted={attempted} "
        f"findings={len(findings)}\n", encoding="utf-8")
    log.info("wpscan: %d WordPress hosts, %d findings",
             len(candidates), len(findings))
    return findings
