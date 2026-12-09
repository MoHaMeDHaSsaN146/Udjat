"""graphql_scan: bounded graphql-cop audit of endpoints graphql_detect confirmed.

Detection itself is `graphql_detect`'s job (one `{__typename}` POST per
candidate path). This collector only runs when a confirmed `kind=graphql`
finding exists, so it never probes a host that is not already known to answer
GraphQL. graphql-cop tests schema/configuration exposure (introspection,
suggestions, batching, ...); every request rides the metered gateway (`-x`),
and the shell profile forbids Tor and custom wordlists.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_ENDPOINTS = 5
TIMEOUT = 240
MAX_ROWS = 40

_URL_RE = re.compile(r"https?://[^\s'\"<>]+")


def _confirmed_endpoints(project: Project) -> list[tuple[str, str]]:
    """(hostname, url) for persisted GraphQL confirmations, newest first."""
    rows: list[tuple[str, str]] = []
    try:
        conn = db.get_conn(project.db_path)
        try:
            # findings has no hostname column (host_id -> hosts.hostname).
            # The old query raised "no such column: hostname" and the whole
            # collector disappeared from every scan.
            cursor = conn.execute(
                "SELECT h.hostname, f.value, f.raw_json FROM findings f "
                "JOIN hosts h ON h.id = f.host_id "
                "WHERE f.kind = 'graphql' ORDER BY f.id DESC")
            for hostname, value, raw in cursor.fetchall():
                url = ""
                try:
                    data = json.loads(raw or "{}")
                except (TypeError, ValueError):
                    data = {}
                if isinstance(data, dict):
                    url = str(data.get("url") or "")
                if not url.startswith(("http://", "https://")):
                    match = _URL_RE.search(str(value or ""))
                    url = match.group(0) if match else ""
                if url:
                    rows.append((str(hostname), url))
        finally:
            conn.close()
    except (OSError, ValueError):
        return []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for hostname, url in rows:
        if url in seen:
            continue
        seen.add(url)
        out.append((hostname, url))
    return out


def parse_graphql_cop_report(text: str) -> list[dict]:
    """Pure parser: graphql-cop `-o json` -> only tests whose result is true."""
    payload = (text or "").strip()
    if not payload:
        return []
    # The tool may print a detection line before the JSON array.
    if not payload.startswith("["):
        start = payload.find("\n[")
        payload = payload[start + 1:] if start >= 0 else payload
    try:
        data = json.loads(payload)
    except (TypeError, ValueError):
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for item in data:
        if not isinstance(item, dict) or not item.get("result"):
            continue
        title = str(item.get("title") or "").strip()
        if not title:
            continue
        severity = str(item.get("severity") or "INFO").strip().upper()
        key = (title, severity)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "title": title[:200],
            "severity": severity,
            "description": str(item.get("description") or "")[:300],
            "impact": str(item.get("impact") or "")[:300],
        })
        if len(rows) >= MAX_ROWS:
            break
    return rows


def run(project: Project, workdir: Path) -> list[Finding]:
    endpoints = _confirmed_endpoints(project)[:MAX_ENDPOINTS]
    findings: list[Finding] = []
    attempted = 0
    for hostname, url in endpoints:
        try:
            scope.check_or_raise(hostname, project.project_dir)
        except PermissionError as exc:
            log.warning("graphql_scan: out-of-scope endpoint skipped: %s", exc)
            continue
        attempted += 1
        argv = ["graphql-cop", "-t", url, "-o", "json"]
        res = _shell.run(argv, timeout=TIMEOUT)
        if res.returncode in (126, 127) or res.timed_out:
            log.warning("graphql_scan: %s skipped (rc=%d): %s", hostname,
                        res.returncode, (res.stderr or "")[:200])
            continue
        for row in parse_graphql_cop_report(res.stdout):
            findings.append(Finding(
                hostname=hostname, category="CONFIG", kind="graphql_cop",
                value=(f"GraphQL {row['title']} [{row['severity']}] "
                       f"on {url}")[:300],
                raw_json=json.dumps({"url": url, "severity": row["severity"],
                                     "description": row["description"],
                                     "impact": row["impact"],
                                     "source": "graphql-cop"})))
    (workdir / "graphql_scan.txt").write_text(
        f"confirmed_endpoints={len(endpoints)} attempted={attempted} "
        f"findings={len(findings)}\n", encoding="utf-8")
    log.info("graphql_scan: %d endpoints, %d findings",
             attempted, len(findings))
    return findings
