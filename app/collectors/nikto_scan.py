"""nikto_scan: opt-in read-only web-server configuration scan.

The Debian nikto build on the authorized host has no working JSON writer
(`-Format json -o` produced no file, checked 2026-12-06), so this collector
parses nikto's stable text lines:
``+ [007352] /: message``. Every request rides the metered gateway
(`-useproxy`); `-ask no` answers its update prompt non-interactively.

Opt-in only: nikto is noisy and slow relative to the default passive checks.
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
from app.normalize import endpoint_path as _norm_path
from app.scope import urlopen as target_urlopen

log = logging.getLogger(__name__)

MAX_HOSTS = 5
MAX_ROWS = 120
TIMEOUT = 300
UA = "Mozilla/5.0 (Udjat nikto_scan)"
SAFE = re.compile(r"[^a-z0-9_.-]+")

_ITEM_RE = re.compile(r"^\+\s+\[(\d+)\]\s+(\S+?):\s*(.+)$")
_SERVER_RE = re.compile(r"^\+\s+Server:\s*(.+)$", re.I)


def parse_nikto_text(text: str) -> list[dict]:
    """Pure parser: nikto text output -> item rows (and the Server banner)."""
    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for line in (text or "").splitlines():
        line = line.strip()
        server = _SERVER_RE.match(line)
        if server:
            banner = server.group(1).strip()
            if banner and ("server", banner) not in seen:
                seen.add(("server", banner))
                rows.append({"kind": "tech", "value": banner[:300],
                             "raw": {"source": "nikto"}})
            continue
        item = _ITEM_RE.match(line)
        if not item:
            continue
        item_id, path, message = item.groups()
        key = (item_id, message)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"kind": "nikto", "id": item_id, "path": path.strip(),
                     "message": message.strip()[:300],
                     "raw": {"id": item_id, "path": path.strip(),
                             "source": "nikto"}})
        if len(rows) >= MAX_ROWS:
            break
    return rows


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


def _alive_hosts(project: Project) -> list[str]:
    try:
        summary = db.host_finding_summary(project.db_path)
    except (OSError, ValueError):
        summary = []
    alive = [row["hostname"] for row in summary if row["status"] == "alive"]
    if alive:
        return alive[:MAX_HOSTS]
    return (db.list_hostnames(project.db_path) or [project.root_target])[:MAX_HOSTS]


def run(project: Project, workdir: Path) -> list[Finding]:
    findings: list[Finding] = []
    attempted = 0
    unparsed = 0
    for host in _alive_hosts(project):
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("nikto_scan: out-of-scope host skipped: %s", exc)
            continue
        base = _base_for(host)
        if base is None:
            continue
        argv = ["nikto", "-h", base, "-nointeractive", "-ask", "no",
                "-maxtime", "90s", "-Tuning", "123b"]
        attempted += 1
        res = _shell.run(argv, timeout=TIMEOUT)
        if res.returncode in (126, 127) or res.timed_out:
            log.warning("nikto_scan: %s skipped (rc=%d): %s", host,
                        res.returncode, (res.stderr or "")[:200])
            continue
        rows = parse_nikto_text(res.stdout)
        if not rows and (res.stdout or "").strip():
            # nikto produced output but nothing matched the item grammar: a
            # format change would otherwise read as "clean host" (P12).
            unparsed += 1
            log.warning("nikto_scan: %s produced %d bytes of unparsed output",
                        host, len(res.stdout))
        for row in rows:
            if row["kind"] == "tech":
                findings.append(Finding(
                    hostname=host, category="INFO", kind="tech",
                    value=row["value"], raw_json=json.dumps(row["raw"])))
                continue
            path = _norm_path(row["path"]) if row["path"].startswith("/") else "/"
            findings.append(Finding(
                hostname=host, category="CONFIG", kind="nikto",
                value=(f"{host}{path} nikto [{row['id']}]: "
                       f"{row['message']}")[:300],
                endpoint_path=path,
                raw_json=json.dumps({**row["raw"], "host": host})))
    (workdir / "nikto_scan.txt").write_text(
        f"hosts={len(_alive_hosts(project))} attempted={attempted} "
        f"findings={len(findings)} unparsed_output_hosts={unparsed}\n",
        encoding="utf-8")
    if unparsed:
        from app.runtime import mark_outcome

        mark_outcome("partial", f"nikto_scan: {unparsed} host(s) returned output "
                                f"the parser did not understand — coverage "
                                f"incomplete, not clean")
    log.info("nikto_scan: %d hosts attempted, %d rows (%d unparsed)",
             attempted, len(findings), unparsed)
    return findings
