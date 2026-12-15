"""content_discovery: bounded path discovery with feroxbuster (dirsearch fallback).

Opt-in only: path brute force is noisy and the default plan already has the
crawler, form/menu routes and param_discovery. Every request rides the metered
gateway (`feroxbuster -p`, `dirsearch --proxy`), and both engines are read-only
GET discovery.

Outputs become `endpoint` findings (endpoint_source=content_discovery) so the
crawler's merged surface, param_discovery and the graph see the same rows.
"""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.config import WORDLISTS_DIR
from app.models import Finding, Project
from app.normalize import endpoint_path as _norm_path
from app.scope import urlopen as target_urlopen

log = logging.getLogger(__name__)

MAX_HOSTS = 10
MAX_ROWS = 200
TIMEOUT = 300
RATE = 20
THREADS = 4
#: Ceiling on how many hosts one run may raise through UDJAT_CONTENT_MAX_HOSTS.
HOST_CAP_LIMIT = 200
UA = "Mozilla/5.0 (Udjat content_discovery)"
SAFE = re.compile(r"[^a-z0-9_.-]+")
KEEP_STATUS = {200, 204, 301, 302, 307, 401, 403}


def _wordlist() -> Path | None:
    for candidate in (WORDLISTS_DIR / "dirs" / "dirs.txt",
                      WORDLISTS_DIR / "dirs" / "common.txt"):
        if candidate.exists():
            return candidate
    return None


def parse_feroxbuster_report(text: str) -> list[dict]:
    """Pure parser: feroxbuster --json NDJSON -> {url,status} rows."""
    rows: list[dict] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict) or item.get("type") != "response":
            continue
        url = str(item.get("url") or "")
        status = item.get("status")
        if not url or url in seen or not isinstance(status, int):
            continue
        if status not in KEEP_STATUS:
            continue
        seen.add(url)
        rows.append({"url": url, "status": status, "source": "feroxbuster"})
        if len(rows) >= MAX_ROWS:
            break
    return rows


def parse_dirsearch_report(text: str) -> list[dict]:
    """Pure parser: dirsearch --format=json -> {url,status} rows."""
    try:
        data = json.loads(text or "{}")
    except (TypeError, ValueError):
        return []
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return []
    rows: list[dict] = []
    seen: set[str] = set()
    for item in results:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        status = item.get("status")
        if not url or url in seen or not isinstance(status, int):
            continue
        if status not in KEEP_STATUS:
            continue
        seen.add(url)
        rows.append({"url": url, "status": status, "source": "dirsearch"})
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


def _limits(project: Project) -> tuple[int, int]:
    """(max_hosts, requests_per_second) for this project.

    The old constants (10 hosts, 20 req/s) ignored the project's saved target
    budget: a programme that allows 1 req/s still got a 20 req/s bruteforce,
    and a 70-host scope had directories on only 10 hosts (measured
    2026-12-14 on coindcx-vdp/bitoasis-vdp). The engine rate is now capped by
    the project's configured rate, and the host cap follows
    UDJAT_CONTENT_MAX_HOSTS for large scopes (default MAX_HOSTS).
    """
    rate = float(RATE)
    try:
        from app import target_budget
        rate = float(target_budget.get(project).get("rate") or rate)
    except (ValueError, TypeError, OSError):
        pass
    per_second = max(1, min(RATE, int(rate)))
    try:
        cap = int(os.environ.get("UDJAT_CONTENT_MAX_HOSTS", MAX_HOSTS))
    except ValueError:
        cap = MAX_HOSTS
    return max(1, min(HOST_CAP_LIMIT, cap)), per_second


def _engine(base: str, out: Path, words: Path,
            rate: int = 1) -> tuple[list[str], str] | None:
    if _shell.which("feroxbuster"):
        return ([
            "feroxbuster", "-u", base, "-w", str(words), "--json",
            "-o", str(out), "-t", str(THREADS), "-d", "1",
            "--rate-limit", str(max(1, int(rate))), "--no-state", "--quiet",
            "--status-codes", "200,204,301,302,307,401,403",
        ], "feroxbuster")
    if _shell.which("dirsearch"):
        return ([
            "dirsearch", "-u", base, "-w", str(words),
            "--format=json", "-o", str(out), "-t", str(THREADS),
            "--exclude-status=404", "--no-color",
        ], "dirsearch")
    return None


def _alive_hosts(project: Project, cap: int = MAX_HOSTS) -> list[str]:
    try:
        summary = db.host_finding_summary(project.db_path)
    except (OSError, ValueError):
        summary = []
    alive = [row["hostname"] for row in summary if row["status"] == "alive"]
    if alive:
        return alive[:cap]
    return (db.list_hostnames(project.db_path) or [project.root_target])[:cap]


def run(project: Project, workdir: Path) -> list[Finding]:
    words = _wordlist()
    if words is None:
        log.warning("content_discovery: no directory wordlist under %s",
                    WORDLISTS_DIR)
        return []
    findings: list[Finding] = []
    attempted = 0
    cap, rate = _limits(project)
    for host in _alive_hosts(project, cap):
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("content_discovery: out-of-scope host skipped: %s", exc)
            continue
        base = _base_for(host)
        if base is None:
            continue
        spec = _engine(base, workdir / f"content-{SAFE.sub('-', host)}.json",
                       words, rate)
        if spec is None:
            log.warning("content_discovery: no engine on PATH — skipped")
            return findings
        argv, engine = spec
        attempted += 1
        res = _shell.run(argv, timeout=TIMEOUT)
        if res.returncode in (126, 127) or res.timed_out:
            log.warning("content_discovery: %s skipped for %s (rc=%d): %s",
                        engine, host, res.returncode,
                        (res.stderr or "")[:200])
            continue
        out = Path(argv[argv.index("-o") + 1])
        try:
            text = out.read_text(encoding="utf-8", errors="replace")
        except OSError:
            log.debug("content_discovery: no report for %s (%s)", host, engine)
            continue
        rows = (parse_feroxbuster_report(text) if engine == "feroxbuster"
                else parse_dirsearch_report(text))
        for row in rows:
            path = _norm_path(row["url"])
            findings.append(Finding(
                hostname=host, category="INFO", kind="endpoint",
                value=(host + path)[:300], endpoint_path=path,
                endpoint_source="content_discovery",
                service_url=row["url"],
                raw_json=json.dumps({"status": row["status"],
                                     "engine": engine,
                                     "url": row["url"]})))
    (workdir / "content_discovery.txt").write_text(
        f"hosts={len(_alive_hosts(project, cap))} attempted={attempted} "
        f"findings={len(findings)} rate={rate} cap={cap}\n",
        encoding="utf-8")
    log.info("content_discovery: %d hosts attempted, %d rows",
             attempted, len(findings))
    return findings
