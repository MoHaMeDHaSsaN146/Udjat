"""tls_scan: deep TLS configuration audit (testssl.sh, sslyze fallback).

Opt-in only: a TLS audit opens many handshakes per host (seconds to minutes),
so it never enters the default plan. Every connection rides the metered
loopback gateway (`testssl.sh --proxy host:port`, `sslyze --https_tunnel URL`).

Both engines report configuration observations (CRYPST), never exploit
attempts: protocols offered, weak ciphers, certificate problems, known TLS
bugs.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.parse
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
UA = "Mozilla/5.0 (Udjat tls_scan)"
SAFE = re.compile(r"[^a-z0-9_.-]+")

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

#: sslyze keys whose presence means "this protocol version is offered".
_SSLYZE_PROTOCOLS = (
    ("ssl_2_0_cipher_suites", "SSLv2", "CRITICAL"),
    ("ssl_3_0_cipher_suites", "SSLv3", "CRITICAL"),
    ("tls_1_0_cipher_suites", "TLS1.0", "MEDIUM"),
    ("tls_1_1_cipher_suites", "TLS1.1", "MEDIUM"),
)


def _base_for(host: str) -> str | None:
    """HTTPS first: a TLS audit only makes sense on a TLS listener."""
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


def parse_testssl_report(data: object) -> list[dict]:
    """Pure parser: testssl --jsonfile-pretty -> actionable severity rows.

    The JSON nests test entries under scanResult / per-target / protocols /
    ciphers / vulnerabilities; every entry has id+severity+finding. OK/INFO
    rows describe a healthy target, and WARN rows usually describe an
    untestable check, so neither becomes a finding.
    """
    rows: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    def walk(node) -> None:
        if len(rows) >= MAX_ROWS:
            return
        if isinstance(node, dict):
            if {"id", "severity", "finding"} <= set(node):
                severity = str(node.get("severity") or "").strip().upper()
                if severity in _SEVERITY_RANK:
                    key = (str(node.get("id")), severity,
                           str(node.get("finding")))
                    if key not in seen:
                        seen.add(key)
                        rows.append({"id": key[0][:80], "severity": severity,
                                     "finding": key[2][:300]})
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data)
    rows.sort(key=lambda row: _SEVERITY_RANK.get(row["severity"], 9))
    return rows


def parse_sslyze_report(data: object) -> list[dict]:
    """Pure parser: sslyze --json_out -> protocol/heartbleed/CCS rows."""
    if not isinstance(data, dict):
        return []
    results = data.get("server_scan_results")
    if not isinstance(results, list):
        return []
    rows: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    def add(row_id: str, severity: str, finding: str) -> None:
        key = (row_id, severity, finding)
        if key in seen or len(rows) >= MAX_ROWS:
            return
        seen.add(key)
        rows.append({"id": row_id, "severity": severity,
                     "finding": finding[:300]})

    for server in results:
        scan = server.get("scan_result") if isinstance(server, dict) else None
        if not isinstance(scan, dict):
            continue
        for key, label, severity in _SSLYZE_PROTOCOLS:
            block = scan.get(key)
            if not isinstance(block, dict) or block.get("status") != "COMPLETED":
                continue
            result = block.get("result")
            if isinstance(result, dict) and result.get("is_tls_version_supported"):
                add(label, severity, f"{label} is supported")
        heartbleed = scan.get("heartbleed")
        result = heartbleed.get("result") if isinstance(heartbleed, dict) else None
        if isinstance(result, dict) and result.get("is_vulnerable_to_heartbleed"):
            add("heartbleed", "CRITICAL", "vulnerable to Heartbleed")
        ccs = scan.get("openssl_ccs_injection")
        result = ccs.get("result") if isinstance(ccs, dict) else None
        if isinstance(result, dict) and result.get("is_vulnerable_to_ccs_injection"):
            add("openssl_ccs", "HIGH", "vulnerable to OpenSSL CCS injection")
    rows.sort(key=lambda row: _SEVERITY_RANK.get(row["severity"], 9))
    return rows


def _engine(base: str, out: Path) -> tuple[list[str], str] | None:
    if _shell.which("testssl.sh"):
        return (["testssl.sh", "--quiet", "--color", "0",
                 "--jsonfile-pretty", str(out), base], "testssl.sh")
    if _shell.which("sslyze"):
        parts = urllib.parse.urlsplit(base)
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = parts.port or 443
        return (["sslyze", "--json_out", str(out), f"{host}:{port}"], "sslyze")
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
    hosts = _alive_hosts(project)
    findings: list[Finding] = []
    attempted = 0
    for host in hosts:
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("tls_scan: out-of-scope host skipped: %s", exc)
            continue
        base = _base_for(host)
        if base is None or not base.startswith("https://"):
            continue
        out = workdir / f"tls-{SAFE.sub('-', host.lower())}.json"
        spec = _engine(base, out)
        if spec is None:
            log.warning("tls_scan: no TLS engine on PATH — skipped")
            return findings
        argv, engine = spec
        attempted += 1
        res = _shell.run(argv, timeout=TIMEOUT)
        if res.returncode in (126, 127) or res.timed_out:
            log.warning("tls_scan: %s skipped for %s (rc=%d): %s",
                        engine, host, res.returncode,
                        (res.stderr or "")[:200])
            continue
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            log.debug("tls_scan: report unreadable for %s: %s", host, exc)
            continue
        rows = (parse_testssl_report(data) if engine == "testssl.sh"
                else parse_sslyze_report(data))
        for row in rows:
            findings.append(Finding(
                hostname=host, category="CRYPST", kind="tls_issue",
                value=(f"{host} TLS {row['id']} [{row['severity']}]: "
                       f"{row['finding']}")[:300],
                raw_json=json.dumps({"host": host, "url": base,
                                     "id": row["id"],
                                     "severity": row["severity"],
                                     "finding": row["finding"],
                                     "source": engine})))
    (workdir / "tls_scan.txt").write_text(
        f"hosts={len(hosts)} attempted={attempted} findings={len(findings)}\n",
        encoding="utf-8")
    log.info("tls_scan: %d hosts attempted, %d findings",
             attempted, len(findings))
    return findings
