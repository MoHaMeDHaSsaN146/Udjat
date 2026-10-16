"""port_scan: naabu for fast discovery, then nmap -sV for service versions.

Active-ish (noisier than passive enum) → scope.check_or_raise per host FIRST
(Hard Rule 1); refusals are logged and skipped, never silent. Writes:
- tech_stack rows (service+version → feeds the cross-project watchlist), and
- findings rows (category CONFIG, kind open_port).
CDN-aware: if cdn_detect already fingerprinted the host (tech "cdn:*"), the
finding says the scanned IP is the CDN edge, not the origin.
Missing binaries (naabu/nmap) → stdlib connect-scan fallback over common
ports, clearly sourced as such.
"""

from __future__ import annotations

import json
import logging
import re
import socket
from app.budget_io import tcp_connection
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_HOSTS = 10

# 14.6: naabu covers top-1000 by default (was top-100). Full-range stays
# opt-in via UDYAT_FULL_PORTS=1 — a full sweep is loud and slow, so it must
# be a deliberate choice, never the default.
NAABU_TOP_PORTS = 1000

# Cheap, single-shot NSE scripts run with every nmap pass. The vuln script
# is an opt-in EXAMPLE (UDYAT_NMAP_VULN=1), not a default — vuln scripts are
# louder and version-sensitive.
NMAP_DEFAULT_SCRIPTS = "http-title,http-headers,ssl-cert"
NMAP_VULN_SCRIPT = "http-vuln-cve2017-5638"


def _full_range() -> bool:
    import os
    return os.environ.get("UDYAT_FULL_PORTS", "").strip().lower() in ("1", "true", "yes")


def _vuln_scripts() -> bool:
    import os
    return os.environ.get("UDYAT_NMAP_VULN", "").strip().lower() in ("1", "true", "yes")


def _targets(project: Project) -> list[str]:
    """Alive hosts first (a dead host's filtered ports just burn timeouts).
    When liveness is still unknown (same-tier race with live_hosts under the
    parallel executor), use all known hosts — never silently narrow."""
    try:
        summary = db.host_finding_summary(project.db_path)
    except (OSError, ValueError):
        summary = []
    alive = [h["hostname"] for h in summary if h["status"] == "alive"]
    if alive:
        return alive[:MAX_HOSTS]
    return (db.list_hostnames(project.db_path) or [project.root_target])[:MAX_HOSTS]
# stdlib fallback coverage when naabu is absent (most-targeted ports).
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
                993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
                27017, 5000, 8000, 8888, 9200]
CONNECT_TIMEOUT = 1.0  # open ports answer instantly; filtered ones just burn this


def _naabu(hosts: list[str], workdir: Path) -> dict[str, list[int]] | None:
    """Returns {host: [ports]} or None if naabu is missing."""
    infile = workdir / "portscan_targets.txt"
    infile.write_text("\n".join(hosts) + "\n", encoding="utf-8")
    if _full_range():
        cmd = ["naabu", "-list", str(infile), "-silent", "-json", "-ports", "-"]
        log.warning("port_scan: FULL port range requested (UDYAT_FULL_PORTS=1)")
    else:
        cmd = ["naabu", "-list", str(infile), "-silent", "-json",
               "-top-ports", str(NAABU_TOP_PORTS)]
    res = _shell.run(cmd, timeout=3600 if _full_range() else 900)
    if res.missing_binary:
        log.warning("naabu not on PATH — %s", res.stderr)
        return None
    found: dict[str, list[int]] = {}
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        host = str(obj.get("host", "") or obj.get("ip", "")).lower()
        port = obj.get("port")
        if host and isinstance(port, int):
            found.setdefault(host, []).append(port)
    return found


def _nmap_versions(host: str, ports: list[int]) -> list[tuple[int, str, str, str]]:
    """nmap -sV over known-open ports. Returns [(port, service, version, script_evidence)].

    Script output (|_http-title: ...) is captured as evidence, bounded —
    it is detection detail, not a separate finding per script line.
    """
    if not ports:
        return []
    scripts = NMAP_DEFAULT_SCRIPTS
    if _vuln_scripts():
        scripts += "," + NMAP_VULN_SCRIPT
        log.warning("port_scan: opt-in vuln script %s enabled for %s",
                    NMAP_VULN_SCRIPT, host)
    res = _shell.run(["nmap", "-sV", "--open", "--script", scripts,
                      "-p", ",".join(map(str, ports)), host], timeout=600)
    if res.missing_binary:
        log.warning("nmap not on PATH — %s", res.stderr)
        return [(p, "unknown", "", "") for p in ports]
    current: list | None = None
    out: list[tuple[int, str, str, str]] = []
    extras: dict[int, list[str]] = {}
    for line in res.stdout.splitlines():
        m = re.match(r"^(\d+)/tcp\s+open\s+(\S+)\s*(.*)$", line.strip())
        if m:
            current = [int(m.group(1)), m.group(2), m.group(3).strip()[:100]]
            out.append(current)
            continue
        sm = re.match(r"^\|\s*_?([^:]+):\s*(.*)$", line.strip())
        if sm and current is not None:
            extras.setdefault(current[0], []).append(
                f"{sm.group(1).strip()}: {sm.group(2).strip()}"[:200])
    if not out:
        return [(p, "unknown", "", "") for p in ports]
    return [(port, svc, ver, "; ".join(extras.get(port, []))[:500])
            for port, svc, ver in out]


def _stdlib_scan(host: str) -> list[int]:
    import concurrent.futures

    open_ports: list[int] = []

    def probe(port: int) -> int | None:
        try:
            with tcp_connection((host, port), timeout=CONNECT_TIMEOUT):
                return port
        except (OSError, socket.timeout):
            return None

    from contextvars import copy_context
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        jobs = [pool.submit(copy_context().run, probe, port) for port in COMMON_PORTS]
        for result in (job.result() for job in jobs):
            if result is not None:
                open_ports.append(result)
    return sorted(open_ports)


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = _targets(project)
    in_scope: list[str] = []
    for h in hosts:
        try:
            scope.check_or_raise(h, project.project_dir)
            in_scope.append(h)
        except PermissionError as exc:
            log.warning("port_scan refusing out-of-scope host: %s", exc)
    if not in_scope:
        return []

    found = _naabu(in_scope, workdir)
    stdlib = found is None
    if stdlib:
        # Explicitly degraded coverage — a 29-port connect scan is NOT a
        # naabu top-1000 + nmap -sV equivalent; findings carry the marker.
        log.warning("port_scan: stdlib fallback (%d ports) — degraded coverage, "
                    "verify on Kali with naabu+nmap", len(COMMON_PORTS))
    findings: list[Finding] = []
    for host in in_scope:
        cdn = next((t for t in db.tech_for_host(project.db_path, host)
                    if t["software_name"].lower().startswith("cdn:")), None)
        edge_note = (f" — scanned IP is the {cdn['software_name']} edge, "
                     f"not the origin" if cdn else "")
        ports = found.get(host, []) if found is not None else _stdlib_scan(host)
        if found is not None and ports:
            services = _nmap_versions(host, ports)
        else:
            services = [(p, "unknown", "", "") for p in ports]
            if found is not None:
                log.info("port_scan: naabu found no ports on %s", host)
        for port, service, version, script_ev in services:
            label = f"{service}" + (f" {version}" if version else "")
            raw: dict = {
                "host": host, "port": port, "service": service,
                "version": version,
                "source": "stdlib-connect" if stdlib else "naabu+nmap",
                "cdn_edge": bool(cdn)}
            if script_ev:
                raw["script_evidence"] = script_ev
            if stdlib:
                raw["coverage"] = (f"degraded: {len(COMMON_PORTS)}-port stdlib "
                                   "connect scan, no service fingerprinting")
            findings.append(Finding(
                hostname=host, category="CONFIG", kind="open_port",
                value=f"{host}:{port}/{service}{edge_note}",
                raw_json=json.dumps(raw)))
            if service != "unknown":
                findings.append(Finding(
                    hostname=host, category="INFO", kind="tech",
                    value=f"{service} {version}".strip(),
                    raw_json=json.dumps({
                        "software": service, "version": version or None,
                        "source": "nmap" if not stdlib else "port-guess"})))
    log.info("port_scan: %d open ports on %d in-scope hosts (stdlib=%s)",
             len([f for f in findings if f.kind == "open_port"]),
             len(in_scope), stdlib)
    return findings
