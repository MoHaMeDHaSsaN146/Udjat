"""P3: per-target scan isolation for collectors.

A project can hold several targets and runs one scan per target, but every
collector used to read all hosts of the project (db.list_hostnames), so a scan
of api.example.test also crawled and probed www.example.test.

Rules:
- A scan whose target is the project's main root covers that host and every
  host below it (``*.root``).
- A scan whose target is a specific host (subdomain, URL host, IP) covers only
  that host.
- A scan without a target, or a caller with no scan context, keeps the old
  behaviour: every host in the project.
"""

from __future__ import annotations

import sqlite3
import urllib.parse

from app import db


def target_hostname(value: str | None) -> str:
    """Hostname part of a target string (domain, URL, host:port), else ''."""
    raw = str(value or "").strip().lower()
    if not raw:
        return ""
    try:
        if "://" in raw:
            host = urllib.parse.urlsplit(raw).hostname or ""
        else:
            host = urllib.parse.urlsplit("//" + raw).hostname or ""
    except ValueError:
        return ""
    return host.strip(".").lower()


def hosts_for_target(hosts: list[str], target_host: str,
                     allow_subdomains: bool) -> list[str]:
    """Hosts that belong to one target (the target itself, plus subdomains)."""
    wanted = target_host.strip(".").lower()
    if not wanted:
        return list(hosts)
    out: list[str] = []
    for host in hosts:
        name = str(host or "").strip().lower().strip(".")
        if name == wanted:
            out.append(host)
        elif allow_subdomains and name.endswith("." + wanted):
            out.append(host)
    return out


def _ctx_scan_id() -> int | None:
    import sys
    runtime = sys.modules.get("app.runtime")
    if runtime is None:
        return None
    try:
        ctx = runtime.current.get() or {}
    except (AttributeError, ValueError):
        return None
    try:
        value = ctx.get("scan_id")
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def scan_target(project, scan_id: int | None = None) -> str:
    """The recorded target of this scan, or '' when the scan has none.

    Deliberately no fallback to project.root_target: a scan row without a
    target (or no scan context at all) keeps the old all-hosts behaviour.
    """
    try:
        sid = scan_id if scan_id is not None else _ctx_scan_id()
        if sid is None:
            return ""
        row = db.get_scan(project.db_path, int(sid))
        if row and row.get("target"):
            return str(row["target"])
    except (OSError, ValueError, sqlite3.Error):
        pass
    return ""


def scan_hostnames(project, scan_id: int | None = None) -> list[str]:
    """Hosts this scan may work on — all project hosts for a root scan."""
    hosts = db.list_hostnames(project.db_path)
    try:
        target = target_hostname(scan_target(project, scan_id))
        if not target:
            return hosts
        main_root = target_hostname(db.get_meta(project.db_path, "root_target"))
        allow_subdomains = (not main_root) or target == main_root
        picked = hosts_for_target(hosts, target, allow_subdomains)
        if picked:
            return picked
        return [target]
    except (OSError, ValueError, sqlite3.Error):
        return hosts


__all__ = ["hosts_for_target", "scan_hostnames", "scan_target",
           "target_hostname"]
