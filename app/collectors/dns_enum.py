"""dns_enum: dnsx first, stdlib socket fallback. Passive — no scope check needed."""

from __future__ import annotations
from app.budget_io import dns_call as budget_dns_call

import json
import logging
import socket
from pathlib import Path

from app import db
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)


def _via_dnsx(hosts: list[str], workdir: Path) -> list[Finding] | None:
    infile = workdir / "dns_input.txt"
    infile.write_text("\n".join(hosts) + "\n", encoding="utf-8")
    res = _shell.run(
        ["dnsx", "-l", str(infile), "-json", "-a", "-resp"], timeout=300
    )
    if res.missing_binary:
        log.warning("dnsx not on PATH — %s", res.stderr)
        return None
    if res.timed_out or res.returncode != 0:
        # A blocked/failed dnsx writes an empty stdout.  Returning [] here
        # disabled the stdlib fallback for every scan (the TrueLayer round got
        # zero records and no fallback); None is the "unavailable" signal.
        log.warning("dnsx unusable (exit %d): %s", res.returncode,
                    (res.stderr or "").strip()[:200])
        return None
    findings: list[Finding] = []
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        host = str(obj.get("host", "")).lower()
        if not host:
            continue
        a = obj.get("a", [])
        findings.append(
            Finding(hostname=host, category="INFO", kind="dns_record",
                    value=f"{host} -> {', '.join(a) if a else 'no-A'}",
                    raw_json=line[:4000])
        )
    return findings


def _via_python(hosts: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for host in hosts:
        try:
            _, _, ips = budget_dns_call(socket.gethostbyname_ex, host)
        except (socket.gaierror, socket.herror, OSError) as exc:
            log.debug("DNS miss %s: %s", host, exc)
            continue
        if ips:
            findings.append(
                Finding(
                    hostname=host, category="INFO", kind="dns_record",
                    value=f"{host} -> {', '.join(ips)}",
                    raw_json=json.dumps({"host": host, "a": ips, "source": "socket"}),
                )
            )
    return findings


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
    log.info("dns_enum: resolving %d hostnames", len(hosts))
    findings = _via_dnsx(hosts, workdir)
    if findings is None:
        findings = _via_python(hosts)
        if not findings:
            # Say it explicitly: the stdlib tier answered NXDOMAIN for every
            # name, so "0 records" is not silently a clean result.
            from app.runtime import mark_outcome
            mark_outcome("note", "dns_enum: dnsx unavailable and the stdlib "
                                 "resolver returned no record for any host")
    log.info("dns_enum: %d records", len(findings))
    return findings
