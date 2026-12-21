"""graphql_detect: probe common paths, confirm the path answers a `{__typename}` POST.

Detection ONLY: one tiny `{__typename}` POST per candidate path. That probe is
NOT an introspection query: it only proves a GraphQL endpoint answered. Schema
introspection is tested later by the approval-gated graphql-introspection-exposure
check. No schema dump, no mutation testing. Pure HTTP recon (same discipline as
the crawler).
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db, scope
from app.models import Finding, Project

log = logging.getLogger(__name__)

PATHS = ["/graphql", "/api/graphql", "/graphiql", "/v1/graphql",
         "/graphql/console", "/api/v1/graphql", "/query"]
UA = "Mozilla/5.0 (Udjat gapfill)"
TIMEOUT = 12
MAX_HOSTS = 15
HOST_DEADLINE = 45.0  # seconds per host max — tarpits must not stall scans


def _post_json(url: str, payload: dict) -> tuple[int, str]:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"User-Agent": UA, "Content-Type": "application/json",
                 "Accept": "application/json"},
        method="POST")
    # The payload is the fixed {__typename} probe: a read, audited as such.
    req._udjat_mutation = "readonly"
    try:
        with target_urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(100_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read(100_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            return exc.code, ""
    except (OSError, ValueError, TimeoutError):
        return -1, ""


def _base_for(host: str) -> str | None:
    for scheme in ("https", "http"):
        req = urllib.request.Request(f"{scheme}://{host}/",
                                     headers={"User-Agent": UA})
        try:
            with target_urlopen(req, timeout=TIMEOUT):
                return f"{scheme}://{host}"
        except (OSError, ValueError, TimeoutError, urllib.error.HTTPError):
            continue
    return None


def _alive_targets(project: Project) -> list[str]:
    """Probe alive hosts first; when liveness is still unknown (e.g. this
    collector started in the same tier as live_hosts under the parallel
    executor), fall back to ALL known hosts — never silently narrow to root."""
    try:
        summary = db.host_finding_summary(project.db_path)
    except (OSError, ValueError):
        summary = []
    alive = [h["hostname"] for h in summary if h["status"] == "alive"]
    if alive:
        return alive[:MAX_HOSTS]
    return (db.scan_hostnames(project) or [project.root_target])[:MAX_HOSTS]


def run(project: Project, workdir: Path) -> list[Finding]:
    import time

    hosts = _alive_targets(project)
    findings: list[Finding] = []
    checked = 0
    for host in hosts[:MAX_HOSTS]:
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("out-of-scope target skipped: %s", exc)
            continue
        base = _base_for(host)
        if base is None:
            continue
        deadline = time.monotonic() + HOST_DEADLINE
        for path in PATHS:
            if time.monotonic() > deadline:
                log.info("graphql_detect: host deadline hit on %s", host)
                break
            url = base + path
            code, body = _post_json(url, {"query": "{__typename}"})
            if code == -1:
                continue
            low = body.lower()
            try:
                payload = json.loads(body)
            except ValueError:
                payload = {}
            if code == 200 and isinstance(payload, dict) and isinstance(payload.get("data"), dict) and isinstance(payload["data"].get("__typename"), str):
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="graphql",
                    value=(f"GraphQL endpoint {url} (typename probe answered "
                           f"{code}; introspection not tested)"),
                    raw_json=json.dumps({"url": url, "status": code,
                                         "snippet": body[:300]})))
                break  # one confirmed endpoint per host is enough
            checked += 1
    (workdir / "graphql_probe.txt").write_text(
        f"hosts={min(len(hosts), MAX_HOSTS)} non_graphql_probes={checked} "
        f"confirmed={len(findings)}\n", encoding="utf-8")
    log.info("graphql_detect: %d confirmed endpoints", len(findings))
    return findings
