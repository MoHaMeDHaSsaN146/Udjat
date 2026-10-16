"""broken_links_check: dangling outbound references (cheap reuse, no crawl).

Depends on crawler (Tier 2). Two inputs, both already in the DB — no new
crawling, and no new page fetches at all:
(a) external-looking hostnames js_analysis already recorded as `unconfirmed`
    (Hard Rule 6 handling), and
(b) the project's own discovered subdomains (dangling-subdomain pattern).
For each: DNS resolution; NXDOMAIN (or a CNAME to a deprovisioned cloud
resource per takeover_check's fingerprints) -> kind=dangling_link (CONFIG),
with "where linked from" taken from relationships evidence / the
external_ref finding's referred_by. Complements takeover_check (own
subdomains' CNAMEs) from the outbound-reference angle. Skips anything
takeover_check already flagged — never duplicates rows.
DNS-only like dns_enum, so no scope check (same precedent).
"""

from __future__ import annotations
from app.budget_io import dns_call as budget_dns_call

import json
import logging
import socket
from pathlib import Path

from app import db
from app.collectors import takeover_check
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_HOSTS = 100


def _resolves(host: str) -> bool | None:
    try:
        budget_dns_call(socket.gethostbyname_ex, host)
        return True
    except socket.gaierror as exc:
        return False if exc.errno == socket.EAI_NONAME else None
    except OSError:
        return None


def _cname_of(host: str) -> str | None:
    try:
        import dns.resolver
    except ImportError:
        return None
    try:
        answers = budget_dns_call(dns.resolver.resolve, host, "CNAME", lifetime=8)
        for rdata in answers:
            return str(rdata.target).rstrip(".")
    except Exception:  # noqa: BLE001 - no CNAME is the common case, not error
        pass
    return None


def _linked_from(db_path: Path, hostname: str) -> str:
    """Where was this hostname referenced? source + evidence snippet."""
    try:
        for r in db.list_relationships(db_path):
            if r.get("target_host") == hostname:
                ev = str(r.get("evidence") or "")[:120]
                return f"{r.get('source_host')} ({r.get('relation_kind')}: {ev})"
    except (OSError, ValueError) as exc:
        log.debug("broken_links: relationship read failed: %s", exc)
    return "unknown referrer"


def _already_flagged(db_path: Path, hostname: str) -> bool:
    conn = db.get_conn(db_path)
    try:
        row = conn.execute(
            "SELECT 1 FROM findings WHERE host_id=(SELECT id FROM hosts "
            "WHERE hostname=?) AND scan_id=? AND kind IN ('takeover','dangling_link') LIMIT 1",
            (hostname, db.current_scan_id(db_path))).fetchone()
        return row is not None
    except Exception as exc:  # noqa: BLE001 - read helper, never fatal
        log.debug("broken_links: flagged-check failed: %s", exc)
        return False
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 - never fail on close
            pass


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        summary = db.host_finding_summary(project.db_path)
    except (OSError, ValueError) as exc:
        log.warning("broken_links_check host read failed: %s", exc)
        return []
    unconfirmed = [h["hostname"] for h in summary if h["status"] == "unknown"]
    own_subs = [h["hostname"] for h in summary
                if h["hostname"].endswith("." + project.root_target.lower())]
    candidates = list(dict.fromkeys(unconfirmed + own_subs))[:MAX_HOSTS]
    if not candidates:
        log.info("broken_links_check: no unconfirmed/subdomain references")
        return []
    findings: list[Finding] = []
    for host in candidates:
        if _already_flagged(project.db_path, host):
            continue
        resolved = _resolves(host)
        if resolved is None:
            continue
        if resolved:
            cname = _cname_of(host)
            matched = takeover_check.match_fingerprint(cname) if cname else None
            if not matched or not takeover_check.service_gone(cname, matched[1]):
                continue
            why = f"CNAME {cname} ({matched[0]}) looks unclaimed"
        else:
            why = "NXDOMAIN — reference points nowhere"
        findings.append(Finding(
            hostname=host, category="CONFIG", kind="dangling_link",
            value=f"dangling reference {host} ({why}), linked from "
                  f"{_linked_from(project.db_path, host)}"[:400],
            raw_json=json.dumps({"host": host, "reason": why,
                                 "referred_by": _linked_from(project.db_path, host)[:200]})))
    log.info("broken_links_check: %d dangling references", len(findings))
    return findings
