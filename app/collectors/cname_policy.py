"""cname_policy: record third-party CNAME hosts and fail closed ([7]).

Passive DNS only — no HTTP request, no finding about a weakness.  For every
known host except the project root, resolve the CNAME; when it points at a
known SaaS suffix, write one CONFIG finding (kind ``third_party_cname``) and
add the host to the project's unverified list.

From then on ``scope.check_or_raise`` refuses target requests to that host
until the operator either approves a deny rule or confirms the host is the
target's own.  This collector NEVER writes ``.scope``: the dashboard does that
after an explicit click.

Why the root is skipped: a root target hosted at a provider is the engagement
itself.  Blocking it would remove the whole scan instead of one subdomain.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from app import db, scope, third_party
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_HOSTS = 100


def _resolve(host: str) -> str | None:
    """CNAME target, or None.  LookupError = no resolver installed."""
    from app.collectors import takeover_check

    return takeover_check.resolve_cname(host)


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        hosts = db.list_hostnames(project.db_path) or []
    except (OSError, ValueError):
        hosts = []
    root = str(project.root_target or "").strip().lower().rstrip(".")
    lines = scope.load_scope_lines(project.project_dir)
    findings: list[Finding] = []
    recorded = 0
    checked = 0
    refused = 0
    for host in hosts[:MAX_HOSTS]:
        name = str(host or "").strip().lower().rstrip(".")
        if not name or name == root:
            continue
        state = third_party.scope_state(name, lines)
        if state == "allow_exact":
            continue  # operator already confirmed this host as ours
        if state == "deny":
            refused += 1
            continue  # already excluded from every active test
        try:
            cname = _resolve(name)
        except LookupError:
            log.warning("cname_policy skipped: install dnspython")
            return []
        if not cname:
            continue
        provider = third_party.provider_for(cname)
        if not provider:
            continue
        checked += 1
        if third_party.record(project.project_dir, name, cname, provider,
                              recorded_at=db.now_iso()):
            recorded += 1
        findings.append(Finding(
            hostname=name, category="CONFIG", kind="third_party_cname",
            value=(f"{name} CNAME {cname} ({provider}) — third-party by "
                   f"CNAME; active tests refused until the operator decides"),
            raw_json=json.dumps({"host": name, "cname": cname,
                                 "provider": provider,
                                 "policy": "third_party_unverified"})))
    (workdir / "cname_policy.txt").write_text(
        f"hosts={len(hosts[:MAX_HOSTS])} third_party={checked} "
        f"recorded={recorded}\n", encoding="utf-8")
    if recorded:
        from app.runtime import mark_outcome

        mark_outcome(
            "note",
            f"cname_policy: {recorded} host(s) point at third-party SaaS; "
            f"active tests are refused until the operator approves a deny "
            f"rule or confirms ownership (findings page)")
    log.info("cname_policy: %d third-party of %d hosts (%d recorded)",
             checked, min(len(hosts), MAX_HOSTS), recorded)
    if refused:
        log.debug("cname_policy: %d host(s) already denied", refused)
    return findings
