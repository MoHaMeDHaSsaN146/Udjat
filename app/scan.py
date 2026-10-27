"""Scan orchestrator: project setup, parallel dependency tiers, DB persistence,
then the playbook engine (suggest-only) and the watchlist upsert.

Passive recon collectors need no scope match to RUN, but the target must
always come from the operator (CLI --target). Never crawl off-domain
silently (collectors enforce this individually). nuclei_scan is ACTIVE and
opt-in only (never in DEFAULT_ORDER) — it scope-checks every host itself.
port_scan is active-ish: it scope-checks every host itself (Hard Rule 1).

Resumption: each finished collector writes a scan_checkpoints row. Re-running
run_scan() with the same scan_id (CLI --resume) skips collectors already
marked done instead of restarting from zero.
Scheduled re-scanning (project_meta schedule=off|daily|weekly) is driven by
app/scheduler.py, which calls run_scan() like any manual trigger.
"""

from __future__ import annotations

import concurrent.futures
import inspect
import json
import logging
import re
import sqlite3
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app import crawl_modes, db, inputs, scope
from app.inputs import GENERIC_FORM_NAMES, STRONG_FORM_PARAMS
from app.collectors import (
    broken_links_check,
    cdn_bypass,
    cdn_detect,
    cloud_storage_recon,
    crawler,
    dns_enum,
    dns_recon,
    favicon_cms,
    github_actions_audit,
    github_recon,
    graphql_detect,
    js_analysis,
    live_hosts,
    mail_hygiene,
    nuclei_scan,
    osint_dorks,
    osint_emails,
    osint_metadata,
    param_discovery,
    port_scan,
    saas_tool_detect,
    screenshot,
    subdomain_enum,
    takeover_check,
    tech_fingerprint,
    waf_detect,
    wayback_urls,
)
from app.config import PROJECTS_DIR
from app.models import Finding, Project

log = logging.getLogger(__name__)

CollectorFn = Callable[[Project, Path], list[Finding]]
ProgressFn = Callable[[str, str, Optional[dict]], None]  # (name, started|finished, info)

COLLECTORS: dict[str, CollectorFn] = {
    "subdomain_enum": subdomain_enum.run,
    "live_hosts": live_hosts.run,
    "dns_enum": dns_enum.run,
    "crawler": crawler.run,
    # Dual-mode rule: observe every discovered route anonymously AND as the
    # bound session, so login-gated pages are data instead of blind spots.
    "crawl_modes": crawl_modes.run,
    "js_analysis": js_analysis.run,
    "cdn_detect": cdn_detect.run,
    "port_scan": port_scan.run,
    "graphql_detect": graphql_detect.run,
    "param_discovery": param_discovery.run,
    "tech_fingerprint": tech_fingerprint.run,
    "waf_detect": waf_detect.run,
    "github_recon": github_recon.run,
    "cloud_storage_recon": cloud_storage_recon.run,
    "takeover_check": takeover_check.run,
    "wayback_urls": wayback_urls.run,
    "screenshot": screenshot.run,
    "favicon_cms": favicon_cms.run,
    "dns_recon": dns_recon.run,
    "osint_dorks": osint_dorks.run,
    "osint_emails": osint_emails.run,
    "osint_metadata": osint_metadata.run,
    "cdn_bypass": cdn_bypass.run,
    "broken_links_check": broken_links_check.run,
    "github_actions_audit": github_actions_audit.run,
    "saas_tool_detect": saas_tool_detect.run,
    "mail_hygiene": mail_hygiene.run,
    # Active (sends probes) — opt-in via --collectors, never a default.
    "nuclei_scan": nuclei_scan.run,
}

# app/scan.py — replaces DEFAULT_ORDER as the source of truth
COLLECTOR_DEPS: dict[str, set[str]] = {
    # Tier 0 — need only root_target + scope, nothing else has run yet
    "subdomain_enum": set(),
    "github_recon": set(),             # project.root_target only, no host dep at all

    # Tier 1 — need subdomain_enum's hosts persisted (db.list_hostnames)
    "live_hosts": {"subdomain_enum"},
    "dns_enum": {"subdomain_enum"},
    "crawler": {"subdomain_enum"},
    "crawl_modes": {"crawler"},
    "tech_fingerprint": {"subdomain_enum"},
    "waf_detect": {"subdomain_enum"},
    "cloud_storage_recon": {"subdomain_enum"},
    "takeover_check": {"subdomain_enum"},
    "graphql_detect": {"subdomain_enum"},

    # Tier 2 — need live_hosts' alive/dead status (db.host_finding_summary)
    # or crawler's endpoints (db.list_endpoints)
    "cdn_detect": {"live_hosts"},
    "js_analysis": {"crawler"},
    "param_discovery": {"crawler"},

    # Tier 3 — port_scan reads cdn_detect's tech_stack rows to label the
    # scanned IP as CDN-edge vs origin (see port_scan.py's own docstring:
    # "CDN-aware: if cdn_detect already fingerprinted the host...")
    "port_scan": {"cdn_detect"},
}

COLLECTOR_DEPS.update({
    # Tier 0 — no host dependency, same class as github_recon
    "osint_dorks": set(),
    "osint_emails": set(),
    "github_actions_audit": set(),  # own repo search, GitHub API only
    "mail_hygiene": set(),  # root-domain DNS TXT only

    # Tier 1 — need subdomain_enum's hosts persisted
    "wayback_urls": {"subdomain_enum"},

    # Tier 2 — need live_hosts' alive/dead status, or crawler's endpoints,
    # or dns_enum's A records already persisted
    "screenshot": {"live_hosts"},
    "favicon_cms": {"live_hosts"},
    "saas_tool_detect": {"live_hosts"},
    "osint_metadata": {"crawler"},
    "dns_recon": {"dns_enum"},
    "broken_links_check": {"js_analysis", "takeover_check"},

    # Tier 3 — needs cdn_detect's tech_stack CDN tags, same tier as port_scan
    "cdn_bypass": {"cdn_detect"},
})
# nuclei_scan stays opt-in, never in the default graph. If selected, treat
# it as depending on {"live_hosts"} — same tier as cdn_detect.
OPT_IN_DEPS: dict[str, set[str]] = {
    "nuclei_scan": {"live_hosts"},
}

PERF_PROFILES = {"low": 2, "balanced": 4, "max": 8}  # max_workers for ThreadPoolExecutor

# Rough starting point only (seconds) — self-corrects from scan 2 onward
# once per-project history exists. Same values as the spec's seed table.
SEED_ESTIMATES: dict[str, float] = {
    "subdomain_enum": 20, "live_hosts": 15, "dns_enum": 10, "crawler": 60,
    "crawl_modes": 45,
    "js_analysis": 30, "cdn_detect": 10, "port_scan": 90, "graphql_detect": 15,
    "param_discovery": 45, "tech_fingerprint": 20, "waf_detect": 15,
    "github_recon": 10, "cloud_storage_recon": 20, "takeover_check": 15,
    "nuclei_scan": 300,
    "github_actions_audit": 60,
    "saas_tool_detect": 30,
    "mail_hygiene": 10,
}

# Binary each collector shells out to (stdlib-only collectors: []). Used by
# dry-run to report found/missing per collector. Fallbacks noted where a
# pure-Python path exists when the binary is absent.
COLLECTOR_BINS: dict[str, list[str]] = {
    "subdomain_enum": ["subfinder (fallback: crt.sh)", "alterx (deep)",
                       "gotator (deep)", "dnsx (resolve tier)"],
    "live_hosts": ["httpx (fallback: python probe)"],
    "dns_enum": ["dnsx (fallback: socket)"],
    "crawler": ["hakrawler (parallel engine)", "katana (parallel engine; fallback: python crawler)"],
    "crawl_modes": ["py:urllib (anon+auth first-hop probe, no external binary)"],
    "js_analysis": ["katana (JS-endpoint tier)"],
    "cdn_detect": [],
    "port_scan": ["naabu", "nmap (fallback: stdlib connect scan)"],
    "graphql_detect": [],
    "param_discovery": ["arjun (fallback: built-in miner)"],
    "tech_fingerprint": ["httpx -td (optional tier)"],
    "waf_detect": ["wafw00f (fallback: header heuristic)"],
    "github_recon": ["git", "gitleaks", "noseyparker"],
    "cloud_storage_recon": [],
    "takeover_check": ["py:dnspython (python package)"],
    "nuclei_scan": ["nuclei"],
    "wayback_urls": ["waymore (fallbacks: waybackurls, archive.org API)",
                     "waybackurls"],
    "screenshot": ["gowitness (no fallback — skipped if missing)"],
    "favicon_cms": ["py:mmh3 (favicon hashing)"],
    "dns_recon": ["dnsx (fallback: dnspython)", "asnmap (ASN tier)",
                  "py:dnspython"],
    "osint_dorks": [],
    "osint_emails": ["theHarvester (optional, free core always runs)"],
    "osint_metadata": ["exiftool (fallback: pypdf, PDF-only)"],
    "cdn_bypass": ["hakoriginfinder (optional, crt.sh fallback)"],
    "broken_links_check": ["py:dnspython (optional, socket fallback)"],
    "github_actions_audit": ["gato (needs GITHUB_TOKEN; skipped if missing)"],
    "saas_tool_detect": [],
    "mail_hygiene": ["py:dnspython"],
}


def _all_deps() -> dict[str, set[str]]:
    merged = {k: set(v) for k, v in COLLECTOR_DEPS.items()}
    merged.update({k: set(v) for k, v in OPT_IN_DEPS.items()})
    return merged


def plan_tiers(collector_names: list[str], include_subdomains: bool = True) -> list[list[str]]:
    """Topological batches (Kahn's algorithm) over the dependency graph.

    Unknown names raise ValueError. A selected collector pulls in its
    dependencies automatically (closure), so `--collectors port_scan` still
    runs cdn_detect first. Deterministic: ready sets are sorted.
    """
    deps = _all_deps()
    if not include_subdomains:
        deps = {k: v - {"subdomain_enum", "dns_enum"} for k, v in deps.items()}
        collector_names = [c for c in collector_names if c not in ("subdomain_enum", "dns_enum")]
    unknown = [n for n in collector_names if n not in deps]
    if unknown:
        raise ValueError(f"unknown collectors: {unknown} (known: {sorted(deps)})")
    wanted = set(collector_names)
    changed = True
    while changed:
        changed = False
        for name in list(wanted):
            for dep in deps[name]:
                if dep not in wanted:
                    wanted.add(dep)
                    changed = True
    tiers: list[list[str]] = []
    remaining = set(wanted)
    done: set[str] = set()
    while remaining:
        ready = sorted(n for n in remaining if deps[n] <= done)
        if not ready:
            raise ValueError(f"dependency cycle among: {sorted(remaining)}")
        tiers.append(ready)
        done.update(ready)
        remaining -= set(ready)
    return tiers


def estimate_scan(db_path=None, collector_names: list[str] | None = None) -> dict:
    """Per-collector seconds (history else seed), tier ETAs (slowest per tier),
    whole-scan total (sum). Pure function of inputs + past checkpoints."""
    names = collector_names if collector_names is not None else list(DEFAULT_ORDER)
    tiers = plan_tiers(names)
    names = [c for tier in tiers for c in tier]
    per: dict[str, float] = {}
    for cname in names:
        est: float | None = None
        if db_path is not None:
            try:
                est = db.collector_duration_estimate(db_path, cname)
            except (OSError, ValueError):
                est = None
        per[cname] = est if est is not None else SEED_ESTIMATES.get(cname, 30.0)
    tier_etas = [max(per[c] for c in tier) for tier in tiers]
    return {"per_collector": per, "tiers": tiers, "tier_etas": tier_etas,
            "total": sum(tier_etas)}


# Kept for every existing consumer (CLI/web defaults): the flat order is now
# DERIVED from the graph (tier order), never hand-maintained.
DEFAULT_ORDER: list[str] = [
    c for tier in plan_tiers(list(COLLECTOR_DEPS)) for c in tier
]


def dry_run(target_input: str = "", project=None,
            collector_names: list[str] | None = None,
            profile: str = "balanced") -> dict:
    """Osmedeus-style preview: resolve scope, tier plan, binaries, ETA.

    Commits nothing: no scan row, no findings, no .scope write. With a
    project and no target input, previews against the stored root target
    (read-only meta read). Safe to call from the dashboard Preview button
    or CLI --dry-run.
    """
    from app.collectors import _shell

    workers = PERF_PROFILES.get(profile, PERF_PROFILES["balanced"])
    names = list(DEFAULT_ORDER) if collector_names is None else collector_names
    if not names:
        raise ValueError("select at least one collector")
    tiers = plan_tiers(names)  # validates + closes over deps
    flat = [c for tier in tiers for c in tier]
    if target_input.strip():
        parsed = parse_target_input(target_input)
        scope_preview = [parsed["host"]]
        root_note = parsed["detail"]
    elif project is not None:
        scope_preview = scope.load_scope_lines(project.project_dir)
        root_note = f"existing .scope of {project.name}"
        if not scope_preview:
            scope_preview = [project.root_target]
            root_note = f"stored target of {project.name} (no .scope yet)"
    else:
        raise ValueError("dry run needs a target input or a project")
    binaries = []
    for cname in flat:
        found, missing = [], []
        for spec in COLLECTOR_BINS.get(cname, []):
            # "py:<pkg>" = importable python package, not a PATH binary.
            if spec.startswith("py:"):
                try:
                    __import__(spec[3:].split(" ")[0].replace("dnspython", "dns"))
                    found.append(spec)
                except ImportError:
                    missing.append(spec)
                continue
            binary = spec.split(" ")[0].rstrip(":")
            if _shell.which(binary):
                found.append(spec)
            else:
                missing.append(spec)
        binaries.append({"collector": cname, "found": found, "missing": missing})
    db_path = project.db_path if project is not None else None
    est = estimate_scan(db_path, flat)
    from app import adapters

    wanted_bins: list[str] = []
    for cname in flat:
        for binary in adapters.COLLECTOR_ADAPTERS.get(cname, ()):
            if binary not in wanted_bins:
                wanted_bins.append(binary)
    rows = {row["name"]: row for row in adapters.report()}
    disabled = set(adapters.disabled_names())
    adapter_contracts = []
    for name in wanted_bins:
        row = rows.get(name, {})
        adapter_contracts.append({
            "name": name,
            "required": row.get("required", []),
            "approved_version": row.get("approved_version", ""),
            "approved_path": row.get("approved_path", ""),
            "pending_review": bool(row.get("pending_review")),
            "live_verified": row.get("live_verified", ""),
            "disabled": name.split(".")[0] in disabled,
        })
    return {"scope_preview": scope_preview, "scope_note": root_note,
            "profile": profile, "workers": workers,
            "tiers": tiers, "tier_etas": [round(e, 1) for e in est["tier_etas"]],
            "per_collector": {k: round(v, 1) for k, v in est["per_collector"].items()},
            "binaries": binaries,
            "adapter_contracts": adapter_contracts,
            "adapter_claim": adapters.live_claim(),
            "eta_total": round(est["total"], 1)}

_NAME_RE = re.compile(r"[^a-z0-9-_]+")
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def parse_target_input(raw: str) -> dict:
    """Understand one operator input: domain, URL, IP, or CIDR.

    Returns {"kind", "host", "display", "detail", "likely_subdomain"} where
    kind is one of domain|url|ip|cidr. Raises ValueError on garbage.
    NOTE: subdomain detection is a labels-count heuristic (>2 labels), wrong
    for multi-part public suffixes (e.g. *.co.uk) — the operator confirms on
    the wizard page, so a wrong guess is one click away from fixed.
    """
    s = (raw or "").strip()
    if not s:
        raise ValueError("enter a domain, URL, IP, or CIDR")
    if len(s) > 500:
        raise ValueError("input too long (cap 500 chars)")
    if any(ch.isspace() or ord(ch) < 32 for ch in s):
        raise ValueError("input must be a single domain/URL/IP without spaces")
    s = s.lstrip("*.")

    import ipaddress
    import urllib.parse

    # CIDR or host/path (no scheme present)
    if "/" in s and "://" not in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
            return {"kind": "cidr", "host": str(net.network_address),
                    "display": str(net), "detail": f"Network {net} — scope range; scanning requires an individual host",
                    "likely_subdomain": False, "value": str(net)}
        except ValueError:
            pass
        head, _, tail = s.partition("/")
        host = head.split(":")[0].lower()
        _check_domain(host)
        return {"kind": "url", "host": host,
                "display": f"{host} (path /{tail})",
                "detail": f"URL on {host} — path noted, project tracks the host",
                "likely_subdomain": len(host.split(".")) > 2, "value": host}

    # Full URL
    if "://" in s:
        try:
            parts = urllib.parse.urlsplit(s)
        except ValueError as exc:
            raise ValueError(f"bad URL: {exc}")
        host = (parts.hostname or "").lower()
        if not host:
            raise ValueError("URL has no host")
        scope.target_host(s)  # validate scheme, credentials and IPv6
        _check_domain(host)
        path = parts.path if parts.path not in ("", "/") else ""
        return {"kind": "url", "host": host,
                "display": f"{host}" + (f" (path {path})" if path else ""),
                "detail": f"URL on {host} — project tracks the host",
                "likely_subdomain": len(host.split(".")) > 2, "value": host}

    # host:port
    if s.count(":") == 1 and "[" not in s:
        head = s.split(":")[0]
        try:
            ipaddress.ip_address(head)
            return {"kind": "ip", "host": head,
                    "display": head, "detail": f"IP address {head}",
                    "likely_subdomain": False, "value": head}
        except ValueError:
            pass
        _check_domain(head.lower())
        return {"kind": "domain", "host": head.lower(), "display": head.lower(),
                "detail": f"Domain {head.lower()}",
                "likely_subdomain": len(head.split(".")) > 2,
                "value": head.lower()}

    # bare IP
    try:
        ipaddress.ip_address(s)
        return {"kind": "ip", "host": s,
                "display": s, "detail": f"IP address {s}",
                "likely_subdomain": False, "value": s}
    except ValueError:
        pass

    # bare domain (single labels like "localhost" allowed for local targets)
    host = s.lower().split(":")[0]
    _check_domain(host)
    labels = host.split(".")
    if len(labels) > 2:
        parent = ".".join(labels[-2:])
        detail = (f"Subdomain of {parent} — choose below whether to include "
                  f"all subdomains (*.{parent}) or just this host")
    elif len(labels) == 2:
        detail = f"Domain — everything under {host} (*.{host}) is reachable"
    else:
        detail = f"Single-label host {host} — scanned as-is"
    return {"kind": "domain", "host": host, "display": host, "detail": detail,
            "likely_subdomain": len(labels) > 2, "value": host}


def _check_domain(host: str) -> None:
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if not host or len(host) > 253:
        raise ValueError(f"bad host {host!r}")
    for label in host.split("."):
        if not _LABEL_RE.match(label):
            raise ValueError(f"bad host {host!r}")


def _emit(on_progress: ProgressFn | None, name: str, state: str,
          info: dict | None = None) -> None:
    if on_progress is None:
        return
    try:
        on_progress(name, state, info)
    except (OSError, ValueError, RuntimeError) as exc:
        log.warning("progress callback failed (ignored): %s", exc)


def sanitize_name(target: str) -> str:
    name = target.strip().lower()
    if "://" in name:
        name = name.split("://", 1)[1].split("/", 1)[0]
    name = name.split(":")[0]
    if name.startswith("*."):
        name = name[2:]
    name = _NAME_RE.sub("-", name).strip("-")
    return name or "project"


def parent_domain_of(hostname: str, root: str) -> str:
    h, r = hostname.lower(), root.lower()
    if h == r or h.endswith("." + r):
        return r
    parts = h.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else h


def ensure_project(target: str, name: str | None = None) -> Project:
    parsed = parse_target_input(target)
    clean_target = parsed['value']
    proj_name = name or sanitize_name(clean_target)
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,99}', proj_name):
        raise ValueError('project name must use lowercase letters, digits, - and _')
    project_dir = (PROJECTS_DIR / proj_name).resolve()
    if project_dir.parent != PROJECTS_DIR.resolve():
        raise ValueError('project directory escapes projects root')
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / "runs").mkdir(exist_ok=True)
    db_path = project_dir / "project.db"
    scope_path = project_dir / ".scope"

    db.init_project_db(db_path)
    db.set_meta(db_path, "name", proj_name)
    existing = db.get_meta(db_path, "root_target")
    if existing and existing != clean_target:
        raise ValueError("project already belongs to a different target")
    if not existing:
        db.set_meta(db_path, "root_target", clean_target)
    if not db.get_meta(db_path, "created_at"):
        db.set_meta(db_path, "created_at", datetime.now(timezone.utc).isoformat())

    if not scope_path.exists():
        scope.write_scope(project_dir, [clean_target])

    return Project(
        name=proj_name, root_target=clean_target,
        project_dir=project_dir, db_path=db_path, scope_path=scope_path,
    )


def _persist(project: Project, scan_id: int, findings: list[Finding]) -> None:
    for f in findings:
        host_id = db.upsert_host(
            project.db_path, f.hostname,
            parent_domain_of(f.hostname, project.root_target),
            scan_id,
            is_root=(f.hostname.lower() == project.root_target.lower()),
            status="alive" if f.kind == "live_host" else None,
        )
        from app import services
        service_url = f.service_url or services.provenance_url(f.value,f.raw_json,f.hostname)
        service_id = services.ensure_service(project.db_path,host_id,service_url) if service_url else None
        endpoint_id: int | None = None
        if f.endpoint_path:
            from app.normalize import endpoint_path
            f.endpoint_path = endpoint_path(f.endpoint_path)
            endpoint_id = db.add_endpoint(
                project.db_path, host_id, f.endpoint_path, scan_id,
                source=f.endpoint_source or f.kind, method=f.endpoint_method, service_id=service_id,
            )
        if f.kind == "tech":
            val = f.value
            # values like "server-header: nginx/1.24" or plain "WordPress"
            if val.startswith("server-header:"):
                val = val[len("server-header:"):].strip()
            from app.normalize import software_version
            software, version = software_version(val)
            try:
                raw = json.loads(f.raw_json) if f.raw_json else {}
                src = str(raw.get("source", "banner-grab"))
            except ValueError:
                src = "banner-grab"
            db.add_tech(project.db_path, host_id, software[:200], version, src, service_id)
        db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id,
            f.category, f.kind, f.value, f.raw_json, service_id,
        )


def _bridge_redirect_params(project, scan_id: int, playbook_engine) -> int:
    """A-20: discovered redirect-shaped parameters reach open-redirect-probe.

    Keyword scoring cannot see a family token for every spelling (a 'next'
    finding matches none of the other family words), so this mirrors A-18's
    fuzz class bridge: suggestion-stage only, deduped per host+service, and
    execution stays behind the normal approval gate.
    """
    from app import checks as checks_module
    try:
        rows = db.query_findings(project.db_path, kind="discovered_param",
                                 scan_id=scan_id, limit=500)
    except (OSError, ValueError):
        return 0
    n = 0
    for row in rows:
        try:
            raw = json.loads(row.get("raw_json") or "{}")
        except (ValueError, TypeError):
            continue
        param = str(raw.get("param", "")).strip().lower() if isinstance(raw, dict) else ""
        if param not in checks_module.REDIRECT_PARAM_FAMILIES:
            continue
        hostname = row.get("hostname", "")
        if playbook_engine._deduped(project, hostname, "open-redirect-probe",
                                    row.get("service_id")):
            continue
        try:
            db.add_match(project.db_path, row["id"], "open-redirect-probe",
                         status="suggested",
                         result=f"[scan {scan_id}] param bridge: "
                                f"redirect-shaped parameter '{param}'")
            n += 1
        except (OSError, ValueError) as exc:
            log.error("redirect param bridge match failed: %s", exc)
    return n


def _bridge_cors_and_hygiene(project, scan_id: int, playbook_engine) -> int:
    """A-21: CORS findings reach cors-live-probe; every live_host gets one
    transport-hygiene suggestion. The cache-poisoning suggestion is only added
    when the live_host row recorded a real cache-related response header
    (Cache-Control, Age, X-Cache, CF-Cache-Status, ...) — a blind per-host add
    was a structurally false-positive-prone suggestion. One suggestion per
    host per playbook (suggestion-stage only)."""
    n = 0
    seen: set[tuple[str, str]] = set()
    sources = (("cors_credentialed_wildcard", "cors-live-probe",
                "credentialed wildcard CORS"),
               ("cors_policy", "cors-live-probe", "observed CORS policy"),
               ("live_host", "transport-hygiene-check", "live host"),
               ("live_host", "cache-poisoning-probe",
                "live host cache-key probe"))
    for kind, pid, note in sources:
        try:
            rows = db.query_findings(project.db_path, kind=kind,
                                     scan_id=scan_id, limit=500)
        except (OSError, ValueError):
            continue
        for row in rows:
            hostname = row.get("hostname", "")
            key = (hostname, pid)
            if not hostname or key in seen:
                continue
            if pid == "cache-poisoning-probe" and not \
                    live_hosts.has_cache_signal(row.get("raw_json")):
                log.debug("cache bridge: no cache header recorded for %s — "
                          "not suggesting cache-poisoning-probe", hostname)
                continue
            if playbook_engine._deduped(project, hostname, pid,
                                        row.get("service_id")):
                seen.add(key)
                continue
            try:
                db.add_match(project.db_path, row["id"], pid,
                             status="suggested",
                             result=f"[scan {scan_id}] coverage bridge: {note}")
                seen.add(key)
                n += 1
            except (OSError, ValueError) as exc:
                log.error("cors/hygiene bridge match failed: %s", exc)
    return n


def _bridge_upload_paths(project, scan_id: int, playbook_engine) -> int:
    """A-22: endpoint findings whose path looks like an upload surface get
    one file-upload-probe suggestion per host (suggestion-stage only)."""
    from app import checks as checks_module
    try:
        rows = db.query_findings(project.db_path, kind="endpoint",
                                 scan_id=scan_id, limit=500)
    except (OSError, ValueError):
        return 0
    n = 0
    seen: set[str] = set()
    for row in rows:
        hostname = row.get("hostname", "")
        if not hostname or hostname in seen:
            continue
        path = str(row.get("endpoint_path") or row.get("value") or "").lower()
        # Query names are inputs, not path segments. `/download?file=notes.txt`
        # is a download surface; reading the query made the word `file` queue
        # file-upload-probe on every download link (error-evidence lab, 2026-10-27).
        # A static asset file (`/image/.../1.jpg`, measured on ginandjuice
        # 2026-10-26) is a read surface too — checks.upload_surface_path holds
        # the one rule both this bridge and the matcher gate use.
        if not checks_module.upload_surface_path(path):
            continue
        if playbook_engine._deduped(project, hostname, "file-upload-probe",
                                    row.get("service_id")):
            seen.add(hostname)
            continue
        try:
            db.add_match(project.db_path, row["id"], "file-upload-probe",
                         status="suggested",
                         result=f"[scan {scan_id}] coverage bridge: "
                                "upload-shaped endpoint path")
            seen.add(hostname)
            n += 1
        except (OSError, ValueError) as exc:
            log.error("upload bridge match failed: %s", exc)
    return n


# Form/param bridge vocabularies (operator directive 2026-10-26). These
# choose ONE probe class per observed input; they never execute anything.
_INPUT_SKIP_RE = re.compile(
    r"(?:csrf|xsrf|token|nonce|authenticity|_wpnonce|captcha|submit)", re.I)
_SQLI_INPUTS = frozenset({
    "id", "ids", "item", "itemid", "product", "productid", "cat", "category",
    "order", "sort", "filter", "q", "query", "search", "s",
})
# `doc` was removed deliberately (2026-10-27 review): DVWA's
# /instructions.php?doc= is a whitelist ARRAY KEY (`$docs[$_GET['doc']]`, with
# unknown keys falling back to 'readme'), not a filesystem path, so traversal
# is structurally impossible there. A whitelist-key name must not sit in the
# generic LFI vocabulary; adding it back requires evidence of a file sink.
_LFI_INPUTS = frozenset({
    "file", "filename", "path", "page", "include", "download",
    "document", "template", "view", "load", "folder", "dir",
})
_CMD_INPUTS = frozenset({"cmd", "command", "exec", "ping", "host", "ip",
                          "address", "target", "domain"})
# An id-shaped parameter (`postId`, `orderID`, `user_id`, `id`) is a
# database-row selector, so its probe class is sqlmap — reflection is not the
# question it answers. Measured 2026-10-26 on ginandjuice: `productId` went to
# sqlmap only because it was listed by name in _SQLI_INPUTS, while `postId`
# (same shape) fell through to dalfox. The suffix must follow a lowercase
# stem, so plain English words that merely end in "id" (`valid`, `grid`) and
# shouting all-caps names (`VALID`) are not id-shaped.
_ID_SHAPED_RE = re.compile(r"[a-z0-9](?:Id|ID|_id)$")
_FORM_INPUT_TYPES = frozenset({"text", "search", "textarea", "select",
                               "url", "email", "tel", "number", "query"})
# A route that NAMES a vulnerability class ("/vulnerabilities/xss_r/",
# "/sqli/", "/brute/", "/fi/"). On such a page an ordinary field name is
# mechanism evidence rather than a label: the page exists to be that exercise,
# and its input is the only thing the exercise can act on. Deliberately narrow
# -- it keys on the page DECLARING its class, not on the field being
# interesting by itself, so an ordinary /search or /contact form is untouched.
# Measured 2026-10-27: matches 11 of DVWA's 16 module routes and none of
# `/`, `/login.php`, `/search`, `/contact`, `/account/profile`,
# `/post/42/comment`, `/api/v1/users`, `/newsletter`, `/index.php`, `/about`,
# `/assets/app.js`.
_DECLARED_CLASS_ROUTE_RE = re.compile(
    r"(?:^|/)(?:xss|sqli|blind|brute|fi|lfi|rfi|upload|csrf|redirect|exec|"
    r"cmd|inject|injection|traversal|ssrf|xxe|deserial|include|authbypass|"
    r"weak_id)(?:[_\-.]|/|$)", re.I)
_MAX_INPUTS_PER_ENDPOINT = 6
_MAX_INPUT_SUGGESTIONS = 120
# A form field carrying an anti-CSRF secret. Its presence means the form
# already has the defence a CSRF playbook describes, and its NAME must never
# be read as an identity field: DVWA's protected login form carries
# `user_token`, which matches "user" and would otherwise make every protected
# form look like a login surface.
_TOKEN_FIELD_RE = re.compile(
    r"(?:^|_)(?:csrf|xsrf|token|nonce|authenticity)(?:$|_)|"
    r"authenticity_token|requestverificationtoken", re.I)
# The field a login form asks for besides the password. Broad on purpose: the
# question is "is there a credential identity slot here", not its exact label
# (`username`, `user`, `email`, `login`, `uname`).
_IDENTITY_FIELD_RE = re.compile(
    r"user|login|email|account|uname|uid|mail|name", re.I)
# A password field whose NAME says new/confirm/reset belongs to a credential
# CHANGE, not a login: `username` + `new_password` is an account-recovery
# form, and a throttle probe there answers no question. Measured on the stored
# corpus 2026-10-27: without this guard the rule fired on
# matrix-all-renamed `/alt/191/account-recovery-reset` and
# matrix-all195-exact `/docs/account/reset`, both `username` + `new_password`.
# With it, exactly those 4 fires (2 labs x exact/renamed) disappear and all 87
# other fires — every real login page — stay. DVWA is unaffected: its login
# and brute forms carry one password field named `password`.
_CHANGE_PASSWORD_RE = re.compile(
    r"new|conf|confirm|repeat|again|reset|retype", re.I)


def _input_candidates(row: dict) -> list[dict]:
    """Value-free inputs of one endpoint: query names + non-token form fields."""
    out: list[dict] = []
    seen: set[tuple] = set()

    # How many text-shaped inputs does this endpoint expose in total? A route
    # with exactly one is a lookup: the field names the record, so its NAME is
    # the only thing that can be evidence. That is the one case where a
    # "generic" name still identifies a mechanism (see add()).
    _skipped_types = ("hidden", "submit", "button", "reset", "image",
                      "password", "select")
    n_inputs = len(row.get("params") or ())
    n_inputs += len(urllib.parse.parse_qsl(row.get("query") or ""))
    for _form in row.get("forms") or ():
        for _field in _form.get("fields") or ():
            if str(_field.get("type") or "text").lower() not in _skipped_types:
                n_inputs += 1
    lone_lookup = n_inputs == 1
    # The page declares its class in the route: generic field names are then
    # mechanism evidence, because the exercise can only act on its input.
    declared = bool(_DECLARED_CLASS_ROUTE_RE.search(row.get("path") or ""))

    def add(name: str, field_type: str, action: str, method: str,
            action_path: str, post_body: tuple[str, ...] = ()) -> None:
        name = str(name or "").strip()
        if not name or _INPUT_SKIP_RE.search(name):
            return
        low = name.lower()
        # Same rule as the matcher (one shared set, app.inputs): an ordinary
        # slot (`name`, `username`, `message`) is not mechanism evidence, so it
        # must not queue a probe either. A sink-shaped name or a file input
        # stays a candidate.
        #
        # The record selector is the exception, and only on a lone-input route.
        # `_input_playbook` already routes `id`/`*Id` to sqlmap, but this gate
        # ran first and dropped the name, so that branch was unreachable from
        # the bridge — measured on DVWA 2026-10-26, /vulnerabilities/sqli/ is a
        # GET form whose only field is `id`, and it produced no suggestion at
        # any security level. On a multi-input form the name really is just a
        # label, so the generic rule keeps applying there.
        if (low in GENERIC_FORM_NAMES and low not in STRONG_FORM_PARAMS
                and field_type != "file"
                and not declared
                and not (lone_lookup and (low in ("id", "ids")
                                          or _ID_SHAPED_RE.search(name)))):
            return
        key = (name.lower(), field_type, action, method)
        if key in seen:
            return
        seen.add(key)
        out.append({"name": name, "type": field_type, "action": action,
                    "method": method, "action_path": action_path,
                    "post_fields": list(post_body)})

    for param in row.get("params") or ():
        add(param.get("name"), "query", "", "get", row.get("path") or "/")
    # The endpoint's own query string is input evidence too. Discovery kept
    # `?page=file1.php` links that no <form> mentions.
    for name, _value in urllib.parse.parse_qsl(row.get("query") or ""):
        add(name, "query", "", "get", row.get("path") or "/")
    for form in row.get("forms") or ():
        fields = form.get("fields") or ()
        # A login form's text fields are credential slots, not injection
        # parameters; the brute-force playbook already covers that surface.
        # Without this, every login page queued an sqlmap/XSS suggestion.
        auth_form = any(str(f.get("type") or "").lower() == "password"
                        for f in fields)
        post_body = tuple(inputs.post_fields(form))
        for field in fields:
            field_type = str(field.get("type") or "text").lower()
            if field_type in ("hidden", "submit", "button", "reset",
                              "image", "password"):
                continue
            # A <select> is a fixed choice list, not a text sink; DVWA's
            # security-level and language selectors are not XSS parameters.
            # On a page that declares its class it IS the sink, though: DOM
            # XSS exposes exactly one `<select name="default">` and nothing
            # else, so the blanket skip made that module invisible at every
            # security level (measured 2026-10-27).
            if field_type == "select" and not declared:
                continue
            if auth_form and field_type in ("text", "email", "tel"):
                continue
            # A field of a GET form does not travel in a body: submitting it
            # produces `?name=value`, which is a query parameter by every
            # definition the rest of the tool uses. Passing the input's own
            # `type` through instead made `_input_playbook` read a GET form's
            # text field as a reflection question, so the query-parameter rule
            # (`id` -> sqlmap) could never apply to it. Measured on DVWA
            # 2026-10-26: /vulnerabilities/sqli/ is `<form method="GET">` with
            # one text field named `id`, and it produced no suggestion at any
            # security level while `?id=` links elsewhere did.
            carried = ("query" if (form.get("method") or "get").lower() == "get"
                       and field_type in ("text", "search", "number", "email",
                                          "tel", "url")
                       else field_type)
            add(field.get("name"), carried, form.get("action") or "",
                form.get("method") or "get", form.get("action_path") or "/",
                post_body)
    return out[:_MAX_INPUTS_PER_ENDPOINT]


def _input_playbook(name: str, field_type: str) -> str | None:
    """One probe class for one input; no execution, suggestion only."""
    low = name.lower()
    if field_type == "file":
        return "file-upload-probe"
    if low in _CMD_INPUTS:
        return "command-injection-probe"
    if low in _LFI_INPUTS:
        return "lfi-traversal-probe"
    from app import checks as checks_module
    if low in checks_module.REDIRECT_PARAM_FAMILIES:
        return "open-redirect-probe"
    if low in _SQLI_INPUTS:
        return "sqlmap-injection-probe"
    if (field_type in ("query", "number")
            and (low == "id" or _ID_SHAPED_RE.search(name))):
        return "sqlmap-injection-probe"
    if field_type in _FORM_INPUT_TYPES:
        return "dalfox-xss-probe"
    return None


def _login_forms(row: dict) -> list[dict]:
    """Forms that are LOGIN surfaces: an identity field plus a password field.

    Deliberately not "any form with a password". DVWA's CSRF module is
    `password_new` + `password_conf` — a password CHANGE — and queueing a
    throttle probe there would be a wrong playbook. Requiring an identity
    field is what separates the two, and the token filter has to run first or
    the protected form's `user_token` reads as an identity.

    Each returned form carries `identity` = (action, field set): the form's own
    name. One login form is served at every route that redirects to it —
    /login, /login/ and both /profile routes all render action='/login' — so
    deduping by route produced four identical suggestions on one host (measured
    on the non-DVWA PilotLab, 2026-10-27). Deduping by form identity collapses
    them to one without losing a second, genuinely different login form.
    """
    out: list[dict] = []
    for form in row.get("forms") or ():
        fields = form.get("fields") or ()
        types = {str(f.get("type") or "text").lower() for f in fields}
        if "password" not in types:
            continue
        # A "new"/"confirm"/"reset" password field means this is a credential
        # CHANGE form. It can still carry an identity field (`username` +
        # `new_password` on an account-recovery page), so the identity test
        # alone is not enough to keep it out.
        if any(_CHANGE_PASSWORD_RE.search(str(f.get("name") or ""))
               for f in fields
               if str(f.get("type") or "").lower() == "password"):
            continue
        names = [str(f.get("name") or "") for f in fields if f.get("name")]
        identity = [n for n in names
                    if _IDENTITY_FIELD_RE.search(n)
                    and not _TOKEN_FIELD_RE.search(n)]
        if not identity:
            continue
        action = (form.get("action") or form.get("action_path")
                  or row.get("path") or "/")
        out.append({
            "identity": (action, frozenset(n.lower() for n in names)),
            "action": action,
            "action_path": form.get("action_path") or row.get("path") or "/",
            "method": (form.get("method") or "get").lower(),
            "field": identity[0],
            "names": names,
            "post_fields": tuple(inputs.post_fields(form)),
        })
    return out


def _bridge_form_inputs(project, scan_id: int, playbook_engine) -> int:
    """Queue behavioural probes for observed forms/params (suggestion only).

    Every match still goes through the existing approval page and the same
    scope/rate/second-confirmation gates as any other playbook. This bridge
    only makes the input VISIBLE to the matcher queue; it never executes.
    """
    try:
        rows = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError) as exc:
        log.warning("form/param bridge inventory failed: %s", exc)
        return 0
    n = 0
    # One bridge suggestion per host+playbook: the same /instructions.php row
    # exists once per resolved service, and four identical lfi suggestions are
    # noise, not four findings.
    queued: set[tuple[str, str, str]] = set()
    # Login suggestions are deduped by FORM identity (action + field set), not
    # by route: the same form is served at every route that redirects to it.
    login_queued: set[tuple] = set()
    for row in rows:
        if n >= _MAX_INPUT_SUGGESTIONS:
            break
        endpoint_id = row.get("id")
        finding_id = row.get("finding_id")
        if finding_id is None or not endpoint_id:
            continue
        hostname = row.get("hostname") or ""
        service_id = row.get("service_id")
        existing = {m.get("playbook_id") for m in row.get("matches") or ()}
        for candidate in _input_candidates(row):
            playbook_id = _input_playbook(candidate["name"], candidate["type"])
            if playbook_id is None:
                continue
            route = row.get("path") or "/"
            if (hostname, route, playbook_id) in queued:
                continue
            if playbook_id == "file-upload-probe" and playbook_id in existing:
                continue
            if playbook_engine._deduped(project, hostname, playbook_id,
                                        service_id):
                continue
            queued.add((hostname, route, playbook_id))
            action = candidate["action"] or (row.get("origin", "") +
                                              (row.get("path") or "/"))
            # A form action of "#" addresses this page; the fragment is never
            # sent, and leaving it in makes the queued target look like a URL
            # with a query after the fragment.
            action = urllib.parse.urldefrag(action)[0]
            path = candidate["action_path"] or row.get("path") or "/"
            param = candidate["name"]
            raw = {
                "host": hostname,
                "path": path,
                "param": param,
                "url": action,
                "source": "endpoint_inventory",
                "endpoint_id": endpoint_id,
                "field_type": candidate["type"],
                "form_method": candidate["method"],
            }
            if candidate.get("post_fields"):
                raw["post_fields"] = candidate["post_fields"]
            try:
                param_finding = db.add_finding(
                    project.db_path, scan_id, row["host_id"], endpoint_id,
                    "INFO", "discovered_param",
                    f"{hostname}{path} ? {param}", json.dumps(raw),
                    service_id)
                db.add_match(
                    project.db_path, param_finding, playbook_id,
                    status="suggested",
                    result=(f"[scan {scan_id}] form/param bridge: "
                            f"{param} ({candidate['type']}, "
                            f"{candidate['method'].upper()}) on {path}"))
                n += 1
            except (OSError, ValueError) as exc:
                log.error("form/param bridge failed for %s/%s: %s",
                          endpoint_id, param, exc)
            if n >= _MAX_INPUT_SUGGESTIONS:
                break
        # Login surfaces are a FORM-level question, not a field-level one: the
        # probe fills both credential slots, so it is queued once per form and
        # the parameter it is recorded against is the identity slot.
        for login in _login_forms(row):
            if n >= _MAX_INPUT_SUGGESTIONS:
                break
            login_key = (hostname,) + login["identity"]
            if login_key in login_queued:
                continue
            if playbook_engine._deduped(project, hostname,
                                        "login-throttle-probe", service_id):
                continue
            login_queued.add(login_key)
            action = login["action"] or (row.get("origin", "") +
                                         (row.get("path") or "/"))
            action = urllib.parse.urldefrag(action)[0]
            path = login["action_path"] or row.get("path") or "/"
            param = login["field"]
            raw = {
                "host": hostname,
                "path": path,
                "param": param,
                "url": action,
                "source": "endpoint_inventory",
                "endpoint_id": endpoint_id,
                "field_type": "password",
                "form_method": login["method"],
                "login_form": True,
                "form_fields": login["names"],
            }
            if login["post_fields"]:
                raw["post_fields"] = list(login["post_fields"])
            try:
                login_finding = db.add_finding(
                    project.db_path, scan_id, row["host_id"], endpoint_id,
                    "INFO", "discovered_param",
                    f"{hostname}{path} ? {param}", json.dumps(raw),
                    service_id)
                db.add_match(
                    project.db_path, login_finding, "login-throttle-probe",
                    status="suggested",
                    result=(f"[scan {scan_id}] form/param bridge: login form "
                            f"({param}+password, {login['method'].upper()}) "
                            f"on {path}"))
                n += 1
            except (OSError, ValueError) as exc:
                log.error("form/param bridge failed for login form %s: %s",
                          endpoint_id, exc)
    log.info("form/param bridge: %d suggestion(s)", n)
    return n


def _run_scan(
    project: Project,
    collector_names: list[str] | None = None,
    workdir: Path | None = None,
    on_progress: ProgressFn | None = None,
    scan_id: int | None = None,
    max_workers: int = 4,
    include_subdomains: bool = True,
) -> int:
    names = list(DEFAULT_ORDER) if collector_names is None else collector_names
    if not names:
        raise ValueError("select at least one collector")
    tiers = plan_tiers(names, include_subdomains)  # one planner for preview and execution
    flat = [c for tier in tiers for c in tier]
    if len(flat) != len(names):
        extra = sorted(set(flat) - set(names))
        log.info("scan dependencies auto-included: %s", extra)

    # 17.6 adapter preflight: bounded LOCAL help probe per unique executable,
    # compared with the approved snapshot. Unsafe drift disables the adapter
    # (coverage degraded, explicit) — the collector's declared fallback path
    # then runs instead; a protection/scope/rate flag is never dropped silently.
    from app import adapters
    adapters.ensure_collectors(flat)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    rundir = project.project_dir / "runs" / ts
    rundir.mkdir(parents=True, exist_ok=True)
    if workdir is None:
        workdir = rundir

    # log everything to runs/<ts>/run.log, not just stdout
    logfile = rundir / "run.log"
    file_handler = logging.FileHandler(logfile, encoding="utf-8")
    from app.runtime import current as log_context
    file_handler.addFilter(lambda record: bool(log_context.get() and log_context.get()['project'].db_path == project.db_path))
    file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root_logger = logging.getLogger()
    root_logger.addHandler(file_handler)
    capture = None
    try:
        if scan_id is None:
            scan_id = db.create_scan(project.db_path)
        from app.runtime import current
        ctx = current.get()
        if ctx is not None:
            ctx["scan_id"] = scan_id
        settings = {"collectors": names, "max_workers": max_workers,
                    "include_subdomains": include_subdomains,
                    "session": (ctx.get("session") if ctx else None),
                    "scope_lines": list(ctx["scope"] if ctx else scope.load_scope_lines(project.project_dir)),
                    "nuclei_dast": db.get_meta(project.db_path, "nuclei_dast") or "0",
                    "nuclei_headless": db.get_meta(project.db_path, "nuclei_headless") or "0"}
        from app.budget import DEFAULTS
        settings["request_budget"] = dict(DEFAULTS)
        db.set_meta(project.db_path, f"scan_config:{scan_id}", json.dumps(settings))
        from app.evidence import capture_environment
        capture_environment(rundir, settings)
        db.set_meta(project.db_path, f"scan_run:{scan_id}", str(rundir.relative_to(project.project_dir)))
        root_host = project.root_target
        if "/" not in root_host:
            db.upsert_host(project.db_path, root_host, root_host, scan_id, is_root=True)
        log.info("scan %d started: project=%s target=%s tiers=%s workers=%d",
                 scan_id, project.name, project.root_target, tiers, max_workers)
        # Registration-layer capture: every endpoint any collector creates is
        # observed once in both modes. Started before discovery so the first
        # route is not missed; closed in the outer finally, before the scan
        # is marked finished. Priority-only backfill closes the highest-value
        # gaps on projects that predate this rule.
        from app import endpoint_capture
        try:
            capture = endpoint_capture.start(
                project, scan_id, (ctx.get("session") if ctx else None),
                lines=list(ctx["scope"]) if ctx else None)
        except (OSError, ValueError) as exc:
            # Evidence capture is an enhancement; it must never fail a scan.
            capture = None
            log.warning("registration capture disabled: %s", exc)
        failed: list[str] = []
        done_before = db.checkpoint_done(project.db_path, scan_id)
        if done_before:
            log.info("scan %d resuming — skipping already-done collectors: %s",
                     scan_id, sorted(done_before))
        for tier in tiers:
            todo = [c for c in tier if c not in done_before]
            for cname in [c for c in tier if c in done_before]:
                log.info("--- collector: %s (skipped, checkpoint done) ---", cname)
                _emit(on_progress, cname, "finished")
            if not todo:
                continue
            for cname in todo:
                try:
                    db.mark_checkpoint_started(project.db_path, scan_id, cname)
                except (OSError, ValueError) as exc:
                    log.warning("checkpoint start failed for %s (ignored): %s",
                                cname, exc)
                log.info("--- collector: %s ---", cname)
                _emit(on_progress, cname, "started")

            collector_outcomes = {}

            def _one(cname: str) -> tuple[str, list]:
                fn = COLLECTORS[cname]
                kwargs: dict = {}
                # Live-streaming collectors (subdomain_enum, crawler, ...)
                # accept on_item and push each hit to the UI the moment it's
                # found, instead of only after the whole collector returns.
                if "on_item" in inspect.signature(fn).parameters:
                    kwargs["on_item"] = (
                        lambda info, _c=cname: _emit(on_progress, _c, "item", info))
                try:
                    from app.runtime import run_context, outcome as collector_state
                    messages = []
                    collector_outcomes[cname] = messages
                    token = collector_state.set(messages)
                    try:
                        with run_context(project, scan_id, ctx["scope"] if ctx else None,
                                         session=ctx.get("session") if ctx else None):
                            try:
                                return cname, fn(project, workdir, **kwargs)
                            except Exception as exc:
                                # Logged INSIDE the context on purpose. The run
                                # log handler filters every record by
                                # run_context, so a traceback emitted after the
                                # context exits is silently dropped and the
                                # failure becomes invisible in
                                # runs/<ts>/run.log. Measured 2026-10-26: three
                                # scans reported "crawler failed" with no
                                # reason at all, which cost a whole diagnosis
                                # cycle (the real cause was a poisoned budget
                                # store, not the crawler).
                                log.exception("collector %s failed: %s", cname, exc)
                                return cname, exc
                    finally:
                        collector_state.reset(token)
                except Exception as exc:  # isolate collector plugin failures
                    log.exception("collector %s failed outside its context: %s",
                                  cname, exc)
                    return cname, exc

            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=max(1, min(int(max_workers), len(todo)))) as pool:
                futures = {pool.submit(_one, cname): cname for cname in todo}
                for future in concurrent.futures.as_completed(futures):
                    cname = futures[future]
                    try:
                        _, outcome = future.result()
                    except Exception as exc:
                        log.exception("collector %s crashed: %s", cname, exc)
                        failed.append(cname)
                        _emit(on_progress, cname, "finished",
                              {"error": str(exc)[:200]})
                        continue
                    if isinstance(outcome, BaseException):
                        db.mark_checkpoint_result(project.db_path, scan_id, cname, "failed")
                        failed.append(cname)
                        _emit(on_progress, cname, "finished",
                              {"error": str(outcome)[:200]})
                        continue
                    findings = outcome
                    try:
                        _persist(project, scan_id, findings)
                    except (OSError, ValueError) as exc:
                        log.exception("persist failed for %s: %s", cname, exc)
                        failed.append(cname)
                        _emit(on_progress, cname, "finished",
                              {"error": f"persist: {exc}"[:200]})
                        continue
                    try:
                        messages = collector_outcomes.get(cname, [])
                        status = "partial" if messages else "done"
                        db.mark_checkpoint_result(project.db_path, scan_id, cname, status)
                        if messages:
                            failed.append(cname)
                            log.warning("collector %s coverage incomplete: %s", cname, messages)
                    except (OSError, ValueError) as exc:
                        log.warning("checkpoint write failed for %s (ignored): %s",
                                    cname, exc)
                    log.info("collector %s: %d findings persisted",
                             cname, len(findings))
                    _emit(on_progress, cname, "finished", {"findings": len(findings), "status": status, "warnings": messages})
        # Drain registration captures BEFORE matching, so every suggestion
        # sees the evidence of every endpoint this scan registered.
        if capture is not None:
            capture.close()
            capture = None
        # Playbook engine (hot-reload + suggest-only). Its failure must never
        # fail the scan — suggestions are advisory, recon data is the asset.
        _emit(on_progress, "playbook_engine", "started")
        try:
            from app import playbook_engine
            n_sugg = len(playbook_engine.match_and_record(project, scan_id))
            n_sugg += _bridge_redirect_params(project, scan_id, playbook_engine)
            n_sugg += _bridge_cors_and_hygiene(project, scan_id, playbook_engine)
            n_sugg += _bridge_upload_paths(project, scan_id, playbook_engine)
            n_sugg += _bridge_form_inputs(project, scan_id, playbook_engine)
            log.info("playbook engine: %d suggestions for scan %d", n_sugg, scan_id)
        except (ImportError, OSError, ValueError) as exc:
            log.warning("playbook engine skipped for scan %d: %s", scan_id, exc)
        _emit(on_progress, "playbook_engine", "finished")
        # Cross-project watchlist: copy this scan's tech fingerprints into the
        # global index. Best-effort — its failure never fails the scan.
        _emit(on_progress, "watchlist", "started")
        try:
            from app.watchlist import store as watch_store
            scan_row = db.get_scan(project.db_path, scan_id)
            since = scan_row["started_at"] if scan_row else None
            n_w = watch_store.upsert_project_tech(project.name, project.db_path, since)
            log.info("watchlist: %d tech fingerprints upserted", n_w)
        except (ImportError, OSError, ValueError) as exc:
            log.warning("watchlist upsert skipped for scan %d: %s", scan_id, exc)
        _emit(on_progress, "watchlist", "finished")
        db.finish_scan(project.db_path, scan_id, "partial" if failed else "done")
        log.info("scan %d finished. failed/degraded collectors: %s",
                 scan_id, failed or "none")
        return scan_id
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        # sqlite3.Error included: a project DB deleted mid-scan (or any
        # operational DB failure) must mark the scan failed, not traceback.
        log.exception("scan crashed: %s", exc)
        try:
            db.finish_scan(project.db_path, scan_id, "failed") if scan_id is not None else None
        except (OSError, ValueError, sqlite3.Error) as e2:
            log.error("could not mark scan failed: %s", e2)
        raise
    finally:
        if capture is not None:
            capture.close()
        root_logger.removeHandler(file_handler)
        file_handler.close()


def run_scan(project, collector_names=None, workdir=None, on_progress=None,
             scan_id=None, max_workers=4, include_subdomains=True, scope_lines=None,
             session=None):
    """Serialize each project across callers; independent collectors run concurrently.

    ``session`` optionally names a saved operator session (app/sessions.py).
    Only the crawler consumes it, through ``sessions.jar_for`` — so cookies
    are host-bound, https_only-aware, and refused for every other host. With
    no session the run is byte-for-byte the old anonymous behavior.
    """
    from app.runtime import project_lock, run_context
    with project_lock(project.project_dir):
        if "/" in project.root_target:
            raise ValueError("CIDR is supported in .scope, but scan targets must be individual hosts; subnet enumeration is not implemented")
        if scan_id is not None:
            saved = db.get_meta(project.db_path, f"scan_config:{scan_id}")
            if saved:
                settings = json.loads(saved)
                if collector_names is not None and set(collector_names) != set(settings["collectors"]):
                    raise ValueError("resume must retain original collectors; start a new scan to change them")
                collector_names = settings["collectors"]
                include_subdomains = settings["include_subdomains"]
                max_workers = settings["max_workers"]
                session = settings.get("session")
                if scope.load_scope_lines(project.project_dir) != settings["scope_lines"]:
                    raise ValueError("scope changed since this scan; start a new scan")
                scope_lines = settings["scope_lines"]
                for key in ("nuclei_dast", "nuclei_headless"):
                    db.set_meta(project.db_path, key, settings[key])
        if session:
            from app import sessions
            try:
                sessions.get_session(project, session)
            except sessions.SessionError as exc:
                raise ValueError(f"session {session!r} is unavailable: {exc}") from exc
        with run_context(project, scan_id, scope_lines, session=session):
            return _run_scan(project, collector_names, workdir, on_progress,
                             scan_id, max_workers, include_subdomains)
