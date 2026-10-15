"""Scan orchestrator: project setup, sequential collectors, DB persistence,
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app import db, scope
from app.collectors import (
    broken_links_check,
    cdn_bypass,
    cdn_detect,
    cloud_storage_recon,
    crawler,
    dns_enum,
    dns_recon,
    favicon_cms,
    github_recon,
    graphql_detect,
    js_analysis,
    live_hosts,
    nuclei_scan,
    osint_dorks,
    osint_emails,
    osint_metadata,
    param_discovery,
    port_scan,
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

    # Tier 1 — need subdomain_enum's hosts persisted
    "wayback_urls": {"subdomain_enum"},

    # Tier 2 — need live_hosts' alive/dead status, or crawler's endpoints,
    # or dns_enum's A records already persisted
    "screenshot": {"live_hosts"},
    "favicon_cms": {"live_hosts"},
    "osint_metadata": {"crawler"},
    "dns_recon": {"dns_enum"},
    "broken_links_check": {"crawler"},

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
    "js_analysis": 30, "cdn_detect": 10, "port_scan": 90, "graphql_detect": 15,
    "param_discovery": 45, "tech_fingerprint": 20, "waf_detect": 15,
    "github_recon": 10, "cloud_storage_recon": 20, "takeover_check": 15,
    "nuclei_scan": 300,
}

# Binary each collector shells out to (stdlib-only collectors: []). Used by
# dry-run to report found/missing per collector. Fallbacks noted where a
# pure-Python path exists when the binary is absent.
COLLECTOR_BINS: dict[str, list[str]] = {
    "subdomain_enum": ["subfinder (fallback: crt.sh)"],
    "live_hosts": ["httpx (fallback: python probe)"],
    "dns_enum": ["dnsx (fallback: socket)"],
    "crawler": ["hakrawler (fallback: python crawler)"],
    "js_analysis": [],
    "cdn_detect": [],
    "port_scan": ["naabu", "nmap (fallback: stdlib connect scan)"],
    "graphql_detect": [],
    "param_discovery": ["arjun (fallback: built-in miner)"],
    "tech_fingerprint": [],
    "waf_detect": ["wafw00f (fallback: header heuristic)"],
    "github_recon": [],
    "cloud_storage_recon": [],
    "takeover_check": ["py:dnspython (python package)"],
    "nuclei_scan": ["nuclei"],
    "wayback_urls": ["waymore (fallbacks: waybackurls, archive.org API)",
                     "waybackurls"],
    "screenshot": ["gowitness (no fallback — skipped if missing)"],
    "favicon_cms": ["py:mmh3 (favicon hashing)"],
    "dns_recon": ["dnsx (fallback: dnspython)", "py:dnspython"],
    "osint_dorks": [],
    "osint_emails": ["theHarvester (optional, free core always runs)"],
    "osint_metadata": ["exiftool (fallback: pypdf, PDF-only)"],
    "cdn_bypass": ["hakoriginfinder (optional, crt.sh fallback)"],
    "broken_links_check": ["py:dnspython (optional, socket fallback)"],
}


def _all_deps() -> dict[str, set[str]]:
    merged = {k: set(v) for k, v in COLLECTOR_DEPS.items()}
    merged.update({k: set(v) for k, v in OPT_IN_DEPS.items()})
    return merged


def plan_tiers(collector_names: list[str]) -> list[list[str]]:
    """Topological batches (Kahn's algorithm) over the dependency graph.

    Unknown names raise ValueError. A selected collector pulls in its
    dependencies automatically (closure), so `--collectors port_scan` still
    runs cdn_detect first. Deterministic: ready sets are sorted.
    """
    deps = _all_deps()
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
    names = collector_names or list(DEFAULT_ORDER)
    tiers = plan_tiers(names)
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
    names = collector_names or list(DEFAULT_ORDER)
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
                    __import__(spec[3:].split(" ")[0])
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
    return {"scope_preview": scope_preview, "scope_note": root_note,
            "profile": profile, "workers": workers,
            "tiers": tiers, "tier_etas": [round(e, 1) for e in est["tier_etas"]],
            "per_collector": {k: round(v, 1) for k, v in est["per_collector"].items()},
            "binaries": binaries,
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
                    "display": str(net), "detail": f"Network {net} — every address in range",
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
    clean_target = target.strip().lower()
    if "://" in clean_target:
        clean_target = clean_target.split("://", 1)[1].split("/", 1)[0]
    clean_target = clean_target.split(":")[0].lstrip("*.")
    if not clean_target:
        raise ValueError("empty target — operator must supply a domain (--target)")

    proj_name = name or sanitize_name(clean_target)
    project_dir = PROJECTS_DIR / proj_name
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / "runs").mkdir(exist_ok=True)
    db_path = project_dir / "project.db"
    scope_path = project_dir / ".scope"

    db.init_project_db(db_path)
    db.set_meta(db_path, "name", proj_name)
    db.set_meta(db_path, "root_target", clean_target)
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
        endpoint_id: int | None = None
        if f.endpoint_path:
            endpoint_id = db.add_endpoint(
                project.db_path, host_id, f.endpoint_path, scan_id,
                source=f.endpoint_source or f.kind,
            )
        if f.kind == "tech":
            val = f.value
            # values like "server-header: nginx/1.24" or plain "WordPress"
            if val.startswith("server-header:"):
                val = val[len("server-header:"):].strip()
            software, _, version = val.partition(" ")
            software = software.strip() or val.strip()
            version = version.strip() or None
            try:
                raw = json.loads(f.raw_json) if f.raw_json else {}
                src = str(raw.get("source", "banner-grab"))
            except ValueError:
                src = "banner-grab"
            db.add_tech(project.db_path, host_id, software[:200], version, src)
        db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id,
            f.category, f.kind, f.value, f.raw_json,
        )


def run_scan(
    project: Project,
    collector_names: list[str] | None = None,
    workdir: Path | None = None,
    on_progress: ProgressFn | None = None,
    scan_id: int | None = None,
    max_workers: int = 4,
) -> int:
    names = collector_names or list(DEFAULT_ORDER)
    tiers = plan_tiers(names)  # validates names + closes over dependencies
    flat = [c for tier in tiers for c in tier]
    if len(flat) != len(names):
        extra = sorted(set(flat) - set(names))
        log.info("scan dependencies auto-included: %s", extra)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    rundir = project.project_dir / "runs" / ts
    rundir.mkdir(parents=True, exist_ok=True)
    if workdir is None:
        workdir = rundir

    # log everything to runs/<ts>/run.log, not just stdout
    logfile = rundir / "run.log"
    file_handler = logging.FileHandler(logfile, encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root_logger = logging.getLogger()
    root_logger.addHandler(file_handler)
    try:
        if scan_id is None:
            scan_id = db.create_scan(project.db_path)
        log.info("scan %d started: project=%s target=%s tiers=%s workers=%d",
                 scan_id, project.name, project.root_target, tiers, max_workers)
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
                    return cname, fn(project, workdir, **kwargs)
                except (OSError, ValueError, TimeoutError, PermissionError) as exc:
                    log.exception("collector %s failed: %s", cname, exc)
                    return cname, exc

            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=max(1, min(int(max_workers), len(todo)))) as pool:
                futures = {pool.submit(_one, cname): cname for cname in todo}
                for future in concurrent.futures.as_completed(futures):
                    cname = futures[future]
                    try:
                        _, outcome = future.result()
                    except (OSError, ValueError, RuntimeError) as exc:
                        log.exception("collector %s crashed: %s", cname, exc)
                        failed.append(cname)
                        _emit(on_progress, cname, "finished",
                              {"error": str(exc)[:200]})
                        continue
                    if isinstance(outcome, BaseException):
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
                        db.mark_checkpoint_done(project.db_path, scan_id, cname)
                    except (OSError, ValueError) as exc:
                        log.warning("checkpoint write failed for %s (ignored): %s",
                                    cname, exc)
                    log.info("collector %s: %d findings persisted",
                             cname, len(findings))
                    _emit(on_progress, cname, "finished", {"findings": len(findings)})
        # Playbook engine (hot-reload + suggest-only). Its failure must never
        # fail the scan — suggestions are advisory, recon data is the asset.
        _emit(on_progress, "playbook_engine", "started")
        try:
            from app import playbook_engine
            n_sugg = len(playbook_engine.match_and_record(project, scan_id))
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
        db.finish_scan(project.db_path, scan_id, "done")
        log.info("scan %d finished (done). failed collectors: %s",
                 scan_id, failed or "none")
        return scan_id
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        # sqlite3.Error included: a project DB deleted mid-scan (or any
        # operational DB failure) must mark the scan failed, not traceback.
        log.exception("scan crashed: %s", exc)
        try:
            db.finish_scan(project.db_path, db.create_scan(project.db_path), "failed")
        except (OSError, ValueError) as e2:
            log.error("could not mark scan failed: %s", e2)
        raise
    finally:
        root_logger.removeHandler(file_handler)
        file_handler.close()
