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
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app import crawl_modes, db, inputs, scope, sessions
from app.inputs import GENERIC_FORM_NAMES, STRONG_FORM_PARAMS
from app.collectors import (
    broken_links_check,
    cdn_bypass,
    cdn_detect,
    cname_policy,
    cloud_storage_recon,
    cms_scan,
    content_discovery,
    crawler,
    dns_enum,
    dns_recon,
    favicon_cms,
    github_actions_audit,
    github_recon,
    graphql_detect,
    graphql_scan,
    js_analysis,
    live_hosts,
    mail_hygiene,
    nikto_scan,
    nuclei_scan,
    osint_dorks,
    osint_emails,
    osint_metadata,
    param_discovery,
    port_scan,
    robots_routes,
    saas_tool_detect,
    screenshot,
    subdomain_enum,
    takeover_check,
    tech_fingerprint,
    tls_scan,
    waf_detect,
    wpscan,
    wayback_urls,
    browser_discovery,
    interactive_discovery,
)
from app.config import PROJECTS_DIR
from app.models import Finding, Project

log = logging.getLogger(__name__)

CollectorFn = Callable[[Project, Path], list[Finding]]
ProgressFn = Callable[[str, str, Optional[dict]], None]  # (name, started|finished, info)

from app.collectors import active_web, authz_matrix, bypass_probes, capabilities, form_probe, passive_http_checks, pathways, post_probe, unauth_access  # noqa: E402

from app.collectors import config_surface, menu_routes

COLLECTORS: dict[str, CollectorFn] = {
    "subdomain_enum": subdomain_enum.run,
    "live_hosts": live_hosts.run,
    "dns_enum": dns_enum.run,
    "crawler": crawler.run,
    # Dual-mode rule: observe every discovered route anonymously AND as the
    # bound session, so login-gated pages are data instead of blind spots.
    "crawl_modes": crawl_modes.run,
    "js_analysis": js_analysis.run,
    # GET-only object-id extraction + A/B/anonymous authorization matrix.
    # Needs a bound session and a peer session; otherwise it records why it
    # did nothing and sends no request.
    "authz_matrix": authz_matrix.run,
    # GET-only anonymous replay of every object-bearing route; no session
    # required, so it closes the inventory-wide gap left by the A/B matrix.
    "unauth_access": unauth_access.run,
    # Generic capability layer (app/capabilities). Off unless
    # UDJAT_CAPABILITIES names it; the profile comes from labs/<lab>.
    "capabilities": capabilities.run,
    # Path-tree shadow: off unless UDJAT_PATH_TREES=shadow. Discovers chains
    # and writes a report only; no request, no finding, no verdict change.
    "pathways": pathways.run,
    # Read-only bypass modules in the default plan: no session needed, GET
    # only, bounded, and each one carries its own baseline/control/recheck.
    "bypass_probes": bypass_probes.run,
    "cdn_detect": cdn_detect.run,
    "port_scan": port_scan.run,
    "graphql_detect": graphql_detect.run,
    "graphql_scan": graphql_scan.run,
    "param_discovery": param_discovery.run,
    "tech_fingerprint": tech_fingerprint.run,
    "waf_detect": waf_detect.run,
    "wpscan": wpscan.run,
    "cms_scan": cms_scan.run,
    "tls_scan": tls_scan.run,
    "passive_http_checks": passive_http_checks.run,
    "form_probe": form_probe.run,
    # A POST <select> menu declares routes no crawler can reach;
    # the collector records them before parameters are mined.
    "menu_routes": menu_routes.run,
    "config_surface": config_surface.run,
    "robots_routes": robots_routes.run,
    "post_probe": post_probe.run,
    "github_recon": github_recon.run,
    "cloud_storage_recon": cloud_storage_recon.run,
    "takeover_check": takeover_check.run,
    # Passive CNAME-only policy check: records third-party hosts and refuses
    # active tests to them until the operator decides (round item [7]).
    "cname_policy": cname_policy.run,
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
    # Active GET-only probes — safe-default, part of every normal scan.
    "active_web_safe": active_web.run_safe,
    # Managed-browser discovery is opt-in: it needs a saved session and is
    # intentionally outside the default plan.
    "browser_discovery": browser_discovery.run,
    # One-shot form interaction is a separate opt-in stage: it is the only
    # browser path that submits a form, so it never enters the default plan.
    "interactive_discovery": interactive_discovery.run,
    # Active probes that may POST/create a session — explicit opt-in only.
    "nuclei_scan": nuclei_scan.run,
    "active_web": active_web.run,
    "content_discovery": content_discovery.run,
    "nikto_scan": nikto_scan.run,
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
    "robots_routes": {"subdomain_enum"},
    "crawl_modes": {"crawler"},
    "wpscan": {"tech_fingerprint"},
    "cms_scan": {"tech_fingerprint"},
    "graphql_scan": {"graphql_detect"},
    "waf_detect": {"subdomain_enum"},
    "passive_http_checks": {"subdomain_enum"},
    "form_probe": {"crawler"},
    "post_probe": {"crawler"},
    "menu_routes": {"form_probe"},
    "config_surface": {"crawler", "menu_routes"},
    "cloud_storage_recon": {"subdomain_enum"},
    "takeover_check": {"subdomain_enum"},
    "graphql_detect": {"subdomain_enum"},
    # Safe active GET probes need only the project base URL and scope; no
    # dependency on the crawl, so a normal scan gets them without selecting
    # active_web by name. Gated families live in OPT_IN_DEPS instead.
    "active_web_safe": set(),
    # Static tree discovery only in shadow mode; a role-bound runner will add
    # the crawler dependency when it is approved.
    "pathways": set(),

    # Tier 2 — need live_hosts' alive/dead status (db.host_finding_summary)
    # or crawler's endpoints (db.list_endpoints)
    "cdn_detect": {"live_hosts"},
    # tech_fingerprint reads live_hosts' persisted httpx tech rows before
    # deciding whether its own -td tier is needed; the dependency is what makes
    # that read reliable (P12d).
    "tech_fingerprint": {"subdomain_enum", "live_hosts"},
    "js_analysis": {"crawler"},
    "authz_matrix": {"crawler", "js_analysis"},
    "unauth_access": {"crawler", "js_analysis"},
    "capabilities": {"crawler", "unauth_access"},
    "bypass_probes": {"crawler"},
    "param_discovery": {"crawler", "menu_routes"},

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
    "cname_policy": {"subdomain_enum"},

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
    # Sends its own bounded detection probes; selected explicitly, never in
    # DEFAULT_ORDER.  No host dependency: it targets the project base URL.
    "active_web": set(),
    # Needs a browser plus a saved session; selected explicitly. It opens only
    # routes the page exposes and records their XHR/fetch requests.
    "browser_discovery": set(),
    # Needs a browser, a saved session, and (for POST) the explicit
    # UDJAT_INTERACTIVE_SUBMIT=allow acknowledgement.
    "interactive_discovery": set(),
    # testssl.sh opens many handshakes per host (minutes), so it is a deep
    # opt-in audit, never part of the default plan.
    "tls_scan": {"live_hosts"},
    # Path brute force and nikto are noisy; both are read-only but opt-in.
    "content_discovery": {"live_hosts"},
    "nikto_scan": {"live_hosts"},
}

PERF_PROFILES = {"low": 2, "balanced": 4, "max": 8}  # max_workers for ThreadPoolExecutor

# Rough starting point only (seconds) — self-corrects from scan 2 onward
# once per-project history exists. Same values as the spec's seed table.
SEED_ESTIMATES: dict[str, float] = {
    "subdomain_enum": 20, "live_hosts": 15, "dns_enum": 10, "crawler": 60,
    "crawl_modes": 45,
    "js_analysis": 30, "authz_matrix": 90, "unauth_access": 90, "capabilities": 60, "bypass_probes": 20, "cdn_detect": 10, "port_scan": 90,     "graphql_detect": 15,
    "graphql_scan": 60,
    "param_discovery": 45,
    "tls_scan": 300, "tech_fingerprint": 20, "waf_detect": 15, "passive_http_checks": 15, "form_probe": 45, "post_probe": 40,
    "github_recon": 10, "cloud_storage_recon": 20, "takeover_check": 15,
    "nuclei_scan": 300,
    "active_web": 180, "active_web_safe": 120,
    "content_discovery": 180, "nikto_scan": 120, "cms_scan": 90,
    "browser_discovery": 180,
    "interactive_discovery": 30,
    "pathways": 2,
    "github_actions_audit": 60,
    "saas_tool_detect": 30,
    "mail_hygiene": 10,
    "cname_policy": 10,
    "robots_routes": 30,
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
    "js_analysis": ["katana (JS-endpoint tier)", "jsluice (local NDJSON parser)"],
    "authz_matrix": ["py:urllib (GET-only A/B replay, no external binary)"],
    "unauth_access": ["py:urllib (GET-only anonymous replay, no external binary)"],
    "capabilities": ["py:urllib (env-gated capability modules, no external binary)"],
    "pathways": [],
    "cdn_detect": [],
    "port_scan": ["naabu", "nmap (fallback: stdlib connect scan)"],
    "graphql_detect": [],
    "graphql_scan": ["graphql-cop (only confirmed GraphQL endpoints)"],
    "param_discovery": ["x8 (metered; fallback: built-in miner)",
                        "arjun (unmetered, so refused)",
                        "paramspider (passive archive seed)"],
    "tech_fingerprint": ["httpx -td (optional tier)", "whatweb (optional second engine)"],
    "wpscan": ["wpscan"],
    "cms_scan": ["droopescan (Drupal/Joomla/SilverStripe/Moodle only)"],
    "tls_scan": ["testssl.sh (primary; opt-in; metered)",
                 "sslyze (fallback; metered)"],
    "content_discovery": ["feroxbuster (primary; metered)",
                          "dirsearch (fallback; metered)"],
    "nikto_scan": ["nikto (opt-in; metered)"],
    "waf_detect": ["wafw00f (fallback: header heuristic)"],
    "github_recon": ["git", "gitleaks", "noseyparker", "trufflehog"],
    "cloud_storage_recon": [],
    "takeover_check": ["py:dnspython (python package)"],
    "nuclei_scan": ["nuclei"],
    "browser_discovery": ["py:playwright (Chromium)"],
    "interactive_discovery": ["py:playwright (Chromium)"],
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
    "robots_routes": ["py:urllib (GET-only robots.txt/sitemap probe, no external binary)"],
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
# Collectors whose traffic cannot be proven to ride the shared budget are
# opt-in. They are not broken — they are unmeterable, and carrying them in the
# default plan made every scan 'partial' before it started:
#   wayback_urls  -> queries web.archive.org, not the target; the target
#                    gateway refuses it (out of scope) and a provider bucket
#                    does not meter a third-party binary's own HTTP client.
#   osint_emails  -> theHarvester queries search engines the same way.
#   screenshot    -> a headless browser issues subresource requests outside any
#                    proxy flag we can verify.
# Selecting them explicitly still runs them and still reports the refusal; the
# difference is that a default scan no longer inherits a guaranteed failure.
UNMETERED_OPT_IN = frozenset({"wayback_urls", "osint_emails", "screenshot"})

DEFAULT_ORDER: list[str] = [
    c for tier in plan_tiers(list(COLLECTOR_DEPS)) for c in tier
    if c not in UNMETERED_OPT_IN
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
        scope_url = _explicit_port_url(head)
        result = {"kind": "url", "host": host,
                  "display": f"{host} (path /{tail})",
                  "detail": f"URL on {host} — path noted, project tracks the host",
                  "likely_subdomain": len(host.split(".")) > 2, "value": host,
                  "path": "/" + tail.strip("/")}
        if scope_url:
            result["scope_url"] = scope_url
        return result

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
        result = {"kind": "url", "host": host,
                  "display": f"{host}" + (f" (path {path})" if path else ""),
                  "detail": f"URL on {host} — project tracks the host",
                  "likely_subdomain": len(host.split(".")) > 2, "value": host}
        if path:
            result["path"] = path.rstrip("/") or "/"
        # An explicit port is part of the destination, not a display detail:
        # dropping it makes the scope rule crawl the default port instead
        # (measured 2026-10-29 on a target that only answers on :8080).
        if parts.port is not None:
            result["scope_url"] = f"{parts.scheme}://{parts.netloc}"
        return result

    # host:port (including an IP, which used to return before the port was
    # read: a target on http://10.0.0.5:8080 silently became 10.0.0.5:80)
    if s.count(":") == 1 and "[" not in s:
        head, _, port_text = s.partition(":")
        try:
            ipaddress.ip_address(head)
            port = int(port_text) if port_text.isdigit() else 0
            if 0 < port < 65536:
                return {"kind": "ip", "host": head,
                        "display": f"{head}:{port}",
                        "detail": f"IP address {head} on port {port}",
                        "likely_subdomain": False, "value": head,
                        "scope_url": f"http://{head}:{port}"}
            return {"kind": "ip", "host": head,
                    "display": head, "detail": f"IP address {head}",
                    "likely_subdomain": False, "value": head}
        except ValueError:
            pass
        _check_domain(head.lower())
        result = {"kind": "domain", "host": head.lower(), "display": head.lower(),
                  "detail": f"Domain {head.lower()}",
                  "likely_subdomain": len(head.split(".")) > 2,
                  "value": head.lower()}
        scope_url = _explicit_port_url(s)
        if scope_url:
            result["scope_url"] = scope_url
        return result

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


def _explicit_port_url(value: str) -> str | None:
    """The concrete base URL when `value` names a port, else None.

    `host:port` has no scheme; plain HTTP is the honest default there — a port
    that speaks TLS cannot be guessed from the string, and the scope rule can
    be edited by the operator when it does.
    """
    import urllib.parse
    parts = urllib.parse.urlsplit(value if "://" in value else "//" + value)
    if parts.port is None or not parts.hostname:
        return None
    scheme = parts.scheme or "http"
    return f"{scheme}://{parts.netloc}"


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


def project_base_url(project: Project) -> str:
    """The concrete origin a port-qualified target was created with, or ''.

    Callers fall back to their own scheme probing when this is empty, which is
    exactly the behaviour every existing project has.
    """
    try:
        return db.get_meta(project.db_path, "base_url") or ""
    except (OSError, ValueError, sqlite3.Error):
        return ""


def project_seed_paths(project: Project) -> list[str]:
    """Operator-named start paths for this project (context paths, deep links)."""
    try:
        from app import project_settings
        return [p for p in project_settings.allow_list(project, "seed_paths")
                if p.startswith("/")]
    except (ImportError, OSError, ValueError):
        return []


def project_start_url(project: Project) -> str:
    """The declared origin plus the first operator seed path, when known."""
    base = project_base_url(project)
    paths = project_seed_paths(project)
    if base and paths:
        return base.rstrip("/") + paths[0]
    return base


def auto_scope_lines(root_target: str, base_url: str | None,
                     include_subdomains: bool,
                     existing_lines: list[str] | tuple[str, ...] = ()) -> list[str]:
    """Build the automatic scope without dropping explicit deny rules.

    Auto is allowed to choose the root allow rule.  It is not allowed to
    silently remove an operator's ``!host`` exclusions: losing a deny rule can
    turn a deliberately narrow authorization into a wider scan.  Other custom
    lines are still replaced by Auto; choose Custom scope to preserve the whole
    file.
    """
    if base_url:
        lines = [str(base_url)]
    else:
        root = str(root_target).strip()
        lines = [root] if include_subdomains else ["=" + root]
    for raw in existing_lines:
        value = str(raw or "").strip()
        if value.startswith("!") and value not in lines:
            lines.append(value)
    return lines


def project_targets(project: Project) -> list[str]:
    """The scan roots for this project, in order; the root is always first.

    Existing single-target projects have no ``targets`` meta and fall back to
    ``root_target``. A multi-target project stores the list as JSON in
    project_meta so a scan can create one run per root.
    """
    raw = db.get_meta(project.db_path, "targets")
    values: list[str] = []
    if raw:
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            parsed = []
        if isinstance(parsed, list):
            for item in parsed:
                value = str(item or "").strip()
                if value and value.lower() not in {v.lower() for v in values}:
                    values.append(value)
    root_key = project.root_target.lower()
    values = [project.root_target] + [v for v in values
                                      if v.lower() != root_key]
    return values


def set_project_targets(project: Project, targets: list[str]) -> list[str]:
    """Normalize and store scan roots, adding any missing scope rules.

    Adding a target is an explicit operator action, so the matching scope
    line is written too; a target the operator did not add is never silently
    authorized. CIDRs are refused here: a scan needs a concrete host.
    """
    values: list[str] = []
    parsed_by_value: dict[str, dict] = {}
    for raw in targets:
        parsed = parse_target_input(str(raw))
        if parsed["kind"] == "cidr":
            raise ValueError("scan targets must be a host or URL, not a CIDR")
        value = str(parsed["value"]).strip()
        key = value.lower()
        if key in parsed_by_value:
            continue
        parsed_by_value[key] = parsed
        values.append(value)
    if not values:
        raise ValueError("at least one scan target is required")
    root_key = project.root_target.lower()
    values = [project.root_target] + [v for v in values
                                      if v.lower() != root_key]
    db.set_meta(project.db_path, "targets", json.dumps(values))

    existing = scope.load_scope_lines(project.project_dir)
    lines = list(existing)
    for value in values:
        parsed = parsed_by_value.get(value.lower())
        if parsed is None:
            parsed = parse_target_input(value)
        host = str(parsed["host"])
        if scope.host_is_candidate(host, lines):
            continue
        line = str(parsed.get("scope_url") or host)
        if line not in lines:
            lines.append(line)
    if lines != existing:
        scope.write_scope(project.project_dir, lines)
    return values


def target_project(project: Project, target: str) -> Project:
    """The same project state with a different scan root (for one target's run)."""
    return Project(
        name=project.name, root_target=target,
        project_dir=project.project_dir, db_path=project.db_path,
        scope_path=project.scope_path,
    )


def auto_scope_lines_many(targets: list[str], include_subdomains: bool,
                          existing_lines: list[str] | tuple[str, ...] = ()) -> list[str]:
    """Auto scope for every target, preserving explicit deny rules."""
    lines: list[str] = []
    for target in targets:
        parsed = parse_target_input(target)
        base = parsed.get("scope_url")
        for line in auto_scope_lines(str(parsed["value"]), base,
                                     include_subdomains, []):
            if line not in lines:
                lines.append(line)
    for raw in existing_lines:
        value = str(raw or "").strip()
        if value.startswith("!") and value not in lines:
            lines.append(value)
    return lines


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
    db_path = db.db_path_for(project_dir, proj_name)
    scope_path = project_dir / ".scope"

    db.init_project_db(db_path)
    db.set_meta(db_path, "name", proj_name)
    existing = db.get_meta(db_path, "root_target")
    if existing and existing != clean_target:
        raise ValueError("project already belongs to a different target")
    if not existing:
        db.set_meta(db_path, "root_target", clean_target)
    if not db.get_meta(db_path, "targets"):
        db.set_meta(db_path, "targets", json.dumps([clean_target]))
    if not db.get_meta(db_path, "created_at"):
        db.set_meta(db_path, "created_at", datetime.now(timezone.utc).isoformat())

    base_url = parsed.get("scope_url")
    if base_url:
        # The concrete origin (scheme + port) is project state: collectors that
        # build a URL must use it instead of guessing https then http on the
        # default port. Only set for targets that named a port, so existing
        # projects keep their exact behaviour.
        db.set_meta(db_path, "base_url", base_url)
    if not scope_path.exists():
        # The scope line carries an explicit scheme/port when the operator gave
        # one, because that is what the crawl seeds from; root_target stays the
        # bare host so host-level comparisons are unchanged.
        scope.write_scope(project_dir, [base_url or clean_target])

    # A target URL may name a context path (http://host/app).  The project is
    # still host-scoped, but the crawl must START at that path instead of the
    # web root: dropping it made a valid target look empty and sent every
    # collector to the wrong page.  The path is an operator seed, not a scope
    # narrowing rule, so a later normal link on the same host remains reachable.
    target_path = str(parsed.get("path") or "").strip()
    if target_path and target_path != "/":
        project = Project(
            name=proj_name, root_target=clean_target,
            project_dir=project_dir, db_path=db_path, scope_path=scope_path,
        )
        try:
            from app import project_settings
            seeds = project_settings.allow_list(project, "seed_paths")
            if target_path not in seeds:
                project_settings.set(project, "seed_paths", seeds + [target_path])
        except (OSError, ValueError) as exc:
            log.warning("could not record target path %r as a seed: %s",
                        target_path, exc)

    return Project(
        name=proj_name, root_target=clean_target,
        project_dir=project_dir, db_path=db_path, scope_path=scope_path,
    )


def _persist(project: Project, scan_id: int, findings: list[Finding]) -> None:
    for f in findings:
        hostname = f.hostname.lower()
        root = project.root_target.lower()
        if hostname == root or hostname.endswith("." + root):
            parent = project.root_target
        else:
            # A finding can name a foreign host (redirect, asset, link). It
            # belongs to the scan that owns that host, not to this target;
            # recomputing from this root collapsed it to a registrable domain
            # and overwrote the owner's grouping.
            parent = db.host_parent_domain(project.db_path, f.hostname) or f.hostname
        host_id = db.upsert_host(
            project.db_path, f.hostname,
            parent,
            scan_id,
            is_root=(f.hostname.lower() == project.root_target.lower()),
            status=("alive" if f.kind == "live_host"
                    else "dead" if f.kind == "live_host_unreachable" else None),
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
        # Parameter discoveries are inventory, not only a finding.  Persist
        # them on the endpoint so the export and the graph do not have to
        # reconstruct them from free-text finding values.
        if endpoint_id is not None:
            try:
                raw = json.loads(f.raw_json or "{}")
            except (TypeError, ValueError):
                raw = {}
            if isinstance(raw, dict):
                source = (str(raw.get("source") or f.endpoint_source
                                 or f.kind or "legacy"))
                named = []
                if f.kind in ("discovered_param", "declared_param"):
                    named.append((str(raw.get("param") or ""), source))
                for field_name in raw.get("body_fields") or ([]):
                    named.append((str(field_name or ""), "js_analysis"))
                for param_name, param_source in named:
                    if param_name:
                        db.add_endpoint_param(
                            project.db_path, endpoint_id, param_name,
                            discovery_source=param_source,
                            source_mode="unknown", scan_id=scan_id)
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


def _url_shaped(value: str) -> bool:
    """True when a parameter's own value is a full URL (not a bare path)."""
    value = (value or "").strip().lower()
    return value.startswith(("http://", "https://", "//")) and len(value) > 3


#: Parameters whose VALUE is what a query is built from. A redirect parameter
#: is a path; these are the ones an injection actually rides. Kept short on
#: purpose: the bridge exists to stop a real, already-discovered parameter from
#: being invisible to the injection playbooks, not to suggest SQLi on every
#: parameter the miner happens to name.
INJECTION_PARAM_FAMILIES = frozenset({
    "id", "q", "query", "search", "s", "sort", "order", "filter",
    "cat", "category", "product", "item", "page", "offset", "limit"})


def _bridge_injection_params(project, scan_id: int, playbook_engine) -> int:
    """A-24: a discovered value-shaped parameter reaches sqlmap-injection-probe.

    Measured 2026-11-03 on PracticeC: `/rest/products/search?q` was
    registered as a discovered parameter and was injectable, but no suggestion
    was ever created — the SQLi playbook was only reachable through a fuzzer
    hit, and the fuzzer never probes a seeded parameter. The bridge closes that
    gap for the parameter names a query is actually built from; the evidence
    gate stays where it was (the check itself decides confirmed/not_found).
    """
    try:
        rows = db.query_findings(project.db_path, kind="discovered_param",
                                 scan_id=scan_id, limit=500)
    except (OSError, ValueError):
        return 0
    n = 0
    error_routes = _evidence_routes(project, scan_id, _SQL_EVIDENCE_KIND_RE)
    for row in rows:
        try:
            raw = json.loads(row.get("raw_json") or "{}")
        except (ValueError, TypeError):
            continue
        if not isinstance(raw, dict):
            raw = {}
        param = str(raw.get("param", "")).strip().lower()
        if not param:
            continue
        hostname = row.get("hostname", "")
        route = str(raw.get("path") or row.get("endpoint_path") or "/")
        route = route.split("?", 1)[0] or "/"
        reason = _injection_param_reason(param, route, str(hostname).lower(),
                                         raw, error_routes)
        if not reason:
            continue
        if playbook_engine._deduped(project, hostname, "sqlmap-injection-probe",
                                    row.get("service_id")):
            continue
        try:
            db.add_match(project.db_path, row["id"], "sqlmap-injection-probe",
                         status="suggested",
                         result=f"[scan {scan_id}] param bridge: {reason}")
            n += 1
        except (OSError, ValueError) as exc:
            log.debug("injection bridge skipped for %s: %s", param, exc)
    return n


def _bridge_redirect_params(project, scan_id: int, playbook_engine) -> int:
    """A-20: discovered redirect-shaped parameters reach open-redirect-probe.

    Keyword scoring cannot see a family token for every spelling (a 'next'
    finding matches none of the other family words), so this mirrors A-18's
    fuzz class bridge: suggestion-stage only, deduped per host+service, and
    execution stays behind the normal approval gate.
    """
    try:
        rows = db.query_findings(project.db_path, kind="discovered_param",
                                 scan_id=scan_id, limit=500)
    except (OSError, ValueError):
        return 0
    n = 0
    location_routes = _location_routes(project, scan_id)
    for row in rows:
        try:
            raw = json.loads(row.get("raw_json") or "{}")
        except (ValueError, TypeError):
            continue
        param = str(raw.get("param", "")).strip().lower() if isinstance(raw, dict) else ""
        if not param:
            continue
        hostname = row.get("hostname", "")
        route = str((raw.get("path") if isinstance(raw, dict) else None)
                    or row.get("endpoint_path") or "/")
        route = route.split("?", 1)[0] or "/"
        reason = _redirect_param_reason(param, route, str(hostname).lower(),
                                        location_routes)
        if not reason:
            continue
        if playbook_engine._deduped(project, hostname, "open-redirect-probe",
                                    row.get("service_id")):
            continue
        try:
            db.add_match(project.db_path, row["id"], "open-redirect-probe",
                         status="suggested",
                         result=f"[scan {scan_id}] param bridge: {reason}")
            n += 1
        except (OSError, ValueError) as exc:
            log.error("redirect param bridge match failed: %s", exc)
    # Value-shape half: a parameter that already carries a full URL is a
    # redirect candidate whatever its name is. The name list above only ever
    # found `/disclaimer.htm?url=`, so a `?dest=https://...` was invisible.
    try:
        inventory = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError, sqlite3.Error):
        inventory = []
    for row in inventory:
        query = str(row.get("query") or "")
        if not query:
            continue
        hostname = row.get("hostname") or ""
        for name, value in urllib.parse.parse_qsl(query, keep_blank_values=True):
            if not _url_shaped(value):
                continue
            if playbook_engine._deduped(project, hostname, "open-redirect-probe",
                                        row.get("service_id")):
                continue
            finding_id = row.get("finding_id")
            if finding_id is None:
                continue
            try:
                db.add_match(project.db_path, finding_id, "open-redirect-probe",
                             status="suggested",
                             result=f"[scan {scan_id}] value bridge: parameter "
                                    f"'{name}' already carries a URL-shaped value")
                n += 1
            except (OSError, ValueError) as exc:
                log.error("redirect value bridge match failed: %s", exc)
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
            if kind == "cors_policy":
                # A wildcard without credentials is recorded for inventory but
                # has no proven impact (the program excludes non-sensitive
                # CORS).  Do not spend a suggestion on it.
                try:
                    cors_raw = json.loads(row.get("raw_json") or "{}")
                except (TypeError, ValueError):
                    cors_raw = {}
                if str(cors_raw.get("impact") or "") == "none proven":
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


def _bridge_header_override(project, scan_id: int, playbook_engine) -> int:
    """Evidence-gated route-override suggestion (one host, 4 GETs max).

    The class check runs at suggestion time and only a *confirmed* flip
    becomes a match, so the queue never carries a blind "maybe this proxy
    trusts X-Original-URL" row. Nothing here names a protected path: the
    probe only asks whether a path the server hard-404s starts answering
    2xx when a client-supplied override names /. A soft 404 is skipped.
    """
    from app import checks as checks_module
    try:
        rows = db.query_findings(project.db_path, kind="live_host",
                                 scan_id=scan_id, limit=100)
    except (OSError, ValueError):
        return 0
    n = 0
    for row in rows:
        hostname = row.get("hostname", "")
        if not hostname:
            continue
        if playbook_engine._deduped(project, hostname,
                                    "header-route-override",
                                    row.get("service_id")):
            continue
        try:
            verdict, summary, evidence, _, _ = checks_module.route_override_probe(
                project, hostname)
        except (OSError, ValueError, TimeoutError) as exc:
            log.debug("route-override probe skipped for %s: %s", hostname, exc)
            continue
        if verdict != "confirmed":
            continue
        try:
            db.add_match(project.db_path, row["id"], "header-route-override",
                         status="suggested",
                         result=f"[scan {scan_id}] route override: {summary} "
                                f"[{evidence}]")
            n += 1
        except (OSError, ValueError) as exc:
            log.error("route-override bridge failed for %s: %s", hostname, exc)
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
        # A static asset file (`/image/.../1.jpg`, measured on PracticeC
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
# SPA search routes often expose their query only in JavaScript. Seed the
# conventional `q` slot so a dynamic dalfox/sqlmap candidate exists instead of
# silently skipping the route because no server-rendered form named it.
_SEARCH_ROUTE_RE = re.compile(r"(?i)(?:^|/)(?:search|find|query)(?:$|[/_.-])")
_INPUT_STATIC_RE = re.compile(
    r"\.(?:avif|atom|bmp|css|eot|gif|gz|ico|jpeg|jpg|js|map|mjs|mp3|mp4|pdf|"
    r"png|rss|svg|ttf|webm|webp|woff2?|xml)(?:$|\?)", re.I)
# `doc` was removed deliberately (2026-10-27 review): PracticeA's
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
# question it answers. Measured 2026-10-26 on PracticeC: `productId` went to
# sqlmap only because it was listed by name in _SQLI_INPUTS, while `postId`
# (same shape) fell through to dalfox. The suffix must follow a lowercase
# stem, so plain English words that merely end in "id" (`valid`, `grid`) and
# shouting all-caps names (`VALID`) are not id-shaped.
_ID_SHAPED_RE = re.compile(r"[a-z0-9](?:Id|ID|_id)$")
_FORM_INPUT_TYPES = frozenset({"text", "search", "textarea", "select",
                               "url", "email", "tel", "number", "query"})
# Slots whose value is echoed into the page, so an injection-shaped name is also
# a reflection question. `select` is a fixed list and `textarea` is not a URL
# parameter, so neither is included here.
REFLECTIVE_INPUT_TYPES = frozenset({"text", "search", "url", "email", "tel",
                                    "number", "query"})
# A route that NAMES a vulnerability class ("/vulnerabilities/xss_r/",
# "/sqli/", "/brute/", "/fi/"). On such a page an ordinary field name is
# mechanism evidence rather than a label: the page exists to be that exercise,
# and its input is the only thing the exercise can act on. Deliberately narrow
# -- it keys on the page DECLARING its class, not on the field being
# interesting by itself, so an ordinary /search or /contact form is untouched.
# Measured 2026-10-27: matches 11 of PracticeA's 16 module routes and none of
# `/`, `/login.php`, `/search`, `/contact`, `/account/profile`,
# `/post/42/comment`, `/api/v1/users`, `/newsletter`, `/index.php`, `/about`,
# `/assets/app.js`.
_DECLARED_CLASS_ROUTE_RE = re.compile(
    r"(?:^|/)(?:xss|sqli|sql|blind|brute|fi|lfi|rfi|upload|csrf|redirect|redir|exec|"
    r"cmd|inject|injection|traversal|ssrf|xxe|deserial|include|authbypass|"
    r"weak_id)(?:[_\-.]|/|$)", re.I)
_SQLI_CLASS_ROUTE_RE = re.compile(
    r"(?:^|/)(?:sqli|sql|inject|injection|blind)(?:[_\-.]|/|$)", re.I)
_XSS_CLASS_ROUTE_RE = re.compile(r"(?:^|/)xss(?:[_\-.]|/|$)", re.I)

def _redirect_param_name(name: str) -> bool:
    """True for a redirect-shaped name in any common spelling.

    Exact family membership missed `ReturnUrl` and `redirectTo`; those are
    the same mechanism as `return`/`redirect`, just camel-cased or suffixed.
    This is deliberately name-shape only: execution still belongs to the
    playbook's evidence check.
    """
    low = re.sub(r"[^a-z0-9]+", "", str(name or "").lower())
    return bool(re.search(
        r"redirect|returnurl|nexturl|continueurl|(?:^|)(?:url|uri|next|return|continue)$",
        low))
# --- Evidence-driven promotion of discovered parameters ---------------------
# The name lists (INJECTION_PARAM_FAMILIES, _redirect_param_name) are hints, not
# a definition: an allowlist can only name the spellings someone already thought
# of. PracticeB's `/sqli_1.php?title=` is a real SQL injection whose parameter is
# called `title`, and no word list would have contained it. These helpers promote
# a parameter from OBSERVED evidence instead:
#   * the route's own name declares the exercise class (`/sqli_*`, `/redir*`),
#   * a collector already recorded a database-error/injection finding on that
#     exact host+path (kind matched by regex, so a future boolean/timing verdict
#     counts without editing this file),
#   * the route's stored observation came back with a Location header.
# A promotion is still only a SUGGESTION; the bounded check decides truth.
# error_signature_* is what a quote/error probe writes when the app
# leaked its own exception text; sql/inject covers the verdict kinds
# (sql_error_disclosure, any future sqli-* boolean/timing verdict), so
# a new evidence kind needs no edit here.
_SQL_EVIDENCE_KIND_RE = re.compile(r"sql|inject|error_signature", re.I)
_REDIRECT_ROUTE_CLASS_RE = re.compile(
    r"(?:^|/)(?:redir(?:ect)?s?|redirector|goto|forward)(?:[_\-.]|/|$)", re.I)
_EVIDENCE_SCAN_LIMIT = 2000


def _route_pair(hostname, endpoint_path) -> tuple[str, str]:
    """(host, path) key; the query string is not part of a route identity."""
    host = str(hostname or "").strip().lower()
    path = str(endpoint_path or "").split("?", 1)[0] or "/"
    return host, path


def _row_route(row: dict) -> tuple[str, str]:
    """The route a finding belongs to, preferring the raw_json's own path.

    Findings written without an endpoint_id (a param_discovery hit, an
    observation attached after the fact) carry the path in raw_json only.
    """
    path = ""
    raw_text = str(row.get("raw_json") or "")
    if raw_text:
        try:
            raw = json.loads(raw_text)
        except (ValueError, TypeError):
            raw = None
        if isinstance(raw, dict):
            path = str(raw.get("path") or "")
    if not path:
        path = str(row.get("endpoint_path") or "/")
    return _route_pair(row.get("hostname"), path)


def _evidence_routes(project, scan_id: int, kind_re) -> set[tuple[str, str]]:
    """Host+path pairs where a finding's KIND already proves the class."""
    routes: set[tuple[str, str]] = set()
    try:
        rows = db.query_findings(project.db_path, scan_id=scan_id,
                                 limit=_EVIDENCE_SCAN_LIMIT)
    except (OSError, ValueError, sqlite3.Error):
        return routes
    for row in rows:
        if not kind_re.search(str(row.get("kind") or "")):
            continue
        key = _row_route(row)
        if key[0]:
            routes.add(key)
    return routes


def _location_routes(project, scan_id: int) -> set[tuple[str, str]]:
    """Host+path pairs whose stored observation answered with a Location.

    Query values are never recorded, so "this parameter controls Location"
    cannot be read from storage; a route that already redirects is the
    observable half. Whether THIS parameter controls the header stays the
    probe's question.
    """
    routes: set[tuple[str, str]] = set()
    try:
        rows = db.query_findings(project.db_path, scan_id=scan_id,
                                 limit=_EVIDENCE_SCAN_LIMIT)
    except (OSError, ValueError, sqlite3.Error):
        return routes
    for row in rows:
        raw_text = str(row.get("raw_json") or "")
        if "location" not in raw_text.lower():
            continue
        try:
            raw = json.loads(raw_text or "{}")
        except (ValueError, TypeError):
            continue
        if not isinstance(raw, dict):
            continue
        location = ""
        response = raw.get("response")
        if isinstance(response, dict):
            location = str(response.get("location") or "")
        if not location:
            location = str(raw.get("location") or "")
        if not location:
            continue
        key = _row_route(row)
        if key[0]:
            routes.add(key)
    return routes


def _injection_param_reason(param: str, path: str, host: str, raw: dict,
                            error_routes: set[tuple[str, str]]) -> str:
    """Why this parameter is a SQL-injection candidate, or '' when it is not."""
    if param in INJECTION_PARAM_FAMILIES:
        return f"value-shaped parameter '{param}'"
    if path and _SQLI_CLASS_ROUTE_RE.search(path):
        return (f"parameter '{param}' on a route whose name declares an "
                f"injection class ({path})")
    if (host, path) in error_routes:
        return (f"parameter '{param}' on a route that already produced a "
                f"database-error/injection finding")
    for key in ("sql_error", "error_signature", "sqli_evidence"):
        if isinstance(raw, dict) and raw.get(key):
            return f"parameter '{param}' carries recorded injection evidence"
    return ""


def _redirect_param_reason(param: str, path: str, host: str,
                           location_routes: set[tuple[str, str]]) -> str:
    """Why this parameter is a redirect candidate, or '' when it is not."""
    if _redirect_param_name(param):
        return f"redirect-shaped parameter '{param}'"
    if path and _REDIRECT_ROUTE_CLASS_RE.search(path):
        return (f"parameter '{param}' on a route whose name declares a "
                f"redirect class ({path})")
    if (host, path) in location_routes:
        return (f"parameter '{param}' on a route that already answered with "
                f"a Location header")
    return ""

_MAX_INPUTS_PER_ENDPOINT = 6
_MAX_INPUT_SUGGESTIONS = 120
# A form field carrying an anti-CSRF secret. Its presence means the form
# already has the defence a CSRF playbook describes, and its NAME must never
# be read as an identity field: PracticeA's protected login form carries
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
# Framework state and anti-CSRF scaffolding. A second-order candidate must be a
# field the USER types, not a hidden token the page carries.
_STATE_NAME_RE = re.compile(
    r"(?i)^(?:__|_)?(?:viewstate|eventvalidation|viewstategenerator|"
    r"csrf|xsrf|token|authenticity|nonce)")
# A password field whose NAME says new/confirm/reset belongs to a credential
# CHANGE, not a login: `username` + `new_password` is an account-recovery
# form, and a throttle probe there answers no question. Measured on the stored
# corpus 2026-10-27: without this guard the rule fired on
# matrix-all-renamed `/alt/191/account-recovery-reset` and
# matrix-all195-exact `/docs/account/reset`, both `username` + `new_password`.
# With it, exactly those 4 fires (2 labs x exact/renamed) disappear and all 87
# other fires — every real login page — stay. PracticeA is unaffected: its login
# and brute forms carry one password field named `password`.
_CHANGE_PASSWORD_RE = re.compile(
    r"new|conf|confirm|repeat|again|reset|retype", re.I)


def _record_selector_name(name: str) -> bool:
    """True when the name itself identifies a record selector.

    `id`/`ids` and `<stem>Id`/`<stem>ID`/`<stem>_id` name the row a route
    reads. That meaning does not depend on how many other inputs share the
    page: `?id=1&NewsAd=...` asks two separate questions, and suppressing
    `id` because `NewsAd` exists hides the selector (measured on testaspnet
    2026-10-30). The suffix must follow a lowercase stem, so `valid`/`grid`
    are not selectors.
    """
    low = name.lower()
    return low in ("id", "ids") or bool(_ID_SHAPED_RE.search(name))


def _input_candidates(row: dict) -> list[dict]:
    """Value-free inputs of one endpoint: query names + non-token form fields."""
    path = str(row.get("path") or "")
    # A static asset is not an injection surface. Before this gate, the SPA's
    # /screenshot.jpg kept getting a `v` candidate and dalfox suggestions even
    # though the user explicitly asked for dynamic search routes instead.
    if _INPUT_STATIC_RE.search(path):
        return []
    out: list[dict] = []
    seen: set[tuple] = set()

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
        # The record selector is the exception. `_input_playbook` routes
        # `id`/`*Id` to sqlmap, but this gate used to run first and drop the
        # name whenever the page had a second input. That made the sqlmap
        # branch unreachable on PracticeA's `/vulnerabilities/sqli/` form (only
        # field `id`) and again on testaspnet's `?id=...&NewsAd=...` pages
        # (2026-10-30). A selector does not become a label because a second
        # field exists: each input answers its own question, and the ordinary
        # generic names still stay closed below.
        if (low in GENERIC_FORM_NAMES and low not in STRONG_FORM_PARAMS
                and field_type != "file"
                and not declared
                and not _record_selector_name(name)):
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
    # The stored query can still be HTML-escaped (`?id=3&amp;NewsAd=...`,
    # G-14). Splitting it raw yields a parameter literally named
    # `amp;NewsAd`, which queued its own dalfox suggestion next to the real
    # one for months. inputs.query_params owns that decoding for every
    # source, so this path must go through it rather than parse raw.
    for name in inputs.query_params("?" + (row.get("query") or "")):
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
            # A <select> is a fixed choice list, not a text sink; PracticeA's
            # security-level and language selectors are not XSS parameters.
            # On a page that declares its class it IS the sink, though: DOM
            # XSS exposes exactly one `<select name="default">` and nothing
            # else, so the blanket skip made that module invisible at every
            # security level (measured 2026-10-27).
            if (field_type == "select" and not declared
                    and not _redirect_param_name(field.get("name"))):
                continue
            if auth_form and field_type in ("text", "email", "tel"):
                continue
            # A field of a GET form does not travel in a body: submitting it
            # produces `?name=value`, which is a query parameter by every
            # definition the rest of the tool uses. Passing the input's own
            # `type` through instead made `_input_playbook` read a GET form's
            # text field as a reflection question, so the query-parameter rule
            # (`id` -> sqlmap) could never apply to it. Measured on PracticeA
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
    if (_SEARCH_ROUTE_RE.search(path)
            and not any(str(c.get("name") or "").lower() == "q" for c in out)):
        add("q", "query", "", "get", path or "/")
    return out[:_MAX_INPUTS_PER_ENDPOINT]


def _input_playbooks(name: str, field_type: str,
                     path: str = "") -> list[str]:
    """Every probe class this input is evidence for; suggestion only.

    One input can be evidence for two questions. `query` on a search form is a
    SQL-injection candidate by name and a reflected-input candidate by type,
    and the single-class mapping silently dropped the second: on AltoroMutual
    `/search.jsp?query` reflects its value raw (measured 2026-10-29) while the
    queue carried sqlmap only, so the confirmed XSS was a false negative.

    The addition is deliberately narrow: XSS is added only where the input was
    already an injection candidate and its type is a reflective slot. Sink
    classes (file upload, command injection, traversal, redirect) stay alone.
    """
    primary = _input_playbook(name, field_type)
    if primary is None:
        return []
    out = [primary]
    if (primary == "sqlmap-injection-probe"
            and field_type in REFLECTIVE_INPUT_TYPES):
        out.append("dalfox-xss-probe")
    # Route-declared evidence is the general fallback for a route whose own
    # name says it is that exercise class.  It is not a PracticeB name list: the
    # rule applies to any `/sqli_*`, `/injection/*`, `/xss_*`, `/redir_*`
    # route and still requires the normal scope/evidence check at execution.
    if path:
        if (_SQLI_CLASS_ROUTE_RE.search(path)
                and "sqlmap-injection-probe" not in out
                and (field_type in REFLECTIVE_INPUT_TYPES
                     or field_type == "query")):
            out.insert(0, "sqlmap-injection-probe")
        if (_XSS_CLASS_ROUTE_RE.search(path)
                and "dalfox-xss-probe" not in out
                and field_type in REFLECTIVE_INPUT_TYPES):
            out.append("dalfox-xss-probe")
    if (_redirect_param_name(name)
            and "open-redirect-probe" not in out):
        out.append("open-redirect-probe")
    return out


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


# A page that CREATES accounts is not a login surface. Needed because the two
# forms can be byte-identical: measured on testaspnet.vulnweb.com 2026-10-30,
# `/Signup.aspx` and `/login.aspx` both serve `tbUsername` + `tbPassword`, so no
# field-shape rule separates them (G-19).
_REGISTRATION_ROUTE_RE = re.compile(
    r"(?i)(?:^|[/_.-])(?:sign[-_]?up|register|registration|create[-_]?account)"
    r"(?:$|[/_.-])")
# A JS/API call whose route names authentication. JSON body fields on these
# routes are credential slots: the login injection class lives here even when
# the page has no HTML <form> for the crawler to see.
_JSON_AUTH_ROUTE_RE = re.compile(
    r"(?i)(?:^|/)(?:login|sign[-_]?in|auth|authenticate|session|token|oauth)"
    r"(?:$|[/_.-])")


def _reflection_slots(scan_findings: list[dict]) -> set[tuple[int, str]]:
    """(endpoint_id, parameter) pairs with observed raw GET reflection.

    Dalfox is a reflection probe.  A field's input type says only that a
    browser can submit it; it does not say the server echoes the value into
    HTML.  The form/param bridge used to queue dalfox for every text field on
    every form, which made 64/64 suggestions false on the clean PracticeD crawl
    (2026-11-15).  Keep the type-based bridge for SQLi/login/upload classes,
    but make the XSS class wait for the collector's own
    ``reflected_input_raw`` evidence for the same endpoint and parameter.

    ``reflected_input_escaped`` is deliberately excluded: it proves the value
    reached the page but was safely encoded, which is a negative for this
    playbook.  POST reflection evidence is also excluded because
    ``post_probe`` records all submitted field names, not the one that was
    actually reflected; admitting every field from that record would recreate
    the same guessing problem.
    """
    slots: set[tuple[int, str]] = set()
    for finding in scan_findings:
        if str(finding.get("kind") or "") != "reflected_input_raw":
            continue
        endpoint_id = finding.get("endpoint_id")
        try:
            raw = json.loads(finding.get("raw_json") or "{}")
        except (TypeError, ValueError):
            continue
        param = str((raw or {}).get("param") or "").strip().lower()
        if endpoint_id and param:
            try:
                slots.add((int(endpoint_id), param))
            except (TypeError, ValueError):
                continue
    return slots


def _login_forms(row: dict) -> list[dict]:
    """Forms that are LOGIN surfaces: an identity field plus a password field.

    Deliberately not "any form with a password". PracticeA's CSRF module is
    `password_new` + `password_conf` — a password CHANGE — and queueing a
    throttle probe there would be a wrong playbook. Requiring an identity
    field is what separates the two, and the token filter has to run first or
    the protected form's `user_token` reads as an identity.

    Each returned form carries `identity` = (action, field set): the form's own
    name. One login form is served at every route that redirects to it —
    /login, /login/ and both /profile routes all render action='/login' — so
    deduping by route produced four identical suggestions on one host (measured
    on the non-PracticeA PilotLab, 2026-10-27). Deduping by form identity collapses
    them to one without losing a second, genuinely different login form.
    """
    out: list[dict] = []
    for form in row.get("forms") or ():
        fields = form.get("fields") or ()
        types = {str(f.get("type") or "text").lower() for f in fields}
        if "password" not in types:
            continue
        # A profile/upload form often carries a password field beside
        # `fullName`, `email` and a file input (PracticeD's PathTraversal
        # profile-upload lessons are the measured case).  It is not a login
        # surface: there is nothing to throttle, and `fullName` must not be
        # mistaken for a credential identity slot.  A file input is a
        # structural discriminator, not a target-specific name.
        if "file" in types:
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
        # A registration surface is not a login surface. This cannot be decided
        # structurally: measured on testaspnet.vulnweb.com 2026-10-30,
        # `/Signup.aspx` and `/login.aspx` serve the SAME credential form
        # (`tbUsername` + `tbPassword`; login only adds `cbPersistCookie`), so
        # every field-shape rule keeps both or drops both. The route/action
        # word is the only signal that separates them, and it is a universal
        # one — a page that creates accounts says so (G-19).
        if _REGISTRATION_ROUTE_RE.search(str(action)) or \
                _REGISTRATION_ROUTE_RE.search(str(row.get("path") or "")):
            continue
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


def _json_api_param(path: str, fields: list[str]) -> str:
    """Pick the JSON body field a SQLi suggestion should target.

    Auth routes expose a credential slot even when the field name (`email`,
    `user`) is not SQL-shaped. Other JSON routes must earn a suggestion from
    the same names the form bridge already uses for SQLi (`q`, `id`, ...).
    """
    clean: list[str] = []
    for raw in fields:
        name = str(raw or "").strip()
        if name and not _INPUT_SKIP_RE.search(name) and name not in clean:
            clean.append(name)
    if not clean:
        return ""
    if _JSON_AUTH_ROUTE_RE.search(path):
        for name in clean:
            if _IDENTITY_FIELD_RE.search(name):
                return name
        return clean[0]
    for name in clean:
        if name.lower() in _SQLI_INPUTS or _ID_SHAPED_RE.search(name):
            return name
    return ""


# A parameter that answers a quote with a hard 4xx has already told us what it
# is: the application parsed the value and refused it before it could reach a
# query. Queueing an injection probe there is a suggestion the tool cannot
# support — the check would spend its approval on a body it already knows is
# rejected. Measured on PracticeC.shop 2026-10-28: `/catalog/product?productId`
# and `/blog/post?postId` answer `1'` with 400 (a 20-byte "Invalid ... ID"
# page) and the type-driven bridge queued sqlmap on both anyway; PracticeA's `id`
# answers 200 with a SQL error at every level, so the gate cannot hide a real
# injection there.
_QUOTE_REJECT_STATUSES = frozenset({400, 422})
# A quote that makes the query blow up is the cheapest genuine injection signal
# a scanner can get without mutating anything. Measured on PracticeC.shop
# 2026-10-28: `/catalog?category=Accessories'` answers 500 while the same
# parameter with a valid category answers 200 — the declared SQL injection on
# that route, which the type-driven bridge never queued because `category` is a
# <select>, not a text field.
_SQL_ERROR_RE = re.compile(
    r"SQL syntax|mysqli?_|SQLSTATE|ORA-\d{4,}|PostgreSQL.{0,40}ERROR|"
    r"unclosed quotation|SQL error|sqlite3?\.|syntax error at or near", re.I)
_QUOTE_SIGNAL_CAP = 24
# Unquoted baseline bodies, keyed by (origin, route). Only used to veto a
# text-only quote signal whose marker is already on the clean page.
_quote_baselines: dict[tuple[str, str], str] = {}


# Fields a quote probe should not spend a request on: they are credentials or
# anti-CSRF material, and a quote in them can never reach a query the page
# executes.
_QUOTE_FIELD_SKIP_RE = re.compile(
    r"csrf|token|nonce|authenticity|captcha|password|passwd|secret", re.I)


def _quote_field_candidates(row: dict) -> list[tuple[str, str, str]]:
    """(name, action_url, action_path) for every GET form field worth a quote.

    ``_input_candidates`` deliberately treats hidden and select fields as weak
    *suggestion* evidence, because a hidden field is usually a token.  A quote
    probe is a different question: it asks only whether the value reaches the
    database unsafely, and it is read-only.  PracticeC.shop's declared SQL
    injection sits in ``<input type=hidden name=category>``, so restricting the
    probe to text fields made the injection invisible at every level.
    """
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    origin = str(row.get("origin") or "")
    default_path = str(row.get("path") or "/")
    for form in row.get("forms") or ():
        method = str(form.get("method") or "get").lower()
        if method != "get":
            continue
        action = str(form.get("action") or "") or (origin + default_path)
        parts = urllib.parse.urlsplit(action)
        action_path = parts.path or default_path
        for field in form.get("fields") or ():
            name = str(field.get("name") or "").strip()
            if not name or _QUOTE_FIELD_SKIP_RE.search(name):
                continue
            if str(field.get("type") or "").lower() in ("submit", "button",
                                                         "reset", "image"):
                continue
            if name.lower() in seen:
                continue
            seen.add(name.lower())
            out.append((name, action, action_path))
    return out


def _quote_probe(project, row: dict, param: str,
                 seed: str = "udjat", action: str | None = None) -> tuple[int | None, str]:
    """One read-only GET with a quote appended; returns (status, body)."""
    action = str(action or (str(row.get("origin") or "")
                            + str(row.get("path") or "/")))
    parts = urllib.parse.urlsplit(urllib.parse.urldefrag(action)[0])
    if not parts.scheme or not parts.netloc:
        return None, ""
    query = [(k, v) for k, v in urllib.parse.parse_qsl(
        parts.query, keep_blank_values=True)
        if k.lower() != param.lower()]
    query.append((param, seed + "'"))
    probe = urllib.parse.urlunsplit((
        parts.scheme, parts.netloc, parts.path,
        urllib.parse.urlencode(query), ""))
    from app import checks as checks_module
    from app import runtime
    active = runtime.current.get()
    ctx = nullcontext() if active else runtime.run_context(project)
    # A quote probe against an authenticated page must carry the scan's
    # host-bound session; otherwise the anonymous redirect/page (HTTP 200)
    # hides the SQL error and the bridge silently loses the injection. The
    # PracticeD `/SqlInjectionMitigations/servers` endpoint is the measured
    # case (2026-11-15): authenticated `column=1'` is a 500 SQL error, while
    # the anonymous probe is a 200 page. Never fall back to another host's
    # cookie: `headers_for` is host- and scheme-bound and returns nothing
    # when the binding does not match.
    auth_headers: dict[str, str] = {}
    if active and active.get("session"):
        try:
            auth_headers = sessions.headers_for(
                active.get("project") or project, active["session"],
                parts.netloc, scheme=parts.scheme)
        except (OSError, ValueError):
            auth_headers = {}
    try:
        with ctx:
            # checks._http returns the status for error responses too; the old
            # crawler call returned (None, body) on success, so the ONLY thing
            # that could ever confirm a quote signal was the body text. On
            # PracticeA that queued sqlmap for `doc` on /instructions.php — a page
            # that merely talks about SQL — with "HTTP None" as its evidence
            # (measured 2026-10-29). Status must be real.
            status, headers, body = checks_module._http(
                "GET", probe, headers=auth_headers, follow_redirects=False)
            # A redirect to another host is the host's answer; a redirect to
            # THIS host is transport. The endpoint inventory records /catalog
            # under `http://PracticeC.shop:80` while the page lives on https,
            # so the first measurement of `category=1'` was "HTTP 302, no SQL
            # error" — a transport hop read as a clean answer, which suppressed
            # the very injection the parameter has (measured 2026-10-29). Follow
            # same-host redirects only, bounded, keeping the final status.
            hops = 0
            seen = {probe}
            while (status in (301, 302, 303, 307, 308) and hops < 3
                   and headers.get("location")):
                nxt = urllib.parse.urljoin(probe, headers["location"])
                target = urllib.parse.urlsplit(nxt)
                # Compare HOSTNAMES, not netlocs: the inventory records
                # `PracticeC.shop:80` and the canonical site answers on
                # `PracticeC.shop` (implicit 443). Same host, different port,
                # is the exact hop this loop exists for; a different hostname
                # still stops it.
                if (target.hostname != parts.hostname
                        or target.scheme not in ("http", "https")
                        or nxt in seen):
                    break
                seen.add(nxt)
                hops += 1
                probe = nxt
                status, headers, body = checks_module._http(
                    "GET", probe, headers=auth_headers,
                    follow_redirects=False)
            return status, body
    except (OSError, ValueError, TimeoutError):
        return None, ""


def _quote_measure(project, candidate: dict, row: dict,
                   cache: dict | None = None) -> dict:
    """One read-only GET with a quote appended; returns what the app did.

    The same observation answers two questions with opposite signs:
    a 4xx says the value was parsed and refused before it could reach a query
    (never queue an injection probe there), while a 5xx or a SQL error string
    says it did reach one (that IS the evidence the suggestion has to carry).
    Measuring it twice was the round-10 bug: the type bridge claimed
    `/catalog?category` first, so the probe that proves the injection never ran
    and the suggestion shipped with `form/param bridge` as its whole evidence.

    Fail-open by design: an unreachable host or a refused request is not
    negative evidence. Only GET-shaped candidates are probed — a POST form's
    body is the check's job behind its own approval, never the bridge's.
    ``cache`` is per bridge run, so two bridges looking at the same parameter
    spend one request instead of two.
    """
    empty = {"status": None, "rejected": False, "hard": False,
             "text": False, "probed": False}
    if os.environ.get("UDJAT_BRIDGE_QUOTE_PROBE", "1") == "0":
        return empty
    if str(candidate.get("method") or "get").lower() != "get":
        return empty
    if candidate.get("post_fields"):
        return empty
    param = str(candidate.get("name") or "")
    if not param:
        return empty
    action = str(candidate.get("action") or "")
    path = str(candidate.get("action_path") or row.get("path") or "/")
    if not action:
        action = str(row.get("origin") or "") + path
    parts = urllib.parse.urlsplit(urllib.parse.urldefrag(action)[0])
    if not parts.scheme or not parts.netloc:
        return empty
    path = parts.path or path
    key = (parts.scheme + "://" + parts.netloc, path, param.lower())
    if cache is not None and key in cache:
        return cache[key]
    seed = "1" if str(candidate.get("type") or "").lower() in (
        "query", "number", "integer") else "udjat"
    try:
        status, body = _quote_probe(project, row, param, seed=seed,
                                    action=action)
    except (OSError, ValueError, TimeoutError):
        # _quote_probe already swallows transport errors; a future probe that
        # raises must still not turn a failed measurement into a signal.
        status, body = None, ""
    hard = bool(status and status >= 500)
    text = bool(_SQL_ERROR_RE.search(body or ""))
    if text and not hard:
        # Text-only evidence needs a control: a page that already carries the
        # same marker WITHOUT the quote is describing SQL, not failing on it.
        from app import runtime
        baseline_key = (str(row.get("origin") or ""), path)
        if baseline_key not in _quote_baselines:
            try:
                with (nullcontext() if runtime.current.get()
                      else runtime.run_context(project)):
                    _quote_baselines[baseline_key] = crawler._fetch_text(
                        baseline_key[0] + path)
            except (OSError, ValueError, TimeoutError):
                _quote_baselines[baseline_key] = ""
        if _SQL_ERROR_RE.search(_quote_baselines[baseline_key]):
            text = False
    measure = {"status": status,
               "rejected": bool(status in _QUOTE_REJECT_STATUSES),
               "hard": hard, "text": text, "probed": True}
    if cache is not None:
        cache[key] = measure
    return measure


def _quote_rejects_param(project, candidate: dict, row: dict) -> int | None:
    """The 4xx status when the application rejected the value outright."""
    measure = _quote_measure(project, candidate, row)
    return int(measure["status"]) if measure["rejected"] else None


def _quote_label(measure: dict | None, param: str, path: str,
                 field_type: str, method: str, scan_id: int) -> str:
    """Suggestion text that names what was measured, not just what was assumed."""
    prefix = f"[scan {scan_id}] "
    if not measure or not measure.get("probed"):
        return (prefix + f"form/param bridge: {param} ({field_type}, "
                f"{method.upper()}) on {path}")
    if measure["hard"] or measure["text"]:
        detail = (f"HTTP {measure['status']}" if measure["status"]
                  else "transport error")
        if measure["text"]:
            detail += ", SQL error text"
        return (prefix + f"quote signal: {param} on {path} -> {detail} "
                f"(payload {param}=...')")
    if measure["status"] is None:
        return (prefix + f"type-based: {param} ({field_type}) on {path}; "
                "quote probe unreachable")
    return (prefix + f"type-based: {param} ({field_type}) on {path}; "
            f"quote probe HTTP {measure['status']}, no SQL error")


def _bridge_probe_key(hostname: str, candidate: dict, row: dict,
                      playbook_id: str) -> tuple:
    """Identity of the live request a suggestion would send.

    Built from the form's action, method and parameter — never from the page
    that happened to render the form. Two different pages with the same search
    form are one probe, and two parameters on one route are two probes.
    """
    probe_path = (candidate.get("action_path") or row.get("path")
                  or "/").rstrip("/") or "/"
    return (hostname, probe_path,
            str(candidate.get("method") or "get").lower(),
            str(candidate.get("name") or "").lower(), playbook_id)


def _bridge_form_inputs(project, scan_id: int, playbook_engine) -> int:
    """Queue behavioural probes for observed forms/params (suggestion only).

    Every match still goes through the existing approval page and the same
    scope/rate/second-confirmation gates as any other playbook. This bridge
    only makes the input VISIBLE to the matcher queue; it never executes.
    """
    try:
        rows = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError, sqlite3.Error) as exc:
        # sqlite3.Error: a project DB from before the crawl-mode tables existed
        # raises "no such table: crawl_mode_diffs" here. Suggestion stage is
        # best-effort, so a degraded DB skips the bridge instead of failing the
        # scan (measured 2026-10-27 on indep-vulnweb and multi-vuln-pilot).
        log.warning("form/param bridge inventory failed: %s", exc)
        return 0
    # JS API calls have no HTML form, so their body schema lives on the
    # endpoint finding written by js_analysis. Keep it separate from
    # endpoint_forms: the request is JSON, not an urlencoded form.
    try:
        scan_findings = db.get_scan_findings(project.db_path, scan_id)
    except (OSError, ValueError, sqlite3.Error):
        scan_findings = []
    reflection_slots = _reflection_slots(scan_findings)
    api_endpoints: dict[int, list[dict]] = {}
    for finding in scan_findings:
        if finding.get("kind") != "endpoint" or not finding.get("endpoint_id"):
            continue
        try:
            raw = json.loads(finding.get("raw_json") or "{}")
        except (TypeError, ValueError):
            continue
        if isinstance(raw, dict) and raw.get("body_fields"):
            api_endpoints.setdefault(int(finding["endpoint_id"]), []).append(raw)
    n = 0
    quote_probes = 0
    # One measurement per (origin, path, parameter) for the whole bridge run:
    # the type bridge and the quote-signal bridge ask the same question about
    # the same input, and asking the live target twice is how a suggestion ends
    # up with no evidence while the probe that proves it is spent elsewhere.
    quote_cache: dict[tuple[str, str, str], dict] = {}
    # One bridge suggestion per host+playbook: the same /instructions.php row
    # exists once per resolved service, and four identical lfi suggestions are
    # noise, not four findings.
    queued: set[tuple] = set()
    # Login suggestions are deduped by FORM identity (action + field set), not
    # by route: the same form is served at every route that redirects to it.
    login_queued: set[tuple] = set()
    for row in rows:
        if n >= _MAX_INPUT_SUGGESTIONS:
            break
        endpoint_id = row.get("id")
        finding_id = row.get("finding_id")
        # An endpoint that discovery recorded but no finding points at (a
        # seeded ?q= route, for example) is still input evidence: the bridge
        # creates its own discovered_param finding when it queues the probe.
        # Requiring an existing finding here silently dropped the seeded
        # parameter that was already confirmed injectable (measured 2026-11-03:
        # /rest/products/search?q produced no sqlmap match in a fresh project).
        if not endpoint_id:
            continue
        hostname = row.get("hostname") or ""
        service_id = row.get("service_id")
        existing = {m.get("playbook_id") for m in row.get("matches") or ()}
        route = row.get("path") or "/"
        for candidate in _input_candidates(row):
            playbooks = _input_playbooks(candidate["name"], candidate["type"], route)
            if not playbooks:
                continue
            # The dedupe key describes the PROBE, not the page that held the
            # form: same action + method + parameter + class is the same live
            # request, wherever it was discovered. Using the page path and
            # omitting the parameter queued 13 identical sqlmap probes on
            # AltoroMutual (13 pages render a search form posting to
            # /search.jsp?query) while suppressing a second parameter on the
            # same route (measured 2026-10-29).
            probe_path = (candidate["action_path"] or row.get("path")
                          or "/").rstrip("/") or "/"
            probe_method = str(candidate.get("method") or "get").lower()
            probe_param = str(candidate["name"]).lower()
            for playbook_id in playbooks:
                # A form field's NAME is not redirect evidence: a profile/edit
                # form can call its data field `url` without ever redirecting.
                # The redirect bridge below still admits a parameter whose
                # own value is URL-shaped, or whose route history shows a
                # Location hop. Without one of those observations, skip.
                if playbook_id == "open-redirect-probe":
                    continue
                # `/blog` and `/blog/` are the same endpoint; the crawl
                # discovers both and discovery can attach the same param to
                # each. The key above folds them because it is built from the
                # probe target, not from the page that held the form.
                key = _bridge_probe_key(hostname, candidate, row, playbook_id)
                if key in queued:
                    continue
                action = candidate["action"] or (row.get("origin", "") +
                                                  (row.get("path") or "/"))
                # A form action of "#" addresses this page; the fragment is
                # never sent, and leaving it in makes the queued target look
                # like a URL with a query after the fragment.
                action = urllib.parse.urldefrag(action)[0]
                path = candidate["action_path"] or row.get("path") or "/"
                param = candidate["name"]
                # Dalfox asks whether the server echoes this value into HTML.
                # A form field's type is not that evidence; queue the XSS
                # class only when the GET reflection collector already saw
                # this endpoint/parameter reflect raw (see _reflection_slots).
                if (playbook_id == "dalfox-xss-probe"
                        and (int(endpoint_id), str(param).lower())
                        not in reflection_slots):
                    continue
                # Measure before queueing an injection suggestion: a value the
                # app already refuses must not become a probe, and a value that
                # breaks its query must become one *with that measurement
                # attached*.
                measure = None
                if playbook_id == "sqlmap-injection-probe":
                    measure = _quote_measure(project, candidate, row,
                                             quote_cache)
                    if measure["rejected"]:
                        # Mark the slot as answered before skipping, or the
                        # same route reached through another page re-probes it.
                        queued.add(key)
                        log.info("form/param bridge: %s on %s answers a quote "
                                 "with %d; not queueing an injection probe",
                                 param, route, measure["status"])
                        continue
                if (playbook_id == "file-upload-probe"
                        and playbook_id in existing):
                    continue
                if playbook_engine._deduped(project, hostname, playbook_id,
                                            service_id):
                    continue
                queued.add(key)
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
                        result=_quote_label(measure, param, path,
                                            candidate["type"],
                                            candidate["method"], scan_id))
                    n += 1
                except (OSError, ValueError) as exc:
                    log.error("form/param bridge failed for %s/%s: %s",
                              endpoint_id, param, exc)
                if n >= _MAX_INPUT_SUGGESTIONS:
                    break
        # Injection evidence the TYPE bridge cannot see: a <select> or a plain
        # query parameter is not mapped to sqlmap, but a quote that errors the
        # query says the value reaches the database in an unsafe way. This is
        # the positive half of the quote gate above: the gate removes a probe
        # the app disproves (400), this one adds a probe the app confirms
        # (5xx / SQL error text).
        route = row.get("path") or "/"
        route_key = route.rstrip("/") or "/"
        quote_targets: list[tuple[str, str, str]] = []
        seen_names: set[str] = set()
        for param_entry in row.get("params") or ():
            name = str((param_entry or {}).get("name") or "").strip()
            if name and name.lower() not in seen_names:
                seen_names.add(name.lower())
                quote_targets.append((name, "", route))
        for name, action, action_path in _quote_field_candidates(row):
            if name.lower() in seen_names:
                continue
            seen_names.add(name.lower())
            quote_targets.append((name, action, action_path))
        for name, action, probe_path in quote_targets:
            if n >= _MAX_INPUT_SUGGESTIONS or quote_probes >= _QUOTE_SIGNAL_CAP:
                break
            probe_key = probe_path.rstrip("/") or "/"
            key = (hostname, probe_key, "get", name.lower(),
                   "sqlmap-injection-probe")
            if key in queued or "sqlmap-injection-probe" in existing:
                continue
            if playbook_engine._deduped(project, hostname,
                                        "sqlmap-injection-probe", service_id):
                continue
            target = {"name": name, "type": "query", "action": action,
                      "method": "get", "action_path": probe_path,
                      "post_fields": []}
            before = len(quote_cache)
            measure = _quote_measure(project, target, row, quote_cache)
            if len(quote_cache) > before:
                quote_probes += 1
            if not (measure["hard"] or measure["text"]):
                continue
            raw = {"host": hostname, "path": probe_path, "param": name,
                   "url": (action or ((row.get("origin") or "") + route)),
                   "source": "quote_signal", "endpoint_id": endpoint_id}
            try:
                signal_finding = db.add_finding(
                    project.db_path, scan_id, row["host_id"], endpoint_id,
                    "INFO", "discovered_param",
                    f"{hostname}{route} ? {name}", json.dumps(raw),
                    service_id)
                db.add_match(
                    project.db_path, signal_finding,
                    "sqlmap-injection-probe", status="suggested",
                    result=_quote_label(measure, name, probe_path, "query",
                                        "get", scan_id))
                queued.add(key)
                n += 1
            except (OSError, ValueError) as exc:
                log.error("quote-signal bridge failed for %s/%s: %s",
                          endpoint_id, name, exc)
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

    # JSON/API bridge: a JS-discovered endpoint can carry a body schema but no
    # HTML form. On an auth route the identity field is the login injection
    # slot; other JSON routes must carry a SQL-shaped field name. Suggestion
    # only — the approval page still owns the confirmation and execution.
    for row in rows:
        if n >= _MAX_INPUT_SUGGESTIONS:
            break
        endpoint_id = row.get("id")
        if not endpoint_id:
            continue
        # Advertised/legacy-unresolved rows are inventory notes, not live
        # routes. Re-queuing their old discovered params against the SPA
        # fallback is how the fake `v` suggestions survived the collector fix.
        if str(row.get("resolution") or "resolved") != "resolved":
            continue
        hostname = row.get("hostname") or ""
        service_id = row.get("service_id")
        existing = {m.get("playbook_id") for m in row.get("matches") or ()}
        for api in api_endpoints.get(int(endpoint_id), ()):
            path = str(api.get("path") or row.get("path") or "/")
            method = str(api.get("method") or "").upper()
            if method not in {"POST", "PUT", "PATCH"}:
                continue
            fields = [str(value).strip()
                      for value in api.get("body_fields") or ()
                      if str(value).strip()]
            param = _json_api_param(path, fields)
            if not param:
                continue
            key = (hostname, path.rstrip("/") or "/", method.lower(),
                   param.lower(), "sqlmap-injection-probe")
            if key in queued or "sqlmap-injection-probe" in existing:
                continue
            if playbook_engine._deduped(project, hostname,
                                        "sqlmap-injection-probe", service_id):
                continue
            body = json.dumps({name: "udjat" for name in fields},
                              separators=(",", ":"))
            action = (str(api.get("url") or "").strip()
                      or (str(row.get("origin") or "") + path))
            raw = {
                "host": hostname, "path": path, "param": param,
                "url": action, "source": "js_api", "endpoint_id": endpoint_id,
                "method": method, "form_method": method.lower(),
                "content_type": "application/json", "body": body,
                "body_fields": fields, "body_format": "json",
            }
            queued.add(key)
            try:
                param_finding = db.add_finding(
                    project.db_path, scan_id, row["host_id"], endpoint_id,
                    "INFO", "discovered_param",
                    f"{hostname}{path} ? {param}", json.dumps(raw), service_id)
                db.add_match(
                    project.db_path, param_finding, "sqlmap-injection-probe",
                    status="suggested",
                    result=(f"[scan {scan_id}] js api bridge: JSON field "
                            f"{param} ({method}) on {path}; suggestion only — "
                            f"run sqlmap and confirm"))
                n += 1
            except (OSError, ValueError) as exc:
                log.error("js api bridge failed for %s/%s: %s",
                          endpoint_id, param, exc)
    log.info("form/param bridge: %d suggestion(s)", n)
    return n


# --- Browser discovery: authorization-shaped input suggestions -----------
# A recorded parameter is not by itself an authorization finding.  These two
# generic shapes are the only cases where the discovery layer can prefill the
# existing assisted checks without guessing a target: an identifier-shaped
# selector (idor-swap) and a boolean gate name (boolean-param-access).
_BROWSER_BOOLEAN_PARAM_RE = re.compile(
    r"^(?:admin|isadmin|is_admin|debug|preview|test|enabled|disabled|"
    r"internal|beta|feature|featureflag|feature_flag|unlock|access|"
    r"superuser|privileged|hidden)$", re.I)


def _bridge_browser_discovery_authz(project, scan_id: int,
                                    playbook_engine) -> int:
    """Suggest the two assisted AUTHZ checks for browser-discovered inputs.

    Only findings written by ``browser_discovery`` participate.  The finding's
    own ``url`` and ``param`` are copied into the match's finding, which is
    exactly what ``prefill_fields`` reads; no request is made here and the
    checks still require their normal operator approval.
    """
    try:
        rows = db.query_findings(
            project.db_path, kind="discovered_param", scan_id=scan_id,
            limit=1000)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("browser-discovery authz bridge query failed: %s", exc)
        return 0
    n = 0
    for row in rows:
        try:
            raw = json.loads(row.get("raw_json") or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(raw, dict) or raw.get("source") != "browser_discovery":
            continue
        param = str(raw.get("param") or "").strip()
        if not param:
            continue
        hostname = str(row.get("hostname") or raw.get("host") or "")
        path = str(raw.get("path") or row.get("endpoint_path") or "/")
        url = str(raw.get("url") or "").strip()
        path_params = {str(name).lower()
                       for name in raw.get("path_params") or ()}
        choices: list[str] = []
        low = param.lower()
        if (low in ("id", "ids") or _ID_SHAPED_RE.search(param)
                or low in path_params):
            choices.append("idor-swap")
        if _BROWSER_BOOLEAN_PARAM_RE.match(param):
            choices.append("boolean-param-access")
        for playbook_id in choices:
            try:
                if playbook_engine._deduped(
                        project, hostname, playbook_id, row.get("service_id")):
                    continue
                from app import checks as checks_module
                has_param_field = any(
                    field.name == "param"
                    for field in checks_module.needs_input(playbook_id))
                prefill = ("url and param prefilled" if has_param_field
                           else "url prefilled")
                db.add_match(
                    project.db_path, row["id"], playbook_id,
                    status="suggested",
                    result=(f"[scan {scan_id}] browser discovery: {param} on "
                            f"{path}; {prefill} — approval required before "
                            f"any request"))
                n += 1
            except (OSError, ValueError) as exc:
                log.debug("browser-discovery authz bridge skipped %s: %s",
                          playbook_id, exc)
    if n:
        log.info("browser-discovery authz bridge: %d suggestion(s)", n)
    return n


# --- A1: second-order injection candidates -------------------------------
# A second-order injection needs two things the crawl can see and one it
# cannot: a value that is STORED through the account, and a page that renders
# it back. The crawl sees the first; only a human read confirms the second. So
# this emits a SUGGESTION that names the storage field, and never writes
# anything: storing a canary is a state-changing POST and needs immediate
# approval, exactly like every other mutation.
_SECOND_ORDER_TYPES = frozenset({"text", "textarea", "email", "url", "tel"})
# Search-shaped names are not storage: they are echoed, not persisted.
_SEARCH_NAME_RE = re.compile(r"(?i)^(?:q|s|search|query|keyword|keywords|term|find)$")
_SECOND_ORDER_CAP = 10
# A security question, recovery answer or OTP is authentication data. It can
# be stored, but writing a canary there changes account recovery, so it is not
# a second-order candidate at all.
_SECOND_ORDER_AUTH_FIELD_RE = re.compile(
    r"(?i)(?:sec(?:urity)?[_-]?question|question|answer|otp|mfa|2fa|"
    r"recovery|passcode|(?:^|[_-])pin(?:$|[_-]))")
# A flag, score or success banner is lesson/result state, not content.
_SECOND_ORDER_PROGRESS_FIELD_RE = re.compile(
    r"(?i)(?:flag|success(?:message)?|confirm|progress|completed|score|points|"
    r"answer|result|number|network_?num)")
# Camel-case secret fields (`secretText`) escaped a token-boundary regex. A
# secret is credential material, not a content sink, even when it is stored.
_SECOND_ORDER_SECRET_FIELD_RE = re.compile(
    r"(?i)(?:^|[_-])secret(?:$|[_-])|secret(?:text|key|value|code|data)")
# A second-order sink stores content that can be rendered later. Requiring a
# content-shaped name is the precision trade: arbitrary text inputs in lesson
# assignments and result forms are excluded rather than guessed at.
_SECOND_ORDER_CONTENT_FIELD_RE = re.compile(
    r"(?i)(?:comment|message|review|feedback|bio|biography|note|description|"
    r"content|body|text|summary|title|post|article|address|about|signature|"
    r"nickname|subject)")
# Auth and validation endpoints decide pass/fail; they are not record stores.
# This is the structural precondition that kept lesson assignment forms
# (`frontendValidation`, `verify-account`) out of the storage queue.
_SECOND_ORDER_NON_STORAGE_ACTION_RE = re.compile(
    r"(?i)(?:^|[/_.-])(?:auth|login|logout|signin|signout|verify|password|"
    r"passwd|reset|register|registration)(?:$|[/_.-])|validation|restrictions?")


def _second_order_suggestions(project, rows, scan_id: int, engine) -> int:
    """Queue second-order candidates for a project that has a session."""
    try:
        from app import sessions as _sessions
        if not _sessions.list_sessions(project):
            # No session means no authenticated surface: a stored value that
            # nobody can write is not a candidate.
            return 0
    except (OSError, ValueError):
        return 0
    queued: set[tuple] = set()
    n = 0
    for row in rows:
        if n >= _SECOND_ORDER_CAP:
            break
        hostname = row.get("hostname") or ""
        path = row.get("path") or "/"
        service_id = row.get("service_id")
        endpoint_id = row.get("id")
        if not endpoint_id or not hostname:
            continue
        for form in row.get("forms") or ():
            if str(form.get("method") or "get").lower() != "post":
                continue
            action = (str(form.get("action") or "").strip()
                      or (str(row.get("origin") or "") + path))
            action = urllib.parse.urldefrag(action)[0]
            if _SECOND_ORDER_NON_STORAGE_ACTION_RE.search(
                    urllib.parse.urlsplit(action).path or "/"):
                continue
            for field in form.get("fields") or ():
                name = str(field.get("name") or "")
                kind = str(field.get("type") or "text").lower()
                if not name or kind not in _SECOND_ORDER_TYPES:
                    continue
                if _SEARCH_NAME_RE.match(name) or _STATE_NAME_RE.match(name):
                    continue
                if _IDENTITY_FIELD_RE.search(name) or _TOKEN_FIELD_RE.search(name):
                    continue
                if _SECOND_ORDER_AUTH_FIELD_RE.search(name):
                    continue
                if _SECOND_ORDER_SECRET_FIELD_RE.search(name):
                    continue
                if _SECOND_ORDER_PROGRESS_FIELD_RE.search(name):
                    continue
                if not _SECOND_ORDER_CONTENT_FIELD_RE.search(name):
                    continue
                key = (hostname, path, name.lower())
                if key in queued:
                    continue
                queued.add(key)
                raw = {"host": hostname, "path": path, "param": name,
                       "source": "second_order", "endpoint_id": endpoint_id,
                       "url": action, "form_method": "post",
                       "field_type": kind, "storage_candidate": True,
                       "form_fields": [str(item.get("name") or "")
                                       for item in form.get("fields") or ()
                                       if item.get("name")],
                       "post_fields": inputs.post_fields(form)}
                try:
                    finding = db.add_finding(
                        project.db_path, scan_id, row["host_id"], endpoint_id,
                        "INFO", "discovered_param",
                        f"{hostname}{path} ? {name}", json.dumps(raw), service_id)
                    db.add_match(
                        project.db_path, finding,
                        "second-order-injection-candidate", status="suggested",
                        result=(f"[scan {scan_id}] authenticated storage field: "
                                f"{name} (POST) on {path} — approve read mode "
                                f"with a value you stored, or write mode to "
                                f"store one canary and scan the discovered "
                                f"sinks (explicit approval required)"))
                    n += 1
                except (OSError, ValueError) as exc:
                    log.error("second-order bridge failed for %s/%s: %s",
                              endpoint_id, name, exc)
    if n:
        log.info("second-order bridge: %d candidate(s)", n)
    return n


# A cookie NAME that identifies a session. Broad on purpose: PHPSESSID,
# JSESSIONID, ASP.NET_SessionId, connect.sid, session, sid.
SESSION_COOKIE_RE = re.compile(
    r"sess|^sid$|_sid|sid$|jsession|aspsession|asp\.net", re.I)
CSRF_PLAYBOOK = "csrf-detection-methodology-state-changing-endpoint-with-no-a"
WEAK_SESSION_PLAYBOOK = "weak-session-id-probe"
# Active session-identifier sampling is OPT-IN and off by default. Six POSTs
# per candidate is state-changing traffic on someone else's server, and the
# playbook that describes this class already declares
# `requires_second_confirmation: true`. A scan must never do it silently.
WEAK_ID_PROBE_ENV = "UDJAT_WEAK_ID_PROBE"
WEAK_ID_MAX_CANDIDATES = 3


def _weak_id_probe_enabled() -> bool:
    return os.environ.get(WEAK_ID_PROBE_ENV, "").strip().lower() in {
        "1", "true", "yes", "on"}


def _session_cookie_header(project, host: str) -> str:
    """The saved session's Cookie header for this host, or "".

    Only a session bound to this exact host is used — `jar_for` refuses any
    other host, so a probe can never borrow another host's credentials.
    """
    try:
        saved = sessions.list_sessions(project)
    except (OSError, ValueError) as exc:
        log.warning("weak-id probe: session list failed: %s", exc)
        return ""
    for entry in saved:
        if str(entry.get("host") or "") != host:
            continue
        try:
            return sessions.jar_for(project, entry["name"], host) or ""
        except (OSError, ValueError, KeyError) as exc:
            log.warning("weak-id probe: session %s unusable: %s",
                        entry.get("name"), exc)
    return ""


def _rotated_cookie_name(project, url: str, cookie_header: str) -> str:
    """Name of the cookie this action reissues, or "".

    The probe cannot assume which cookie rotates: PracticeA's generator sets
    `PracticeASession` while the login page sets `PHPSESSID`, and a fixed guess
    would sample the wrong identifier and report "inconclusive" for a target
    that is in fact weak. One POST, compare names sent vs names returned.
    """
    from app import runtime
    from app.checks import _http

    sent = {part.split("=", 1)[0].strip().lower()
            for part in (cookie_header or "").split(";") if "=" in part}

    def probe():
        code, headers, _body = _http(
            "POST", url, headers={"Cookie": cookie_header} if cookie_header else {},
            body=b"", follow_redirects=False)
        raw = headers.get("set-cookie") or ""
        name = str(raw).split(";", 1)[0].split("=", 1)[0].strip()
        return code, name

    try:
        # An out-of-scope action is a refusal, not a probe result: the same
        # guard every other active check runs before its first request.
        scope.check_or_raise(url, project.project_dir)
        active = runtime.current.get()
        if active:
            code, name = probe()
        else:
            with runtime.run_context(project):
                code, name = probe()
    except (OSError, ValueError, TimeoutError, PermissionError) as exc:
        log.info("weak-id probe: discovery POST failed on %s: %s", url, exc)
        return ""
    if not 200 <= code < 300 or not name:
        return ""
    return name if name.lower() not in sent else ""


def _confirm_weak_session(project, url: str, cookie_name: str,
                          cookie_header: str) -> tuple[bool, str]:
    """(confirmed, one-line evidence) from the existing bounded probe.

    Delegates to `check_weak_session` so a scan and an operator-triggered run
    can never disagree about what "predictable" means. The probe recognises
    three derivable schemes (an arithmetic counter, the server clock, and a
    hash of a small counter) and returns the one it matched in `summary`; the
    caller must quote that summary rather than assume which one it was.
    Anything else — a random identifier, an unavailable baseline — is NOT a
    pass.
    """
    from app import runtime
    from app.detection_probes import check_weak_session

    finding = {"hostname": urllib.parse.urlsplit(url).hostname or ""}
    inputs = {"url": url, "cookie_name": cookie_name, "cookie": cookie_header}
    try:
        active = runtime.current.get()
        if active:
            outcome = check_weak_session(finding, inputs, project)
        else:
            with runtime.run_context(project):
                outcome = check_weak_session(finding, inputs, project)
    except (OSError, ValueError, TimeoutError, KeyError) as exc:
        return False, f"probe error: {exc}"
    return outcome.verdict == "confirmed", outcome.summary


# --- authorization: a lower role receiving the privileged data -------------
AUTHZ_PLAYBOOK = "authorization-matrix"
AUTHZ_MAX_CANDIDATES = 8
# A declared role that outranks another one. Only a role the OPERATOR declared
# is used: the scan never guesses a hierarchy from a username.
PRIVILEGED_ROLE_RE = re.compile(
    # `privileged` is the role the session UI itself writes for an admin
    # login. Leaving it out made every real privileged session invisible to
    # the authz bridge (measured on PracticeC: admin/adminlogin/jim).
    r"admin|root|superuser|supervisor|owner|manager|operator|privileged", re.I)
# A field name that identifies a person/account rather than describing a
# product. Deliberately broad on the family, narrow on the shape.
IDENTITY_KEY_RE = re.compile(
    r"(?:^|_)(?:id|user|email|name|login|account|member|staff)(?:$|_)|"
    r"(?:user|account|member|staff)_?id", re.I)
# A server-side endpoint rather than a page. Pages are excluded because an
# HTML page is not where a missing authorization check exposes data.
ENDPOINT_EXT_RE = re.compile(r"\.[a-z0-9]{2,5}$", re.I)
# A static asset can never be an identity collection. Without this, the
# candidate list filled up with README.md / *.css / *.png and the cap was spent
# before any endpoint a script actually calls (measured on PracticeA14-p6-low:
# 24 of 24 candidates were assets, the 2 real ones never got tried).
STATIC_EXT = frozenset({
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".md", ".txt", ".pdf", ".yml", ".yaml", ".xml", ".csv", ".zip", ".gz",
    ".tar", ".mp4", ".mp3", ".webm", ".html", ".htm",
})


def _identity_records(payload) -> int:
    """How many identity-bearing records a JSON collection holds (0 = none).

    "A list of users" means: two or more objects, a shared key set, and at
    least one identity field in that shared set. A single object, a scalar, a
    list of strings and an error envelope (`{"result": "fail"}`) all return 0
    — the last one matters most, because that is exactly how PracticeA answers a
    denied request at `high`.
    """
    # Most JSON APIs wrap the collection (`{"status":"success","data":[...]}`,
    # `{"items":[...]}`, `{"users":[...]}`). Requiring a top-level list made
    # PracticeC's /api/Users invisible to the authz bridge even when the
    # privileged session received the full user table.
    if isinstance(payload, dict):
        for key in ("data", "items", "results", "users", "records", "rows", "value"):
            inner = payload.get(key)
            if isinstance(inner, (list, dict)):
                return _identity_records(inner)
        return 0
    if not isinstance(payload, list) or len(payload) < 2:
        return 0
    records = [item for item in payload if isinstance(item, dict)]
    if len(records) < 2:
        return 0
    shared = set(records[0])
    for item in records[1:]:
        shared &= set(item)
    if not any(IDENTITY_KEY_RE.search(str(key)) for key in shared):
        return 0
    return len(records)


def _role_sessions(project, host: str) -> tuple[dict, dict] | tuple[None, None]:
    """(privileged, ordinary) saved sessions on this host, by declared role."""
    try:
        saved = sessions.list_sessions(project)
    except (OSError, ValueError) as exc:
        log.warning("authz bridge: session list failed: %s", exc)
        return None, None
    on_host = [s for s in saved if str(s.get("host") or "") == host]
    privileged = next((s for s in on_host
                       if PRIVILEGED_ROLE_RE.search(str(s.get("role") or ""))),
                      None)

    def _is_lower_role(session) -> bool:
        # "authenticated" means the session exists, not that it is less
        # privileged. Treating it as the ordinary role made the bridge send
        # the admin login in place of a real low-privilege session and then
        # silently skip when that session could not read the collection
        # (measured on PracticeC: admin/adminlogin/jim -> adminlogin chosen).
        role = str(session.get("role") or "").strip()
        if not role or role.lower() in ("authenticated", "session"):
            return False
        if privileged is not None and role == str(privileged["role"]):
            return False
        return not PRIVILEGED_ROLE_RE.search(role)

    ordinary = next((s for s in on_host if _is_lower_role(s)), None)
    if privileged is None or ordinary is None:
        return None, None
    return privileged, ordinary


def _fetch_json(project, url: str,
                auth: dict[str, str] | None) -> tuple[int, object]:
    """(status, parsed JSON or None) for one session. Never raises."""
    from app import runtime
    from app.checks import _http

    def call():
        headers = {"Accept": "application/json"}
        headers.update(auth or {})
        code, _headers, body = _http(
            "GET", url, headers=headers, follow_redirects=False)
        try:
            return code, json.loads(body)
        except (ValueError, TypeError):
            return code, None

    try:
        scope.check_or_raise(url, project.project_dir)
        if runtime.current.get():
            return call()
        with runtime.run_context(project):
            return call()
    except (OSError, ValueError, TimeoutError, PermissionError) as exc:
        log.info("authz bridge: fetch failed on %s: %s", url, exc)
        return 0, None


def _bridge_authz(project, scan_id: int, playbook_engine) -> int:
    """A lower role receiving the same identity collection as a privileged one.

    Four conditions, every one of them first-hand:

      1. the endpoint is not a page (a document with a `<title>` is);
      2. anonymous access does NOT yield the collection — so the data is not
         public, whatever status code the app chooses to answer with (PracticeA
         answers 200 with `{"result":"fail"}`, so status alone proves nothing);
      3. the privileged session receives >= 2 identity records;
      4. a session with a different, non-privileged declared role receives the
         same collection.

    Condition 2 is what keeps a public staff directory from being reported as
    an authorization flaw, and condition 4 is the only one that can be a
    finding at all. A role hierarchy is never inferred: both roles come from
    the operator's own session metadata, and without a privileged role the
    bridge does nothing.
    """
    try:
        rows = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("authz bridge inventory failed: %s", exc)
        return 0
    captures = {}
    ids = [r.get("id") for r in rows if r.get("id")]
    if ids:
        try:
            captures = db.endpoint_captures(project.db_path, ids)
        except (OSError, ValueError) as exc:
            log.warning("authz bridge capture read failed: %s", exc)
            return 0
    # A seed route observed by crawl_modes has its anon/auth response block in
    # the endpoint finding, but not necessarily in endpoint_captures (the
    # registration worker queues crawler-discovered rows, not every operator
    # seed). That made /api/Users invisible to the bridge on PracticeC even
    # though the finding itself proved anon=401 / privileged=200. Read the
    # same response block as a fallback; stored captures still win.
    try:
        for finding_row in db.get_scan_findings(project.db_path, scan_id):
            endpoint_id = finding_row.get("endpoint_id")
            if not endpoint_id or finding_row.get("kind") != "endpoint":
                continue
            try:
                raw = json.loads(finding_row.get("raw_json") or "{}")
            except (TypeError, ValueError):
                continue
            resp = raw.get("response") if isinstance(raw, dict) else None
            if not isinstance(resp, dict):
                continue
            anon = resp.get("anon") if isinstance(resp.get("anon"), dict) else {}
            auth = resp.get("auth") if isinstance(resp.get("auth"), dict) else {}
            if not anon and not auth:
                continue
            existing = captures.get(int(endpoint_id)) or {}
            # Current crawl_modes evidence wins over a stale registration row
            # that captured the same route anonymously (auth=401). A valid
            # authenticated observation is the only thing this bridge can use.
            existing_auth = _side_field(existing.get("auth_json"), "status")
            fresh_auth = _side_field(auth, "status") if auth else None
            if existing and not (fresh_auth == 200 and existing_auth != 200):
                continue
            captures[int(endpoint_id)] = {
                "url": str(auth.get("final_url") or anon.get("final_url") or ""),
                "auth_json": resp.get("auth"), "anon_json": resp.get("anon"),
            }
    except (OSError, ValueError) as exc:
        log.warning("authz bridge finding fallback failed: %s", exc)
    # Candidates: data endpoints the crawl captured, plus endpoints a script
    # calls that the crawl never reached. `script_refs` lives on the script's
    # own capture, so this does not depend on the advertised-route pass having
    # run after the script was fetched — measured on PracticeA, that pass caps at
    # 40 URLs per host and never saw `authbypass.js`, which is the only place
    # `get_user_data.php` is named anywhere on the site.
    by_id = {int(r["id"]): r for r in rows if r.get("id")}
    # Two independent sources, strongest first. An endpoint a shipped script
    # calls is first-hand evidence of a data API; a captured route that merely
    # looks file-shaped is a guess. Ordering matters because the candidate cap
    # is a network budget: measured on PracticeA14-p6-low, the guess pile alone was
    # 24 deep, so every script-referenced endpoint would have been cut off.
    script_candidates: list[dict] = []
    captured_candidates: list[dict] = []
    seen_urls: set[str] = set()
    for endpoint_id, capture in captures.items():
        script_url = str(capture.get("url") or "")
        row = by_id.get(int(endpoint_id))
        if not script_url or row is None:
            continue
        parts = _urlsplit_safe(script_url)
        if parts is None or not parts.scheme or not parts.netloc:
            log.warning("authz bridge: invalid capture URL %r", script_url)
            continue
        origin = f"{parts.scheme}://{parts.netloc}"
        # `script_refs` is a field of the captured response side, not a column
        # of `endpoint_captures` — reading it off the row returns None and the
        # whole loop silently does nothing (measured on PracticeA14-p6-low: the
        # bridge never fired end-to-end while the live probe did).
        for path in (_side_field(capture.get("auth_json"), "script_refs") or ()):
            if not isinstance(path, str) or not path.startswith("/"):
                continue
            target = origin + path
            if target in seen_urls:
                continue
            seen_urls.add(target)
            script_candidates.append({
                "endpoint_id": int(endpoint_id),
                "host_id": row.get("host_id"),
                "host": row.get("hostname") or "", "route": path,
                "url": target, "service_id": row.get("service_id"),
                "from_script": script_url})
    for row in rows:
        endpoint_id = row.get("id")
        if not endpoint_id or not row.get("host_id"):
            continue
        route = row.get("path") or "/"
        ext = os.path.splitext(urllib.parse.urlsplit(route).path)[1].lower()
        if ext in STATIC_EXT:
            continue
        capture = captures.get(int(endpoint_id)) or {}
        if _side_field(capture.get("auth_json"), "status") != 200:
            continue
        # A page is a document with a title; a data endpoint is not.
        if _side_field(capture.get("auth_json"), "title"):
            continue
        url = str(capture.get("url") or "")
        if not url or url in seen_urls:
            continue
        seen_urls.add(url)
        captured_candidates.append({"endpoint_id": int(endpoint_id),
                                    "host_id": row.get("host_id"),
                                    "host": row.get("hostname") or "",
                                    "route": route, "url": url,
                                    "service_id": row.get("service_id")})
    candidates = script_candidates + captured_candidates

    n = 0
    tried = 0
    roles: dict[str, tuple] = {}
    for cand in candidates:
        if tried >= AUTHZ_MAX_CANDIDATES:
            break
        endpoint_id = cand["endpoint_id"]
        host_id = cand["host_id"]
        host = cand["host"]
        route = cand["route"]
        url = cand["url"]
        # Session binding is by transport authority (host:port). Comparing the
        # bare hostname silently skipped every session on a non-default port.
        try:
            session_host = urllib.parse.urlsplit(url).netloc or host
        except ValueError as exc:
            log.warning("authz bridge: invalid candidate URL %r: %s", url, exc)
            continue
        if session_host not in roles:
            roles[session_host] = _role_sessions(project, session_host)
        privileged, ordinary = roles[session_host]
        if privileged is None or ordinary is None:
            continue
        tried += 1
        try:
            priv_auth = sessions.headers_for(project, privileged["name"], session_host)
            ord_auth = sessions.headers_for(project, ordinary["name"], session_host)
        except (OSError, ValueError, KeyError) as exc:
            log.warning("authz bridge: session unusable: %s", exc)
            continue
        if not priv_auth or not ord_auth or priv_auth == ord_auth:
            continue
        priv_status, priv_payload = _fetch_json(project, url, priv_auth)
        if priv_status != 200:
            continue
        expected = _identity_records(priv_payload)
        if expected < 2:
            continue
        anon_status, anon_payload = _fetch_json(project, url, None)
        if _identity_records(anon_payload) >= 2:
            continue  # public collection: not an authorization question
        ord_status, ord_payload = _fetch_json(project, url, ord_auth)
        received = _identity_records(ord_payload) if ord_status == 200 else 0
        if received < 2:
            continue
        if playbook_engine._deduped(project, host, AUTHZ_PLAYBOOK,
                                    cand.get("service_id")):
            continue
        raw = {
            "host": host, "path": route, "url": url,
            "source": "endpoint_inventory", "endpoint_id": endpoint_id,
            "privileged_role": privileged.get("role"),
            "ordinary_role": ordinary.get("role"),
            "records_expected": expected, "records_received": received,
            "anonymous_status": anon_status,
            "referenced_from": cand.get("from_script") or "",
        }
        try:
            finding = db.add_finding(
                project.db_path, scan_id, host_id, endpoint_id, "MEDIUM",
                "authz_exposure", f"{host}{route} ? {received} records to "
                f"{ordinary.get('role')}", json.dumps(raw),
                cand.get("service_id"))
            db.add_match(
                project.db_path, finding, AUTHZ_PLAYBOOK, status="suggested",
                result=(f"[scan {scan_id}] authz bridge: session with role "
                        f"'{ordinary.get('role')}' received {received} identity "
                        f"records from {route}, which anonymous access does not "
                        f"receive; the '{privileged.get('role')}' session "
                        f"receives {expected}"))
            n += 1
        except (OSError, ValueError) as exc:
            log.error("authz bridge match failed for %s: %s", endpoint_id, exc)
    log.info("authz bridge: %d suggestion(s) over %d candidate(s)", n, tried)
    return n


def _urlsplit_safe(url: str):
    """urlsplit for untrusted capture rows; malformed URLs are not fatal."""
    try:
        return urllib.parse.urlsplit(url)
    except ValueError:
        return None


def _side_field(blob, field: str):
    """One field of a stored capture side, or None."""
    if not blob:
        return None
    try:
        data = json.loads(blob) if isinstance(blob, str) else blob
    except (TypeError, ValueError):
        return None
    return data.get(field) if isinstance(data, dict) else None




def _capture_facts(project, rows: list[dict]) -> dict[int, dict]:
    """endpoint_id -> {cookies: [facts], post_actions: [...], url: str}.

    The URL comes from the capture row because an inventory row does not carry
    an origin, and a suggestion whose target is a bare path cannot be approved.
    """
    ids = [r.get("id") for r in rows if r.get("id")]
    if not ids:
        return {}
    try:
        captures = db.endpoint_captures(project.db_path, ids)
    except (OSError, ValueError) as exc:
        log.warning("cookie bridge capture read failed: %s", exc)
        return {}
    out: dict[int, dict] = {}
    for endpoint_id, capture in captures.items():
        facts: list[dict] = []
        actions: list[dict] = []
        for side in ("anon_json", "auth_json"):
            blob = capture.get(side)
            if not blob:
                continue
            try:
                data = json.loads(blob) if isinstance(blob, str) else blob
            except (TypeError, ValueError):
                continue
            if isinstance(data, dict):
                facts.extend(f for f in (data.get("cookies") or ())
                             if isinstance(f, dict))
                actions.extend(a for a in (data.get("post_actions") or ())
                               if isinstance(a, dict))
        if facts or actions:
            out[int(endpoint_id)] = {"cookies": facts, "post_actions": actions,
                                     "url": str(capture.get("url") or "")}
    return out


def _bridge_session_and_csrf(project, scan_id: int, playbook_engine) -> int:
    """Two classes whose evidence lives in the cookie, not in the form.

    `weak-session-id-probe`: a cookie NAME is not evidence of a weak
    identifier. `PHPSESSID` is what a healthy PHP application issues, so the
    earlier rule — "a session-shaped cookie exists, therefore the identifier
    is weak" — fired on every PHP target and could not be wrong in a useful
    way. It is the worst false positive the pipeline had, and it is removed
    here. What remains is first-hand and true: the route issues this cookie
    with these attributes. The CLAIM is written only when the bounded probe
    demonstrates predictability by one of three exact rules (arithmetic
    counter, server clock, hash of a small counter), and only when the
    operator opted in via `UDJAT_WEAK_ID_PROBE`.

    `csrf-...-no-token`: a state-changing form with no anti-CSRF field, on a
    host whose cookies declare no `SameSite`. `SameSite` is the defence that
    makes a token-less form safe, so without it the round-2 rule was refused
    (the PilotLab sets `SameSite=Lax` and the rule fired anyway). A LOGIN form
    is excluded: it creates a session rather than changing state, and the
    throttle bridge already owns that surface.

    Both are suggestions only. No cookie value is read, stored or compared.
    """
    try:
        rows = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("cookie bridge inventory failed: %s", exc)
        return 0
    facts_by_endpoint = _capture_facts(project, rows)
    if not facts_by_endpoint:
        return 0
    # A host that declares SameSite anywhere is treated as protected: the
    # attribute is per-cookie, but the browser applies the strictest one to the
    # request, and a partially-configured host is not evidence of exposure.
    host_protected: set[str] = set()
    host_has_cookie: set[str] = set()
    for row in rows:
        host = row.get("hostname") or ""
        for fact in (facts_by_endpoint.get(int(row.get("id") or 0)) or {}).get(
                "cookies", ()):
            host_has_cookie.add(host)
            if fact.get("samesite"):
                host_protected.add(host)

    n = 0
    probe_enabled = _weak_id_probe_enabled()
    probes_done = 0
    probed_hosts: set[str] = set()
    queued_session: set[tuple[str, str]] = set()
    queued_csrf: set[tuple[str, str]] = set()
    for row in rows:
        endpoint_id = row.get("id")
        host_id = row.get("host_id")
        if not endpoint_id or not host_id:
            continue
        host = row.get("hostname") or ""
        service_id = row.get("service_id")
        route = row.get("path") or "/"
        captured = facts_by_endpoint.get(int(endpoint_id)) or {}
        facts = captured.get("cookies", ())
        for fact in facts:
            name = str(fact.get("name") or "")
            if not name or name == "[redacted]":
                continue
            if not SESSION_COOKIE_RE.search(name):
                continue
            key = (host, name.lower())
            if key in queued_session:
                continue
            queued_session.add(key)
            raw = {
                "host": host, "path": route, "param": name,
                "url": captured.get("url") or ((row.get("origin") or "") + route),
                "source": "endpoint_inventory", "endpoint_id": endpoint_id,
                "cookie_name": name,
                "cookie_samesite": fact.get("samesite") or "",
                "cookie_secure": bool(fact.get("secure")),
                "cookie_httponly": bool(fact.get("httponly")),
            }
            # Evidence only: this route issues this cookie, with these
            # attributes. No claim about the identifier's strength is made
            # here — see the module docstring for why that changed.
            try:
                db.add_finding(
                    project.db_path, scan_id, host_id, endpoint_id, "INFO",
                    "discovered_cookie", f"{host}{route} ? cookie {name}",
                    json.dumps(raw), service_id)
            except (OSError, ValueError) as exc:
                log.error("cookie bridge failed for session cookie %s: %s",
                          endpoint_id, exc)

        # The generator shape: a POST form that submits nothing. The route
        # performs a server action taking no input, and on PracticeA that action
        # reissues the session identifier. `post_actions` is the only evidence
        # of it, because `parse_forms` drops fieldless forms. Opt-in, bounded
        # to one route per host and WEAK_ID_MAX_CANDIDATES overall.
        if (probe_enabled and probes_done < WEAK_ID_MAX_CANDIDATES
                and host not in probed_hosts):
            origin = row.get("origin") or ""
            for action in captured.get("post_actions") or ():
                if probes_done >= WEAK_ID_MAX_CANDIDATES or host in probed_hosts:
                    break
                action_path = str(action.get("action_path") or route)
                if not origin:
                    break
                target = origin + action_path
                cookie_header = _session_cookie_header(project, host)
                if not cookie_header:
                    break
                probes_done += 1
                probed_hosts.add(host)
                cookie_name = _rotated_cookie_name(project, target, cookie_header)
                if not cookie_name:
                    log.info("weak-id probe: %s reissues no new cookie", target)
                    break
                confirmed, evidence = _confirm_weak_session(
                    project, target, cookie_name, cookie_header)
                log.info("weak-id probe on %s (%s): %s", target, cookie_name,
                         "confirmed" if confirmed else evidence)
                if not confirmed:
                    break
                if playbook_engine._deduped(project, host, WEAK_SESSION_PLAYBOOK,
                                            service_id):
                    break
                try:
                    finding = db.add_finding(
                        project.db_path, scan_id, host_id, endpoint_id, "INFO",
                        "discovered_cookie",
                        f"{host}{action_path} ? cookie {cookie_name}",
                        json.dumps({
                            "host": host, "path": action_path,
                            "param": cookie_name, "url": target,
                            "source": "endpoint_inventory",
                            "endpoint_id": endpoint_id,
                            "cookie_name": cookie_name,
                            "weak_id_confirmed": True,
                        }), service_id)
                    db.add_match(
                        project.db_path, finding, WEAK_SESSION_PLAYBOOK,
                        status="suggested",
                        result=(f"[scan {scan_id}] weak-id probe: {cookie_name} "
                                f"reissued by {action_path} — {evidence}; "
                                f"identifier values not recorded"))
                    n += 1
                except (OSError, ValueError) as exc:
                    log.error("weak-id probe match failed for %s: %s",
                              endpoint_id, exc)

        if host in host_protected or host not in host_has_cookie:
            continue
        for form in row.get("forms") or ():
            fields = form.get("fields") or ()
            names = [str(f.get("name") or "") for f in fields if f.get("name")]
            if not any(str(f.get("type") or "").lower() == "password"
                       for f in fields):
                continue
            if any(_TOKEN_FIELD_RE.search(name) for name in names):
                continue
            if any(_IDENTITY_FIELD_RE.search(name)
                   and not _TOKEN_FIELD_RE.search(name) for name in names):
                continue
            action_path = form.get("action_path") or route
            key = (host, action_path)
            if key in queued_csrf:
                continue
            if playbook_engine._deduped(project, host, CSRF_PLAYBOOK,
                                        service_id):
                continue
            queued_csrf.add(key)
            param = next(str(f.get("name")) for f in fields
                         if str(f.get("type") or "").lower() == "password")
            action = form.get("action") or ((row.get("origin") or "") + route)
            raw = {
                "host": host, "path": action_path, "param": param,
                "url": urllib.parse.urldefrag(action)[0],
                "source": "endpoint_inventory", "endpoint_id": endpoint_id,
                "field_type": "password",
                "form_method": (form.get("method") or "get").lower(),
                "csrf_candidate": True,
                "form_fields": names,
            }
            if form.get("buttons"):
                raw["post_fields"] = names + [str(b) for b in form["buttons"]]
            try:
                finding = db.add_finding(
                    project.db_path, scan_id, host_id, endpoint_id, "INFO",
                    "discovered_param", f"{host}{action_path} ? {param}",
                    json.dumps(raw), service_id)
                db.add_match(
                    project.db_path, finding, CSRF_PLAYBOOK,
                    status="suggested",
                    result=(f"[scan {scan_id}] cookie bridge: state-changing "
                            f"form ({param}) on {action_path} with no token "
                            f"field and no SameSite on the host"))
                n += 1
            except (OSError, ValueError) as exc:
                log.error("cookie bridge failed for csrf form %s: %s",
                          endpoint_id, exc)
    log.info("cookie bridge: %d suggestion(s)", n)
    return n


# A CSP that permits script the site does not control. Three independent
# relaxations, because each fails differently and each is a recognised
# weakness on its own: inline script, eval, and an arbitrary source.
CSP_PLAYBOOK = "csp-permissive-script-policy"
CSP_INLINE_RE = re.compile(r"'unsafe-inline'", re.I)
CSP_EVAL_RE = re.compile(r"'unsafe-eval'", re.I)
CSP_NONCE_HASH_RE = re.compile(r"'nonce-|'sha(?:256|384|512)-", re.I)
CSP_STRICT_DYNAMIC_RE = re.compile(r"'strict-dynamic'", re.I)
CSP_WILDCARD_RE = re.compile(r"(?:^|[\s;])\*(?=[\s;]|$)")
CSP_SCHEME_ONLY_RE = re.compile(
    r"(?:^|[\s;])(?:https?|data|blob):(?=[\s;]|$)", re.I)


def _csp_directives(policy: str) -> dict[str, list[str]]:
    """directive name -> source list, lowercased name, original sources."""
    out: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        out.setdefault(tokens[0].lower(), tokens[1:])
    return out


def csp_relaxations(policy: str) -> list[str]:
    """Which script restrictions this policy gives up. Empty means tight.

    `script-src` governs script; `default-src` only applies when `script-src`
    is absent. Both absent means the policy does not restrict script at all,
    which is its own (stronger) relaxation and is reported as such.

    Two CSP rules decide what is NOT a relaxation, and both were measured on a
    real target before they were encoded here:

    * A nonce or hash in `script-src` makes browsers **ignore**
      `'unsafe-inline'` (CSP Level 2, backwards compatibility for browsers
      that predate nonces). `script-src 'self' 'unsafe-inline' 'nonce-X'` is
      therefore as strict as `script-src 'self' 'nonce-X'`. Counting it was a
      false positive: PracticeA at `medium` sends exactly that policy and was being
      reported as permissive.
    * With `'strict-dynamic'` plus a nonce/hash, host-source and scheme-source
      expressions are ignored too, so `https:`/`http:`/`*` stop granting
      anything. Without the nonce/hash `'strict-dynamic'` blocks every script
      instead, so the host sources are not "neutralised" — they are moot.

    `'unsafe-eval'` is never neutralised by either rule: it still permits
    `eval`, `Function` and string-argument timers, so a policy carrying it is
    reported even when everything else in it is inert.
    """
    directives = _csp_directives(policy)
    sources = directives.get("script-src")
    if sources is None:
        sources = directives.get("default-src")
    if sources is None:
        return ["no script-src or default-src directive"]
    joined = " ".join(sources)
    nonce_or_hash = bool(CSP_NONCE_HASH_RE.search(joined))
    strict_dynamic = bool(CSP_STRICT_DYNAMIC_RE.search(joined))
    reasons: list[str] = []
    if CSP_INLINE_RE.search(joined) and not nonce_or_hash:
        reasons.append("'unsafe-inline'")
    if CSP_EVAL_RE.search(joined):
        reasons.append("'unsafe-eval'")
    # Host/scheme sources only stop mattering when strict-dynamic actually
    # takes over, which requires a nonce or hash to anchor the trust chain.
    host_sources_moot = strict_dynamic and nonce_or_hash
    if not host_sources_moot:
        if CSP_WILDCARD_RE.search(joined):
            reasons.append("wildcard source")
        elif CSP_SCHEME_ONLY_RE.search(joined):
            reasons.append("scheme-only source")
    return reasons


def _bridge_security_headers(project, scan_id: int, playbook_engine) -> int:
    """A permissive CSP is visible only in a response header.

    No finding carries headers: `_bridge_cors_and_hygiene` reads the single
    `live_host` row, which is the crawl root, so a policy that only the
    module routes emit was unreachable. The evidence is the policy text
    itself, so this queues a review suggestion and sends nothing.

    One suggestion per host: the policy is a host-level decision, and a
    per-route suggestion for the same header would be noise. The endpoint
    that showed it first is the one recorded, so the suggestion still has a
    URL to open.
    """
    try:
        rows = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("header bridge inventory failed: %s", exc)
        return 0
    ids = [r.get("id") for r in rows if r.get("id")]
    if not ids:
        return 0
    try:
        captures = db.endpoint_captures(project.db_path, ids)
    except (OSError, ValueError) as exc:
        log.warning("header bridge capture read failed: %s", exc)
        return 0

    n = 0
    seen_host: set[str] = set()
    # Rows are ordered by host then path, so "the first endpoint that showed a
    # permissive policy" is stable across runs. A dict iteration over the
    # capture map would not be, and the suggestion would land on a random
    # route from one scan to the next.
    for row in rows:
        endpoint_id = row.get("id")
        if not endpoint_id:
            continue
        capture = captures.get(int(endpoint_id))
        if not capture:
            continue
        host = row.get("hostname") or ""
        if host in seen_host:
            continue
        policy = ""
        url = str(capture.get("url") or "")
        for side in ("auth_json", "anon_json"):
            blob = capture.get(side)
            if not blob:
                continue
            try:
                data = json.loads(blob) if isinstance(blob, str) else blob
            except (TypeError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            headers = data.get("headers") or {}
            if not isinstance(headers, dict):
                continue
            for name, value in headers.items():
                if str(name).strip().lower() == "content-security-policy":
                    policy = str(value or "")
                    url = url or str(data.get("url") or "")
                    break
            if policy:
                break
        if not policy:
            continue
        reasons = csp_relaxations(policy)
        if not reasons:
            continue
        host_id = row.get("host_id")
        service_id = row.get("service_id")
        if not host_id:
            continue
        if playbook_engine._deduped(project, host, CSP_PLAYBOOK, service_id):
            seen_host.add(host)
            continue
        seen_host.add(host)
        route = row.get("path") or "/"
        raw = {
            "host": host, "path": route, "param": "Content-Security-Policy",
            "url": url or ((row.get("origin") or "") + route),
            "source": "endpoint_inventory", "endpoint_id": endpoint_id,
            "header": "content-security-policy",
            "csp_policy": policy[:600],
            "csp_relaxations": reasons,
        }
        try:
            finding = db.add_finding(
                project.db_path, scan_id, host_id, endpoint_id, "CONFIG",
                "discovered_header", f"{host}{route} ? Content-Security-Policy",
                json.dumps(raw), service_id)
            db.add_match(
                project.db_path, finding, CSP_PLAYBOOK, status="suggested",
                result=(f"[scan {scan_id}] header bridge: permissive CSP on "
                        f"{route} ({', '.join(reasons)})"))
            n += 1
        except (OSError, ValueError) as exc:
            log.error("header bridge failed for %s: %s", endpoint_id, exc)
    log.info("header bridge: %d suggestion(s)", n)
    return n


HEARTBEAT_INTERVAL = 20.0   # seconds; an older beat is treated as stale

#: Last heartbeat write failure per scan. The beat used to fail silently (the
#: daemon logged it to a run.log nobody could read), so a live scan was killed
#: by reconcile with no visible reason. The status API now reads this.
HEARTBEAT_ERRORS: dict[int, str] = {}


def heartbeat_error(scan_id: int) -> str | None:
    return HEARTBEAT_ERRORS.get(scan_id)


#: Operator stop requests. The scan thread owns the only copy of its event;
#: the dashboard can only set it, never tear down a collector mid-request.
_STOP_LOCK = threading.Lock()
_STOP_EVENTS: dict[int, threading.Event] = {}


def register_scan_stop(scan_id: int) -> threading.Event:
    """Create the stop event for a scan owned by this process."""
    event = threading.Event()
    with _STOP_LOCK:
        _STOP_EVENTS[scan_id] = event
    return event


def request_scan_stop(scan_id: int) -> bool:
    """Ask a running scan to stop; False when this process does not own it."""
    with _STOP_LOCK:
        event = _STOP_EVENTS.get(scan_id)
    if event is None:
        return False
    event.set()
    return True


def clear_scan_stop(scan_id: int) -> None:
    with _STOP_LOCK:
        _STOP_EVENTS.pop(scan_id, None)


def _start_heartbeat(db_path: Path, scan_id: int) -> threading.Event:
    """Daemon beat proving this process is still working on `scan_id`.

    A reconcile pass in another process cannot ask "is that thread alive?" —
    only "is that pid alive and still ticking?". Without the beat, a scan
    genuinely running elsewhere is indistinguishable from a dead row.
    """
    stop = threading.Event()

    def beat() -> None:
        missing = 0
        while not stop.wait(HEARTBEAT_INTERVAL):
            try:
                db.touch_scan_heartbeat(db_path, scan_id)
            except (OSError, ValueError, sqlite3.Error) as exc:
                # A missed beat is the only sign that this process stopped
                # writing the row the reconcile pass reads. Logged at debug it
                # vanished: on demo.example.test (2026-11-01) a scan ran with a
                # dead beat and run.log said nothing about it.
                HEARTBEAT_ERRORS[scan_id] = f"{type(exc).__name__}: {exc}"
                missing += 1
                if missing == 1:
                    log.warning("scan %s heartbeat failed: %s (retrying every %ss)",
                                scan_id, exc, int(HEARTBEAT_INTERVAL))
                elif missing == 3:
                    log.error("scan %s: %d consecutive heartbeats missed; the "
                              "liveness row is stale, treat this scan as suspect",
                              scan_id, missing)
                else:
                    log.debug("scan %s heartbeat still failing (%d): %s",
                              scan_id, missing, exc)
                continue
            if missing:
                log.info("scan %s heartbeat recovered after %d missed beat(s)",
                         scan_id, missing)
                missing = 0
            HEARTBEAT_ERRORS.pop(scan_id, None)

    threading.Thread(target=beat, name=f"scan-heartbeat-{scan_id}",
                     daemon=True).start()
    return stop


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
    heartbeat = None
    stop_event = None
    try:
        if scan_id is None:
            scan_id = db.create_scan(project.db_path, target=project.root_target)
        stop_event = register_scan_stop(scan_id)
        # Ownership: the row names this process and keeps a heartbeat, so a
        # reconcile pass can tell "died mid-run" from "still working here" or
        # "still working in another process" instead of guessing.
        db.set_scan_owner(project.db_path, scan_id, os.getpid())
        heartbeat = _start_heartbeat(project.db_path, scan_id)

        # The daemon thread above is the only writer of the beat, so one
        # silently failing write path there makes a healthy scan look dead:
        # measured 2026-11-02 on demo.example.test, scan 11 crawled for 300s
        # while heartbeat_at stayed at its creation value, reconcile closed the
        # row mid-run and every status read reported `failed`. The scan thread
        # now also beats whenever it reports progress, throttled so a chatty
        # crawler cannot turn this into a write per item.
        _last_beat = [0.0]

        def _beat() -> None:
            now = time.monotonic()
            if now - _last_beat[0] < HEARTBEAT_INTERVAL / 4:
                return
            _last_beat[0] = now
            try:
                db.touch_scan_heartbeat(project.db_path, scan_id)
            except (OSError, ValueError, sqlite3.Error) as exc:
                HEARTBEAT_ERRORS[scan_id] = f"{type(exc).__name__}: {exc}"
            else:
                HEARTBEAT_ERRORS.pop(scan_id, None)

        if on_progress is not None:
            _progress = on_progress

            def on_progress(name, state, info=None):
                _beat()
                _progress(name, state, info)
        from app.runtime import current
        ctx = current.get()
        if ctx is not None:
            ctx["scan_id"] = scan_id
        settings = {"collectors": names, "max_workers": max_workers,
                    "target": project.root_target,
                    "include_subdomains": include_subdomains,
                    "session": (ctx.get("session") if ctx else None),
                    "scope_lines": list(ctx["scope"] if ctx else scope.load_scope_lines(project.project_dir)),
                    "nuclei_dast": db.get_meta(project.db_path, "nuclei_dast") or "0",
                    "nuclei_headless": db.get_meta(project.db_path, "nuclei_headless") or "0"}
        from app import target_budget
        settings["request_budget"] = target_budget.get(project)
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
            if stop_event.is_set():
                log.info("scan %d stop requested; not starting tier %s", scan_id, tier)
                break
            todo = [c for c in tier if c not in done_before]
            for cname in [c for c in tier if c in done_before]:
                log.info("--- collector: %s (skipped, checkpoint done) ---", cname)
                _emit(on_progress, cname, "finished")
            if not todo:
                continue
            for cname in todo:
                if stop_event.is_set():
                    log.info("scan %d stop requested; not starting %s", scan_id, cname)
                    break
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
                        try:
                            db.mark_checkpoint_result(project.db_path, scan_id, cname,
                                                      "failed", str(exc)[:300])
                        except (OSError, ValueError):
                            pass
                        failed.append(cname)
                        _emit(on_progress, cname, "finished",
                              {"error": str(exc)[:200]})
                        continue
                    if isinstance(outcome, BaseException):
                        error_text = (_readable_error(outcome) + (f" (at {_error_site(outcome)})" if _error_site(outcome) else ""))
                        try:
                            db.mark_checkpoint_result(project.db_path, scan_id, cname,
                                                      "failed", error_text[:300])
                        except (OSError, ValueError):
                            db.mark_checkpoint_result(project.db_path, scan_id, cname, "failed")
                        failed.append(cname)
                        _emit(on_progress, cname, "finished",
                              {"error": error_text[:200]})
                        continue
                    findings = outcome
                    try:
                        _persist(project, scan_id, findings)
                    except (OSError, ValueError) as exc:
                        log.exception("persist failed for %s: %s", cname, exc)
                        try:
                            db.mark_checkpoint_result(project.db_path, scan_id, cname,
                                                      "failed", f"persist: {exc}"[:300])
                        except (OSError, ValueError):
                            pass
                        failed.append(cname)
                        _emit(on_progress, cname, "finished",
                              {"error": f"persist: {exc}"[:200]})
                        continue
                    try:
                        messages = collector_outcomes.get(cname, [])
                        # A note is information, not lost coverage: a refusal
                        # that the collector's own fallback covered must not
                        # turn every scan partial (see runtime.mark_recovered).
                        blocking = [m for m in messages
                                    if str(m[0]) not in ("note",)]
                        status = "partial" if blocking else "done"
                        detail = "; ".join(str(m[1]) for m in blocking)[:600]
                        db.mark_checkpoint_result(project.db_path, scan_id, cname,
                                                  status, detail or None)
                        if blocking:
                            failed.append(cname)
                            log.warning("collector %s coverage incomplete: %s", cname, blocking)
                    except (OSError, ValueError) as exc:
                        log.warning("checkpoint write failed for %s (ignored): %s",
                                    cname, exc)
                    log.info("collector %s: %d findings persisted",
                             cname, len(findings))
                    _emit(on_progress, cname, "finished", {"findings": len(findings), "status": status, "warnings": messages})
        if stop_event.is_set():
            log.info("scan %d cancelled by operator; stopping after in-flight collectors",
                     scan_id)
            db.finish_scan(project.db_path, scan_id, "cancelled")
            return scan_id
        # Drain registration captures BEFORE matching, so every suggestion
        # sees the evidence of every endpoint this scan registered.
        if capture is not None:
            capture.close()
            blocked = getattr(capture, "write_blocked", None)
            capture = None
            if blocked:
                raise RuntimeError(
                    "endpoint capture could not store any evidence "
                    f"({blocked}); the scan is failed rather than scored blind")
        # Technique cards: the planner was built for exactly this point.  It
        # runs after the collector inventory is complete and before playbook
        # matching, so a confirmed/candidate card finding can feed the same
        # suggestions, report and graph as every other finding.  The stage
        # obeys the project policy (off/gated/auto), the per-host context
        # (known DBMS, WAF), the scope gate and the shared request budget.
        _emit(on_progress, "techniques", "started")
        technique_summary: dict = {}
        try:
            from app.techniques import auto as technique_auto
            if not technique_auto.enabled():
                technique_summary = {"skipped": "disabled by environment"}
                log.info("technique stage disabled for scan %d", scan_id)
            else:
                technique_summary = technique_auto.run_stage(
                    project, scan_id, on_progress=on_progress)
                log.info("technique stage: executed=%s findings=%s verdicts=%s",
                         technique_summary.get("executed"),
                         technique_summary.get("findings"),
                         technique_summary.get("verdicts"))
        except (ImportError, OSError, ValueError, RuntimeError,
                sqlite3.Error) as exc:
            log.warning("technique stage skipped for scan %d: %s", scan_id, exc)
            technique_summary = {"error": f"{type(exc).__name__}: {exc}"}
        _emit(on_progress, "techniques", "finished", {
            "executed": technique_summary.get("executed", 0),
            "findings": technique_summary.get("findings", 0),
            "verdicts": technique_summary.get("verdicts", {}),
        })
        # Playbook engine (hot-reload + suggest-only). Its failure must never
        # fail the scan — suggestions are advisory, recon data is the asset.
        _emit(on_progress, "playbook_engine", "started")
        try:
            from app import playbook_engine
            n_sugg = len(playbook_engine.match_and_record(project, scan_id))
            n_sugg += _bridge_redirect_params(project, scan_id, playbook_engine)
            n_sugg += _bridge_injection_params(project, scan_id, playbook_engine)
            n_sugg += _bridge_cors_and_hygiene(project, scan_id, playbook_engine)
            n_sugg += _bridge_header_override(project, scan_id, playbook_engine)
            n_sugg += _bridge_upload_paths(project, scan_id, playbook_engine)
            n_sugg += _bridge_form_inputs(project, scan_id, playbook_engine)
            n_sugg += _bridge_browser_discovery_authz(
                project, scan_id, playbook_engine)
            n_sugg += _second_order_suggestions(
                project, db.list_endpoint_inventory(project.db_path, scan_id),
                scan_id, playbook_engine)
            n_sugg += _bridge_session_and_csrf(project, scan_id, playbook_engine)
            n_sugg += _bridge_authz(project, scan_id, playbook_engine)
            n_sugg += _bridge_security_headers(project, scan_id, playbook_engine)
            log.info("playbook engine: %d suggestions for scan %d", n_sugg, scan_id)
        except (ImportError, OSError, ValueError) as exc:
            log.warning("playbook engine skipped for scan %d: %s", scan_id, exc)
        _emit(on_progress, "playbook_engine", "finished")
        # Independent re-verification (round item [11]): one bounded
        # re-request per recorded claim, before the report is built.  A
        # mismatch appends an `unverified` lifecycle row; the finding is
        # never deleted and no verdict is silently upgraded.
        _emit(on_progress, "verify_claims", "started")
        verify_summary: dict = {}
        try:
            from app import verify_claims
            verify_summary = verify_claims.run(project, scan_id,
                                               on_progress=on_progress)
            log.info("verify claims: %s", verify_summary)
        except (ImportError, OSError, ValueError, sqlite3.Error) as exc:
            log.warning("verify claims skipped for scan %d: %s", scan_id, exc)
            verify_summary = {"error": f"{type(exc).__name__}: {exc}"}
        _emit(on_progress, "verify_claims", "finished", verify_summary)
        # Opt-in automatic checks: only playbooks the project allowlists run
        # here, through the same scope/budget/audit runner as Approve. This is
        # after suggestions so it sees every match, and before finish_scan so
        # a confirmed result belongs to this scan.
        _emit(on_progress, "auto_checks", "started")
        auto_results: list[dict] = []
        try:
            from app import auto_checks
            auto_results = auto_checks.run(project, scan_id)
            log.info("auto checks: %d execution(s) for scan %d", len(auto_results), scan_id)
        except (ImportError, OSError, ValueError, sqlite3.Error) as exc:
            log.warning("auto checks skipped for scan %d: %s", scan_id, exc)
        _emit(on_progress, "auto_checks", "finished", {"executed": len(auto_results)})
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
            if scan_id is not None:
                try:
                    db.write_failure_marker(project.db_path, scan_id, f"{type(exc).__name__}: {exc}")
                except OSError as e3:
                    log.error("could not write failure marker: %s", e3)
        except (OSError, ValueError, sqlite3.Error) as e2:
            log.error("could not mark scan failed: %s", e2)
        raise
    finally:
        if heartbeat is not None:
            heartbeat.set()
        if capture is not None:
            capture.close()
        if stop_event is not None and scan_id is not None:
            clear_scan_stop(scan_id)
        root_logger.removeHandler(file_handler)
        file_handler.close()


def _error_site(exc: BaseException) -> str:
    """file:line of the innermost frame, for a one-line error report.

    A collector error that says only "_SplitResultBase.__new__() missing 4
    required positional arguments" costs a whole diagnosis cycle: the message
    is true and useless. The run log has the traceback, but the scan event —
    the thing the operator actually reads — did not. Measured 2026-11-03 on
    PracticeC: crawl_modes failed every scan and the location was invisible.
    """
    tb = exc.__traceback__
    site = ""
    while tb is not None:
        frame = tb.tb_frame
        site = f"{frame.f_code.co_filename.rsplit(chr(92), 1)[-1].rsplit('/', 1)[-1]}:{tb.tb_lineno}"
        tb = tb.tb_next
    return site


def _readable_error(exc: BaseException) -> str:
    """An exception message an operator can read.

    A raw TLS alert lands in ``str(exc)`` as control bytes — measured
    2026-11-01 on demo.example.test: crawl_modes reported
    "\x15\x03\x03\x00\x02\x02P" as its failure, which says nothing and
    corrupts any log that carries it. Non-printable characters become spaces,
    and an empty result falls back to the exception's own name.
    """
    raw = str(exc)
    had_binary = any(not (ch.isprintable() or ch == ' ') for ch in raw)
    text = ' '.join(''.join(ch if (ch.isprintable() or ch == ' ') else ' '
                            for ch in raw).split())
    if had_binary and len(text) < 8:
        # A raw TLS alert survives sanitising as one stray letter ("P"); the
        # exception name is more useful than that letter.
        return type(exc).__name__
    return text or type(exc).__name__


def run_scan(project, *args, **kwargs):
    """Scan a local DB mirror and export atomically.

    The Kali checkout is a shared folder: hgfs refuses writes when a stale
    ``-wal`` belongs to a dead process, which surfaced as HTTP 500 on the next
    scan. A project can opt out with settings.json {"local_db": false}.
    """
    from app import db, localdb, project_settings
    if not project_settings.get(project, "local_db", True):
        return _run_scan_impl(project, *args, **kwargs)
    if not db.on_shared_mount(project.db_path):
        # The mirror exists for one reason: hgfs/vboxsf refuse writes while a
        # stale -wal sits next to a DB another process owned. When the DB is
        # already on local disk (db.db_path_for moves it off a shared mount)
        # the mirror only costs correctness: the scan snapshots the DB, and
        # the export at the end replaces it wholesale — every row another
        # request wrote during the run is erased. Measured 2026-11-02 on
        # demo.example.test: a scan row created after a long scan started was
        # 404 on its own status URL, and heartbeats written into the mirror
        # made a live scan look dead to the reconcile pass.
        return _run_scan_with_tls(project, *args, **kwargs)
    with localdb.local_scan(project, enabled=True):
        return _run_scan_with_tls(project, *args, **kwargs)


def _run_scan_with_tls(project, *args, **kwargs):
    """Run one scan with the operator's TLS opt-in scoped to that scan.

    The flag used to assign ``ssl._create_default_https_context`` for the
    lifetime of the process; one project then disabled verification for every
    other project in the dashboard.  ``app.tls_policy`` restores the original
    when the last scan that asked for it exits.
    """
    from app import tls_policy

    with tls_policy.insecure_default_https(
            tls_policy.insecure_requested(project)):
        return _run_scan_impl(project, *args, **kwargs)


def _run_scan_impl(project, collector_names=None, workdir=None, on_progress=None,
             scan_id=None, max_workers=4, include_subdomains=True, scope_lines=None,
             session=None):
    """Serialize each project across callers; independent collectors run concurrently.

    ``session`` optionally names a saved operator session (app/sessions.py).
    Only the crawler consumes it, through ``sessions.jar_for`` — so cookies
    are host-bound, https_only-aware, and refused for every other host. With
    no session the run is byte-for-byte the old anonymous behavior.
    """
    from app.runtime import project_lock, run_context
    from os import environ
    from app import project_settings
    # The per-project TLS opt-in is applied by ``_run_scan_with_tls`` around
    # this call, so the process default is restored when the scan finishes.
    # It is never assigned here: a process-global toggle used to leak across
    # projects (see app/tls_policy.py).
    with project_lock(project.project_dir):
        db.probe_write(project.db_path)
        try:
            from app import program as program_rules
            rules = program_rules.load(project)
            log.info("program rules: platform=%s handle=%s rate_cap=%s "
                     "out_of_scope=%s third_party=%s",
                     rules.get("platform") or "-", rules.get("handle") or "-",
                     rules.get("rate_cap"),
                     ",".join(rules.get("out_of_scope_classes") or []) or "-",
                     rules.get("third_party_policy") or "-")
        except (OSError, ValueError) as exc:
            log.warning("program.yaml unreadable; scan continues: %s", exc)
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
        try:
            from app import target_budget
            target_budget.apply(project)
        except (OSError, ValueError, sqlite3.Error) as exc:
            log.warning("target budget apply skipped for %s: %s", project.name, exc)
        with run_context(project, scan_id, scope_lines, session=session):
            return _run_scan(project, collector_names, workdir, on_progress,
                             scan_id, max_workers, include_subdomains)
