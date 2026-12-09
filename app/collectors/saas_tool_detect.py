"""saas_tool_detect: reachable enterprise-tool fingerprinting (detection only).

Curated (tool, path, marker) pairs for Jira, Confluence, Jenkins, GitLab,
Grafana, Kibana, phpMyAdmin, pgAdmin, Portainer — same lightweight style as
favicon_cms/tech_fingerprint (body markers + known paths, stdlib only), NOT
a CMSeeK-style dependency. Per tool: candidate paths tried in order; the
first path answering 200/401/403 is marker-checked (a login wall still
proves the tool is there). Match rule: >= min_markers body markers
(API paths are tool-specific so 1 suffices; generic /login pages need 2).
Version extracted where the banner reveals one (X-Jenkins header,
Portainer /api/status JSON, Jira serverInfo, phpMyAdmin title); otherwise
recorded as version-unknown — a reachable tool is still the finding.

Findings: category=CONFIG, kind=saas_tool. product+version also lands in
tech_stack (feeds the watchlist like any fingerprint). Active -> per-host
scope.check_or_raise. NEVER attempts default-credential login (Hard Rule 3
territory — explicitly out of scope).
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db, scope
from app.models import Finding, Project

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat saas-detect)"
TIMEOUT = 12
MAX_HOSTS = 20
OK_CODES = {200, 401, 403}

# tool -> {paths, markers, min_markers, version_res (body), header_version}
TOOLS: dict[str, dict] = {
    "Jenkins": {
        "paths": ["/login"], "markers": ["jenkins", "jenkins.io"],
        "strong": ["jenkins"],
        "min_markers": 2, "version_res": [],
        "header_version": "x-jenkins",
    },
    "Jira": {
        "paths": ["/rest/api/2/serverInfo", "/login.jsp"],
        "markers": ["versionnumber", "jira"],
        "strong": ["jira", "versionnumber"],
        "min_markers": 1,
        "version_res": [r'"version"\s*:\s*"([^"]+)"'],
        "header_version": None,
    },
    "Confluence": {
        "paths": ["/rest/api/space", "/login.action"],
        "markers": ["confluence"],
        "strong": ["confluence"],
        "min_markers": 1,
        "version_res": [r'"version"\s*:\s*"([^"]+)"'],
        "header_version": None,
    },
    "GitLab": {
        "paths": ["/users/sign_in"], "markers": ["gitlab", "gitlab.com"],
        "strong": ["gitlab"],
        "min_markers": 2, "version_res": [],
        "header_version": None,
    },
    "Grafana": {
        "paths": ["/login"], "markers": ["grafana"],
        "strong": ["grafana"],
        "min_markers": 1,
        "version_res": [r'"version"\s*:\s*"([^"]+)"'],
        "header_version": None,
    },
    "Kibana": {
        "paths": ["/login"], "markers": ["kibana", "elastic"],
        "strong": ["kibana"],
        "min_markers": 2, "version_res": [],
        "header_version": None,
    },
    "phpMyAdmin": {
        "paths": ["/phpmyadmin/", "/"], "markers": ["phpmyadmin"],
        "strong": ["phpmyadmin"],
        "min_markers": 1,
        "version_res": [r"phpMyAdmin\s+([0-9][\w.~-]*)"],
        "header_version": None,
    },
    "pgAdmin": {
        "paths": ["/login"], "markers": ["pgadmin"],
        "strong": ["pgadmin"],
        "min_markers": 1, "version_res": [],
        "header_version": None,
    },
    "Portainer": {
        "paths": ["/api/status", "/"], "markers": ["portainer", "version"],
        "strong": ["portainer"],
        "json_keys": ("Edition", "Version"),
        "min_markers": 1,
        "version_res": [r'"Version"\s*:\s*"([^"]+)"'],
        "header_version": None,
    },
}


def _get(url: str) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with target_urlopen(req, timeout=TIMEOUT) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, resp.read(300_000)
    except urllib.error.HTTPError as exc:
        return exc.code, {}, b""
    except (OSError, ValueError, TimeoutError):
        return -1, {}, b""


def detect_tool(body: str, headers: dict[str, str], code: int,
                tool: str) -> tuple[bool, str | None]:
    """Pure matcher (unit-testable): (matched, version?).

    A response code is never evidence by itself.  The body must contain a
    product-identifying marker (``strong``), and a JSON API path must carry
    the tool's own JSON keys.  This is what turned 6/6 Portainer hits into
    false positives in the TrueLayer round.
    """
    cfg = TOOLS[tool]
    if code not in OK_CODES:
        return False, None
    low = body.lower()
    json_keys = cfg.get("json_keys")
    looks_json = body.lstrip().startswith(("{", "["))
    if json_keys and looks_json:
        # A JSON API path is proven by its own keys; the product name may not
        # appear in the payload at all.
        try:
            payload = json.loads(body)
        except ValueError:
            return False, None
        if not isinstance(payload, dict) or not any(
                key in payload for key in json_keys):
            return False, None
    elif not any(m.lower() in low for m in cfg.get("strong", cfg["markers"])):
        return False, None
    hits = sum(1 for m in cfg["markers"] if m.lower() in low)
    if hits < cfg["min_markers"]:
        return False, None
    version = None
    hv = cfg.get("header_version")
    if hv and headers.get(hv):
        version = headers[hv].strip()[:30] or None
    if version is None:
        for pattern in cfg["version_res"]:
            m = re.search(pattern, body)
            if m:
                version = m.group(1)[:30]
                break
    return True, version


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        alive = [h["hostname"] for h in db.host_finding_summary(project.db_path)
                 if h["status"] == "alive"]
    except (OSError, ValueError):
        alive = []
    hosts = (alive or db.list_hostnames(project.db_path)
             or [project.root_target])[:MAX_HOSTS]
    findings: list[Finding] = []
    for host in hosts:
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("saas_tool_detect refusing out-of-scope host: %s", exc)
            continue
        base = None
        for scheme in ("https", "http"):
            code, _, _ = _get(f"{scheme}://{host}/")
            if code != -1:
                base = f"{scheme}://{host}"
                break
        if base is None:
            continue
        scan_id = db.current_scan_id(project.db_path)
        for tool, cfg in TOOLS.items():
            for path in cfg["paths"]:
                code, headers, raw = _get(base + path)
                if code not in OK_CODES:
                    continue
                body = raw.decode("utf-8", "replace")
                matched, version = detect_tool(body, headers, code, tool)
                if not matched:
                    continue
                try:
                    host_id = db.upsert_host(project.db_path, host, host,
                                             scan_id or 0)
                    db.add_tech(project.db_path, host_id, tool, version,
                                "saas_tool_detect")
                except (OSError, ValueError) as exc:
                    log.debug("saas_tool_detect tech write failed: %s", exc)
                # Recorded claim: verify_claims re-requests this exact URL
                # once and must re-observe the same evidence (item [11]).  A
                # status code alone is never a claim.
                if cfg.get("json_keys"):
                    evidence = {"json_keys": list(cfg["json_keys"])}
                else:
                    evidence = {"signature":
                                ((cfg.get("strong") or cfg["markers"])[0])}
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="saas_tool",
                    value=(f"reachable {tool} on {host}{path}"
                           + (f" (version {version})" if version
                              else " (version unknown)")),
                    raw_json=json.dumps({"tool": tool, "path": path,
                                         "version": version,
                                         "status": code,
                                         "claim": {
                                             "url": base + path,
                                             "method": "GET",
                                             "status": code,
                                             **evidence}})))
                break
    (workdir / "saas_tool_detect.txt").write_text(
        f"hosts={len(hosts)} tools_found={len(findings)}\n", encoding="utf-8")
    log.info("saas_tool_detect: %d tools on %d hosts", len(findings), len(hosts))
    return findings
