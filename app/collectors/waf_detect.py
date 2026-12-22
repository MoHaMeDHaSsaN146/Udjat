"""waf_detect: wafw00f first, header/behavior heuristic fallback (passive)."""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.request
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

#: wafw00f colourises its stdout; strip escape sequences before storing the verdict.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

WAF_HEADERS = {
    "cf-ray": "Cloudflare",
    "cf-mitigated": "Cloudflare",
    "__cf_bm": "Cloudflare",
    "x-sucuri-id": "Sucuri",
    "x-sucuri-cache": "Sucuri",
    "x-akamai-transformed": "Akamai",
    "akamai-grn": "Akamai",
    "x-amz-cf-id": "CloudFront",
    "x-amz-cf-pop": "CloudFront",
    "x-azure-ref": "Azure WAF",
    "x-fd-int-routes": "Front Door",
    "x-iinfo": "Incapsula",
    "x-cdn": "CDN/WAF",
    "server": "",  # handled specially (values like 'cloudflare', 'awselb')
}

WAF_SERVER_VALUES = ["cloudflare", "akamai", "sucuri", "incapsula", "barracuda", "f5", "fortiweb"]


def _via_wafw00f(host: str) -> str | None:
    """WAF name, 'no-waf', or None if binary missing."""
    res = _shell.run(["wafw00f", host], timeout=120)
    if res.missing_binary:
        return None
    out = _ANSI_RE.sub("", res.stdout + res.stderr).lower()
    if "is behind" in out:
        for line in out.splitlines():
            if "is behind" in line:
                return line.strip()[:200]
        return "waf-detected"
    if "no waf" in out or "not protected" in out:
        return "no-waf"
    return "no-waf" if res.returncode == 0 else "unknown"


def _via_python(host: str) -> str:
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(
                f"{scheme}://{host}",
                headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"},
            )
            with target_urlopen(req, timeout=12) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                for h, waf in WAF_HEADERS.items():
                    if h in headers and waf:
                        return waf
                server = headers.get("server", "").lower()
                for sig in WAF_SERVER_VALUES:
                    if sig in server:
                        return f"WAF/CDN hint: {server}"[:200]
                return "no-waf-detected"
        except (OSError, ValueError, TimeoutError):
            continue
    return "unknown-host-unreachable"


def _max_hosts() -> int:
    raw = os.environ.get("UDJAT_WAF_MAX_HOSTS", "50").strip()
    try:
        return max(1, min(500, int(raw or 50)))
    except ValueError:
        return 50


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.scan_hostnames(project) or [project.root_target]
    # Every host needs a WAF answer before the card stage decides what to send.
    # The cap is bounded so a large subdomain set cannot turn this into a
    # multi-hour wafw00f loop; the truncation is logged, never silent.
    limit = _max_hosts()
    total = len(hosts)
    hosts = hosts[:limit]
    if total > limit:
        log.info("waf_detect: checking first %d of %d hosts "
                 "(UDJAT_WAF_MAX_HOSTS)", limit, total)
    findings: list[Finding] = []
    wafw00f_missing = False
    for host in hosts:
        verdict = _via_wafw00f(host)
        source = "wafw00f"
        if verdict is None:
            if not wafw00f_missing:
                log.warning("wafw00f not on PATH — Python header heuristic fallback")
                wafw00f_missing = True
            verdict = _via_python(host)
            source = "header-heuristic"
        findings.append(
            Finding(hostname=host, category="CONFIG", kind="waf",
                    value=verdict,
                    raw_json=json.dumps({"host": host, "source": source}))
        )
    log.info("waf_detect: checked %d hosts", len(hosts))
    return findings
