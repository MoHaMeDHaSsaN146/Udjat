"""cdn_detect: identify CDN-fronting from headers + rDNS + public IP lists.

Writes tech_stack rows (software_name "cdn:<provider>") that port_scan reads
before running, so CDN edge IPs are never silently reported as origin infra.

On "known CDN IP ranges": authority beats staleness — headers and rDNS are
checked for every host; the Cloudflare v4 list is fetched live from
Cloudflare's own published endpoint (cached per run, failure tolerated)
instead of a hardcoded copy that rots. Other providers' ranges are *not*
hardcoded on purpose: stale CIDRs cause false negatives/positives, while
their edge headers (below) identify them reliably.
"""

from __future__ import annotations
from app.budget_http import provider_urlopen
from app.budget_io import dns_call as budget_dns_call

import json
import logging
import socket
import urllib.request
from pathlib import Path

from app import db
from app.models import Finding, Project

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat gapfill)"
TIMEOUT = 12
MAX_HOSTS = 50
CF_V4_URL = "https://www.cloudflare.com/ips-v4"

# header-name-fragment -> provider (checked case-insensitively)
HEADER_SIGNS = {
    "cf-ray": "cloudflare",
    "cf-cache-status": "cloudflare",
    "cf-mitigated": "cloudflare",
    "x-sucuri": "sucuri",
    "x-akamai": "akamai",
    "akamai-grn": "akamai",
    "x-amz-cf": "cloudfront",
    "x-azure-ref": "azure",
    "x-fd-int": "azure-frontdoor",
    "x-iinfo": "incapsula",
    "x-cdn": "cdn-generic",
    "x-fastly": "fastly",
    "x-served-by": None,  # value decides (varnish/fastly/...)
    "via": None,          # value decides
}

RDNS_SIGNS = {
    "cloudflare": "cloudflare", "akamai": "akamai", "akamaitechnologies": "akamai",
    "cloudfront": "cloudfront", "amazonaws": "cloudfront", "fastly": "fastly",
    "azure": "azure", "incapsula": "incapsula", "sucuri": "sucuri",
    "google": "google-cloud-cdn", "gstatic": "google-cloud-cdn",
}


def _fetch_headers(host: str) -> tuple[dict[str, str], list[str]]:
    """Returns (lowercased headers, resolved IPs). Raises on unreachable."""
    last: tuple[dict[str, str], list[str]] | None = None
    for scheme in ("https", "http"):
        req = urllib.request.Request(f"{scheme}://{host}/",
                                     headers={"User-Agent": UA})
        try:
            from app.scope import urlopen
            with urlopen(req, timeout=TIMEOUT) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                try:
                    _, _, ips = budget_dns_call(socket.gethostbyname_ex, host)
                except (socket.gaierror, OSError):
                    ips = []
                return headers, ips
        except (OSError, ValueError, TimeoutError) as exc:
            last = None
            log.debug("cdn probe %s://%s failed: %s", scheme, host, exc)
    raise OSError(f"{host} unreachable")


def _from_headers(headers: dict[str, str]) -> str | None:
    for name, provider in HEADER_SIGNS.items():
        for hname, hval in headers.items():
            if name in hname:
                if provider:
                    return provider
                low = hval.lower()
                if "fastly" in low:
                    return "fastly"
                if "varnish" in low:
                    return "varnish"
                if "cloudflare" in low or "akamai" in low or "sucuri" in low:
                    return next(p for p in ("cloudflare", "akamai", "sucuri")
                                if p in low)
    server = headers.get("server", "").lower()
    if "cloudflare" in server:
        return "cloudflare"
    return None


def _from_rdns(host: str) -> str | None:
    try:
        ptr = budget_dns_call(socket.getfqdn, host).lower()
    except OSError:
        return None
    for frag, provider in RDNS_SIGNS.items():
        if frag in ptr:
            return provider
    return None


def _cloudflare_nets(workdir: Path) -> list[str]:
    """Live Cloudflare v4 list, cached per run. [] on any failure."""
    cache = workdir / "cf-ips-v4.txt"
    if cache.exists():
        try:
            return [l.strip() for l in cache.read_text(encoding="utf-8").splitlines()
                    if l.strip()]
        except OSError:
            pass
    req = urllib.request.Request(CF_V4_URL, headers={"User-Agent": UA})
    try:
        with provider_urlopen(req, timeout=TIMEOUT) as resp:
            text = resp.read(100_000).decode("utf-8", "replace")
    except (OSError, ValueError, TimeoutError) as exc:
        log.debug("cloudflare ip list fetch failed: %s", exc)
        return []
    nets = [l.strip() for l in text.splitlines()
            if l.strip() and "/" in l.strip()]
    try:
        cache.write_text("\n".join(nets) + "\n", encoding="utf-8")
    except OSError:
        pass
    return nets


def _in_nets(ip: str, nets: list[str]) -> bool:
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in nets:
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        alive = [h["hostname"] for h in db.host_finding_summary(project.db_path)
                 if h["status"] == "alive"]
    except (OSError, ValueError):
        alive = []
    hosts = (alive or db.list_hostnames(project.db_path) or [project.root_target])
    cf_nets = _cloudflare_nets(workdir)
    findings: list[Finding] = []
    for host in hosts[:MAX_HOSTS]:
        try:
            headers, ips = _fetch_headers(host)
        except OSError as exc:
            log.debug("cdn_detect skipped %s: %s", host, exc)
            continue
        provider = _from_headers(headers) or _from_rdns(host)
        if not provider and cf_nets and any(_in_nets(ip, cf_nets) for ip in ips):
            provider = "cloudflare"
        if not provider:
            continue
        findings.append(Finding(
            hostname=host, category="INFO", kind="tech",
            value=f"cdn:{provider}",
            raw_json=json.dumps({"software": f"cdn:{provider}",
                                 "source": "cdn-detect",
                                 "evidence_ips": ips[:5]})))
        findings.append(Finding(
            hostname=host, category="INFO", kind="cdn",
            value=f"{host} fronted by {provider} (edge, not origin)",
            raw_json=json.dumps({"host": host, "provider": provider})))
    log.info("cdn_detect: %d CDN-fronted hosts", len([f for f in findings if f.kind == "cdn"]))
    return findings
