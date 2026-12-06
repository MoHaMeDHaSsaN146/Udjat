"""takeover_check: subdomain-takeover detection via CNAME fingerprints.

For every known host: resolve CNAME; if it points at an external service
suffix from FINGERPRINTS, verify the claim is DANGLING (service NXDOMAIN /
provider "not found" page over HTTP). Only a verified-dangling claim becomes
a finding (kind=takeover, CONFIG) — a live CNAME is just recorded in the
evidence, never flagged. Needs `dnspython` (requirements); without it the
collector logs and skips instead of guessing from A records.
"""

from __future__ import annotations
from app.budget_io import dns_call as budget_dns_call

import json
import logging
import urllib.request
from pathlib import Path

from app import db
from app.models import Finding, Project

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat gapfill9)"
TIMEOUT = 10
MAX_HOSTS = 50

# suffix -> (provider label, not-found markers looked for over HTTP)
FINGERPRINTS: dict[str, tuple[str, list[str]]] = {
    "github.io": ("GitHub Pages", ["there isn't a github pages site here", "404"]),
    "herokudns.com": ("Heroku", ["no such app", "heroku | no such app"]),
    "amazonaws.com": ("AWS S3 website", ["nosuchbucket", "no such bucket"]),
    "azurewebsites.net": ("Azure", ["404 web site not found"]),
    "cloudapp.net": ("Azure", ["404 web site not found"]),
    "trafficmanager.net": ("Azure", ["404 web site not found"]),
    "myshopify.com": ("Shopify", ["sorry, this shop is currently unavailable"]),
    "squarespace.com": ("Squarespace", ["no such site"]),
    "unbounce.com": ("Unbounce", ["the requested url was not found on this server"]),
    "pantheonsite.io": ("Pantheon", ["404 error unrecognized site"]),
    "surge.sh": ("Surge.sh", ["project not found"]),
    "bitbucket.io": ("Bitbucket", ["repository not found"]),
}


def match_fingerprint(cname: str) -> tuple[str, list[str]] | None:
    """Pure lookup (unit-testable): CNAME -> (provider, markers) or None."""
    cname = cname.lower().rstrip(".")
    for suffix, (provider, markers) in FINGERPRINTS.items():
        if cname == suffix or cname.endswith("." + suffix):
            return provider, markers
    return None


def resolve_cname(host: str) -> str | None:
    """CNAME target or None (no CNAME / NXDOMAIN / timeout). Never raises."""
    try:
        import dns.resolver
    except ImportError:
        log.warning("takeover_check: dnspython not installed — skipping "
                    "(pip install dnspython)")
        raise LookupError("dnspython missing")
    try:
        answers = budget_dns_call(dns.resolver.resolve, host, "CNAME", lifetime=8)
        for rdata in answers:
            return str(rdata.target).rstrip(".")
    except Exception as exc:  # noqa: BLE001 - any DNS failure = no claim
        log.debug("takeover_check: no CNAME for %s (%s)", host, exc)
    return None


def service_gone(cname: str, markers: list[str],
                 stats: dict | None = None) -> bool:
    """Verify the claim is dangling: NXDOMAIN on the target, or the
    provider's not-found page over HTTP. Conservative: any doubt -> False."""
    try:
        import dns.resolver
        import dns.exception
    except ImportError:
        return False
    try:
        budget_dns_call(dns.resolver.resolve, cname, "A", lifetime=8)
    except dns.resolver.NXDOMAIN:
        return True
    except (dns.exception.DNSException, OSError) as exc:
        log.debug("takeover_check: inconclusive DNS for %s: %s", cname, exc)
        return False
    for scheme in ("https", "http"):
        req = urllib.request.Request(f"{scheme}://{cname}/",
                                     headers={"User-Agent": UA})
        try:
            from app.scope import urlopen
            with urlopen(req, timeout=TIMEOUT) as resp:
                body = resp.read(100_000).decode("utf-8", "replace").lower()
        except PermissionError:
            # The provider's own domain sits outside the project scope, so the
            # HTTP half of the verification cannot run. Count it: "not
            # verified" must never be silently recorded as "claimed" (P11).
            if stats is not None:
                stats["http_skipped_scope"] = (
                    stats.get("http_skipped_scope", 0) + 1)
            return False
        except (OSError, ValueError, TimeoutError):
            continue
        if any(m.lower() in body for m in markers):
            return True
        return False  # reachable page without the marker = claimed, not dangling
    return False


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        import dns.resolver  # noqa: F401 - availability probe
    except ImportError:
        log.warning("takeover_check skipped: install dnspython")
        return []
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
    findings: list[Finding] = []
    checked = 0
    stats: dict[str, int] = {}
    for host in hosts[:MAX_HOSTS]:
        try:
            cname = resolve_cname(host)
        except LookupError:
            return []
        if not cname:
            continue
        matched = match_fingerprint(cname)
        if not matched:
            continue
        checked += 1
        provider, markers = matched
        if service_gone(cname, markers, stats):
            findings.append(Finding(
                hostname=host, category="CONFIG", kind="takeover",
                value=f"possible subdomain takeover: {host} CNAME {cname} "
                      f"({provider}) looks unclaimed",
                raw_json=json.dumps({"host": host, "cname": cname,
                                     "provider": provider})))
        else:
            log.debug("takeover_check: %s -> %s is claimed, ok", host, cname)
    http_skipped = stats.get("http_skipped_scope", 0)
    (workdir / "takeover.txt").write_text(
        f"fingerprinted_cnames={checked} vulnerable={len(findings)} "
        f"http_skipped_scope={http_skipped}\n",
        encoding="utf-8")
    if http_skipped:
        from app.runtime import mark_outcome

        mark_outcome("note", f"takeover_check: HTTP verification skipped for "
                             f"{http_skipped} provider CNAME(s) — out of scope; "
                             f"only the NXDOMAIN half ran")
    log.info("takeover_check: %d vulnerable of %d fingerprinted "
             "(%d http skipped by scope)", len(findings), checked, http_skipped)
    return findings
