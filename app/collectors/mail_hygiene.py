"""mail_hygiene: SPF/DMARC/DKIM posture via pure DNS TXT on the root domain.

Zero cost, no external tool (dnspython is a real dependency since Phase 9;
if somehow missing the collector warns and skips â€” no silent gap). Only
ever queries the project's own root_target (never discovered subdomains),
same passive-DNS class as dns_enum -> no .scope lookup needed.

Policy grading (presence + basic strength, per spec):
- SPF (TXT @ root, v=spf1): missing -> gap; -all -> strong (no finding);
  ~all/?all/+all or no explicit all -> weak gap finding.
- DMARC (TXT _dmarc.<root>, v=DMARC1): missing or p=none -> gap finding;
  p=quarantine/reject -> healthy (noted in the summary file only).
- DKIM (<selector>._domainkey.<root> over a curated selector list):
  zero selectors answering -> one gap finding; else healthy (selectors
  listed in the summary file). Presence only â€” no strength claim.

Findings: category=CONFIG, kind=mail_hygiene, value prefixed
[SPF]/[DMARC]/[DKIM]. Healthy checks stay silent as findings but appear in
mail_hygiene.txt (same "ran clean, here's proof" discipline as elsewhere).
"""

from __future__ import annotations
from app.budget_io import dns_call as budget_dns_call

import json
import logging
import re
from pathlib import Path

from app.models import Finding, Project

log = logging.getLogger(__name__)

TIMEOUT = 10
# Curated selector list (living, operator-extendable): "20230601" verified
# live against google.com 2026-10-15 (Google rotates date-based selectors,
# so a miss here means "none of THESE answered", never "domain has no DKIM"
# â€” the finding value says which were tried).
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1",
                  "mail", "dkim", "20230601"]


def _txt_all(name: str) -> list[str]:
    """All TXT strings for name (dnspython). [] on absent records; transient errors fail the collector."""
    try:
        import dns.resolver
        import dns.exception
    except ImportError:
        raise RuntimeError("dnspython missing (pip install dnspython)")
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = TIMEOUT
        answers = budget_dns_call(resolver.resolve, name, "TXT", lifetime=TIMEOUT, resolver=resolver)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError, ValueError) as exc:
        raise RuntimeError(f"TXT lookup inconclusive for {name}: {exc}") from exc
    out: list[str] = []
    for rdata in answers:
        try:
            out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
        except (AttributeError, ValueError, UnicodeDecodeError):
            continue
    return out


def grade_spf(records: list[str]) -> tuple[str, str]:
    """(verdict, detail). verdict in {missing, weak, strong}."""
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return "missing", "no v=spf1 TXT on the root domain"
    body = spf[0]
    if "-all" in body:
        return "strong", body[:200]
    for mech in ("~all", "?all", "+all"):
        if mech in body:
            return "weak", f"{mech} qualifier: {body[:200]}"
    return "weak", f"no explicit all qualifier: {body[:200]}"


def grade_dmarc(records: list[str]) -> tuple[str, str]:
    """(verdict, detail). verdict in {missing, gap, healthy}."""
    dm = [r for r in records if "v=dmarc1" in r.lower()]
    if not dm:
        return "missing", "no DMARC TXT at _dmarc.<root>"
    body = dm[0]
    m = re.search(r"p\s*=\s*(none|quarantine|reject)",
                  body, re.IGNORECASE)
    policy = m.group(1).lower() if m else "?"
    if policy in ("none", "?"):
        return "gap", f"p={policy}: {body[:200]}"
    return "healthy", f"p={policy}: {body[:200]}"


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower().rstrip(".")
    findings: list[Finding] = []
    try:
        spf_records = _txt_all(root)
    except RuntimeError as exc:
        log.warning("mail_hygiene: %s â€” skipped", exc)
        from app.runtime import mark_outcome
        mark_outcome("partial", str(exc))
        return []
    dmarc_records = _txt_all(f"_dmarc.{root}")
    dkim_found = [s for s in DKIM_SELECTORS
                  if _txt_all(f"{s}._domainkey.{root}")]

    verdict, detail = grade_spf(spf_records)
    if verdict in ("missing", "weak"):
        findings.append(Finding(
            hostname=root, category="CONFIG", kind="mail_hygiene",
            value=f"[SPF] {verdict}: {detail}",
            raw_json=json.dumps({"check": "spf", "verdict": verdict,
                                 "detail": detail})))
    verdict, detail = grade_dmarc(dmarc_records)
    if verdict in ("missing", "gap"):
        findings.append(Finding(
            hostname=root, category="CONFIG", kind="mail_hygiene",
            value=f"[DMARC] {verdict}: {detail}",
            raw_json=json.dumps({"check": "dmarc", "verdict": verdict,
                                 "detail": detail})))
    if not dkim_found:
        findings.append(Finding(
            hostname=root, category="CONFIG", kind="mail_hygiene",
            value="[DKIM] missing: no answering selectors "
                  f"({','.join(DKIM_SELECTORS[:4])}â€¦ tried)",
            raw_json=json.dumps({"check": "dkim", "verdict": "missing",
                                 "tried": DKIM_SELECTORS})))
    (workdir / "mail_hygiene.txt").write_text(
        f"spf={grade_spf(spf_records)[0]} dmarc={grade_dmarc(dmarc_records)[0]} "
        f"dkim_selectors={','.join(dkim_found) or 'none'} "
        f"gaps={len(findings)}\n", encoding="utf-8")
    log.info("mail_hygiene: %s spf=%s dmarc=%s dkim=%s", root,
             grade_spf(spf_records)[0], grade_dmarc(dmarc_records)[0],
             ",".join(dkim_found) or "none")
    return findings
