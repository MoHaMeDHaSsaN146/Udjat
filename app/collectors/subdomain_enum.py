"""subdomain_enum: wildcard gate, subfinder first, crt.sh fallback, opt-in depth.

run(project, workdir) -> list[Finding(kind=subdomain)]
"""

from __future__ import annotations
from app.budget_http import provider_urlopen
from app.budget_io import dns_call as budget_dns_call

import json
import logging
import os
import random
import socket
import time
import urllib.parse
import urllib.request
from pathlib import Path

from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_WILDCARD_CHECKS = 500
MAX_DEEP_PERMS = 2000
MAX_RECURSIVE_SUBS = 20
#: Ceiling on one passive-provider request. 30 s x 2 attempts + a second
#: provider is 90 s of dead time before discovery even starts; measured
#: 2026-12-13: crt.sh answered 502 twice and OTX 403 for the same domain in
#: one minute, so the wait was pure cost.
PROVIDER_TIMEOUT = 10.0

# Tiny built-in permutation seed for the opt-in deeper mode (gotator
# -perm). Documented as a starter, not coverage — the operator points
# UDYAT_DEEP_ENUM at their own wordlist by replacing this file's use.
PERM_SEED = ("dev", "staging", "test", "qa", "prod", "admin", "api",
             "beta", "demo", "mail", "vpn", "portal", "app", "web",
             "internal", "secure", "old", "new", "db", "backup")


def _deep_enabled() -> bool:
    return os.environ.get("UDJAT_DEEP_ENUM", "").strip().lower() in ("1", "true", "yes")


def _resolve_ips(name: str) -> set[str] | None:
    """A records for one name. None = transient failure (unknown, keep the
    name); set() = NXDOMAIN (resolves to nothing). Never raises."""
    try:
        import dns.resolver
        from dns.exception import DNSException
        from dns.resolver import NXDOMAIN, NoAnswer
    except ImportError:
        try:
            return set(budget_dns_call(socket.gethostbyname_ex, name)[2])
        except socket.gaierror as exc:
            return None if exc.errno == socket.EAI_AGAIN else set()
        except (OSError, UnicodeError):
            return None
    try:
        answers = dns.resolver.Resolver(configure=True)
        answers.lifetime = 5
        return {r.to_text().rstrip(".") for r in budget_dns_call(answers.resolve, name, "A", resolver=answers)}
    except (NXDOMAIN, NoAnswer):
        return set()
    except DNSException as exc:
        # Transient or unclassified resolver failure — unknown, so keep the
        # name (fail open for discovery) while the wildcard finding warns.
        log.debug("transient DNS for %s: %s", name, exc)
        return None


def _wildcard_ips(root: str) -> set[str] | None:
    """IPs of a certainly-nonexistent label. Non-empty = wildcard DNS;
    None = could not tell (transient); empty = no wildcard. Passive."""
    probe = f"udjat-nx-{random.getrandbits(48):012x}.{root}"
    try:
        ips = _resolve_ips(probe)
    except (OSError, ValueError, UnicodeError) as exc:
        log.debug("wildcard probe failed for %s: %s", root, exc)
        return None
    if ips:
        log.warning("wildcard DNS on %s: <%s> resolves to %s", root, probe, sorted(ips))
    return ips


def _via_subfinder(root: str, workdir: Path, on_item=None) -> list[str] | None:
    """None = binary missing (caller falls back). [] = ran, found nothing."""
    seen: set[str] = set()

    def _line(line: str) -> None:
        name = line.strip().lower().rstrip(".")
        if not name or (name != root and not name.endswith("." + root)):
            return  # Hard Rule 6: no opportunistic off-domain, even live
        if name in seen:
            return
        seen.add(name)
        if on_item:
            on_item({"type": "subdomain", "host": name})

    res = _shell.run_streaming(["subfinder", "-d", root, "-silent"],
                                on_line=_line, timeout=300)
    if res.missing_binary:
        log.warning("subfinder not on PATH — %s", res.stderr)
        return None
    if res.returncode == 126:
        # 126 is a policy refusal (adapter contract or budget transport), so
        # subfinder never queried a single source. Treating it as "ran, found
        # nothing" skipped the free crt.sh fallback and collapsed the whole
        # scan to one host: measured 2026-12-08 on a live program, 1 hostname
        # enumerated where the passive sources knew 108.
        log.warning("subfinder refused by policy — passive fallback: %s",
                    res.stderr[:200])
        return None
    if res.timed_out:
        log.warning("subfinder timed out for %s", root)
    names = [l.strip().lower().rstrip(".") for l in res.stdout.splitlines() if l.strip()]
    # keep only in-scope names to honor Hard Rule 6 (no opportunistic off-domain)
    names = [n for n in names if n == root or n.endswith("." + root)]
    return sorted(set(names) | seen)


#: A wildcard certificate publishes only ``*.root`` in CT, so the names it
#: covers are invisible.  A bounded label list is the cheapest way to find
#: them; resolution is the check.  Measured 2026-12-08: 7 live hosts missed.
COMMON_LABELS = (
    "www", "api", "app", "auth", "login", "checkout", "pay", "payments",
    "admin", "portal", "dashboard", "staging", "sandbox", "dev", "test",
    "uat", "preprod", "docs", "status", "support", "help", "mail", "smtp",
    "vpn", "git", "gitlab", "jenkins", "ci", "assets", "static", "cdn",
    "m", "mobile", "grafana", "kibana",
)
MAX_LABEL_BRUTE = 40


def _brute_labels(root: str, wildcard_ips: set[str] | None = None) -> list[str]:
    """Resolve a small common-label list; drop wildcard-only fabrications."""
    hits: list[str] = []
    for label in COMMON_LABELS[:MAX_LABEL_BRUTE]:
        name = f"{label}.{root}"
        ips = _resolve_ips(name)
        if not ips:
            continue
        if wildcard_ips and ips <= wildcard_ips:
            continue
        hits.append(name)
    return sorted(hits)


def _via_otx(root: str) -> list[str] | None:
    """Second passive source (AlienVault OTX). None = unusable."""
    url = ("https://otx.alienvault.com/api/v1/indicators/domain/"
           f"{urllib.parse.quote(root, safe='')}/passive_dns")
    req = urllib.request.Request(url, headers={"User-Agent": "Udjat/phase1"})
    try:
        with provider_urlopen(req, timeout=PROVIDER_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except (OSError, ValueError, TimeoutError) as exc:
        log.warning("OTX fallback failed for %s: %s", root, exc)
        return None
    rows = data.get("passive_dns") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return None
    out: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("hostname") or "").strip().lower().rstrip(".")
        if name and (name == root or name.endswith("." + root)):
            out.add(name)
    return sorted(out)


def _via_hackertarget(root: str) -> list[str] | None:
    """Third passive source (HackerTarget hostsearch). None = unusable.

    Free, no key, one request per root. Two sources are one source with the
    same uptime when both providers fail together, which is exactly what
    happened on 2026-12-13 (crt.sh 502, OTX 403).
    """
    q = urllib.parse.quote(root, safe='')
    url = f"https://api.hackertarget.com/hostsearch/?q={q}"
    req = urllib.request.Request(url, headers={"User-Agent": "Udjat/phase1"})
    try:
        with provider_urlopen(req, timeout=PROVIDER_TIMEOUT) as resp:
            text = resp.read().decode("utf-8", "replace")
    except (OSError, ValueError, TimeoutError) as exc:
        log.warning("HackerTarget fallback failed for %s: %s", root, exc)
        return None
    head = text[:80].strip().lower()
    if not head or head.startswith("error") or "," not in text:
        return None
    out: set[str] = set()
    for line in text.splitlines():
        name = line.split(",", 1)[0].strip().lower().rstrip(".")
        if name and (name == root or name.endswith("." + root)):
            out.add(name)
    return sorted(out)


def _via_crtsh(root: str) -> list[str] | None:
    """Free passive fallback — Certificate Transparency, no key, no cost.

    None means the source failed after one retry; [] means it answered with
    no names.  Returning [] on a timeout silently erased a whole source.
    """
    q = urllib.parse.quote(f"%.{root}", safe="")
    url = f"https://crt.sh/?q={q}&output=json"
    data = None
    for attempt in (1, 2):
        req = urllib.request.Request(url, headers={"User-Agent": "Udjat/phase1"})
        try:
            with provider_urlopen(req, timeout=PROVIDER_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            break
        except (OSError, ValueError, TimeoutError) as exc:
            log.warning("crt.sh attempt %d failed for %s: %s", attempt, root, exc)
            if attempt == 1:
                time.sleep(2)
    if data is None:
        return None
    out: set[str] = set()
    if isinstance(data, list):
        for row in data:
            if not isinstance(row, dict):
                continue
            nv = str(row.get("name_value", ""))
            for line in nv.splitlines():
                h = line.strip().lower().rstrip(".").lstrip("*.")
                if h and (h == root or h.endswith("." + root)):
                    out.add(h)
    return sorted(out)


def _via_alterx(names: list[str], workdir: Path) -> list[str] | None:
    """Permutation candidates via alterx. None = absent/unusable (skip tier)."""
    src = workdir / "deep_names.txt"
    try:
        src.write_text("\n".join(names) + "\n", encoding="utf-8")
    except OSError as exc:
        log.warning("deep mode: cannot stage names: %s", exc)
        return None
    res = _shell.run(["alterx", "-l", str(src), "-silent"], timeout=300)
    if res.missing_binary:
        return None
    if res.timed_out or res.returncode == 2 or "flag provided but not defined" in (res.stderr or ""):
        log.warning("deep mode: alterx unusable here — skipping permutation tier")
        return None
    return [l.strip().lower().rstrip(".") for l in (res.stdout or "").splitlines()
            if l.strip()][:MAX_DEEP_PERMS]


def _via_gotator(names: list[str], workdir: Path) -> list[str] | None:
    """Permutation candidates via gotator + built-in seed list."""
    names_file = workdir / "deep_names.txt"
    perm_file = workdir / "deep_perms.txt"
    try:
        names_file.write_text("\n".join(names) + "\n", encoding="utf-8")
        perm_file.write_text("\n".join(PERM_SEED) + "\n", encoding="utf-8")
    except OSError as exc:
        log.warning("deep mode: cannot stage names: %s", exc)
        return None
    res = _shell.run(["gotator", "-sub", str(names_file), "-perm", str(perm_file),
                      "-depth", "1", "-numbers", "5", "-silent"], timeout=300)
    if res.missing_binary:
        return None
    if res.timed_out or res.returncode == 2 or "flag provided but not defined" in (res.stderr or ""):
        log.warning("deep mode: gotator unusable here — skipping permutation tier")
        return None
    return [l.strip().lower().rstrip(".") for l in (res.stdout or "").splitlines()
            if l.strip()][:MAX_DEEP_PERMS]


def _resolve_candidates(candidates: list[str], root: str, via: str) -> list[str]:
    """Keep only candidates that actually resolve (resolution IS the check).

    Massdns/dnsx when present, stdlib socket otherwise — same fallback
    discipline as dns_enum. Bounded by MAX_DEEP_PERMS.
    """
    in_scope = [c for c in candidates
                if c and (c == root or c.endswith("." + root))]
    if not in_scope:
        return []
    staged = in_scope[:MAX_DEEP_PERMS]
    res = _shell.run(["dnsx", "-silent", "-a", "-resp", "-retry", "2"],
                     input_text="\n".join(staged), timeout=300)
    if not res.missing_binary and not res.timed_out and res.returncode in (0, 1):
        alive = set()
        for line in (res.stdout or "").splitlines():
            host = line.strip().lower().split()[0].rstrip(".") if line.strip() else ""
            if host and (host == root or host.endswith("." + root)):
                alive.add(host)
        log.info("deep mode: dnsx confirmed %d/%d permutation candidates (%s)",
                 len(alive), len(staged), via)
        return sorted(alive)
    if not res.missing_binary:
        log.warning("deep mode: dnsx unusable — socket fallback for %d candidates", len(staged))
    out = []
    for cand in staged:
        if _resolve_ips(cand):
            out.append(cand)
    log.info("deep mode: socket confirmed %d/%d permutation candidates (%s)",
             len(out), len(staged), via)
    return sorted(out)


def run(project: Project, workdir: Path, on_item=None) -> list[Finding]:
    root = project.root_target.lower()
    findings: list[Finding] = []

    # 14.3 gate FIRST: a wildcard makes every downstream "discovery"
    # suspect. Resolve one surely-absent label before anything else runs.
    wild = _wildcard_ips(root)
    if wild:
        findings.append(Finding(
            hostname=root, category="INFO", kind="wildcard_dns_detected",
            value=f"{root} has wildcard DNS (*.{root} resolves to "
                  f"{', '.join(sorted(wild))}) — subdomain liveness below is "
                  "untrustworthy until verified per-host",
            raw_json=json.dumps({"wildcard_ips": sorted(wild)})))
    elif wild is None:
        log.debug("wildcard probe inconclusive for %s — proceeding normally", root)

    names: list[str] = [root]
    sub = _via_subfinder(root, workdir, on_item=on_item)
    if sub is None:
        log.info("falling back to crt.sh for %s", root)
        crt = _via_crtsh(root)
        if crt is None:
            log.warning("crt.sh unavailable for %s — OTX passive fallback", root)
            crt = _via_otx(root)
        if crt is None:
            log.warning("OTX unavailable for %s — HackerTarget passive fallback",
                        root)
            crt = _via_hackertarget(root) or []
        for h in crt:
            if on_item:
                on_item({"type": "subdomain", "host": h})
        names = sorted(set([root] + crt))
    else:
        names = sorted(set([root] + sub))

    # A wildcard certificate publishes only *.root, so CT can see one name
    # while the app serves many.  Brute a bounded label list only on the
    # passive fallback path (subfinder refused/missing); a working subfinder
    # already aggregates several sources, and extra DNS on every scan is not
    # free.
    if sub is None and len(names) <= 2:
        extra = _brute_labels(root, wild)
        if extra:
            log.info("label brute added %d host(s) for %s", len(extra), root)
            for h in extra:
                if on_item:
                    on_item({"type": "subdomain", "host": h})
            names = sorted(set(names + extra))

    if wild:
        # Filter the fabrication out: drop names that resolve ONLY to the
        # wildcard IPs. Unresolvable (historical) and unknown (transient)
        # names are KEPT — live_hosts verdicts them, and the finding above
        # already warns the operator. Brute force would only mint more
        # fabrications, so it is skipped under a wildcard entirely.
        kept: list[str] = []
        for name in names[:MAX_WILDCARD_CHECKS]:
            ips = _resolve_ips(name)
            if ips and ips <= wild:
                continue
            kept.append(name)
        dropped = len(names) - len(kept)
        if dropped:
            log.warning("wildcard filter dropped %d fabricated names for %s", dropped, root)
        names = sorted(set(kept + names[MAX_WILDCARD_CHECKS:]))

    if _deep_enabled():
        if wild:
            log.warning("deep mode: permutation tier skipped under wildcard DNS "
                        "(recursive crt.sh still runs — CT data is real)")
        else:
            perms = _via_alterx(names, workdir)
            via = "alterx"
            if perms is None:
                perms = _via_gotator(names, workdir)
                via = "gotator"
            if perms is not None:
                confirmed = _resolve_candidates(perms, root, via)
                for h in confirmed:
                    if h not in names and on_item:
                        on_item({"type": "subdomain", "host": h})
                names = sorted(set(names + confirmed))
        # Recursive discovery (subdomains of subdomains) via crt.sh: passive,
        # real CT data — safe even under a wildcard.
        for sub in [n for n in names if n != root][:MAX_RECURSIVE_SUBS]:
            for h in (_via_crtsh(sub) or []):
                if h not in names:
                    names.append(h)
                    if on_item:
                        on_item({"type": "subdomain", "host": h})
        names = sorted(set(names))
    (workdir / "subdomains.txt").write_text("\n".join(names) + "\n", encoding="utf-8")
    log.info("subdomain_enum: %d hostnames for %s (wildcard=%s deep=%s)",
             len(names), root, bool(wild), _deep_enabled())
    out = [Finding(hostname=h, category="INFO", kind="subdomain", value=h)
           for h in names]
    return findings + out
