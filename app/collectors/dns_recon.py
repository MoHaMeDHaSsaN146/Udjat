"""dns_recon: DNS depth beyond A records (separate file from dns_enum ON PURPOSE).

Rationale: zone transfer is meaningfully more active/noisy than a plain
A-record lookup (a direct TCP connection attempting a full zone dump
against the target's own nameservers), so it gets the same "active-ish,
scope-checked" treatment as port_scan — not a quiet ride-along inside the
passive dns_enum. Depends on dns_enum (Tier 2): its A records are already
persisted and readable. Four checks, each independently failable.
"""

from __future__ import annotations
from app.budget_http import provider_urlopen
from app.budget_io import dns_call as budget_dns_call

import contextvars
import ipaddress
import json
import logging
import os
import socket
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_HOSTS = 30
PTR_CAP_PER_RANGE = 256
#: Total /24 PTR lookups one run may spend across all hosts/IPs.
PTR_LOOKUPS_DEFAULT = 128
AXFR_TIMEOUT = 20


def _ptr_lookup_budget() -> int:
    """Return the per-run PTR lookup budget (env UDJAT_DNS_PTR_LOOKUPS)."""
    try:
        value = int(os.environ.get("UDJAT_DNS_PTR_LOOKUPS", PTR_LOOKUPS_DEFAULT))
    except (TypeError, ValueError):
        value = PTR_LOOKUPS_DEFAULT
    return max(0, min(value, MAX_HOSTS * 4 * PTR_CAP_PER_RANGE))


def _prior_a_records(db_path: Path) -> dict[str, list[str]]:
    """Hostname -> A IPs from dns_enum's persisted findings (kind=dns_record)."""
    out: dict[str, list[str]] = {}
    conn = db.get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT h.hostname, f.raw_json FROM findings f "
            "JOIN hosts h ON h.id=f.host_id WHERE f.kind='dns_record'").fetchall()
    except Exception as exc:  # noqa: BLE001 - best effort read
        log.debug("dns_recon: prior A-record read failed: %s", exc)
        return out
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 - never fail a read helper on close
            pass
    for r in rows:
        try:
            raw = json.loads(r["raw_json"] or "{}")
            ips = raw.get("a", []) if isinstance(raw, dict) else []
        except ValueError:
            continue
        if isinstance(ips, list) and ips:
            out.setdefault(r["hostname"], []).extend(str(i) for i in ips)
    return out


def _is_ip(value: str) -> bool:
    """True for a bare IPv4/IPv6 literal (no DNS name to resolve)."""
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _nameservers(root: str) -> list[str]:
    """NS hostnames for root: dnsx -ns first, dnspython fallback."""
    res = _shell.run(["dnsx", "-ns", "-silent", "-resp-only", root], timeout=120)
    if not res.missing_binary and res.returncode == 0:
        hosts = [l.strip().rstrip(".") for l in res.stdout.splitlines() if l.strip()]
        if hosts:
            return sorted(set(hosts))
    try:
        import dns.resolver
    except ImportError:
        log.warning("dns_recon: no dnsx and no dnspython — NS discovery skipped")
        return []
    try:
        answered = sorted({str(r.target).rstrip(".")
                           for r in budget_dns_call(dns.resolver.resolve, root, "NS", lifetime=10)})
        if answered and getattr(res, "returncode", 0) == 126:
            # The shell already booked that refusal as lost coverage; the work
            # was actually done here, so withdraw it and leave a note instead.
            from app.runtime import mark_recovered
            mark_recovered("dnsx refused by the transport policy; DNS answered "
                           "through dnspython (same queries, shared budget)")
        return answered
    except Exception as exc:  # noqa: BLE001 - any DNS failure = skip
        log.debug("dns_recon: NS lookup failed for %s: %s", root, exc)
        return []


def _try_axfr(ns_host: str, zone: str) -> list[str] | None:
    """Zone names from one nameserver, or None (refused/unreachable/error)."""
    try:
        import dns.query
        import dns.zone
    except ImportError:
        return None
    try:
        zone_obj = budget_dns_call(dns.query.xfr, ns_host, zone, timeout=AXFR_TIMEOUT)
        zn = dns.zone.from_xfr(zone_obj)
    except Exception as exc:  # noqa: BLE001 - refused/timeout all mean "no"
        log.debug("dns_recon: AXFR refused by %s (%s)", ns_host, exc)
        return None
    return sorted({n.to_text().rstrip(".") for n in zn.nodes.keys()})


def check_axfr(project: Project, root: str) -> list[Finding]:
    out: list[Finding] = []
    for ns in _nameservers(root):
        try:
            scope.check_or_raise(ns, project.project_dir)
        except PermissionError as exc:
            log.warning("dns_recon refusing out-of-scope nameserver: %s", exc)
            continue
        names = _try_axfr(ns, root)
        if not names:
            continue
        shown = ", ".join(names[:10]) + (f" … +{len(names) - 10} more"
                                         if len(names) > 10 else "")
        out.append(Finding(
            hostname=root, category="CONFIG", kind="zone_transfer_exposed",
            value=f"AXFR succeeded via {ns}: {len(names)} records ({shown})",
            raw_json=json.dumps({"nameserver": ns, "count": len(names),
                                 "sample": names[:25]})))
    return out


def asn_info(ip: str) -> dict | None:
    """ASN/org/prefix for one IP: asnmap first, else free BGPView JSON API."""
    res = _shell.run(["asnmap", "-ip", ip, "-silent", "-json"], timeout=60)
    if not res.missing_binary and res.returncode == 0:
        for line in res.stdout.splitlines():
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict) and (obj.get("asn") or obj.get("org")):
                return {"asn": str(obj.get("asn", "")), "org": str(obj.get("org", "")),
                        "prefix": str(obj.get("prefix", "")), "source": "asnmap"}
        return None
    import urllib.request

    req = urllib.request.Request(f"https://api.bgpview.io/ip/{ip}",
                                 headers={"User-Agent": "Udjat dns-recon"})
    try:
        with provider_urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read(200_000).decode("utf-8", "replace"))
    except (OSError, ValueError, TimeoutError) as exc:
        log.debug("dns_recon: BGPView failed for %s: %s", ip, exc)
        return None
    try:
        pfx = data["data"]["prefixes"][0]
        return {"asn": str(pfx.get("asn", "")), "org": str(pfx.get("name", "")),
                "prefix": str(pfx.get("prefix", "")), "source": "bgpview"}
    except (KeyError, IndexError, TypeError):
        return None


def ptr_sweep(ip: str, cap: int = PTR_CAP_PER_RANGE) -> list[tuple[str, str]]:
    """/24 PTR sweep around one seen IP (bounded). Returns [(ip, ptr)]."""
    import concurrent.futures
    import ipaddress

    try:
        net = ipaddress.ip_network(ip + "/24", strict=False)
    except ValueError:
        return []
    targets = [str(a) for a in net.hosts()][:cap]
    found: list[tuple[str, str]] = []

    def one(addr: str) -> tuple[str, str] | None:
        try:
            name, _, _ = budget_dns_call(socket.gethostbyaddr, addr)
            return addr, name.rstrip(".")
        except (OSError, socket.herror):
            return None

    # Worker threads do not inherit contextvars: copy the run context per task
    # so DNS budget buckets stay project-scoped instead of the shared
    # dns:<resolver> bucket that another scan's cooldown can stall.
    parent = contextvars.copy_context()
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        futures = [pool.submit(parent.copy().run, one, addr)
                   for addr in targets]
        for future in futures:
            hit = future.result()
            if hit:
                found.append(hit)
    return found


def _rrsets(host: str, rdtype: str) -> list[str]:
    """dnsx flag per type if present, else dnspython. [] on any failure."""
    flag = {"SRV": "-srv", "MX": "-mx", "TXT": "-txt", "NS": "-ns",
            "CAA": "-caa"}.get(rdtype)
    if flag:
        res = _shell.run(["dnsx", flag, "-silent", "-resp-only", host],
                         timeout=120)
        if not res.missing_binary and res.returncode == 0:
            return sorted({l.strip() for l in res.stdout.splitlines() if l.strip()})
    try:
        import dns.resolver
    except ImportError:
        return []
    try:
        return sorted({r.to_text().strip('"') for r in
                       budget_dns_call(dns.resolver.resolve, host, rdtype, lifetime=10)})
    except Exception as exc:  # noqa: BLE001 - missing type = no finding, not error
        log.debug("dns_recon: %s %s failed: %s", host, rdtype, exc)
        return []


def _is_related(ptr: str, root: str, host: str) -> bool:
    p = ptr.lower()
    return (p == root or p.endswith("." + root) or p == host
            or root.split(".")[0] in p)


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower()
    try:
        scope.check_or_raise(root, project.project_dir)
    except PermissionError as exc:
        log.warning("dns_recon refusing out-of-scope root: %s", exc)
        return []
    findings: list[Finding] = []
    # An IP target has no DNS surface: no NS record to ask for, no zone to
    # transfer. Running dnsx against it was refused by the transport gate and
    # the refusal alone marked the collector partial on every scan of a
    # direct-IP lab (measured 2026-11-07: 192.168.8.58, 0 findings, partial).
    # Say why instead of pretending the coverage was lost.
    if _is_ip(root):
        from app.runtime import mark_outcome
        mark_outcome("note", f"dns_recon: {root} is an IP address, not a "
                             "domain — no DNS surface to enumerate")
        return []
    try:
        findings.extend(check_axfr(project, root))
    except (OSError, ValueError) as exc:
        log.warning("dns_recon AXFR check failed (rest continue): %s", exc)

    prior = _prior_a_records(project.db_path)
    hosts = db.scan_hostnames(project) or [root]
    asn_cache: dict[str, dict | None] = {}
    ptr_cache: dict[str, list[tuple[str, str]]] = {}
    ptr_budget = _ptr_lookup_budget()
    for host in hosts[:MAX_HOSTS]:
        ips: list[str] = list(dict.fromkeys(prior.get(host, [])))
        if not ips:
            try:
                ips = [budget_dns_call(socket.gethostbyname, host)]
            except (OSError, socket.gaierror):
                ips = []
        for ip in ips[:4]:
            if ip in asn_cache:
                info = asn_cache[ip]
            else:
                try:
                    info = asn_info(ip)
                except (OSError, ValueError) as exc:
                    log.warning("dns_recon ASN failed (rest continue): %s", exc)
                    info = None
                asn_cache[ip] = info
            if info and (info.get("asn") or info.get("org")):
                findings.append(Finding(
                    hostname=host, category="INFO", kind="asn_info",
                    value=f"{ip} AS{info['asn']} {info['org']} ({info['prefix']})",
                    raw_json=json.dumps({"host": host, "ip": ip, **info})))
            if ip in ptr_cache:
                ptr_rows = ptr_cache[ip]
            elif ptr_budget <= 0:
                ptr_rows = []
                ptr_cache[ip] = ptr_rows
            else:
                cap = min(PTR_CAP_PER_RANGE, ptr_budget)
                ptr_budget -= cap
                try:
                    ptr_rows = ptr_sweep(ip, cap=cap)
                except (OSError, ValueError) as exc:
                    log.warning("dns_recon PTR sweep failed (rest continue): %s", exc)
                    ptr_rows = []
                ptr_cache[ip] = ptr_rows
            for addr, ptr in ptr_rows:
                if _is_related(ptr, root, host):
                    findings.append(Finding(
                        hostname=host, category="INFO", kind="ptr_record",
                        value=f"{addr} -> {ptr}",
                        raw_json=json.dumps({"host": host, "ip": addr,
                                             "ptr": ptr})))
        for rdtype in ("SRV", "MX", "TXT", "NS", "CAA"):
            try:
                records = _rrsets(host, rdtype)
            except (OSError, ValueError) as exc:
                log.warning("dns_recon %s failed (rest continue): %s", rdtype, exc)
                continue
            for record in records[:30]:
                findings.append(Finding(
                    hostname=host, category="INFO", kind="dns_record",
                    value=f"{host} {rdtype} {record}"[:400],
                    raw_json=json.dumps({"host": host, "type": rdtype,
                                         "value": record[:400]})))
    log.info("dns_recon: %d findings", len(findings))
    return findings
