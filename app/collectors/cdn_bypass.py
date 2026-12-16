"""cdn_bypass: guess the real origin IP behind a CDN-fronted host.

Depends on cdn_detect (Tier 3, same tier as port_scan). For each CDN-tagged
host: pull candidate origin IPs from crt.sh certificate-transparency JSON
(the same free source subdomain_enum's fallback already uses â€” no new
dependency) looking for SANs that resolve to a non-CDN IP, plus
hakoriginfinder's historical-DNS correlation if installed (new OPTIONAL
Prerequisite). Each candidate gets a direct-IP request with the real Host:
header AND the real hostname as TLS SNI (SNI-routed vhosts would otherwise
serve the wrong default site); title + cheap content hash are compared
against the live CDN-fronted response.
Two finding kinds, never conflated: kind=cdn_bypass_confirmed (CONFIG) only
for hash-matched origins; kind=cdn_bypass_candidate (CONFIG, confidence low
in raw_json) for unconfirmed leads â€” error-page leaks and probed-but-
unmatched responders. Only confirmed origins get the graph edge
(<host> --possible_origin_of--> <IP>); leads stay out of the graph.
Scope-check the host first (active probes against target-tied infra).
"""

from __future__ import annotations
from app.budget_http import provider_urlopen
from app.budget_io import dns_call as budget_dns_call

import functools
import hashlib
import http.client
import json
import logging
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat cdn-bypass)"
TIMEOUT = 15
MAX_HOSTS = 10
MAX_CANDIDATES = 10
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _resolve(host: str) -> list[str]:
    try:
        return sorted(set(budget_dns_call(socket.gethostbyname_ex, host)[2]))
    except (OSError, socket.gaierror):
        return []


def _crt_sans(host: str) -> list[str]:
    """SAN hostnames from crt.sh for one host (stdlib, free)."""
    q = urllib.parse.quote(host, safe="")
    req = urllib.request.Request(
        f"https://crt.sh/?q={q}&output=json", headers={"User-Agent": UA})
    try:
        with provider_urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read(1_000_000).decode("utf-8", "replace"))
    except (OSError, ValueError, TimeoutError) as exc:
        log.debug("cdn_bypass: crt.sh failed for %s: %s", host, exc)
        return []
    out: set[str] = set()
    if isinstance(data, list):
        for row in data:
            if not isinstance(row, dict):
                continue
            for line in str(row.get("name_value", "")).splitlines():
                h = line.strip().lower().rstrip(".").lstrip("*.")
                if h and h != host:
                    out.add(h)
    return sorted(out)


def _hakoriginfinder(host: str) -> list[str]:
    res = _shell.run(["hakoriginfinder", "-h", host], timeout=300)
    if res.missing_binary:
        log.debug("cdn_bypass: hakoriginfinder absent â€” crt.sh correlation only")
        return []
    if res.returncode != 0:
        return []
    return sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                                 res.stdout + res.stderr)))


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to an IP literal while offering SNI for the real hostname.

    stdlib derives SNI from the URL host â€” for a direct-IP origin check
    that's the IP itself (CPython sends no SNI at all for IP literals),
    so SNI-routed vhosts answer with the wrong default site. TCP still
    connects to self.host (the IP); only the TLS server_hostname differs.
    """

    def __init__(self, *args, sni_hostname: str | None = None, **kwargs):
        self._sni_hostname = sni_hostname
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        server_hostname = self._sni_hostname or self.host
        if self._tunnel_host:
            server_hostname = self._tunnel_host
        self.sock = self._context.wrap_socket(self.sock,
                                              server_hostname=server_hostname)


from app.budget_http import HTTPSHandler as BudgetHTTPSHandler, HTTPHandler as BudgetHTTPHandler


class _SNIHTTPSHandler(BudgetHTTPSHandler):
    """HTTPSHandler pinned to one SNI name (one direct-IP check)."""

    def __init__(self, sni_hostname: str, **kwargs):
        super().__init__(**kwargs)
        self._sni_hostname = sni_hostname

    def https_open(self, req):
        conn_cls = functools.partial(_SNIHTTPSConnection,
                                     sni_hostname=self._sni_hostname)
        # context must be forwarded like stdlib does â€” dropping it would
        # silently re-enable cert verification and break every check.
        return self.do_open(conn_cls, req, context=self._context)


def _snapshot(url: str, host_header: str | None = None,
              sni_hostname: str | None = None) -> tuple[int, str, str]:
    """(status, title, content-hash) of one response. Raises on failure.

    sni_hostname: for direct-IP https checks, offer TLS SNI for the real
    hostname while TCP still goes to the URL's IP (SNI-routed vhosts would
    otherwise answer with the wrong default site and torpedo the hash
    comparison). Ignored for plain-http URLs and when None (legacy
    behavior: SNI derived from the URL host, i.e. absent for IP literals).
    """
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    headers = {"User-Agent": UA}
    if host_header:
        headers["Host"] = host_header
    req = urllib.request.Request(url, data=None, headers=headers, method="GET")
    ctx = ssl._create_unverified_context()
    if sni_hostname and urllib.parse.urlsplit(url).scheme == "https":
        opener = urllib.request.build_opener(
            _SNIHTTPSHandler(sni_hostname, context=ctx), NoRedirect())

        def _open(r):
            return opener.open(r, timeout=TIMEOUT)
    else:
        def _open(r):
            return urllib.request.build_opener(BudgetHTTPSHandler(context=ctx), NoRedirect(), BudgetHTTPHandler()).open(r, timeout=TIMEOUT)

    try:
        with _open(req) as resp:
            body = resp.read(300_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(300_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            body = ""
        code = exc.code
        exc.close()
    else:
        code = resp.status
    title = ""
    m = TITLE_RE.search(body)
    if m:
        title = " ".join(m.group(1).split())[:200]
    norm = re.sub(r"\s+", " ", body[:20_000]).strip()
    return code, title, hashlib.md5(norm.encode()).hexdigest()


def similarity(live: tuple[int, str, str], direct: tuple[int, str, str]) -> float:
    """0..1 heuristic (unit-testable): title equality weighs most."""
    if live[0] >= 500 or direct[0] >= 500:
        return 0.0
    score = 0.0
    if live[1] and live[1] == direct[1]:
        score += 0.6
    if live[2] and live[2] == direct[2]:
        score += 0.4
    elif abs(live[0] - direct[0]) <= 100 and live[1] and direct[1] \
            and (live[1] in direct[1] or direct[1] in live[1]):
        score += 0.3
    return round(score, 2)


IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                   r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b",
                     re.IGNORECASE)


def _leak_hunt(host: str, edge_ips: set[str]) -> list[dict]:
    """Mine CDN error pages/headers for leaked origin IPs or internal
    hostnames (502/504 from the edge sometimes name them). Returns lead
    dicts (never findings directly â€” the caller labels them low-confidence).
    Hostname leaks must resolve to a non-edge IP to count (a routable
    candidate); unresolvable names are page furniture, not leads. Capped.
    """
    leads: list[dict] = []
    seen: set[str] = set()
    for url in (f"https://{host}/",
                f"https://{host}/udjat-missing-{abs(hash(host)) % 99999}",
                f"http://{host}/"):
        if len(leads) >= 10:
            break
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            ctx = ssl._create_unverified_context()
            with scope.urlopen(req, timeout=TIMEOUT,
                                        context=ctx) as resp:
                code, headers, body = (resp.status,
                                       {k.lower(): v for k, v in
                                        resp.headers.items()},
                                       resp.read(300_000).decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(300_000).decode("utf-8", "replace")
            except (OSError, ValueError):
                body = ""
            code, headers = exc.code, {k.lower(): v for k, v in
                                       (exc.headers or {}).items()}
        except (OSError, ValueError, TimeoutError):
            continue
        blob = " ".join([str(v) for v in headers.values()]) + "\n" + body
        for ip in IP_RE.findall(blob):
            if ip not in edge_ips and ip not in seen and len(leads) < 10:
                seen.add(ip)
                leads.append({"type": "leaked_ip", "value": ip,
                              "evidence": f"{code} page/headers on {url}"[:200]})
        for name in HOST_RE.findall(blob.lower()):
            if (name == host or name in seen or name.endswith(".invalid")
                    or len(leads) >= 10):
                continue
            resolved = [ip for ip in _resolve(name) if ip not in edge_ips]
            if resolved:
                seen.add(name)
                leads.append({"type": "leaked_host", "value": name,
                              "resolved": resolved[:4],
                              "evidence": f"{code} page/headers on {url}"[:200]})
    return leads


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        cdn_hosts = [h["hostname"] for h in db.host_finding_summary(project.db_path)
                     if any(t["software_name"].lower().startswith("cdn:")
                            for t in db.tech_for_host(project.db_path, h["hostname"]))]
    except (OSError, ValueError) as exc:
        log.warning("cdn_bypass: host read failed: %s", exc)
        return []
    if not cdn_hosts:
        log.info("cdn_bypass: no CDN-fronted hosts â€” nothing to do")
        return []
    findings: list[Finding] = []
    for host in cdn_hosts[:MAX_HOSTS]:
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("cdn_bypass refusing out-of-scope host: %s", exc)
            continue
        edge_ips = set(_resolve(host))
        candidates: set[str] = set()
        for san in _crt_sans(host):
            for ip in _resolve(san):
                if ip not in edge_ips:
                    candidates.add(ip)
        for ip in _hakoriginfinder(host):
            if ip not in edge_ips:
                candidates.add(ip)
        # Step 2 is independent of step 1 (spec 12.3): error-page/header
        # leaks are recorded even when crt.sh/hakoriginfinder yield nothing,
        # and leaked IPs join the verification set so a directly-leaked
        # origin can still be promoted to confirmed by the hash check.
        lead_ips: set[str] = set()
        for lead in _leak_hunt(host, edge_ips):
            findings.append(Finding(
                hostname=host, category="CONFIG", kind="cdn_bypass_candidate",
                value=f"unconfirmed origin lead for {host}: {lead['type']} "
                      f"{lead['value']} ({lead['evidence']})",
                raw_json=json.dumps({"host": host, "confidence": "low",
                                      "lead": lead})))
            if lead["type"] == "leaked_ip":
                candidates.add(lead["value"])
                lead_ips.add(lead["value"])
            elif lead["type"] == "leaked_host":
                for ip in lead.get("resolved", []) or []:
                    if ip not in edge_ips:
                        candidates.add(ip)
                        lead_ips.add(ip)
        if not candidates:
            log.debug("cdn_bypass: no origin candidates for %s", host)
            continue
        try:
            live = _snapshot(f"https://{host}/")
        except (OSError, ValueError, TimeoutError) as exc:
            log.debug("cdn_bypass: live snapshot failed for %s: %s", host, exc)
            continue
        host_id = db.upsert_host(project.db_path, host, host,
                                 db.current_scan_id(project.db_path) or 0)
        for ip in sorted(candidates)[:MAX_CANDIDATES]:
            from app.runtime import current
            context = current.get()
            candidate_scope = context["scope"] if context else scope.load_scope_lines(project.project_dir)
            if not scope.is_in_scope(ip, candidate_scope):
                findings.append(Finding(hostname=host, category="CONFIG", kind="cdn_bypass_candidate", value=f"unconfirmed origin candidate {ip} (outside IP scope; not probed)"))
                continue
            direct = None
            for scheme in ("https", "http"):
                try:
                    # SNI follows the real hostname on https (TCP still hits
                    # the candidate IP); _snapshot ignores it for http.
                    direct = _snapshot(f"{scheme}://{ip}/", host_header=host,
                                       sni_hostname=host)
                    break
                except (OSError, ValueError, TimeoutError):
                    continue
            if direct is None:
                continue
            sim = similarity(live, direct)
            if live[0] == direct[0] == 200 and live[2] == direct[2] and live[1] and direct[1] == live[1]:
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="cdn_bypass_confirmed",
                    value=f"confirmed origin of {host}: {ip} "
                          f"(similarity {sim}, title {direct[1][:80]!r})",
                    raw_json=json.dumps({"host": host, "candidate_ip": ip,
                                         "similarity": sim, "confidence": "high",
                                         "live": live, "direct": direct})))
                try:
                    ip_id = db.upsert_unconfirmed_host(project.db_path, ip,
                                                       db.current_scan_id(project.db_path))
                    db.add_relationship(project.db_path, host_id, ip_id,
                                        "possible_origin_of",
                                        f"origin candidate {ip} (sim {sim})",
                                        db.current_scan_id(project.db_path))
                except (OSError, ValueError) as exc:
                    log.debug("cdn_bypass graph write failed: %s", exc)
            else:
                # Already reported as a leak lead above â€” don't emit a
                # second candidate row for the same IP with weaker evidence.
                if ip in lead_ips:
                    continue
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="cdn_bypass_candidate",
                    value=f"unconfirmed origin lead for {host}: {ip} "
                          f"(similarity {sim} below 0.6 confirmation bar)",
                    raw_json=json.dumps({"host": host, "candidate_ip": ip,
                                         "similarity": sim, "confidence": "low"})))
    n_conf = sum(1 for f in findings if f.kind == "cdn_bypass_confirmed")
    log.info("cdn_bypass: %d confirmed, %d leads",
             n_conf, len(findings) - n_conf)
    return findings
