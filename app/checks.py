"""Check engine (Phase 3): Approve == the tool verifies the issue itself.

Operator deal: pressing Approve on a suggestion runs the playbook's TESTING
method automatically and reports back `confirmed` / `not_found` /
`inconclusive` / `error` — the operator never has to "go check and come back".

Safety rails (Hard Rules):
1. scope.check_or_raise(target) runs FIRST inside run_check — a refusal
   becomes an `error` verdict row, always logged, never silent.
2. Read-only probes by default. Anything that repeats requests (OTP, timing)
   is conservative by default AND capped in code (attempts/delay floors), no
   matter what the UI sends.
3. OTP / timing / session checks (credential-adjacent) additionally require
   an explicit second confirmation flag per call.
4. Every run is recorded on the match row (approved_by/at + executed result
   with target, timestamp, verdict, evidence) — the audit trail.
7. Checks implement detection methodology only. The shellshock probe uses a
   random harmless marker (prints nothing, runs nothing). Secrets the
   operator pastes in (tokens, passwords, cookies) are redacted from every
   stored evidence string and never written to logs.

Automation levels per playbook:
- full-auto (no input): http-methods-xst, heartbleed-weak-ssl,
  shellshock-cgi-probe.
- assisted (operator supplies ONE thing in-dashboard — e.g. a token — and
  the tool does the checking): jwt-alg-none-bypass, otp-rate-limit-check,
  timing-attack-user-enum, oauth-redirect-uri-check, session-fixation-check.
"""

from __future__ import annotations

import json
import logging
import random
import re
import socket
from app.budget_io import tcp_connection
import ssl
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Literal, Optional

from app import db, scope
from app.http_signals import otp_throttle_signal
from app.models import Project

log = logging.getLogger(__name__)

Verdict = Literal["confirmed", "not_found", "inconclusive", "error"]

UA = "Mozilla/5.0 (Udjat check)"
EVIDENCE_CAP = 3000
REQ_TIMEOUT = 15

# Hard floors/ceilings enforced in code regardless of UI input.
OTP_MAX_ATTEMPTS = 20
OTP_MIN_DELAY = 1.0
TIMING_MAX_SAMPLES = 30
TIMING_MIN_DELAY = 0.5

# Credential-adjacent checks: need an extra explicit confirmation per run.
# Legacy fallback for playbook files predating the schema field — new files
# use `requires_second_confirmation: true` in their own YAML instead.
NEEDS_SECOND_CONFIRM = frozenset(
    {"otp-rate-limit-check", "timing-attack-user-enum", "session-fixation-check", "authorization-matrix"}
)

SPRAY_MAX_PASSWORDS = 5
SPRAY_MAX_USERNAMES = 50
SPRAY_MIN_ROUND_DELAY = 5.0
SPRAY_DEFAULT_PASSWORDS = ["Password123", "Welcome123", "Qwerty123",
                           "Letmein123", "Changeme123"]


def needs_second_confirmation(playbook_id: str) -> bool:
    """Flag-driven (schema field on the playbook file), legacy set as fallback."""
    try:
        from app import playbook_engine

        for pb in playbook_engine.load_playbooks():
            if pb.id == playbook_id:
                if pb.requires_second_confirmation:
                    return True
                break
    except (ImportError, OSError, ValueError) as exc:
        log.debug("second-confirm lookup failed (using legacy set): %s", exc)
    return playbook_id in NEEDS_SECOND_CONFIRM


@dataclass
class InputField:
    name: str
    label: str
    kind: str = "text"  # text | textarea | password | int | checkbox | url
    required: bool = False
    default: str = ""
    help: str = ""


@dataclass
class CheckResult:
    verdict: Verdict
    summary: str
    evidence: str = ""
    target: str = ""
    checked_at: str = ""

    def audit_line(self, playbook_id: str, approved_by: str) -> str:
        return (
            f"[{self.checked_at}] target={self.target} playbook={playbook_id} "
            f"verdict={self.verdict} approved_by={approved_by} :: "
            f"{self.summary} || {self.evidence[:1500]}"
        )


# ---------------------------------------------------------------- helpers

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact(text: str, secrets: list[str]) -> str:
    out = text
    for s in secrets:
        if s and len(s) >= 4:
            out = out.replace(s, "***")
            # also redact when URL-encoded in evidence
            out = out.replace(urllib.parse.quote(s, safe=""), "***")
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib follows redirects by default — but for login/cookie checks the
    302 + Location + Set-Cookie IS the signal, so we must see it raw."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: int = REQ_TIMEOUT,
    follow_redirects: bool = True,
) -> tuple[int, dict[str, str], str]:
    """One raw HTTP request. Returns (status, lowercased headers, body head).

    Raises OSError / ValueError / TimeoutError on network failure.
    HTTP error statuses (401, 404, ...) do NOT raise — they are evidence.
    Pass follow_redirects=False wherever the redirect itself is evidence
    (login POSTs, authorize URLs, session cookies).
    """
    req = urllib.request.Request(
        url, data=body, method=method.upper(),
        headers={"User-Agent": UA, **(headers or {})},
    )
    from app.budget_http import handlers as budget_handlers
    if follow_redirects:
        class ScopedRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                from app.runtime import current
                ctx = current.get()
                if not ctx:
                    raise PermissionError("missing test scope context")
                try:
                    scope.check_or_raise(newurl, ctx["project"].project_dir)
                except (PermissionError, ValueError):
                    fp.close()
                    raise
                return super().redirect_request(req, fp, code, msg, headers, newurl)
        opener = urllib.request.build_opener(ScopedRedirect(), *budget_handlers())
    else:
        opener = urllib.request.build_opener(_NoRedirect, *budget_handlers())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(200_000).decode("utf-8", "replace")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, raw
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(200_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            raw = ""
        finally:
            exc.close()
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, raw


def _base_url(host: str) -> str | None:
    """Prefer https, fall back to http. None if host is unreachable."""
    for scheme in ("https", "http"):
        try:
            code, _, _ = _http("GET", f"{scheme}://{host}/")
            if code < 500:
                return f"{scheme}://{host}"
        except (OSError, ValueError, TimeoutError):
            continue
    return None


def _tls_info(host: str, port: int = 443) -> dict:
    """Pure-stdlib TLS handshake facts. Raises OSError/ssl.SSLError on fail.

    14.9: uses the DEDICATED detection-only context below, never the default
    one — create_default_context() blocks TLS<1.2 + weak ciphers at the
    OpenSSL level, which made the weak-TLS branch below unreachable (every
    weak server surfaced as "handshake failed" instead). Hostname checking
    is off here on purpose: grading a misconfigured server requires
    completing the handshake WITH it (testssl.sh works the same way), and
    this probe sends no secrets. Certificate validity is a separate
    concern covered by other findings, not this one.
    """
    ctx = _detection_tls_context()
    info: dict = {}
    with tcp_connection((host, port), timeout=REQ_TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            info["tls_version"] = tls.version() or "unknown"
            cipher = tls.cipher()
            info["cipher"] = cipher[0] if cipher else "unknown"
            cert = tls.getpeercert()
            if isinstance(cert, dict):
                info["cert_subject"] = str(cert.get("subject", ""))[:200]
                info["cert_issuer"] = str(cert.get("issuer", ""))[:200]
    return info


def _detection_tls_context() -> ssl.SSLContext:
    """One-purpose TLS context for the weak-SSL DETECTION probe only.

    Deliberately permissive (old minimum version, SECLEVEL=0, no hostname
    check) so the handshake can COMPLETE against weak servers and report
    what was negotiated. Detection only — it observes, never exploits —
    and it must never be reused anywhere else in the codebase (grep for
    callers: only _tls_info may call this).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    minimum = getattr(ssl.TLSVersion, "TLSv1", None)
    if minimum is not None:
        try:
            ctx.minimum_version = minimum
        except ValueError:
            pass  # build refuses below some floor — still weaker than default
    try:
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
    except ssl.SSLError:
        pass  # build without SECLEVEL support — minimum_version still applies
    return ctx


def _https_ports(project: Project, host: str) -> list[int]:
    """HTTPS ports live_hosts/port_scan actually saw (never just 443).

    From open_port findings on this host (TLS-ish service or a known TLS
    port); 443 always included; capped at 4. Empty history → [443].
    """
    ports: list[int] = []
    try:
        rows = db.query_findings(project.db_path, kind="open_port", limit=500)
    except (OSError, ValueError):
        rows = []
    for row in rows:
        if str(row.get("hostname", "")).lower() != host.lower():
            continue
        try:
            raw = json.loads(row.get("raw_json") or "{}")
            port = int(raw.get("port", 0))
        except (ValueError, TypeError, AttributeError):
            continue
        service = str(raw.get("service", "")).lower()
        tlsish = port in (443, 8443) or any(
            token in service for token in ("https", "tls", "ssl", "http"))
        if tlsish and port not in ports and 1 <= port <= 65535:
            ports.append(port)
    if 443 not in ports:
        ports.append(443)
    return sorted(ports)[:4]


# ---------------------------------------------------------------- checks
# Each check: (finding, inputs, project) -> CheckResult. No DB, no scope here —
# run_check() below owns scope + audit + redaction centrally.

def check_http_methods_xst(finding: dict, inputs: dict, project: Project) -> CheckResult:
    host = finding["hostname"]
    base = _base_url(host)
    if base is None:
        return CheckResult("inconclusive", f"{host} unreachable over http/https",
                           "", host, _now())
    opt_code, opt_hdrs, _ = _http("OPTIONS", base + "/")
    allow = (opt_hdrs.get("allow", "") + " " + opt_hdrs.get("public", "")).upper()
    methods = sorted({m for m in re.findall(r"[A-Z]+", allow)
                      if m in ("GET", "POST", "PUT", "DELETE", "TRACE", "OPTIONS",
                               "HEAD", "PATCH", "CONNECT")})
    tr_code, _, tr_body = _http("TRACE", base + "/")
    trace_echo = "TRACE" in tr_body.upper() or "TRACE" in json.dumps(dict(opt_hdrs)).upper()
    risky = [m for m in methods if m in ("TRACE", "PUT", "DELETE")]
    evidence = (f"OPTIONS -> {opt_code} allow=[{', '.join(methods) or 'none listed'}]; "
                f"TRACE -> {tr_code} echo={trace_echo}")
    if "TRACE" in methods or (tr_code == 200 and trace_echo):
        return CheckResult("confirmed",
                           "TRACE appears enabled (XST-relevant) — see evidence",
                           evidence, host, _now())
    if risky:
        return CheckResult("confirmed",
                           f"unexpectedly open methods: {', '.join(risky)}",
                           evidence, host, _now())
    if opt_code >= 400:
        return CheckResult("inconclusive",
                           f"OPTIONS refused ({opt_code}) — cannot enumerate methods",
                           evidence, host, _now())
    return CheckResult("not_found",
                       "OPTIONS answers, no TRACE/PUT/DELETE advertised",
                       evidence, host, _now())


def check_heartbleed_weak_ssl(finding: dict, inputs: dict, project: Project) -> CheckResult:
    host = finding["hostname"]
    probed: list[str] = []
    weak_hits: list[str] = []
    # 14.9: every HTTPS port actually seen (not just 443) — a weak config on
    # 8443 counts exactly like one on 443.
    for port in _https_ports(project, host):
        try:
            tls = _tls_info(host, port)
        except (OSError, ssl.SSLError, ValueError, TimeoutError) as exc:
            probed.append(f"{port}: handshake failed ({exc})".strip()[:160])
            continue
        probed.append(f"{port}: TLS={tls.get('tls_version')} cipher={tls.get('cipher')}")
        weak = [w for w in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "RC4", "DES", "3DES", "MD5")
                if (w == tls.get("tls_version", "") if w.startswith(("SSL", "TLS")) else w.lower() in tls.get("cipher", "").lower())]
        weak_hits += [f"{port}:{w}" for w in weak]
    if not weak_hits and all("handshake failed" in p for p in probed):
        return CheckResult("inconclusive",
                           "TLS handshake failed on all probed ports "
                           f"({'; '.join(probed) or 'none reachable'})",
                           "", host, _now())
    # Cross-reference fingerprinted software: only a known-vulnerable OpenSSL
    # version line is treated as confirmation for the Heartbleed half.
    tech = db.tech_for_host(project.db_path, host)
    vuln_re = re.compile(r"openssl\s+1\.0\.1[a-f]?\b", re.IGNORECASE)
    hb_evidence = next(
        (f"{t['software_name']} {t.get('version') or ''}".strip()
         for t in tech if vuln_re.search(f"{t['software_name']} {t.get('version') or ''}")),
        None,
    )
    evidence = "; ".join(probed) + (f"; fingerprinted: {hb_evidence}" if hb_evidence else "")
    if hb_evidence:
        return CheckResult("inconclusive",
                           f"fingerprinted {hb_evidence} is in the Heartbleed range "
                           "(1.0.1-1.0.1f) — patch/retest, do not exploit",
                           evidence, host, _now())
    if weak_hits:
        return CheckResult("confirmed",
                           f"weak TLS configuration: {', '.join(weak_hits)}",
                           evidence, host, _now())
    return CheckResult("inconclusive",
                       "TLS looks modern on all probed ports; Heartbleed cannot be "
                       "confirmed without version evidence (no vulnerable OpenSSL "
                       "fingerprinted)",
                       evidence, host, _now())


def check_shellshock_cgi(finding: dict, inputs: dict, project: Project) -> CheckResult:
    host = finding["hostname"]
    path = finding.get("endpoint_path") or ""
    if "/cgi-bin/" not in path:
        return CheckResult("error",
                           "not applicable: this finding has no /cgi-bin/ endpoint — "
                           "pick the suggestion attached to a cgi-bin path",
                           "", host, _now())
    base = _base_url(host)
    if base is None:
        return CheckResult("inconclusive", f"{host} unreachable", "", host, _now())
    marker = f"UDJAT-{random.randrange(10**11, 10**12)}"
    url = base + path
    base_code, _, base_body = _http("GET", url)
    # Harmless marker: even if the ancient bash bug executed it, `echo MARKER`
    # prints a static string — no command, no output channel, nothing weaponized.
    evil_ua = f"() {{ :;}}; echo {marker}"
    code, _, body = _http("GET", url, headers={"User-Agent": evil_ua})
    in_baseline = marker in base_body
    in_probed = marker in body
    evidence = (f"GET {path} baseline={base_code} marker_in_baseline={in_baseline}; "
                f"crafted-UA -> {code} marker_in_response={in_probed}")
    if in_probed and not in_baseline:
        return CheckResult("inconclusive",
                           "server reflected the crafted-header marker (consistent "
                           "with unsanitized env parsing, CVE-2014-6271 family) — "
                           "verify on an isolated copy, do not escalate",
                           evidence, host, _now())
    if in_probed and in_baseline:
        return CheckResult("inconclusive",
                           "marker appears in both baseline and probe (page echoes "
                           "input) — cannot distinguish from reflection",
                           evidence, host, _now())
    return CheckResult("not_found",
                       "crafted User-Agent produced no marker reflection",
                       evidence, host, _now())


def _b64url_json(segment: str) -> dict | None:
    # Single implementation lives in app.encoder (shared with the UI toolbox);
    # this stays a thin wrapper so check behavior never drifts from it.
    from app import encoder
    return encoder.b64url_json(segment)


def _b64url(obj: dict) -> str:
    from app import encoder
    return encoder.b64url_object(obj)


def check_jwt_alg_none(finding: dict, inputs: dict, project: Project) -> CheckResult:
    token = (inputs.get("token") or "").strip()
    endpoint = (inputs.get("endpoint") or "/").strip() or "/"
    host = finding["hostname"]
    if not token or token.count(".") != 2:
        return CheckResult("error", "a JWT (header.payload.signature) is required",
                           "", host, _now())
    header_b64, payload_b64, _sig = token.split(".")
    header = _b64url_json(header_b64)
    if not isinstance(header, dict):
        return CheckResult("error", "JWT header is not decodable JSON", "", host, _now())
    base = _base_url(host)
    if base is None:
        return CheckResult("inconclusive", f"{host} unreachable", "", host, _now())
    url = base + (endpoint if endpoint.startswith("/") else "/" + endpoint)
    anonymous_code, _, _ = _http("GET", url, follow_redirects=False)
    if anonymous_code not in (401, 403):
        return CheckResult("inconclusive", "endpoint does not reject anonymous access; authentication bypass cannot be established", "", host, _now())
    orig_code, _, orig_body = _http("GET", url, headers={"Authorization": f"Bearer {token}"},
                                   follow_redirects=False)
    if orig_code in (401, 403):
        return CheckResult("inconclusive",
                           f"the supplied token itself is rejected ({orig_code}) — "
                           "supply a currently-valid token and rerun",
                           f"original token -> {orig_code}", host, _now())
    none_token = f"{_b64url({**header, 'alg': 'none'})}.{payload_b64}."
    none_code, _, none_body = _http("GET", url,
                                    headers={"Authorization": f"Bearer {none_token}"},
                                    follow_redirects=False)
    evidence = (f"valid token -> {orig_code} ({len(orig_body)}b); "
                f"alg=none token -> {none_code} ({len(none_body)}b)")
    if none_code == orig_code and orig_code < 400 and none_body == orig_body:
        return CheckResult("confirmed",
                           "server accepted the alg=none token identically to the "
                           "valid one — signature verification is skipped",
                           evidence, host, _now())
    if none_code < 400:
        return CheckResult("inconclusive",
                           f"server did not reject the alg=none token ({none_code}) — "
                           "review whether it was truly authenticated",
                           evidence, host, _now())
    return CheckResult("not_found",
                       f"alg=none token rejected ({none_code}) while valid token "
                       f"works ({orig_code}) — signature is enforced here",
                       evidence, host, _now())


def check_otp_rate_limit(finding: dict, inputs: dict, project: Project) -> CheckResult:
    url = (inputs.get("url") or "").strip()
    field = (inputs.get("field") or "otp").strip() or "otp"
    attempts = min(int(inputs.get("attempts") or 5), OTP_MAX_ATTEMPTS)
    delay = max(float(inputs.get("delay") or 2.0), OTP_MIN_DELAY)
    if not url:
        return CheckResult("error", "the OTP-verification URL is required", "",
                           finding["hostname"], _now())
    try:
        parts = urllib.parse.urlsplit(url)
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    # 14.8: carry the session cookies + CSRF token a modern form demands —
    # without them every guess dies at 403/419 and the check can never reach
    # a real verdict. Names only in evidence, never token values.
    try:
        jar, form = fetch_form_state(url, project)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    csrf_note = (f"csrf_fields={sorted(form) or 'none'} "
                 f"cookies={sorted(jar) or 'none'}")
    codes: list[int] = []
    throttle_signal = None
    for i in range(max(attempts, 1)):
        payload = urllib.parse.urlencode({field: f"00000{i % 10}", **form}).encode()
        try:
            code, resp_hdrs, response_body = _http(
                "POST", url, body=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded",
                         **_cookie_header(jar)})
        except (OSError, ValueError, TimeoutError) as exc:
            return CheckResult("inconclusive",
                               f"request {i + 1} failed: {exc} — rerun when reachable",
                               f"codes so far={codes} {csrf_note}", parts.hostname or "", _now())
        jar = _merge_set_cookie(jar, resp_hdrs)
        codes.append(code)
        throttle_signal = otp_throttle_signal(code, resp_hdrs, response_body)
        # Stop on a denial without spending another attempt. A plain 403 can
        # be CSRF/auth rejection, NOT evidence of an OTP attempt cap.
        if throttle_signal or code == 403:
            break
        if i < attempts - 1:
            time.sleep(delay)
    evidence = (f"{len(codes)} attempts field={field} codes={codes} {csrf_note} "
                f"throttle_signal={throttle_signal or 'none'}")
    if throttle_signal:
        return CheckResult("not_found",
                           "server returned explicit throttling evidence within this test",
                           evidence, parts.hostname or "", _now())
    if 403 in codes:
        return CheckResult("inconclusive",
                           "403 denial without throttling evidence; inspect CSRF/session guards",
                           evidence, parts.hostname or "", _now())
    if len(set(codes)) == 1 and codes[0] in (200, 400):
        return CheckResult("confirmed",
                           f"{len(codes)} wrong guesses, identical responses, no "
                           "lockout or delay — no attempt cap observed",
                           evidence, parts.hostname or "", _now())
    return CheckResult("inconclusive",
                       "mixed responses — inspect manually before concluding",
                       evidence, parts.hostname or "", _now())


def check_timing_user_enum(finding: dict, inputs: dict, project: Project) -> CheckResult:
    url = (inputs.get("url") or "").strip()
    invalid_user = (inputs.get("invalid_user") or "").strip()
    candidate = (inputs.get("candidate") or "").strip()
    user_field = (inputs.get("user_field") or "username").strip() or "username"
    pass_field = (inputs.get("pass_field") or "password").strip() or "password"
    samples = min(int(inputs.get("samples") or 10), TIMING_MAX_SAMPLES)
    delay = max(float(inputs.get("delay") or 0.5), TIMING_MIN_DELAY)
    if not url or not invalid_user or not candidate:
        return CheckResult("error",
                           "login URL + a known-invalid username + a candidate are required",
                           "", finding["hostname"], _now())
    try:
        parts = urllib.parse.urlsplit(url)
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    wrong = "UdjatWrong!123"
    times: dict[str, list[float]] = {"invalid": [], "candidate": []}
    for i in range(max(samples, 1)):
        for label, user in (("invalid", invalid_user), ("candidate", candidate)):
            payload = urllib.parse.urlencode(
                {user_field: user, pass_field: wrong}).encode()
            try:
                t0 = time.monotonic()
                _http("POST", url, body=payload,
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
                times[label].append((time.monotonic() - t0) * 1000)
            except (OSError, ValueError, TimeoutError) as exc:
                return CheckResult("inconclusive", f"request failed: {exc} — rerun",
                                   "", parts.hostname or "", _now())
            time.sleep(delay)
    med_inv = statistics.median(times["invalid"])
    med_cand = statistics.median(times["candidate"])
    spread = max(times["invalid"] + times["candidate"]) - min(times["invalid"] + times["candidate"])
    diff = med_cand - med_inv
    evidence = (f"samples={samples} median_invalid={med_inv:.0f}ms "
                f"median_candidate={med_cand:.0f}ms diff={diff:+.0f}ms spread={spread:.0f}ms")
    if samples < 10:
        return CheckResult("inconclusive",
                           "fewer than 10 samples — not statistically meaningful, raise N",
                           evidence, parts.hostname or "", _now())
    if diff > 150 and spread < 3 * abs(diff):
        return CheckResult("confirmed",
                           f"candidate slower by {diff:.0f}ms (consistent hash-compare "
                           "signal) — username likely exists",
                           evidence, parts.hostname or "", _now())
    if abs(diff) <= 150:
        return CheckResult("not_found",
                           f"no meaningful timing gap ({diff:+.0f}ms) — no enum signal",
                           evidence, parts.hostname or "", _now())
    return CheckResult("inconclusive",
                       "gap exists but jitter dominates — rerun with more samples",
                       evidence, parts.hostname or "", _now())


def check_oauth_redirect(finding: dict, inputs: dict, project: Project) -> CheckResult:
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the OAuth authorize URL is required", "",
                           finding["hostname"], _now())
    try:
        parts = urllib.parse.urlsplit(url)
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    q = dict(urllib.parse.parse_qsl(parts.query))
    if "redirect_uri" not in q and "redirect" not in "".join(q).lower():
        return CheckResult("error",
                           "no redirect_uri parameter in that URL — paste the full "
                           "authorize request URL",
                           f"params={sorted(q)}", parts.hostname or "", _now())
    key = "redirect_uri" if "redirect_uri" in q else next(iter(q))
    original = q[key]
    variants = {
        "foreign domain": "https://example.org/udjat-test",
        "open-redirect path": original.rstrip("/") + "/..%2fudjat-test",
        "subdomain trick": original.replace("://", "://udjat.", 1),
    }
    outcomes: list[str] = []
    accepted: list[str] = []
    for label, evil in variants.items():
        q2 = dict(q)
        q2[key] = evil
        probe = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path,
             urllib.parse.urlencode(q2), ""))
        try:
            code, hdrs, body = _http("GET", probe, follow_redirects=False)
        except (OSError, ValueError, TimeoutError) as exc:
            outcomes.append(f"{label}: request failed ({exc})")
            continue
        loc = hdrs.get("location", "")
        redirected_to_evil = "example.org" in loc or "udjat" in loc.lower()
        got_code = "code=" in loc or "code=" in body[:2000]
        if redirected_to_evil or got_code:
            accepted.append(label)
            outcomes.append(f"{label}: ACCEPTED ({code} loc={loc[:120]})")
        elif code in (400, 401, 403) or "invalid" in body[:2000].lower():
            outcomes.append(f"{label}: rejected ({code})")
        else:
            outcomes.append(f"{label}: unclear ({code})")
    evidence = "; ".join(outcomes)[:EVIDENCE_CAP]
    if accepted:
        return CheckResult("confirmed",
                           f"redirect accepted for: {', '.join(accepted)} — "
                           "allow-list is not strict",
                           evidence, parts.hostname or "", _now())
    if all("rejected" in o for o in outcomes):
        return CheckResult("not_found",
                           "all tampered variants rejected — allow-list looks strict",
                           evidence, parts.hostname or "", _now())
    return CheckResult("inconclusive", "mixed/unclear responses — review evidence",
                       evidence, parts.hostname or "", _now())


def check_session_fixation(finding: dict, inputs: dict, project: Project) -> CheckResult:
    url = (inputs.get("url") or "").strip()
    username = (inputs.get("username") or "").strip()
    password = inputs.get("password") or ""
    cookie_name = (inputs.get("cookie_name") or "").strip()
    if not url or not username or not password:
        return CheckResult("error",
                           "login URL + your OWN test-account credentials are required",
                           "", finding["hostname"], _now())
    try:
        parts = urllib.parse.urlsplit(url)
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    # 14.8: the pre-login GET doubles as the CSRF fetch — without the token
    # the login POST silently fails on modern apps and fixation can never be
    # assessed. Token travels in the payload, its NAME (never value) in evidence.
    try:
        jar, form = fetch_form_state(url, project)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    pre = dict(jar)
    if cookie_name:
        pre = {k: v for k, v in pre.items() if k.lower() == cookie_name.lower()}
    if not pre:
        return CheckResult("inconclusive",
                           "no session cookie set before login — nothing to fixate "
                           "via cookies here",
                           "", parts.hostname or "", _now())
    payload = urllib.parse.urlencode(
        {"username": username, "password": password,
         "user": username, "pass": password, **form}).encode()
    cookie_hdr = "; ".join(f"{k}={v}" for k, v in pre.items())
    try:
        _, post_hdrs, _ = _http("POST", url, body=payload,
                                headers={"Content-Type": "application/x-www-form-urlencoded",
                                         "Cookie": cookie_hdr},
                                follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"login POST failed: {exc} — rerun",
                           "", parts.hostname or "", _now())
    post = _parse_cookies(post_hdrs.get("set-cookie", ""))
    if cookie_name:
        post = {k: v for k, v in post.items() if k.lower() == cookie_name.lower()}
    same = [k for k in pre if k in post and pre[k] == post[k]]
    rotated = [k for k in pre if k in post and pre[k] != post[k]]
    evidence = (f"pre-login cookies={sorted(pre)}; "
                f"preserved={same or 'none'}; rotated={rotated or 'none'}; "
                f"csrf_fields={sorted(form) or 'none'}")
    if same:
        return CheckResult("confirmed",
                           f"session id {same} stayed valid across login — fixation "
                           "possible with an attacker-supplied id",
                           evidence, parts.hostname or "", _now())
    if rotated:
        return CheckResult("not_found",
                           "server rotated the session id at login — not fixable here",
                           evidence, parts.hostname or "", _now())
    return CheckResult("inconclusive",
                       "login did not re-issue cookies — could not verify auth "
                       "actually happened; check credentials/URL",
                       evidence, parts.hostname or "", _now())


def _parse_cookies(header_value: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for chunk in header_value.split(","):
        first = chunk.split(";", 1)[0]
        if "=" in first:
            k, _, v = first.partition("=")
            k, v = k.strip(), v.strip()
            if k and k.lower() not in ("expires", "max-age", "path", "domain"):
                out.setdefault(k, v)
    return out


# ---------------------------------------------------------------- 14.8 CSRF
# Modern apps reject bare form POSTs (403/419) without a CSRF token and the
# session cookie that set it — so OTP/spray/session checks used to stall at
# `inconclusive` without ever reaching a real verdict. One shared helper:
# GET the form page (scope-gated), collect cookies + CSRFish hidden inputs,
# hand both to the check. Evidence carries NAMES only, never token values.

CSRF_FIELD_RES = [
    re.compile(r"csrf", re.IGNORECASE),
    re.compile(r"authenticity[_-]?token", re.IGNORECASE),
    re.compile(r"__RequestVerificationToken", re.IGNORECASE),
    re.compile(r"_token$", re.IGNORECASE),
]
_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r'''(\w[\w-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`>]+))''')
_META_CSRF_RE = re.compile(
    r"""<meta\b[^>]*\bname\s*=\s*["']?(?:csrf-token|_token)["']?[^>]*\bcontent\s*=\s*"""
    r'''(?:"([^"]*)"|'([^']*)'|([^\s"'`>]+))''', re.IGNORECASE)


def _tag_attrs(tag: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in _ATTR_RE.finditer(tag):
        key = m.group(1).lower()
        attrs[key] = next(g for g in m.groups()[1:] if g is not None)
    return attrs


def fetch_form_state(url: str, project: Project,
                     timeout: int = 15) -> tuple[dict[str, str], dict[str, str]]:
    """GET a form page → (cookies, hidden_fields).

    Cookies come from the RAW multi-Set-Cookie headers (the collapsed _http
    dict would keep only one); hidden fields cover CSRFish input names plus
    <meta csrf-token>. Values capped at 500 chars. Network/parse trouble →
    ({}, {}) so the caller falls back to its legacy path; a SCOPE refusal
    (PermissionError) always propagates — refusals are never silent.
    """
    from app.scope import urlopen as _urlopen
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return {}, {}
    scope.check_or_raise(url, project.project_dir)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with _urlopen(req, timeout=timeout) as resp:
            try:
                raw_cookies = resp.headers.get_all("Set-Cookie", [])
            except AttributeError:
                raw_cookies = [resp.headers.get("Set-Cookie", "")]
            cookies: dict[str, str] = {}
            for header in raw_cookies:
                cookies.update(_parse_cookies(header or ""))
            body = resp.read(200_000).decode("utf-8", "replace")
    except (OSError, ValueError, TimeoutError):
        return {}, {}
    fields: dict[str, str] = {}
    for tag in _INPUT_TAG_RE.findall(body):
        attrs = _tag_attrs(tag)
        if attrs.get("type", "").lower() != "hidden":
            continue
        name = attrs.get("name", "")
        if name and any(rx.search(name) for rx in CSRF_FIELD_RES):
            fields[name] = attrs.get("value", "")[:500]
    for m in _META_CSRF_RE.finditer(body):
        token = next(g for g in m.groups() if g is not None)
        if token:
            fields.setdefault("meta-csrf-token", token[:500])
    return cookies, fields


def _cookie_header(jar: dict[str, str]) -> dict[str, str]:
    if not jar:
        return {}
    return {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}


def _merge_set_cookie(jar: dict[str, str], headers: dict[str, str]) -> dict[str, str]:
    """Fold a response's Set-Cookie into the jar (names kept, values capped)."""
    jar = dict(jar)
    for k, v in _parse_cookies(headers.get("set-cookie", "")).items():
        jar[k] = v[:500]
    return jar


def check_password_spray(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """Credential spray with Hard Rule 3 enforced in code, not just UI.

    - Usernames come ONLY from the operator's textarea (never discovered data).
    - One attempt per username per round, sequential (no threads).
    - Passwords capped, round delay floored, second confirmation mandatory
      (validated centrally before this runs).
    - Passwords never appear in evidence (only counts and status classes).
    """
    url = (inputs.get("url") or "").strip()
    usernames = [u.strip() for u in (inputs.get("usernames") or "").splitlines()
                 if u.strip()][:SPRAY_MAX_USERNAMES]
    passwords = [p for p in (inputs.get("passwords") or "").splitlines()
                 if p.strip()]
    passwords = passwords[:SPRAY_MAX_PASSWORDS] or list(SPRAY_DEFAULT_PASSWORDS)
    user_field = (inputs.get("user_field") or "username").strip() or "username"
    pass_field = (inputs.get("pass_field") or "password").strip() or "password"
    try:
        round_delay = max(float(inputs.get("round_delay") or 10),
                          SPRAY_MIN_ROUND_DELAY)
    except ValueError:
        return CheckResult("error", "round_delay must be a number", "",
                           finding["hostname"], _now())
    if not url:
        return CheckResult("error", "the login URL is required", "",
                           finding["hostname"], _now())
    if not usernames:
        return CheckResult("error",
                           "paste the candidate username list — the tool never "
                           "builds it from discovered data",
                           "", finding["hostname"], _now())
    try:
        parts = urllib.parse.urlsplit(url)
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())

    host = parts.hostname or ""
    # 14.8: same CSRF/cookie carriage as OTP — a bare spray against a
    # token-guarded form measures the WAF, not the password policy.
    try:
        jar, form = fetch_form_state(url, project)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    csrf_note = (f"csrf_fields={sorted(form) or 'none'} "
                 f"cookies={sorted(jar) or 'none'}")
    baseline: tuple[int, str] | None = None
    successes: list[str] = []
    lockouts = 0
    attempts = 0
    for password in passwords:
        for user in usernames:
            payload = urllib.parse.urlencode(
                {user_field: user, pass_field: password, **form}).encode()
            try:
                code, hdrs, body = _http(
                    "POST", url, body=payload,
                    headers={"Content-Type": "application/x-www-form-urlencoded",
                             **_cookie_header(jar)},
                    follow_redirects=False)
            except (OSError, ValueError, TimeoutError) as exc:
                return CheckResult("inconclusive",
                                   f"request failed mid-spray: {exc} — rerun",
                                   f"attempts so far={attempts} {csrf_note}", host, _now())
            jar = _merge_set_cookie(jar, hdrs)
            attempts += 1
            if code == 429:
                lockouts += 1
            marker = (code, "granted" if _looks_authenticated(code, hdrs, body)
                      else "denied")
            if baseline is None:
                baseline = marker
            elif marker[1] == "granted" and baseline[1] == "denied":
                successes.append(user)
            if code in (429, 403):
                break
        time.sleep(round_delay)
    evidence = (f"{attempts} attempts ({len(usernames)} users x {len(passwords)} "
                f"passwords, {round_delay:g}s between rounds); "
                f"lockout-class responses={lockouts}; {csrf_note}")
    if successes:
        return CheckResult("confirmed",
                           f"weak credentials accepted for: {', '.join(successes[:10])} "
                           f"— rotate immediately, then retest",
                           evidence, host, _now())
    if lockouts:
        return CheckResult("not_found",
                           "no weak password accepted; server throttled the spray "
                           "(lockout policy observed working)",
                           evidence, host, _now())
    return CheckResult("not_found",
                       "no weak password accepted across all rounds",
                       evidence, host, _now())


def _looks_authenticated(code: int, headers: dict, body: str) -> bool:
    """Heuristic, documented as such: granted looks different from denied."""
    if code == 302 and "location" in headers:
        loc = headers["location"].lower()
        if any(w in loc for w in ("dashboard", "home", "welcome", "app", "account")):
            return True
    if code == 200:
        low = body[:4000].lower()
        if "set-cookie" in headers and any(
                w in low for w in ("welcome", "dashboard", "logout", "sign out")):
            return True
    return False


# ---------------------------------------------------------------- 14.2 INPVAL
# These five drive louder tools than the original 8 (single probes) — each
# sends multiple requests with real payloads. Same caution as the spray
# playbook: hard request/timeout caps in CODE (not just tool_hint text),
# second confirmation mandatory (schema field on the playbook files), and
# detection-only invocations (confirm the weakness exists, never extract,
# never escalate). Missing binary / flag drift = error/inconclusive with
# an install/verify hint — never a crash, never a silent downgrade.

SQLMAP_TIMEOUT = 300
DALFOX_TIMEOUT = 180
COMMIX_TIMEOUT = 300
SMUGGLER_TIMEOUT = 180
SSTI_PROBES = ["{{7*7}}", "${7*7}", "#{7*7}", "*{7*7}"]
SSTI_TIMEOUT = 15
SSTI_MAX_REQUESTS = 1 + 4  # one benign baseline + the fixed probe set


def _checked_host(url: str, project: Project, finding_host: str) -> str:
    """Scope-gate a check URL. Returns the hostname or raises CheckResult-shaped errors."""
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must be absolute http(s)")
    scope.check_or_raise(url, project.project_dir)
    return parts.hostname


def _run_detection_tool(finding: dict, project: Project, url: str, cmd: list[str],
                        timeout: int, tool_name: str, install_hint: str,
                        decide, cmd_alt: list[str] | None = None,
                        alt_note: str = "") -> CheckResult:
    """Shared shell-out spine for the loud INPVAL checks.

    decide(output, host) -> CheckResult maps tool text to a verdict; its
    markers are documented per tool and must be re-verified against the
    installed version on Kali (`<tool> -h` / one known-vulnerable fixture).
    When the installed build rejects the primary command's flags (CLI
    drift) and cmd_alt is supplied, the command is retried once with the
    alternate flag/subcommand set (e.g. dalfox v3 `scan --cookies` vs v2
    `url --cookie`). Drift is judged from output fingerprints only —
    never from exit codes alone.
    """
    from app.collectors import _shell
    host = finding.get("hostname", "")
    try:
        target_host = _checked_host(url, project, host)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", host, _now())
    res = _shell.run(cmd, timeout=timeout)
    if res.missing_binary:
        return CheckResult("error", f"{tool_name} not installed: {install_hint}",
                           "", target_host, _now())
    if res.timed_out:
        return CheckResult("inconclusive",
                           f"{tool_name} hit the {timeout}s cap — rerun on Kali "
                           "against this same URL", f"capped at {timeout}s",
                           target_host, _now())
    out = (res.stdout or "") + (res.stderr or "")
    if _tool_flag_drift(res.returncode, out):
        if cmd_alt is not None:
            res2 = _shell.run(cmd_alt, timeout=timeout)
            if res2.missing_binary:
                return CheckResult("error", f"{tool_name} not installed: {install_hint}",
                                   "", target_host, _now())
            if res2.timed_out:
                return CheckResult("inconclusive",
                                   f"{tool_name} hit the {timeout}s cap — rerun on Kali "
                                   "against this same URL", f"capped at {timeout}s",
                                   target_host, _now())
            out2 = (res2.stdout or "") + (res2.stderr or "")
            if _tool_flag_drift(res2.returncode, out2):
                return CheckResult("inconclusive",
                                   f"{tool_name} rejected these flags (version drift?) — "
                                   f"verify with `{tool_name} -h` on Kali, then rerun",
                                   f"pass1: {out[-400:]} || pass2: {out2[-400:]}",
                                   target_host, _now())
            result = decide(out2, target_host, timeout)
            if alt_note:
                result = replace(result, evidence=f"{result.evidence} [{alt_note}]")
            return result
        return CheckResult("inconclusive",
                           f"{tool_name} rejected these flags (version drift?) — "
                           f"verify with `{tool_name} -h` on Kali, then rerun",
                           out[-500:], target_host, _now())
    return decide(out, target_host, timeout)


def _tool_flag_drift(returncode: int, output: str) -> bool:
    """CLI flag-rejection fingerprints across common parsers.

    clap (Rust): "unexpected argument" / "a similar argument exists";
    cobra (Go): "unknown flag" / "unknown command"; Go flag: "flag
    provided but not defined". Exit codes are deliberately NOT used:
    dalfox v3 exits 2 for input/runtime errors as well (session loss,
    skipped targets, request loss), which is not flag drift.
    """
    return ("unexpected argument" in output
            or "a similar argument exists" in output
            or "For more information, try" in output
            or "unknown flag" in output
            or "unknown command" in output
            or "unrecognized subcommand" in output
            or "flag provided but not defined" in output)


def _operator_cookie(inputs: dict, flag: str = "--cookie") -> tuple[list[str], str, str]:
    """Operator-supplied session cookie for the loud INPVAL tool checks.

    Returns (cookie_args, evidence_note, error). A pasted cookie wins over
    the auto-fetched anonymous jar (anonymous can never reach authenticated
    modules). Values ride the tool command only — evidence carries cookie
    NAMES, never values. CR/LF rejected (header-injection guard). `flag`
    is the tool's cookie option: --cookie for sqlmap/commix, --cookies for
    dalfox v3 (v2 renamed it).
    """
    raw = (inputs.get("cookie") or "").strip()
    if not raw:
        return [], "", ""
    if "\r" in raw or "\n" in raw:
        return [], "", "cookie must be a single line (no CR/LF)"
    if len(raw) > 2000:
        return [], "", "cookie is too long (max 2000 characters)"
    names: list[str] = []
    for part in raw.split(";"):
        name, sep, _value = part.partition("=")
        name = name.strip()
        if sep and name and len(name) <= 64:
            names.append(name)
    names_note = ",".join(sorted(set(names))) if names else "unnamed"
    return ([flag, raw], f"cookies=[operator:{names_note}]", "")


def check_sqlmap_injection(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """sqlmap detection-only (level 1, risk 1) against one operator URL+param.

    BEU (boolean/error/union) runs first — the tightest noise profile. A
    not_found from that pass is re-checked ONCE with sqlmap's full default
    technique suite (sqlmap's own CRITICAL advice) because apps that fatal
    on error-based payloads (HTTP 500, no DB error text) while reflecting
    the input can make the union finding get false-positive-checked away.
    Level/risk/threads/timeout caps and the cookie carriage are identical
    in both passes; a not_found stands only when BOTH passes are negative.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url:
        return CheckResult("error", "the target URL is required", "",
                           finding["hostname"], _now())
    if not param:
        return CheckResult("error", "the parameter to test is required — the tool "
                           "never picks one by itself", "", finding["hostname"], _now())
    # Session carriage: an operator-pasted cookie wins (authenticated
    # modules); otherwise reuse the shared cookie jar (same pattern as the
    # OTP/session/spray checks). Cookie names only in evidence, never
    # values. Empty jar = today's command, unchanged.
    cookie_args, cookie_note, cookie_err = _operator_cookie(inputs)
    if cookie_err:
        return CheckResult("error", cookie_err, "", finding["hostname"], _now())
    if not cookie_args:
        try:
            jar, _form = fetch_form_state(url, project)
        except PermissionError as exc:
            return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
        cookie_note = "cookies=none"
        if jar:
            cookie_args = ["--cookie", "; ".join(f"{k}={v}" for k, v in jar.items())]
            cookie_note = "cookies=[%s]" % ",".join(sorted(jar))
    cmd = ["sqlmap", "-u", url, "-p", param, "--batch",
           "--level=1", "--risk=1", "--technique=BEU", "--threads=1",
           *cookie_args]
    # 17.7 probe-family restriction: a pinned rdbms family narrows sqlmap's
    # technique set to the observed engine (less noise); unknown/weak/conflict
    # profiles keep the bounded generic probes. Never overrides scope/approval.
    from app import tech_confidence
    family = tech_confidence.probe_family("sqlmap-injection-probe",
                                          project.db_path, finding, url)
    cmd += family["args"]

    def _decide(technique_note: str):
        def decide(out: str, host: str, timeout: int) -> CheckResult:
            # Real sqlmap text names the parameter and the technique inline
            # ("Parameter 'id' is 'Generic UNION query ...' injectable"), so
            # match the negative verdicts FIRST (they also contain the word
            # "injectable"), then require parameter/payload context for positive.
            low = out.lower()
            evidence = (f"sqlmap {technique_note} L1/R1 on {param} "
                        f"({timeout}s cap); {cookie_note}; {family['note']}")
            if ("do not appear to be injectable" in low or "not injectable" in low
                    or "no parameter" in low and "injectable" in low):
                return CheckResult("not_found",
                                   f"sqlmap detection pass found '{param}' not injectable",
                                   evidence, host, _now())
            if "injectable" in low and ("parameter" in low or "payload" in low
                                        or "vector" in low):
                return CheckResult("confirmed",
                                   f"sqlmap reports parameter '{param}' injectable "
                                   "(detection only — no data extracted)",
                                   evidence, host, _now())
            return CheckResult("inconclusive",
                               "sqlmap output matched neither verdict marker — "
                               "read the full log before concluding",
                               (evidence + " :: " + out[-800:]), host, _now())
        return decide

    hint = "apt install sqlmap (detection flags: --batch --level=1 --risk=1 --technique=BEU)"
    first = _run_detection_tool(finding, project, url, cmd, SQLMAP_TIMEOUT,
                                "sqlmap", hint, _decide("BEU"))
    if first.verdict != "not_found":
        return first
    # Retry ladder (14.2, mirrors the ffuf flag-drift ladder): a BEU-only
    # miss is retried once without the technique filter. Only the filter
    # changes — caps and cookie carriage stay identical.
    cmd_full = [c for c in cmd if c != "--technique=BEU"]
    second = _run_detection_tool(finding, project, url, cmd_full, SQLMAP_TIMEOUT,
                                 "sqlmap", hint, _decide("full default suite"))
    if second.verdict == "confirmed":
        return replace(second, summary=(
            second.summary + " [BEU-only pass missed it — full default suite confirmed]"),
            evidence=(second.evidence + f" || first pass: {first.summary}"))
    if second.verdict == "not_found":
        return replace(second, evidence=(
            (second.evidence or "") + " [both passes negative: BEU, then full default suite]"))
    return second


def check_dalfox_xss(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """dalfox reflected/DOM XSS detection against one operator URL+param."""
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url:
        return CheckResult("error", "the target URL is required", "",
                           finding["hostname"], _now())
    if not param:
        return CheckResult("error", "the parameter to test is required", "",
                           finding["hostname"], _now())
    # Session carriage: operator-pasted cookie wins; otherwise the shared
    # jar (dalfox probes behind login otherwise test the anonymous page).
    # Names only in evidence. -p/--param selects the parameter to test.
    # v3 (Rust rewrite) canonical form is `dalfox scan` + --cookies; v2
    # needs the hidden `url` command + --cookie. Primary first, one retry
    # with the v2 shape on CLI-drift fingerprints only (live Kali,
    # 2026-10-16: the old bare exit-code heuristic misread a v3 runtime
    # rc=2 as flag drift and lost the primary log).
    cookie_args, cookie_note, cookie_err = _operator_cookie(inputs, flag="--cookies")
    if cookie_err:
        return CheckResult("error", cookie_err, "", finding["hostname"], _now())
    alt_cookie_args: list[str] = []
    if not cookie_args:
        try:
            jar, _form = fetch_form_state(url, project)
        except PermissionError as exc:
            return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
        cookie_note = "cookies=none"
        if jar:
            joined = "; ".join(f"{k}={v}" for k, v in jar.items())
            cookie_args = ["--cookies", joined]
            alt_cookie_args = ["--cookie", joined]
            cookie_note = "cookies=[%s]" % ",".join(sorted(jar))
    else:
        alt_cookie_args = ["--cookie", *cookie_args[1:]]
    cmd = ["dalfox", "scan", url, "-p", param, *cookie_args]
    cmd_alt = ["dalfox", "url", url, "-p", param, *alt_cookie_args]

    def decide(out: str, host: str, timeout: int) -> CheckResult:
        # dalfox marks verified findings with [V]; [G]/[P] are weaker
        # signals. v3 (live 3.2.2, 2026-10-16) ends clean negatives with
        # "XSS found 0 XSS" (v2 said "not vulnerable" / "no XSS").
        evidence = f"dalfox on {param} ({timeout}s cap); {cookie_note}"
        if "[V]" in out:
            return CheckResult("confirmed",
                               f"dalfox verified reflection/execution via '{param}' "
                               "(proof of reflection only — no exploit chain)",
                               evidence, host, _now())
        low = out.lower()
        if ("not vulnerable" in low or "no xss" in low or "0 poc" in low
                or "found 0 xss" in low):
            return CheckResult("not_found",
                               f"dalfox found no XSS via '{param}'", evidence, host, _now())
        return CheckResult("inconclusive",
                           "dalfox output matched neither verdict marker — "
                           "read the full log before concluding",
                           (evidence + " :: " + out[-800:]), host, _now())

    alt_note = ("v2 fallback used (url --cookie)" if alt_cookie_args
                else "v2 fallback used (url)")
    return _run_detection_tool(
        finding, project, url, cmd, DALFOX_TIMEOUT, "dalfox",
        "dalfox not found — v3: cargo install dalfox; "
        "v2: go install github.com/hahwul/dalfox/v2@latest",
        decide, cmd_alt=cmd_alt, alt_note=alt_note)


def check_ssti_probe(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """Polyglot SSTI detection with a FIXED 4-payload set (pure Python, no binary).

    At most SSTI_MAX_REQUESTS requests (1 benign baseline + 4 probes).
    confirmed = the server evaluated arithmetic (49) instead of echoing the
    literal probe. Stops at confirmation — never escalates toward RCE.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    method = (inputs.get("method") or "GET").strip().upper() or "GET"
    if not url:
        return CheckResult("error", "the target URL is required", "",
                           finding["hostname"], _now())
    if not param:
        return CheckResult("error", "the parameter to test is required", "",
                           finding["hostname"], _now())
    if method not in ("GET", "POST"):
        return CheckResult("error", "method must be GET or POST", "",
                           finding["hostname"], _now())
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())

    def send(payload: str) -> tuple[int, str]:
        if method == "POST":
            body = urllib.parse.urlencode({param: payload}).encode()
            code, _, resp_body = _http("POST", url, body=body,
                                       headers={"Content-Type":
                                                "application/x-www-form-urlencoded"},
                                       timeout=SSTI_TIMEOUT)
            return code, resp_body
        parts = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        query = [(k, v) for k, v in query if k != param] + [(param, payload)]
        target = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path,
             urllib.parse.urlencode(query), ""))
        code, _, resp_body = _http("GET", target, timeout=SSTI_TIMEOUT)
        return code, resp_body

    sent = 0
    try:
        _, baseline = send("UdjatProbe7")
        sent += 1
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"baseline request failed: {exc} — rerun",
                           "sent=0", host, _now())
    if "UdjatProbe7" not in baseline:
        return CheckResult("not_found",
                           "baseline marker not reflected — this input is not "
                           "rendered into the response at all",
                           "sent=1", host, _now())
    for i, probe in enumerate(SSTI_PROBES):
        try:
            _, body = send(probe)
            sent += 1
        except (OSError, ValueError, TimeoutError) as exc:
            return CheckResult("inconclusive",
                               f"probe {i + 1} failed: {exc} — rerun",
                               f"sent={sent}", host, _now())
        if "49" in body and probe not in body:
            return CheckResult("confirmed",
                               f"probe {i + 1} evaluated arithmetic (49) instead of "
                               "echoing literally — template evaluation confirmed, "
                               "stopping here (no RCE escalation)",
                               f"sent={sent}/{SSTI_MAX_REQUESTS}", host, _now())
    return CheckResult("not_found",
                       "all 4 polyglot probes echoed literally — no evaluation observed",
                       f"sent={sent}/{SSTI_MAX_REQUESTS}", host, _now())


def check_commix_injection(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """commix detection mode (timing/OOB confirmation only, never a shell)."""
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    post_data = (inputs.get("data") or "").strip()
    if not url:
        return CheckResult("error", "the target URL is required", "",
                           finding["hostname"], _now())
    if not param:
        return CheckResult("error", "the parameter to test is required", "",
                           finding["hostname"], _now())
    if len(post_data) > 4000:
        return CheckResult("error", "POST body is too long (max 4000 characters)",
                           "", finding["hostname"], _now())
    # Session carriage: operator-pasted cookie wins; otherwise the shared
    # jar — commix probes behind login otherwise test the anonymous
    # surface. Names only in evidence. Verify flag names with `commix -h`
    # on Kali; drift hits the existing flag-drift path (clear
    # inconclusive), never a crash. `data` turns the probe into a POST:
    # DVWA-style forms only execute on a POST submit, so a GET URL alone
    # never reaches the injectable code (live finding, 2026-10-16).
    # --technique=rt pins results-based + time-based only: the default
    # 'rbtf' also runs the file-based technique, which writes files to the
    # target and, when its output-URL check 404s (web root is not the app
    # root), silently aborts the whole run in batch mode (live: DVWA exec
    # skipped, 2026-10-17). --disable-coloring keeps stored evidence clean.
    cookie_args, cookie_note, cookie_err = _operator_cookie(inputs)
    if cookie_err:
        return CheckResult("error", cookie_err, "", finding["hostname"], _now())
    if not cookie_args:
        try:
            jar, _form = fetch_form_state(url, project)
        except PermissionError as exc:
            return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
        cookie_note = "cookies=none"
        if jar:
            cookie_args = ["--cookie", "; ".join(f"{k}={v}" for k, v in jar.items())]
            cookie_note = "cookies=[%s]" % ",".join(sorted(jar))
    cmd = ["commix", f"--url={url}", "-p", param, "--batch",
           "--level=1", "--skip-waf", "--technique=rt",
           "--disable-coloring", *cookie_args]
    if post_data:
        cmd.append(f"--data={post_data}")

    def decide(out: str, host: str, timeout: int) -> CheckResult:
        low = out.lower()
        method_note = "POST body supplied" if post_data else "GET (no body)"
        evidence = f"commix detection on {param} ({timeout}s cap, {method_note}); {cookie_note}"
        if "appears to be injectable" in low or "is vulnerable to" in low:
            return CheckResult("confirmed",
                               f"commix reports '{param}' injectable "
                               "(timing/OOB confirmation only — no shell, no chain)",
                               evidence, host, _now())
        if "do not appear to be injectable" in low or "not injectable" in low:
            return CheckResult("not_found",
                               f"commix found '{param}' not injectable",
                               evidence, host, _now())
        return CheckResult("inconclusive",
                           "commix output matched neither verdict marker — "
                           "read the full log before concluding",
                           (evidence + " :: " + out[-800:]), host, _now())

    return _run_detection_tool(
        finding, project, url, cmd, COMMIX_TIMEOUT, "commix",
        "pip install commix (detection flags verified with `commix -h` on Kali)",
        decide)


def check_smuggling_probe(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """smuggler.py CL.TE/TE.CL detection probes (high-FP class: confirm twice)."""
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the target URL is required", "",
                           finding["hostname"], _now())
    tool = _smuggler_entry()
    if tool is None:
        return CheckResult("error",
                           "smuggler.py not found — git clone "
                           "https://github.com/defparam/smuggler ~/tools/smuggler",
                           "", finding["hostname"], _now())
    cmd = [tool, "-u", url]

    def decide(out: str, host: str, timeout: int) -> CheckResult:
        low = out.lower()
        evidence = f"smuggler CL.TE/TE.CL probes ({timeout}s cap)"
        if "vulnerable" in low and "not vulnerable" not in low:
            return CheckResult("confirmed",
                               "smuggler reports a desync (confirm with a second "
                               "probe variant before treating as real — high FP risk)",
                               evidence, host, _now())
        if "not vulnerable" in low:
            return CheckResult("not_found", "smuggler probes show no desync",
                               evidence, host, _now())
        return CheckResult("inconclusive",
                           "smuggler output matched neither verdict marker — "
                           "read the full log before concluding",
                           (evidence + " :: " + out[-800:]), host, _now())

    return _run_detection_tool(
        finding, project, url, cmd, SMUGGLER_TIMEOUT, "smuggler",
        "git clone https://github.com/defparam/smuggler ~/tools/smuggler", decide)


def _smuggler_entry() -> str | None:
    """Locate smuggler.py without hardcoding one operator's home layout."""
    import shutil
    found = shutil.which("smuggler.py") or shutil.which("smuggler")
    if found:
        return found
    home = Path.home() if hasattr(Path, "home") else None
    candidates = []
    if home is not None:
        candidates.append(home / "tools" / "smuggler" / "smuggler.py")
    for cand in candidates:
        try:
            if cand.is_file():
                return str(cand)
        except OSError:
            continue
    return None


# ---------------------------------------------------------------- registry

from app.authz import execute as check_authorization_matrix

CHECK_FUNCS: dict[str, Callable[[dict, dict, Project], CheckResult]] = {
    "authorization-matrix": check_authorization_matrix,
    "http-methods-xst": check_http_methods_xst,
    "heartbleed-weak-ssl": check_heartbleed_weak_ssl,
    "shellshock-cgi-probe": check_shellshock_cgi,
    "jwt-alg-none-bypass": check_jwt_alg_none,
    "otp-rate-limit-check": check_otp_rate_limit,
    "timing-attack-user-enum": check_timing_user_enum,
    "oauth-redirect-uri-check": check_oauth_redirect,
    "session-fixation-check": check_session_fixation,
    "password-spray-check": check_password_spray,
    "sqlmap-injection-probe": check_sqlmap_injection,
    "dalfox-xss-probe": check_dalfox_xss,
    "ssti-probe": check_ssti_probe,
    "command-injection-probe": check_commix_injection,
    "http-smuggling-probe": check_smuggling_probe,
}

INPUT_SPECS: dict[str, list[InputField]] = {
    "authorization-matrix": [
        InputField("matrix", "Session metadata and known test objects (JSON)", "textarea", True, "",
            "A/B roles, tenants and user IDs; 3–20 objects with known canary/ownership fields, allowed sessions and a protected negative control. GET only."),
        InputField("cookie_a", "Session A cookie", "password", True),
        InputField("cookie_b", "Session B cookie", "password", True),
    ],
    "jwt-alg-none-bypass": [
        InputField("token", "JWT token", "textarea", True, "",
                   "A currently-valid token from your own test session — the tool "
                   "crafts an alg=none twin and compares server responses."),
        InputField("endpoint", "Protected endpoint path", "text", False, "/",
                   "Path to test, e.g. /api/v1/users (default /)."),
    ],
    "otp-rate-limit-check": [
        InputField("url", "OTP-verification URL", "url", True, "",
                   "Full URL of the OTP step on YOUR OWN test account."),
        InputField("field", "OTP field name", "text", False, "otp", ""),
        InputField("attempts", "Attempts (max 20)", "int", False, "5",
                   "Kept low by default (Hard Rule 4)."),
        InputField("delay", "Seconds between attempts (min 1)", "text", False, "2",
                   "Rate limit — raise it, never lower below 1s."),
        InputField("confirm", "Second confirmation: I am testing my OWN account "
                   "and accept sending wrong OTP guesses", "checkbox", True, ""),
    ],
    "timing-attack-user-enum": [
        InputField("url", "Login URL", "url", True, "", ""),
        InputField("invalid_user", "Known-INVALID username", "text", True, "",
                   "Baseline, e.g. no-such-user-zzz."),
        InputField("candidate", "Candidate username", "text", True, "", ""),
        InputField("user_field", "Username field", "text", False, "username", ""),
        InputField("pass_field", "Password field", "text", False, "password", ""),
        InputField("samples", "Samples per user (10–30)", "int", False, "10",
                   "Under 10 the result is not statistically meaningful."),
        InputField("delay", "Seconds between requests (min 0.5)", "text", False, "0.5", ""),
        InputField("confirm", "Second confirmation: I accept sending login attempts "
                   "with wrong passwords at this low rate", "checkbox", True, ""),
    ],
    "oauth-redirect-uri-check": [
        InputField("url", "Full authorize URL", "textarea", True, "",
                   "The authorize request incl. response_type + redirect_uri. Only "
                   "tampered variants pointing at reserved example.org are sent."),
    ],
    "session-fixation-check": [
        InputField("url", "Login URL", "url", True, "", ""),
        InputField("username", "Your OWN test username", "text", True, "", ""),
        InputField("password", "Your OWN test password", "password", True, "",
                   "Kept in memory only — never logged or stored."),
        InputField("cookie_name", "Session cookie (blank = auto)", "text", False, "", ""),
        InputField("confirm", "Second confirmation: these are MY OWN test credentials "
                   "on an in-scope target", "checkbox", True, ""),
    ],
    "password-spray-check": [
        InputField("url", "Login URL", "url", True, "",
                   "The auth endpoint inside YOUR OWN test scope."),
        InputField("usernames", "Candidate username list (one per line)", "textarea",
                   True, "",
                   "YOU supply this list per engagement — the tool never builds it "
                   "from discovered emails/usernames."),
        InputField("passwords", "Passwords to try (one per line, max 5)", "textarea",
                   False, "\n".join(SPRAY_DEFAULT_PASSWORDS),
                   "Small set only. One attempt per username per round."),
        InputField("user_field", "Username field", "text", False, "username", ""),
        InputField("pass_field", "Password field", "text", False, "password", ""),
        InputField("round_delay", "Seconds between rounds (min 5)", "text", False,
                   "10", "Independent rate limit for spraying — never below 5s."),
        InputField("confirm", "Second confirmation (separate step): I accept that "
                   "real lockouts/alerting may trigger on this engagement, and this "
                   "list is mine to test", "checkbox", True, ""),
    ],
    # 14.2: loud INPVAL tools — every one needs url (+param) AND its own
    # second confirmation, same caution class as the spray playbook. The AI
    # chat layer refuses to auto-run anything with needs_input (see
    # ai_control._check), so these can never fire from chat alone.
    "sqlmap-injection-probe": [
        InputField("url", "Target URL (with the parameter)", "url", True, "",
                   "Detection-only sqlmap pass (BEU, level 1, risk 1) — one URL only."),
        InputField("param", "Parameter to test", "text", True, "",
                   "The tool never picks a parameter by itself."),
        InputField("cookie", "Session cookie (optional — authenticated targets)",
                   "text", False, "",
                   "e.g. PHPSESSID=...; security=low. Sent to the tool as-is "
                   "so logged-in modules are the ones tested; leave blank to "
                   "auto-use the shared cookie jar. Values are never logged."),
        InputField("confirm", "Second confirmation: sqlmap sends multiple requests "
                   "with real payloads — I accept the noise on this in-scope target",
                   "checkbox", True, ""),
    ],
    "dalfox-xss-probe": [
        InputField("url", "Target URL (with the parameter)", "url", True, "",
                   "dalfox detection pass — one URL only."),
        InputField("param", "Parameter to test", "text", True, "", ""),
        InputField("cookie", "Session cookie (optional — authenticated targets)",
                   "text", False, "",
                   "e.g. PHPSESSID=...; security=low. Sent to the tool as-is "
                   "so logged-in modules are the ones tested; leave blank to "
                   "auto-use the shared cookie jar. Values are never logged."),
        InputField("confirm", "Second confirmation: dalfox sends multiple payload "
                   "requests — I accept the noise on this in-scope target",
                   "checkbox", True, ""),
    ],
    "ssti-probe": [
        InputField("url", "Target URL", "url", True, "",
                   "At most 5 requests: 1 benign baseline + 4 fixed polyglot probes."),
        InputField("param", "Parameter to test", "text", True, "", ""),
        InputField("method", "Method (GET or POST)", "text", False, "GET", ""),
        InputField("confirm", "Second confirmation: I accept sending template probes "
                   "to this in-scope target", "checkbox", True, ""),
    ],
    "command-injection-probe": [
        InputField("url", "Target URL", "url", True, "",
                   "commix detection mode — timing/OOB confirmation only, no shell."),
        InputField("param", "Parameter to test", "text", True, "", ""),
        InputField("data", "POST body (optional — required for POST-only forms)",
                   "text", False, "",
                   "e.g. ip=127.0.0.1&Submit=Submit. commix then injects into "
                   "'param' inside this body; DVWA exec only executes on a "
                   "POST submit, so a GET URL alone never reaches the code."),
        InputField("cookie", "Session cookie (optional — authenticated targets)",
                   "text", False, "",
                   "e.g. PHPSESSID=...; security=low. Sent to the tool as-is "
                   "so logged-in modules are the ones tested; leave blank to "
                   "auto-use the shared cookie jar. Values are never logged."),
        InputField("confirm", "Second confirmation: commix sends multiple requests "
                   "with payloads — I accept the noise on this in-scope target",
                   "checkbox", True, ""),
    ],
    "http-smuggling-probe": [
        InputField("url", "Target URL", "url", True, "",
                   "smuggler.py CL.TE/TE.CL probes. High false-positive risk — "
                   "confirm any hit with a second variant."),
        InputField("confirm", "Second confirmation: I accept sending desync probes "
                   "to this in-scope target", "checkbox", True, ""),
    ],
}


def needs_input(playbook_id: str) -> list[InputField]:
    return list(INPUT_SPECS.get(playbook_id, []))


def is_automated(playbook_id: str) -> bool:
    return playbook_id in CHECK_FUNCS


def _validate_inputs(playbook_id: str, inputs: dict) -> str | None:
    """Returns an error string, or None when inputs are acceptable."""
    for spec in needs_input(playbook_id):
        val = (inputs.get(spec.name) or "").strip()
        if spec.kind == "checkbox":
            if spec.required and val not in ("on", "true", "1", "yes"):
                return f"second confirmation '{spec.label}' is required"
            continue
        if spec.required and not val:
            return f"field '{spec.label}' is required"
    if needs_second_confirmation(playbook_id) and not inputs.get("confirm"):
        return "this check needs its explicit second confirmation"
    return None


# ---------------------------------------------------------------- runner

def run_check(
    project: Project,
    match_id: int,
    playbook_id: str,
    finding: dict,
    inputs: dict,
    approved_by: str,
) -> CheckResult:
    """Central runner: scope first, approve, execute, audit. Never raises."""
    target = str(finding.get("hostname", ""))
    secrets = [str(inputs.get(k) or "")
               for k in ("token", "password", "cookie", "cookie_a", "cookie_b") if inputs.get(k)]
    # Preserve pre-login cookies only as names in evidence (values redacted).
    try:
        scope.check_or_raise(str(inputs.get("url") or target), project.project_dir)
    except PermissionError as exc:
        log.warning("check refused (out of scope): %s", exc)
        result = CheckResult("error", f"scope refusal — active test blocked: {exc}",
                             "", target, _now())
        _audit(project, match_id, playbook_id, approved_by, result, secrets,
               executed=False)
        return result

    err = _validate_inputs(playbook_id, inputs)
    if err:
        result = CheckResult("error", err, "", target, _now())
        _audit(project, match_id, playbook_id, approved_by, result, secrets,
               executed=False)
        return result

    func = CHECK_FUNCS.get(playbook_id)
    if func is None:
        result = CheckResult(
            "error",
            "no automated check for this playbook yet — record a manual verdict",
            "", target, _now())
        _audit(project, match_id, playbook_id, approved_by, result, secrets,
               executed=False)
        return result

    # 17.6 adapter precondition: never spawn a tool whose contract is already
    # disabled by the scan-time help probe (identity/required-flag loss,
    # bounded probe failure). "Missing" stays with the check's own install
    # hint; probing happens at scan preflight, not per operator run.
    from app import adapters
    adapter_bins = adapters.CHECK_ADAPTERS.get(playbook_id, ())
    if adapter_bins:
        disabled = adapters.contract_disabled(adapter_bins)
        if disabled:
            result = CheckResult(
                "error",
                "adapter contract refusal — " + "; ".join(
                    f"{name} disabled by its help-probe contract" for name in disabled)
                + f"; verify `{adapter_bins[0]} --help` and rerun a scan preflight",
                "", target, _now())
            _audit(project, match_id, playbook_id, approved_by, result, secrets,
                   executed=False)
            return result

    db.set_match_approved(project.db_path, match_id, approved_by)
    execution_context = {}
    try:
        from app.runtime import run_context
        with run_context(project) as execution_context:
            result = func(finding, inputs, project)
    except (OSError, ValueError, TimeoutError, ssl.SSLError,
            KeyError, AttributeError, TypeError) as exc:
        # 14.2: a bare KeyError/AttributeError from a NEW check function must
        # land here as `error` + logged — never an unhandled crash. The tuple
        # stays explicit (no bare except) per the project conventions.
        log.exception("check %s failed on %s", playbook_id, target)
        result = CheckResult("error", f"check crashed safely: {exc}", "", target, _now())
    if not result.checked_at:
        result.checked_at = _now()
    if not result.target:
        result.target = target
    # 16.2 skill feedback: snapshot current tech for dedup + record the
    # execution (and confirmation + redacted experience marker when earned).
    from app import playbook_engine as _pe
    from app import services
    service_id = None
    observed = execution_context.get("observed_services",set())
    if len(observed) == 1:
        host, port, scheme = next(iter(observed))
        hid = db.upsert_unconfirmed_host(project.db_path,host,None)
        authority = f"[{host}]" if ":" in host else host
        service_id = services.ensure_service(project.db_path,hid,f"{scheme}://{authority}:{port}")
    _tech = ([r["software_name"] for r in services.tech_for_service(project.db_path,service_id)]
             if service_id is not None else ([] if observed else _pe.host_tech_names(project.db_path,target)))
    snapshot = (services.snapshot(project.db_path,service_id) if service_id is not None
                else _pe.tech_snapshot_for(project.db_path,target))
    db.set_match_tech_snapshot(project.db_path,match_id,snapshot,service_id)
    _pe.record_executed(project.db_path,playbook_id,str(finding.get("kind","")),_tech,
                        result.verdict,_redact(result.evidence,secrets),service_id=service_id)
    _audit(project, match_id, playbook_id, approved_by, result, secrets)
    return result


def _audit(project: Project, match_id: int, playbook_id: str,
           approved_by: str, result: CheckResult, secrets: list[str],
           executed: bool = True) -> None:
    """Write the audit trail. executed=False = blocked BEFORE anything ran
    (scope/input refusal): the match stays suggested and only a BLOCKED note
    is appended — a refusal must never masquerade as an executed test."""
    redacted_evidence = _redact(result.evidence, secrets)[:EVIDENCE_CAP]
    redacted = CheckResult(result.verdict, _redact(result.summary, secrets),
                           redacted_evidence, result.target, result.checked_at)
    try:
        if executed:
            db.set_match_executed(
                project.db_path, match_id,
                redacted.audit_line(playbook_id, approved_by))
        else:
            db.append_match_note(
                project.db_path, match_id,
                f"\n[BLOCKED {redacted.checked_at}] {redacted.summary}")
    except (OSError, ValueError) as exc:
        log.error("could not write audit row for match %d: %s", match_id, exc)


def record_manual_verdict(
    project: Project, match_id: int, playbook_id: str,
    verdict: Verdict, note: str, approved_by: str,
) -> None:
    """For checks with no automation (or assisted ones the operator ran by
    hand): still scope-checked, still audited, still attributed."""
    match = db.get_match(project.db_path, match_id)
    target = str(match["hostname"]) if match else ""
    try:
        scope.check_or_raise(target, project.project_dir)
    except PermissionError as exc:
        log.warning("manual verdict refused (out of scope): %s", exc)
        return
    if verdict not in ("confirmed", "not_found", "inconclusive"):
        raise ValueError(f"bad manual verdict {verdict!r}")
    db.set_match_approved(project.db_path, match_id, approved_by)
    result = CheckResult(verdict, f"manual verdict by {approved_by}: {note[:500]}",
                         "", target, _now())
    # 16.2: manual executions feed the same stats (verdict known, no secrets).
    from app import playbook_engine as _pe
    _tech = _pe.host_tech_names(project.db_path, target)
    try:
        db.set_match_tech_snapshot(project.db_path, match_id,
                                   _pe.tech_snapshot_for(project.db_path, target))
    except (OSError, ValueError) as exc:
        log.warning("tech snapshot failed for match %d: %s", match_id, exc)
    _pe.record_executed(project.db_path, playbook_id,
                        str((match or {}).get("kind", "")), _tech, verdict, "")
    _audit(project, match_id, playbook_id, approved_by, result, [])
