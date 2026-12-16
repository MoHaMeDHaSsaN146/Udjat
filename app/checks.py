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

import base64
import hashlib
import hmac
import json
import html
from html.parser import HTMLParser
import logging
import random
import re
import socket
import sqlite3
from app.budget_io import tcp_connection
import ssl
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Literal, Optional

from app import db, scope, sessions
from app.http_signals import otp_throttle_signal
from app.config import WSTG_CATEGORIES
from app.models import Project
from app.request_model import RequestModelError, RequestSpec

log = logging.getLogger(__name__)

Verdict = Literal["confirmed", "not_found", "inconclusive", "error"]

UA = "Mozilla/5.0 (Udjat check)"
EVIDENCE_CAP = 3000
EXCERPT_CAP = 800
ARTIFACT_CAP = 512 * 1024
ARTIFACT_DIR = "tool_logs"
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
    # A-8 structured evidence: the signal exchange (one request/response pair)
    # and the full-run log artifact, plumbed explicitly — never thread-local.
    request_line: str = ""
    response_excerpt: str = ""
    artifact_path: str = ""

    def audit_line(self, playbook_id: str, approved_by: str) -> str:
        return (
            f"[{self.checked_at}] target={self.target} playbook={playbook_id} "
            f"verdict={self.verdict} approved_by={approved_by} :: "
            f"{self.summary} || {self.evidence[:1500]}"
        )


@dataclass
class HTTPExchange:
    """One captured request/response pair (A-8 explicit plumbing).

    Check functions pass a list to ``_http(capture=...)`` and attach the
    exchange carrying the signal to their CheckResult. No thread-local state:
    the runner uses asyncio.to_thread, so per-call lists are the only safe
    carrier.
    """

    request_line: str
    response_excerpt: str


# ---------------------------------------------------------------- helpers

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact(text: str, secrets: list[str]) -> str:
    """A-14: mask every operand secret in the encodings evidence can carry.

    Literal + the common transforms an operator/tool echo might apply:
    percent (path-safe and query-safe), HTML entity, \\uXXXX, base64 and
    base64url. Transform failures are skipped (never raises).
    """
    from app import encoder

    out = text
    for s in secrets:
        if not (s and len(s) >= 4):
            continue
        variants = [s, urllib.parse.quote(s, safe=""),
                    urllib.parse.quote_plus(s, safe="")]
        for transform in (encoder.html_encode, encoder.unicode_encode,
                          encoder.base64_encode, encoder.base64url_encode):
            try:
                encoded = transform(s)
            except (ValueError, TypeError, IndexError):
                continue
            if encoded:
                variants.append(encoded)
        for variant in dict.fromkeys(variants):
            out = out.replace(variant, "***")
    return out


def _input_secrets(inputs: dict) -> list[str]:
    """Scrub operand credentials, cookie components and protected canaries."""
    values = [str(inputs[k]) for k in ('token','password','cookie','cookie_a','cookie_b','old_cookie','new_cookie','protected_marker') if inputs.get(k)]
    for key in ('cookie','cookie_a','cookie_b','old_cookie','new_cookie'):
        for component in str(inputs.get(key) or '').split(';'):
            if '=' in component:
                value = component.partition('=')[2].strip()
                if value:
                    values.append(value)
    raw_headers = inputs.get('headers')
    if raw_headers:
        values.append(str(raw_headers))
        try:
            parsed = json.loads(raw_headers) if isinstance(raw_headers, str) else raw_headers
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            values.extend(str(value) for value in parsed.values())
    return list(dict.fromkeys(values))


def _cap_with_note(text: str, note: str = "") -> str:
    """EVIDENCE_CAP prose cap that preserves a trailing artifact pointer."""
    if not note:
        return text[:EVIDENCE_CAP]
    room = EVIDENCE_CAP - len(note)
    return (text[:room] + note) if room > 0 else note


def _response_excerpt(status: int, headers: dict[str, str], body: str) -> str:
    """Bounded, credential-masked HTTP response summary for CheckResult."""
    head = "\n".join(f"{k}: {v}" for k, v in list(headers.items())[:15])
    return sessions.redact_text(f"HTTP {status}\n{head}\n\n{body}")[:EXCERPT_CAP]


def _persist_tool_artifact(project: Project, tool_name: str, text: str,
                           secrets: list[str] | None = None) -> str:
    """Persist the FULL output of one tool run; project-relative POSIX path.

    A-7 gate: marker-contract and reproduction work need the whole log, not
    tails. Every chunk is redacted BEFORE the disk write — operand secrets via
    ``_redact`` AND credential-pattern masking via ``sessions.redact_text``
    (tool output echoes request headers, including cookies the tool fetched
    from the shared jar, which are not part of ``secrets``). Capped at
    ``ARTIFACT_CAP`` with an explicit truncation marker. Empty output -> ""
    (no file, no pointer).
    """
    text = text or ""
    if not text.strip():
        return ""
    redacted = sessions.redact_text(_redact(text, secrets or []))
    if len(redacted) > ARTIFACT_CAP:
        redacted = (redacted[:ARTIFACT_CAP]
                    + f"\n[... truncated at {ARTIFACT_CAP} chars ...]")
    safe_tool = re.sub(r"[^A-Za-z0-9._-]+", "-", tool_name)[:40] or "tool"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    path = (project.project_dir / ARTIFACT_DIR
            / f"{safe_tool}-{stamp}-{uuid.uuid4().hex[:8]}.log")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(redacted, encoding="utf-8")
    return path.relative_to(project.project_dir).as_posix()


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
    capture: list[HTTPExchange] | None = None,
    reason: str = "",
) -> tuple[int, dict[str, str], str]:
    """One raw HTTP request. Returns (status, lowercased headers, body head).

    A non-safe method passes through ``app.mutation`` first.  The default policy
    refuses it, so an ordinary scan cannot change state on a live target; a
    verification that genuinely needs one POST must be run with that gate
    opened for the named host (and the reason shows up in the audit log).

    Raises OSError / ValueError / TimeoutError on network failure.
    HTTP error statuses (401, 404, ...) do NOT raise — they are evidence.
    Pass follow_redirects=False wherever the redirect itself is evidence
    (login POSTs, authorize URLs, session cookies).
    ``capture`` (A-8): an explicit per-call list the caller owns — the
    completed exchange is appended as a request_line/response_excerpt pair
    (credential-masked). No global or thread-local state.
    """
    from app import mutation
    if not mutation.permit(method, url, body, reason):
        raise PermissionError(
            f"mutation refused by the gate: {method.upper()} {url} "
            f"(policy {mutation.policy()!r})")
    # Keep the caller's header-name spelling. Request(headers=...) goes through
    # add_header(), which capitalises the first letter; legacy apps sometimes
    # compare a custom header name case-sensitively (PracticeB checks `PracticeB`).
    request_headers = {str(k): str(v) for k, v in (headers or {}).items()}
    if not any(k.lower() == "user-agent" for k in request_headers):
        request_headers["User-Agent"] = UA
    req = urllib.request.Request(url, data=body, method=method.upper())
    req.headers = request_headers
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
    def _record(status: int, resp_headers: dict[str, str], raw: str) -> None:
        if capture is not None:
            capture.append(HTTPExchange(
                request_line=f"{method.upper()} {url}",
                response_excerpt=_response_excerpt(status, resp_headers, raw)))

    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(200_000).decode("utf-8", "replace")
            lowered = {k.lower(): v for k, v in resp.headers.items()}
            _record(resp.status, lowered, raw)
            return resp.status, lowered, raw
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(200_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            raw = ""
        finally:
            exc.close()
        lowered = {k.lower(): v for k, v in (exc.headers or {}).items()}
        _record(exc.code, lowered, raw)
        return exc.code, lowered, raw


def _base_url(host: str) -> str | None:
    """Prefer the project's declared origin, then https, then http.

    A target on a non-default port must not be probed on 443 first: the
    declared origin is project state and wins over the scheme guess
    (measured 2026-11-03: every PracticeC check reached :443 while the app
    listened on :3000).
    """
    candidates: list[str] = []
    try:
        from app.runtime import current
        from app import origins
        ctx = current.get()
        if ctx:
            preferred = origins.origin_for(ctx["project"], host)
            if preferred:
                candidates.append(preferred)
    except (KeyError, ValueError):
        pass
    for scheme in ("https", "http"):
        candidate = f"{scheme}://{host}"
        if candidate not in candidates:
            candidates.append(candidate)
    for base in candidates:
        try:
            code, _, _ = _http("GET", base + "/")
            if code < 500:
                return base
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
    raw = (inputs.get("url") or "").strip()
    if raw:
        try:
            host = _checked_host(raw, project, host)
        except (PermissionError, ValueError) as exc:
            return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                               finding["hostname"], _now())
        parts = urllib.parse.urlsplit(raw)
        base = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else None
    else:
        base = _base_url(host)
    if base is None:
        return CheckResult("inconclusive", f"{host} unreachable over http/https",
                           "", host, _now())
    exchanges: list[HTTPExchange] = []
    opt_code, opt_hdrs, _ = _http("OPTIONS", base + "/", capture=exchanges)
    allow = (opt_hdrs.get("allow", "") + " " + opt_hdrs.get("public", "")).upper()
    methods = sorted({m for m in re.findall(r"[A-Z]+", allow)
                      if m in ("GET", "POST", "PUT", "DELETE", "TRACE", "OPTIONS",
                               "HEAD", "PATCH", "CONNECT")})
    tr_code, _, tr_body = _http("TRACE", base + "/", capture=exchanges)
    trace_echo = "TRACE" in tr_body.upper() or "TRACE" in json.dumps(dict(opt_hdrs)).upper()
    risky = [m for m in methods if m in ("TRACE", "PUT", "DELETE")]
    evidence = (f"OPTIONS -> {opt_code} allow=[{', '.join(methods) or 'none listed'}]; "
                f"TRACE -> {tr_code} echo={trace_echo}")

    def tie(result: CheckResult) -> CheckResult:
        # A-8: the TRACE exchange is the headline signal — carry it structured.
        if not exchanges:
            return result
        return replace(result, request_line=exchanges[-1].request_line,
                       response_excerpt=exchanges[-1].response_excerpt)

    if "TRACE" in methods or (tr_code == 200 and trace_echo):
        return tie(CheckResult("confirmed",
                               "TRACE appears enabled (XST-relevant) — see evidence",
                               evidence, host, _now()))
    if risky:
        return tie(CheckResult("confirmed",
                               f"unexpectedly open methods: {', '.join(risky)}",
                               evidence, host, _now()))
    if opt_code >= 400:
        return tie(CheckResult("inconclusive",
                               f"OPTIONS refused ({opt_code}) — cannot enumerate methods",
                               evidence, host, _now()))
    return tie(CheckResult("not_found",
                           "OPTIONS answers, no TRACE/PUT/DELETE advertised",
                           evidence, host, _now()))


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
    exchanges: list[HTTPExchange] = []
    base_code, _, base_body = _http("GET", url, capture=exchanges)
    # Harmless marker: even if the ancient bash bug executed it, `echo MARKER`
    # prints a static string — no command, no output channel, nothing weaponized.
    evil_ua = f"() {{ :;}}; echo {marker}"
    code, _, body = _http("GET", url, headers={"User-Agent": evil_ua},
                          capture=exchanges)
    in_baseline = marker in base_body
    in_probed = marker in body
    evidence = (f"GET {path} baseline={base_code} marker_in_baseline={in_baseline}; "
                f"crafted-UA -> {code} marker_in_response={in_probed}")

    def tie(result: CheckResult) -> CheckResult:
        # A-8: the crafted-UA probe exchange is the signal — carry it structured.
        if not exchanges:
            return result
        return replace(result, request_line=exchanges[-1].request_line,
                       response_excerpt=exchanges[-1].response_excerpt)

    if in_probed and not in_baseline:
        return tie(CheckResult("inconclusive",
                               "server reflected the crafted-header marker (consistent "
                               "with unsanitized env parsing, CVE-2014-6271 family) — "
                               "verify on an isolated copy, do not escalate",
                               evidence, host, _now()))
    if in_probed and in_baseline:
        return tie(CheckResult("inconclusive",
                               "marker appears in both baseline and probe (page echoes "
                               "input) — cannot distinguish from reflection",
                               evidence, host, _now()))
    return tie(CheckResult("not_found",
                           "crafted User-Agent produced no marker reflection",
                           evidence, host, _now()))


def _b64url_json(segment: str) -> dict | None:
    # Single implementation lives in app.encoder (shared with the UI toolbox);
    # this stays a thin wrapper so check behavior never drifts from it.
    from app import encoder
    return encoder.b64url_json(segment)


def _b64url(obj: dict) -> str:
    from app import encoder
    return encoder.b64url_object(obj)


def check_jwt_alg_none(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """A-6: anonymous and invalid-signature controls before unsigned twins.

    The token may travel in the Authorization header (default) or in a query
    parameter (the shape PracticeD and several legacy APIs use). Both are
    GET-only; no body/POST variant is offered because a state-changing auth
    request would need a separate gate. AUTHN-critical: never live-run this
    without the operator's per-check approval.
    """
    token = (inputs.get('token') or '').strip()
    endpoint = (inputs.get('endpoint') or '/').strip() or '/'
    location = (inputs.get('location') or 'header').strip().lower()
    param = (inputs.get('param') or 'token').strip()
    host = finding['hostname']
    if location not in ('header', 'query'):
        return CheckResult('error','location must be header or query','',host,_now())
    if (not param or len(param) > 80
            or any(ch in param for ch in ('\r', '\n', '&', '=', ' '))):
        return CheckResult('error','a bounded query parameter name is required','',host,_now())
    if not token or len(token) > 8192 or token.count('.') != 2 or '\r' in token or '\n' in token:
        return CheckResult('error','a bounded JWT (header.payload.signature) is required','',host,_now())
    header_b64,payload_b64,signature = token.split('.')
    header = _b64url_json(header_b64)
    if not isinstance(header,dict) or not signature or str(header.get('alg','')).lower() == 'none':
        return CheckResult('error','provide a signed original JWT with a decodable JSON header','',host,_now())
    base = _base_url(host)
    if base is None:
        return CheckResult('inconclusive',f'{host} unreachable','',host,_now())
    url = base + (endpoint if endpoint.startswith('/') else '/' + endpoint)
    exchanges: list[HTTPExchange] = []
    observations=[f'location={location}' + (f' param={param}' if location == 'query' else '')]

    def with_param(value: str) -> str:
        parts = urllib.parse.urlsplit(url)
        query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query,
                                                           keep_blank_values=True)
                 if k != param]
        query.append((param, value))
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                        urllib.parse.urlencode(query), ""))

    def request(label,bearer=None):
        kwargs={'follow_redirects':False,'capture':exchanges}
        target=url
        if bearer:
            if location == 'header':
                kwargs['headers']={'Authorization':f'Bearer {bearer}'}
            else:
                target=with_param(bearer)
        code,_,body=_http('GET',target,**kwargs)
        body=body or ''
        observations.append(f'{label}={code} ({len(body)}b)')
        return code,body

    def result(verdict,summary,sample=None):
        sample=sample or (exchanges[-1] if exchanges else None)
        return CheckResult(verdict,summary,'; '.join(observations),host,_now(),
                           request_line=sample.request_line if sample else '',
                           response_excerpt=sample.response_excerpt if sample else '')

    anon_code,anon_body=request('anonymous')
    if anon_code not in (401,403):
        return result('inconclusive','endpoint does not reject anonymous access; authentication bypass cannot be established')
    orig_code,orig_body=request('original',token)
    if not 200 <= orig_code < 300 or not orig_body or orig_body == anon_body:
        return result('inconclusive',f'original token has no distinct successful baseline ({orig_code}); supply a valid token and private response')
    # Keep the signed header/payload, corrupt only the signature; a middleware
    # that responds identically to any Bearer token cannot prove alg=none bypass.
    invalid=f'{header_b64}.{payload_b64}.udjat-invalid-{random.randrange(10**11,10**12)}'
    invalid_code,invalid_body=request('invalid-signature',invalid)
    if invalid_code not in (401,403) or invalid_body == orig_body:
        return result('inconclusive','invalid-signature control is not distinctly denied; a generic Bearer response cannot prove signature bypass')
    unsigned=f"{_b64url({**header,'alg':'none'})}.{payload_b64}"
    confirmed=[]
    statuses=[]
    for label,bearer in (('alg=none-three-segment',unsigned+'.'),('alg=none-two-segment',unsigned)):
        code,body=request(label,bearer)
        statuses.append(code)
        if 200 <= code < 300 and code == orig_code and body == orig_body:
            confirmed.append((label,exchanges[-1] if exchanges else None))
        if code == 429 or code >= 500:
            break
    if confirmed:
        label,sample=confirmed[0]
        return result('confirmed',f'{label} reproduced the distinct authenticated response while anonymous and invalid-signature controls were denied; verify account identity before reporting',sample)
    if len(statuses)==2 and all(code in (401,403) for code in statuses):
        return result('not_found','both unsigned JWT variants were rejected while the signed baseline worked; this is limited to these variants')
    return result('inconclusive','unsigned variants did not reproduce the authenticated baseline; redirects, rate limits and other responses do not establish signature enforcement')


JWT_WEAK_SECRETS = (
    "secret", "password", "admin", "changeme", "jwt", "token",
    "qwerty", "123456", "PracticeD", "victory", "business",
    "qwertyqwerty1234", "deletingTom", "doesnotreallymatter",
)
JWT_WEAK_HASHES = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


def _jwt_b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def _jwt_b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _jwt_hmac(header_b64: str, payload_b64: str, key: bytes, digest) -> str:
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    return _jwt_b64url_encode(hmac.new(key, signing_input, digest).digest())


def check_jwt_weak_secret(finding: dict, inputs: dict,
                          project: Project) -> CheckResult:
    """Confirm a weak HMAC JWT key only when the endpoint accepts a forged claim.

    The candidate list is deliberately small and offline: no endpoint request
    is made while trying keys.  A key match alone is reported as inconclusive;
    confirmation requires the original token to reach a private successful
    response, anonymous and invalid-signature controls to be denied, and a
    token with a changed claim signed by the recovered key to reproduce that
    response.  GET only, one forged request, no token or key in evidence.
    """
    url = (inputs.get("url") or "").strip()
    token = (inputs.get("token") or "").strip()
    claim = (inputs.get("claim") or "admin").strip()
    value = (inputs.get("value") or "true").strip()
    host = finding.get("hostname") or ""
    if not url or not token:
        return CheckResult("error", "the endpoint URL and a signed JWT are required",
                           "", host, _now())
    if len(token) > 8192 or token.count(".") != 2 or "\r" in token or "\n" in token:
        return CheckResult("error", "a bounded JWT (header.payload.signature) is required",
                           "", host, _now())
    if not claim or len(claim) > 80 or any(ch in claim for ch in ("\r", "\n")):
        return CheckResult("error", "a bounded claim name is required", "", host, _now())
    try:
        header_b64, payload_b64, signature = token.split(".")
        header = _b64url_json(header_b64)
        payload = _b64url_json(payload_b64)
        parts = urllib.parse.urlsplit(url)
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
    except (ValueError, TypeError) as exc:
        return CheckResult("error", f"bad URL or JWT: {exc}", "", host, _now())
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return CheckResult("error", "the JWT header and payload must both decode to JSON objects",
                           "", host, _now())
    alg = str(header.get("alg") or "").upper()
    digest = JWT_WEAK_HASHES.get(alg)
    if digest is None:
        return CheckResult("error", "only HS256/HS384/HS512 tokens can be tested offline",
                           "", host, _now())
    if claim not in payload:
        return CheckResult("error", f"claim {claim!r} is not present in the token",
                           "", host, _now())
    if not signature:
        return CheckResult("error", "the original token has no signature", "", host, _now())
    recovered_key: bytes | None = None
    for candidate in JWT_WEAK_SECRETS:
        variants = [candidate.encode("utf-8")]
        try:
            variants.append(_jwt_b64url_decode(candidate))
        except (ValueError, TypeError):
            pass
        for key in variants:
            if hmac.compare_digest(_jwt_hmac(header_b64, payload_b64, key, digest), signature):
                recovered_key = key
                break
        if recovered_key:
            break
    if recovered_key is None:
        return CheckResult("not_found",
                           "the signature did not match any bounded weak-key candidate",
                           f"alg={alg}; candidates={len(JWT_WEAK_SECRETS)}; key_found=no",
                           host, _now())

    forged_payload = dict(payload)
    forged_payload[claim] = value
    forged_b64 = _b64url(forged_payload)
    forged = (f"{header_b64}.{forged_b64}."
              f"{_jwt_hmac(header_b64, forged_b64, recovered_key, digest)}")
    exchanges: list[HTTPExchange] = []

    def request(label: str, bearer: str | None = None) -> tuple[int, str]:
        headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
        code, _hdrs, body = _http("GET", url, headers=headers,
                                   follow_redirects=False, capture=exchanges)
        return code, body or ""

    try:
        anon_code, anon_body = request("anonymous")
        original_code, original_body = request("original", token)
        invalid = f"{header_b64}.{payload_b64}.udjat-invalid-{random.randrange(10**11, 10**12)}"
        invalid_code, invalid_body = request("invalid-signature", invalid)
        forged_code, forged_body = request("forged-claim", forged)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun",
                           f"alg={alg}; key_found=yes", host, _now())
    evidence = (f"alg={alg}; key_found=yes; claim={claim}; anonymous={anon_code}; "
                f"original={original_code}; invalid={invalid_code}; "
                f"forged={forged_code}; original_reproduced="
                f"{forged_code == original_code and forged_body == original_body}")
    sample = exchanges[-1] if exchanges else None
    if (anon_code in (401, 403) and original_code == 200 and original_body
            and invalid_code in (401, 403)
            and forged_code == original_code and forged_body == original_body):
        return CheckResult(
            "confirmed",
            "a common HMAC key signed the original token, and a token with a "
            f"changed {claim!r} claim reproduced the private authenticated "
            "response while anonymous and invalid-signature controls were denied",
            evidence, host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=sample.response_excerpt if sample else "")
    if (original_code in (401, 403) or anon_code not in (401, 403)
            or invalid_code not in (401, 403)):
        return CheckResult(
            "inconclusive",
            "the endpoint lacks a clean authenticated/denied control set; a "
            "recovered key cannot be tied to an accepted forged claim",
            evidence, host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=sample.response_excerpt if sample else "")
    return CheckResult(
        "inconclusive",
        "a weak HMAC key matched the signature offline, but the forged claim "
        "was not accepted by this endpoint; rotate the key anyway",
        evidence, host, _now(),
        request_line=sample.request_line if sample else "",
        response_excerpt=sample.response_excerpt if sample else "")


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
    # A-4 (14.8 pattern): a modern login form demands session cookies + a CSRF
    # token — without them EVERY sample dies at the same guard page and the
    # timing comparison is meaningless. Fetch the state once, carry it in
    # every attempt; token names (never values) go to evidence.
    try:
        jar, form = fetch_form_state(url, project)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    csrf_note = (f"csrf_fields={sorted(form) or 'none'} "
                 f"cookies={sorted(jar) or 'none'}")
    wrong = "UdjatWrong!123"
    times: dict[str, list[float]] = {"invalid": [], "candidate": []}
    codes: list[int] = []
    for i in range(max(samples, 1)):
        for label, user in (("invalid", invalid_user), ("candidate", candidate)):
            payload = urllib.parse.urlencode(
                {user_field: user, pass_field: wrong, **form}).encode()
            try:
                t0 = time.monotonic()
                code, resp_hdrs, _body = _http(
                    "POST", url, body=payload,
                    headers={"Content-Type": "application/x-www-form-urlencoded",
                             **_cookie_header(jar)})
                jar = _merge_set_cookie(jar, resp_hdrs)
                times[label].append((time.monotonic() - t0) * 1000)
            except (OSError, ValueError, TimeoutError) as exc:
                return CheckResult("inconclusive", f"request failed: {exc} — rerun",
                                   "", parts.hostname or "", _now())
            codes.append(code)
            time.sleep(delay)
    med_inv = statistics.median(times["invalid"])
    med_cand = statistics.median(times["candidate"])
    spread = max(times["invalid"] + times["candidate"]) - min(times["invalid"] + times["candidate"])
    diff = med_cand - med_inv
    surface = sorted(set(codes))
    evidence = (f"samples={samples} median_invalid={med_inv:.0f}ms "
                f"median_candidate={med_cand:.0f}ms diff={diff:+.0f}ms "
                f"spread={spread:.0f}ms codes={surface} {csrf_note}")
    # A-4: the failed-login-surface gate runs BEFORE the ladder so one gate
    # protects BOTH branches. Both users are wrong-password attempts, so a
    # healthy flow answers every sample with the SAME credential-failure
    # surface (200 page or 3xx back to /login). Guard/denial codes (403 CSRF
    # walls, 419, 429, 5xx), validation rejections (4xx) or mixed codes mean
    # the comparison measures the guard, not the credential lookup —
    # confirmed and not_found would both be poison.
    guard = [c for c in surface if c in (401, 403, 419, 429) or c >= 500]
    if guard:
        return CheckResult("inconclusive",
                           f"guard/denial surface observed (codes={surface}) — CSRF "
                           "walls, WAF or auth guards poisoned the timing "
                           "comparison; fix the login flow (cookies/CSRF) and rerun",
                           evidence, parts.hostname or "", _now())
    if len(surface) != 1 or not (200 <= surface[0] < 400):
        return CheckResult("inconclusive",
                           f"responses do not present one stable credential-failure "
                           f"surface (codes={surface}) — a validation/denial response "
                           "means the credential lookup never ran; inspect manually "
                           "before concluding anything from timing",
                           evidence, parts.hostname or "", _now())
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
    evil_host = "example.org"
    origin_host = (parts.hostname or "").lower()

    def _location_facts(loc: str) -> tuple[str, bool, bool]:
        """(hostname, marker path?, real code= param?) for a Location header.

        A-5: hostname comparison + parse_qsl instead of substring matching —
        the old `"udjat" in loc` self-hit on any target whose name contains
        'udjat', and `"code=" in loc` matched authcode=/verifycode= lookalikes.
        """
        loc = (loc or "").strip()
        if not loc:
            return "", False, False
        if loc.startswith("/"):
            loc = f"{parts.scheme}://{parts.netloc}{loc}"
        try:
            u = urllib.parse.urlsplit(loc)
        except ValueError:
            return loc.lower(), False, False
        host = (u.hostname or "").lower()
        marker = "udjat-test" in u.path.lower()
        has_code = "code" in {k for k, _ in urllib.parse.parse_qsl(u.query)}
        return host, marker, has_code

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
        loc_host, loc_marker, got_code = _location_facts(loc)
        reasons = []
        if loc_host == evil_host or loc_host.endswith("." + evil_host):
            reasons.append("foreign-host")
        elif loc_host and loc_host != origin_host:
            reasons.append("off-origin-host")
        if loc_marker:
            reasons.append("marker-path")
        if got_code:
            reasons.append("code-param")
        if reasons:
            accepted.append(label)
            outcomes.append(f"{label}: ACCEPTED ({code}; {','.join(reasons)}; "
                            f"loc={loc[:120]})")
        elif code in (400, 401, 403) or "invalid" in body[:2000].lower():
            outcomes.append(f"{label}: rejected ({code})")
        else:
            note = (" [body mentions a code-like token — evidence only, not a "
                    "verdict signal]" if "code=" in body[:2000].lower() else "")
            outcomes.append(f"{label}: unclear ({code}){note}")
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
        post_status, post_hdrs, _ = _http("POST", url, body=payload,
                                headers={"Content-Type": "application/x-www-form-urlencoded",
                                         "Cookie": cookie_hdr},
                                follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"login POST failed: {exc} — rerun",
                           "", parts.hostname or "", _now())
    if not 200 <= post_status < 400:
        return CheckResult("inconclusive", "login was refused; cookie changes do not prove authentication", "", parts.hostname or "", _now())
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
        # MiMo 2.1: one extra bounded request tests URL-parameter fixation.
        # The pre-login id rides the query string of the same login POST; the
        # server "adopts" it when the post-login Set-Cookie carries that exact
        # seeded value. Cookie values never enter evidence (the name only).
        seeded_name, seeded_value = next(iter(pre.items()))
        if cookie_name:
            seeded_name, seeded_value = next((k,v) for k,v in pre.items() if k.lower()==cookie_name.lower())
        query_url = _with_param(url, seeded_name, seeded_value)
        try:
            q_status, q_hdrs, _ = _http(
                "POST", query_url, body=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded",
                         "Cookie": cookie_hdr},
                follow_redirects=False)
        except (OSError, ValueError, TimeoutError) as exc:
            return CheckResult(
                "inconclusive",
                f"cookie was rotated, but the URL-parameter fixation probe "
                f"failed ({exc}) — rerun to cover that vector",
                evidence + f"; url_param_name={seeded_name}; url_param_probe=failed",
                parts.hostname or "", _now())
        if not 200 <= q_status < 400:
            return CheckResult("inconclusive", "URL-seeded login was refused; no fixation verdict", evidence, parts.hostname or "", _now())
        q_post = _parse_cookies(q_hdrs.get("set-cookie", ""))
        if cookie_name:
            q_post = {k: v for k, v in q_post.items()
                      if k.lower() == cookie_name.lower()}
        adopted = any(v == seeded_value for v in q_post.values())
        evidence += (f"; url_param_name={seeded_name}; "
                     f"url_param_adopted={adopted}")
        if adopted:
            return CheckResult(
                "confirmed",
                f"login adopted the pre-seeded URL session id via "
                f"'{seeded_name}' — URL-parameter fixation possible",
                evidence, parts.hostname or "", _now())
        return CheckResult("not_found",
                           "server rotated the session id at login and ignored "
                           "the URL-seeded id — not fixable here",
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
            prior = dict(jar)
            jar = _merge_set_cookie(jar, hdrs)
            attempts += 1
            if code == 429:
                lockouts += 1
            marker = (code, "granted" if _looks_authenticated(
                code, hdrs, body, login_path=parts.path, prior_cookies=prior)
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


#: Path/query tokens that mark a redirect as a FAILED login. This is an
#: exclusion list, so a miss only costs a detection; treating a failure page as
#: "granted" would confirm a credential that does not work.
AUTH_FAILURE_TOKENS = ("error", "fail", "denied", "invalid", "incorrect",
                       "lock", "retry", "banned", "blocked", "expired",
                       "logout", "signin", "sign-in", "login")
#: JSON keys whose presence (with a non-empty string value) means a session
#: token was issued. Protocol vocabulary, not prose — see AUTH_FAILURE_TOKENS.
AUTH_TOKEN_KEYS = ("token", "session", "jwt", "auth")
#: Cookies that are never session evidence: frameworks and analytics set these
#: on any page, including a rejected login.
AUTH_NON_SESSION_COOKIES = ("csrf", "xsrf", "_ga", "_gid", "_gcl",
                            "consent", "locale", "lang", "theme")


def _has_password_input(body: str) -> bool:
    """True when the page still serves a password field (login form present)."""
    for tag in _INPUT_TAG_RE.findall(body or ""):
        if _tag_attrs(tag).get("type", "").lower() == "password":
            return True
    return False


def _looks_authenticated(code: int, headers: dict, body: str, *,
                         login_path: str = "",
                         prior_cookies: dict | None = None) -> bool:
    """Structural, language-neutral: "granted" = a session was established.

    C-4: the previous version required English prose (`dashboard`, `welcome`,
    `logout`, `sign in`), so a non-English application or a JSON API was read
    as a rejected login whatever it actually returned — the same class of
    defect as the login-identity field. Each signal below is a shape, not a
    word:

    1. a redirect whose target is a different path from the login endpoint and
       carries no failure token (login and error pages are excluded);
    2. a 2xx JSON body carrying a non-empty token/session field whose value is
       not itself a failure sentence;
    3. a 2xx that issues a NEW session cookie and no longer serves a password
       field — the form is gone and something was issued;
    4. the legacy English markers, but only alongside a Set-Cookie.

    No signal is accepted from body text alone: a false "granted" would confirm
    a credential that does not work, so every rule needs a structural fact.
    """
    location = headers.get("location", "") or ""
    prior = prior_cookies or {}
    set_cookie = _parse_cookies(headers.get("set-cookie", ""))
    new_cookies = {name for name in set_cookie
                   if name not in prior
                   and not any(tok in name.lower()
                               for tok in AUTH_NON_SESSION_COOKIES)}
    login = (login_path or "").rstrip("/")
    loc_low = location.lower()
    loc_path = urllib.parse.urlsplit(location).path.rstrip("/") if location else ""

    if 300 <= code < 400 and location:
        target = loc_path or "/"
        # With no known login path a redirect alone proves nothing: require a
        # new session cookie as well.
        away = (target != login) if login else bool(new_cookies)
        if away and not any(tok in loc_low for tok in AUTH_FAILURE_TOKENS):
            return True

    if 200 <= code < 300 and body:
        try:
            doc = json.loads(body[:20000])
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            for key, value in doc.items():
                if not isinstance(value, str) or not value.strip():
                    continue
                key_low = str(key).lower()
                if (any(tok in key_low for tok in AUTH_TOKEN_KEYS)
                        and not any(tok in value.lower()
                                    for tok in AUTH_FAILURE_TOKENS)):
                    return True

    if 200 <= code < 300 and new_cookies and not _has_password_input(body):
        return True

    low = (body or "")[:4000].lower()
    if 200 <= code < 300 and set_cookie and any(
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
#: Two-phase sqlmap: a quiet `--smart` pass at the default level/risk is the
#: first thing every suggested parameter sees. Without it, each parameter that
#: is simply not injectable burned the full deep cap (measured 2026-11-10: 138
#: pending suggestions x 300s = ~11.5h of nothing). The deep flags are paid for
#: only when the quiet pass says the parameter `might be injectable` (sqlmap's
#: own early signal) or hit its cap, where absence was never proven.
SQLMAP_SMART_TIMEOUT = 75
DALFOX_TIMEOUT = 180
# Per-parameter payload cap for dalfox. `--deep-scan` tests every payload even
# after a finding, and the built-in default cap is 3000 per set — measured
# 2026-11-08 in live acceptance: a reflecting loopback fixture consumed the
# gateway's 400 exchanges and hit the 180s cap before any verdict was emitted.
# An explicit cap keeps the command bounded by the shared budget while still
# covering the 36 custom payloads plus the context-aware base set.
DALFOX_MAX_PAYLOADS = 80
COMMIX_TIMEOUT = 300
SMUGGLER_TIMEOUT = 180
SSTI_PROBES = (
    # (payload, expected arithmetic result, engine hint).  The marker is per
    # payload: `{{7*'7'}}` is the Jinja2 string-repetition tell (Twig coerces
    # to 49), and the inline pair proves that `{{ }}` is evaluated rather than
    # reflected.  `{7*7}` (Smarty) and `<%= %>` (ERB) are different parsers,
    # not encodings of the same one.
    ("{{7*7}}", "49", "Jinja2/Twig/Pebble"),
    ("${7*7}", "49", "FreeMarker/Spring EL"),
    ("#{7*7}", "49", "FreeMarker (legacy)/Pug"),
    ("*{7*7}", "49", "Spring EL"),
    ("[[${7*7}]]", "49", "Thymeleaf (inlining)"),
    ("<%= 7*7 %>", "49", "ERB"),
    ("{7*7}", "49", "Smarty"),
    ("{{7*'7'}}", "7777777", "Jinja2 (string repetition)"),
    ("{{4*4}}[[5*5]]", "16[[25]]", "Jinja2 (inline pair)"),
    ("${{7*7}}", "49", "Spring EL (nested)"),
)
SSTI_TIMEOUT = 15
SSTI_MAX_REQUESTS = 1 + len(SSTI_PROBES)  # one benign baseline + the probe set
#: The arithmetic result a successful probe produces. It is also an ordinary
#: number, so it is only ever compared against the baseline's count — never
#: tested for presence on its own.
SSTI_EVAL_MARKER = "49"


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
                        alt_note: str = "",
                        secrets: list[str] | None = None,
                        tty: bool = False) -> CheckResult:
    """Shared shell-out spine for the loud INPVAL checks.

    A-7: every run's FULL stdout+stderr is persisted (redacted before the
    write) as a project tool_logs artifact; the deciding pass's path lands in
    CheckResult.artifact_path and in the evidence tail, so "read the full
    log" always has a concrete destination. decide(output, host) ->
    CheckResult maps tool text to a verdict; its markers are documented per
    tool and must be re-verified against the installed version on Kali
    (`<tool> -h` / one known-vulnerable fixture). When the installed build
    rejects the primary command's flags (CLI drift) and cmd_alt is supplied,
    the command is retried once with the alternate flag/subcommand set (e.g.
    dalfox v3 `scan --cookies` vs v2 `url --cookie`). Drift is judged from
    output fingerprints only — never from exit codes alone.
    """
    from app.collectors import _shell
    host = finding.get("hostname", "")
    try:
        target_host = _checked_host(url, project, host)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", host, _now())

    def stamp(result: CheckResult, artifact: str, note: str = "") -> CheckResult:
        """Attach the artifact pointer + enforce the prose cap."""
        note = note or (f" || full tool log: {artifact}" if artifact else "")
        return replace(result, artifact_path=artifact,
                       evidence=_cap_with_note(result.evidence, note))

    run_kwargs = {"timeout": timeout}
    if tty:
        run_kwargs["tty"] = True
    res = _shell.run(cmd, **run_kwargs)
    if res.missing_binary:
        return CheckResult("error", f"{tool_name} not installed: {install_hint}",
                           "", target_host, _now())
    blocked = _shell_blocked(res)
    if blocked:
        return CheckResult("error",
                           f"{tool_name} did not run — {blocked}",
                           "", target_host, _now())
    out = (res.stdout or "") + (res.stderr or "")
    artifact = _persist_tool_artifact(project, tool_name, out, secrets)
    if res.timed_out:
        # A cap is not a verdict — but a verdict the tool already printed is
        # evidence, and the loud tools keep working after they have proven one.
        # Only a POSITIVE verdict is accepted from a truncated run: an
        # interrupted run can never prove absence, so that stays inconclusive.
        capped = decide(out, target_host, timeout)
        if capped.verdict == "confirmed":
            return stamp(replace(capped, evidence=(
                f"{capped.evidence} [verdict printed before the {timeout}s cap; "
                "the run was stopped, nothing further was sent]")), artifact)
        return stamp(CheckResult("inconclusive",
                                 f"{tool_name} hit the {timeout}s cap — rerun on Kali "
                                 "against this same URL", f"capped at {timeout}s",
                                 target_host, _now()), artifact)
    if _tool_flag_drift(res.returncode, out):
        if cmd_alt is not None:
            res2 = _shell.run(cmd_alt, **run_kwargs)
            if res2.missing_binary:
                return CheckResult("error", f"{tool_name} not installed: {install_hint}",
                                   "", target_host, _now())
            blocked2 = _shell_blocked(res2)
            if blocked2:
                return CheckResult("error",
                                   f"{tool_name} did not run — {blocked2}",
                                   "", target_host, _now())
            out2 = (res2.stdout or "") + (res2.stderr or "")
            artifact2 = _persist_tool_artifact(project, tool_name, out2, secrets)
            if res2.timed_out:
                capped2 = decide(out2, target_host, timeout)
                if capped2.verdict == "confirmed":
                    return stamp(replace(capped2, evidence=(
                        f"{capped2.evidence} [verdict printed before the {timeout}s "
                        "cap; the run was stopped, nothing further was sent]")), artifact2)
                return stamp(CheckResult("inconclusive",
                                         f"{tool_name} hit the {timeout}s cap — rerun on Kali "
                                         "against this same URL", f"capped at {timeout}s",
                                         target_host, _now()), artifact2)
            if _tool_flag_drift(res2.returncode, out2):
                logs = ", ".join(p for p in (artifact, artifact2) if p)
                return stamp(CheckResult("inconclusive",
                                         f"{tool_name} rejected these flags (version drift?) — "
                                         f"verify with `{tool_name} -h` on Kali, then rerun",
                                         f"pass1: {out[-400:]} || pass2: {out2[-400:]}",
                                         target_host, _now()),
                             artifact2 or artifact,
                             f" || full logs: {logs}" if logs else "")
            result = decide(out2, target_host, timeout)
            if alt_note:
                result = replace(result, evidence=f"{result.evidence} [{alt_note}]")
            return stamp(result, artifact2)
        return stamp(CheckResult("inconclusive",
                                 f"{tool_name} rejected these flags (version drift?) — "
                                 f"verify with `{tool_name} -h` on Kali, then rerun",
                                 out[-500:], target_host, _now()), artifact)
    return stamp(decide(out, target_host, timeout), artifact)


def _shell_blocked(res) -> str | None:
    """Crisp message when the gate refused before the tool ever ran (A-42).

    Returncode 126 from _shell.run means ADAPTER CONTRACT or BUDGET BLOCKED:
    nothing reached the target. Falling through to decide() would map that to
    "inconclusive — read the full log", which misleads the operator; the
    blocked state must surface as a crisp error verdict.
    """
    if res.returncode != 126:
        return None
    detail = (res.stderr or "").strip()
    for marker in ("BUDGET BLOCKED:", "ADAPTER CONTRACT:"):
        if detail.startswith(marker):
            return detail
    return None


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


# ---------------------------------------------------------------- A-19
# In-house SQLi/XSS probes: with the budget gate in force the external
# binaries can be blocked entirely, so these bounded marker probes are the
# only working detection path in that situation. Same shape as the SSTI
# probe: benign baseline, fixed probe set, boolean/reflection only, stop at
# confirmation, never escalate.

SQLI_IN_HOUSE_BASE = "udjat1"
SQLI_ERROR_SIGNATURES = (
    "you have an error in your sql", "sql syntax", "mysql_", "warning: mysqli",
    "pg_query", "postgresql", "ora-0", "ora-1", "oracle error", "sqlite",
    "unclosed quotation mark", "odbc sql", "jdbc", "sqlexception",
    "quoted string not properly terminated", "syntax error at or near",
)
# How a value can be quoted into the query. One probe per shape, and the
# shape that fires names the context sqlmap needs: `--prefix`/`--suffix`.
# A single `'` probe only ever finds the simplest context, so an endpoint like
# PracticeC's `/rest/products/search?q` — which closes as `'))` — looked
# uninjectable while a hand test proved otherwise (measured 2026-11-03).
SQLI_CONTEXT_PATTERNS = (
    ("'", "'", "-- -", "single quote"),
    ("')", "')", "-- -", "quote then paren"),
    ("'))", "'))", "-- -", "quote then two parens"),
    ('"', '"', "-- -", "double quote"),
)
SQLI_IN_HOUSE_BUDGET = 26  # baseline + 4 contexts + corpus + controls
# The corpus lives in wordlists/sqli/sqli.txt so an operator can drop SecLists
# in its place without touching code. The probe used to hardcode a single quote
# and ignore the file entirely: 28 curated shapes (error, union, time-based,
# auth-bypass) sat unused while the tool declared "not injectable".
SQLI_WORDLIST_LIMIT = 14
SQLI_TIME_DELAY = 3.5      # seconds a SLEEP-shaped payload must add


def _sqli_payloads(limit: int = SQLI_WORDLIST_LIMIT) -> list[str]:
    """A balanced sample of the curated corpus, one per technique class.

    Taking the file top-to-bottom spends the whole budget on the error/union
    head and never reaches the time-based shapes at the bottom — measured: the
    first 14 lines contained zero SLEEP payloads. Every class present in the
    file gets a share, so "we tried the corpus" means every technique, not the
    first page of it.
    """
    from app.config import WORDLISTS_DIR
    path = WORDLISTS_DIR / "sqli" / "sqli.txt"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    seen: list[str] = []
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#") and line not in seen:
            seen.append(line)
    if len(seen) <= limit:
        return seen
    time_shaped = [p for p in seen if _is_time_shaped(p)]
    union = [p for p in seen if "union" in p.lower() and p not in time_shaped]
    rest = [p for p in seen if p not in time_shaped and p not in union]
    share = max(1, limit // 3)
    picked = rest[:limit - 2 * share] + union[:share] + time_shaped[:share]
    # Preserve the file's own order so a run is reproducible.
    return [p for p in seen if p in picked][:limit]


def _is_time_shaped(payload: str) -> bool:
    low = payload.lower()
    return any(token in low for token in
               ("sleep(", "waitfor delay", "pg_sleep(", "benchmark("))
# Values a page rotates on its own. Masked before two bodies are compared, so
# CSRF/nonce/timestamp churn is never read as a boolean differential. Masking
# only removes machine-shaped runs; ordinary words and result counts survive.
SQLI_DYNAMIC_PATTERNS = (
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "[uuid]"),
    (re.compile(r"\b(?:19|20)\d{2}-\d{1,2}-\d{1,2}[T ]\d{1,2}:\d{2}"
                r"(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "[timestamp]"),
    (re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+\d{1,2}\s+"
                r"[A-Z][a-z]{2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}"
                r"(?:\s+[A-Z]{2,4})?"), "[timestamp]"),
    (re.compile(r"\b1[6-9]\d{8}(?:\d{3})?\b"), "[epoch]"),
    (re.compile(r"\b(?:csrf|xsrf|nonce|token|authenticity|request[_-]?id|"
                r"session[_-]?id|sessid)[\w-]*\s*[:=]\s*[\"']?"
                r"[A-Za-z0-9+/=_-]{6,}[\"']?", re.I), "[token]"),
    # Only mixed-case, digit-bearing runs become [opaque]: a long run of the
    # same letter (a padded placeholder) must keep its length, or a real
    # boolean differential can be masked into equality.
    (re.compile(r"\b(?=[A-Za-z0-9+/_-]{24,}={0,2}\b)"
                r"(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*\d)"
                r"[A-Za-z0-9+/_-]{24,}={0,2}\b"), "[opaque]"),
    (re.compile(r"\b[0-9a-fA-F]{16,}\b"), "[hex]"),
)


def _normalise_dynamic(text: str) -> tuple[str, int]:
    """Mask page-rotated values; returns (text, number of masks applied)."""
    hits = 0
    for pattern, marker in SQLI_DYNAMIC_PATTERNS:
        text, count = pattern.subn(marker, text)
        hits += count
    return text, hits


def _word_delta(a: str, b: str) -> int:
    """Words that changed between two normalised bodies (churn measurement)."""
    import difflib
    matcher = difflib.SequenceMatcher(None, a.split(), b.split(), autojunk=False)
    return sum(max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2
               in matcher.get_opcodes() if tag != "equal")


def _in_house_cookie_header(inputs: dict, cookie_args: list[str],
                            jar: dict) -> str:
    """Cookie header for the in-house probes (values only ride the wire)."""
    raw = (inputs.get("cookie") or "").strip()
    if raw:
        return raw
    if cookie_args and len(cookie_args) > 1:
        return cookie_args[1]
    if jar:
        return "; ".join(f"{k}={v}" for k, v in jar.items())
    return ""


def _probe_get(url: str, param: str, payload: str, cookie_header: str,
               exchanges: list) -> tuple[int, str]:
    headers = {"Cookie": cookie_header} if cookie_header else None
    code, _, body = _http("GET", _with_param(url, param, payload),
                          headers=headers, follow_redirects=False,
                          capture=exchanges)
    return code, body


def _sqli_in_house_probe(finding: dict, project: Project, url: str, param: str,
                         cookie_header: str, cookie_note: str,
                         reason: str, data: str = "",
                         content_type: str = "",
                         headers: str = "") -> CheckResult:
    """Bounded SQLi controls: preserve the benign value, repeat positives (<=6).

    Payloads ride the query string, an urlencoded body, or a JSON body when
    one is supplied.  The shared RequestSpec keeps the carrier and headers
    intact, so a JSON login endpoint is not silently tested as a GET.
    Bodies are flattened to visible text and passed through the dynamic-value
    masker, so CSRF/nonce/timestamp churn cannot look like a boolean
    differential. A stable 4xx on both controls is a rejection (the parameter
    validated the payload away), not a finding.
    """
    exchanges: list[HTTPExchange] = []
    prefix = f"in-house probe (sqlmap unavailable: {reason})"
    try:
        spec = RequestSpec.from_inputs({
            "url": url, "param": param, "data": data,
            "method": "POST" if (data or "").strip() else "GET",
            "content_type": content_type, "headers": headers,
        })
    except RequestModelError as exc:
        return CheckResult("inconclusive", f"{prefix}: {exc}; no requests sent",
                           "", finding["hostname"], _now())
    method = spec.method
    original = spec.value
    if not original:
        where = "request body" if spec.param_in == "body" else "query string"
        # The tool's own refusal stays in the sentence: dropping it made a
        # gateway block look like "the suggestion had no benign value", and the
        # operator had no way to tell a transport problem from an input one
        # (measured 2026-11-10 on the sqli_1.php?title= suggestion).
        return CheckResult(
            "inconclusive",
            f"{prefix}: needs an existing benign parameter value in the "
            f"{where}; no requests sent", "", finding["hostname"], _now())
    from app.detection_probes import unavailable

    def send(payload: str) -> tuple[int, str]:
        target, body, extra_headers = spec.with_value(payload)
        cookie_values = [v for k, v in extra_headers if k.lower() == "cookie"]
        request_headers = {k: v for k, v in extra_headers
                           if k.lower() != "cookie"}
        if cookie_header:
            request_headers["Cookie"] = cookie_header
        elif cookie_values:
            request_headers["Cookie"] = "; ".join(cookie_values)
        code, _, response_body = _http(
            method, target, headers=request_headers or None, body=body,
            follow_redirects=False, capture=exchanges)
        return code, response_body

    observed: list[str] = []
    meta = {"masks": 0}

    def probe(label: str, payload: str) -> tuple[int, str]:
        code, body = send(payload)
        observed.append(f"{label}={code}/{len(body)}B")
        return code, body

    def semantic(body: str, payload: str) -> tuple[str, int]:
        # Ignore script/hidden-input churn, a query echo and rotated values —
        # not result rows: the point is to compare a page with itself.
        class Text(HTMLParser):
            def __init__(self):
                super().__init__(); self.parts = []; self.skip = 0
            def handle_starttag(self, tag, attrs):
                if tag in ("script", "style"): self.skip += 1
                if tag in ("br", "p", "pre", "div"): self.parts.append("\n")
            def handle_endtag(self, tag):
                if tag in ("script", "style"): self.skip = max(0, self.skip-1)
                if tag in ("p", "pre", "div"): self.parts.append("\n")
            def handle_data(self, data):
                if not self.skip: self.parts.append(data)
        parser = Text(); parser.feed(body)
        text = "".join(parser.parts)
        if len(payload) > 3:
            text = text.replace(payload, "[INPUT]")
        text = re.sub(r"(?im)^\s*(?:id|input|query|search)\s*:.*$", "", text)
        flat = " ".join(text.split())
        return _normalise_dynamic(flat)

    def result(verdict: str, summary: str, sent: int) -> CheckResult:
        tail = exchanges[-1] if exchanges else None
        trail = "; ".join(observed) if observed else "no exchange"
        return replace(CheckResult(
            verdict, f"{prefix}: {summary}",
            f"sent={sent}/{SQLI_IN_HOUSE_BUDGET}; {method}; "
            f"masked-values={meta['masks']}; {trail}; {cookie_note}",
            finding["hostname"], _now()),
            request_line=tail.request_line if tail else "",
            response_excerpt=tail.response_excerpt if tail else "")
    try:
        _t0 = time.monotonic()
        base_code, base_body = probe("base", original)
        elapsed_base = time.monotonic() - _t0
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive",
                           f"{prefix}; baseline request failed: {exc} — rerun",
                           "sent=0", finding["hostname"], _now())
    if unavailable(base_code, {}, base_body) or not 200 <= base_code < 300:
        return result("inconclusive",
                      "SQLi baseline unavailable; refresh session / inspect "
                      "access gate", 1)
    base_low = base_body.lower()
    base_sigs = {s for s in SQLI_ERROR_SIGNATURES if s in base_low}
    base_text, base_masks = semantic(base_body, original)
    meta["masks"] = base_masks

    # Try every quoting shape before concluding. The one that fires is the
    # context the injection sits in, and it is exactly what sqlmap needs as
    # --prefix/--suffix; probing only `'` reported "not injectable" on a
    # target whose value closes as `'))`.
    sent = 1
    for suffix, sq_prefix, sq_suffix, label in SQLI_CONTEXT_PATTERNS:
        try:
            _, quoted_body = probe(f"ctx{label}", original + suffix)
        except (OSError, ValueError, TimeoutError):
            continue          # one shape failing must not end the sweep
        sent += 1
        new_sigs = [s for s in SQLI_ERROR_SIGNATURES
                    if s in quoted_body.lower() and s not in base_sigs]
        if new_sigs:
            return result("confirmed",
                          f"a {label} closed the string and produced a new SQL "
                          f"error signature ({new_sigs[0]!r}) — context "
                          f"prefix={sq_prefix!r} suffix={sq_suffix!r}; "
                          "error-based injectable, detection only (no data "
                          "extraction, no escalation)", sent)
    # Phase 2 — the curated corpus. Each shape is sent against the benign
    # value; a NEW error signature or an added delay is first-hand evidence.
    # Time-based shapes are measured against the baseline's own elapsed time,
    # so a slow target cannot look injectable by being slow.
    base_elapsed = max(0.0, elapsed_base)
    for payload in _sqli_payloads():
        try:
            started = time.monotonic()
            code, body = probe(f"wl{sent}", original + payload)
            took = time.monotonic() - started
        except (OSError, ValueError, TimeoutError):
            continue
        sent += 1
        new_sigs = [s for s in SQLI_ERROR_SIGNATURES
                    if s in body.lower() and s not in base_sigs]
        if new_sigs:
            return result("confirmed",
                          f"payload {payload!r} produced a new SQL error "
                          f"signature ({new_sigs[0]!r}) — error-based "
                          "injectable, detection only (no data extraction)",
                          sent)
        if (_is_time_shaped(payload) and code == base_code
                and took - base_elapsed >= SQLI_TIME_DELAY):
            return result("confirmed",
                          f"payload {payload!r} added {took - base_elapsed:.1f}s "
                          f"over the {base_elapsed:.1f}s baseline — time-based "
                          "injectable, detection only (no data extraction)",
                          sent)

    t_payload, f_payload = original + "' AND '1'='1", original + "' AND '1'='2"
    try:
        t_code, t_body = probe("true", t_payload)
        f_code, f_body = probe("false", f_payload)
    except (OSError, ValueError, TimeoutError) as exc:
        return result("inconclusive", f"boolean pair failed: {exc} — rerun", 3)
    t_text, _ = semantic(t_body, t_payload)
    f_text, _ = semantic(f_body, f_payload)
    same_tf = t_text == f_text
    if same_tf and t_code == f_code == base_code:
        return result("not_found",
                      "no SQL error signature and no boolean differential "
                      "across the 4 bounded probes; other SQLi techniques "
                      "untested", 4)
    if (same_tf and t_code == f_code and 400 <= t_code < 500
            and t_code not in (401, 403, 429) and 200 <= base_code < 300):
        return result(
            "not_found",
            f"the endpoint answers both boolean controls identically with "
            f"HTTP {t_code} while the benign value returned {base_code}: the "
            "parameter validates or rejects payload syntax before the query, "
            "so quote-based injection is not reachable in these 4 requests "
            "(encoded variants and other techniques untested)", 4)
    if (not same_tf and t_text == base_text and t_code == base_code
            and f_code in (200, 404)):
        t2_code, t2_body = probe("true#2", t_payload)
        f2_code, f2_body = probe("false#2", f_payload)
        t2_text, _ = semantic(t2_body, t_payload)
        f2_text, _ = semantic(f2_body, f_payload)
        if (t2_code == t_code and f2_code == f_code
                and t2_text == t_text and f2_text == f_text):
            return result("confirmed",
                          "repeated boolean-based injectable: original benign "
                          "baseline and true controls match; two false controls "
                          "differ after removing input echoes; detection only", 6)
        return result("inconclusive",
                      "boolean differential was not repeatable; no injection "
                      "confirmation", 6)
    # Neither a clean negative nor a boolean pair. Before blaming the payload,
    # measure whether the page moves between two identical benign requests.
    try:
        base2_code, base2_body = probe("base#2", original)
    except (OSError, ValueError, TimeoutError) as exc:
        return result("inconclusive",
                      f"controls disagree and the stability re-check failed "
                      f"({exc}); rerun", 5)
    base2_text, _ = semantic(base2_body, original)
    if base2_code != base_code or base2_text != base_text:
        delta = _word_delta(base_text, base2_text)
        return result(
            "inconclusive",
            f"the benign baseline itself is not stable between two identical "
            f"{method} requests after dynamic-value masking ({delta} differing "
            f"words, HTTP {base_code} then {base2_code}); the boolean controls "
            "cannot be compared — rerun when the page settles", 5)
    if same_tf:
        return result(
            "inconclusive",
            f"both controls answer alike (HTTP {t_code}) and differ from the "
            f"stable benign baseline (HTTP {base_code}) without an error "
            "signature or a boolean pair — payload-specific behaviour, "
            "manual review", 5)
    return result(
        "inconclusive",
        "true and false controls differ from each other and from a stable "
        "benign baseline, but not in the boolean-pair shape (the true "
        "control must match the benign page) — manual review", 5)


def _xss_in_house_probe(finding: dict, project: Project, url: str, param: str,
                        cookie_header: str, cookie_note: str,
                        reason: str) -> CheckResult:
    """3-request reflection probe (dalfox unavailable/blocked path).

    Markup-only payloads: an inert <b> tag break and a bare custom tag.
    No script is ever sent and no alert-style payload is used — confirmed
    means the response reflected injectable markup verbatim.
    """
    exchanges: list[HTTPExchange] = []
    marker = "udjatx" + uuid.uuid4().hex[:8]
    prefix = f"in-house probe (dalfox unavailable: {reason})"
    try:
        _, base_body = _probe_get(url, param, marker, cookie_header, exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive",
                           f"{prefix}; baseline request failed: {exc} — rerun",
                           "sent=0", finding["hostname"], _now())
    if marker not in base_body:
        return replace(CheckResult(
            "not_found",
            f"{prefix}: the marker is not reflected — this parameter is not "
            "rendered into the response", f"sent=1/3; {cookie_note}",
            finding["hostname"], _now()),
            request_line=exchanges[-1].request_line,
            response_excerpt=exchanges[-1].response_excerpt)
    probes = (("attribute-break", f'"><b>{marker}</b>'),
              ("bare-tag", f"<{marker}>"))
    reflected_encoded = False
    sent = 1
    for label, payload in probes:
        try:
            _, body = _probe_get(url, param, payload, cookie_header, exchanges)
            sent += 1
        except (OSError, ValueError, TimeoutError) as exc:
            return CheckResult("inconclusive",
                               f"{prefix}; {label} probe failed: {exc} — rerun",
                               f"sent={sent}/3", finding["hostname"], _now())
        if payload in body:
            return replace(CheckResult(
                "confirmed",
                f"{prefix}: the {label} probe was reflected verbatim — HTML/"
                "attribute injection context (inert markup only, no script "
                "sent, stopping here)",
                f"sent={sent}/3; {cookie_note}", finding["hostname"], _now()),
                request_line=exchanges[-1].request_line,
                response_excerpt=exchanges[-1].response_excerpt)
        if marker in body:
            reflected_encoded = True
    return replace(CheckResult(
        "not_found",
        f"{prefix}: no unencoded markup reflected across the 3 bounded probes"
        + (" (marker reflected only in encoded form)" if reflected_encoded
           else ""),
        f"sent={sent}/3; {cookie_note}", finding["hostname"], _now()),
        request_line=exchanges[-1].request_line,
        response_excerpt=exchanges[-1].response_excerpt)


def _external_tool_unavailable(result: CheckResult) -> bool:
    summary = result.summary or ""
    return (result.verdict == "error"
            and ("not installed" in summary or "did not run" in summary))


def _sqlmap_request_file(url: str, cookie_header: str = "",
                         data: str = "", method: str = "",
                         content_type: str = "", headers: str = "") -> str:
    """A-11: write the raw request to a temp file for `sqlmap -r`.

    Cookie values stay off the child-process argv (visible in OS process
    listings); the caller MUST unlink the returned path after the run.
    The request model preserves the operator's method, body and content type,
    including JSON bodies used by API/login endpoints.
    """
    import tempfile

    spec = RequestSpec.from_inputs({
        "url": url, "param": "_udjat_value", "data": data,
        "method": method or ("POST" if (data or "").strip() else "GET"),
        "content_type": content_type, "headers": headers,
    })
    request = spec.raw_request(cookie_header, user_agent=UA)
    handle = tempfile.NamedTemporaryFile(
        mode="wb", suffix=".req", prefix="udjat-sqlmap-", delete=False)
    try:
        data = request.encode("utf-8")
        if not data.endswith(b"\n"):
            data += b"\r\n"
        handle.write(data)
        return handle.name
    finally:
        handle.close()


def _complete_submit_field(url: str, project: Project, data: str,
                           cookie_header: str) -> str:
    """Add the form's submit button to a POST body when it is missing.

    Legacy PHP handlers gate on ``isset($_POST["form"])``.  The old form
    inventory kept inputs but dropped ``<button>``, so sqlmap tested a body the
    vulnerable branch never processed.  One GET, only when the caller already
    supplied a body; a form is used only when every supplied field belongs to
    it.  Any network/parse failure leaves the body untouched.
    """
    if not data:
        return data
    # A JSON/XML body is not a form; parse_qsl would return no names and the
    # first POST form on the page would then be appended to valid JSON.  Leave
    # structured bodies untouched.
    if data.lstrip().startswith(("{", "[", "<")):
        return data
    pairs = urllib.parse.parse_qsl(data, keep_blank_values=True)
    names = {k for k, _ in pairs}
    # A caller that already supplied a submit field does not need a second
    # form-discovery GET; `Submit`/`form` are the two conventional names.
    if any(name.lower() in {"form", "submit"} for name in names):
        return data
    try:
        headers = {"Cookie": cookie_header} if cookie_header else None
        code, _hdrs, body = _http("GET", url, headers=headers,
                                  follow_redirects=False)
    except (OSError, ValueError, TimeoutError):
        return data
    if not 200 <= code < 300:
        return data
    from app.detection_probes import FormPage
    try:
        forms = FormPage(body).forms
    except Exception:  # noqa: BLE001 - a parser failure is not a verdict
        return data
    for form in forms:
        if str(form.get("method") or "").upper() != "POST":
            continue
        fields = form.get("fields") or []
        fnames = {str(f.get("name") or "") for f in fields}
        if not names.issubset(fnames):
            continue
        for field in fields:
            if (str(field.get("tag") or "") == "button"
                    or str(field.get("type") or "").lower()
                    in ("submit", "button", "image")):
                name = str(field.get("name") or "")
                if name and name not in names:
                    pairs.append((name, str(field.get("value") or "submit")))
                    return urllib.parse.urlencode(pairs)
    return data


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
    data = (inputs.get("data") or "").strip()
    if len(data) > 4000:
        return CheckResult("error", "request body is too long (max 4000 characters)",
                           "", finding["hostname"], _now())
    method = (inputs.get("method") or "").strip().upper()
    content_type = (inputs.get("content_type") or "").strip()
    headers = inputs.get("headers") or ""
    try:
        spec = RequestSpec.from_inputs({
            "url": url, "param": param, "data": data,
            "method": method, "content_type": content_type,
            "headers": headers,
        })
    except RequestModelError as exc:
        return CheckResult("error", str(exc), "", finding["hostname"], _now())
    method = spec.method
    content_type = spec.content_type
    # Session carriage: an operator-pasted cookie wins (authenticated
    # modules); otherwise reuse the shared cookie jar (same pattern as the
    # OTP/session/spray checks). Cookie names only in evidence, never
    # values. A-11: the cookie header rides a request FILE (`sqlmap -r`),
    # never the child-process argv, and the file is removed after the run.
    cookie_args, cookie_note, cookie_err = _operator_cookie(inputs)
    if cookie_err:
        return CheckResult("error", cookie_err, "", finding["hostname"], _now())
    jar: dict = {}
    cookie_header = cookie_args[1] if cookie_args else ""
    if not cookie_args:
        try:
            jar, _form = fetch_form_state(url, project)
        except PermissionError as exc:
            return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
        cookie_note = "cookies=none"
        if jar:
            cookie_header = "; ".join(f"{k}={v}" for k, v in jar.items())
            cookie_note = "cookies=[%s]" % ",".join(sorted(jar))
    # Depth is an explicit operator choice, not a permanently weak default.
    # Level 1/risk 1 is the quiet first pass; an approved detection run on a
    # lab target gets level 3/risk 2 so boolean/time payload families and
    # header/cookie permutations are actually exercised. Risk 3 is refused
    # because it can include write-shaped tests (OR/UPDATE), which violates
    # the detection-only rule.
    try:
        level = int(str(inputs.get("level") or "3"))
        risk = int(str(inputs.get("risk") or "2"))
    except (TypeError, ValueError):
        return CheckResult("error", "sqlmap level/risk must be integers", "",
                           finding["hostname"], _now())
    if not 1 <= level <= 5:
        return CheckResult("error", "sqlmap level must be 1-5", "",
                           finding["hostname"], _now())
    if not 1 <= risk <= 2:
        return CheckResult("error", "sqlmap risk must be 1-2 (risk 3 can write)", "",
                           finding["hostname"], _now())
    data = _complete_submit_field(url, project, data, cookie_header)
    if len(data) > 4000:
        return CheckResult("error", "request body is too long (max 4000 characters)",
                           "", finding["hostname"], _now())
    request_file = _sqlmap_request_file(url, cookie_header, data,
                                         method=method, content_type=content_type,
                                         headers=headers)
    try:
        # --skip-heuristics is required: sqlmap's basic heuristic can print
        # "might not be injectable" and skip the parameter without ever running
        # a boolean/error/union probe. On PracticeB that produced five inconclusive
        # GET rows while the same pages are injectable (measured 2026-11-12).
        # The flag only disables the pre-check; level/risk/technique stay capped.
        cmd = ["sqlmap", "-r", request_file, "-p", param, "--batch",
               f"--level={level}", f"--risk={risk}", "--technique=BEU",
               "--threads=1", "--flush-session", "--skip-heuristics"]
        if url.lower().startswith("https://"):
            cmd.append("--force-ssl")
        # The quoting context, when the operator (or the in-house probe) knows
        # it: `'))` closes a value that a bare `'` never reaches. Only the
        # prefix/suffix pair changes — level and risk stay at 1, because a
        # higher risk can write to the target.
        sq_prefix = str(inputs.get("prefix") or "").strip()[:60]
        sq_suffix = str(inputs.get("suffix") or "").strip()[:60]
        if sq_prefix or sq_suffix:
            cmd += ["--prefix", sq_prefix, "--suffix", sq_suffix]
        # 17.7 probe-family restriction: a pinned rdbms family narrows
        # sqlmap's technique set to the observed engine (less noise);
        # unknown/weak/conflict profiles keep the bounded generic probes.
        from app import tech_confidence
        family = tech_confidence.probe_family("sqlmap-injection-probe",
                                              project.db_path, finding, url)
        cmd += family["args"]

        seen: dict = {}

        def _decide(technique_note: str, lvl: int, risk_: int):
            def decide(out: str, host: str, timeout: int) -> CheckResult:
                # The quiet pass and the deep pass must not borrow each other's
                # level/risk in the evidence line: a "L3/R2" claim next to a
                # `--smart` run would misreport what was actually sent.
                seen["out"] = out
                # A positive needs sqlmap's INJECTION POINT block, not the mere
                # words "parameter" and "injectable". Its own progress warning
                # ("heuristic (basic) test shows that POST parameter 'login'
                # might not be injectable") contains both, and the 300s cap stops
                # the run right after it — reading that as a finding confirmed a
                # login form that sqlmap never proved (measured 2026-11-10).
                low = out.lower()
                evidence = (f"sqlmap {technique_note} L{lvl}/R{risk_} on {param} "
                            f"({timeout}s cap); {cookie_note}; {family['note']}")
                # Positive wording in the wild:
                #   Parameter 'id' is 'Generic UNION query' injectable
                #   GET parameter 'id' appears to be 'MySQL ...' injectable
                #   sqlmap identified the following injection point(s)
                #   Parameter: id (GET) / Type: ... / Payload: ...
                # The heuristic warning has neither "appears to be" nor " is '".
                positive = ("identified the following injection point" in low
                            or ("injectable" in low
                                and ("appears to be" in low or " is '" in low))
                            or ("parameter:" in low and "type:" in low
                                and "payload:" in low))
                negative = ("do not appear to be injectable" in low
                            or "does not seem to be injectable" in low
                            or "not injectable" in low
                            or ("no parameter" in low and "injectable" in low))
                # sqlmap's own heuristic progress warning
                # ("might not be injectable") is not a verdict in either
                # direction: a run cut at the cap right after it proved
                # nothing. Measured 2026-11-10 on /ba_captcha_bypass.php,
                # where this sentence alone produced a `confirmed` row.
                if "might not be injectable" in low:
                    return CheckResult(
                        "inconclusive",
                        f"sqlmap stopped before proving '{param}' injectable "
                        "(heuristic warning only; no injection point)",
                        evidence, host, _now())
                if positive:
                    return CheckResult("confirmed",
                                       f"sqlmap reports parameter '{param}' injectable "
                                       "(detection only — no data extracted)",
                                       evidence, host, _now())
                if negative:
                    return CheckResult("not_found",
                                       f"sqlmap detection pass found '{param}' not injectable",
                                       evidence, host, _now())
                return CheckResult("inconclusive",
                                   "sqlmap output matched neither verdict marker — "
                                   "read the full log before concluding",
                                   (evidence + " :: " + out[-800:]), host, _now())
            return decide

        hint = (f"apt install sqlmap (detection flags: --batch --level={level} "
                f"--risk={risk} --technique=BEU)")
        secrets = _input_secrets(inputs)
        # Phase 1 — quiet: default level/risk, `--smart`, short cap. This is
        # what every suggested parameter pays for.
        # The metered-gateway profile pins depth as a RANGE and requires
        # exactly one --level/--risk value; a quiet pass without them is not
        # admitted at all (`BUDGET BLOCKED: adapter has no enforceable shared
        # per-request transport`) and silently degraded to the in-house probe
        # — measured 2026-11-10 on the sqli_1.php?title= suggestion. Level 1 /
        # risk 1 IS the default depth this phase is meant to use.
        cmd_smart = ["sqlmap", "-r", request_file, "-p", param, "--batch",
                     "--level=1", "--risk=1", "--smart", "--threads=1",
                     "--flush-session"]
        if url.lower().startswith("https://"):
            cmd_smart.append("--force-ssl")
        if sq_prefix or sq_suffix:
            cmd_smart += ["--prefix", sq_prefix, "--suffix", sq_suffix]
        cmd_smart += family["args"]
        quiet = _run_detection_tool(finding, project, url, cmd_smart,
                                    SQLMAP_SMART_TIMEOUT, "sqlmap", hint,
                                    _decide("smart quiet pass", 1, 1),
                                    secrets=secrets, tty=True)
        if _external_tool_unavailable(quiet):
            # A-19: sqlmap missing/budget-blocked — the bounded in-house probe
            # (4 requests, boolean/error only) is the working detection path.
            return _sqli_in_house_probe(
                finding, project, url, param,
                _in_house_cookie_header(inputs, cookie_args, jar),
                cookie_note or "cookies=none", quiet.summary, data=data,
                content_type=content_type, headers=headers)
        if quiet.verdict == "confirmed":
            return quiet
        quiet_low = str(seen.get("out", "")).lower()
        # Escalate only on sqlmap's own positive early signal, or when the cap
        # stopped the quiet pass (a cap never proves absence). A clean negative
        # and the "might NOT be injectable" warning both end here.
        forced_deep = str(inputs.get("deep") or "").strip().lower() in (
            "1", "on", "true", "yes")
        escalate = ("might be injectable" in quiet_low
                    or "cap" in (quiet.summary or "").lower()
                    or forced_deep)
        if not escalate:
            return quiet
        # Phase 2 — deep: the operator's approved level/risk and BEU only, with
        # the full cap.
        first = _run_detection_tool(finding, project, url, cmd, SQLMAP_TIMEOUT,
                                    "sqlmap", hint, _decide("BEU deep pass", level, risk),
                                    secrets=secrets, tty=True)
        if first.verdict != "not_found":
            return first
        # Retry ladder (14.2, mirrors the ffuf flag-drift ladder): a BEU-only
        # miss is retried once without the technique filter. Only the filter
        # changes — caps and cookie carriage stay identical.
        cmd_full = [c for c in cmd if c != "--technique=BEU"]
        second = _run_detection_tool(finding, project, url, cmd_full, SQLMAP_TIMEOUT,
                                     "sqlmap", hint, _decide("full default suite", level, risk),
                                     secrets=secrets, tty=True)
        if second.verdict == "confirmed":
            first_pass = f"first pass: {first.summary}"
            if first.artifact_path:
                first_pass += f" [log: {first.artifact_path}]"
            return replace(second, summary=(
                second.summary + " [BEU-only pass missed it — full default suite confirmed]"),
                evidence=(second.evidence + f" || {first_pass}"))
        if second.verdict == "not_found":
            return replace(second, evidence=(
                (second.evidence or "") + " [both passes negative: BEU, then full default suite]"))
        if second.verdict == "inconclusive":
            # A tool that starts and exits without a verdict is not evidence.
            # The bounded in-house probe is the same fallback used when sqlmap
            # is unavailable; it keeps the automatic path from parking a real
            # suggestion as inconclusive forever.
            fallback = _sqli_in_house_probe(
                finding, project, url, param,
                _in_house_cookie_header(inputs, cookie_args, jar),
                cookie_note or "cookies=none", second.summary, data=data,
                content_type=content_type, headers=headers)
            if fallback.verdict != "inconclusive":
                return fallback
        return second
    finally:
        Path(request_file).unlink(missing_ok=True)


_POC_URL_RE = re.compile(r"\[POC\][^\n]*?(https?://\S+)", re.IGNORECASE)
_POC_OWNER_RE = re.compile(r"the verdict belongs to (\S+)")


def _dalfox_poc_route(out: str) -> str:
    """The path dalfox's own POC request hit, or "" when it printed none.

    A suggestion on `/hpp-1.php?name=` was credited `confirmed` while dalfox's
    POC had fired on `/hpp-2.php?name=` (measured 2026-11-10): the tool followed
    the form/redirect, so the reflection belongs to the route the POC URL names,
    not to the one that was asked for.
    """
    match = _POC_URL_RE.search(out or "")
    if not match:
        return ""
    try:
        return urllib.parse.urlsplit(match.group(1)).path or ""
    except ValueError:
        return ""


def _poc_route_note(requested: str, poc_route: str) -> str:
    """Say which route the verdict really belongs to, in the result itself."""
    if not poc_route:
        return ""
    if poc_route == requested:
        return f" on {poc_route}"
    return (f" — the POC fired on {poc_route}, not on the requested {requested}; "
            f"the verdict belongs to {poc_route}")


def _waf_pacing_args(project: Project, hostname: str) -> tuple[list[str], str]:
    """Use dalfox's WAF-aware pacing when the collectors already saw a WAF.

    dalfox v3 detects a WAF by itself (``--waf-bypass auto``), but a WAF the
    scan has already fingerprinted lets this run start in adaptive mode
    instead of spending its first requests re-discovering it. ``--waf-evasion``
    adds jitter and a cooldown after blocked clusters; ``--rate-limit`` bounds
    the default unlimited burst. Both are v3 flags: the v2 fallback command
    deliberately omits them, so CLI drift still has a working path.
    """
    try:
        from app.techniques.context import profile_for
        profile = profile_for(project, hostname)
    except (ImportError, OSError, ValueError, sqlite3.Error):
        return [], ""
    if not profile.waf_present:
        return [], ""
    return (["--waf-evasion", "--rate-limit", "10"],
            f"waf-evasion=on ({profile.waf[0]}); rate-limit=10")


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
    jar: dict = {}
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
    # The curated payload list was previously dead weight: dalfox ran with its
    # built-ins only, and wordlists/xss/xss.txt was never passed to any check.
    # Dalfox's custom-payload file is additive to its context-aware engine.
    # The per-parameter cap replaces `--deep-scan`: deep mode tests every
    # payload even AFTER a finding, which defeats the gateway's exchange cap
    # and made live acceptance time out (measured 2026-11-08). The v2 fallback
    # command deliberately omits both (older builds lack them) so a CLI-drift
    # retry still runs instead of failing on an unknown flag.
    from app.config import WORDLISTS_DIR
    xss_list = WORDLISTS_DIR / "xss" / "xss.txt"
    custom_args: list[str] = []
    if xss_list.is_file() and xss_list.stat().st_size:
        custom_args = ["--custom-payload", str(xss_list)]
    waf_args, waf_note = _waf_pacing_args(project, finding["hostname"])
    bounded_args = [*custom_args, *waf_args, "--max-payloads-per-param",
                    str(DALFOX_MAX_PAYLOADS)]
    cmd = ["dalfox", "scan", url, "-p", param, *cookie_args, *bounded_args]
    cmd_alt = ["dalfox", "url", url, "-p", param, *alt_cookie_args]

    def decide(out: str, host: str, timeout: int) -> CheckResult:
        # dalfox marks verified findings with [V]; [G]/[P] are weaker
        # signals. v3 (live 3.2.2, 2026-10-16) ends clean negatives with
        # "XSS found 0 XSS" (v2 said "not vulnerable" / "no XSS").
        payload_note = (f"custom=wordlists/xss/xss.txt; max-payloads={DALFOX_MAX_PAYLOADS}"
                        if custom_args else
                        f"built-in payloads only; max-payloads={DALFOX_MAX_PAYLOADS}")
        evidence = (f"dalfox on {param} ({timeout}s cap); {payload_note}; "
                    f"{cookie_note}" + (f"; {waf_note}" if waf_note else ""))
        if "[V]" in out:
            poc_route = _dalfox_poc_route(out)
            requested = urllib.parse.urlsplit(url).path or "/"
            return CheckResult("confirmed",
                               f"dalfox verified reflection/execution via '{param}' "
                               "(proof of reflection only — no exploit chain)"
                               + _poc_route_note(requested, poc_route),
                               evidence, host, _now())
        low = out.lower()
        # Read the count before reading the sentence. 'XSS found 0 XSS' (v3),
        # '0 PoC' (v2) and any future wording that still prints the number all
        # mean the same thing; a localised or reworded build would otherwise
        # fall through to 'inconclusive' while the answer was right there.
        count = re.search(r"(\d+)\s*(?:xss|poc)", low)
        # A reflection dalfox could not verify is not proof of absence: the
        # payload reached the response, and whether that context executes it is
        # exactly what dalfox could not decide (JSON bodies, SPA sinks). Measured
        # on PracticeD 2026-11-15: 'INF found reflected 1 params' then
        # 'XSS found 0 XSS' — the old code called that not_found.
        reflected = re.search(r"found reflected\s+(\d+)\s+params", low)
        reflected_n = (int(reflected.group(1)) if reflected
                       else (1 if "[r]" in low else 0))
        if reflected_n:
            evidence = evidence + f"; reflected_params={reflected_n}"
        if count and count.group(1) == "0":
            if reflected_n:
                return CheckResult(
                    "inconclusive",
                    f"dalfox reported {reflected_n} reflected parameter(s) via "
                    f"'{param}' but verified no XSS — the reflection exists and "
                    "the execution context was not proven either way, so this is "
                    "not evidence of absence", evidence, host, _now())
            return CheckResult("not_found",
                               f"dalfox reported 0 findings via '{param}'",
                               evidence, host, _now())
        if ("not vulnerable" in low or "no xss" in low or "0 poc" in low
                or "found 0 xss" in low):
            if reflected_n:
                return CheckResult(
                    "inconclusive",
                    f"dalfox reported {reflected_n} reflected parameter(s) via "
                    f"'{param}' but no verified XSS — a reflection is not a "
                    "negative", evidence, host, _now())
            return CheckResult("not_found",
                               f"dalfox found no XSS via '{param}'", evidence, host, _now())
        return CheckResult("inconclusive",
                           "dalfox output matched neither verdict marker — "
                           "read the full log before concluding",
                           (evidence + " :: " + out[-800:]), host, _now())

    alt_note = ("v2 fallback used (url --cookie)" if alt_cookie_args
                else "v2 fallback used (url)")
    tool_result = _run_detection_tool(
        finding, project, url, cmd, DALFOX_TIMEOUT, "dalfox",
        "dalfox not found — v3: cargo install dalfox; "
        "v2: go install github.com/hahwul/dalfox/v2@latest",
        decide, cmd_alt=cmd_alt, alt_note=alt_note,
        secrets=_input_secrets(inputs))
    if _external_tool_unavailable(tool_result):
        # A-19: dalfox missing/budget-blocked — bounded in-house reflection
        # probe (3 requests, inert markup only) is the working path.
        return _xss_in_house_probe(
            finding, project, url, param,
            _in_house_cookie_header(inputs, cookie_args, jar),
            cookie_note or "cookies=none", tool_result.summary)
    return tool_result


def check_ssti_probe(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """SSTI detection with a fixed engine table (pure Python, no binary).

    At most SSTI_MAX_REQUESTS requests (1 benign baseline + one per engine
    probe).  Each probe carries its own marker: 49 for arithmetic, 7777777 for
    Jinja2's string repetition, 16[[25]] for the inline pair.  confirmed = the
    server produced more of that marker than the untouched baseline did and
    did not echo the payload literally.  Stops at confirmation — never
    escalates toward RCE.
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
    # The evaluation result is the marker, and 49 is an ordinary value: a
    # price, an id, a date, a count. Confirming on "49 in body" alone reported
    # SSTI on any page that happened to contain it (measured 2026-11-09 while
    # reading this check). The baseline already exists — use it as the control:
    # a probe confirms only when it produced MORE occurrences of its own marker
    # than the untouched response did.
    for i, (probe, marker, engine) in enumerate(SSTI_PROBES):
        try:
            _, body = send(probe)
            sent += 1
        except (OSError, ValueError, TimeoutError) as exc:
            return CheckResult("inconclusive",
                               f"probe {i + 1} failed: {exc} — rerun",
                               f"sent={sent}", host, _now())
        baseline_hits = baseline.count(marker)
        hits = body.count(marker)
        if hits > baseline_hits and probe not in body:
            return CheckResult("confirmed",
                               f"probe {i + 1} ({engine}) evaluated {marker} instead "
                               "of echoing literally — template evaluation confirmed, "
                               "stopping here (no RCE escalation)",
                               f"sent={sent}/{SSTI_MAX_REQUESTS}; "
                               f"marker {marker}: baseline={baseline_hits} "
                               f"probe={hits}; engine hint={engine}", host, _now())
    return CheckResult("not_found",
                       f"all {len(SSTI_PROBES)} engine probes echoed literally — "
                       "no evaluation observed",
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
    # PracticeA-style forms only execute on a POST submit, so a GET URL alone
    # never reaches the injectable code (live finding, 2026-10-16).
    # --technique=rt pins results-based + time-based only: the default
    # 'rbtf' also runs the file-based technique, which writes files to the
    # target and, when its output-URL check 404s (web root is not the app
    # root), silently aborts the whole run in batch mode (live: PracticeA exec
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

    external = _run_detection_tool(
        finding, project, url, cmd, COMMIX_TIMEOUT, "commix",
        "pip install commix (detection flags verified with `commix -h` on Kali)",
        decide, secrets=_input_secrets(inputs))
    existing_pairs = urllib.parse.parse_qsl(post_data if post_data else urllib.parse.urlsplit(url).query,
                                           keep_blank_values=True)
    if _external_tool_unavailable(external) and any(k == param and v for k,v in existing_pairs):
        from app.detection_probes import command_marker
        return command_marker(finding, inputs, project,
            _in_house_cookie_header(inputs, cookie_args, {}), external.summary)
    return external


def check_smuggling_probe(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """smuggler.py CL.TE/TE.CL detection probes (high-FP class: confirm twice)."""
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the target URL is required", "",
                           finding["hostname"], _now())
    tool = _smuggler_entry()
    if tool is None:
        return CheckResult("error",
                           "smuggler.py not found — " + _smuggler_install_hint(),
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
        _smuggler_install_hint(), decide,
        secrets=_input_secrets(inputs))


def _smuggler_install_hint() -> str:
    from app.config import TOOLS_ROOT
    # Display guidance only; never executed by the application.
    return f'git clone https://github.com/defparam/smuggler "{TOOLS_ROOT / "smuggler"}"'


def _smuggler_entry() -> str | None:
    """Locate smuggler.py without hardcoding one operator's home layout."""
    import shutil
    found = shutil.which("smuggler.py") or shutil.which("smuggler")
    if found:
        return found
    from app.config import TOOLS_ROOT
    candidates = [TOOLS_ROOT / "smuggler" / "smuggler.py", TOOLS_ROOT / "smuggler.py"]
    for cand in candidates:
        try:
            if cand.is_file():
                return str(cand)
        except OSError:
            continue
    return None


# ---------------------------------------------------------------- registry

from app.authz import execute as check_authorization_matrix

# ---------------------------------------------------------------- A-17
# SSRF/XXE live-target probes (operator-approved package; OAST-assisted).
# The basic SSRF path is a reflection approximation on a `.invalid` canary —
# guaranteed never to resolve, so no external traffic is possible from it.
# The OOB path is DOUBLE-gated (approval + in-check oob_confirm) and confirms
# ONLY a correlated OAST event (oast.new_probe -> oast_events), never a body
# guess. Cloud-metadata payloads are default-DENY behind an explicit
# checkbox. XXE is external-DTD OOB only (marker body); no file-read
# payloads are ever sent.

SSRF_OAST_POLLS = 2
SSRF_OAST_DELAY = 4.0
SSRF_METADATA_URLS = (
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",
)
SSRF_METADATA_MARKERS = ("ami-id", "instance-id", "computemetadata",
                         "metadata-flavor", "local-ipv4")


def _oast_scan_context(project: Project, finding: dict, url: str) -> tuple[int, int]:
    """(scan_id, service_id) for oast.new_probe from a scan-bound finding."""
    from app import services
    scan_id = finding.get("scan_id")
    if not scan_id:
        raise ValueError("OAST probing needs a scan-bound match (run a scan and "
                         "approve from its suggestion)")
    host, port, scheme = services.identity(url)
    host_id = db.upsert_host(project.db_path, host, project.root_target, int(scan_id))
    authority = f"[{host}]" if ":" in host else host
    service_id = services.ensure_service(
        project.db_path, host_id, f"{scheme}://{authority}:{port}")
    return int(scan_id), int(service_id)


def _oast_wait_for_event(project: Project, session_id: str,
                         token: str) -> tuple[dict | None, bool]:
    """Bounded poll of one OAST session; -> (event_row_for_token, poll_failed)."""
    from contextlib import closing
    from app import oast
    poll_failed = False
    for attempt in range(SSRF_OAST_POLLS):
        try:
            oast.poll(project, session_id)
        except (OSError, ValueError, PermissionError):
            poll_failed = True
            break
        with closing(oast.connection(project)) as con:
            row = con.execute(
                "SELECT protocol, timestamp FROM oast_events WHERE token=?",
                (token,)).fetchone()
        if row is not None:
            return dict(row), False
        if attempt < SSRF_OAST_POLLS - 1:
            time.sleep(SSRF_OAST_DELAY)
    return None, poll_failed


def _with_param(url: str, param: str, value: str) -> str:
    """Replace one query parameter's value (append when absent)."""
    parts = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    had = any(k == param for k, _ in pairs)
    pairs = [(k, value) if k == param else (k, v) for k, v in pairs]
    if not had:
        pairs.append((param, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path,
         urllib.parse.urlencode(pairs), ""))


def check_ssrf_probe(finding: dict, inputs: dict, project: Project) -> CheckResult:
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    session_id = (inputs.get("oast_session") or "").strip()
    oob_on = str(inputs.get("oob_confirm") or "") == "on"
    metadata_on = str(inputs.get("allow_metadata") or "") == "on"
    if not url or not param:
        return CheckResult("error", "the endpoint URL and the parameter name are required",
                           "", finding["hostname"], _now())
    try:
        scope.check_or_raise(url, project.project_dir)
        parts = urllib.parse.urlsplit(url)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())

    def replace_param(value: str) -> str:
        return _with_param(url, param, value)

    exchanges: list[HTTPExchange] = []

    def tie(result: CheckResult) -> CheckResult:
        if not exchanges:
            return result
        return replace(result, request_line=exchanges[-1].request_line,
                       response_excerpt=exchanges[-1].response_excerpt)

    try:
        base_code, _, base_body = _http("GET", url, follow_redirects=False,
                                        capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"baseline request failed: {exc} — rerun",
                           "", finding["hostname"], _now())
    canary = f"udjat-ssrf-{uuid.uuid4().hex[:8]}.invalid"
    probe_url = f"https://{canary}/"
    probe_note = ""
    signal = False
    try:
        probe_code, _, probe_body = _http("GET", replace_param(probe_url),
                                          follow_redirects=False, capture=exchanges)
        mentioned = canary in probe_body and canary not in base_body
        if mentioned:
            signal = True
            probe_note = "the canary host appears in the probe response only"
        elif probe_code >= 500 and base_code < 400:
            signal = True
            probe_note = (f"probe flipped the response to {probe_code} "
                          f"(baseline {base_code})")
    except (OSError, ValueError, TimeoutError) as exc:
        # A request that failed on OUR side says nothing about the target. The
        # old path set the reflection flag, so the verdict explained itself as
        # "the target appears to consume the parameter as a URL" — a claim about
        # the target drawn from a transport failure on this side. The verdict
        # was already inconclusive; the sentence was the defect.
        return tie(CheckResult(
            "inconclusive",
            f"the probe request failed at transport level ({exc}) while the "
            "baseline succeeded — no conclusion about URL consumption; rerun "
            "before recording anything",
            f"baseline={base_code} probe=transport-failure canary={canary} "
            f"param={param}; the probe request failed: {exc}",
            finding["hostname"], _now()))
    evidence = (f"baseline={base_code} probe={probe_code} canary={canary} "
                f"param={param}")
    if probe_note:
        evidence += f"; {probe_note}"

    if metadata_on:
        meta_rows = []
        for meta in SSRF_METADATA_URLS:
            try:
                meta_code, _, meta_body = _http("GET", replace_param(meta),
                                                follow_redirects=False,
                                                capture=exchanges)
            except (OSError, ValueError, TimeoutError) as exc:
                meta_rows.append(f"{meta}: request failed ({exc})")
                continue
            hit = next((m for m in SSRF_METADATA_MARKERS
                        if m in meta_body.lower()), None)
            if hit:
                return tie(CheckResult(
                    "confirmed",
                    f"cloud-metadata content exposed via {param} — response "
                    f"contains '{hit}' (explicit operator opt-in was given)",
                    evidence + f"; metadata {meta} -> {meta_code} marker={hit}",
                    finding["hostname"], _now()))
            meta_rows.append(f"{meta}: {meta_code} no marker")
        evidence += "; metadata opt-in: " + "; ".join(meta_rows)
    else:
        evidence += ("; cloud-metadata ranges default-DENY (allow_metadata not "
                     "checked; nothing was sent)")

    if oob_on:
        if not session_id:
            return CheckResult(
                "error",
                "oob_confirm is checked but no OAST session id was supplied — "
                "register/select a session in the project OAST page, or uncheck "
                "the double-gate",
                evidence, finding["hostname"], _now())
        from app import oast
        try:
            scan_id, service_id = _oast_scan_context(project, finding, url)
            probe = oast.new_probe(project, session_id, scan_id, service_id,
                                   "ssrf-probe", "param",
                                   urllib.parse.urlunsplit(
                                       (parts.scheme, parts.netloc, parts.path, "", "")))
        except PermissionError as exc:
            return CheckResult("error", f"OAST refused: {exc}", evidence,
                               finding["hostname"], _now())
        except (ValueError, OSError) as exc:
            return CheckResult("error", f"OAST probe could not be created: {exc}",
                               evidence, finding["hostname"], _now())
        callback = f"https://{probe['callback']}/ssrf"
        try:
            _http("GET", replace_param(callback), follow_redirects=False,
                  capture=exchanges)
        except (OSError, ValueError, TimeoutError) as exc:
            return tie(CheckResult("inconclusive",
                                   f"OOB payload request failed: {exc} — no callback "
                                   "can be expected", evidence,
                                   finding["hostname"], _now()))
        event, poll_failed = _oast_wait_for_event(project, session_id, probe["token"])
        if event:
            return tie(CheckResult(
                "confirmed",
                f"correlated OAST callback ({event.get('protocol')} at "
                f"{event.get('timestamp')}) — the target fetched the injected "
                "URL server-side",
                evidence + f"; oast token={probe['token']} callback={callback}",
                finding["hostname"], _now()))
        if poll_failed:
            return tie(CheckResult("inconclusive",
                                   "OAST poll failed during the wait window — "
                                   "re-poll the session for late events", evidence,
                                   finding["hostname"], _now()))
        return tie(CheckResult(
            "not_found",
            "no OAST callback within the wait window — may be non-blind, "
            "egress-blocked or delayed; re-poll OAST for late events",
            evidence + f"; oast token={probe['token']}", finding["hostname"], _now()))

    if signal:
        return tie(CheckResult(
            "inconclusive",
            "reflection-approximation only: the target appears to consume the "
            "parameter as a URL — enable OAST (oast_session + oob_confirm) for a "
            "definitive out-of-band confirmation",
            evidence, finding["hostname"], _now()))
    return tie(CheckResult(
        "not_found",
        "no URL-consumption signal in this reflection check (baseline vs "
        ".invalid canary) — SSRF cannot be excluded without OAST",
        evidence, finding["hostname"], _now()))


def check_xxe_probe(finding: dict, inputs: dict, project: Project) -> CheckResult:
    url = (inputs.get("url") or "").strip()
    session_id = (inputs.get("oast_session") or "").strip()
    oob_on = str(inputs.get("oob_confirm") or "") == "on"
    if not url:
        return CheckResult("error", "the XML endpoint URL is required", "",
                           finding["hostname"], _now())
    if not oob_on:
        return CheckResult("error",
                           "XXE confirmation is OOB-only: check the double-gate "
                           "oob_confirm and supply an OAST session", "",
                           finding["hostname"], _now())
    if not session_id:
        return CheckResult("error",
                           "an OAST session id is required — register/select one "
                           "in the project OAST page", "",
                           finding["hostname"], _now())
    try:
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    from app import oast
    try:
        scan_id, service_id = _oast_scan_context(project, finding, url)
        probe = oast.new_probe(project, session_id, scan_id, service_id,
                               "xxe-probe", "external-dtd", url)
    except PermissionError as exc:
        return CheckResult("error", f"OAST refused: {exc}", "",
                           finding["hostname"], _now())
    except (ValueError, OSError) as exc:
        return CheckResult("error", f"OAST probe could not be created: {exc}",
                           "", finding["hostname"], _now())
    marker = f"udjat-xxe-{uuid.uuid4().hex[:8]}"
    dtd_url = f"https://{probe['callback']}/{marker}"
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<!DOCTYPE udjat [<!ENTITY % udjat SYSTEM "{dtd_url}">%udjat;]>\n'
            f"<udjat>{marker}</udjat>")
    exchanges: list[HTTPExchange] = []
    try:
        code, _, resp_body = _http(
            "POST", url, body=body.encode(),
            headers={"Content-Type": "application/xml; charset=utf-8"},
            follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"XML request failed: {exc} — rerun",
                           "", finding["hostname"], _now())
    echoed = marker in resp_body
    evidence = (f"POST application/xml -> {code}; entity marker "
                f"{'reflected' if echoed else 'not reflected'}; "
                f"oast token={probe['token']}")

    def tie(result: CheckResult) -> CheckResult:
        if not exchanges:
            return result
        return replace(result, request_line=exchanges[-1].request_line,
                       response_excerpt=exchanges[-1].response_excerpt)

    event, poll_failed = _oast_wait_for_event(project, session_id, probe["token"])
    if event:
        return tie(CheckResult(
            "confirmed",
            f"correlated OAST callback ({event.get('protocol')} at "
            f"{event.get('timestamp')}) — the XML parser resolved the external "
            "DTD server-side",
            evidence, finding["hostname"], _now()))
    if poll_failed:
        return tie(CheckResult("inconclusive",
                               "OAST poll failed during the wait window — re-poll "
                               "the session for late events", evidence,
                               finding["hostname"], _now()))
    return tie(CheckResult(
        "not_found",
        "no OAST callback within the wait window — external entities may be "
        "disabled or the callback delayed; re-poll OAST for late events",
        evidence, finding["hostname"], _now()))


# ---------------------------------------------------------------- A-18
# Bounded path-traversal reflect probe (the lfi playbook the fuzz-hit class
# bridge points at). Four requests total; only harmless nonexistent marker
# filenames are requested and no response content is ever echoed — status
# and body deltas between the plain marker and dotdot spellings are the
# whole signal. Never confirmed here: real LFI confirmation stays manual.

LFI_TRAVERSAL_VARIANTS = (
    ("plain", "{marker}"),
    ("dotdot", "../../{marker}"),
    ("dotdot-encoded", "..%2f..%2f{marker}"),
    ("dotdot-dotencoded", "%2e%2e/%2e%2e/{marker}"),
)


def check_lfi_traversal_probe(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if str(inputs.get("confirm") or "") != "on":
        return CheckResult("error",
                           "this check needs its explicit second confirmation",
                           "", finding["hostname"], _now())
    if not url or not param:
        return CheckResult("error",
                           "the endpoint URL and the parameter name are required",
                           "", finding["hostname"], _now())
    try:
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    from app.detection_probes import cookie_headers, unavailable
    headers = cookie_headers(inputs)
    marker = f"udjat-lfi-{uuid.uuid4().hex[:8]}.marker"
    exchanges: list[HTTPExchange] = []
    codes: list[str] = []
    deltas: list[str] = []
    base_code: int | None = None
    base_body: str | None = None
    for name, template in LFI_TRAVERSAL_VARIANTS:
        try:
            code, response_headers, body = _http("GET",
                                  _with_param(url, param, template.format(marker=marker)),
                                  headers=headers, follow_redirects=False, capture=exchanges)
            if unavailable(code, response_headers, body):
                return CheckResult("inconclusive", "LFI marker request reached login/access/error gate; refresh session", "", finding["hostname"], _now())
        except (OSError, ValueError, TimeoutError) as exc:
            codes.append(f"{name}=failed")
            continue
        codes.append(f"{name}={code}")
        if name == "plain":
            base_code, base_body = code, body
            continue
        if code != base_code or body != base_body:
            deltas.append(f"{name}: status {code} vs {base_code}")
    evidence = (f"bounded dotdot reflect probe "
                f"({len(LFI_TRAVERSAL_VARIANTS)} requests); marker={marker}; "
                + ", ".join(codes))
    if not exchanges or base_body is None:
        return CheckResult("inconclusive",
                           "the plain-marker baseline request failed — rerun the "
                           "probe before drawing any conclusion",
                           evidence, finding["hostname"], _now())
    if deltas:
        summary = ("traversal-spelling reflect signal (approximate only): the "
                   "target handled dotdot variants differently from a plain "
                   "marker — no file content was requested or echoed; confirm "
                   "manually or with the LFI sweep")
        evidence += "; deltas: " + "; ".join(deltas)
        verdict = "inconclusive"
    else:
        summary = ("all dotdot spellings handled identically to a plain marker "
                   "across 4 bounded requests — no traversal reflect signal")
        verdict = "not_found"
    return replace(
        CheckResult(verdict, summary, evidence, finding["hostname"], _now()),
        request_line=exchanges[-1].request_line,
        response_excerpt=exchanges[-1].response_excerpt)


# ---------------------------------------------------------------- A-25
# Stranded playbook wiring: bounded detection probes so Approve never
# dead-ends in the manual_required branch. Detection-only by design:
# GraphQL makes no pagination follow-up, IIS does no shortname brute-force.

GRAPHQL_INTROSPECTION_QUERY = "{__schema{types{name}}}"
IIS_TILDE_PATHS = ("/a*~1*/.aspx", "/zzz*~1*/.aspx")


def _graphql_type_names(body: str) -> list[str] | None:
    """Schema type names when the body is a real introspection answer."""
    try:
        payload = json.loads(body)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    data = payload.get("data")
    schema = data.get("__schema") if isinstance(data, dict) else None
    types = schema.get("types") if isinstance(schema, dict) else None
    if not isinstance(types, list):
        return None
    return [str(t.get("name", "")) for t in types if isinstance(t, dict)]


def check_graphql_introspection(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the GraphQL endpoint URL is required", "",
                           finding["hostname"], _now())
    try:
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    exchanges: list[HTTPExchange] = []
    get_url = url + ("&" if "?" in url else "?") + urllib.parse.urlencode(
        {"query": GRAPHQL_INTROSPECTION_QUERY})
    attempts = (
        ("POST", url, {"Content-Type": "application/json"},
         json.dumps({"query": GRAPHQL_INTROSPECTION_QUERY}).encode()),
        ("GET", get_url, None, None),
    )
    codes: list[str] = []
    for method, target, headers, body in attempts:
        try:
            code, _, resp = _http(method, target, headers=headers, body=body,
                                  follow_redirects=False, capture=exchanges)
        except (OSError, ValueError, TimeoutError) as exc:
            codes.append(f"{method}=failed ({exc})")
            continue
        codes.append(f"{method}={code}")
        types = _graphql_type_names(resp)
        if code == 200 and types is not None:
            names = ", ".join(types[:5]) + ("..." if len(types) > 5 else "")
            evidence = (f"{method} returned {len(types)} type(s); "
                        f"{'; '.join(codes)}; first: {names}")
            return replace(CheckResult(
                "confirmed",
                f"GraphQL introspection is enabled — the endpoint returned "
                f"{len(types)} schema type(s) unauthenticated (no pagination "
                "follow-up was made)",
                evidence, finding["hostname"], _now()),
                request_line=exchanges[-1].request_line,
                response_excerpt=exchanges[-1].response_excerpt)
    if all("failed" in c for c in codes):
        return CheckResult("inconclusive",
                           f"both introspection requests failed ({'; '.join(codes)}) "
                           "— rerun", "; ".join(codes), finding["hostname"], _now())
    return replace(CheckResult(
        "not_found",
        "introspection did not return a schema (disabled, authenticated-only, "
        "or blocked) — no pagination follow-up was made",
        "; ".join(codes), finding["hostname"], _now()),
        request_line=exchanges[-1].request_line,
        response_excerpt=exchanges[-1].response_excerpt)


# ---------------------------------------------------------------- A-20
# Generic open-redirect probe. Only the OAuth variant existed before; the
# bridge in scan.py points discovered redirect-shaped parameters here.

REDIRECT_PARAM_FAMILIES = {"next", "url", "return", "continue", "redirect"}
OPEN_REDIRECT_CANARY = "example.org"

# Bypass spellings, not just the three obvious ones.  Each entry is a filter
# shape a real allowlist gets wrong: multi-slash and scheme-without-slash slip
# past a "//" check, percent-encoded slashes slip past a decoded-then-checked
# value, userinfo slips past a "contains the trusted host" check, and the
# ideographic full stop slips past a "." check.  The canary host is reserved
# and never contacted; only the Location header is read.
OPEN_REDIRECT_VARIANTS = (
    ("absolute", "https://{canary}/"),
    ("protocol-relative", "//{canary}/"),
    ("backslash", "/\\{canary}/"),
    ("multi-slash", "////{canary}/"),
    ("scheme-no-slash", "https:{canary}/"),
    ("encoded-slash", "%2f%2f{canary}/"),
    ("userinfo", "https://{host}@{canary}/"),
    ("unicode-dot", "//{canary_dot}/"),
)
# The first three are what shipped before the writeup review; the measurement
# test runs them against the same lab to show what they missed.
LEGACY_OPEN_REDIRECT_VARIANTS = OPEN_REDIRECT_VARIANTS[:3]
_OPEN_REDIRECT_DOTS = ("\u3002", "\uff0e", "\uff61")



def check_open_redirect(finding: dict, inputs: dict,
                        project: Project) -> CheckResult:
    """Bounded (<=8 requests) open-redirect probe on one chosen parameter.

    Each variant swaps only the parameter's value for a reserved
    example.org canary spelling; redirects are NEVER followed and the
    canary host is never contacted. confirmed = the Location header points
    at the canary host.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url or not param:
        return CheckResult("error",
                           "the endpoint URL and the redirect-shaped parameter "
                           "are required", "", finding["hostname"], _now())
    cookie = str(inputs.get("cookie") or "").strip()
    headers = {"Cookie": cookie} if cookie else None
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    canary_dot = OPEN_REDIRECT_CANARY.replace(".", "\u3002")
    variants = tuple(
        (label, template.format(canary=OPEN_REDIRECT_CANARY,
                                canary_dot=canary_dot, host=host))
        for label, template in OPEN_REDIRECT_VARIANTS)
    exchanges: list[HTTPExchange] = []
    accepted: list[str] = []
    failed = 0
    outcomes: list[str] = []

    def _location_host(loc: str) -> str:
        # A Location is attacker-shaped text.  Decode it once, drop NULs,
        # fold the unicode full stops a "." filter misses, then read the
        # host from the shapes a browser would follow: //host, \\host,
        # ///host and scheme:host (no slashes).
        loc = (loc or "").strip()
        loc = urllib.parse.unquote(loc).replace("\x00", "")
        for dot in _OPEN_REDIRECT_DOTS:
            loc = loc.replace(dot, ".")
        if loc.startswith(("//", "/\\", "\\\\")):
            loc = "https://" + loc.lstrip("/\\")
        else:
            match = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?!//)(.+)$", loc)
            if match:
                loc = "https://" + match.group(1).lstrip("/\\")
        try:
            return (urllib.parse.urlsplit(loc).hostname or "").lower()
        except ValueError:
            return ""

    for label, value in variants:
        target = _with_param(url, param, value)
        try:
            code, hdrs, _ = _http("GET", target, follow_redirects=False,
                                  headers=headers, capture=exchanges)
        except (OSError, ValueError, TimeoutError) as exc:
            failed += 1
            outcomes.append(f"{label}: request failed ({exc})")
            continue
        loc = hdrs.get("location", "")
        loc_host = _location_host(loc)
        if loc_host == OPEN_REDIRECT_CANARY or loc_host.endswith("." + OPEN_REDIRECT_CANARY):
            outcomes.append(f"{label}: ACCEPTED ({code}; loc={loc[:120]})")
            accepted.append(label)
            break
        note = f" (redirected off-origin to {loc_host} — evidence only)" if loc_host else ""
        outcomes.append(f"{label}: {code}, no canary redirect{note}")
    evidence = "; ".join(outcomes)[:EVIDENCE_CAP]
    if accepted:
        return replace(CheckResult(
            "confirmed",
            f"open redirect: the server redirected to the reserved "
            f"{OPEN_REDIRECT_CANARY} canary via '{param}' ({', '.join(accepted)}); "
            "the redirect was not followed and the canary was never contacted",
            evidence, host, _now()),
            request_line=exchanges[-1].request_line,
            response_excerpt=exchanges[-1].response_excerpt)
    if not accepted and failed == len(variants):
        return CheckResult("inconclusive",
                           "all open-redirect variants failed at the transport "
                           "level — rerun", evidence, host, _now())
    return replace(CheckResult(
        "not_found",
        f"none of the {len(variants)} bounded variants redirected '{param}' to "
        "the reserved canary — no open redirect indicated",
        evidence, host, _now()),
        request_line=exchanges[-1].request_line,
        response_excerpt=exchanges[-1].response_excerpt)


# ---------------------------------------------------------------- A-21
# Live-target companions for the fixture-only policy_suite oracles: an
# active CORS probe and the cookie-attribute / CSP / HSTS hygiene check.

CORS_CANARY_ORIGIN = "https://udjat-canary.invalid"


def check_cors_live_probe(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """Observe origin/credential policy; protected data access needs its own proof."""
    url = (inputs.get('url') or '').strip()
    try:
        host = _checked_host(url, project, finding['hostname'])
    except (PermissionError, ValueError) as exc:
        return CheckResult('error', f'scope refusal or invalid target: {exc}', '', finding['hostname'], _now())
    exchanges: list[HTTPExchange] = []
    outcomes = []
    observed = {}
    incomplete = False
    bound = _bound_session_cookie(project, url)
    auth_headers = {"Cookie": bound} if bound else {}
    outcomes.append("auth=session" if bound else "auth=anonymous")

    def result(verdict, summary, exchange=None):
        sample = exchange or (exchanges[-1] if exchanges else None)
        return CheckResult(verdict, summary, '; '.join(outcomes)[:EVIDENCE_CAP], host, _now(),
            request_line=sample.request_line if sample else '',
            response_excerpt=sample.response_excerpt if sample else '')

    try:
        code, _, _ = _http('GET', url, headers=auth_headers,
                           follow_redirects=False, capture=exchanges)
        outcomes.append(f'baseline={code}')
    except (OSError, ValueError, TimeoutError):
        return result('inconclusive', 'baseline request failed; no policy verdict')
    if not 200 <= code < 300:
        return result('inconclusive', f'baseline HTTP {code} did not reach a usable endpoint')
    probes = [('canary-origin GET', 'GET', {'Origin': CORS_CANARY_ORIGIN}),
              ('preflight', 'OPTIONS', {'Origin': CORS_CANARY_ORIGIN,
                  'Access-Control-Request-Method': 'GET',
                  'Access-Control-Request-Headers': 'x-udjat-canary'}),
              ('null-origin GET', 'GET', {'Origin': 'null'})]
    for label, method, headers in probes:
        try:
            code, response, _ = _http(method, url,
                headers={**auth_headers, **headers},
                follow_redirects=False, capture=exchanges)
        except (OSError, ValueError, TimeoutError):
            outcomes.append(f'{label} failed')
            incomplete = True
            continue
        acao = (response.get('access-control-allow-origin') or '').strip()
        credentials = (response.get('access-control-allow-credentials') or '').strip().lower() == 'true'
        outcomes.append(f'{label}={code} ACAO={acao[:60]!r} ACAC={credentials}')
        observed[label] = (code, acao, credentials, exchanges[-1] if exchanges else None)
        if code == 429 or code >= 500:
            return result('inconclusive', 'service disturbance; remaining CORS probes stopped')
    for label, expected in [('canary-origin GET', CORS_CANARY_ORIGIN), ('null-origin GET', 'null')]:
        code, acao, credentials, exchange = observed.get(label, (0, '', False, None))
        if 200 <= code < 300 and acao == expected and credentials:
            return result('confirmed',
                f"credentialed CORS policy: ACAO '{expected}' with Access-Control-Allow-Credentials: true; "
                'policy observation only, authenticated data access is not verified', exchange)
    if incomplete:
        return result('inconclusive', 'CORS transport coverage incomplete; failed probes are not negative evidence')
    if observed.get('canary-origin GET', (0, '', False))[1] == CORS_CANARY_ORIGIN:
        return result('not_found', 'canary origin reflected without credentials; not evidence of privileged read access')
    return result('not_found', 'no successful credentialed canary/null-origin response in this bounded probe set')


def _cookie_issue(namelist: list[str], https: bool) -> tuple[list[str], list[str]]:
    """(hard issues, soft notes) from Set-Cookie header text(s), names only."""
    issues: list[str] = []
    notes: list[str] = []
    for raw in namelist:
        raw = (raw or "").strip()
        if not raw:
            continue
        head, _, rest = raw.partition(";")
        name = head.split("=", 1)[0].strip() or "(unnamed)"
        attrs = rest.lower()
        attributes = {a.split("=", 1)[0].strip() for a in attrs.split(";")}
        if "httponly" not in attributes:
            issues.append(f"cookie '{name}' missing HttpOnly")
        if https and "secure" not in attributes:
            issues.append(f"cookie '{name}' missing Secure on HTTPS")
        if https and "samesite" not in attributes:
            notes.append(f"cookie '{name}' missing SameSite (note)")
    return issues, notes


# Path-override headers a front-end proxy may trust instead of the request
# path. Class probe, not a site rule: a path the server says does not exist
# (hard 404) must keep saying that when a client-supplied override names
# "/". Any flip is evidence the router honours the header, which is an
# authorization-boundary bypass, not a content bug.
_OVERRIDE_HEADERS = ("X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Prefix")
_SENTINEL_PATH = "/udjat-route-override-sentinel-9f3c1a"


def route_override_probe(project: Project, host: str,
                         url: str = "") -> tuple[Verdict, str, str, str, str]:
    """Class probe for path-override header trust (4 GETs, read-only).

    Returns (verdict, summary, evidence, request_line, response_excerpt).
    A soft 404 makes the flip unprovable, so it is reported inconclusive
    rather than guessed: a site that answers 200 for everything cannot
    show that a header changed routing.
    """
    base = ""
    if url:
        try:
            base = _checked_host(url, project, host)
        except (PermissionError, ValueError):
            base = ""
    parsed = urllib.parse.urlsplit(url or "")
    if not base or not parsed.scheme:
        origin = _base_url(host)
        if not origin:
            return ("error", f"{host} unreachable over http/https", "", host, "")
        base, parsed = host, urllib.parse.urlsplit(origin)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    probe = origin + _SENTINEL_PATH
    try:
        base_code, _, base_body = _http("GET", probe, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return ("inconclusive", f"sentinel request failed: {exc}", "",
                f"GET {probe}", "")
    if base_code != 404:
        return ("inconclusive",
                f"no hard 404 for a nonexistent path (sentinel -> {base_code}); "
                "a header flip cannot be told apart from a soft 404",
                f"GET {probe} -> {base_code}", f"GET {probe}", f"HTTP {base_code}")
    seen: list[str] = []
    signal_line = ""
    signal_excerpt = ""
    for header in _OVERRIDE_HEADERS:
        try:
            code, _, body = _http("GET", probe, headers={header: "/"},
                                  follow_redirects=False)
        except (OSError, ValueError, TimeoutError) as exc:
            seen.append(f"{header} -> transport error ({exc.__class__.__name__})")
            continue
        seen.append(f"{header} -> {code}")
        # 2xx on a path that hard-404s without the header is the signal. A
        # redirect is not: missing paths routinely redirect to a login wall.
        if 200 <= code < 300 and not signal_line:
            signal_line = f"GET {probe} ({header}: /) -> {code}"
            signal_excerpt = f"HTTP {code} (baseline 404, sentinel path)"
    evidence = "sentinel 404; " + "; ".join(seen)
    if signal_line:
        return ("confirmed",
                "path-override header trusted: a nonexistent path starts "
                "serving content when the header names / (authz bypass class)",
                evidence, signal_line, signal_excerpt)
    return ("not_found",
            "no path-override header changed routing for the sentinel path",
            evidence, f"GET {probe}", f"HTTP {base_code}")


def check_header_route_override(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    """X-Original-URL / X-Rewrite-URL / X-Forwarded-Prefix trust (read-only)."""
    host = finding["hostname"]
    verdict, summary, evidence, request_line, excerpt = route_override_probe(
        project, host, (inputs.get("url") or "").strip())
    return CheckResult(verdict, summary, evidence, host, _now(),
                       request_line=request_line, response_excerpt=excerpt)


def check_transport_hygiene(finding: dict, inputs: dict,
                            project: Project) -> CheckResult:
    """Cookie attributes + CSP + HSTS on one live URL (<=2 requests).

    Reuses the policy_suite CSP oracle (fixture-free) for the header half;
    cookie values are NEVER recorded — names and attribute presence only.
    """
    from app import policy_suite
    url = (inputs.get("url") or "").strip()
    if url:
        try:
            host = _checked_host(url, project, finding["hostname"])
        except PermissionError as exc:
            return CheckResult("error", f"scope refusal: {exc}", "",
                               finding["hostname"], _now())
        except ValueError as exc:
            return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    else:
        base = _base_url(finding["hostname"])
        if not base:
            return CheckResult("error",
                               "no reachable base URL — pass the page URL in "
                               "the url field", "", finding["hostname"], _now())
        url = base
        host = finding["hostname"]
    from app.detection_probes import cookie_headers, unavailable
    request_headers = cookie_headers(inputs)
    https = url.lower().startswith("https://")
    hops: list[tuple[str, int, dict]] = []
    exchange_list: list[HTTPExchange] = []
    try:
        code, hdrs, body = _http("GET", url, headers=request_headers, follow_redirects=False,
                              capture=exchange_list)
        if unavailable(code, hdrs, body, login_is_gate=False):
            return CheckResult("inconclusive", "requested hygiene page unavailable (redirect/access gate); no CSP verdict for this endpoint", "", host, _now())
        hops.append((url, code, hdrs))
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive",
                           f"request failed: {exc} — rerun", "", host, _now())
    if 300 <= code < 400:
        loc = (hdrs.get("location") or "").strip()
        if loc:
            nxt = loc if "://" in loc else urllib.parse.urljoin(url, loc)
            try:
                code2, hdrs2, _ = _http("GET", nxt, follow_redirects=False,
                                        capture=exchange_list)
                hops.append((nxt, code2, hdrs2))
                if nxt.lower().startswith("https://"):
                    https = True
            except (OSError, ValueError, TimeoutError) as exc:
                hops.append((loc[:80] + " (redirect hop failed)", 0, {}))
    final_code = hops[-1][1]
    if not 200 <= final_code < 300:
        # A 404/410 error page is not the application page whose transport
        # policy the operator asked about.  Confirming "missing CSP" there
        # produced a real false positive on PracticeD's root 404 (2026-11-14).
        return CheckResult(
            "inconclusive",
            f"the final response is HTTP {final_code}, an error page; its "
            "headers cannot stand in for the application's transport policy",
            f"final_status={final_code}", host, _now())
    csp = policy_suite.csp_observation(hops[-1][2])
    cookie_headers = [h.get("set-cookie", "") for _, _, h in hops
                      if h.get("set-cookie")]
    issues, notes = _cookie_issue(cookie_headers, https)
    hsts = any("strict-transport-security" in h for _, _, h in hops)
    parts = [f"{u[:80]} -> {c}" for u, c, _ in hops]
    parts.append(f"cookies={len(cookie_headers)} set")
    parts.append(f"csp: {csp['verdict']} ({csp['issue'] or 'enforced policy seen'})")
    parts.append(f"hsts={'present' if hsts else 'missing'}"
                 + (" (note)" if https and not hsts else ""))
    parts += issues + notes
    evidence = "; ".join(parts)[:EVIDENCE_CAP]
    if issues:
        return replace(CheckResult(
            "confirmed",
            "cookie-attribute gaps: " + "; ".join(issues) +
            " — set Secure/HttpOnly on session cookies",
            evidence, host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    if csp["verdict"] == "confirmed":
        return replace(CheckResult(
            "confirmed",
            "transport hygiene: " + str(csp["issue"]) + " (no enforced CSP "
            "restricting inline script elements)",
            evidence, host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    if https and not hsts:
        return replace(CheckResult(
            "inconclusive",
            "cookies and CSP look fine; HSTS header missing on an HTTPS "
            "response (note-level finding — rerun after adding "
            "Strict-Transport-Security)",
            evidence, host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    return replace(CheckResult(
        "not_found",
        "enforced CSP present and cookie attributes carry Secure/HttpOnly",
        evidence, host, _now()),
        request_line=exchange_list[-1].request_line,
        response_excerpt=exchange_list[-1].response_excerpt)


# ---------------------------------------------------------------- cache
# CRITICAL live-target cache-poisoning probe (operator directive
# 2026-10-20): it writes one cache entry that outlives the request, so the
# agent must not run it -- the operator must confirm. The unique query
# canary keeps the write out of every canonical URL and the only stored
# value is a reserved .invalid hostname. The verdict requires the canary to
# survive a header-less replay on the SAME URL while a different query key
# stays clean, plus a cache-status HIT; Age alone is never treated as proof.

CACHE_PROBE_HEADERS = frozenset({"x-forwarded-host", "x-forwarded-scheme",
                                 "x-forwarded-proto"})


def _has_token(body: str, headers: dict[str, str], token: str) -> bool:
    return token in (body or "") or any(token in str(v) for v in headers.values())


def _cache_status_hit(value: str) -> bool:
    """True when a cache-status header *states* a hit.

    ``"hit" in value.lower()`` read ``x-cache: WHITELIST`` as a shared-cache
    hit — the substring sits inside "whitelist" — and a HIT is the last gate
    before a cache-poisoning finding is confirmed. A false HIT there turns a
    reflected header into "confirmed cache poisoning".

    Values are tokenised on the separators the real caches use: ``HIT``,
    ``TCP_HIT``, ``HIT from cloudfront``, ``HIT, HIT``. A word that merely
    contains the letters is not a hit.
    """
    for token in re.split(r"[,;]\s*|\s+", (value or "").strip().lower()):
        token = token.strip("\"'()")
        if token in ("hit", "tcp_hit", "tcp-hit"):
            return True
        if token.startswith(("hit-", "hit_")):
            return True
    return False


def _cache_signal(headers: dict[str, str]) -> tuple[bool, str]:
    """(observed shared-cache HIT, human-readable evidence).

    A public/s-maxage policy or a fresh Age value only says the response is
    cacheable; it does not prove this response came from a shared cache. The
    confirmation signal is a HIT status from a cache-status header.
    """
    xcache = (headers.get("x-cache") or "").strip()
    cf = (headers.get("cf-cache-status") or "").strip()
    age = (headers.get("age") or "").strip()
    cc = (headers.get("cache-control") or "").strip()
    parts = []
    if xcache:
        parts.append(f"x-cache={xcache[:40]}")
    if cf:
        parts.append(f"cf-cache-status={cf[:40]}")
    if age:
        parts.append(f"age={age[:20]}")
    if "public" in cc.lower() or "s-maxage" in cc.lower():
        parts.append(f"cache-control={cc[:60]}")
    hit = _cache_status_hit(xcache) or _cache_status_hit(cf)
    return hit, ", ".join(parts) or "none"


def check_cache_poisoning_probe(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    """Detection of unkeyed-header cache poisoning (4 GETs).

    Critical classification (operator directive 2026-10-20): the probe
    writes one cache entry that outlives the request, so the operator must
    tick the second-confirmation checkbox. The agent must not run it. The
    baseline uses its own query key so it cannot warm the probe key.
    Confirmation requires the canary to be reflected by the poisoned
    response, replayed to a header-less request on the same URL, absent on
    a second query key, and a cache-status HIT on the replay -- Age or a
    public/s-maxage policy alone is not proof of shared-cache reuse.
    """
    if str(inputs.get("confirm") or "") != "on":
        return CheckResult(
            "error",
            "second confirmation required: the probe stores one cache entry "
            "that outlives the request",
            "", finding.get("hostname", ""), _now())
    url = (inputs.get("url") or "").strip()
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding.get("hostname", ""), _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "",
                           finding.get("hostname", ""), _now())
    header_name = (inputs.get("header") or "X-Forwarded-Host").strip().lower()
    if header_name not in CACHE_PROBE_HEADERS:
        return CheckResult(
            "error",
            "header must be one of " + ", ".join(sorted(CACHE_PROBE_HEADERS)),
            "", host, _now())
    tag = uuid.uuid4().hex[:10]
    canary = f"udjat-{tag}.invalid"
    baseline_url = _with_param(url, "udjat_cache_probe", tag + "b")
    probe_url = _with_param(url, "udjat_cache_probe", tag)
    control_url = _with_param(url, "udjat_cache_probe", tag + "c")
    exchanges: list[HTTPExchange] = []
    outcomes: list[str] = []
    replay_exchange: HTTPExchange | None = None

    def result(verdict, summary, exchange=None):
        sample = exchange or (exchanges[-1] if exchanges else None)
        return CheckResult(verdict, summary, "; ".join(outcomes)[:EVIDENCE_CAP],
                           host, _now(),
                           request_line=sample.request_line if sample else "",
                           response_excerpt=sample.response_excerpt if sample else "")

    try:
        code, headers, body = _http("GET", baseline_url,
                                    follow_redirects=False, capture=exchanges)
        outcomes.append(f"baseline={code} {_cache_signal(headers)[1]}")
    except (OSError, ValueError, TimeoutError):
        return result("inconclusive", "baseline request failed; no cache verdict")
    if not 200 <= code < 300:
        return result("inconclusive",
                      f"baseline HTTP {code} did not reach a usable page")

    try:
        code1, headers1, body1 = _http(
            "GET", probe_url, headers={header_name: canary},
            follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError):
        return result("inconclusive",
                      "poisoned-header request failed; failed probes are not "
                      "negative evidence")
    if code1 == 429 or code1 >= 500:
        return result("inconclusive", "service disturbance; probe stopped")
    reflected = _has_token(body1, headers1, canary)
    outcomes.append(f"{header_name}={canary} status={code1} reflected={reflected} "
                    f"{_cache_signal(headers1)[1]}")
    if not reflected:
        return result("not_found",
                      f"header '{header_name}' was not reflected or stored; "
                      "no unkeyed cache input observed")

    try:
        code2, headers2, body2 = _http("GET", probe_url,
                                       follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError):
        return result("inconclusive",
                      "header-less replay failed; cannot prove cache reuse")
    if code2 == 429 or code2 >= 500:
        return result("inconclusive", "service disturbance during replay; probe stopped")
    replay_exchange = exchanges[-1] if exchanges else None
    if code2 == 304:
        return result("inconclusive",
                      "header-less replay returned 304 Not Modified with no body; "
                      "cannot prove the stored canary was served")
    replayed = _has_token(body2, headers2, canary)
    shared, cache_note = _cache_signal(headers2)
    outcomes.append(f"replay={code2} canary_present={replayed} {cache_note}")
    if not replayed:
        return result("not_found",
                      "canary was reflected but not replayed without the header; "
                      "the cache key did not ignore it in this probe")

    try:
        code3, headers3, body3 = _http("GET", control_url,
                                       follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError):
        return result("inconclusive",
                      "control request failed; cannot exclude app-wide persistence")
    control_dirty = _has_token(body3, headers3, canary)
    outcomes.append(f"control={code3} canary_present={control_dirty}")
    if control_dirty:
        return result("inconclusive",
                      "canary persisted beyond the probe URL; that is application "
                      "state, not proof of cache-key poisoning")
    if not shared:
        return result("inconclusive",
                      "canary replayed on the same URL but the replay carried no "
                      "cache-status HIT (Age or a public/s-maxage policy alone is "
                      "not proof); a per-IP or in-process cache cannot be "
                      "distinguished from shared-cache poisoning")
    return result("confirmed",
                  f"cache poisoning: unkeyed header '{header_name}' was stored and "
                  "served from a shared cache-status HIT to a header-less request "
                  "on the same URL, while a different query key stayed clean; only "
                  "a reserved .invalid canary was written -- purge "
                  f"{probe_url} or let its TTL expire before real users hit it",
                  replay_exchange)


# ---------------------------------------------------------------- A-22
# File-upload probe: inert .html-suffix marker + fetch-back + content-type
# check. Two requests max, one operator confirmation (uploading writes a
# file to the target), marker file only — never script content.

UPLOAD_PATH_WORDS = {"upload", "uploads", "attachment", "attachments",
                     "avatar", "file", "files", "photo", "image"}
# A word in UPLOAD_PATH_WORDS can also name a directory that serves static
# media: PracticeC served /image/scanme/blog/posts/1.jpg and the word
# `image` queued a file-upload probe against a plain JPEG GET (measured
# 2026-10-26, one of the six real-target suggestions). Structural rule: the
# probe belongs at the route that IS the upload surface — a segment that
# spells an upload verb (anywhere: /uploads/1.jpg, /account/avatar/9,
# /upload.php) or a route whose own last segment names the surface (/image,
# /files). A file served *under* such a directory is a read surface.
UPLOAD_VERB_WORDS = {"upload", "uploads", "attachment", "attachments",
                     "avatar", "avatars"}
# A final segment with one of these suffixes is a served file, not a route
# (`/resources/images/avatar.svg` names a picture, not an upload form).
STATIC_ASSET_SUFFIXES = frozenset({
    "jpg", "jpeg", "png", "gif", "svg", "webp", "ico", "bmp", "avif",
    "css", "js", "mjs", "map", "woff", "woff2", "ttf", "eot",
    "pdf", "zip", "gz", "mp3", "mp4", "webm",
})


def upload_surface_path(path: str) -> bool:
    """True when the path itself names an upload surface.

    `path` is a URL path (any query is ignored). A served file beneath an
    upload-shaped directory is not the surface: /image/scanme/posts/1.jpg is a
    JPEG GET, while /uploads/1.jpg (verb segment), /upload.php and /avatar are
    surfaces. The scan-time bridge asks this before queueing the probe.
    """
    lowered = str(path or "").split("?", 1)[0].lower()
    segments = [s for s in lowered.split("/") if s]
    if not segments:
        return False

    def stem(segment: str) -> str:
        head, dot, tail = segment.rpartition(".")
        if dot and tail.isalnum() and len(tail) <= 5:
            return head
        return segment

    def suffix(segment: str) -> str:
        _, dot, tail = segment.rpartition(".")
        return tail if dot and tail.isalnum() else ""

    stems = [stem(s) for s in segments]
    # A verb-shaped directory keeps the surface even when its child is a file
    # (/uploads/1.jpg is what an upload answered with).
    if any(s in UPLOAD_VERB_WORDS for s in stems[:-1]):
        return True
    # Otherwise the last segment decides: a served static file is a read
    # surface, an extensionless or script-named route is the surface itself.
    if suffix(segments[-1]) in STATIC_ASSET_SUFFIXES:
        return False
    return stems[-1] in UPLOAD_VERB_WORDS or stems[-1] in UPLOAD_PATH_WORDS


def check_upload_probe(finding: dict, inputs: dict,
                       project: Project) -> CheckResult:
    """Confirm a stored-HTML upload only from a direct read-back link.

    Precondition for `confirmed`: the POST is accepted AND the response (or
    the operator's `fetch_url`) names the stored object AND that exact URL
    returns 200 with the marker served as text/html. A guessed directory, a
    generic 200, or a fetch URL that does not carry the marker is not enough:
    the check returns inconclusive and asks for the exact stored URL. This is
    deliberately stricter than "no marker means no bug".
    """
    if str(inputs.get("confirm") or "") != "on":
        return CheckResult("error",
                           "second confirmation required: uploading drops one "
                           "inert .html marker file on the target",
                           "", finding["hostname"], _now())
    url = (inputs.get("url") or "").strip()
    field = (inputs.get("field") or "file").strip() or "file"
    fetch_url = (inputs.get("fetch_url") or "").strip()
    if not url:
        return CheckResult("error", "the upload endpoint URL is required", "",
                           finding["hostname"], _now())
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    from app.detection_probes import cookie_headers, unavailable
    request_headers = cookie_headers(inputs)
    extra_fields = json.loads(inputs.get("fields") or "{}")
    if (not isinstance(extra_fields, dict) or len(extra_fields) > 20 or
            any(not isinstance(k,str) or not isinstance(v,str) or len(k)>100 or len(v)>1000 or
                any(x in k for x in ('\r','\n','"')) for k,v in extra_fields.items())):
        return CheckResult("error", "fields must be a bounded JSON string map with safe names", "", host, _now())
    tag = uuid.uuid4().hex[:8]
    fname = f"udjat-{tag}.html"
    marker = f"udjat-upload-{tag}"
    boundary = f"----udjat{tag}"
    field_parts = "".join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k,v in extra_fields.items())
    body = (field_parts +
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{fname}"\r\n'
        "Content-Type: text/html\r\n\r\n"
        f"{marker}\r\n"
        f"--{boundary}--\r\n"
    ).encode()
    exchange_list: list[HTTPExchange] = []
    try:
        code, hdrs, resp_body = _http(
            "POST", url, headers={**request_headers, "Content-Type":
                                  f"multipart/form-data; boundary={boundary}"},
            body=body, follow_redirects=False, capture=exchange_list)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive",
                           f"upload request failed: {exc} — rerun", "",
                           host, _now())
    if unavailable(code, hdrs, resp_body):
        return CheckResult("inconclusive", "upload reached login/access/error gate; refresh session before drawing a conclusion", "", host, _now())
    if 400 <= code < 500:
        return replace(CheckResult(
            "not_found",
            f"the endpoint rejected the inert marker upload ({code}) — "
            "no upload surface indicated",
            f"POST {code}; filename={fname}", host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    candidate = fetch_url
    fetch_source = "operator" if candidate else ""
    if not candidate:
        loc = (hdrs.get("location") or "").strip()
        if loc:
            candidate = urllib.parse.urljoin(url, loc)
            fetch_source = "location"
        else:
            m = re.search(r'"(?:url|path|file|location)"\s*:\s*"([^"]+)"', resp_body)
            if m:
                candidate = m.group(1)
                fetch_source = "json"
            else:
                m = re.search(
                    r'(https?://[^\s"\'<>]*' + re.escape(fname) + r'|(?:\.\./|/)[\w./~%-]*' + re.escape(fname) + r')',
                    resp_body)
                if m:
                    candidate = m.group(1)
                    fetch_source = "body"
        if candidate and not candidate.lower().startswith(("http://", "https://")):
            if candidate.startswith("/"):
                candidate = urllib.parse.urljoin(url, candidate)
            else:
                candidate = urllib.parse.urljoin(url, candidate)
    if not candidate:
        return replace(CheckResult(
            "inconclusive",
            f"upload accepted ({code}) but no fetch-back URL was derivable — "
            "paste it in the fetch_url field to complete the check",
            f"POST {code}; filename={fname}", host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    try:
        scope.check_or_raise(candidate, project.project_dir)
    except PermissionError as exc:
        return replace(CheckResult(
            "inconclusive",
            f"fetch-back URL is out of scope ({exc}) — review manually",
            f"POST {code}; candidate={candidate[:120]}", host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    except ValueError as exc:
        return CheckResult("error", f"bad fetch-back URL: {exc}", "",
                           host, _now())
    if request_headers and urllib.parse.urlsplit(candidate)[:2] != urllib.parse.urlsplit(url)[:2]:
        return CheckResult("inconclusive", "cross-service upload fetch-back refused; session cookie withheld", "", host, _now())
    try:
        fb_code, fb_hdrs, fb_body = _http("GET", candidate, headers=request_headers,
                                          follow_redirects=False,
                                          capture=exchange_list)
    except (OSError, ValueError, TimeoutError) as exc:
        return replace(CheckResult(
            "inconclusive",
            f"fetch-back failed: {exc} — the marker may still have been "
            "stored; review manually",
            f"POST {code}; GET {candidate[:120]} failed", host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    if unavailable(fb_code, fb_hdrs, fb_body):
        return CheckResult("inconclusive", "fetch-back reached login/access/error gate; upload not verified", "", host, _now())
    served = fb_code == 200 and marker in fb_body
    content_type = (fb_hdrs.get("content-type") or "").lower()
    evidence = (f"POST {code}; GET {fb_code}; content-type="
                f"{content_type[:60] or 'none'}; filename={fname}; "
                f"fetch_source={fetch_source or 'none'}")
    if served and "text/html" in content_type:
        return replace(CheckResult(
            "confirmed",
            "stored upload served as text/html with the marker intact — "
            "stored-XSS upload surface (an inert marker was uploaded; no "
            "script was ever sent)",
            evidence, host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    if served:
        return replace(CheckResult(
            "not_found",
            "the marker fetched back but was not served as text/html — "
            "upload exists without the stored-HTML risk",
            evidence, host, _now()),
            request_line=exchange_list[-1].request_line,
            response_excerpt=exchange_list[-1].response_excerpt)
    return replace(CheckResult(
        "inconclusive",
        f"the upload marker was not retrievable ({fb_code}) — the POST may "
        "still have stored it, or the derived fetch URL may be wrong; paste "
        "the exact fetch_url and rerun before calling this a negative",
        evidence, host, _now()),
        request_line=exchange_list[-1].request_line,
        response_excerpt=exchange_list[-1].response_excerpt)


def check_iis_shortname(finding: dict, inputs: dict,
                        project: Project) -> CheckResult:
    host = finding["hostname"]
    url = (inputs.get("url") or "").strip().rstrip("/")
    if url:
        try:
            scope.check_or_raise(url, project.project_dir)
        except PermissionError as exc:
            return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
        except ValueError as exc:
            return CheckResult("error", f"bad URL: {exc}", "", host, _now())
    else:
        url = _base_url(host) or ""
        if not url:
            return CheckResult("error",
                               "no reachable base URL — pass the site root in "
                               "the url field", "", host, _now())
    exchanges: list[HTTPExchange] = []
    baseline_path = f"/udjat-missing-{uuid.uuid4().hex[:8]}.aspx"
    try:
        base_code, _, base_body = _http("GET", url + baseline_path,
                                        follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive",
                           f"baseline request failed: {exc} — rerun", "", host, _now())
    results: list[tuple[str, int, str]] = []
    for path in IIS_TILDE_PATHS:
        try:
            code, _, body = _http("GET", url + path, follow_redirects=False,
                                  capture=exchanges)
        except (OSError, ValueError, TimeoutError) as exc:
            return replace(CheckResult(
                "inconclusive", f"tilde probe {path} failed: {exc} — rerun",
                f"baseline={base_code}", host, _now()),
                request_line=exchanges[-1].request_line,
                response_excerpt=exchanges[-1].response_excerpt)
        results.append((path, code, body))
    codes = "; ".join([f"baseline={base_code}"]
                      + [f"{p} -> {c}" for p, c, _ in results])
    # A custom 404 that echoes the requested path makes every probe body
    # differ from the baseline by construction, so the differential was
    # permanently `inconclusive` on such servers (IIS-1). Strip each request's
    # own path from both bodies first; what remains is a real difference.
    norm_base = base_body.replace(baseline_path, "")
    differ = any(c != base_code or body.replace(path, "") != norm_base
                 for path, c, body in results)
    result = (CheckResult(
        "inconclusive",
        "8.3 shortname resolution possible: a tilde path answered differently "
        "from a definitely-missing file — custom 404 pages cause false "
        "positives; confirm the differential twice before rating it",
        codes, host, _now()) if differ else CheckResult(
        "not_found",
        "no tilde-path differential across the bounded probe (3 requests) — "
        "shortname resolution not indicated",
        codes, host, _now()))
    return replace(result, request_line=exchanges[-1].request_line,
                   response_excerpt=exchanges[-1].response_excerpt)


def check_price_tamper_reflect(finding: dict, inputs: dict,
                               project: Project) -> CheckResult:
    """A-37: bounded (2 requests) price-parameter reflect/compare probe.

    Sends the operator's URL once untouched and once with only the chosen
    price-family parameter replaced by a bounded canary amount, then compares
    the reflected amount with the operator-declared server-side total field.
    Detection only: no cart mutation, no checkout, redirects not followed.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    amount = (inputs.get("amount") or "0.01").strip()
    total_field = (inputs.get("total_field") or "").strip()
    if not url or not param:
        return CheckResult("error", "the endpoint URL and the price-family "
                           "parameter are required", "",
                           finding["hostname"], _now())
    if not re.fullmatch(r"\d{1,9}(?:\.\d{1,4})?", amount):
        return CheckResult("error", "amount must be a plain decimal number",
                           "", finding["hostname"], _now())
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "",
                           finding["hostname"], _now())
    tampered = _with_param(url, param, amount)
    exchanges: list[HTTPExchange] = []
    bodies = {}
    codes = {}
    for label, target in (("baseline", url), ("tampered", tampered)):
        try:
            code, _, body = _http("GET", target, follow_redirects=False,
                                  capture=exchanges)
        except (OSError, ValueError, TimeoutError) as exc:
            return CheckResult("inconclusive",
                               f"{label} request failed: {exc} — rerun", "",
                               finding["hostname"], _now())
        codes[label] = code
        bodies[label] = body or ""
    if not (200 <= codes["baseline"] < 300 and 200 <= codes["tampered"] < 300):
        return replace(CheckResult(
            "inconclusive",
            f"both responses must be 2xx (baseline={codes['baseline']}, "
            f"tampered={codes['tampered']}) — the page may need a session or "
            "POST flow; nothing was changed",
            f"baseline={codes['baseline']}; tampered={codes['tampered']}",
            host, _now()),
            request_line=exchanges[-1].request_line,
            response_excerpt=exchanges[-1].response_excerpt)
    reflection = amount in bodies["tampered"] and amount not in bodies["baseline"]

    def _json_total(body: str):
        try:
            payload = json.loads(body)
        except (ValueError, TypeError):
            return None
        if isinstance(payload, dict) and total_field in payload:
            from decimal import Decimal, InvalidOperation
            value = payload[total_field]
            if isinstance(value, bool) or not isinstance(value, (int, float, str)) or len(str(value)) > 40:
                return None
            try:
                number = Decimal(str(value))
                return number if number.is_finite() and abs(number) <= Decimal('1e15') else None
            except InvalidOperation:
                return None
        return None

    baseline_total = tampered_total = None
    if total_field:
        baseline_total = _json_total(bodies["baseline"])
        tampered_total = _json_total(bodies["tampered"])
    evidence_parts = [
        f"baseline={codes['baseline']}", f"tampered={codes['tampered']}",
        f"amount_reflected={reflection}"]
    if total_field:
        evidence_parts.append(
            f"server_total baseline={baseline_total!r} "
            f"tampered={tampered_total!r}")
    evidence = "; ".join(evidence_parts)[:EVIDENCE_CAP]
    if not reflection:
        return replace(CheckResult(
            "not_found",
            "the chosen price parameter did not reflect the canary amount in "
            "the tampered response (2 GETs, nothing changed)", evidence, host,
            _now()),
            request_line=exchanges[-1].request_line,
            response_excerpt=exchanges[-1].response_excerpt)
    if not total_field or baseline_total is None or tampered_total is None:
        return replace(CheckResult(
            "inconclusive",
            "the tampered amount is reflected in the client response; supply "
            "the JSON field that carries the server-side total to compare "
            "before rating this as price tampering", evidence, host, _now()),
            request_line=exchanges[-1].request_line,
            response_excerpt=exchanges[-1].response_excerpt)
    if tampered_total == baseline_total:
        return replace(CheckResult(
            "inconclusive",
            f"the response reflects amount {amount}, but the declared server total stayed unchanged; this is a display observation, not proof of trusted pricing",
            evidence, host, _now()), request_line=exchanges[-1].request_line,
            response_excerpt=exchanges[-1].response_excerpt)
    else:
        summary = (f"the declared server total changed ({baseline_total!r} -> {tampered_total!r}); "
                   "candidate only: independent amounts and an authoritative operation "
                   "are required to establish trusted pricing")
    return replace(CheckResult("inconclusive", summary, evidence, host, _now()),
                   request_line=exchanges[-1].request_line,
                   response_excerpt=exchanges[-1].response_excerpt)


def check_price_tamper_accepted(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    """Does the server compute the charged total from a client-supplied price?

    Three requests: one GET to read the form, then two POSTs — the untouched
    form values, and the same form with only the price-family field replaced by
    a tiny decimal. Confirmation needs the server-rendered total to fall to the
    tampered price while both responses are 2xx. No checkout is followed, no
    order is stored by this check; the page's own response is the evidence.
    The POSTs pass through the shared mutation gate.
    """
    from app.detection_probes import FormPage, cookie_headers, unavailable
    url = (inputs.get("url") or "").strip()
    price_param = (inputs.get("price_param") or "ticket_price").strip()
    quantity_param = (inputs.get("quantity_param") or "ticket_quantity").strip()
    total_label = (inputs.get("total_label") or "Total amount").strip()
    canary = (inputs.get("canary_price") or "0.01").strip()
    if not url:
        return CheckResult("error", "the order page URL is required", "",
                           finding.get("hostname") or "", _now())
    if not re.fullmatch(r"\d{1,9}(?:\.\d{1,4})?", canary):
        return CheckResult("error", "canary_price must be a plain decimal number",
                           "", finding.get("hostname") or "", _now())
    try:
        fields = json.loads(inputs.get("fields") or "{}")
    except (TypeError, ValueError):
        return CheckResult("error", "fields must be a small JSON string map", "",
                           finding.get("hostname") or "", _now())
    if (not isinstance(fields, dict) or len(fields) > 20
            or any(not isinstance(v, str) for v in fields.values())):
        return CheckResult("error", "fields must be a small JSON string map", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    try:
        headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", str(exc), "", host, _now())
    bound = bool(headers)
    if not headers:
        session_cookie = _bound_session_cookie(project, url)
        if session_cookie:
            headers = {"Cookie": session_cookie}
            bound = True
    try:
        code, hdrs, body = _http("GET", url, headers=headers,
                                 follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"baseline failed: {exc} — rerun",
                           "", host, _now())
    if unavailable(code, hdrs, body):
        return CheckResult("inconclusive",
                           "the page answered a login/redirect/access gate; "
                           "the order form is unavailable", "", host, _now())
    try:
        page = FormPage(body)
    except Exception:  # noqa: BLE001 - parser failure is not a verdict
        page = None
    form = None
    if page is not None:
        for candidate in page.forms:
            names = {str(f.get("name") or "") for f in candidate.get("fields") or []}
            if (candidate.get("method") == "POST"
                    and price_param in names and quantity_param in names):
                form = candidate
                break
    if form is None:
        return CheckResult("inconclusive",
                           f"no POST form carries both {price_param!r} and "
                           f"{quantity_param!r}; nothing was submitted", "", host, _now())
    action = urllib.parse.urljoin(url, form.get("action") or url)
    if urllib.parse.urlsplit(action)[:2] != urllib.parse.urlsplit(url)[:2]:
        return CheckResult("error", "the form action crosses service; credentials "
                           "withheld", "", host, _now())
    try:
        scope.check_or_raise(action, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
    values = {str(f.get("name")): str(f.get("value") or "")
              for f in form.get("fields") or [] if str(f.get("name") or "")}
    values.update(fields)
    original_price = values.get(price_param, "")
    if not original_price:
        return CheckResult("inconclusive", "the form has no readable original "
                           "price; nothing was submitted", "", host, _now())

    def _post(price: str):
        payload = dict(values)
        payload[price_param] = price
        payload.setdefault(quantity_param, "1")
        return _http("POST", action,
                     headers=headers | {"Content-Type": "application/x-www-form-urlencoded"},
                     body=urllib.parse.urlencode(payload).encode(),
                     follow_redirects=False, reason="price tamper acceptance probe")

    def _total(text: str):
        match = re.search(re.escape(total_label)
                          + r"[^0-9\-]{0,100}(-?\d+(?:[.,]\d{1,4})?)",
                          text or "", re.I)
        if not match:
            return None
        try:
            return float(match.group(1).replace(",", "."))
        except ValueError:
            return None

    try:
        bcode, bh, bbody = _post(original_price)
        pcode, ph, pbody = _post(canary)
    except PermissionError as exc:
        return CheckResult("inconclusive",
                           f"the mutation gate refused the POST: {exc}", "", host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"POST failed: {exc} — rerun", "", host, _now())
    baseline_total = _total(bbody)
    probe_total = _total(pbody)
    evidence = (f"baseline={bcode}; probe={pcode}; price_param={price_param}; "
                f"quantity_param={quantity_param}; original_price={original_price[:20]}; "
                f"canary_price={canary}; total baseline={baseline_total!r} "
                f"probe={probe_total!r}; cookie={'session' if bound else 'none'}")
    if not (200 <= bcode < 300 and 200 <= pcode < 300) or unavailable(pcode, ph, pbody):
        return CheckResult("inconclusive",
                           "both order responses must be 2xx; the form may need a "
                           "session or reject the mutation", evidence, host, _now())
    if baseline_total is None or probe_total is None:
        return CheckResult("inconclusive",
                           f"the server total was not readable from both responses "
                           f"(label {total_label!r}); no pricing verdict", evidence, host, _now())
    if baseline_total > 0 and 0 < probe_total < baseline_total * 0.5:
        return CheckResult("confirmed",
                           f"the server computed the charged total from the "
                           f"client-supplied {price_param!r} "
                           f"({baseline_total:g} -> {probe_total:g}); client-"
                           "controlled pricing accepted (one order response, no "
                           "checkout followed)", evidence, host, _now(),
                           request_line=f"POST {action}",
                           response_excerpt=evidence[:EXCERPT_CAP])
    if baseline_total == probe_total:
        return CheckResult("not_found",
                           "the tampered price did not change the server total; "
                           "the price field is not trusted here", evidence, host, _now())
    return CheckResult("inconclusive",
                       "the totals differ but not in the client-price direction; "
                       "read the raw evidence before rating this", evidence, host, _now())


def _validated_cookie_header(raw: str) -> str:
    if not raw or len(raw) > 8192 or "\r" in raw or "\n" in raw:
        raise ValueError("cookies must be a single bounded header line (a=1; b=2)")
    pairs = sessions.parse_cookies(raw)
    return sessions.cookie_header(pairs)


def check_session_invalidation(finding: dict, inputs: dict, project: Project) -> CheckResult:
    """Replay an old own-account session against a private canary and controls."""
    url = (inputs.get('url') or '').strip()
    marker = (inputs.get('protected_marker') or '').strip()
    if inputs.get('confirm') not in ('on','true','1','yes'):
        return CheckResult('error','separate confirmation is required for old-session replay','',finding['hostname'],_now())
    try:
        old_header = _validated_cookie_header(inputs.get('old_cookie') or '')
        new_header = _validated_cookie_header(inputs.get('new_cookie') or '')
        if set(sessions.parse_cookies(old_header)) == set(sessions.parse_cookies(new_header)):
            raise ValueError('old and new cookies must be different')
        host = _checked_host(url,project,finding['hostname'])
    except (ValueError,PermissionError) as exc:
        return CheckResult('error',f'session replay refused: {exc}','',finding['hostname'],_now())
    if not 8 <= len(marker) <= 200 or '\r' in marker or '\n' in marker:
        return CheckResult('error','provide a unique protected_marker (8–200 characters) visible only to your authenticated test account','',host,_now())
    from app.runtime import current
    ctx = current.get()
    if ctx is not None:
        ctx.update(request_cap=3,request_count=0)
    exchanges: list[HTTPExchange] = []
    observations = {}

    def result(verdict,summary):
        evidence = '; '.join(f'{label}_http={row[0]}; {label}_canary={row[1]}' for label,row in observations.items())
        sample = exchanges[-1] if exchanges else None
        secrets = _input_secrets(inputs)
        return CheckResult(verdict,summary,evidence,host,_now(),
            request_line=_redact(sample.request_line,secrets) if sample else '',
            response_excerpt=_redact(sample.response_excerpt,secrets) if sample else '')

    for label,header in [('anonymous',''),('post_change',new_header),('pre_change',old_header)]:
        try:
            code,headers,body = _http('GET',url,headers={'Cookie':header} if header else {},
                follow_redirects=False,capture=exchanges)
        except (OSError,ValueError,TimeoutError):
            return result('inconclusive',f'{label} transport failed; session invalidation is unverified')
        seen = marker in (body or '')
        observations[label] = (code,seen)
        if code==429 or code>=500:
            return result('inconclusive','service disturbance; session replay stopped')
        if label=='anonymous' and seen:
            return result('inconclusive','protected canary is visible anonymously; this endpoint cannot prove session invalidation')
        if label=='post_change' and (not 200<=code<300 or not seen):
            return result('inconclusive','post-change session did not reach the protected canary; refresh the session/marker')
        if label=='pre_change':
            if 200<=code<300 and seen:
                return result('confirmed','the old session still accesses the protected canary after the declared account change')
            location=(headers.get('location') or '')
            login_redirect=code in (301,302,303,307,308) and any(x in location.lower() for x in ('login','signin','auth'))
            if not seen and (code in (401,403,404) or login_redirect):
                return result('not_found','the old session did not retrieve this protected canary; access was rejected'+(' by the login flow' if login_redirect else ''))
    return result('inconclusive','old-session response lacked the canary without a clear denial; HTTP 200 alone is not authentication proof')


_XFO_DENY_RE = re.compile(r"(?i)\b(?:deny|sameorigin|allow-from)\b")
_FRAME_ANCESTORS_RE = re.compile(r"(?i)(?:^|;)\s*frame-ancestors\s+([^;]+)")


def _frame_ancestors(csp: str) -> str:
    """The frame-ancestors directive value, or '' when the policy has none."""
    match = _FRAME_ANCESTORS_RE.search(csp or "")
    return match.group(1).strip() if match else ""


def check_frame_protection(finding: dict, inputs: dict,
                           project: Project) -> CheckResult:
    """Is this HTML page framable from a cross-origin page? One header-only GET.

    The claim under test is an ABSENCE (no X-Frame-Options, no CSP
    frame-ancestors), so the verdict needs a response that can carry headers at
    all: a redirect, a login/error gate, an empty body or a non-HTML document is
    `inconclusive`, never "frameable". The page is not framed, rendered or
    clicked, and no browser is started.

    An unrecognised X-Frame-Options value is also `inconclusive`: browsers differ
    on how they treat it, so "the header is there but useless" is not provable
    from headers alone.
    """
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the HTML page URL is required", "",
                           finding["hostname"], _now())
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "",
                           finding["hostname"], _now())
    from app.detection_probes import cookie_headers, unavailable
    request_headers = cookie_headers(inputs)
    if not request_headers:
        # Judge the same page the crawl saw when a session is bound.  Without
        # this, an authenticated finding (200 in capture) was re-fetched
        # anonymously, answered a login redirect, and came back inconclusive.
        bound = _bound_session_cookie(project, url)
        if bound:
            request_headers = {"Cookie": bound}
    try:
        code, hdrs, body = _http("GET", url, headers=request_headers,
                                 follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    if unavailable(code, hdrs, body, login_is_gate=False):
        return CheckResult(
            "inconclusive",
            "the page answered with a redirect/access gate or a non-page body; "
            "framing cannot be judged from it", "", host, _now())
    xfo = (hdrs.get("x-frame-options") or "").strip()
    csp = hdrs.get("content-security-policy") or ""
    ancestors = _frame_ancestors(csp)
    ctype = (hdrs.get("content-type") or "").lower()
    evidence = (f"status={code}; content-type={ctype[:60]!r}; "
                f"x-frame-options={xfo[:80]!r}; frame-ancestors={ancestors[:80]!r}")
    excerpt = (f"HTTP {code}\ncontent-type: {ctype[:80]}\n"
               f"x-frame-options: {xfo[:80]}\n"
               f"content-security-policy: {csp[:200]}")

    def _answer(verdict: str, summary: str) -> CheckResult:
        return CheckResult(verdict, summary, evidence[:EVIDENCE_CAP], host,
                           _now(), request_line=f"GET {url}",
                           response_excerpt=excerpt[:EXCERPT_CAP])

    if not 200 <= code < 300:
        return _answer("inconclusive",
                       f"HTTP {code} is not a page that can be judged for framing")
    if "html" not in ctype:
        return _answer("inconclusive",
                       f"content-type {ctype!r} is not an HTML document")
    if not body.strip():
        return _answer("inconclusive", "the HTML response was empty")
    if xfo and not _XFO_DENY_RE.search(xfo):
        return _answer(
            "inconclusive",
            f"x-frame-options {xfo[:40]!r} is not a value this check can judge")
    if xfo:
        return _answer("not_found",
                       f"the page declares {xfo[:40]!r}, so a cross-origin iframe "
                       "is refused")
    if ancestors and "*" not in ancestors:
        return _answer("not_found",
                       f"CSP frame-ancestors {ancestors[:40]!r} refuses an "
                       "arbitrary cross-origin frame")
    if ancestors:
        return _answer("confirmed",
                       "clickjacking exposure: frame-ancestors allows any origin "
                       "and no X-Frame-Options is set")
    return _answer(
        "confirmed",
        "clickjacking exposure: no X-Frame-Options and no CSP frame-ancestors, so "
        "a cross-origin iframe can render this page (headers only; the page was "
        "never framed or clicked)")


_CSRF_TOKEN_RE = re.compile(
    r"(?i)(?:csrf|xsrf|authenticity|__requestverificationtoken)"
    r"|(?:^|[_-])nonce(?:$|[_-])|^token$")
_SAMESITE_RE = re.compile(r"(?i)samesite\s*=\s*([a-z]+)")
_CSRF_SAFE_SAMESITE = frozenset({"strict", "lax"})


def _csrf_token_fields(fields: list) -> list[str]:
    """Names of the anti-CSRF fields a form declares (names only, no values)."""
    names = []
    for field in fields or []:
        name = str((field or {}).get("name") or "").strip()
        if name and _CSRF_TOKEN_RE.search(name):
            names.append(name)
    return names


def check_csrf_surface(finding: dict, inputs: dict,
                       project: Project) -> CheckResult:
    """Does a state-changing form lack BOTH an anti-CSRF field and SameSite?

    Read-only: one GET, nothing submitted, no token dropped from a real request
    and no account touched. The claim is an ABSENCE (no token field, no
    SameSite), so the response must be a page that actually carries a
    state-changing form: a redirect, a login gate, a non-HTML document or a
    page with no POST form is `inconclusive`, never "vulnerable". GET forms are
    not judged — a cookie-less cross-site GET is a different claim.
    """
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the page URL is required", "",
                           finding["hostname"], _now())
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "",
                           finding["hostname"], _now())
    from app.detection_probes import FormPage, cookie_headers, unavailable
    try:
        request_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", str(exc), "", finding["hostname"], _now())
    try:
        code, hdrs, body = _http("GET", url, headers=request_headers,
                                 follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    if unavailable(code, hdrs, body):
        return CheckResult(
            "inconclusive",
            "the page answered with a login/redirect/access gate; its form cannot "
            "be judged", "", host, _now())
    ctype = (hdrs.get("content-type") or "").lower()
    if "html" not in ctype:
        return CheckResult("inconclusive",
                           f"content-type {ctype!r} is not an HTML document",
                           "", host, _now())
    forms = FormPage(body).forms
    posts = [f for f in forms if (f.get("method") or "GET").upper() == "POST"]
    tokenized = [_csrf_token_fields(f.get("fields")) for f in posts]
    guarded = sum(1 for names in tokenized if names)
    samesite = sorted(set(_SAMESITE_RE.findall(hdrs.get("set-cookie") or "")))
    samesite = [value.lower() for value in samesite]
    evidence = (f"status={code}; forms={len(forms)}; post_forms={len(posts)}; "
                f"tokenized_forms={guarded}; anti_csrf_fields="
                f"{sorted({n for names in tokenized for n in names})}; "
                f"samesite={samesite or 'absent'}")

    def _answer(verdict: str, summary: str) -> CheckResult:
        return CheckResult(verdict, summary, evidence[:EVIDENCE_CAP], host,
                           _now(), request_line=f"GET {url}",
                           response_excerpt=evidence[:EXCERPT_CAP])

    if not posts:
        return _answer(
            "inconclusive",
            "the page carries no POST form; a CSRF surface cannot be judged here")
    if guarded == len(posts):
        return _answer(
            "not_found",
            "every state-changing form carries an anti-CSRF field, so a "
            "cross-site request cannot be replayed from a token-less page")
    if any(value in _CSRF_SAFE_SAMESITE for value in samesite):
        return _answer(
            "not_found",
            f"the session cookie is SameSite={samesite[0]}, which withholds it "
            "from a cross-site POST")
    return _answer(
        "confirmed",
        f"{len(posts) - guarded} of {len(posts)} state-changing form(s) declare no "
        "anti-CSRF field and the session cookie carries no SameSite attribute; "
        "nothing was submitted — the finding is the missing control, not a "
        "replayed request")


def check_log_injection(finding: dict, inputs: dict,
                        project: Project) -> CheckResult:
    """Detect newline-forging into a rendered log/audit view.

    Two form submissions differ only in a newline + random marker.  A finding
    needs a log-shaped container (pre/code/textarea or log/audit wording), the
    baseline to lack the marker, and the probe to render it after a newline or
    an inserted ``<br>``.  Plain reflection, a gate, and a page without a log
    container are never confirmed.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "message").strip()
    host = finding.get("hostname") or ""
    if not url or not param:
        return CheckResult("error", "the log-view URL and the input field are required",
                           "", host, _now())
    if len(param) > 80 or any(ch in param for ch in ("\r", "\n")):
        return CheckResult("error", "a bounded field name is required", "", host, _now())
    try:
        extra = json.loads(inputs.get("fields") or "{}")
    except (ValueError, TypeError):
        return CheckResult("error", "fields must be a JSON object", "", host, _now())
    if not isinstance(extra, dict):
        return CheckResult("error", "fields must be a JSON object", "", host, _now())
    try:
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", host, _now())
    from app.detection_probes import cookie_headers, unavailable
    try:
        request_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", str(exc), "", host, _now())
    marker = f"UDJAT-LOG-{random.randrange(10**11, 10**12)}"
    base_value = "udjat-log-baseline"
    probe_value = f"udjat{chr(10)}{marker}"
    exchanges: list[HTTPExchange] = []

    def send(value: str) -> tuple[int, str]:
        fields = dict(extra)
        fields[param] = value
        body = urllib.parse.urlencode(fields).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded", **request_headers}
        code, hdrs, resp = _http("POST", url, body=body, headers=headers,
                                 follow_redirects=False, capture=exchanges)
        if unavailable(code, hdrs, resp or ""):
            raise PermissionError("gate")
        return code, resp or ""

    try:
        base_code, base_body = send(base_value)
        probe_code, probe_body = send(probe_value)
    except PermissionError:
        return CheckResult("inconclusive",
                           "one of the responses is a login/redirect/access gate",
                           f"marker={marker}", host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun",
                           f"marker={marker}", host, _now())
    container = re.compile(
        r"(?is)<(?:pre|code|textarea)\b|\b(?:logger|audit|timestamp)\b")
    has_container = bool(container.search(base_body) or container.search(probe_body))
    base_has = marker in base_body
    probe_has = marker in probe_body
    forged_line = bool(re.search(rf"(?:\n|<br\s*/?>)\s*{re.escape(marker)}", probe_body,
                                 re.I))
    evidence = (f"baseline={base_code} marker={base_has}; probe={probe_code} "
                f"marker={probe_has}; forged_line={forged_line}; "
                f"log_container={has_container}; sent=2")
    sample = exchanges[-1] if exchanges else None
    if base_has:
        return CheckResult("not_found",
                           "the baseline already contains the marker; reflection cannot "
                           "be separated from injection", evidence, host, _now())
    if not has_container:
        return CheckResult("inconclusive",
                           "the response does not look like a rendered log/audit view; "
                           "log forging cannot be judged", evidence, host, _now())
    if 200 <= probe_code < 300 and probe_has and forged_line:
        return CheckResult(
            "confirmed",
            "a newline + marker value was rendered as a separate line inside a "
            "log/audit view, while the baseline did not contain it",
            evidence, host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=sample.response_excerpt if sample else "")
    return CheckResult("not_found",
                       "the marker was not rendered on a forged line in a log view",
                       evidence, host, _now(),
                       request_line=sample.request_line if sample else "",
                       response_excerpt=sample.response_excerpt if sample else "")


_PHPINFO_FUNCTION_MARKERS = ("phpinfo()", "php credits")
_PHPINFO_STRUCTURE = ("php version", "loaded configuration file",
                      "allow_url_fopen", "zend engine version")


def check_phpinfo_page(finding: dict, inputs: dict,
                       project: Project) -> CheckResult:
    """Is this route a rendered phpinfo() report? One GET, structure only.

    A page that merely mentions PHP is not phpinfo: confirmation needs the
    function marker (or the Credits block), the PHP Version heading and at least
    one directive row. No configuration value is ever quoted in evidence, and a
    soft-404 that returns 200 with unrelated HTML is `not_found`.
    """
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the phpinfo route URL is required", "",
                           finding["hostname"], _now())
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "",
                           finding["hostname"], _now())
    from app.detection_probes import cookie_headers
    try:
        request_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", str(exc), "", finding["hostname"], _now())
    try:
        code, hdrs, body = _http("GET", url, headers=request_headers,
                                 follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    low = (body or "").lower()
    function_marker = any(marker in low for marker in _PHPINFO_FUNCTION_MARKERS)
    version_heading = "php version" in low
    directives = sum(1 for marker in _PHPINFO_STRUCTURE if marker in low)
    ctype = (hdrs.get("content-type") or "").lower()
    evidence = (f"status={code}; content-type={ctype[:40]!r}; "
                f"function_marker={'yes' if function_marker else 'no'}; "
                f"version_heading={'yes' if version_heading else 'no'}; "
                f"structure_markers={directives}; configuration values not quoted")

    def _answer(verdict: str, summary: str) -> CheckResult:
        return CheckResult(verdict, summary, evidence[:EVIDENCE_CAP], host,
                           _now(), request_line=f"GET {url}",
                           response_excerpt=evidence[:EXCERPT_CAP])

    if 200 <= code < 300:
        if function_marker and version_heading and directives >= 2:
            return _answer(
                "confirmed",
                "a phpinfo() report is rendered here: function marker, PHP Version "
                "heading and directive rows are present; no value was read further")
        if function_marker or version_heading:
            return _answer(
                "inconclusive",
                "the page names PHP but lacks the phpinfo structure "
                "(marker + version heading + directive rows)")
        return _answer("not_found",
                       "HTTP 200 without phpinfo structure — a soft-404 or an "
                       "unrelated page")
    if code in (401, 403):
        return _answer("not_found", f"HTTP {code} — the route is access-controlled")
    if code in (404, 410):
        return _answer("not_found", f"HTTP {code} — no such path is served")
    if 300 <= code < 400:
        return _answer(
            "inconclusive",
            f"HTTP {code} redirect; the destination was not followed")
    return _answer("inconclusive",
                   f"HTTP {code}; a failed probe is not evidence — rerun")


def _bound_session_cookie(project: Project, url: str) -> str:
    """The bound session's Cookie header for this URL's host, or "".

    A second-order sink usually sits behind the same login the crawl used, and
    demanding the operator paste the cookie again turned a working session into
    a false `inconclusive` ("login/access gate") — measured 2026-11-11 on PracticeB's
    `/htmli_stored.php`, which that same bound session read without trouble.
    Pasted material still wins; this is only the fallback when none is given.
    """
    from app.runtime import current

    if project is None:
        return ""
    try:
        ctx = current.get() or {}
    except LookupError:                      # no bound run at all
        return ""
    name = str(ctx.get("session") or "").strip()
    if not name:
        return ""
    try:
        return sessions.jar_for(project, name,
                                urllib.parse.urlsplit(url).netloc) or ""
    except Exception:                        # unknown session or unbound host
        return ""


def check_second_order_sink(finding: dict, inputs: dict,
                            project: Project) -> CheckResult:
    """Did an ALREADY-STORED value reappear unescaped in a different sink?

    Two modes, both bounded and audited:

    * ``read`` (default, backward compatible): the operator already stored a
      value and names the consuming page and the exact marker. One GET reads
      that page. A marker echoed from our own request is refused, so the
      finding can only come from storage.
    * ``write``: one explicitly confirmed POST stores a fresh random canary in
      the suggested field, then read-only GETs look for that exact canary on
      every same-service endpoint the same discovery recorded. The write is
      only a canary; no exploit payload, no deletion, no credential change.
    """
    mode = (inputs.get("mode") or "read").strip().lower()
    if mode == "write":
        return _second_order_canary_write(finding, inputs, project)
    if mode != "read":
        return CheckResult("error", "mode must be read or write", "",
                           finding["hostname"], _now())
    return _second_order_read(finding, inputs, project)


# A write-mode second-order probe is deliberately bounded: exactly one POST
# (the canary) and at most this many read-only sink GETs. A larger sink list
# is not worth the request budget; the operator can name the important sinks
# explicitly in `sinks`.
SECOND_ORDER_SINK_CAP = 20
_SECOND_ORDER_STATIC_SUFFIXES = frozenset({
    "jpg", "jpeg", "png", "gif", "svg", "webp", "ico", "bmp", "avif",
    "css", "js", "mjs", "map", "woff", "woff2", "ttf", "eot",
    "pdf", "zip", "gz", "mp3", "mp4", "webm",
})
_SECOND_ORDER_SKIP_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:log-?out|sign-?out|delete|remove)(?:$|[/?.#])")
_SECOND_ORDER_UNSAFE_FIELD_RE = re.compile(
    r"(?i)(?:^|[_-])(?:password|passwd|passphrase|secret|token|csrf|xsrf|"
    r"api[_-]?key|authorization|credential)(?:$|[_-])")
_SECOND_ORDER_AUTH_FIELD_RE = re.compile(
    r"(?i)(?:sec(?:urity)?[_-]?question|question|answer|otp|mfa|2fa|"
    r"recovery|passcode|(?:^|[_-])pin(?:$|[_-]))")
_SECOND_ORDER_PROGRESS_FIELD_RE = re.compile(
    r"(?i)(?:flag|success(?:message)?|confirm|progress|completed|score|points|"
    r"answer|result|number|network_?num)")
_SECOND_ORDER_SECRET_FIELD_RE = re.compile(
    r"(?i)(?:^|[_-])secret(?:$|[_-])|secret(?:text|key|value|code|data)")
_SECOND_ORDER_CONTENT_FIELD_RE = re.compile(
    r"(?i)(?:comment|message|review|feedback|bio|biography|note|description|"
    r"content|body|text|summary|title|post|article|address|about|signature|"
    r"nickname|subject)")
# A storage POST writes a record; auth/validation endpoints decide pass/fail.
# This gate runs before the POST (and before the form GET when the URL itself
# names one of those endpoints), so a lesson assignment or account-recovery
# form can never receive the canary.
_SECOND_ORDER_NON_STORAGE_ACTION_RE = re.compile(
    r"(?i)(?:^|[/_.-])(?:auth|login|logout|signin|signout|verify|password|"
    r"passwd|reset|register|registration)(?:$|[/_.-])|validation|restrictions?")


def _second_order_headers(inputs: dict, project: Project,
                          url: str) -> tuple[dict[str, str], str]:
    """Cookie header for this exact service, plus a value-free source label."""
    from app.detection_probes import cookie_headers

    headers = cookie_headers(inputs)
    if headers:
        return headers, "input"
    bound = _bound_session_cookie(project, url)
    if bound:
        return {"Cookie": bound}, "session"
    return {}, "none"


def _second_order_extra_fields(inputs: dict) -> dict[str, str]:
    """Operator-supplied form/JSON fields: a small, safe string map."""
    raw = inputs.get("fields") or "{}"
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"fields must be a JSON object: {exc}") from exc
    if not isinstance(data, dict) or len(data) > 30:
        raise ValueError("fields must be a JSON object with at most 30 entries")
    out: dict[str, str] = {}
    for key, value in data.items():
        name = str(key).strip()
        if not name or len(name) > 100 or any(c in name for c in "\r\n\""):
            raise ValueError("fields contains an unsafe field name")
        if not isinstance(value, str) or len(value) > 2000:
            raise ValueError("fields values must be strings of at most 2000 characters")
        out[name] = value
    return out


def _second_order_canary(field: str, field_type: str) -> str:
    """A fresh value shaped for the slot so a normal app will store it."""
    tag = "udjat-so-" + uuid.uuid4().hex[:12]
    kind = (field_type or "").lower()
    name = (field or "").lower()
    if kind == "email" or re.search(r"(?:^|_)(?:e?mail)(?:$|_)", name):
        return f"{tag}@example.invalid"
    if kind == "url" or name in {
            "url", "uri", "link", "redirect", "next", "return",
            "continue", "callback", "webhook"}:
        return f"https://example.invalid/{tag}"
    return tag


def _second_order_write_rejected(code: int, headers: dict, body: str) -> bool:
    """A 2xx is not acceptance if the application marks the write as failed.

    Some endpoints answer 200 with a JSON failure envelope (for example
    `lessonCompleted: false` plus a parse exception). Scanning sinks after
    that would turn an application-level rejection into a misleading
    inconclusive. Only explicit boolean failure markers and a non-empty
    `error`/exception message are treated as rejection; an unknown body stays
    accepted so the normal sink scan remains possible.
    """
    if not 200 <= code < 300 or not body:
        return False
    ctype = str((headers or {}).get("content-type") or "").lower()
    if "json" not in ctype:
        return False
    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    for key in ("success", "ok", "completed", "lessonCompleted"):
        if data.get(key) is False:
            return True
    if data.get("error"):
        return True
    feedback = str(data.get("feedback") or "")
    return "exception" in feedback.lower() or "failed" in feedback.lower()


def _second_order_form_values(url: str, field: str, headers: dict[str, str],
                              exchanges: list[HTTPExchange]) -> tuple[
                                  str, dict[str, str], str, bool]:
    """Read the POST form, if this URL serves one.

    Returns (action, values, field_type, form_found). A GET page that needs a
    session and answers a login gate is not fatal: the operator may have named
    the POST target directly and supplied its fields. A unique canary means no
    baseline request is needed here.
    """
    from app.detection_probes import FormPage, unavailable

    action = url
    values: dict[str, str] = {}
    field_type = ""
    form_found = False
    try:
        code, hdrs, body = _http("GET", url, headers=headers,
                                 follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError):
        return action, values, field_type, form_found
    if unavailable(code, hdrs, body) or not 200 <= code < 300:
        return action, values, field_type, form_found
    try:
        forms = FormPage(body).forms
    except Exception:  # noqa: BLE001 - parser failure is not a verdict
        return action, values, field_type, form_found
    form = next((candidate for candidate in forms
                 if candidate.get("method") == "POST"
                 and any(str(item.get("name") or "") == field
                         for item in candidate.get("fields") or ())), None)
    if form is None:
        return action, values, field_type, form_found
    form_found = True
    candidate_action = urllib.parse.urljoin(url, str(form.get("action") or ""))
    if (urllib.parse.urlsplit(candidate_action)[:2]
            == urllib.parse.urlsplit(url)[:2]):
        action = candidate_action
    for item in form.get("fields") or ():
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        kind = str(item.get("type") or ("submit" if item.get("tag") == "button"
                                         else "text")).lower()
        if name == field:
            field_type = kind
            continue
        if kind in ("checkbox", "radio") and "checked" not in item:
            continue
        values.setdefault(name, str(item.get("value") or ""))
    return action, values, field_type, form_found


def _second_order_sink_urls(project: Project, finding: dict, action: str,
                            inputs: dict) -> list[str]:
    """Explicit sinks first; otherwise every same-service discovered GET page.

    The discovery's own endpoint inventory is the source, so this is general:
    no route, lesson name or parameter name is invented. Query strings are kept
    because they identify the exact discovered page, but the canary is never
    added to one.
    """
    target = urllib.parse.urlsplit(action)
    if target.scheme not in ("http", "https") or not target.hostname:
        raise ValueError("the write URL must be absolute http(s)")

    def _service(parts) -> tuple[str, str, int]:
        return (str(parts.scheme).lower(), str(parts.hostname).lower(),
                parts.port or (443 if parts.scheme == "https" else 80))

    target_service = _service(target)
    explicit = [part.strip() for part in re.split(
        r"[\r\n,]+", str(inputs.get("sinks") or "")) if part.strip()]
    urls: list[str] = []
    seen: set[str] = set()

    def add(candidate: str, *, must_scope: bool = True) -> None:
        candidate = candidate.strip()
        if not candidate or candidate in seen:
            return
        parts = urllib.parse.urlsplit(candidate)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"sink is not an absolute http(s) URL: {candidate[:120]}")
        if _service(parts) != target_service:
            raise ValueError("sink crosses service; credentials are withheld")
        if _SECOND_ORDER_SKIP_PATH_RE.search(parts.path or "/"):
            return
        if must_scope:
            scope.check_or_raise(candidate, project.project_dir)
        seen.add(candidate)
        urls.append(candidate)

    for candidate in explicit:
        add(candidate)
    if explicit:
        return urls[:SECOND_ORDER_SINK_CAP]

    scan_id = finding.get("scan_id")
    try:
        scan_id = int(scan_id) if scan_id is not None else None
    except (TypeError, ValueError):
        scan_id = None
    try:
        rows = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError, sqlite3.Error):
        rows = []
    # The write target itself is a valid reading sink (a profile page often
    # posts to the same route it renders). Put it first so the cap can never
    # drop the only page we know is related to the write.
    try:
        add(action)
    except ValueError:
        pass
    for row in rows:
        if str(row.get("hostname") or "").lower() != target.hostname.lower():
            continue
        if str(row.get("resolution") or "resolved") != "resolved":
            continue
        if str(row.get("method") or "GET").upper() not in ("GET", ""):
            continue
        origin = str(row.get("origin") or "")
        try:
            origin_parts = urllib.parse.urlsplit(origin)
        except ValueError:
            continue
        if _service(origin_parts) != target_service:
            continue
        path = str(row.get("full_path") or row.get("path") or "/")
        suffix = path.split("?", 1)[0].rsplit(".", 1)[-1].lower()
        if "." in path.split("?", 1)[0] and suffix in _SECOND_ORDER_STATIC_SUFFIXES:
            continue
        try:
            add(origin + path, must_scope=False)
        except ValueError:
            continue
        if len(urls) >= SECOND_ORDER_SINK_CAP:
            break
    return urls[:SECOND_ORDER_SINK_CAP]


def _second_order_canary_write(finding: dict, inputs: dict,
                               project: Project) -> CheckResult:
    """One approved canary write, then bounded read-only sink checks."""
    from app.detection_probes import unavailable

    url = (inputs.get("url") or "").strip()
    field = (inputs.get("field") or "").strip()
    if not url:
        return CheckResult("error", "the storage endpoint URL is required", "",
                           finding["hostname"], _now())
    if not field or len(field) > 100 or any(c in field for c in "\r\n"):
        return CheckResult("error", "the storage field name is required and must be a single line",
                           "", finding["hostname"], _now())
    if _SECOND_ORDER_UNSAFE_FIELD_RE.search(field):
        return CheckResult(
            "error",
            "refusing a credential/token field: the canary write must not "
            "change a password, secret or anti-CSRF value",
            "", finding["hostname"], _now())
    if _SECOND_ORDER_AUTH_FIELD_RE.search(field):
        return CheckResult(
            "error",
            "refusing an authentication question/answer/OTP field: storage "
            "there changes account recovery, not a content sink",
            "", finding["hostname"], _now())
    if _SECOND_ORDER_SECRET_FIELD_RE.search(field):
        return CheckResult(
            "error",
            "refusing a secret-bearing field: the canary must not replace "
            "credential material",
            "", finding["hostname"], _now())
    if _SECOND_ORDER_PROGRESS_FIELD_RE.search(field):
        return CheckResult(
            "error",
            "refusing a lesson/result/progress field: a flag, score or success "
            "value is not content and the canary would change progress",
            "", finding["hostname"], _now())
    if not _SECOND_ORDER_CONTENT_FIELD_RE.search(field):
        return CheckResult(
            "error",
            "refusing a non-content field: a second-order sink must store "
            "text that can be rendered later, not an arbitrary input",
            "", finding["hostname"], _now())
    if str(inputs.get("confirm") or "").strip().lower() not in {
            "on", "true", "1", "yes"}:
        return CheckResult(
            "error",
            "write mode needs its explicit second confirmation; nothing was sent",
            "", finding["hostname"], _now())
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "",
                           finding["hostname"], _now())
    if _SECOND_ORDER_NON_STORAGE_ACTION_RE.search(
            urllib.parse.urlsplit(url).path or "/"):
        return CheckResult(
            "error",
            "refusing an auth/validation form: it decides pass/fail rather "
            "than storing a record; nothing was sent",
            "", host, _now())
    try:
        headers, cookie_source = _second_order_headers(inputs, project, url)
        extra = _second_order_extra_fields(inputs)
    except ValueError as exc:
        return CheckResult("error", str(exc), "", host, _now())
    exchanges: list[HTTPExchange] = []
    try:
        action, values, field_type, form_found = _second_order_form_values(
            url, field, headers, exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"form read failed: {exc} — rerun",
                           "", host, _now())
    if not field_type:
        try:
            raw = json.loads(finding.get("raw_json") or "{}")
        except (TypeError, ValueError):
            raw = {}
        field_type = str((raw or {}).get("field_type") or "")
    if _SECOND_ORDER_NON_STORAGE_ACTION_RE.search(
            urllib.parse.urlsplit(action).path or "/"):
        return CheckResult(
            "error",
            "refusing an auth/validation form action: it decides pass/fail "
            "rather than storing a record; no POST was sent",
            "", host, _now())
    canary = _second_order_canary(field, field_type)
    values.update(extra)
    values[field] = canary
    fmt = (inputs.get("format") or "form").strip().lower()
    if fmt not in {"form", "json"}:
        return CheckResult("error", "format must be form or json", "", host, _now())
    if fmt == "json":
        body = json.dumps(values, separators=(",", ":")).encode()
        content_type = "application/json"
    else:
        body = urllib.parse.urlencode(values).encode()
        content_type = "application/x-www-form-urlencoded"
    try:
        scope.check_or_raise(action, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
    except ValueError as exc:
        return CheckResult("error", f"bad form action: {exc}", "", host, _now())
    try:
        post_code, post_headers, _post_body = _http(
            "POST", action, headers=headers | {"Content-Type": content_type},
            body=body, follow_redirects=False, capture=exchanges)
    except PermissionError as exc:
        return CheckResult(
            "error", f"mutation gate refused the canary write: {exc}", "",
            host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive",
                           f"canary write failed: {exc} — no sink scan; rerun",
                           "", host, _now())
    write_evidence = (f"POST {post_code}; field={field}; form_found={form_found}; "
                      f"mode={fmt}; canary_len={len(canary)}; "
                      f"cookie={cookie_source}; canary not quoted")
    if post_code not in (200, 201, 202, 204, 301, 302, 303, 307, 308):
        return CheckResult(
            "inconclusive",
            f"the canary write was not accepted (HTTP {post_code}); no sink scan",
            write_evidence, host, _now(),
            request_line=(exchanges[-1].request_line if exchanges else ""),
            response_excerpt=(exchanges[-1].response_excerpt if exchanges else ""))
    if _second_order_write_rejected(post_code, post_headers, _post_body):
        return CheckResult(
            "inconclusive",
            "the canary write was rejected by the application (the response "
            "marks the operation as failed); no sink scan",
            write_evidence + "; app_rejected=true", host, _now(),
            request_line=(exchanges[-1].request_line if exchanges else ""),
            response_excerpt=(exchanges[-1].response_excerpt if exchanges else ""))
    try:
        sinks = _second_order_sink_urls(project, finding, action, inputs)
    except (PermissionError, ValueError) as exc:
        return CheckResult(
            "inconclusive",
            f"the canary was written, but sink selection failed: {exc};",
            write_evidence, host, _now(),
            request_line=(exchanges[-1].request_line if exchanges else ""),
            response_excerpt=(exchanges[-1].response_excerpt if exchanges else ""))
    raw_sinks: list[str] = []
    escaped_sinks: list[str] = []
    gated = 0
    checked = 0
    for sink in sinks:
        if canary in sink:
            continue
        try:
            code, hdrs, body = _http("GET", sink, headers=headers,
                                     follow_redirects=False, capture=exchanges)
        except (OSError, ValueError, TimeoutError):
            gated += 1
            continue
        if unavailable(code, hdrs, body) or not 200 <= code < 300:
            gated += 1
            continue
        checked += 1
        if canary in (body or ""):
            raw_sinks.append(sink)
        elif html.escape(canary) in (body or ""):
            escaped_sinks.append(sink)
    evidence = (write_evidence + f"; sinks_selected={len(sinks)}; "
                f"sinks_checked={checked}; gated_or_failed={gated}; "
                f"raw={len(raw_sinks)}; escaped={len(escaped_sinks)}")
    if raw_sinks:
        return CheckResult(
            "confirmed",
            "the canary stored by the approved write reappears raw on "
            f"{len(raw_sinks)} discovered sink(s); second-order storage "
            "confirmed (no exploit payload was sent)",
            evidence + "; sinks=" + ", ".join(
                urllib.parse.urlsplit(item).path or "/" for item in raw_sinks[:5]),
            host, _now(),
            request_line=(exchanges[-1].request_line if exchanges else ""),
            response_excerpt=(exchanges[-1].response_excerpt if exchanges else ""))
    if escaped_sinks:
        return CheckResult(
            "not_found",
            "the canary was stored, but only its escaped form reappeared; no raw "
            "rendering at the checked sink(s)",
            evidence + "; escaped_sinks=" + ", ".join(
                urllib.parse.urlsplit(item).path or "/" for item in escaped_sinks[:5]),
            host, _now(),
            request_line=(exchanges[-1].request_line if exchanges else ""),
            response_excerpt=(exchanges[-1].response_excerpt if exchanges else ""))
    return CheckResult(
        "inconclusive",
        "the canary write was accepted, but the canary did not reappear on the "
        "checked sinks; the value may persist somewhere else — name explicit "
        "sinks or inspect the account manually",
        evidence, host, _now(),
        request_line=(exchanges[-1].request_line if exchanges else ""),
        response_excerpt=(exchanges[-1].response_excerpt if exchanges else ""))

def _second_order_read(finding: dict, inputs: dict,
                       project: Project) -> CheckResult:
    from html import escape as _escape
    mode = (inputs.get("mode") or "read").strip().lower()
    if mode == "write":
        return _second_order_canary_write(finding, inputs, project)
    if mode != "read":
        return CheckResult("error", "mode must be read or write", "",
                           finding["hostname"], _now())
    url = (inputs.get("url") or "").strip()
    marker = (inputs.get("marker") or "").strip()
    if not url:
        return CheckResult("error", "the consuming-page URL is required", "",
                           finding["hostname"], _now())
    if not 8 <= len(marker) <= 120 or "\r" in marker or "\n" in marker:
        return CheckResult("error",
                           "provide the exact marker you stored (8–120 characters)",
                           "", finding["hostname"], _now())
    if marker in url:
        return CheckResult(
            "error",
            "the marker appears in the request URL, so an echo would fake a "
            "stored result; fetch the page that renders it from storage only",
            "", finding["hostname"], _now())
    try:
        host = _checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "",
                           finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "",
                           finding["hostname"], _now())
    from app.detection_probes import cookie_headers, unavailable
    try:
        request_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", str(exc), "", finding["hostname"], _now())
    cookie_source = "input" if request_headers else "none"
    if not request_headers:
        bound = _bound_session_cookie(project, url)
        if bound:
            request_headers = {"Cookie": bound}
            cookie_source = "session"
    try:
        code, hdrs, body = _http("GET", url, headers=request_headers,
                                 follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    if unavailable(code, hdrs, body):
        return CheckResult(
            "inconclusive",
            "the consuming page answered with a login/access gate; storage "
            "rendering cannot be judged — bind a session for this host or "
            "supply the cookie field", "", host, _now())
    text = body or ""
    escaped = _escape(marker)
    escapable = escaped != marker
    raw_seen = marker in text
    escaped_seen = escapable and escaped in text
    evidence = (f"status={code}; marker_len={len(marker)}; raw={raw_seen}; "
                f"html_escaped={escaped_seen}; "
                f"marker_has_markup={'yes' if escapable else 'no'}; "
                f"cookie={cookie_source}; marker not quoted")

    def _answer(verdict: str, summary: str) -> CheckResult:
        return CheckResult(verdict, summary, evidence[:EVIDENCE_CAP], host,
                           _now(), request_line=f"GET {url}",
                           response_excerpt=evidence[:EXCERPT_CAP])

    if raw_seen and not escaped_seen:
        if escapable:
            return _answer(
                "confirmed",
                "the stored value reappears unescaped on a page that renders it "
                "from storage; second order confirmed at the sink (the write was "
                "yours)")
        return _answer(
            "confirmed",
            "the stored value reappears on a page that renders it from storage; "
            "the marker carried no markup, so encoding at this sink is untested")
    if escaped_seen and not raw_seen:
        return _answer("not_found",
                       "the consuming page escapes the stored value")
    if raw_seen and escaped_seen:
        return _answer(
            "inconclusive",
            "both the raw and the escaped form occur on the page; the sink cannot "
            "be attributed")
    return _answer(
        "inconclusive",
        "the marker is absent from this page; it may be stored somewhere else — "
        "name the page that renders it, or re-store it")


from app.detection_probes import (check_lfi_canary, check_stored_markup,
    check_weak_session, check_login_throttle, check_role_page, check_encoding_oracle)


# ---------------------------------------------------- class detectors (2026-11-11)
# Three read-only detectors for rows the matcher never proposed a check for.
# Each one observes a real response and refuses to confirm on a guess:
# a reflection that is only prose, a page that is a gate, or a control that
# already carries the marker all end `inconclusive`.

_HOST_CANARY_TAG = "udjat-hh"


def check_host_header_injection(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    """Does the app build absolute URLs from the client's Host header?

    Two GETs: a baseline, then the same request with a reserved `.invalid`
    Host. Confirmation needs the canary in a URL-shaped sink (Location,
    Set-Cookie domain, href/action/src) that the baseline does not carry;
    a canary that only appears as prose is `inconclusive`, because echoing a
    header is not the same as trusting it for password-reset links.
    """
    host = finding.get("hostname") or ""
    url = (inputs.get("url") or finding.get("service_url") or "").strip()
    if not url:
        url = f"http://{host}/"
    try:
        host = _checked_host(url, project, host)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", host, _now())
    canary = f"{_HOST_CANARY_TAG}-{uuid.uuid4().hex[:10]}.invalid"
    bound = _bound_session_cookie(project, url)
    base_headers = {"Cookie": bound} if bound else None
    exchanges: list[HTTPExchange] = []

    def _answer(verdict: str, summary: str, evidence: str) -> CheckResult:
        sample = exchanges[-1] if exchanges else None
        return CheckResult(
            verdict, summary, evidence[:EVIDENCE_CAP], host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=(sample.response_excerpt[:EXCERPT_CAP]
                              if sample else ""))

    try:
        code0, hdrs0, body0 = _http("GET", url, headers=base_headers,
                                    follow_redirects=False, capture=exchanges)
        probe_headers = {"Host": canary, **(base_headers or {})}
        code1, hdrs1, body1 = _http("GET", url, headers=probe_headers,
                                    follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return _answer("inconclusive", f"request failed: {exc} — rerun", "")
    location = (hdrs1.get("location") or "")
    cookie = hdrs1.get("set-cookie") or ""
    sinks = []
    if canary in location:
        sinks.append("Location")
    if canary in cookie:
        sinks.append("Set-Cookie")
    for value in re.findall(r'(?:href|action|src)="([^"]{1,300})"', body1 or ""):
        if canary in value:
            sinks.append("HTML attribute")
            break
    evidence = (f"baseline={code0}; probe={code1}; canary={canary}; "
                f"cookie={'session' if bound else 'none'}; "
                f"sinks={sinks or 'none'}; "
                f"baseline_has_canary={canary in (body0 or '') or canary in (hdrs0.get('location') or '')}")
    if code1 in (400, 403, 421):
        return _answer("not_found",
                       f"the server refused a foreign Host with HTTP {code1}; "
                       "the header is not trusted here", evidence)
    if sinks and canary not in (body0 or ""):
        return _answer(
            "confirmed",
            "client-supplied Host reached " + ", ".join(sorted(set(sinks))) +
            f" (HTTP {code1}); absolute URLs are built from an unvalidated header",
            evidence)
    if canary in (body1 or ""):
        return _answer("inconclusive",
                       "the canary appears in the body, but no URL-shaped sink "
                       "consumes it; reflection alone is not header trust",
                       evidence)
    return _answer("not_found",
                   "the canary reached no response sink in this bounded probe",
                   evidence)


_TRAVERSAL_PAYLOADS = ("../../etc/passwd",
                       "..%2f..%2fetc%2fpasswd",
                       "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                       "../../../../etc/passwd",
                       "../../../../../../etc/passwd",
                       "../../../../../../../../etc/passwd",
                       "..%2f..%2f..%2f..%2fetc%2fpasswd",
                       "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
                       "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                       "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                       "....//....//....//....//etc/passwd",
                       "....//....//....//....//....//....//etc/passwd")
_PASSWD_MARKER = "root:x:0:0"


def _traversal_payloads(file_name: str) -> tuple[str, ...]:
    """The fixed spellings, retargeted at the operator's file.

    Encoded spellings are important: a filter that blocks a raw ``..`` or
    ``/`` in the query string can still be bypassed when the decoder later
    turns ``%2e%2e%2f`` into ``../``.  PracticeD 2025.3's
    ``/PathTraversal/random-picture?id=`` is exactly that case (measured
    2026-11-14).
    """
    encoded = urllib.parse.quote(file_name, safe="")
    return tuple(p.replace("etc%2fpasswd", encoded).replace("etc/passwd", file_name)
                 for p in _TRAVERSAL_PAYLOADS)


def check_traversal_file_read(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    """Proof-by-read for directory traversal / LFI.

    One control (a filename that does not exist) then traversal spellings for
    the requested file (default `/etc/passwd`). Confirmation needs the file's
    own marker in a 2xx response **and** the control clean; a gate, a failed
    control or a transport error is `inconclusive`, never a negative. Only a
    read happens: nothing is written, uploaded or executed.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    file_name = (inputs.get("file") or "etc/passwd").strip().lstrip("/")
    marker = (inputs.get("marker") or _PASSWD_MARKER).strip()
    if not url or not param:
        return CheckResult("error", "the URL and the file/path parameter are "
                           "required", "", finding.get("hostname") or "", _now())
    if (not file_name or len(file_name) > 240
            or any(ch in file_name for ch in ("\r", "\n", "\x00"))
            or any(part == ".." for part in file_name.split("/"))):
        return CheckResult("error", "the target file must be a bounded relative "
                           "path without '..' segments", "",
                           finding.get("hostname") or "", _now())
    if not marker or len(marker) > 400 or "\r" in marker or "\n" in marker:
        return CheckResult("error", "the expected marker must be one bounded line",
                           "", finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import cookie_headers, unavailable
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "",
                           finding.get("hostname") or "", _now())
    bound = "" if operator_headers else _bound_session_cookie(project, url)
    request_headers = operator_headers or ({"Cookie": bound} if bound else None)
    cookie_source = ("operator" if operator_headers
                     else ("session" if bound else "none"))

    def _with(value: str) -> str:
        parts = urllib.parse.urlsplit(url)
        query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query,
                                                           keep_blank_values=True)
                 if k != param]
        query.append((param, value))
        # Preserve already-encoded payload bytes (%2e%2f); urlencode's default
        # would double-encode them and turn an encoded bypass into a literal
        # "%2e" path segment (measured on PracticeD's random-picture filter).
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                        urllib.parse.urlencode(
                                            query, quote_via=urllib.parse.quote,
                                            safe="%"), ""))

    control = f"udjat-control-{uuid.uuid4().hex[:10]}.txt"
    outcomes = []
    try:
        ccode, chdrs, cbody = _http("GET", _with(control),
                                    headers=request_headers,
                                    follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"control request failed: {exc} — rerun",
                           "", host, _now())
    outcomes.append(f"control={ccode}")
    if marker in (cbody or ""):
        return CheckResult(
            "inconclusive",
            "the control page already contains the marker; this response cannot "
            "prove a file read", ";".join(outcomes), host, _now())
    if unavailable(ccode, chdrs, cbody):
        return CheckResult(
            "inconclusive",
            "the control answered with a login/redirect/access gate; traversal "
            "cannot be judged from it", ";".join(outcomes), host, _now())
    hits = []
    for payload in _traversal_payloads(file_name):
        try:
            code, _hdrs, body = _http("GET", _with(payload),
                                      headers=request_headers,
                                      follow_redirects=False)
        except (OSError, ValueError, TimeoutError):
            outcomes.append(f"{payload}=transport-error")
            continue
        found = marker in (body or "")
        outcomes.append(f"{payload}={code}/marker={found}")
        if 200 <= code < 300 and found:
            hits.append(payload)
    evidence = "; ".join(outcomes) + f"; cookie={cookie_source}"
    if hits:
        return CheckResult(
            "confirmed",
            f"the file parameter returned the requested file through "
            f"{len(hits)} traversal spelling(s); the control stayed clean",
            evidence, host, _now())
    if all("transport-error" in o for o in outcomes[1:]):
        return CheckResult("inconclusive",
                           "every traversal request failed at transport level; "
                           "no verdict", evidence, host, _now())
    return CheckResult("not_found",
                       "no traversal spelling returned file content while the "
                       "control stayed clean", evidence, host, _now())


_JAVA_SERIAL_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])rO0AB[A-Za-z0-9+/=]{8,}")


def check_java_deserialization_surface(finding: dict, inputs: dict,
                                       project: Project) -> CheckResult:
    """Read-only Java-native-deserialization surface detector.

    It fetches one page and looks for a base64 Java stream header (``rO0AB`` /
    ``AC ED 00 05``), a serialized-object content type, or the
    ``ObjectInputStream`` + ``readObject`` source pair.  A marker is not proof
    that the endpoint deserializes untrusted input, so this check is
    deliberately fail-closed: it never submits an object and never returns
    ``confirmed`` from a marker alone.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "token").strip()
    if not url:
        return CheckResult("error", "the page or endpoint URL is required", "",
                           finding.get("hostname") or "", _now())
    if (not param or len(param) > 80
            or any(ch in param for ch in ("\r", "\n", "\x00"))):
        return CheckResult("error", "a bounded parameter name is required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    bound = _bound_session_cookie(project, url)
    headers = {"Cookie": bound} if bound else None
    exchanges: list[HTTPExchange] = []
    try:
        code, hdrs, body = _http("GET", url, headers=headers,
                                 follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    text = (body or "")[:200000]
    from app.detection_probes import unavailable
    if unavailable(code, hdrs, text):
        return CheckResult("inconclusive",
                           "the response is a login/redirect/access gate; no "
                           "deserialization surface can be judged from it",
                           f"status={code}", host, _now())
    if code == 405:
        return CheckResult("inconclusive",
                           "GET was refused (405); provide a page URL that "
                           "renders the form — no POST was sent",
                           "status=405", host, _now())
    if code >= 500:
        return CheckResult("inconclusive",
                           f"the page answered {code}; an unexplained error is "
                           "not a deserialization surface",
                           f"status={code}", host, _now())

    content_type = ""
    for key, value in (hdrs or {}).items():
        if str(key).lower() == "content-type":
            content_type = str(value).lower()
            break
    candidates = _JAVA_SERIAL_B64_RE.findall(text)
    valid_streams = []
    for candidate in candidates[:20]:
        padded = candidate + "=" * ((4 - len(candidate) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=False)
        except (ValueError, TypeError):
            continue
        if raw.startswith(b"\xac\xed\x00\x05"):
            valid_streams.append(candidate)
    hex_marker = "aced0005" in text.lower().replace(" ", "").replace("-", "")
    source_mention = ("objectinputstream" in text.lower()
                      and "readobject" in text.lower())
    param_present = bool(re.search(
        rf'name\s*=\s*["\']{re.escape(param)}["\']', text, re.IGNORECASE))
    serialized_content = "application/x-java-serialized-object" in content_type
    evidence = (f"status={code}; bytes={len(text)}; b64_markers={len(candidates)}; "
                f"valid_streams={len(valid_streams)}; hex_marker={hex_marker}; "
                f"param={param}/present={param_present}; "
                f"content_type={content_type or 'unknown'}; "
                f"source_mention={source_mention}; object_submitted=no")
    sample = exchanges[-1] if exchanges else None
    if valid_streams or serialized_content or (candidates and param_present):
        return CheckResult(
            "inconclusive",
            "Java serialization surface observed; no object was submitted, so "
            "whether the endpoint deserializes untrusted input remains unverified",
            evidence, host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=sample.response_excerpt if sample else "")
    if candidates or hex_marker or source_mention:
        return CheckResult(
            "inconclusive",
            "Java-serialization markers were present but did not prove a live "
            "input surface; no object was submitted",
            evidence, host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=sample.response_excerpt if sample else "")
    return CheckResult(
        "not_found",
        "no Java-native serialization marker was found in this read-only page",
        evidence, host, _now(),
        request_line=sample.request_line if sample else "",
        response_excerpt=sample.response_excerpt if sample else "")


JAVA_BENIGN_SERIALIZED_STRING = "rO0ABXQAC3VkamF0LXByb2Jl"
JAVA_DESER_ERROR_RE = re.compile(
    r"(?i)(objectinputstream|invalid stream|not a valid|parse error|"
    r"unmarshal|java\.io|classnotfound|illegalargument|serialization id|"
    r"serialized stream)")


def check_java_deserialization_acceptance(finding: dict, inputs: dict,
                                          project: Project) -> CheckResult:
    """Submit a benign serialized String and require a parse-error control.

    The payload is a Java-native serialized ``String`` (``udjat-probe``); it has
    no gadget and executes nothing.  Confirmation needs the serialized stream
    to be accepted while the non-stream control is rejected or returns a
    deserialization/parse error, with distinct bodies.  A page that accepts any
    token, a gate, and a transport failure stay not_found/inconclusive.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "token").strip()
    host = finding.get("hostname") or ""
    if not url:
        return CheckResult("error", "the endpoint URL is required", "", host, _now())
    if (not param or len(param) > 80
            or any(ch in param for ch in ("\r", "\n", "\x00"))):
        return CheckResult("error", "a bounded parameter name is required", "", host, _now())
    try:
        scope.check_or_raise(url, project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", host, _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", host, _now())
    from app.detection_probes import unavailable
    bound = _bound_session_cookie(project, url)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if bound:
        headers["Cookie"] = bound
    control_value = f"udjat-not-a-java-stream-{random.randrange(10**11, 10**12)}"
    exchanges: list[HTTPExchange] = []

    def send(value: str) -> tuple[int, str, str]:
        body = urllib.parse.urlencode({param: value}).encode()
        code, hdrs, resp = _http("POST", url, body=body, headers=headers,
                                 follow_redirects=False, capture=exchanges)
        return code, hdrs.get("content-type", "") or "", resp or ""

    try:
        control_code, control_type, control_body = send(control_value)
        benign_code, benign_type, benign_body = send(JAVA_BENIGN_SERIALIZED_STRING)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun",
                           "object=benign_string; sent=0", host, _now())
    if unavailable(control_code, {"content-type": control_type}, control_body):
        return CheckResult("inconclusive",
                           "the control response is a login/redirect/access gate",
                           f"control={control_code}; object=benign_string", host, _now())
    if unavailable(benign_code, {"content-type": benign_type}, benign_body):
        return CheckResult("inconclusive",
                           "the serialized-stream response is a login/redirect/access gate",
                           f"benign={benign_code}; object=benign_string", host, _now())
    control_error = bool(JAVA_DESER_ERROR_RE.search(control_body))
    benign_error = bool(JAVA_DESER_ERROR_RE.search(benign_body))
    evidence = (f"control={control_code} error_marker={control_error}; "
                f"benign_stream={benign_code} error_marker={benign_error}; "
                f"distinct_bodies={control_body != benign_body}; "
                "object=benign_serialized_string; command_executed=no")
    sample = exchanges[-1] if exchanges else None
    if (200 <= benign_code < 300 and not benign_error
            and control_error and benign_body != control_body):
        return CheckResult(
            "confirmed",
            "the endpoint accepted a benign Java serialized String while the "
            "non-stream control was rejected with a parse/deserialization error; "
            "no gadget or command was sent",
            evidence, host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=sample.response_excerpt if sample else "")
    if benign_code >= 500 and control_code >= 500:
        return CheckResult(
            "inconclusive",
            "both requests returned server errors; no acceptance signal can be "
            "separated from endpoint failure", evidence, host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=sample.response_excerpt if sample else "")
    if 200 <= benign_code < 300 and 200 <= control_code < 300 and benign_body == control_body:
        return CheckResult(
            "not_found",
            "the endpoint returned the same successful response for the "
            "serialized stream and the non-stream control; no deserialization "
            "acceptance can be shown", evidence, host, _now(),
            request_line=sample.request_line if sample else "",
            response_excerpt=sample.response_excerpt if sample else "")
    return CheckResult(
        "inconclusive",
        "the controls do not distinguish serialized-stream acceptance from a "
        "generic token endpoint or an error", evidence, host, _now(),
        request_line=sample.request_line if sample else "",
        response_excerpt=sample.response_excerpt if sample else "")


_DISCLOSURE_PATHS = {
    "robots": "/robots.txt",
    "crossdomain": "/crossdomain.xml",
}


def _crossdomain_policy_result(origin: str, host: str, unavailable) -> CheckResult:
    """Read-only crossdomain.xml probe, with clientaccesspolicy.xml as fallback.

    The two files are one standing permission under two names, and the
    judgement lives in `app.capabilities._crossdomain` so this check and the
    capability cannot drift apart. 404/403 mean "not here" and move to the
    second path (one request in the common case, two only on a miss); a login
    or redirect gate is `inconclusive`, never a negative. `confirmed` needs a
    known policy root (`cross-domain-policy` / `access-policy`) AND a wildcard
    grant; a served file that names its origins is `not_found`, not a finding.
    """
    from app.capabilities._crossdomain import probe as policy_probe

    def fetch(url: str) -> dict:
        try:
            code, headers, body = _http("GET", url, follow_redirects=False)
        except (OSError, ValueError, TimeoutError) as exc:
            return {"status": 0, "headers": {}, "body": "", "url": url,
                    "error": str(exc)}
        return {"status": code, "headers": headers or {}, "body": body or "",
                "url": url}

    outcome = policy_probe(
        fetch, origin,
        gate=lambda code, headers, body: unavailable(code, headers, body))
    evidence = (f"kind=crossdomain; url={outcome.get('url') or origin}; "
                f"{outcome.get('evidence') or ''}")
    verdict = outcome["verdict"]
    if verdict == "blocked":
        return CheckResult("inconclusive",
                           "request failed: "
                           f"{outcome.get('evidence') or 'no response'} — rerun",
                           evidence, host, _now())
    if verdict == "confirmed":
        return CheckResult("confirmed",
                           "crossdomain.xml grants a wildcard domain", evidence,
                           host, _now())
    return CheckResult(verdict, outcome.get("title") or "no policy judgement",
                       evidence, host, _now())


def check_disclosure_endpoint(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    """Read-only disclosure probe: robots.txt, crossdomain.xml, or version headers.

    Confirmation is content-shaped, not status-shaped: a 200 empty page is
    `not_found`, a gate is `inconclusive`, and for version headers the check
    needs an actual version number, not merely the header's presence. The
    crossdomain kind reads crossdomain.xml and falls back to Silverlight's
    clientaccesspolicy.xml, judged by `_crossdomain_policy_result`.
    """
    kind = (inputs.get("kind") or "").strip().lower()
    base = (inputs.get("url") or finding.get("service_url") or "").strip()
    if not base:
        base = f"http://{finding.get('hostname') or ''}"
    try:
        host = _checked_host(base, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    parts = urllib.parse.urlsplit(base)
    origin = f"{parts.scheme}://{parts.netloc}"
    from app.detection_probes import unavailable
    if kind == "crossdomain":
        return _crossdomain_policy_result(origin, host, unavailable)
    if kind in _DISCLOSURE_PATHS:
        url = origin + _DISCLOSURE_PATHS[kind]
    elif kind == "version-headers":
        url = origin + "/"
    else:
        return CheckResult("error", "kind must be robots, crossdomain or "
                           "version-headers", "", host, _now())
    try:
        code, hdrs, body = _http("GET", url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    text = body or ""
    evidence = f"kind={kind}; url={url}; status={code}; bytes={len(text)}"
    if kind == "version-headers":
        powered = (hdrs.get("x-powered-by") or "").strip()
        server = (hdrs.get("server") or "").strip()
        version = bool(re.search(r"\d+\.\d+", powered + " " + server))
        evidence += f"; x-powered-by={powered[:60]!r}; server={server[:60]!r}"
        if code >= 400:
            return CheckResult("inconclusive", f"HTTP {code} on the root page",
                               evidence, host, _now())
        if version:
            return CheckResult("confirmed",
                               "the response advertises a software version in a "
                               "header", evidence, host, _now())
        return CheckResult("not_found", "no version number in Server/X-Powered-By",
                           evidence, host, _now())
    if unavailable(code, hdrs, text):
        return CheckResult("inconclusive",
                           "the disclosure path answered with a login/redirect "
                           "gate", evidence, host, _now())
    if not 200 <= code < 300:
        return CheckResult("not_found", f"HTTP {code} for {_DISCLOSURE_PATHS[kind]}",
                           evidence, host, _now())
    if re.search(r"(?im)^\s*user-agent\s*:", text) and re.search(
            r"(?im)^\s*disallow\s*:", text):
        return CheckResult("confirmed",
                           "robots.txt is served with User-agent and Disallow "
                           "rules that name real paths", evidence, host, _now())
    return CheckResult("not_found", "the file is served but carries no rules",
                       evidence, host, _now())



_REFLECT_TAG = "udjat-refl"


def check_reflected_marker(finding: dict, inputs: dict,
                           project: Project) -> CheckResult:
    """Is a marker reflected unescaped into an HTML context?

    The marker is a benign `<b id=...>` with a random id: seeing it exactly in
    the body proves the sink does not encode, while seeing only its text or an
    entity-encoded copy is `not_found`. A gate is `inconclusive`. The probe
    covers query parameters and request headers (Referer, User-Agent) because
    PracticeB renders both from the request.
    """
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the endpoint URL is required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import unavailable
    source = (inputs.get("source") or "query").strip().lower()
    name = (inputs.get("name") or "q").strip()
    token = f"{_REFLECT_TAG}-{uuid.uuid4().hex[:10]}"
    payload = f'<b id="{token}">{token}</b>'
    bound = _bound_session_cookie(project, url)
    base_headers = {"Cookie": bound} if bound else {}
    try:
        bcode, bhdrs, bbody = _http("GET", url, headers=base_headers or None,
                                    follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"baseline failed: {exc} — rerun", "",
                           host, _now())
    if unavailable(bcode, bhdrs, bbody):
        return CheckResult("inconclusive",
                           "the baseline answered with a login/redirect/access "
                           "gate; reflection cannot be judged", "", host, _now())
    if source == "query":
        parts = urllib.parse.urlsplit(url)
        query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query,
                                                           keep_blank_values=True)
                 if k != name]
        query.append((name, payload))
        probe_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc,
                                             parts.path,
                                             urllib.parse.urlencode(query), ""))
        probe_headers = base_headers or None
    else:
        probe_url = url
        probe_headers = {**base_headers, name: payload}
    try:
        code, hdrs, body = _http("GET", probe_url, headers=probe_headers,
                                 follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"probe failed: {exc} — rerun", "",
                           host, _now())
    text = body or ""
    raw = payload in text
    encoded = (not raw) and (token in text)
    evidence = (f"source={source}; name={name}; baseline={bcode}; probe={code}; "
                f"raw_markup={raw}; token_seen={token in text}; "
                f"escaped_only={encoded}; cookie={'session' if bound else 'none'}")
    if 200 <= code < 300 and raw:
        return CheckResult(
            "confirmed",
            "the marker was reflected verbatim into an HTML response; the sink "
            "does not encode angle brackets", evidence, host, _now())
    if encoded:
        return CheckResult(
            "not_found",
            "the input reaches the page but is HTML-encoded, so it cannot break "
            "out of its context", evidence, host, _now())
    if not 200 <= code < 300:
        return CheckResult("inconclusive",
                           f"the probe answered HTTP {code}; no reflection verdict",
                           evidence, host, _now())
    return CheckResult("not_found",
                       "the marker never reached the response in this probe",
                       evidence, host, _now())


def _json_documents(body: str) -> list:
    """Parse a JSON response, including a JSON string embedded in a page."""
    documents = []
    text = (body or "").strip()
    if not text:
        return documents
    try:
        documents.append(json.loads(text))
    except (TypeError, ValueError):
        pass
    # PracticeB (and many older apps) put a JSON object inside a JS assignment
    # before JSON.parse(); the page itself is HTML, so a Content-Type check
    # alone would miss the sink.
    patterns = (
        r"JSONResponseString\s*=\s*'(.*?)'\s*;",
        r"JSON\.parse\(\s*['\"](.*?)['\"]\s*\)",
    )
    for pattern in patterns:
        for match in re.finditer(pattern, body or "", re.S):
            try:
                documents.append(json.loads(match.group(1)))
            except (TypeError, ValueError):
                continue
    return documents


def _json_contains(value, needle: str) -> bool:
    if isinstance(value, str):
        return needle in value
    if isinstance(value, dict):
        return any(_json_contains(v, needle) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_json_contains(v, needle) for v in value)
    return False


def check_reflected_json_marker(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    """Is a marker reflected raw into a parsed JSON value and a DOM sink?

    A JSON-only response is not enough: raw markup in JSON is data until a
    client places it into HTML. Confirmation therefore needs BOTH a parsed
    JSON string containing the exact payload and a same-response DOM sink
    (innerHTML/outerHTML/document.write/insertAdjacentHTML). If the app returns
    valid JSON without an observed sink, the result is inconclusive, never a
    false confirmation. The marker uses unquoted attributes so it remains valid
    JSON inside a single-quoted JS string.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url or not param:
        return CheckResult("error", "url and param are required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import cookie_headers, unavailable
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "",
                           finding.get("hostname") or "", _now())
    bound = "" if operator_headers else _bound_session_cookie(project, url)
    headers = operator_headers or ({"Cookie": bound} if bound else None)
    cookie_source = ("operator" if operator_headers
                     else ("session" if bound else "none"))
    token = "udjat-json-" + uuid.uuid4().hex[:10]
    payload = f"<b id={token}>{token}</b>"
    try:
        bcode, bhdrs, bbody = _http("GET", url, headers=headers,
                                    follow_redirects=False)
        code, hdrs, body = _http("GET", _with_param(url, param, payload),
                                 headers=headers, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    if unavailable(bcode, bhdrs, bbody):
        return CheckResult("inconclusive",
                           "the baseline answered a login/redirect/access gate",
                           "", host, _now())
    if token in (bbody or ""):
        return CheckResult("inconclusive",
                           "the random marker already occurs in the baseline",
                           "", host, _now())
    if unavailable(code, hdrs, body):
        return CheckResult("inconclusive",
                           f"the JSON probe answered HTTP {code} at a gate", "",
                           host, _now())
    text = body or ""
    documents = _json_documents(text)
    raw_value = any(_json_contains(doc, payload) for doc in documents)
    encoded_only = (not raw_value) and token in text
    sink = any(name in text.lower() for name in
               ("innerhtml", "outerhtml", "document.write", "insertadjacenthtml"))
    evidence = (f"baseline={bcode}; probe={code}; json_documents={len(documents)}; "
                f"raw_json_value={raw_value}; dom_sink={sink}; "
                f"encoded_only={encoded_only}; cookie={cookie_source}")
    if code == 200 and raw_value and sink:
        return CheckResult(
            "confirmed",
            "a valid JSON value contains the raw marker and the same response "
            "assigns it to a DOM HTML sink; JSON/DOM XSS sink, browser execution "
            "not run", evidence, host, _now())
    if encoded_only:
        return CheckResult("not_found",
                           "the JSON value contains only an encoded marker",
                           evidence, host, _now())
    if raw_value:
        return CheckResult(
            "inconclusive",
            "JSON contains raw markup but no client DOM sink was observed; data "
            "reflection alone is not XSS", evidence, host, _now())
    return CheckResult("not_found",
                       "the marker did not appear as a parsed JSON string",
                       evidence, host, _now())


def check_direct_file_access(finding: dict, inputs: dict,
                             project: Project) -> CheckResult:
    """Can a file in a page-declared restricted folder be read anonymously?

    The page must state its restriction (``restriction_marker``); the direct
    file request is deliberately sent without any cookie. A 2xx non-HTML body
    is a bypass, a login/403/404 is a negative, and any gate/5xx is left
    inconclusive. No file is written, uploaded, or deleted.
    """
    page_url = (inputs.get("url") or "").strip()
    file_url = (inputs.get("file_url") or "").strip()
    marker = (inputs.get("restriction_marker") or "authorized users").strip()
    if not page_url or not file_url:
        return CheckResult("error", "url and file_url are required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(page_url, project, finding.get("hostname") or "")
        file_url = urllib.parse.urljoin(page_url, file_url)
        _checked_host(file_url, project, host)
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    if urllib.parse.urlsplit(file_url)[:2] != urllib.parse.urlsplit(page_url)[:2]:
        return CheckResult("error", "the file must be on the same origin as the page",
                           "", host, _now())
    from app.detection_probes import cookie_headers, unavailable
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "", host, _now())
    bound = "" if operator_headers else _bound_session_cookie(project, page_url)
    page_headers = operator_headers or ({"Cookie": bound} if bound else None)
    page_cookie_source = ("operator" if operator_headers
                          else ("session" if bound else "none"))
    try:
        pcode, phdrs, pbody = _http("GET", page_url,
                                    headers=page_headers,
                                    follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"page request failed: {exc}", "",
                           host, _now())
    if unavailable(pcode, phdrs, pbody):
        return CheckResult("inconclusive",
                           "the declaring page is behind a login/access gate", "",
                           host, _now())
    if marker and marker.lower() not in (pbody or "").lower():
        return CheckResult("inconclusive",
                           f"the page does not state the expected restriction "
                           f"({marker!r})", "", host, _now())
    try:
        code, hdrs, body = _http("GET", file_url, headers=None,
                                 follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"file request failed: {exc}", "",
                           host, _now())
    ctype = (hdrs.get("content-type") or "").lower()
    evidence = (f"page={pcode}; file={code}; bytes={len(body or '')}; "
                f"content_type={ctype or 'none'}; anonymous=yes; "
                f"page_cookie={page_cookie_source}")
    if unavailable(code, hdrs, body):
        return CheckResult("not_found",
                           "the direct anonymous file request was refused or "
                           "redirected to a gate", evidence, host, _now())
    if 200 <= code < 300 and body and "text/html" not in ctype:
        return CheckResult("confirmed",
                           "a file from the page's restricted folder was served "
                           "anonymously; the page-level restriction is bypassable",
                           evidence, host, _now())
    return CheckResult("not_found",
                       "the direct file request did not return a non-HTML body",
                       evidence, host, _now())


def check_user_agent_access(finding: dict, inputs: dict,
                            project: Project) -> CheckResult:
    """Is an access decision made solely from the User-Agent string?

    Two GETs: a desktop UA that must show the denial marker, then the operator's
    allowed mobile UA that must show the allowed marker. A gate, an unchanged
    response, or either marker missing is inconclusive/not_found; this proves
    the gate can be switched, not that sensitive data exists behind it.
    """
    url = (inputs.get("url") or "").strip()
    allowed_ua = (inputs.get("allowed_ua") or "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)").strip()
    allowed_marker = (inputs.get("allowed_marker") or "smartphone or a tablet").strip()
    denied_marker = (inputs.get("denied_marker") or "not a smartphone").strip()
    if not url:
        return CheckResult("error", "url is required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import cookie_headers, unavailable
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "", host, _now())
    bound = "" if operator_headers else _bound_session_cookie(project, url)
    base = operator_headers or ({"Cookie": bound} if bound else {})
    cookie_source = ("operator" if operator_headers
                     else ("session" if bound else "none"))
    try:
        dcode, dh, dbody = _http("GET", url,
            headers={**base, "User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"},
            follow_redirects=False)
        acode, ah, abody = _http("GET", url,
            headers={**base, "User-Agent": allowed_ua},
            follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc}", "", host, _now())
    if unavailable(dcode, dh, dbody) or unavailable(acode, ah, abody):
        return CheckResult("inconclusive",
                           "one of the UA requests answered a login/access gate", "",
                           host, _now())
    dtext = (dbody or "").lower()
    atext = (abody or "").lower()
    evidence = (f"desktop={dcode}/{len(dtext)}b; mobile={acode}/{len(atext)}b; "
                f"denied_marker={denied_marker in dtext}; "
                f"allowed_marker={allowed_marker in atext}; "
                f"cookie={cookie_source}")
    if (dcode == 200 and acode == 200 and denied_marker.lower() in dtext
            and allowed_marker.lower() in atext
            and denied_marker.lower() not in atext):
        return CheckResult("confirmed",
                           "the page's access decision changes solely with the "
                           "User-Agent; the mobile gate is bypassable",
                           evidence, host, _now())
    if dcode == 200 and acode == 200 and dbody == abody:
        return CheckResult("not_found",
                           "the response is identical for both User-Agents",
                           evidence, host, _now())
    return CheckResult("inconclusive",
                       "the two User-Agent responses did not isolate a gate",
                       evidence, host, _now())


def check_cookie_markup_sink(finding: dict, inputs: dict,
                             project: Project) -> CheckResult:
    """Does a cookie store raw markup, and does a consumer render it?

    One GET sets the cookie; the raw marker is decoded from Set-Cookie. Without
    a ``read_url`` consumer the result is inconclusive, because a cookie value
    alone is not XSS. With a consumer, the exact marker must reappear raw in a
    2xx HTML body. No browser storage is needed or changed.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    cookie_name = (inputs.get("cookie_name") or param).strip()
    read_url = (inputs.get("read_url") or "").strip()
    if not url or not param:
        return CheckResult("error", "url and param are required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
        if read_url:
            read_url = urllib.parse.urljoin(url, read_url)
            _checked_host(read_url, project, host)
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import unavailable
    bound = _bound_session_cookie(project, url)
    headers = {"Cookie": bound} if bound else None
    token = "udjat-cookie-" + uuid.uuid4().hex[:10]
    payload = f"<b id={token}>{token}</b>"
    try:
        bcode, bh, bbody = _http("GET", url, headers=headers,
                                 follow_redirects=False)
        code, hdrs, body = _http("GET", _with_param(url, param, payload),
                                 headers=headers, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc}", "", host, _now())
    if unavailable(bcode, bh, bbody) or unavailable(code, hdrs, body):
        return CheckResult("inconclusive",
                           "the cookie-setting request answered a gate", "",
                           host, _now())
    jar = _parse_cookies(hdrs.get("set-cookie", ""))
    stored = jar.get(cookie_name, "")
    decoded = urllib.parse.unquote(stored)
    raw_cookie = payload in decoded
    evidence = (f"status={code}; cookie_name={cookie_name}; set_cookie={bool(stored)}; "
                f"raw_markup={raw_cookie}; consumer={'yes' if read_url else 'none'}; "
                f"baseline_token={token in (bbody or '')}")
    if not raw_cookie:
        return CheckResult("not_found",
                           "the cookie did not store the raw marker in this request",
                           evidence, host, _now())
    if not read_url:
        return CheckResult("inconclusive",
                           "the cookie stores raw markup but no consumer page was "
                           "provided; no XSS conclusion", evidence, host, _now())
    try:
        rcode, rh, rbody = _http("GET", read_url, headers=headers,
                                  follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"consumer request failed: {exc}", "",
                           host, _now())
    if unavailable(rcode, rh, rbody):
        return CheckResult("inconclusive",
                           "the consumer page is behind a login/access gate", "",
                           host, _now())
    found = payload in (rbody or "")
    evidence += f"; consumer_status={rcode}; consumer_raw={found}"
    if found:
        return CheckResult("confirmed",
                           "a cookie-borne raw marker was rendered verbatim by a "
                           "consumer page; stored cookie markup sink", evidence,
                           host, _now())
    return CheckResult("not_found",
                       "the cookie is set but the consumer does not render the "
                       "raw marker", evidence, host, _now())


_XXE_CONTROL = ('<?xml version="1.0"?><stockCheck><productId>1</productId>'
                '<storeId>1</storeId></stockCheck>')


def check_reflected_script_xss(finding: dict, inputs: dict,
                               project: Project) -> CheckResult:
    """Is a raw script payload reflected into an HTML response?

    Unlike ``reflected-marker`` (which deliberately proves encoding only), this
    check sends an inert ``<script id=...>`` or an attribute-breakout/IMG
    variant.  Confirmation requires the exact payload in a 2xx **HTML** body;
    raw markup in JSON/XML is reported inconclusive because execution depends
    on a client sink that this check has not observed.  It supports query
    parameters, form fields, request headers (header-name case preserved) and
    path segments (``source="path"``, no parameter required).
    No state is written; a POST is a single failed form submission at most.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    source = (inputs.get("source") or "query").strip().lower()
    if not url or (not param and source != "path"):
        return CheckResult("error", "the endpoint URL and parameter are required",
                           "", finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    field = (inputs.get("field") or param or "path").strip()
    method = (inputs.get("method") or ("POST" if source == "form" else "GET")).upper()
    mode = (inputs.get("payload") or "script").strip().lower()
    if source not in ("query", "form", "header", "path"):
        return CheckResult("error", "source must be query, form, header or path", "", host, _now())
    if method not in ("GET", "POST"):
        return CheckResult("error", "method must be GET or POST", "", host, _now())
    if source == "form" and method != "POST":
        return CheckResult("error", "a form source needs method=POST", "", host, _now())
    if source in ("query", "header", "path") and method != "GET":
        return CheckResult("error", "query/header/path sources are GET-only", "", host, _now())
    if source == "header" and field.lower() in ("cookie", "authorization"):
        return CheckResult("error", "credential headers are refused", "", host, _now())
    try:
        extra = json.loads(inputs.get("extra") or "{}")
    except (TypeError, ValueError):
        return CheckResult("error", "extra must be a JSON object", "", host, _now())
    if not isinstance(extra, dict) or len(extra) > 20:
        return CheckResult("error", "extra must be a small JSON object", "", host, _now())
    extra = {str(k): str(v) for k, v in extra.items()}
    token = f"{_REFLECT_TAG}-{uuid.uuid4().hex[:10]}"
    if mode == "script":
        payload = f'<script id="{token}">{token}</script>'
        kind = "a raw <script> tag"
    elif mode == "breakout":
        payload = f'"><script id="{token}">{token}</script>'
        kind = "an attribute-breakout <script> tag"
    elif mode == "img":
        payload = f'<img src=x onerror="{token}">'
        kind = "a raw <img onerror> payload"
    else:
        return CheckResult("error", "payload must be script, breakout or img",
                           "", host, _now())
    # The operator's cookie wins over the scan's bound session. The spec has
    # advertised a `cookie` field since the check existed, but the function only
    # read `_bound_session_cookie`, so a pasted session was silently dropped and
    # the probe went out anonymously: on any login-gated target that is a 302
    # baseline and an `inconclusive` verdict, with the operator's valid cookie
    # sitting unused (measured on PracticeD 2026-11-15: baseline=302 while a
    # working JSESSIONID was supplied).
    from app.detection_probes import cookie_headers
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "", host, _now())
    bound = "" if operator_headers else _bound_session_cookie(project, url)
    base_headers = operator_headers or ({"Cookie": bound} if bound else {})
    cookie_source = ("operator" if operator_headers
                     else ("session" if bound else "none"))
    baseline = "udjat-baseline-" + uuid.uuid4().hex[:10]

    def send(value: str) -> tuple[int, dict, str]:
        if source == "query":
            return _http("GET", _with_param(url, param, value),
                         headers=base_headers or None, follow_redirects=False)
        if source == "header":
            return _http("GET", url, headers={**base_headers, field: value},
                         follow_redirects=False)
        if source == "path":
            suffix = urllib.parse.quote(value, safe="/")
            return _http("GET", url.rstrip("/") + "/" + suffix,
                         headers=base_headers or None, follow_redirects=False)
        body = urllib.parse.urlencode({**extra, field: value}).encode()
        return _http("POST", url,
                     headers={**base_headers,
                              "Content-Type": "application/x-www-form-urlencoded"},
                     body=body, follow_redirects=False,
                     reason="reflected script probe")

    try:
        bcode, bhdrs, bbody = send(baseline)
        code, hdrs, body = send(payload)
    except PermissionError as exc:
        return CheckResult("inconclusive",
                           f"the mutation gate refused the POST: {exc}", "", host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    from app.detection_probes import unavailable
    if unavailable(bcode, bhdrs, bbody):
        return CheckResult("inconclusive",
                           "the baseline answered with a login/redirect/access gate",
                           f"baseline={bcode}", host, _now())
    text = body or ""
    raw = payload in text
    encoded = (not raw) and token in text
    ctype = (hdrs.get("content-type") or "").lower()
    html = "text/html" in ctype or "<html" in text[:1200].lower()
    evidence = (f"source={source}; field={field}; method={method}; payload={mode}; "
                f"baseline={bcode}; probe={code}; bytes={len(text)}; "
                f"content-type={ctype or '-'}; raw={raw}; encoded={encoded}; "
                f"cookie={cookie_source}")
    if not 200 <= code < 300:
        return CheckResult("inconclusive",
                           f"the probe answered HTTP {code}; no reflection verdict",
                           evidence, host, _now())
    if raw and html:
        return CheckResult(
            "confirmed",
            f"the endpoint reflected {kind} verbatim in an HTML response; "
            "the browser parses it as executable markup (reflected XSS)",
            evidence, host, _now())
    if raw and not html:
        return CheckResult(
            "inconclusive",
            f"raw markup reached a {ctype or 'non-HTML'} response; execution "
            "depends on a client-side sink this check did not observe",
            evidence, host, _now())
    if encoded:
        # JSON escaping is transport, not sanitisation: `\"` and `\/` are
        # decoded by the parser before the value reaches any client sink. If the
        # parsed value is the raw payload, this check cannot call it safe — it
        # can only say the sink was not observed. Entity-encoded values stay
        # encoded after parsing and are genuinely inert in an HTML sink.
        docs = _json_documents(text) if "json" in ctype else []
        parsed_raw = any(_json_contains(doc, payload) for doc in docs)
        evidence += (f"; json_body={'json' in ctype}; json_documents={len(docs)};"
                     f" parses_to_raw={parsed_raw}")
        if parsed_raw:
            return CheckResult(
                "inconclusive",
                "the payload is escaped in the response but parses back to the "
                "raw string — JSON escaping is transport, not sanitisation, and "
                "execution depends on the client sink that consumes it, which "
                "this check did not observe", evidence, host, _now())
        if "json" in ctype and not docs:
            return CheckResult(
                "inconclusive",
                "a JSON content-type was returned but no parsable document "
                "carried the payload; the encoded form cannot be judged",
                evidence, host, _now())
        # Escaping quotes or slashes neutralises THIS payload; it does not prove
        # the sink safe. One retry with a variant that carries neither, before
        # any not_found claim. Measured on PracticeD 2026-11-15: `"` and `/` are
        # backslash-escaped in the JSON output, while `<script>TOKEN` survives
        # verbatim — so the original payload said "encoded" and the bare one
        # showed the reflection.
        bare = f"<script>{token}"
        try:
            bcode2, bhdrs2, bbody2 = send(bare)
        except (OSError, ValueError, TimeoutError) as exc:
            return CheckResult(
                "inconclusive",
                f"the escaping-resistant retry failed: {exc} — the encoded form "
                "alone is not a negative", evidence, host, _now())
        text2 = bbody2 or ""
        raw2 = bare in text2
        ctype2 = (bhdrs2.get("content-type") or "").lower()
        html2 = "text/html" in ctype2 or "<html" in text2[:1200].lower()
        evidence += (f"; bare_probe={bcode2}; bare_raw={raw2}; "
                     f"bare_content-type={ctype2 or '-'}")
        if raw2 and html2:
            return CheckResult(
                "confirmed",
                "a quote/slash-free <script> payload survived verbatim in an "
                "HTML response — the first payload was neutralised by escaping, "
                "not by a safe sink", evidence, host, _now())
        if raw2:
            return CheckResult(
                "inconclusive",
                "a quote/slash-free <script> payload reached a "
                f"{ctype2 or 'non-HTML'} response raw; execution depends on the "
                "client sink that consumes it", evidence, host, _now())
        return CheckResult("not_found",
                           "both the original and the quote/slash-free payload "
                           "were encoded, so neither can execute", evidence,
                           host, _now())
    return CheckResult("not_found",
                       "the payload never reached the response in this probe",
                       evidence, host, _now())


def check_boolean_param_access(finding: dict, inputs: dict,
                               project: Project) -> CheckResult:
    """Does a boolean URL parameter unlock a page that was denied?

    One baseline with value_a and one probe with value_b, both GETs. The
    baseline must show a denial marker; confirmation needs the probe to lose
    that marker and show a success marker (or flip 401/403 to 2xx). Read-only:
    no cookie is changed and no account action is taken.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url or not param:
        return CheckResult("error", "the page URL and boolean parameter are required",
                           "", finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    denied = (inputs.get("denied_marker") or "locked").strip().lower()
    success = (inputs.get("success_marker") or "unlocked").strip().lower()
    value_a = (inputs.get("value_a") or "0").strip()
    value_b = (inputs.get("value_b") or "1").strip()
    from app.detection_probes import cookie_headers
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "", host, _now())
    bound = "" if operator_headers else _bound_session_cookie(project, url)
    headers = operator_headers or ({"Cookie": bound} if bound else None)
    cookie_source = ("operator" if operator_headers
                     else ("session" if bound else "none"))

    def get(value: str) -> tuple[int, dict, str]:
        return _http("GET", _with_param(url, param, value), headers=headers,
                     follow_redirects=False)

    try:
        acode, _ah, abody = get(value_a)
        bcode, _bh, bbody = get(value_b)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    alow, blow = (abody or "").lower(), (bbody or "").lower()

    def has_marker(text: str, marker: str) -> bool:
        # Word boundaries: "unlocked" must not satisfy a "locked" denial.
        return bool(re.search(r"\b" + re.escape(marker) + r"\b", text, re.I))

    base_denied = has_marker(alow, denied)
    probe_denied = has_marker(blow, denied)
    probe_success = has_marker(blow, success)
    evidence = (f"baseline={acode}/{len(abody or '')}b denied={base_denied}; "
                f"probe={bcode}/{len(bbody or '')}b denied={probe_denied} "
                f"success={probe_success}; cookie={cookie_source}")
    if not 200 <= acode < 300:
        return CheckResult("inconclusive",
                           f"the baseline answered HTTP {acode}; no denial page "
                           "to compare", evidence, host, _now())
    if not base_denied:
        return CheckResult("inconclusive",
                           f"the baseline does not show the denial marker "
                           f"{denied!r}; the change cannot be attributed to "
                           "the parameter", evidence, host, _now())
    if probe_success and not probe_denied:
        return CheckResult(
            "confirmed",
            f"changing {param!r} from {value_a!r} to {value_b!r} removed the "
            "denial marker and exposed the success page; the boolean URL "
            "parameter is the only authorization decision (read-only)",
            evidence, host, _now())
    if probe_denied:
        return CheckResult("not_found",
                           "the probe page still shows the denial marker",
                           evidence, host, _now())
    return CheckResult("inconclusive",
                       "the denial marker disappeared but the success marker "
                       "did not appear; no authorization verdict",
                       evidence, host, _now())


def check_session_id_in_url(finding: dict, inputs: dict,
                            project: Project) -> CheckResult:
    """Is a live session identifier placed in a redirect URL?

    One no-follow GET with the bound session. A session-like query parameter
    in Location confirms only when its value equals a cookie value this
    request carries (or a Set-Cookie value it just issued); a parameter that
    merely looks like a session id is inconclusive. Values are masked in the
    evidence.
    """
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the endpoint URL is required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import cookie_headers
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "", host, _now())
    bound = "" if operator_headers else _bound_session_cookie(project, url)
    if not operator_headers and not bound:
        return CheckResult("inconclusive",
                           "a session is required to tie the URL value to a real "
                           "session: paste one or scan with a bound login", "",
                           host, _now())
    request_headers = operator_headers or {"Cookie": bound}
    cookie_header = request_headers.get("Cookie", "")
    cookie_source = "operator" if operator_headers else "session"
    try:
        code, hdrs, _body = _http("GET", url, headers=request_headers,
                                  follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    location = hdrs.get("location") or ""
    keys = re.compile(r"(?i)^(phpsessid|jsessionid|sessionid|session_id|sid|"
                      r"asp\.net_sessionid)$|sess")

    def _candidates(target: str) -> list[tuple[str, str, str]]:
        """(name, value, where) for query and path matrix parameters.

        `;jsessionid=...` is the classic Java servlet form: the identifier
        lives in a path parameter, not a query string, and the old check saw
        only query parameters (so a real PracticeD session id was never judged).
        """
        parsed = urllib.parse.urlsplit(target)
        out = [(name, value, "query") for name, value in
               urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
               if keys.search(name)]
        for name, value in re.findall(r";([^;=]+)=([^;/?#]*)", parsed.path):
            if keys.search(name) and (name, value, "path") not in out:
                out.append((name, value, "path"))
        return out

    # A session id in the requested URL is already a finding: the redirect is
    # only one way for it to travel.  Look at both, and require a real cookie
    # match in either case so a merely session-looking value stays inconclusive.
    candidates = _candidates(url)
    if 300 <= code < 400 and location:
        for item in _candidates(urllib.parse.urljoin(url, location)):
            if item not in candidates:
                candidates.append(item)
    if not candidates:
        return CheckResult("not_found",
                           "the URL and its redirect carry no session-like "
                           "query or path parameter",
                           f"status={code}; session_keys=none; "
                           f"cookie={cookie_source}", host, _now())
    known = {}
    for part in cookie_header.split(";"):
        if "=" in part:
            name, value = part.strip().split("=", 1)
            known[name] = value
    known.update(_parse_cookies(hdrs.get("set-cookie", "")))
    for key, value, where in candidates:
        if value and value in known.values():
            masked = (value[:4] + "…" + value[-2:]) if len(value) > 8 else "…"
            return CheckResult(
                "confirmed",
                f"the requested URL or its redirect carries the live session "
                f"identifier {key!r} in a {where} parameter (value {masked}); "
                "it equals a cookie this request carries or was just issued — "
                "session IDs belong in headers, not URLs",
                f"status={code}; session_param={key}; location={where}; "
                f"masked={masked}; cookie_match=yes; cookie={cookie_source}",
                host, _now())
    names = ", ".join(k for k, _, _ in candidates)
    return CheckResult("inconclusive",
                       f"the URL or redirect carries session-like parameter(s) "
                       f"{names} but no value matches this session's cookies",
                       f"status={code}; session_param={names}; "
                       f"cookie_match=no; cookie={cookie_source}", host, _now())


def check_directory_listing_traversal(finding: dict, inputs: dict,
                                      project: Project) -> CheckResult:
    """Does a directory parameter list a directory above the web root?

    One clean control, then five depths for the target directory. Confirmed
    needs a 2xx response listing at least two well-known entries (passwd,
    shadow, group, hostname, hosts) while the control lists none. Read-only.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url or not param:
        return CheckResult("error", "the endpoint URL and directory parameter "
                           "are required", "", finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import cookie_headers, unavailable
    target = (inputs.get("target") or "etc").strip().strip("/") or "etc"
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "", host, _now())
    bound = "" if operator_headers else _bound_session_cookie(project, url)
    headers = operator_headers or ({"Cookie": bound} if bound else None)
    cookie_source = ("operator" if operator_headers
                     else ("session" if bound else "none"))

    def get(value: str) -> tuple[int, dict, str]:
        return _http("GET", _with_param(url, param, value), headers=headers,
                     follow_redirects=False)

    def entries(text: str) -> list[str]:
        low = text or ""
        return [name for name in ("passwd", "shadow", "group", "hostname", "hosts")
                if re.search(rf">\s*{name}\s*<|/{name}\b", low, re.I)]

    control = "udjat-nope-" + uuid.uuid4().hex[:8]
    try:
        ccode, chdrs, cbody = get(control)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"control request failed: {exc} — rerun",
                           "", host, _now())
    if unavailable(ccode, chdrs, cbody):
        return CheckResult("inconclusive",
                           "the control answered with a login/redirect/access gate",
                           f"control={ccode}; cookie={cookie_source}", host, _now())
    if entries(cbody):
        return CheckResult("inconclusive",
                           "the control already lists directory entries; this "
                           "response cannot prove traversal",
                           f"control={ccode}; cookie={cookie_source}", host, _now())
    outcomes = [f"control={ccode}"]
    for depth in range(4, 9):
        value = "../" * depth + target
        try:
            code, hdrs, body = get(value)
        except (OSError, ValueError, TimeoutError):
            outcomes.append(f"d{depth}=failed")
            continue
        found = entries(body)
        outcomes.append(f"d{depth}={code}/{','.join(found) or '0'}")
        if 200 <= code < 300 and len(found) >= 2:
            return CheckResult(
                "confirmed",
                f"the directory parameter walked {depth} levels up and listed "
                f"{target!r} ({', '.join(found)}); the control listed nothing",
                "; ".join(outcomes) + f"; cookie={cookie_source}", host, _now())
    return CheckResult("not_found",
                       "no tested depth listed the target directory",
                       "; ".join(outcomes) + f"; cookie={cookie_source}",
                       host, _now())


def check_xxe_file_read(finding: dict, inputs: dict,
                        project: Project) -> CheckResult:
    """Does an XML endpoint resolve an external entity to a local file?

    Two POSTs: a control document with no entity, then the same document with
    `<!ENTITY xxe SYSTEM "file:///etc/passwd">`. Confirmed needs the file's own
    first line in the response **and** a clean control; a refused mutation
    gate, a gate page or a transport error is `inconclusive`. Only a read is
    attempted — no `expect://`, no network entity, no write.
    """
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the XML endpoint URL is required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    bound = _bound_session_cookie(project, url)
    headers = {"Content-Type": "application/xml"}
    if bound:
        headers["Cookie"] = bound
    probe_body = ('<?xml version="1.0"?><!DOCTYPE stockCheck [<!ENTITY xxe '
                  'SYSTEM "file:///etc/passwd">]><stockCheck>'
                  '<productId>&xxe;</productId><storeId>1</storeId></stockCheck>')
    outcomes = []
    try:
        ccode, _ch, cbody = _http("POST", url, headers=headers,
                                  body=_XXE_CONTROL.encode(),
                                  follow_redirects=False, reason="xxe control")
    except PermissionError as exc:
        return CheckResult("inconclusive",
                           f"the mutation gate refused the POST: {exc}", "",
                           host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"control request failed: {exc} — rerun",
                           "", host, _now())
    outcomes.append(f"control={ccode}")
    if _PASSWD_MARKER in (cbody or ""):
        return CheckResult("inconclusive",
                           "the control response already contains the marker",
                           ";".join(outcomes), host, _now())
    try:
        code, _hdrs, body = _http("POST", url, headers=headers,
                                  body=probe_body.encode(),
                                  follow_redirects=False, reason="xxe file read")
    except PermissionError as exc:
        return CheckResult("inconclusive",
                           f"the mutation gate refused the POST: {exc}",
                           ";".join(outcomes), host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"probe request failed: {exc} — rerun",
                           ";".join(outcomes), host, _now())
    found = _PASSWD_MARKER in (body or "")
    outcomes.append(f"probe={code}/marker={found}")
    evidence = "; ".join(outcomes)
    if 200 <= code < 300 and found:
        return CheckResult("confirmed",
                           "the XML parser resolved an external entity to "
                           "/etc/passwd content", evidence, host, _now())
    if code >= 500:
        return CheckResult("inconclusive",
                           f"the endpoint answered HTTP {code}; a parser error is "
                           "not negative evidence", evidence, host, _now())
    return CheckResult("not_found",
                       "no external-entity resolution in this bounded probe",
                       evidence, host, _now())



def check_stored_header_markup(finding: dict, inputs: dict,
                               project: Project) -> CheckResult:
    """A request header is persisted by the app and rendered on a later GET.

    Three GETs: a baseline with a normal header, one probe that carries an
    inert ``<b id=...>`` marker in the chosen header, then a fresh GET with the
    normal header again. Confirmation needs the exact inert payload in the
    fresh response and its absence from the baseline — a page that merely
    echoes the probe header in the probe response cannot pass the fresh read.
    No script is sent; the marker is HTML only.
    """
    url = (inputs.get("url") or "").strip()
    header = (inputs.get("header") or "User-Agent").strip()
    if not url:
        return CheckResult("error", "the page URL is required", "",
                           finding.get("hostname") or "", _now())
    if header.lower() in {"host", "content-length", "cookie", "authorization",
                          "proxy-authorization"}:
        return CheckResult("error", "that header is transport/credential owned; "
                           "choose a page header such as User-Agent or Referer",
                           "", finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import cookie_headers, unavailable
    token = "udjh-" + uuid.uuid4().hex[:10]
    payload = f'<b id="{token}">{token}</b>'
    baseline_ua = "Mozilla/5.0 (Udjat stored-header baseline)"
    try:
        base_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", str(exc), "", host, _now())
    bound = bool(base_headers)
    if not base_headers:
        session_cookie = _bound_session_cookie(project, url)
        if session_cookie:
            base_headers = {"Cookie": session_cookie}
            bound = True

    def _send(value: str):
        return _http("GET", url, headers=base_headers | {header: value},
                     follow_redirects=False)

    try:
        bcode, bh, bbody = _send(baseline_ua)
        pcode, ph, pbody = _send(payload)
        fcode, fh, fbody = _send(baseline_ua)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    if unavailable(bcode, bh, bbody) or unavailable(fcode, fh, fbody):
        return CheckResult("inconclusive",
                           "the page answered a login/redirect/access gate; "
                           "header storage cannot be judged", "", host, _now())
    baseline_seen = payload in (bbody or "")
    fresh_seen = payload in (fbody or "")
    evidence = (f"baseline={bcode}; probe={pcode}; fresh={fcode}; "
                f"header={header[:40]}; baseline_marker={baseline_seen}; "
                f"fresh_marker={fresh_seen}; cookie={'session' if bound else 'none'}; "
                f"marker={token}")
    if fresh_seen and not baseline_seen:
        return CheckResult(
            "confirmed",
            "the inert header marker was stored and reappeared unescaped on a "
            "fresh GET with a normal header (stored markup injection; browser "
            "script execution untested)", evidence, host, _now(),
            request_line=f"GET {url}", response_excerpt=evidence[:EXCERPT_CAP])
    if baseline_seen:
        return CheckResult("inconclusive",
                           "the marker already appears in the baseline; this "
                           "page cannot isolate stored rendering", evidence, host, _now())
    return CheckResult("inconclusive",
                       "the marker did not reappear on the fresh read; storage "
                       "is not proven (not proof of safety)", evidence, host, _now())


def check_ldap_injection(finding: dict, inputs: dict,
                         project: Project) -> CheckResult:
    """Does a wildcard in a directory field widen the search?

    Two POSTs: a control value that cannot match, then a `*` wildcard. The
    verdict needs a differential (control finds nothing, the wildcard returns a
    row) and an authenticated page; a gate, a refused mutation, a 5xx or two
    identical outcomes are `inconclusive`/`not_found`, never confirmed on an
    error string alone.
    """
    url = (inputs.get("url") or "").strip()
    field = (inputs.get("field") or "login").strip()
    if not url:
        return CheckResult("error", "the directory endpoint URL is required",
                           "", finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import unavailable
    bound = _bound_session_cookie(project, url)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if bound:
        headers["Cookie"] = bound
    control = f"udjat-none-{uuid.uuid4().hex[:8]}"

    def _post(value: str) -> tuple[int, dict, str]:
        body = urllib.parse.urlencode({field: value, "password": "x"}).encode()
        return _http("POST", url, headers=headers, body=body,
                     follow_redirects=False, reason="ldap injection probe")

    try:
        ccode, chdrs, cbody = _post(control)
        pcode, _ph, pbody = _post("*")
    except PermissionError as exc:
        return CheckResult("inconclusive",
                           f"the mutation gate refused the POST: {exc}", "",
                           host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    ctext, ptext = cbody or "", pbody or ""
    evidence = (f"control={ccode}/{len(ctext)}b; wildcard={pcode}/{len(ptext)}b; "
                f"cookie={'session' if bound else 'none'}")
    if unavailable(pcode, _ph, ptext):
        return CheckResult("inconclusive",
                           "the wildcard request answered with a login/redirect "
                           "gate", evidence, host, _now())
    if pcode >= 500 or ccode >= 500:
        return CheckResult("inconclusive",
                           f"server error (control {ccode}, wildcard {pcode})",
                           evidence, host, _now())
    # A wildcard widens the result set only if the control found nothing and the
    # wildcard page is materially larger and carries no error line.
    error_words = ("error", "exception", "warning", "invalid")
    if (200 <= pcode < 300 and len(ptext) > len(ctext) + 40
            and not any(w in ptext.lower()[:2000] for w in error_words)):
        return CheckResult(
            "confirmed",
            "a `*` wildcard returned a larger result set than a value that "
            "cannot match; the directory filter is not escaped",
            evidence, host, _now())
    return CheckResult("not_found",
                       "the wildcard produced no differential against the "
                       "non-matching control", evidence, host, _now())


XPATH_SIGNATURES = (
    "xpath parse error", "invalid xpath", "xpathexception",
    "org.xml.sax", "xpath syntax error", "error parsing xpath",
)


def check_xpath_injection(finding: dict, inputs: dict,
                          project: Project) -> CheckResult:
    """Error-based XPath injection, bounded to two GETs.

    A random alphanumeric canary is sent first; the same canary with a trailing
    single quote is sent second. Confirmation requires a strong XPath error
    signature in the quoted response that is absent from the baseline. No
    boolean/time query, no data extraction, no restart, no external entity.
    A login gate, a 429, a 5xx without a signature, or an already-erroring
    baseline is inconclusive rather than a guessed verdict.
    """
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url or not param:
        return CheckResult("error", "url and param are required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import unavailable
    bound = _bound_session_cookie(project, url)
    headers = {"Cookie": bound} if bound else None
    canary = "udjat" + uuid.uuid4().hex[:8]
    exchanges: list[HTTPExchange] = []
    try:
        code_a, hdrs_a, body_a = _http(
            "GET", _with_param(url, param, canary), headers=headers,
            follow_redirects=False, capture=exchanges)
        code_b, hdrs_b, body_b = _http(
            "GET", _with_param(url, param, canary + "'"), headers=headers,
            follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun",
                           "", host, _now())
    text_a, text_b = body_a or "", body_b or ""
    low_a, low_b = text_a.lower(), text_b.lower()
    sig_a = [s for s in XPATH_SIGNATURES if s in low_a]
    sig_b = [s for s in XPATH_SIGNATURES if s in low_b]
    evidence = (f"baseline={code_a}/{len(text_a)}b; quoted={code_b}/{len(text_b)}b; "
                f"baseline_signatures={len(sig_a)}; quoted_signatures={len(sig_b)}; "
                f"cookie={'session' if bound else 'none'}; two GETs, no extraction")
    tail = exchanges[-1] if exchanges else None

    def answer(verdict: str, summary: str) -> CheckResult:
        return CheckResult(
            verdict, summary, evidence, host, _now(),
            request_line=tail.request_line if tail else "",
            response_excerpt=tail.response_excerpt if tail else "")

    if unavailable(code_a, hdrs_a, text_a):
        return answer("inconclusive",
                      "the baseline answered with a login/redirect/access gate")
    if code_a == 429 or code_b == 429:
        return answer("inconclusive",
                      f"rate-limited (A={code_a}, B={code_b}); no verdict")
    if sig_a and sig_b:
        return answer("inconclusive",
                      f"baseline already shows an XPath-ish error ({sig_a[0]!r}); "
                      "the quote cannot be isolated")
    if sig_b and not sig_a:
        return answer("confirmed",
                      f"the quote-appended value elicits an XPath error "
                      f"({sig_b[0]!r}) absent from the inert baseline — "
                      "error-based XPath injection signal (detection only)")
    if code_b >= 500:
        return answer("inconclusive",
                      f"the quoted request answered {code_b} without a bounded "
                      "XPath signature; an unexplained 5xx is not confirmation")
    return answer("not_found",
                  "no XPath error signature in either response — no "
                  "error-based signal in this bounded probe")


def check_idor_swap(finding: dict, inputs: dict,
                    project: Project) -> CheckResult:
    """Read another object through a tampered identifier (assisted).

    The operator supplies a marker that belongs to the OTHER object. Two GETs
    with the bound session: the tampered URL must return that marker, and the
    control URL (the operator's own object) must not. Without the marker the
    check refuses to guess — `inconclusive`.
    """
    url = (inputs.get("url") or "").strip()
    control_url = (inputs.get("control_url") or "").strip()
    peer_marker = (inputs.get("peer_marker") or "").strip()
    if not url or not peer_marker:
        return CheckResult("inconclusive",
                           "an object URL and the other object's marker are "
                           "required; without them IDOR cannot be judged", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import cookie_headers, unavailable
    try:
        operator_headers = cookie_headers(inputs)
    except ValueError as exc:
        return CheckResult("error", f"bad session cookie: {exc}", "", host, _now())
    bound = "" if operator_headers else _bound_session_cookie(project, url)
    headers = operator_headers or ({"Cookie": bound} if bound else None)
    cookie_source = ("operator" if operator_headers
                     else ("session" if bound else "none"))
    try:
        code, hdrs, body = _http("GET", url, headers=headers,
                                 follow_redirects=False)
        ccode, chdrs, cbody = ((0, {}, "") if not control_url else
                               _http("GET", control_url, headers=headers,
                                     follow_redirects=False))
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"request failed: {exc} — rerun", "",
                           host, _now())
    text = body or ""
    leaked = peer_marker in text
    control_leaked = peer_marker in (cbody or "")
    evidence = (f"tampered={code}/marker={leaked}; control={ccode}/"
                f"marker={control_leaked}; cookie={cookie_source}")
    if unavailable(code, hdrs, text):
        return CheckResult("inconclusive",
                           "the tampered request answered with a login/access gate",
                           evidence, host, _now())
    if leaked and not control_leaked:
        return CheckResult(
            "confirmed",
            "the session read the other object's marker through a tampered "
            "identifier; the control did not contain it",
            evidence, host, _now())
    if control_leaked:
        return CheckResult("inconclusive",
                           "the control page already contains the marker; the run "
                           "cannot attribute it to the swap", evidence, host, _now())
    return CheckResult("not_found",
                       "the other object's marker never appeared", evidence,
                       host, _now())



def check_upload_canary(finding: dict, inputs: dict,
                       project: Project) -> CheckResult:
    """Upload a harmless text canary and read it back.

    Only a `.txt` body with a marker is sent — an executable extension is
    impossible here by construction, and the filename is fixed. Confirmation
    needs the marker at the read URL (or in the upload response when it links
    the file); a delete URL, when supplied, is used afterwards and reported.
    """
    url = (inputs.get("url") or "").strip()
    read_url = (inputs.get("read_url") or "").strip()
    field = (inputs.get("field") or "file").strip()
    if not url:
        return CheckResult("error", "the upload endpoint URL is required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    marker = f"UDJAT-UPLOAD-{uuid.uuid4().hex[:10]}"
    boundary = "----udjat" + uuid.uuid4().hex[:12]
    filename = "udjat-canary.txt"
    # Some upload forms require a hidden size cap and their submit button;
    # without them PHP may ignore the multipart file entirely. These are
    # bounded text fields only — the file stays a fixed text/plain canary.
    try:
        extra_fields = json.loads(inputs.get("fields") or "{}")
    except (TypeError, ValueError):
        return CheckResult("error", "fields must be a JSON string map", "",
                           finding.get("hostname") or "", _now())
    if (not isinstance(extra_fields, dict) or len(extra_fields) > 20
            or any(not isinstance(k, str) or not isinstance(v, str)
                   or len(k) > 100 or len(v) > 1000
                   or any(x in k for x in ("\r", "\n", '"'))
                   for k, v in extra_fields.items())):
        return CheckResult("error",
                           "fields must be a bounded JSON string map with safe names",
                           "", finding.get("hostname") or "", _now())
    field_parts = "".join(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
        for k, v in extra_fields.items())
    payload = (field_parts +
               f"--{boundary}\r\n"
               f'Content-Disposition: form-data; name="{field}"; '
               f'filename="{filename}"\r\n'
               "Content-Type: text/plain\r\n\r\n"
               f"{marker}\r\n"
               f"--{boundary}--\r\n").encode()
    bound = _bound_session_cookie(project, url)
    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    if bound:
        headers["Cookie"] = bound
    try:
        code, _hdrs, body = _http("POST", url, headers=headers, body=payload,
                                  follow_redirects=False, reason="upload canary")
    except PermissionError as exc:
        return CheckResult("inconclusive",
                           f"the mutation gate refused the upload: {exc}", "",
                           host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"upload failed: {exc} — rerun", "",
                           host, _now())
    outcomes = [f"upload={code}"]
    if 300 <= code < 400:
        return CheckResult("inconclusive",
                           "the upload answered a redirect (likely a login gate); "
                           "bind a session and rerun", ";".join(outcomes), host,
                           _now())
    seen = marker in (body or "")
    rcode = 0
    if read_url:
        try:
            rcode, _rh, rbody = _http("GET", read_url, follow_redirects=False)
        except (OSError, ValueError, TimeoutError) as exc:
            outcomes.append(f"read=failed({type(exc).__name__})")
            return CheckResult("inconclusive",
                               "the canary was uploaded but the read-back failed; "
                               "rerun the read URL", ";".join(outcomes), host, _now())
        seen = marker in (rbody or "")
        outcomes.append(f"read={rcode}/marker={seen}")
    delete_note = ""
    delete_url = (inputs.get("delete_url") or "").strip()
    if delete_url and seen:
        try:
            dcode, _dh, _db = _http("GET", delete_url, follow_redirects=False,
                                    reason="delete upload canary")
            delete_note = f"; delete={dcode}"
        except (OSError, ValueError, TimeoutError, PermissionError) as exc:
            delete_note = f"; delete=refused({type(exc).__name__})"
    evidence = "; ".join(outcomes) + delete_note
    if seen and 200 <= (rcode or code) < 300:
        return CheckResult(
            "confirmed",
            "a plain-text file was accepted and served back with its marker" +
            (" (delete requested)" if delete_note else ""),
            evidence, host, _now())
    return CheckResult("not_found",
                       "the canary was not retrievable from the upload response "
                       "or the read URL", evidence, host, _now())


def check_logout_invalidation(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    """Does the old session cookie still read a protected page after logout?

    Baseline with the bound session, one logout request, then a replay of the
    SAME cookie. Confirmation needs the protected marker to survive the logout.
    When login fields are supplied the check signs back in and saves the fresh
    cookie, so the operator's session is not lost; a failed re-login is
    reported explicitly.
    """
    logout_url = (inputs.get("logout_url") or "").strip()
    protected_url = (inputs.get("protected_url") or "").strip()
    marker = (inputs.get("marker") or "").strip()
    if not logout_url or not protected_url or not marker:
        return CheckResult("error",
                           "logout URL, protected URL and a marker are required",
                           "", finding.get("hostname") or "", _now())
    try:
        host = _checked_host(protected_url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    from app.detection_probes import unavailable
    cookie = _bound_session_cookie(project, protected_url)
    if not cookie:
        return CheckResult("inconclusive",
                           "no bound session cookie for this host; bind a session "
                           "before judging logout invalidation", "", host, _now())
    headers = {"Cookie": cookie}
    try:
        bcode, _bh, bbody = _http("GET", protected_url, headers=headers,
                                  follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"baseline failed: {exc} — rerun", "",
                           host, _now())
    if marker not in (bbody or ""):
        return CheckResult("inconclusive",
                           "the protected page does not contain the marker with "
                           "the bound session; the test is invalid", "", host, _now())
    try:
        lcode, _lh, _lb = _http("GET", logout_url, headers=headers,
                                follow_redirects=False)
        rcode, rhdrs, rbody = _http("GET", protected_url, headers=headers,
                                    follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"logout/replay failed: {exc} — rerun",
                           "", host, _now())
    survived = marker in (rbody or "")
    evidence = (f"baseline={bcode}; logout={lcode}; replay={rcode}; "
                f"marker_after_logout={survived}")
    relogin_note = ""
    login_url = (inputs.get("login_url") or "").strip()
    username = inputs.get("username") or ""
    password = inputs.get("password") or ""
    if login_url and username and password:
        user_field = (inputs.get("user_field") or "login").strip()
        pass_field = (inputs.get("pass_field") or "password").strip()
        body = urllib.parse.urlencode({user_field: username, pass_field: password}).encode()
        try:
            gcode, gh, _gb = _http("POST", login_url, body=body,
                                    follow_redirects=False, reason="session relogin")
            raw = gh.get("set-cookie") or ""
            pairs = _cookie_pairs(raw)
            if pairs:
                candidate = "; ".join(f"{k}={v}" for k, v in pairs)
                # Never overwrite a working session with an unverified cookie:
                # a login page that answers 302 without a real session used to
                # replace PHPSESSID with `security_level` alone, and every later
                # probe then read as anonymous.
                try:
                    vcode, _vh, vbody = _http("GET", protected_url,
                                              headers={"Cookie": candidate},
                                              follow_redirects=True)
                    verified = 200 <= vcode < 300 and marker in (vbody or "")
                except Exception:                     # noqa: BLE001
                    verified = False
                from app.runtime import current
                try:
                    ctx = current.get() or {}
                except LookupError:
                    ctx = {}
                name = str(ctx.get("session") or "").strip()
                if verified and name:
                    sessions.save_session(project, name, "authenticated",
                                         urllib.parse.urlsplit(login_url).netloc,
                                         candidate)
                relogin_note = (f"; relogin={gcode}/saved({len(pairs)})" if verified
                                else f"; relogin={gcode}/unverified")
            else:
                relogin_note = f"; relogin={gcode}/no-cookie"
        except Exception as exc:                      # noqa: BLE001
            relogin_note = f"; relogin=failed({type(exc).__name__})"
    evidence += relogin_note
    if survived and 200 <= rcode < 300:
        return CheckResult(
            "confirmed",
            "the pre-logout cookie still reads the protected page; the session "
            "survived logout" + (" and was re-established" if relogin_note else ""),
            evidence, host, _now())
    location = (rhdrs.get("location") or "").lower()
    gated = unavailable(rcode, rhdrs, rbody) or (
        300 <= rcode < 400 and any(word in location for word in
                                   ("login", "signin", "sign-in", "auth")))
    if gated:
        return CheckResult("not_found",
                           "the replay was sent to a login/access gate, so the "
                           "session is invalidated" + relogin_note.replace(";", ","),
                           evidence, host, _now())
    return CheckResult("inconclusive",
                       f"the replay answered HTTP {rcode} without the marker" +
                       relogin_note, evidence, host, _now())



_COOKIE_ATTRS = {"expires", "path", "domain", "samesite", "max-age",
                 "httponly", "secure", "version", "comment"}


def _cookie_pairs(raw: str) -> list[tuple[str, str]]:
    """Every cookie pair from a combined Set-Cookie header, attributes dropped.

    urllib joins multiple Set-Cookie headers with ", ", so keeping only the
    first pair silently lost PHPSESSID whenever the app also set a preference
    cookie — the session then read as anonymous.
    """
    pairs: list[tuple[str, str]] = []
    for name, value in re.findall(r"([A-Za-z0-9_.\-]+)=([^;,\s]+)", raw or ""):
        if name.lower() in _COOKIE_ATTRS:
            continue
        pairs.append((name, value))
    return pairs


def check_captcha_reuse(finding: dict, inputs: dict,
                        project: Project) -> CheckResult:
    """Is one valid CAPTCHA value accepted twice?

    One value, exactly two submissions — never a guess, never a loop. If the
    first submission is rejected the run stops as `inconclusive`: a value the
    server did not accept proves nothing about reuse. Confirmation needs the
    same body accepted on both attempts.
    """
    url = (inputs.get("url") or "").strip()
    field = (inputs.get("captcha_field") or "captcha").strip()
    value = (inputs.get("captcha_value") or "").strip()
    marker = (inputs.get("success_marker") or "").strip()
    if not url or not value or not marker:
        return CheckResult("error",
                           "the form URL, one valid captcha value and the success "
                           "marker are required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    fields = {field: value}
    for pair in (inputs.get("extra_fields") or "").split("&"):
        if "=" in pair:
            key, val = pair.split("=", 1)
            if key.strip():
                fields[key.strip()] = urllib.parse.unquote(val)
    body = urllib.parse.urlencode(fields).encode()
    bound = _bound_session_cookie(project, url)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if bound:
        headers["Cookie"] = bound

    def submit() -> tuple[int, str]:
        return _http("POST", url, headers=headers, body=body,
                     follow_redirects=False, reason="captcha reuse")

    try:
        first_code, _fh, first_body = submit()
    except PermissionError as exc:
        return CheckResult("inconclusive",
                           f"the mutation gate refused the submission: {exc}", "",
                           host, _now())
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"the first submission failed: {exc}",
                           "", host, _now())
    first_ok = marker in (first_body or "") and 200 <= first_code < 300
    evidence = f"first={first_code}/marker={marker in (first_body or '')}"
    if not first_ok:
        return CheckResult("inconclusive",
                           "the supplied value was not accepted once, so reuse "
                           "cannot be judged; supply a fresh valid value",
                           evidence, host, _now())
    try:
        second_code, _sh, second_body = submit()
    except Exception as exc:                          # noqa: BLE001
        return CheckResult("inconclusive",
                           f"the second submission failed: {type(exc).__name__}; "
                           "reuse is unknown", evidence, host, _now())
    second_ok = marker in (second_body or "") and 200 <= second_code < 300
    evidence += f"; second={second_code}/marker={second_ok}"
    if second_ok:
        return CheckResult("confirmed",
                           "the same CAPTCHA value was accepted twice; the control "
                           "is not single-use", evidence, host, _now())
    return CheckResult("not_found",
                       "the second submission with the same value was refused; "
                       "the control is single-use", evidence, host, _now())


_BACKUP_SUFFIXES = (".bak", ".old", "~", ".swp", ".zip", ".tar.gz", ".sql")
_BACKUP_MARKERS = ("<?php", "[core]", "ref:", "INSERT INTO", "CREATE TABLE",
                   "PK\x03\x04", "\x1f\x8b")


def check_backup_file(finding: dict, inputs: dict,
                      project: Project) -> CheckResult:
    """Is a backup/editor copy of this page served as source?

    Reads only. The page itself is the control; a candidate counts only when it
    answers 2xx, differs from the control body and carries source/archive
    markers. A candidate identical to the page (a soft-404) never confirms.
    """
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the page URL is required", "",
                           finding.get("hostname") or "", _now())
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    try:
        ccode, _ch, cbody = _http("GET", url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"the control request failed: {exc}",
                           "", host, _now())
    base = url.rstrip("/")
    candidates = [base + suffix for suffix in _BACKUP_SUFFIXES]
    root = urllib.parse.urlsplit(url)
    for name in ("backup.zip", "db.sql", ".git/HEAD"):
        candidates.append(f"{root.scheme}://{root.netloc}/{name}")
    hits: list[str] = []
    tried = 0
    for candidate in candidates:
        if candidate == url:
            continue
        tried += 1
        try:
            code, hdrs, body = _http("GET", candidate, follow_redirects=False)
        except (OSError, ValueError, TimeoutError, PermissionError):
            continue
        if not 200 <= code < 300:
            continue
        text = body or ""
        if text == (cbody or ""):
            continue
        marker = next((m for m in _BACKUP_MARKERS if m in text), "")
        ctype = (hdrs.get("content-type") or "").split(";")[0]
        archive = ctype in ("application/zip", "application/gzip",
                            "application/x-gzip", "application/octet-stream")
        if marker or (archive and len(text) > 200):
            hits.append(f"{urllib.parse.urlsplit(candidate).path}:{code}"
                        f":{ctype or '-'}:{len(text)}b:marker={marker or 'archive'}")
    evidence = f"control={ccode}; tried={tried}; hits={len(hits)}"
    if hits:
        evidence += "; " + "; ".join(hits[:4])
        return CheckResult("confirmed",
                           "a backup or VCS copy of the page is served with "
                           "source/archive content", evidence, host, _now())
    return CheckResult("not_found",
                       "no backup variant returned source content; a soft-404 "
                       "identical to the page is ignored", evidence, host, _now())


def check_wsdl_endpoint(finding: dict, inputs: dict,
                        project: Project) -> CheckResult:
    """Does the SOAP endpoint publish its WSDL without authentication?"""
    url = (inputs.get("url") or "").strip()
    if not url:
        return CheckResult("error", "the SOAP endpoint URL is required", "",
                           finding.get("hostname") or "", _now())
    if "wsdl" not in url.lower():
        url = url + ("&" if "?" in url else "?") + "wsdl"
    try:
        host = _checked_host(url, project, finding.get("hostname") or "")
    except (PermissionError, ValueError) as exc:
        return CheckResult("error", f"scope refusal or bad URL: {exc}", "",
                           finding.get("hostname") or "", _now())
    try:
        code, hdrs, body = _http("GET", url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"the WSDL request failed: {exc}",
                           "", host, _now())
    text = body or ""
    ctype = (hdrs.get("content-type") or "").split(";")[0].lower()
    wsdl = ("<definitions" in text or "wsdl:definitions" in text or
            ("<wsdl" in text and "targetNamespace" in text))
    evidence = (f"status={code}; content-type={ctype or '-'}; "
                f"bytes={len(text)}; wsdl={wsdl}")
    if wsdl and 200 <= code < 300:
        return CheckResult("confirmed",
                           "the SOAP service publishes a WSDL document "
                           "anonymously", evidence, host, _now())
    return CheckResult("not_found",
                       "the WSDL request did not return a definitions document",
                       evidence, host, _now())


CHECK_FUNCS: dict[str, Callable[[dict, dict, Project], CheckResult]] = {
    "lfi-canary-probe": check_lfi_canary,
    "stored-markup-probe": check_stored_markup,
    "weak-session-id-probe": check_weak_session,
    "login-throttle-probe": check_login_throttle,
    "role-page-access-probe": check_role_page,
    "encoding-oracle-probe": check_encoding_oracle,
    "authorization-matrix": check_authorization_matrix,
    "http-methods-xst": check_http_methods_xst,
    "heartbleed-weak-ssl": check_heartbleed_weak_ssl,
    "shellshock-cgi-probe": check_shellshock_cgi,
    "jwt-alg-none-bypass": check_jwt_alg_none,
    "jwt-weak-secret-probe": check_jwt_weak_secret,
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
    "ssrf-oob-probe": check_ssrf_probe,
    "xxe-oob-probe": check_xxe_probe,
    "lfi-traversal-probe": check_lfi_traversal_probe,
    "graphql-introspection-exposure": check_graphql_introspection,
    "iis-shortname-enum": check_iis_shortname,
    "open-redirect-probe": check_open_redirect,
    "cors-live-probe": check_cors_live_probe,
    "transport-hygiene-check": check_transport_hygiene,
    "header-route-override": check_header_route_override,
    "cache-poisoning-probe": check_cache_poisoning_probe,
    "file-upload-probe": check_upload_probe,
    "price-tamper-reflect": check_price_tamper_reflect,
    "price-tamper-accepted": check_price_tamper_accepted,
    "stored-header-markup": check_stored_header_markup,
    "session-invalidation-replay": check_session_invalidation,
    "clickjacking-frame-protection-missing": check_frame_protection,
    "csrf-detection-methodology-state-changing-endpoint-with-no-a": check_csrf_surface,
    "log-injection-probe": check_log_injection,
    "phpinfo-page-exposed": check_phpinfo_page,
    "second-order-injection-candidate": check_second_order_sink,
    "host-header-injection": check_host_header_injection,
    "traversal-file-read": check_traversal_file_read,
    "java-deserialization-surface": check_java_deserialization_surface,
    "java-deserialization-acceptance": check_java_deserialization_acceptance,
    "disclosure-endpoint": check_disclosure_endpoint,
    "reflected-marker": check_reflected_marker,
    "reflected-json-sink": check_reflected_json_marker,
    "direct-file-access": check_direct_file_access,
    "user-agent-access": check_user_agent_access,
    "cookie-markup-sink": check_cookie_markup_sink,
    "reflected-script-xss": check_reflected_script_xss,
    "boolean-param-access": check_boolean_param_access,
    "session-id-in-url": check_session_id_in_url,
    "traversal-directory-list": check_directory_listing_traversal,
    "xxe-file-read": check_xxe_file_read,
    "ldap-injection": check_ldap_injection,
    "xpath-injection": check_xpath_injection,
    "idor-swap": check_idor_swap,
    "upload-canary": check_upload_canary,
    "logout-invalidation": check_logout_invalidation,
    "captcha-reuse": check_captcha_reuse,
    "backup-file-probe": check_backup_file,
    "wsdl-endpoint": check_wsdl_endpoint,
}

INPUT_SPECS: dict[str, list[InputField]] = {
    "authorization-matrix": [
        InputField("matrix", "Session metadata and known test objects (JSON)", "textarea", True, "",
            "A/B roles, tenants and user IDs; 3–20 objects with known canary/ownership fields, allowed sessions and a protected negative control. GET by default; query-only POST requires method=POST and read_only=true, bound to the preview."),
        InputField("cookie_a", "Session A cookie", "password", True),
        InputField("cookie_b", "Session B cookie", "password", True),
    ],
    "jwt-alg-none-bypass": [
        InputField("token", "JWT token", "textarea", True, "",
                   "A currently-valid token from your own test session — the tool "
                   "crafts an alg=none twin and compares server responses."),
        InputField("endpoint", "Protected endpoint path", "text", False, "/",
                   "Path to test, e.g. /api/v1/users (default /)."),
        InputField("location", "Token transport: header | query", "text", False, "header",
                   "Use query for the PracticeD/legacy ?token= shape; both are GET-only."),
        InputField("param", "Query parameter when location=query", "text", False, "token", ""),
        InputField("confirm", "Second confirmation: this token is from MY OWN test "
                   "session on an authorized target", "checkbox", True, "",
                   "AUTHN playbooks are classified critical, so they need the "
                   "second gate on top of Approve."),
    ],
    "shellshock-cgi-probe": [
        InputField("confirm", "Second confirmation: this host is in my authorized "
                   "scope and I accept a CVE-2014-6271 family probe", "checkbox",
                   True, "",
                   "Zero-input check: it uses the finding's own /cgi-bin/ path "
                   "and sends two GETs. The header carries a harmless echo "
                   "marker only — never a command, file read or reverse shell "
                   "— and the verdict can be inconclusive or not_found, never "
                   "confirmed."),
    ],
    "jwt-weak-secret-probe": [
        InputField("url", "Protected GET endpoint URL", "url", True, "",
                   "The endpoint must reject anonymous/invalid tokens and accept your original JWT."),
        InputField("token", "Original signed HS256/384/512 JWT", "textarea", True, "",
                   "Tried offline against a small weak-key list; no request per key."),
        InputField("claim", "Claim to change in the forged token", "text", False, "admin",
                   "Must already exist in the payload; the value is replaced."),
        InputField("value", "Forged claim value", "text", False, "true", ""),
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
    "ssrf-oob-probe": [
        InputField("url", "Endpoint URL (with the URL-taking parameter)",
                   "url", True, "",
                   "The request you suspect fetches a URL server-side."),
        InputField("param", "Parameter name", "text", True, "",
                   "e.g. url, redirect, next, callback, image, import."),
        InputField("allow_metadata", "Allow cloud-metadata range payloads "
                   "(default-DENY — explicit opt-in)", "checkbox", False, "",
                   "When off, nothing is ever sent to 169.254.x.x / "
                   "metadata.google.internal."),
        InputField("oast_session", "OAST session id (OOB path only)", "text",
                   False, "",
                   "From the project OAST page. Required only when the OOB "
                   "double-gate is checked."),
        InputField("oob_confirm", "Double-gate: send the OAST callback payload "
                   "(needs an active OAST session)", "checkbox", False, "",
                   "Off by default: the reflection check alone never contacts "
                   "any external host."),
    ],
    "xxe-oob-probe": [
        InputField("url", "XML endpoint URL", "url", True, "",
                   "SOAP/upload/API endpoint that parses XML."),
        InputField("oast_session", "OAST session id", "text", True, "",
                   "External-DTD confirmation is OOB-only; register a session "
                   "on the project OAST page first."),
        InputField("oob_confirm", "Double-gate: send the external-DTD payload",
                   "checkbox", True, "",
                   "Marker body only — no file-read payloads are ever sent."),
    ],
    "lfi-traversal-probe": [
        InputField("url", "Endpoint URL (with the file/path parameter)",
                   "url", True, ""),
        InputField("param", "Parameter name", "text", True, "",
                   "e.g. file, path, page, download, include."),
        InputField("confirm", "Second confirmation: I accept 4 bounded "
                   "traversal-marker requests (no file content is read)",
                   "checkbox", True, ""),
    ],
    "graphql-introspection-exposure": [
        InputField("url", "GraphQL endpoint URL", "url", True, "",
                   "The endpoint that answered, e.g. https://host/graphql. "
                   "One POST + one GET introspection query — no pagination "
                   "follow-up."),
    ],
    "iis-shortname-enum": [
        InputField("url", "Site root URL (blank = auto-detect scheme)",
                   "url", False, "",
                   "Root like https://host — exactly 3 bounded tilde probes "
                   "are sent; no shortname brute-forcing."),
    ],
    "open-redirect-probe": [
        InputField("url", "Endpoint URL (with the redirect-shaped parameter)",
                   "url", True, ""),
        InputField("param", "Parameter name", "text", True, "",
                   "e.g. next, url, return, continue, redirect. Only this "
                   "parameter is swapped for reserved example.org canary "
                   "spellings (<=8 requests); redirects are never followed."),
        InputField("cookie", "Session cookie (optional — authenticated targets)",
                   "text", False, "",
                   "Sent only to this exact target; auto_checks fills it from the "
                   "host-bound stored session. Values are never logged."),
    ],
    "cors-live-probe": [
        InputField("url", "URL to probe (an endpoint that answered with "
                   "CORS headers)", "url", True, "",
                   "Baseline + canary-origin GET + preflight OPTIONS + "
                   "null-origin GET (4 requests, no redirect follow). The "
                   "canary origin never resolves."),
    ],
    "transport-hygiene-check": [
        InputField("url", "Page URL (blank = https://host/)", "url", False, "",
                   "One GET (+ at most one redirect hop): cookie attribute "
                   "presence, enforced CSP and HSTS are reported; cookie "
                   "values are never recorded."),
    ],
    "clickjacking-frame-protection-missing": [
        InputField("url", "HTML page URL", "url", True, "",
                   "One header-only GET. X-Frame-Options and the CSP "
                   "frame-ancestors directive are read from the response; the "
                   "page is never framed, rendered or clicked."),
        InputField("cookie", "Optional session cookie", "password", False, "",
                   "Only needed when the page requires a login this project "
                   "already holds."),
    ],
    "header-route-override": [
        InputField("url", "Any page on the host (blank = https://host/)", "url",
                   False, "",
                   "Four read-only GETs: one sentinel 404, then the same "
                   "path with X-Original-URL, X-Rewrite-URL and "
                   "X-Forwarded-Prefix set to /. No path is modified and "
                   "no payload is sent."),
    ],
    "file-upload-probe": [
        InputField("url", "Upload endpoint URL", "url", True, "",
                   "POST target (multipart). Exactly 2 requests: one "
                   "inert-marker upload + one fetch-back when the server "
                   "reveals the stored path."),
        InputField("field", "Form field name", "text", False, "file",
                   "The file input's name attribute."),
        InputField("fetch_url", "Fetch-back URL (blank = parse from the "
                   "upload response)", "url", False, "",
                   "Override when the server's response does not reveal "
                   "where the file landed."),
        InputField("confirm", "Second confirmation: I accept dropping one "
                   "inert .html marker file on the target", "checkbox",
                   True, "",
                   "No script content is ever uploaded."),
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
        InputField("data", "Request body (optional — form or JSON)", "text", False, "",
                   "e.g. postId=5&Submit=Submit or {\"email\":\"you@example.test\"}. "
                   "The carrier is detected from the body/content type; leave "
                   "blank for a query-string parameter."),
        InputField("method", "HTTP method (default: GET, or POST with a body)",
                   "text", False, "",
                   "GET/POST/PUT/PATCH/DELETE. The same method is used for the "
                   "sqlmap request file and the in-house fallback."),
        InputField("content_type", "Body content type (default: auto-detect)",
                   "text", False, "",
                   "application/json for API/login bodies, or "
                   "application/x-www-form-urlencoded for forms."),
        InputField("headers", "Extra request headers (JSON object, optional)",
                   "textarea", False, "",
                   "e.g. {\"Authorization\":\"Bearer ...\"} or {\"X-API-Key\":\"...\"}. "
                   "Host, Content-Length and transfer headers are ignored; values "
                   "are redacted from stored logs."),
        InputField("level", "sqlmap level (1-5; default 3)", "text", False, "3",
                   "Higher levels exercise more payload/header permutations. "
                   "3 is the approved-lab default; 1 is the quiet baseline."),
        InputField("risk", "sqlmap risk (1-2 only; default 2)", "text", False, "2",
                   "Risk 2 adds time-based tests. Risk 3 is refused in code: it "
                   "can include write-shaped OR/UPDATE tests."),
        InputField("prefix", "Quoting prefix (optional — from the context sweep)",
                   "text", False, "",
                   "e.g. ')) closes a value that a bare ' never reaches. Passed "
                   "to sqlmap as --prefix; level/risk stay at 1."),
        InputField("suffix", "Comment suffix (optional — from the context sweep)",
                   "text", False, "",
                   "e.g. -- - completes the injected expression. Passed to sqlmap "
                   "as --suffix; only the quoting context changes."),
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
                   "'param' inside this body; PracticeA exec only executes on a "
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
    "price-tamper-accepted": [
        InputField("url", "Order page URL (carries the POST form)", "url", True, "",
                   "One GET + two POSTs: the untouched form, then the same form "
                   "with only the price field replaced by a tiny decimal."),
        InputField("price_param", "Price-family field name", "text", False,
                   "ticket_price", "e.g. price, amount, unit_price, ticket_price."),
        InputField("quantity_param", "Quantity field name", "text", False,
                   "ticket_quantity", "The quantity field is kept at the form default."),
        InputField("canary_price", "Canary price (plain decimal)", "text", False,
                   "0.01", "Must be materially lower than the form's original price."),
        InputField("total_label", "Text that precedes the server total", "text",
                   False, "Total amount", "The first number after this label is the total."),
        InputField("fields", "Other form fields / submit button (JSON)", "textarea",
                   False, "{}", "e.g. {\"action\":\"order\"}; hidden fields are carried automatically."),
        InputField("cookie", "Session cookie (optional — authenticated order page)",
                   "password", False, "", "Values are redacted."),
        InputField("confirm", "Second confirmation: I accept two order POSTs on this "
                   "in-scope lab page (no checkout is followed)", "checkbox", True, ""),
    ],
    "stored-header-markup": [
        InputField("url", "Page that stores and renders the header", "url", True),
        InputField("header", "Request header to carry the marker", "text", False,
                   "User-Agent", "User-Agent or Referer; transport/credential headers are refused."),
        InputField("cookie", "Session cookie (optional — authenticated page)",
                   "password", False, "", "Values are redacted."),
        InputField("confirm", "Second confirmation: I accept writing one inert "
                   "marker row to the lab's visitor log", "checkbox", True, ""),
    ],
    "price-tamper-reflect": [
        InputField("url", "Cart/checkout URL (with the price parameter)", "url",
                   True, "", "Fetched unchanged once, then with only the "
                   "chosen price parameter replaced. Two GETs, no cart action."),
        InputField("param", "Price-family parameter", "text", True, "",
                   "e.g. price, amount, total, coupon — prefilled from the "
                   "discovered parameter when available."),
        InputField("amount", "Canary amount (plain decimal)", "text", False,
                   "0.01", "Use an amount that cannot appear in the baseline "
                   "page by accident (default 0.01)."),
        InputField("total_field", "JSON field carrying the server-side total",
                   "text", False, "", "Optional numeric JSON field to compare. "
                   "Reflection or a changed response total is a candidate only; "
                   "independent evidence of trusted pricing is required."),
    ],
    "session-invalidation-replay": [
        InputField("protected_marker", "Unique marker in your protected test-account response", "text", True, "",
                   "8–200 characters; must be absent anonymously. Three GETs compare anonymous/new/old sessions; no account change is performed."),
        InputField("url", "Protected test URL", "url", True, "",
                   "A page only your test account can open (used to compare "
                   "both cookies). Read-only GET."),
        InputField("old_cookie", "Cookie from BEFORE the change", "password",
                   True, "", "The session cookie you captured before changing "
                   "the password/role; replayed once."),
        InputField("new_cookie", "Cookie from AFTER the change", "password",
                   True, "", "A freshly logged-in cookie for the same account; "
                   "the granted baseline."),
        InputField("confirm", "Second confirmation: I already changed my OWN "
                   "test account's password or role and want the old cookie "
                   "replayed", "checkbox", True, ""),
    ],
    "http-smuggling-probe": [
        InputField("url", "Target URL", "url", True, "",
                   "smuggler.py CL.TE/TE.CL probes. High false-positive risk — "
                   "confirm any hit with a second variant."),
        InputField("confirm", "Second confirmation: I accept sending desync probes "
                   "to this in-scope target", "checkbox", True, ""),
    ],
    "cache-poisoning-probe": [
        InputField("url", "Page URL to probe", "url", True, "",
                   "A unique query key is added automatically; the canonical URL "
                   "is never written to."),
        InputField("header", "Unkeyed header to test", "text", False,
                   "X-Forwarded-Host",
                   "One of X-Forwarded-Host, X-Forwarded-Scheme or "
                   "X-Forwarded-Proto. The value is a reserved .invalid canary."),
        InputField("confirm", "Second confirmation: I accept that this writes one "
                   "cache entry which outlives the request", "checkbox", True, ""),
    ],
}

# Shared cookie field exposes stored-session selection in the existing Approve UI.
for _pb in ("lfi-traversal-probe", "file-upload-probe", "transport-hygiene-check"):
    INPUT_SPECS[_pb].append(InputField("cookie", "Authenticated test-session cookie", "password", False, "", "Use an existing own test session; values are redacted."))
INPUT_SPECS["file-upload-probe"].append(InputField("fields", "Additional multipart form fields (JSON)", "textarea", False, "{}", "Hidden/CSRF fields and the submit button, e.g. Upload. No file content here."))
INPUT_SPECS["csrf-detection-methodology-state-changing-endpoint-with-no-a"] = [
    InputField("url", "Page carrying the state-changing form", "url", True, "",
               "One read-only GET. Nothing is submitted and no token is dropped from a real request."),
    InputField("cookie", "Session cookie (optional)", "password", False, "",
               "Only to read an authenticated form; values are redacted."),
]
INPUT_SPECS["phpinfo-page-exposed"] = [
    InputField("url", "phpinfo route URL", "url", True, "",
               "The exact route to read, e.g. /phpinfo.php. One GET; no configuration value is quoted."),
    InputField("cookie", "Session cookie (optional)", "password", False, "",
               "Only for a route that sits behind the login."),
]
INPUT_SPECS["host-header-injection"] = [
    InputField("url", "Page URL (blank = host root)", "url", False, ""),
]
INPUT_SPECS["http-methods-xst"] = [
    InputField("url", "Origin URL (blank = finding host)", "url", False, "",
               "Keeps the port when the finding is host-only, e.g. http://127.0.0.1:8081."),
]
INPUT_SPECS["sqlmap-injection-probe"] = [
    InputField("url", "Target URL (include the parameter for GET)", "url", True),
    InputField("param", "Parameter to test", required=True),
    InputField("data", "POST body (optional)", "textarea", False, ""),
    InputField("method", "GET | POST", default="GET"),
    InputField("content_type", "POST content type (optional)", default=""),
    InputField("headers", "Extra request headers (JSON, optional)", "textarea", False, ""),
    InputField("cookie", "Session cookie (optional)", "password", False, "",
               "Values are redacted."),
    InputField("level", "sqlmap level (1-5)", default="3"),
    InputField("risk", "sqlmap risk (1-2; 3 is refused because it can write)", default="1"),
    InputField("deep", "Force the full BEU pass past sqlmap's heuristic skip "
               "(authorized lab only)", "checkbox", False, ""),
    InputField("confirm", "Second confirmation: I accept sqlmap detection traffic "
               "on this in-scope endpoint", "checkbox", True, ""),
]
INPUT_SPECS["traversal-file-read"] = [
    InputField("url", "Endpoint URL that takes the file/path parameter", "url", True),
    InputField("param", "File/path parameter name", required=True),
    InputField("file", "Target file relative to the traversal root", default="etc/passwd"),
    InputField("marker", "Text that proves the file was read", default="root:x:0:0"),
    InputField("cookie", "Session cookie for that endpoint (optional)", "password",
               False, "", "Values are redacted. Wins over the scan's bound session."),
]
INPUT_SPECS["java-deserialization-surface"] = [
    InputField("url", "Page or endpoint to inspect (GET only)", "url", True),
    InputField("param", "Serialized-object parameter/field name to look for", default="token"),
]
INPUT_SPECS["reflected-marker"] = [
    InputField("url", "Endpoint URL", "url", True),
    InputField("source", "query | header", default="query"),
    InputField("name", "Parameter or header name", default="q"),
]
INPUT_SPECS["reflected-json-sink"] = [
    InputField("url", "JSON-producing endpoint URL", "url", True),
    InputField("param", "Parameter name", required=True),
    InputField("cookie", "Authenticated test-session cookie", "password", False, "",
               "Values are redacted."),
]
INPUT_SPECS["direct-file-access"] = [
    InputField("url", "Page that declares the folder restriction", "url", True),
    InputField("file_url", "Direct URL of one file in that folder", "url", True),
    InputField("restriction_marker", "Text that states the restriction", default="authorized users"),
    InputField("cookie", "Session cookie for the declaring page (optional)", "password", False, ""),
]
INPUT_SPECS["user-agent-access"] = [
    InputField("url", "Page with the User-Agent gate", "url", True),
    InputField("allowed_ua", "Allowed mobile User-Agent", default="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"),
    InputField("allowed_marker", "Text shown only to the allowed UA", default="smartphone or a tablet"),
    InputField("denied_marker", "Text shown to the denied UA", default="not a smartphone"),
    InputField("cookie", "Authenticated test-session cookie", "password", False, ""),
]
INPUT_SPECS["cookie-markup-sink"] = [
    InputField("url", "Page that sets the cookie", "url", True),
    InputField("param", "Parameter that is written into the cookie", required=True),
    InputField("cookie_name", "Cookie name (blank = parameter name)", default=""),
    InputField("read_url", "Consumer page that renders the cookie (optional)", "url", False, ""),
    InputField("cookie", "Authenticated test-session cookie", "password", False, ""),
]
INPUT_SPECS["reflected-script-xss"] = [
    InputField("url", "Endpoint URL", "url", True),
    InputField("param", "Parameter/field name (blank for path)", required=False, default=""),
    InputField("source", "query | form | header | path", default="query"),
    InputField("field", "Form field or header name (blank = param)", default=""),
    InputField("method", "GET | POST (form defaults to POST)", default=""),
    InputField("payload", "script | breakout | img", default="script"),
    InputField("extra", "Other form fields (JSON)", "textarea", False, "{}",
               "Include the submit button, e.g. {\"form\": \"submit\"}."),
    InputField("cookie", "Authenticated test-session cookie", "password", False, "",
               "Values are redacted."),
]
INPUT_SPECS["boolean-param-access"] = [
    InputField("url", "Page URL", "url", True),
    InputField("param", "Boolean parameter name", required=True),
    InputField("denied_marker", "Denial text in the baseline", default="locked"),
    InputField("success_marker", "Success text in the probe", default="unlocked"),
    InputField("value_a", "Baseline value", default="0"),
    InputField("value_b", "Probe value", default="1"),
    InputField("cookie", "Authenticated test-session cookie", "password", False, "",
               "Values are redacted."),
]
INPUT_SPECS["session-id-in-url"] = [
    InputField("url", "Endpoint URL", "url", True),
    InputField("cookie", "Bound session cookie", "password", True, "",
               "The live session whose identifier must not appear in a URL."),
]
INPUT_SPECS["traversal-directory-list"] = [
    InputField("url", "Endpoint URL that takes the directory parameter", "url", True),
    InputField("param", "Directory parameter name", required=True),
    InputField("target", "Directory to list (relative to the web root)", default="etc"),
    InputField("cookie", "Authenticated test-session cookie", "password", False, "",
               "Values are redacted."),
]
INPUT_SPECS["xxe-file-read"] = [
    InputField("url", "XML endpoint URL", "url", True),
]
INPUT_SPECS["ldap-injection"] = [
    InputField("url", "Directory search endpoint URL", "url", True),
    InputField("field", "Directory filter field", default="login"),
]
INPUT_SPECS["xpath-injection"] = [
    InputField("url", "Page URL that accepts an XPath-backed parameter", "url", True),
    InputField("param", "Parameter name", required=True),
]
INPUT_SPECS["upload-canary"] = [
    InputField("url", "Upload endpoint URL", "url", True),
    InputField("field", "File field name", default="file"),
    InputField("read_url", "URL where the uploaded file is served", "url", False, ""),
    InputField("delete_url", "Delete URL for the canary (optional)", "url", False, ""),
    InputField("fields", "Additional multipart form fields (JSON)", "textarea", False, "{}",
               "Hidden/CSRF fields and the submit button, e.g. Upload. No file content here."),
]
INPUT_SPECS["logout-invalidation"] = [
    InputField("logout_url", "Logout URL", "url", True),
    InputField("protected_url", "Authenticated page URL", "url", True),
    InputField("marker", "Text only the protected page shows", required=True),
    InputField("login_url", "Login URL for the automatic re-login", "url", False, ""),
    InputField("username", "Your own test username", required=False),
    InputField("password", "Your own test password", "password", False),
    InputField("user_field", "Username field", default="login"),
    InputField("pass_field", "Password field", default="password"),
]
INPUT_SPECS["captcha-reuse"] = [
    InputField("url", "Form POST URL", "url", True),
    InputField("captcha_field", "CAPTCHA field name", default="captcha"),
    InputField("captcha_value", "One valid CAPTCHA value", required=True),
    InputField("success_marker", "Text shown only on success", required=True),
    InputField("extra_fields", "Other form fields as a=b&c=d", default=""),
]
INPUT_SPECS["backup-file-probe"] = [
    InputField("url", "Page URL to look for backups of", "url", True),
]
INPUT_SPECS["wsdl-endpoint"] = [
    InputField("url", "SOAP endpoint URL", "url", True),
]
INPUT_SPECS["java-deserialization-acceptance"] = [
    InputField("url", "Endpoint that accepts the token/object", "url", True, "",
               "POSTs one benign serialized Java String and one non-stream control; no gadget, no command."),
    InputField("param", "Form field carrying the token", "text", True, "token"),
]
INPUT_SPECS["log-injection-probe"] = [
    InputField("url", "Form or log-view URL", "url", True, "",
               "Two POSTs: a baseline value and the same value with a newline + random marker."),
    InputField("param", "Message/field name", "text", True, "message"),
    InputField("fields", "Other form fields (JSON)", "textarea", False, "{}"),
]
INPUT_SPECS["idor-swap"] = [
    InputField("url", "URL with the OTHER object's identifier", "url", True),
    InputField("peer_marker", "Text that only the other object contains", required=True),
    InputField("control_url", "URL of your own object (optional)", "url", False, ""),
    InputField("cookie", "Session cookie for that object (optional)", "password",
               False, "", "Values are redacted. Wins over the scan's bound session."),
]
INPUT_SPECS["disclosure-endpoint"] = [
    InputField("kind", "robots | crossdomain | version-headers", required=True,
               default="robots"),
    InputField("url", "Base URL (blank = finding host)", "url", False, ""),
]
INPUT_SPECS["second-order-injection-candidate"] = [
    InputField("mode", "read (existing value) or write (one canary POST)", "text", True, "",
               "read checks a value you already stored; write stores one inert random "
               "canary and then reads the discovered sinks. Write mode needs confirm."),
    InputField("url", "Read: page that RENDERS the value. Write: storage POST URL",
               "url", True, "", "One URL only, on the project's in-scope service."),
    InputField("marker", "Exact value you stored (read mode)", "text", False, "",
               "8–120 characters, e.g. your own test canary. Read mode only."),
    InputField("field", "Storage form/JSON field (write mode)", "text", False, "",
               "The one field that receives the generated canary."),
    InputField("fields", "Other write fields (JSON string map)", "textarea", False, "{}",
               "Hidden/CSRF fields and a selected submit button; values stay in memory "
               "for this run only."),
    InputField("sinks", "Extra sink URLs (one per line, write mode)", "textarea", False, "",
               "Blank = every same-service endpoint from this discovery, capped at "
               "20 and fetched read-only."),
    InputField("format", "Write body: form | json", "text", False, "form", ""),
    InputField("cookie", "Session cookie for that page (optional)", "password", False, ""),
    InputField("confirm", "Confirm one inert canary write (write mode only)",
               "checkbox", False, "",
               "Required by write mode; no exploit payload, deletion or credential "
               "change is ever sent."),
]
for _pb, _extra in {
    "lfi-canary-probe": [InputField("param","File parameter",required=True), InputField("canary_path","Known harmless local canary path",required=True), InputField("canary_marker","Expected canary text (>=12 characters)",required=True)],
    "stored-markup-probe": [InputField("param","POST message field",required=True), InputField("fields","Other form fields / selected submit button (JSON)","textarea",False,"{}"), InputField("read_url","Consuming page URL (optional; blank = the same page)","url",False,"")],
    "weak-session-id-probe": [InputField("cookie_name","Generated identifier cookie name",required=True)],
    "login-throttle-probe": [InputField("username","Your OWN test username",required=True), InputField("user_field","Username field",default="username"), InputField("pass_field","Password field",default="password"), InputField("failure_marker","Text proving login rejection",required=True)],
    "role-page-access-probe": [InputField("cookie_a","Privileged own-test session","password",True), InputField("cookie_b","Restricted own-test session","password",True), InputField("role_a","Declared privileged role",required=True), InputField("role_b","Declared restricted role",required=True), InputField("protected_marker","Unique protected-page marker (>=12 characters)",required=True)],
    "encoding-oracle-probe": [InputField("param","Message field",required=True), InputField("fields","Other encoding form fields (JSON)","textarea",False,"{}")],
}.items():
    INPUT_SPECS[_pb] = [InputField("url","Exact module/form URL","url",True),
        InputField("cookie","Own authenticated session cookie","password"), *_extra,
        InputField("confirm","Confirm this bounded test on your own lab/account (may write an inert marker or generate test cookies)","checkbox",True)]


def needs_input(playbook_id: str) -> list[InputField]:
    return list(INPUT_SPECS.get(playbook_id, []))


def is_automated(playbook_id: str) -> bool:
    return playbook_id in CHECK_FUNCS


def prefill_fields(finding: dict, fields: list[InputField]) -> list[InputField]:
    """A-26: derive approve-form defaults from the finding's own raw_json.

    discovered_param (and endpoint) findings carry host/path/param already —
    the URL and parameter name prefilled here are the same values the
    collectors recorded, so prefill costs ZERO new traffic. Only empty
    defaults are filled; every value stays operator-editable and nothing
    runs until the operator submits.
    """
    raw: dict = {}
    try:
        raw = json.loads(finding.get("raw_json") or "{}")
    except (ValueError, TypeError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    host = str(raw.get("host") or finding.get("hostname") or "").strip()
    path = str(raw.get("path") or finding.get("endpoint_path") or "").strip()
    param = str(raw.get("param") or "").strip()
    if not path and raw.get("url"):
        parsed = urllib.parse.urlsplit(str(raw["url"]))
        path = parsed.path or "/"
        if not param:
            param = next(iter(urllib.parse.parse_qs(parsed.query)), "")
    if not (host and path):
        return list(fields)
    if not path.startswith("/"):
        path = "/" + path
    url = str(raw.get("url") or "").strip()
    if not url:
        url = f"https://{host}{path}"
    # The bridge stores the form's *action* URL, which carries no query. A
    # parameterised probe (`sqlmap -p postId`, `dalfox -p postId`) cannot run
    # against a request line without that parameter — sqlmap answers "no
    # parameter", dalfox exits on a URL that does not contain it (measured
    # 2026-10-26 on PracticeC's bridge suggestions). For a GET observation,
    # append `param=` when the URL does not already carry it; a POST carries
    # its parameter in the body built below.
    raw_method = str(raw.get("method") or raw.get("form_method") or "").strip().upper()
    path_param_names = raw.get("path_params") or ()
    if isinstance(path_param_names, str):
        path_param_names = [path_param_names]
    path_param_names = {str(name).strip().lower()
                        for name in path_param_names}
    body = str(raw.get("request_body") or raw.get("body") or "").strip()
    if not body and isinstance(raw.get("body_json"), dict):
        body = json.dumps(raw["body_json"], separators=(",", ":"))
    content_type = str(raw.get("content_type") or "").strip()
    if body and not content_type:
        content_type = ("application/json" if body.lstrip().startswith(("{", "["))
                        else "application/x-www-form-urlencoded")
    post = raw_method in {"POST", "PUT", "PATCH"} or bool(body)
    request_method = raw_method or ("POST" if post else "GET")
    if body and request_method == "GET":
        request_method = "POST"
    if param and not post and param.lower() not in path_param_names:
        # A path selector is already carried by the URL path. Appending it as
        # a query parameter would invent a request shape the target never
        # offered (e.g. /votes/?id= for /challenge/8/votes/).
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        if param not in query:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{param}="
    # A body observation needs the captured carrier, not just a URL. Names
    # come from the captured form when no raw body was stored; JSON bodies
    # keep their field map so values and nested shapes survive prefill.
    post_body = body
    if post and not post_body:
        names = [str(n) for n in raw.get("post_fields") or () if str(n).strip()]
        if param and param not in names:
            names.insert(0, param)
        if (str(raw.get("body_format") or "").lower() == "json"
                or "json" in content_type.lower()):
            post_body = json.dumps({name: "" for name in names},
                                   separators=(",", ":"))
            content_type = content_type or "application/json"
        else:
            post_body = "&".join(urllib.parse.quote(name, safe="") + "="
                                 for name in names)
    out: list[InputField] = []
    for fld in fields:
        if not isinstance(fld, InputField):
            out.append(fld)
            continue
        # A captured method/content type must override a field default, not be
        # skipped by the "defaults stay untouched" rule below.
        if fld.name == "method" and request_method:
            out.append(replace(fld, default=request_method))
            continue
        if fld.name == "content_type" and content_type:
            out.append(replace(fld, default=content_type))
            continue
        if fld.default:
            out.append(fld)
            continue
        if fld.name == "url":
            out.append(replace(fld, default=url))
        elif fld.name == "param" and param:
            out.append(replace(fld, default=param))
        elif fld.name == "data" and post_body:
            out.append(replace(fld, default=post_body))
        else:
            out.append(fld)
    return out


def _validate_inputs(playbook_id: str, inputs: dict) -> str | None:
    """Returns an error string, or None when inputs are acceptable.

    A-32: the accepted key set is a WHITELIST — this playbook's INPUT_SPECS
    fields plus the three runner-owned keys (confirm/preview_digest/
    approved_by). Unknown non-empty keys fail loudly instead of being
    forwarded and silently ignored (the operator-typo riddle: `cookies_a`
    used to slip through, and the check ran without the intended
    credential). Empty values stay tolerated for optional fields.
    """
    known = {spec.name for spec in needs_input(playbook_id)}
    known |= {"confirm", "preview_digest", "approved_by"}
    unknown = sorted(k for k, v in inputs.items()
                     if k not in known and str(v or "").strip())
    if unknown:
        return ("unknown input field(s): " + ", ".join(unknown)
                + " — this check accepts: " + ", ".join(sorted(known))
                + " (nothing was run)")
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

# --- confirmed-result promotion -------------------------------------------
# `confirmed` is the only moment the tool learns that a vulnerability is real.
# Until now that fact lived only in the match's audit line and in the learning
# stats, so every `findings` row stayed informational evidence and a confirmed
# SQLi/XSS could never surface as a security finding. Promotion writes ONE
# finding per (scan, host, endpoint, value): the playbook's WSTG category in
# `category`, its severity in raw_json, and the redacted evidence verbatim.
# It runs only for `confirmed` — not_found/inconclusive/error never promote.
PROMOTED_KIND = "confirmed_vuln"


def _playbook_labels(playbook_id: str) -> tuple[str, Optional[str]]:
    """(WSTG category, severity) for a playbook id; ("INFO", None) if unknown."""
    try:
        from app import playbook_engine

        for pb in playbook_engine.load_playbooks():
            if pb.id == playbook_id:
                category = pb.category if pb.category in WSTG_CATEGORIES else "INFO"
                return category, pb.severity
    except (ImportError, OSError, ValueError) as exc:
        log.debug("playbook label lookup failed for %s: %s", playbook_id, exc)
    return "INFO", None


def promote_confirmed(project: Project, match_id: int, playbook_id: str,
                      finding_id, result: CheckResult, approved_by: str,
                      secrets: Optional[list[str]] = None) -> Optional[int]:
    """Record a `confirmed` check result as a finding (never raises upward).

    The row is keyed by the source finding's subject, so re-running the same
    check on the same scan dedupes onto the same row instead of stacking.
    """
    if result.verdict != "confirmed":
        return None
    try:
        subject = db.finding_subject(project.db_path, int(finding_id))
    except (TypeError, ValueError, OSError) as exc:
        log.warning("promotion skipped: bad source finding %r (%s)", finding_id, exc)
        return None
    if not subject:
        log.warning("promotion skipped: source finding %s is gone (%s)",
                    finding_id, playbook_id)
        return None
    secrets = secrets or []
    category, severity = _playbook_labels(playbook_id)
    payload = {
        "playbook_id": playbook_id,
        "severity": severity,
        "match_id": match_id,
        "source_finding_id": int(finding_id),
        "verdict": result.verdict,
        "target": result.target,
        "checked_at": result.checked_at,
        "approved_by": approved_by,
        "summary": _redact(result.summary, secrets)[:500],
        "evidence": _redact(result.evidence, secrets)[:EVIDENCE_CAP],
        "request_line": _redact(result.request_line, secrets)[:500],
        "response_excerpt": _redact(result.response_excerpt, secrets)[:1000],
        "sources": ["playbook-execution"],
    }
    try:
        return db.add_finding(
            project.db_path, int(subject["scan_id"]), int(subject["host_id"]),
            subject["endpoint_id"], category, PROMOTED_KIND,
            str(subject["value"]), json.dumps(payload), subject["service_id"])
    except (OSError, ValueError, sqlite3.Error) as exc:
        # RC-1: the docstring promises "never raises upward"; a locked or
        # corrupt project.db made that promise false.
        log.error("promotion failed for match %s (%s): %s", match_id, playbook_id, exc)
        return None


def run_check(
    project: Project,
    match_id: int,
    playbook_id: str,
    finding: dict,
    inputs: dict,
    approved_by: str,
    session: str = "",
) -> CheckResult:
    """Central runner: scope first, approve, execute, audit. Never raises."""
    target = str(finding.get("hostname", ""))
    secrets = _input_secrets(inputs)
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

    try:
        db.set_match_approved(project.db_path, match_id, approved_by)
    except (OSError, ValueError, sqlite3.Error) as exc:
        # Hard Rule 5: never execute an active test whose approval cannot be
        # recorded. Refusing loudly is correct; raising out of run_check
        # (contract: never raises) is not.
        log.error("approval row failed for match %d (%s): %s",
                  match_id, playbook_id, exc)
        result = CheckResult(
            "error",
            f"approval could not be recorded ({exc}) — the check did not run; "
            f"inspect the project database, then approve again",
            "", target, _now())
        _audit(project, match_id, playbook_id, approved_by, result, secrets,
               executed=False)
        return result
    execution_context = {}
    try:
        from app.runtime import run_context
        with run_context(project, session=session or None) as execution_context:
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
    # A-8: structured fields feed the reproduction draft (A-9) — scrub operand
    # secrets once here; the prose evidence honors the EVIDENCE_CAP schema.
    if len(result.evidence) > EVIDENCE_CAP:
        result = replace(result, evidence=result.evidence[:EVIDENCE_CAP])
    if result.request_line:
        result = replace(result, request_line=_redact(result.request_line, secrets))
    if result.response_excerpt:
        result = replace(result,
                         response_excerpt=_redact(result.response_excerpt, secrets))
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
    try:
        db.set_match_tech_snapshot(project.db_path,match_id,snapshot,service_id)
        _pe.record_executed(project.db_path,playbook_id,str(finding.get("kind","")),_tech,
                            result.verdict,_redact(result.evidence,secrets),service_id=service_id)
    except (OSError, ValueError, sqlite3.Error) as exc:
        # RC-2: bookkeeping must not eat the operator's verdict. The check
        # already ran and produced evidence, so a locked/corrupt project.db is
        # logged rather than raised through run_check's "never raises" path.
        log.error("skill bookkeeping failed for match %d (%s): %s",
                  match_id, playbook_id, exc)
    _audit(project, match_id, playbook_id, approved_by, result, secrets)
    promote_confirmed(project, match_id, playbook_id, finding.get("id"),
                      result, approved_by, secrets)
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
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.error("could not write audit row for match %d: %s", match_id, exc)


def record_manual_verdict(
    project: Project, match_id: int, playbook_id: str,
    verdict: Verdict, note: str, approved_by: str,
) -> None:
    """For checks with no automation (or assisted ones the operator ran by
    hand): still scope-checked, still audited, still attributed."""
    match = db.get_match(project.db_path, match_id)
    target = str(match["hostname"]) if match else ""
    # A finding commonly stores only the hostname.  With a port-qualified
    # project (http://host:3000), checking the bare host is not enough and
    # made every manual verdict on such a project silently disappear.  Use
    # the declared project origin for the scope gate; the audit still names
    # the original host.
    scope_target = target
    try:
        from app.scan import project_base_url
        scope_target = project_base_url(project) or target
    except (ImportError, OSError, ValueError, sqlite3.Error):
        scope_target = target
    try:
        scope.check_or_raise(scope_target, project.project_dir)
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
    promote_confirmed(project, match_id, playbook_id,
                      (match or {}).get("finding_id"), result, approved_by, [])
