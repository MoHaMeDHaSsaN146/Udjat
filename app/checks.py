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
import json
import logging
import random
import re
import socket
import ssl
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Literal, Optional

from app import db, scope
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
    {"otp-rate-limit-check", "timing-attack-user-enum", "session-fixation-check"}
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
    if follow_redirects:
        opener = urllib.request.build_opener()
    else:
        opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(200_000).decode("utf-8", "replace")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, raw
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(200_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            raw = ""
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
    """Pure-stdlib TLS handshake facts. Raises OSError/ssl.SSLError on fail."""
    ctx = ssl.create_default_context()
    info: dict = {}
    with socket.create_connection((host, port), timeout=REQ_TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            info["tls_version"] = tls.version() or "unknown"
            cipher = tls.cipher()
            info["cipher"] = cipher[0] if cipher else "unknown"
            cert = tls.getpeercert()
            if isinstance(cert, dict):
                info["cert_subject"] = str(cert.get("subject", ""))[:200]
                info["cert_issuer"] = str(cert.get("issuer", ""))[:200]
    return info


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
    parts: list[str] = []
    try:
        tls = _tls_info(host)
        parts.append(f"TLS={tls.get('tls_version')} cipher={tls.get('cipher')}")
    except (OSError, ssl.SSLError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"TLS handshake to {host}:443 failed: {exc}",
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
    weak = [w for w in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "RC4", "DES", "3DES", "MD5")
            if w.lower() in (tls.get("tls_version", "") + tls.get("cipher", "")).lower()]
    evidence = "; ".join(parts) + (f"; fingerprinted: {hb_evidence}" if hb_evidence else "")
    if hb_evidence:
        return CheckResult("confirmed",
                           f"fingerprinted {hb_evidence} is in the Heartbleed range "
                           "(1.0.1–1.0.1f) — patch/retest, do not exploit",
                           evidence, host, _now())
    if weak:
        return CheckResult("confirmed",
                           f"weak TLS configuration: {', '.join(weak)}",
                           evidence, host, _now())
    return CheckResult("inconclusive",
                       "TLS looks modern; Heartbleed cannot be confirmed without "
                       "version evidence (no vulnerable OpenSSL fingerprinted)",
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
        return CheckResult("confirmed",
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
    try:
        padded = segment + "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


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
        return CheckResult("confirmed",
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
        scope.check_or_raise(parts.hostname or "", project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    codes: list[int] = []
    for i in range(max(attempts, 1)):
        payload = urllib.parse.urlencode({field: f"00000{i % 10}"}).encode()
        try:
            code, _, _ = _http("POST", url, body=payload,
                               headers={"Content-Type": "application/x-www-form-urlencoded"})
        except (OSError, ValueError, TimeoutError) as exc:
            return CheckResult("inconclusive",
                               f"request {i + 1} failed: {exc} — rerun when reachable",
                               f"codes so far={codes}", parts.hostname or "", _now())
        codes.append(code)
        if i < attempts - 1:
            time.sleep(delay)
        if code in (429, 403) :
            break
    evidence = f"{len(codes)} attempts field={field} codes={codes}"
    if any(c in (429, 403) for c in codes):
        return CheckResult("not_found",
                           "server throttled/blocked the guesses (rate limiting present)",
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
        scope.check_or_raise(parts.hostname or "", project.project_dir)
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
        scope.check_or_raise(parts.hostname or "", project.project_dir)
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
        scope.check_or_raise(parts.hostname or "", project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())
    try:
        _, pre_hdrs, _ = _http("GET", url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return CheckResult("inconclusive", f"login page unreachable: {exc} — rerun",
                           "", parts.hostname or "", _now())
    pre = _parse_cookies(pre_hdrs.get("set-cookie", "") + ";" +
                         pre_hdrs.get("set-cookie2", ""))
    if cookie_name:
        pre = {k: v for k, v in pre.items() if k.lower() == cookie_name.lower()}
    if not pre:
        return CheckResult("inconclusive",
                           "no session cookie set before login — nothing to fixate "
                           "via cookies here",
                           "", parts.hostname or "", _now())
    payload = urllib.parse.urlencode(
        {"username": username, "password": password,
         "user": username, "pass": password}).encode()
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
                f"preserved={same or 'none'}; rotated={rotated or 'none'}")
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
        scope.check_or_raise(parts.hostname or "", project.project_dir)
    except PermissionError as exc:
        return CheckResult("error", f"scope refusal: {exc}", "", finding["hostname"], _now())
    except ValueError as exc:
        return CheckResult("error", f"bad URL: {exc}", "", finding["hostname"], _now())

    host = parts.hostname or ""
    baseline: tuple[int, str] | None = None
    successes: list[str] = []
    lockouts = 0
    attempts = 0
    for password in passwords:
        for user in usernames:
            payload = urllib.parse.urlencode(
                {user_field: user, pass_field: password}).encode()
            try:
                code, hdrs, body = _http(
                    "POST", url, body=payload,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    follow_redirects=False)
            except (OSError, ValueError, TimeoutError) as exc:
                return CheckResult("inconclusive",
                                   f"request failed mid-spray: {exc} — rerun",
                                   f"attempts so far={attempts}", host, _now())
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
                f"lockout-class responses={lockouts}")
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


# ---------------------------------------------------------------- registry

CHECK_FUNCS: dict[str, Callable[[dict, dict, Project], CheckResult]] = {
    "http-methods-xst": check_http_methods_xst,
    "heartbleed-weak-ssl": check_heartbleed_weak_ssl,
    "shellshock-cgi-probe": check_shellshock_cgi,
    "jwt-alg-none-bypass": check_jwt_alg_none,
    "otp-rate-limit-check": check_otp_rate_limit,
    "timing-attack-user-enum": check_timing_user_enum,
    "oauth-redirect-uri-check": check_oauth_redirect,
    "session-fixation-check": check_session_fixation,
    "password-spray-check": check_password_spray,
}

INPUT_SPECS: dict[str, list[InputField]] = {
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
               for k in ("token", "password") if inputs.get(k)]
    # Preserve pre-login cookies only as names in evidence (values redacted).
    try:
        scope.check_or_raise(target, project.project_dir)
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

    db.set_match_approved(project.db_path, match_id, approved_by)
    try:
        result = func(finding, inputs, project)
    except (OSError, ValueError, TimeoutError, ssl.SSLError) as exc:
        log.exception("check %s failed on %s", playbook_id, target)
        result = CheckResult("error", f"check crashed safely: {exc}", "", target, _now())
    if not result.checked_at:
        result.checked_at = _now()
    if not result.target:
        result.target = target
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
    _audit(project, match_id, playbook_id, approved_by, result, [])
