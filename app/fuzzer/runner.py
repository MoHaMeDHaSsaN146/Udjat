"""Fuzz job runner (Phase 6): ffuf first, stdlib fallback when ffuf is missing.

Hard Rules enforced here, in code, regardless of what the UI sends:
1. scope.check_or_raise() on the target host BEFORE anything is sent —
   refusal aborts the job with a logged error, never silently.
4. Every run is rate-limited. Default 20 req/s (conservative); floor 1/s.
   The fallback prober shares one token bucket across its threads so the
   configured rate is a global ceiling, not per-thread.
5. Every job is audited: fuzz_jobs row (target, mode, wordlists, rate,
   approved_by, timestamps, hits) + per-job fuzz.log + findings carrying
   the job id in raw_json.

Attack modes map onto ffuf, not reinvented:
- single:   one wordlist position  (-w merged:KW1, marker KW1 in URL)
- cluster:  two positions, every combination (-w a:KW1 -w b:KW2, both markers)
The fallback prober supports single-position only; cluster without ffuf is
refused loudly (not silently downgraded).
"""

from __future__ import annotations

import concurrent.futures
import json
import logging
import shutil
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from app.scope import urlopen as target_urlopen
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

DEFAULT_RATE = 20  # req/s — conservative on purpose (Hard Rule 4)
MIN_RATE = 1
DEFAULT_RECURSION_DEPTH = 2  # conservative: recursion multiplies volume fast
MAX_RECURSION_DEPTH = 5
MATCH_CODES = {200, 204, 301, 302, 307, 401, 403, 405, 500}
VULN_CLASSES = {"xss", "sqli", "lfi"}  # payloads of these -> INPVAL findings
# Content signatures proving traversal (a raw 200 is NOT proof). A hit only
# survives an "lfi" content_check when one of these matches the body.
# 14.10: past the original two — shadow hash lines, Windows ini sections,
# environ leaks, PHP source disclosure, win.ini itself.
LFI_SIGNS = [
    r"root:[^:\r\n]*:0:0:",
    r"\[\s*extensions\s*\]",
    r"(?m)^[A-Za-z_][A-Za-z0-9_-]*:\$[^:\s]+:[^:]*:",
    r"\[\s*boot\s+loader\s*\]",
    r"\[\s*fonts\s*\]",
    r"/proc/self/environ",
    r"<\?php",
    r"(?i)win\.ini",
]
ProgressFn = Callable[[dict], None]  # {"type": "hit"|"status"|"done", ...}

# 14.4 job options (one JSON blob in fuzz_jobs.options / fuzz_presets.options
# so future knobs never need another migration). Old rows without the column
# read back as defaults via _job_options().
DEFAULT_JOB_OPTIONS = {
    "method": "GET",       # GET | POST
    "post_data": "",       # urlencoded body; FUZZ marker allowed when POST
    "headers": {},         # {"Name": "value"} — values NEVER logged in full
    "proxy": "",           # http(s)://host:port, no credentials, else ""
    "calibrate": True,     # ffuf -ac / fallback canary-baseline filter
    "filter_sizes": [],    # ffuf -fs response-size filters
    "filter_words": [],    # ffuf -fw word-count filters
    "word_sort": False,    # sort the merged wordlist
    "word_include": "",    # keep lines matching this regex
    "word_exclude": "",    # drop lines matching this regex
}
MAX_HEADERS = 10


def _valid_proxy(proxy: str) -> bool:
    try:
        parts = urllib.parse.urlsplit((proxy or "").strip())
    except ValueError:
        return False
    return (parts.scheme in ("http", "https") and bool(parts.hostname)
            and not parts.username and not parts.password)


def parse_headers(text: str) -> dict[str, str]:
    """Parse "Name: value" lines. Raises ValueError on malformed lines."""
    import re as _re
    out: dict[str, str] = {}
    for lineno, line in enumerate((text or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"headers line {lineno} needs 'Name: value'")
        name, _, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not _re.fullmatch(r"[A-Za-z0-9-]+", name) or not value:
            raise ValueError(f"headers line {lineno} has a bad name or empty value")
        if len(out) >= MAX_HEADERS:
            raise ValueError(f"at most {MAX_HEADERS} custom headers")
        out[name] = value[:2000]
    return out


def _filter_ints(text: str) -> list[int]:
    out: list[int] = []
    for chunk in (text or "").replace(",", " ").split():
        try:
            out.append(int(chunk))
        except ValueError:
            raise ValueError(f"filter value {chunk!r} is not a number")
        if len(out) >= 20:
            break
    return [n for n in out if n >= 0]


def _form_options(method: str, post_data: str, headers_text: str,
                  proxy: str, filter_sizes: str, filter_words: str,
                  calibrate_flag) -> dict:
    """Validate dashboard form fields into start_job()/preset options.

    calibrate_flag is the raw checkbox value ("on"/None). Raises ValueError.
    """
    method = (method or "GET").upper()
    if method not in ("GET", "POST"):
        raise ValueError("method must be GET or POST")
    headers = parse_headers(headers_text)
    proxy = (proxy or "").strip()
    if proxy and not _valid_proxy(proxy):
        raise ValueError("proxy must be http(s)://host:port with no credentials")
    return {"method": method, "post_data": (post_data or "")[:4000],
            "headers": headers, "proxy": proxy,
            "calibrate": str(calibrate_flag).lower() in ("on", "true", "1"),
            "filter_sizes": _filter_ints(filter_sizes),
            "filter_words": _filter_ints(filter_words)}


def _job_options(job: dict) -> dict:
    """Validated options for one job row; legacy rows get defaults."""
    opts = {"method": "GET", "post_data": "", "headers": {},
            "proxy": "", "calibrate": True,
            "filter_sizes": [], "filter_words": []}
    try:
        raw = json.loads(job.get("options") or "{}")
    except (ValueError, TypeError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    method = str(raw.get("method", "GET")).upper()
    opts["method"] = method if method in ("GET", "POST") else "GET"
    opts["post_data"] = str(raw.get("post_data", ""))[:4000]
    headers = raw.get("headers", {})
    if isinstance(headers, dict):
        opts["headers"] = {str(k)[:80]: str(v)[:2000]
                           for k, v in list(headers.items())[:MAX_HEADERS]}
    proxy = str(raw.get("proxy", "")).strip()
    opts["proxy"] = proxy if proxy and _valid_proxy(proxy) else ""
    opts["calibrate"] = bool(raw.get("calibrate", True))
    for key in ("filter_sizes", "filter_words"):
        vals = raw.get(key) or []
        opts[key] = [int(v) for v in vals if isinstance(v, int) and v >= 0][:20]
    opts["word_sort"] = bool(raw.get("word_sort", False))
    opts["word_include"] = str(raw.get("word_include", ""))[:200]
    opts["word_exclude"] = str(raw.get("word_exclude", ""))[:200]
    return opts


def ffuf_available() -> bool:
    """True when the binary exists; admission is judged per command.

    The old check asked `budget_blocked(['ffuf','-u','target'])`, an argv
    that can never match the bounded profile (no -w/-rate/-mc/-o/-x), so
    it returned False on every host and every job silently used the
    Python fallback (measured 2026-11-04). Availability is a host fact;
    the shell spine attaches the gateway when the command actually runs.
    """
    return shutil.which("ffuf") is not None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def target_host(target_url: str) -> str:
    try:
        host = urllib.parse.urlsplit(target_url).hostname or ""
    except ValueError as exc:
        raise ValueError(f"bad target URL: {exc}")
    if not host:
        raise ValueError("target URL must be absolute http(s)")
    return host.lower()


class RateLimiter:
    """One global token bucket shared across probe threads."""

    def __init__(self, rate: float):
        self._interval = 1.0 / max(MIN_RATE, rate)
        self._lock = threading.Lock()
        self._next = time.monotonic()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            if self._next > now:
                time.sleep(self._next - now)
                now = time.monotonic()
            self._next = max(now, self._next) + self._interval


def _probe_one(url: str, timeout: int = 15, method: str = "GET",
               data: bytes | None = None, headers: dict | None = None,
               proxy: str = "") -> tuple[int, int, int]:
    """One request. Returns (status, body_len, word_count); (-1, 0, 0) on failure."""
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"User-Agent": "Mozilla/5.0 (Udjat fuzzer)",
                                          **(headers or {})})
    try:
        with target_urlopen(req, timeout=timeout, proxy=proxy or None) as resp:
            body = resp.read(500_000)
            return resp.status, len(body), len(body.split())
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(500_000)
            return exc.code, len(body), len(body.split())
        except (OSError, ValueError):
            return exc.code, 0, 0
    except (OSError, ValueError, TimeoutError):
        return -1, 0, 0


def _python_fuzz(target: str, keyword: str, words: list[str], rate: float,
                 job_dir: Path, on_event: ProgressFn | None,
                 options: dict | None = None) -> list[dict]:
    """Single-position fallback prober (ffuf missing). Returns hit dicts.

    Honors method/POST-data/headers/proxy, explicit -fs/-fw filters, and a
    calibration baseline (one canary request first; hits identical to the
    baseline triple are dropped — the fallback equivalent of ffuf -ac).
    """
    opts = options or _job_options({})
    method = opts["method"]
    headers = opts["headers"]
    proxy = opts["proxy"]
    filter_sizes = set(opts["filter_sizes"])
    filter_words = set(opts["filter_words"])
    template = opts["post_data"] if method == "POST" else ""
    limiter = RateLimiter(rate)
    hits: list[dict] = []
    lock = threading.Lock()

    def probe(word: str) -> tuple[int, int, int]:
        limiter.wait()
        # ffuf-like substitution: "/" stays intact so multi-segment words
        # (api/v1, cgi-bin/x.cgi) keep working; the rest is encoded.
        encoded = urllib.parse.quote(word, safe="/")
        url = target.replace(keyword, encoded)
        data = None
        if method == "POST":
            data = template.replace(keyword, encoded).encode()
        return _probe_one(url, method=method, data=data, headers=headers,
                          proxy=proxy)

    baseline: tuple[int, int, int] | None = None
    if opts["calibrate"]:
        import random as _random
        canary = f"udjatcalib{_random.getrandbits(32):08x}"
        baseline = probe(canary)
        _audit(job_dir, f"fallback calibration baseline: status={baseline[0]} "
                        f"len={baseline[1]} words={baseline[2]}")

    def one(word: str) -> None:
        code, length, nwords = probe(word)
        if code not in MATCH_CODES:
            return
        if length in filter_sizes or nwords in filter_words:
            return
        if baseline is not None and (code, length, nwords) == baseline:
            return
        hit = {"url": target.replace(keyword, urllib.parse.quote(word, safe="/")),
               "payload": word, "status": code,
               "length": length, "engine": "python-fallback"}
        if baseline is not None:
            hit["baseline"] = {"status": baseline[0], "length": baseline[1],
                               "words": baseline[2]}
        with lock:
            hits.append(hit)
        if on_event:
            try:
                on_event({"type": "hit", **hit})
            except (OSError, ValueError, RuntimeError):
                pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        from contextvars import copy_context
        futures = [pool.submit(copy_context().run, one, word) for word in words]
        for future in futures:
            future.result()
    hits.sort(key=lambda h: (h["status"], h["url"]))
    return hits


def _audit_cmd(job_dir: Path, cmd: list[str]) -> None:
    """Audit the ffuf command with secret-bearing values masked.

    -H header VALUES and -d post data never land in fuzz.log in full —
    only names/lengths (Cookie/Authorization material lives in the local
    project DB row, never in logs).
    """
    red: list[str] = []
    mask_next: str | None = None
    for tok in cmd:
        if mask_next == "header":
            # Keep the header NAME for debugging, mask only its value.
            red.append(tok.split(":")[0] + ": ***(masked)")
            mask_next = None
            continue
        if mask_next:
            red.append("***(masked)")
            mask_next = None
            continue
        if tok == "-H":
            red.append(tok)
            mask_next = "header"
            continue
        if tok == "-d":
            red.append(tok)
            mask_next = "data"
            continue
        red.append(tok)
    _audit(job_dir, "cmd: " + " ".join(red))


def _flag_rejected(text: str) -> bool:
    """True when a tool rejected an unknown flag — Go binaries say either
    'unknown flag' or 'flag provided but not defined'."""
    low = (text or "").lower()
    return ("unknown flag" in low or "flag provided but not defined" in low
            or "unknown option" in low)


def _ffuf_cmd(target: str, pairs: list[tuple[Path, str]], rate: float,
              job_dir: Path, recursion_depth: int, options: dict,
              full: bool = True, legacy: bool = False) -> list[str]:
    """Build the ffuf command. full=False drops the version-sensitive
    calibration/filter flags for the ancient-ffuf retry path; legacy=True
    uses -json instead of -o/-of for the same reason. -silent is never
    passed: ffuf >= 2.1 removed the flag and stdout is not parsed."""
    out_file = job_dir / "ffuf_out.json"
    cmd = ["ffuf", "-u", target, "-rate", str(int(rate)),
           "-mc", ",".join(str(c) for c in sorted(MATCH_CODES))]
    if legacy:
        cmd += ["-json", "-o", str(out_file)]
    else:
        cmd += ["-o", str(out_file), "-of", "json"]
    if full and options["calibrate"]:
        cmd.append("-ac")
    if full:
        for size in options["filter_sizes"]:
            cmd += ["-fs", str(size)]
        for nwords in options["filter_words"]:
            cmd += ["-fw", str(nwords)]
    if options["method"] == "POST":
        cmd += ["-X", "POST", "-d", options["post_data"]]
    for name, value in options["headers"].items():
        cmd += ["-H", f"{name}: {value}"]
    if options["proxy"]:
        cmd += ["-x", options["proxy"]]
    if recursion_depth > 0:
        cmd += ["-recursion", "-recursion-depth", str(int(recursion_depth))]
    for path, keyword in pairs:
        cmd += ["-w", f"{path}:{keyword}"]
    return cmd


def _ffuf_fuzz(target: str, pairs: list[tuple[Path, str]], rate: float,
               job_dir: Path, on_event: ProgressFn | None,
               recursion_depth: int = DEFAULT_RECURSION_DEPTH,
               options: dict | None = None) -> list[dict]:
    """ffuf run. pairs = [(merged_wordlist, KEYWORD)]. Returns hit dicts.

    Failure policy (no more cryptic tracebacks):
    - ffuf exits non-zero -> the job fails with ffuf's own stderr excerpt,
      so the operator sees the real cause (bad flags, bad target, ...).
    - ffuf exits zero but writes no output file -> fails explicitly because
      successful coverage cannot be verified from an absent artifact.
    - "unknown flag" on the full command -> one retry without the
      version-sensitive calibration/filter flags, then the normal policy.
    """
    opts = options or _job_options({})
    out_file = job_dir / "ffuf_out.json"
    if recursion_depth > 0 and (urllib.parse.urlsplit(target).query or not urllib.parse.urlsplit(target).path.endswith('FUZZ')):
        _audit(job_dir, "recursion disabled: ffuf requires FUZZ at the end of the URL path")
        recursion_depth = 0
    cmd = _ffuf_cmd(target, pairs, rate, job_dir, recursion_depth, opts)
    from app.collectors import _shell

    # 17.6 adapter precondition: never spawn ffuf when its contract was
    # disabled by the scan-time help probe (-rate/-of loss, identity failure)
    # — coverage cannot be verified without the flags. Probing itself happens
    # at scan preflight, not per job.
    from app import adapters
    if adapters.contract_disabled(['ffuf']):
        raise ValueError("ffuf adapter disabled by its help-probe contract — "
                         "coverage cannot be verified; verify `ffuf -h` and rerun "
                         "a scan preflight")

    ver = _shell.run(["ffuf", "-V"], timeout=30)
    _audit(job_dir, f"ffuf version: {(ver.stdout or ver.stderr or '?').strip()[:120]}")
    _audit_cmd(job_dir, cmd)
    res = _shell.run(cmd, timeout=3600)
    if res.missing_binary:  # raced with uninstall; caller already checked
        raise FileNotFoundError("ffuf disappeared mid-job")
    legacy = False
    if _flag_rejected(res.stdout + res.stderr) and "-of" in cmd:
        # ancient ffuf: -json instead of -o/-of
        legacy = True
        cmd2 = _ffuf_cmd(target, pairs, rate, job_dir, recursion_depth, opts,
                         legacy=True)
        _audit_cmd(job_dir, cmd2)
        _audit(job_dir, "cmd(fallback-legacy): retried with -json")
        res = _shell.run(cmd2, timeout=3600)
    if _flag_rejected(res.stdout + res.stderr):
        # Version-sensitive calibration/filter flags rejected: drop them once,
        # staying in whichever output mode already worked above.
        cmd3 = _ffuf_cmd(target, pairs, rate, job_dir, recursion_depth, opts,
                         full=False, legacy=legacy)
        _audit_cmd(job_dir, cmd3)
        _audit(job_dir, "cmd(fallback-nocalib): retried without -ac/-fs/-fw")
        res = _shell.run(cmd3, timeout=3600)
    if res.timed_out:
        raise TimeoutError("ffuf timed out after 1h")
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()[:500]
        raise ValueError(f"ffuf exited {res.returncode}: {err or 'no output'}")
    if not out_file.exists():
        raise ValueError("ffuf exited 0 without a result file; coverage cannot be verified")
    try:
        data = json.loads(out_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"unparseable ffuf output: {exc}")
    hits: list[dict] = []
    results = data.get("results", []) if isinstance(data, dict) else []
    for r in results if isinstance(results, list) else []:
        if not isinstance(r, dict):
            continue
        inputs = r.get("input", {})
        payload = "|".join(str(v) for v in inputs.values()) if isinstance(inputs, dict) else ""
        hit = {"url": str(r.get("url", "")), "payload": payload[:300],
               "status": int(r.get("status", 0)), "length": int(r.get("length", 0)),
               "engine": "ffuf"}
        hits.append(hit)
        if on_event:
            try:
                on_event({"type": "hit", **hit})
            except (OSError, ValueError, RuntimeError):
                pass
    return hits


def _lfi_filter(hits: list[dict], job_dir: Path, rate: int = DEFAULT_RATE,
                headers: dict | None = None) -> list[dict]:
    """Keep only hits whose response body carries a traversal signature.

    A raw 200 is not proof of traversal � the body must contain e.g. a
    passwd-style root line or a Windows-ini [extensions] section. Bodies are
    re-fetched (bounded by hit count, not wordlist size) for both engines,
    so behavior is identical with ffuf or the python fallback. The job's
    headers (e.g. session Cookie) ride the re-fetch � without them an
    authenticated target answers with the login page and every real hit is
    dropped. Proxy is deliberately not re-applied here.
    """
    import re as _re

    req_headers = {"User-Agent": "Mozilla/5.0 (Udjat fuzzer)"}
    for name, value in (headers or {}).items():
        name, value = str(name), str(value)
        if any(ch in name + value for ch in "\r\n"):
            continue  # never smuggle malformed header lines
        req_headers[name] = value

    kept: list[dict] = []
    limiter = RateLimiter(rate)
    for hit in hits:
        limiter.wait()
        url = hit.get("url", "")
        if not url:
            continue
        try:
            req = urllib.request.Request(url, headers=req_headers)
            with target_urlopen(req, timeout=15) as resp:
                body = resp.read(500_000).decode("utf-8", "replace")
        except (OSError, ValueError, TimeoutError, urllib.error.HTTPError):
            continue
        for pattern in LFI_SIGNS:
            try:
                m = _re.search(pattern, body)
            except re.error:
                continue
            if m:
                hit = dict(hit)
                hit["evidence"] = m.group(0)[:200]
                kept.append(hit)
                break
    _audit(job_dir, f"lfi content-check: {len(kept)}/{len(hits)} hits show "
                     f"traversal signatures")
    log.info("lfi content-check kept %d of %d hits", len(kept), len(hits))
    return kept


# ---------------------------------------------------------------- lifecycle

def _job_dir(project, job_id: int) -> Path:
    d = project.project_dir / "fuzz" / f"job-{job_id}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _audit(job_dir: Path, line: str) -> None:
    with (job_dir / "fuzz.log").open("a", encoding="utf-8") as fh:
        fh.write(f"[{_now()}] {line}\n")


def start_job(project, target_url: str, mode: str, lists_1: list[str],
              lists_2: list[str] | None, rate: int, approved_by: str,
              recursion_depth: int = DEFAULT_RECURSION_DEPTH,
              content_check: str | None = None,
              method: str = "GET", post_data: str = "",
              headers: dict | None = None, proxy: str = "",
              calibrate: bool = True,
              filter_sizes: list[int] | None = None,
              filter_words: list[int] | None = None,
              word_sort: bool = False, word_include: str | None = None,
              word_exclude: str | None = None) -> int:
    """Reserve + prepare a job (fast). Raises on scope refusal / bad input.

    14.4: method POST sends post_data as the body (FUZZ may live in the
    URL, the body, or both); headers/proxy ride both engines; -ac is on
    unless calibrate=False. Header VALUES persist only in the local
    project DB row — logs carry names/sizes, never values.
    """
    from app import db, scope
    from app.fuzzer import words

    if mode not in ("single", "cluster"):
        raise ValueError(f"bad mode {mode!r}")
    try:
        parts = urllib.parse.urlsplit(target_url)
    except ValueError as exc:
        raise ValueError(f"bad target URL: {exc}")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("target must be an absolute http(s) URL")
    host = parts.hostname.lower()
    # Hard Rule 1 — before anything is sent, and logged on refusal.
    try:
        scope.check_or_raise(target_url, project.project_dir)
    except PermissionError as exc:
        log.warning("fuzz job refused (out of scope): %s", exc)
        raise
    kw1, kw2 = "FUZZ", "FUZZ2"
    method = (method or "GET").upper()
    if method not in ("GET", "POST"):
        raise ValueError("method must be GET or POST")
    post_data = (post_data or "")[:4000]
    headers = dict(headers or {})
    if len(headers) > MAX_HEADERS:
        raise ValueError(f"at most {MAX_HEADERS} custom headers")
    for name, value in headers.items():
        import re as _re
        if not _re.fullmatch(r"[A-Za-z0-9-]+", str(name)) or not str(value).strip():
            raise ValueError(f"bad custom header {name!r}")
    proxy = (proxy or "").strip()
    if proxy and not _valid_proxy(proxy):
        raise ValueError("proxy must be http(s)://host:port with no credentials")
    if kw1 not in target_url and not (method == "POST" and kw1 in post_data):
        raise ValueError(f"target must contain the {kw1} marker"
                         + (" (URL or POST body)" if method == "POST" else "")
                         + (" and FUZZ2 for cluster mode" if mode == "cluster" else ""))
    if mode == "cluster" and kw2 not in target_url:
        raise ValueError("cluster mode needs FUZZ2 in the URL")
    if mode == "cluster" and not ffuf_available():
        raise ValueError("cluster-bomb mode needs ffuf (not on PATH); "
                         "use single-position or install ffuf")
    from app import target_budget
    try:
        target_budget.apply(project)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("target budget apply skipped for fuzz job: %s", exc)
    rate = target_budget.cap_rate(project, rate)
    rate = max(MIN_RATE, int(rate or DEFAULT_RATE))
    if rate > 200:
        log.info("fuzz rate %d/s is aggressive — operator's choice", rate)
    depth = max(0, min(MAX_RECURSION_DEPTH, int(recursion_depth)))
    if depth != int(recursion_depth):
        log.warning("fuzz recursion_depth %s out of range 0..%d — clamped to %d",
                    recursion_depth, MAX_RECURSION_DEPTH, depth)
    if content_check not in (None, "lfi"):
        raise ValueError(f"bad content_check {content_check!r}")
    paths_1 = words.resolve(lists_1)
    paths_2 = words.resolve(lists_2) if mode == "cluster" and lists_2 else []
    # A malformed filter must fail before a job row exists, not after the
    # first request: the same regex is used for both positions.
    words.compile_filter(word_include, "include filter")
    words.compile_filter(word_exclude, "exclude filter")
    if mode == "cluster" and not paths_2:
        raise ValueError("cluster mode needs a second wordlist selection")

    job_id = db.create_fuzz_job(
        project.db_path, target_url, mode, kw1,
        kw2 if mode == "cluster" else None,
        lists_1, lists_2 if mode == "cluster" else None,
        rate, approved_by.strip() or "operator",
        recursion_depth=depth, content_check=content_check,
        options={"method": method, "post_data": post_data, "headers": headers,
                 "proxy": proxy, "calibrate": bool(calibrate),
                 "filter_sizes": [int(v) for v in (filter_sizes or [])],
                 "filter_words": [int(v) for v in (filter_words or [])],
                 "word_sort": bool(word_sort),
                 "word_include": word_include or "",
                 "word_exclude": word_exclude or ""})
    job_dir = _job_dir(project, job_id)
    n1 = words.merge(paths_1, job_dir / "merged_1.txt",
                     sort=word_sort, include=word_include,
                     exclude=word_exclude)
    n2 = (words.merge(paths_2, job_dir / "merged_2.txt",
                      sort=word_sort, include=word_include,
                      exclude=word_exclude) if paths_2 else 0)
    header_names = ",".join(sorted(headers)) or "none"
    _audit(job_dir,
           f"job={job_id} target={target_url} mode={mode} rate={rate}/s "
           f"approved_by={approved_by.strip() or 'operator'} "
           f"engine={'ffuf' if ffuf_available() else 'python-fallback'} "
           f"recursion={depth} content_check={content_check} "
           f"method={method} post_len={len(post_data)} headers=[{header_names}] "
           f"proxy={'set' if proxy else 'none'} calibrate={bool(calibrate)} "
           f"words={n1}" + (f"+{n2}" if paths_2 else "")
           + (f" sort={bool(word_sort)}" if word_sort else "")
           + (f" include={word_include!r}" if word_include else "")
           + (f" exclude={word_exclude!r}" if word_exclude else ""))
    log.info("fuzz job %d ready: %s mode=%s words=%d+%d", job_id, target_url,
             mode, n1, n2)
    return job_id


def _run_job(project, job_id: int, on_event: ProgressFn | None = None) -> dict:
    """Execute a prepared job to completion. Never raises (records failed)."""
    from app import db

    summary: dict = {"job_id": job_id, "hits": 0, "suggestions": 0,
                     "engine": "ffuf" if ffuf_available() else "python-fallback",
                     "status": "failed"}
    try:
        job = db.get_fuzz_job(project.db_path, job_id)
        if job is None:
            raise ValueError(f"unknown fuzz job {job_id}")
        if job["status"] != "running":
            raise ValueError(f"job {job_id} is {job['status']}, not running")
        job_dir = _job_dir(project, job_id)
        if summary["engine"] == "python-fallback":
            summary["coverage"] = "ffuf is not installed; using the bounded Python fallback"
            _audit(job_dir, summary["coverage"])
        lists_1 = json.loads(job["lists1"])
        words_1 = (job_dir / "merged_1.txt").read_text(encoding="utf-8").splitlines()
        pairs = [(job_dir / "merged_1.txt", job["keyword1"])]
        words_2: list[str] = []
        if job["mode"] == "cluster":
            lists_2 = json.loads(job["lists2"] or "[]")
            words_2 = (job_dir / "merged_2.txt").read_text(encoding="utf-8").splitlines()
            pairs.append((job_dir / "merged_2.txt", job["keyword2"] or "FUZZ2"))
        _ = lists_1  # names already audited at start; merged files are truth
        depth = job.get("recursion_depth", DEFAULT_RECURSION_DEPTH)
        try:
            depth = max(0, min(MAX_RECURSION_DEPTH, int(depth)))
        except (TypeError, ValueError):
            depth = DEFAULT_RECURSION_DEPTH
        check = job.get("content_check")
        options = _job_options(job)

        if summary["engine"] == "ffuf":
            hits = _ffuf_fuzz(job["target"], pairs, job["rate"], job_dir,
                              None, recursion_depth=depth, options=options)
        else:
            if depth > 0:
                _audit(job_dir, "recursion ignored: python fallback is "
                               "single-level only (needs ffuf)")
            if job["mode"] == "cluster":
                raise ValueError("cluster mode needs ffuf")
            hits = _python_fuzz(job["target"], job["keyword1"], words_1,
                                job["rate"], job_dir, None, options=options)
        if check == "lfi":
            hits = _lfi_filter(hits, job_dir, job["rate"],
                               headers=options["headers"])
        # Only validated, unique hits reach storage or live UI.
        from app.normalize import endpoint_path
        from app import scope
        unique = {}
        for hit in hits:
            try:
                scope.check_or_raise(hit['url'], project.project_dir)
                parts = urllib.parse.urlsplit(hit['url'])
            except (ValueError, PermissionError):
                continue
            key = (parts.scheme, parts.netloc.lower(), endpoint_path(hit['url']))
            if options["method"] == "POST":
                # Same URL with different bodies are different tests;
                # GET keeps the historical URL-only identity.
                key += (str(hit.get("payload", "")),)
            unique.setdefault(key, hit)
        hits = list(unique.values())
        (job_dir / "hits.json").write_text(
            json.dumps(hits, indent=1), encoding="utf-8")

        n_sugg = _record_hits(project, job, hits, summary["engine"])
        if on_event:
            for hit in hits:
                on_event({"type": "hit", **hit})
        summary.update(hits=len(hits), suggestions=n_sugg, status="done")
        db.finish_fuzz_job(project.db_path, job_id, "done", summary["engine"],
                           len(hits), n_sugg)
        _audit(job_dir, f"finished hits={len(hits)} suggestions={n_sugg}")
        log.info("fuzz job %d done: %d hits, %d suggestions", job_id,
                 len(hits), n_sugg)
    except (OSError, ValueError, TimeoutError, RuntimeError) as exc:
        log.exception("fuzz job %d failed", job_id)
        summary["error"] = str(exc)[:500]
        try:
            from app import db as _db
            _db.finish_fuzz_job(project.db_path, job_id, "failed",
                                summary["engine"], 0, 0)
            _audit(_job_dir(project, job_id), f"FAILED: {exc}")
        except (OSError, ValueError) as exc2:
            log.error("could not mark fuzz job failed: %s", exc2)
    if on_event:
        try:
            on_event({"type": "done", **summary})
        except (OSError, ValueError, RuntimeError):
            pass
    return summary


CLASS_PLAYBOOKS = {"lfi": "lfi-traversal-probe", "xss": "dalfox-xss-probe",
                   "sqli": "sqlmap-injection-probe"}


def _hit_payload_class(payload: str, classes: set[str]) -> str | None:
    """A-18: which vuln class a fuzz payload belongs to (bounded shapes;
    a single-class job falls back to that class for unshaped payloads)."""
    import re as _re

    p = str(payload or "").lower()
    shapes = {
        "lfi": r"(\.\./|%2e%2e|\.\.%2f|%2f\.\.|etc/passwd|boot\.ini|win\.ini)",
        "xss": r"(<script|onerror\s*=|onload\s*=|javascript:|alert\s*\()",
        "sqli": r"(union\s+select|or\s+1\s*=\s*1|sleep\s*\(|'\s*or\s|--\s|/\*)",
    }
    for cls in ("lfi", "sqli", "xss"):
        if cls in classes and _re.search(shapes[cls], p):
            return cls
    if len(classes) == 1:
        return next(iter(classes))
    return None


def _record_hits(project, job: dict, hits: list[dict], engine: str) -> int:
    """Persist hits as findings + run the playbook engine over them."""
    from app import db, services

    host = target_host(job["target"])
    scan_id = db.current_scan_id(project.db_path)
    if scan_id is None:
        scan_id = db.create_scan(project.db_path)
        db.finish_scan(project.db_path, scan_id, "done")
    vuln = any(n.split("/")[0] in VULN_CLASSES
               for n in (json.loads(job["lists1"]) +
                         json.loads(job["lists2"] or "[]")))
    # A-18 class tag for the deterministic signal-override rule; computed once
    # here so every persisted hit carries the class it was fuzzed with.
    classes = {n_.split("/")[0] for n_ in (json.loads(job["lists1"]) +
                                           json.loads(job["lists2"] or "[]"))}
    classes &= VULN_CLASSES
    finding_rows: list[dict] = []
    for h in hits:
        cls = _hit_payload_class(h.get("payload", ""), classes) if classes else None
        hhost = target_host(h["url"]) if h.get("url") else host
        hid = db.upsert_host(project.db_path, hhost, hhost, scan_id,
                             is_root=(hhost == project.root_target.lower()))
        service_id = services.ensure_service(project.db_path, hid, h["url"])
        category = "INPVAL" if vuln else "INFO"
        value = f"[{h['status']} {h['length']}b] {h['url']}"
        if h.get("evidence"):
            value += f" ~ {h['evidence']}"
        value = value[:500]
        raw = json.dumps({"job_id": job["id"], "payload": h.get("payload", "")[:300],
                          "status": h["status"], "length": h["length"],
                          "engine": engine, "url": h["url"], "mode": job["mode"],
                          "vuln_class": cls or "",
                          "baseline": h.get("baseline") or {},
                          "evidence": h.get("evidence", "")[:300]})[:4000]
        endpoint_id = None
        kind = "fuzz_hit"
        dir_classes = {"dirs", "backups"}
        is_directory = not vuln and all(n.split("/")[0] in dir_classes
                                        for n in json.loads(job["lists1"]))
        if is_directory:
            from app.normalize import endpoint_path
            path = endpoint_path(h["url"])
            endpoint_id = db.add_endpoint(project.db_path, hid, path, scan_id, source=engine, method=_job_options(job)['method'], url=h['url'])
            kind, value = "endpoint", hhost + path
            payload = json.loads(raw)
            payload["sources"] = [engine]
            raw = json.dumps(payload)
        fid = db.add_finding(project.db_path, scan_id, hid, endpoint_id,
                             category, kind, value, raw, service_id=service_id)
        finding_rows.append({"id": fid, "service_id": service_id, "hostname": hhost, "endpoint_path": None,
                             "category": category, "kind": kind,
                             "value": value, "raw_json": raw})
    if not finding_rows:
        return 0
    try:
        from app import playbook_engine
        tech_map = playbook_engine.service_tech_map(project.db_path, finding_rows)
        suggestions = playbook_engine.match_all(
            playbook_engine.load_playbooks(), finding_rows, tech_map)
    except (ImportError, OSError, ValueError) as exc:
        log.warning("playbook matching skipped for fuzz job %d: %s", job["id"], exc)
        return 0
    seen: set[tuple[int, str]] = set()
    n = 0
    for s in suggestions:
        key = (s.finding_id, s.playbook_id)
        if key in seen:
            continue
        seen.add(key)
        if playbook_engine._deduped(project, s.hostname, s.playbook_id, s.service_id):
            continue
        try:
            db.add_match(project.db_path, s.finding_id, s.playbook_id,
                         status="suggested", result=f"[fuzz job {job['id']}] {s.reason}")
            n += 1
        except (OSError, ValueError) as exc:
            log.error("fuzz match record failed: %s", exc)
    # A-18: keyword scoring alone measurably leaves vuln-class fuzz hits at
    # 0.000 against the 0.35 gate (the matcher never sees a class token) —
    # the class bridge guarantees every lfi/xss/sqli hit reaches its
    # playbook. Suggestion-stage only: execution still needs approval.
    if classes:
        for hit, row in zip(hits, finding_rows):
            cls = _hit_payload_class(hit.get("payload", ""), classes)
            if cls is None:
                continue
            pid = CLASS_PLAYBOOKS[cls]
            key = (row["id"], pid)
            if key in seen:
                continue
            seen.add(key)
            if playbook_engine._deduped(project, row["hostname"], pid,
                                        row.get("service_id")):
                continue
            try:
                db.add_match(project.db_path, row["id"], pid,
                             status="suggested",
                             result=f"[fuzz job {job['id']}] class bridge: {cls}")
                n += 1
            except (OSError, ValueError) as exc:
                log.error("fuzz bridge match record failed: %s", exc)
    return n


# ---------------------------------------------------------------- auto fuzz

AUTO_MAX_HOSTS = 10
#: Full mode is directory discovery.  SecLists' common+raft pair is used
#: when installed; the small seed list remains the fallback.  Kept as a
#: function because the host can gain/lose SecLists between scans.
def full_preset_lists() -> list[str]:
    from app.fuzzer import words

    return words.default_dir_lists()


FULL_PRESET_LISTS = ["dirs/dirs.txt"]


def _candidate_origins(project, host: str) -> list[str]:
    """Concrete origins for one host, preserving an explicit port.

    A bare ``http://host`` probe silently misses every service that is not on
    :80/:443. The project's declared origin and its scope lines already carry
    the real port, so use them first and fall back to the old scheme guess only
    when the project has no concrete origin for this host.
    """
    from app import origins, scope

    candidates: list[str] = []

    def add(value: str) -> None:
        value = (value or "").rstrip("/")
        if value and value not in candidates:
            candidates.append(value)

    add(origins.origin_for(project, host) or "")
    try:
        for line in scope.load_scope_lines(project.project_dir):
            if not line.lower().startswith(("http://", "https://")):
                continue
            parts = urllib.parse.urlsplit(line)
            if (parts.hostname or "").lower() == host.lower():
                add(f"{parts.scheme}://{parts.netloc}")
    except (OSError, ValueError):
        pass
    if not candidates:
        candidates = [f"https://{host}", f"http://{host}"]
    return candidates


def _auto_bases(project) -> list[str]:
    """Reachable base URLs for AUTO jobs: alive hosts first, real ports kept."""
    from app import db

    try:
        summary = db.host_finding_summary(project.db_path)
        hosts = [h["hostname"] for h in summary if h["status"] == "alive"]
    except (OSError, ValueError):
        hosts = []
    if not hosts:
        try:
            hosts = db.list_hostnames(project.db_path)[:3]
        except (OSError, ValueError):
            hosts = []
    bases: list[str] = []
    for host in hosts[:AUTO_MAX_HOSTS]:
        for base in _candidate_origins(project, host):
            try:
                req = urllib.request.Request(
                    base + "/",
                    headers={"User-Agent": "Mozilla/5.0 (Udjat fuzzer)"})
                with target_urlopen(req, timeout=10):
                    if base not in bases:
                        bases.append(base)
                    break
            except (OSError, ValueError, TimeoutError):
                continue
    return bases


def run_auto_fuzz(project, approved_by: str, mode: str = "full",
                  preset_ids: list[int] | None = None,
                  rate: int = DEFAULT_RATE,
                  on_event: ProgressFn | None = None) -> dict:
    """Fuzz phase that runs itself after recon. Never raises.

    - full: dirs wordlist against every reachable host base (post-scope).
    - custom: named presets (fixed URL or AUTO-per-host).
    Returns {"jobs": [...summaries...], "hits": total}.
    """
    from app import db
    from app.fuzzer import words

    summary: dict = {"jobs": [], "hits": 0}
    jobs_spec: list[dict] = []
    if mode == "full":
        full_lists = full_preset_lists()
        for base in _auto_bases(project):
            jobs_spec.append({"target": base + "/FUZZ", "mode": "single",
                              "lists_1": list(full_lists), "lists_2": None,
                              "rate": max(MIN_RATE, int(rate or DEFAULT_RATE))})
    elif mode == "custom":
        for pid in preset_ids or []:
            try:
                preset = db.get_preset(project.db_path, int(pid))
            except (OSError, ValueError, TypeError) as exc:
                log.warning("auto fuzz: bad preset %r (%s)", pid, exc)
                continue
            if preset is None:
                log.warning("auto fuzz: unknown preset %s", pid)
                continue
            try:
                names_1 = json.loads(preset["lists1"])
                names_2 = json.loads(preset["lists2"]) if preset.get("lists2") else None
                words.resolve(names_1)
                if names_2:
                    words.resolve(names_2)
            except (OSError, ValueError) as exc:
                log.warning("auto fuzz: preset %s wordlists bad (%s)",
                            preset["name"], exc)
                continue
            if preset["target_template"] == "AUTO":
                for base in _auto_bases(project):
                    jobs_spec.append({
                        "target": base + "/FUZZ", "mode": "single",
                        "lists_1": names_1, "lists_2": None,
                        "rate": max(MIN_RATE, int(preset["rate"])),
                        "recursion_depth": preset.get("recursion_depth",
                                                      DEFAULT_RECURSION_DEPTH),
                        "content_check": preset.get("content_check"),
                        "options": _job_options(preset)})
            else:
                jobs_spec.append({
                    "target": preset["target_template"], "mode": preset["mode"],
                    "lists_1": names_1, "lists_2": names_2,
                    "rate": max(MIN_RATE, int(preset["rate"])),
                    "recursion_depth": preset.get("recursion_depth",
                                                  DEFAULT_RECURSION_DEPTH),
                    "content_check": preset.get("content_check"),
                    "options": _job_options(preset)})
    else:
        log.warning("auto fuzz: bad mode %r", mode)
        return summary

    for spec in jobs_spec:
        try:
            spec_opts = spec.get("options") or _job_options({})
            job_id = start_job(project, spec["target"], spec["mode"],
                               spec["lists_1"], spec["lists_2"], spec["rate"],
                               approved_by + " (auto)",
                               recursion_depth=spec.get("recursion_depth",
                                                        DEFAULT_RECURSION_DEPTH),
                               content_check=spec.get("content_check"),
                               method=spec_opts["method"],
                               post_data=spec_opts["post_data"],
                               headers=spec_opts["headers"],
                               proxy=spec_opts["proxy"],
                               calibrate=spec_opts["calibrate"],
                               filter_sizes=spec_opts["filter_sizes"],
                               filter_words=spec_opts["filter_words"],
                               word_sort=bool(spec_opts.get("word_sort")),
                               word_include=spec_opts.get("word_include") or None,
                               word_exclude=spec_opts.get("word_exclude") or None)
        except (PermissionError, ValueError, OSError) as exc:
            log.warning("auto fuzz job skipped for %s: %s", spec["target"], exc)
            continue
        job_summary = run_job(project, job_id, on_event=on_event)
        summary["jobs"].append(job_summary)
        summary["hits"] += int(job_summary.get("hits", 0))
    log.info("auto fuzz %s: %d jobs, %d hits", mode, len(summary["jobs"]),
             summary["hits"])
    return summary


def run_lfi_sweep(project, approved_by: str, rate: int = DEFAULT_RATE,
                  on_event: ProgressFn | None = None) -> dict:
    """Built-in "LFI sweep" Saved Mode: one single-position job per
    path/file-style parameter found by param_discovery (kind=
    discovered_param, host/path/param from its raw_json), using
    wordlists/lfi/lfi.txt with content_check="lfi" — hits must carry a
    traversal signature in the body, never just a status code. Never
    raises (per-job failures are logged and skipped like auto fuzz)."""
    from app import db

    summary: dict = {"jobs": [], "hits": 0, "mode": "lfi-sweep"}
    try:
        rows = db.query_findings(project.db_path, kind="discovered_param",
                                 limit=500)
    except (OSError, ValueError) as exc:
        log.warning("lfi sweep: finding read failed: %s", exc)
        return summary
    if not rows:
        log.info("lfi sweep: no discovered_param findings — nothing to aim at")
        return summary
    scheme_cache: dict[str, str | None] = {}

    def base_for(host: str) -> str | None:
        if host not in scheme_cache:
            scheme_cache[host] = None
            for scheme in ("https", "http"):
                try:
                    req = urllib.request.Request(
                        f"{scheme}://{host}/",
                        headers={"User-Agent": "Mozilla/5.0 (Udjat fuzzer)"})
                    with target_urlopen(req, timeout=10):
                        scheme_cache[host] = f"{scheme}://{host}"
                        break
                except (OSError, ValueError, TimeoutError):
                    continue
        return scheme_cache[host]

    seen_targets: set[str] = set()
    for row in rows:
        try:
            raw = json.loads(row.get("raw_json") or "{}")
            host = str(raw.get("host", "") or row.get("hostname", ""))
            path = str(raw.get("path", "") or row.get("endpoint_path") or "/")
            param = str(raw.get("param", "")).strip()
        except (ValueError, AttributeError, TypeError):
            continue
        if not host or not param:
            continue
        base = base_for(host.lower())
        if base is None:
            continue
        sep = "&" if "?" in path else "?"
        target = f"{base}{path}{sep}{param}=FUZZ"
        if target in seen_targets:
            continue
        seen_targets.add(target)
        try:
            job_id = start_job(project, target, "single", ["lfi/lfi.txt"],
                               None, rate, approved_by + " (lfi-sweep)",
                               content_check="lfi")
        except (PermissionError, ValueError, OSError) as exc:
            log.warning("lfi sweep job skipped for %s: %s", target, exc)
            continue
        job_summary = run_job(project, job_id, on_event=on_event)
        summary["jobs"].append(job_summary)
        summary["hits"] += int(job_summary.get("hits", 0))
    log.info("lfi sweep: %d jobs, %d signature-confirmed hits",
             len(summary["jobs"]), summary["hits"])
    return summary


def run_job(project, job_id: int, on_event=None):
    """Use parent scan identity or a dedicated scan for standalone fuzzing."""
    from app.runtime import run_context, current, project_lock
    from app import db, scope
    with project_lock(project.project_dir):
        job = db.get_fuzz_job(project.db_path, job_id)
        if not job or job['status'] != 'running':
            raise ValueError(f'Unknown or completed fuzz job {job_id}')
        parent = current.get()
        owned = not (parent and parent['project'].db_path == project.db_path and parent['scan_id'])
        scan_id = db.create_scan(project.db_path) if owned else parent['scan_id']
        with run_context(project, scan_id, parent['scope'] if not owned else None):
            # Endpoint registration capture uses the SAME operator credentials
            # the job itself is using (a Cookie header in the job options, else
            # a saved session bound to the target host). Without this a fuzzer
            # endpoint would be observed anonymously only — the session gap
            # that made every authenticated hit look like a login page.
            from app import endpoint_capture
            opts = _job_options(job)
            cookie = next((str(v) for k, v in opts['headers'].items()
                           if str(k).lower() == 'cookie'), '')
            host = urllib.parse.urlsplit(str(job.get('target') or '')).netloc
            try:
                capture = endpoint_capture.start(
                    project, scan_id, None,
                    session=endpoint_capture.session_for_host(project, host, cookie),
                    backfill_priority=False)
            except (OSError, ValueError) as exc:
                log.warning('registration capture disabled for fuzz job: %s', exc)
                capture = None
            try:
                scope.check_or_raise(job['target'], project.project_dir)
                result = _run_job(project, job_id, on_event)
            except (OSError, ValueError, RuntimeError) as exc:
                db.finish_fuzz_job(project.db_path, job_id, 'failed', 'none', 0, 0)
                _audit(_job_dir(project, job_id), f'FAILED: {exc}')
                result = {'job_id':job_id, 'status':'failed', 'hits':0, 'suggestions':0, 'error':str(exc)}
            finally:
                if capture is not None:
                    capture.close()
            if owned:
                db.finish_scan(project.db_path, scan_id, result['status'])
            return result
