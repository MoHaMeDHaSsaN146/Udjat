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
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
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
LFI_SIGNS = [
    r"root:[^:\r\n]*:0:0:",
    r"\[\s*extensions\s*\]",
]
ProgressFn = Callable[[dict], None]  # {"type": "hit"|"status"|"done", ...}


def ffuf_available() -> bool:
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


def _probe_one(url: str, timeout: int = 15) -> tuple[int, int]:
    """Single GET. Returns (status, body_len). Network failure -> (-1, 0)."""
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Udjat fuzzer)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, len(resp.read(500_000))
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, len(exc.read(500_000))
        except (OSError, ValueError):
            return exc.code, 0
    except (OSError, ValueError, TimeoutError):
        return -1, 0


def _python_fuzz(target: str, keyword: str, words: list[str], rate: float,
                 job_dir: Path, on_event: ProgressFn | None) -> list[dict]:
    """Single-position fallback prober (ffuf missing). Returns hit dicts."""
    limiter = RateLimiter(rate)
    hits: list[dict] = []
    lock = threading.Lock()

    def one(word: str) -> None:
        limiter.wait()
        # ffuf-like substitution: "/" stays intact so multi-segment words
        # (api/v1, cgi-bin/x.cgi) keep working; the rest is encoded.
        url = target.replace(keyword, urllib.parse.quote(word, safe="/"))
        code, length = _probe_one(url)
        if code in MATCH_CODES:
            hit = {"url": url, "payload": word, "status": code,
                   "length": length, "engine": "python-fallback"}
            with lock:
                hits.append(hit)
            if on_event:
                try:
                    on_event({"type": "hit", **hit})
                except (OSError, ValueError, RuntimeError):
                    pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(one, words))
    hits.sort(key=lambda h: (h["status"], h["url"]))
    return hits


def _ffuf_fuzz(target: str, pairs: list[tuple[Path, str]], rate: float,
               job_dir: Path, on_event: ProgressFn | None,
               recursion_depth: int = DEFAULT_RECURSION_DEPTH) -> list[dict]:
    """ffuf run. pairs = [(merged_wordlist, KEYWORD)]. Returns hit dicts.

    Failure policy (no more cryptic tracebacks):
    - ffuf exits non-zero -> the job fails with ffuf's own stderr excerpt,
      so the operator sees the real cause (bad flags, bad target, ...).
    - ffuf exits zero but writes no output file -> treated as zero hits with
      a logged warning (some builds skip the file when nothing matches).
    """
    out_file = job_dir / "ffuf_out.json"
    cmd = ["ffuf", "-u", target, "-rate", str(int(rate)),
           "-mc", ",".join(str(c) for c in sorted(MATCH_CODES)),
           "-o", str(out_file), "-of", "json", "-silent"]
    if recursion_depth > 0:
        cmd += ["-recursion", "-recursion-depth", str(int(recursion_depth))]
    for path, keyword in pairs:
        cmd += ["-w", f"{path}:{keyword}"]
    from app.collectors import _shell

    ver = _shell.run(["ffuf", "-V"], timeout=30)
    _audit(job_dir, f"ffuf version: {(ver.stdout or ver.stderr or '?').strip()[:120]}")
    _audit(job_dir, "cmd: " + " ".join(cmd))
    res = _shell.run(cmd, timeout=3600)
    if res.missing_binary:  # raced with uninstall; caller already checked
        raise FileNotFoundError("ffuf disappeared mid-job")
    if "unknown flag" in (res.stdout + res.stderr).lower() and "-of" in cmd:
        # ancient ffuf: -json instead of -o/-of
        cmd2 = ["ffuf", "-u", target, "-rate", str(int(rate)),
                "-mc", ",".join(str(c) for c in sorted(MATCH_CODES))]
        if recursion_depth > 0:
            cmd2 += ["-recursion", "-recursion-depth", str(int(recursion_depth))]
        cmd2 += ["-json", "-o", str(out_file), "-silent"]
        for path, keyword in pairs:
            cmd2 += ["-w", f"{path}:{keyword}"]
        _audit(job_dir, "cmd(fallback): " + " ".join(cmd2))
        res = _shell.run(cmd2, timeout=3600)
    if res.timed_out:
        raise TimeoutError("ffuf timed out after 1h")
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()[:500]
        raise ValueError(f"ffuf exited {res.returncode}: {err or 'no output'}")
    if not out_file.exists():
        log.warning("ffuf exited 0 but wrote no output file — treating as zero hits")
        _audit(job_dir, "warning: no output file, zero hits assumed")
        return []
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


def _lfi_filter(hits: list[dict], job_dir: Path) -> list[dict]:
    """Keep only hits whose response body carries a traversal signature.

    A raw 200 is not proof of traversal — the body must contain e.g. a
    passwd-style root line or a Windows-ini [extensions] section. Bodies are
    re-fetched (bounded by hit count, not wordlist size) for both engines,
    so behavior is identical with ffuf or the python fallback.
    """
    import re as _re

    kept: list[dict] = []
    for hit in hits:
        url = hit.get("url", "")
        if not url:
            continue
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "Mozilla/5.0 (Udjat fuzzer)"})
            with urllib.request.urlopen(req, timeout=15) as resp:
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


def start_job(project, target_url: str, mode: str,
              lists_1: list[str], lists_2: list[str] | None,
              rate: int, approved_by: str,
              recursion_depth: int = DEFAULT_RECURSION_DEPTH,
              content_check: str | None = None) -> int:
    """Reserve + prepare a job (fast). Raises on scope refusal / bad input."""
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
        scope.check_or_raise(host, project.project_dir)
    except PermissionError as exc:
        log.warning("fuzz job refused (out of scope): %s", exc)
        raise
    kw1, kw2 = "FUZZ", "FUZZ2"
    if kw1 not in target_url or (mode == "cluster" and kw2 not in target_url):
        raise ValueError(f"target must contain the {kw1} marker"
                         + (" and FUZZ2 for cluster mode" if mode == "cluster" else ""))
    if mode == "cluster" and not ffuf_available():
        raise ValueError("cluster-bomb mode needs ffuf (not on PATH); "
                         "use single-position or install ffuf")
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
    if mode == "cluster" and not paths_2:
        raise ValueError("cluster mode needs a second wordlist selection")

    job_id = db.create_fuzz_job(
        project.db_path, target_url, mode, kw1,
        kw2 if mode == "cluster" else None,
        lists_1, lists_2 if mode == "cluster" else None,
        rate, approved_by.strip() or "operator",
        recursion_depth=depth, content_check=content_check)
    job_dir = _job_dir(project, job_id)
    n1 = words.merge(paths_1, job_dir / "merged_1.txt")
    n2 = words.merge(paths_2, job_dir / "merged_2.txt") if paths_2 else 0
    _audit(job_dir,
           f"job={job_id} target={target_url} mode={mode} rate={rate}/s "
           f"approved_by={approved_by.strip() or 'operator'} "
           f"engine={'ffuf' if ffuf_available() else 'python-fallback'} "
           f"recursion={depth} content_check={content_check} "
           f"words={n1}" + (f"+{n2}" if paths_2 else ""))
    log.info("fuzz job %d ready: %s mode=%s words=%d+%d", job_id, target_url,
             mode, n1, n2)
    return job_id


def run_job(project, job_id: int, on_event: ProgressFn | None = None) -> dict:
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

        if summary["engine"] == "ffuf":
            hits = _ffuf_fuzz(job["target"], pairs, job["rate"], job_dir,
                              on_event, recursion_depth=depth)
        else:
            if depth > 0:
                _audit(job_dir, "recursion ignored: python fallback is "
                               "single-level only (needs ffuf)")
            if job["mode"] == "cluster":
                raise ValueError("cluster mode needs ffuf")
            hits = _python_fuzz(job["target"], job["keyword1"], words_1,
                                job["rate"], job_dir, on_event)
        if check == "lfi":
            hits = _lfi_filter(hits, job_dir)
        (job_dir / "hits.json").write_text(
            json.dumps(hits, indent=1)[:5_000_000], encoding="utf-8")

        n_sugg = _record_hits(project, job, hits, summary["engine"])
        summary.update(hits=len(hits), suggestions=n_sugg, status="done")
        db.finish_fuzz_job(project.db_path, job_id, "done", summary["engine"],
                           len(hits), n_sugg)
        _audit(job_dir, f"finished hits={len(hits)} suggestions={n_sugg}")
        log.info("fuzz job %d done: %d hits, %d suggestions", job_id,
                 len(hits), n_sugg)
    except (OSError, ValueError, TimeoutError, RuntimeError) as exc:
        log.exception("fuzz job %d failed", job_id)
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


def _record_hits(project, job: dict, hits: list[dict], engine: str) -> int:
    """Persist hits as findings + run the playbook engine over them."""
    from app import db

    host = target_host(job["target"])
    scan_id = db.current_scan_id(project.db_path)
    if scan_id is None:
        scan_id = db.create_scan(project.db_path)
        db.finish_scan(project.db_path, scan_id, "done")
    vuln = any(n.split("/")[0] in VULN_CLASSES
               for n in (json.loads(job["lists1"]) +
                         json.loads(job["lists2"] or "[]")))
    finding_rows: list[dict] = []
    for h in hits:
        hhost = target_host(h["url"]) if h.get("url") else host
        hid = db.upsert_host(project.db_path, hhost, hhost, scan_id,
                             is_root=(hhost == project.root_target.lower()))
        category = "INPVAL" if vuln else "INFO"
        value = f"[{h['status']} {h['length']}b] {h['url']}"
        if h.get("evidence"):
            value += f" ~ {h['evidence']}"
        value = value[:500]
        raw = json.dumps({"job_id": job["id"], "payload": h.get("payload", "")[:300],
                          "status": h["status"], "length": h["length"],
                          "engine": engine, "mode": job["mode"],
                          "evidence": h.get("evidence", "")[:300]})[:4000]
        fid = db.add_finding(project.db_path, scan_id, hid, None,
                             category, "fuzz_hit", value, raw)
        finding_rows.append({"id": fid, "hostname": hhost, "endpoint_path": None,
                             "category": category, "kind": "fuzz_hit",
                             "value": value, "raw_json": raw})
    if not finding_rows:
        return 0
    try:
        from app import playbook_engine
        suggestions = playbook_engine.match_all(
            playbook_engine.load_playbooks(), finding_rows)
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
        try:
            db.add_match(project.db_path, s.finding_id, s.playbook_id,
                         status="suggested", result=f"[fuzz job {job['id']}] {s.reason}")
            n += 1
        except (OSError, ValueError) as exc:
            log.error("fuzz match record failed: %s", exc)
    return n


# ---------------------------------------------------------------- auto fuzz

AUTO_MAX_HOSTS = 10
FULL_PRESET_LISTS = ["dirs/dirs.txt"]


def _auto_bases(project) -> list[str]:
    """Reachable base URLs for AUTO jobs: alive hosts first, https preferred."""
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
        for scheme in ("https", "http"):
            try:
                req = urllib.request.Request(
                    f"{scheme}://{host}/",
                    headers={"User-Agent": "Mozilla/5.0 (Udjat fuzzer)"})
                with urllib.request.urlopen(req, timeout=10):
                    bases.append(f"{scheme}://{host}")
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
        for base in _auto_bases(project):
            jobs_spec.append({"target": base + "/FUZZ", "mode": "single",
                              "lists_1": list(FULL_PRESET_LISTS), "lists_2": None,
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
                        "content_check": preset.get("content_check")})
            else:
                jobs_spec.append({
                    "target": preset["target_template"], "mode": preset["mode"],
                    "lists_1": names_1, "lists_2": names_2,
                    "rate": max(MIN_RATE, int(preset["rate"])),
                    "recursion_depth": preset.get("recursion_depth",
                                                  DEFAULT_RECURSION_DEPTH),
                    "content_check": preset.get("content_check")})
    else:
        log.warning("auto fuzz: bad mode %r", mode)
        return summary

    for spec in jobs_spec:
        try:
            job_id = start_job(project, spec["target"], spec["mode"],
                               spec["lists_1"], spec["lists_2"], spec["rate"],
                               approved_by + " (auto)",
                               recursion_depth=spec.get("recursion_depth",
                                                        DEFAULT_RECURSION_DEPTH),
                               content_check=spec.get("content_check"))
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
                    with urllib.request.urlopen(req, timeout=10):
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
