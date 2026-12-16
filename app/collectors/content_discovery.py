"""content_discovery: bounded path discovery with feroxbuster (dirsearch fallback).

Opt-in only: path brute force is noisy and the default plan already has the
crawler, form/menu routes and param_discovery. Every request rides the metered
gateway (`feroxbuster -p`, `dirsearch --proxy`), and both engines are read-only
GET discovery.

A run takes a bounded slice per host: the wordlist is walked in chunks and a
per-project cursor in ``content_discovery_state.json`` records where each host
stopped, so the next scan continues instead of restarting at word 0. A chunk
that hits its timeout still keeps the responses the engine already wrote to
its JSON report; its cursor is NOT advanced, so no word is skipped. Hosts whose
unknown-path baseline is a 403/429 wall or a 2xx soft-404 (SPA fallback) are
skipped: brute force there only burns the target budget.

403 responses are dropped as WAF/challenge wall noise (the baseline check
already skips hosts whose unknown path is 403). Outputs become `endpoint`
findings (endpoint_source=content_discovery) so the
crawler's merged surface, param_discovery and the graph see the same rows.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.config import WORDLISTS_DIR
from app.models import Finding, Project
from app.normalize import endpoint_path as _norm_path
from app.scope import urlopen as target_urlopen

log = logging.getLogger(__name__)

MAX_HOSTS = 10
MAX_ROWS = 200
TIMEOUT = 300
RATE = 20
THREADS = 12
#: Ceiling on how many hosts one run may scan through UDJAT_CONTENT_MAX_HOSTS.
HOST_CAP_LIMIT = 200
#: Target seconds of requests per chunk; rate * CHUNK_SECONDS words, clamped.
CHUNK_SECONDS = 120
CHUNK_MIN = 20
CHUNK_MAX = 1200
STATE_NAME = "content_discovery_state.json"
BASELINE_PATH = "/udjat-404-probe-7f3a"
UA = "Mozilla/5.0 (Udjat content_discovery)"
SAFE = re.compile(r"[^a-z0-9_.-]+")
KEEP_STATUS = {200, 204, 301, 302, 307, 401}


def _wordlist() -> Path | None:
    override = os.environ.get("UDJAT_CONTENT_WORDLIST", "").strip()
    candidates: list[Path] = []
    if override:
        candidates.append(Path(override).expanduser())
    candidates += [WORDLISTS_DIR / "dirs" / "dirs.txt",
                   WORDLISTS_DIR / "dirs" / "common.txt"]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def _read_words(path: Path) -> list[str]:
    """Wordlist lines without comments/blank lines; order is preserved."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    words: list[str] = []
    for line in text.splitlines():
        word = line.strip()
        if not word or word.startswith("#"):
            continue
        words.append(word)
    return words


def chunk_size(rate: int, total: int | None = None) -> int:
    """Words per chunk for a given requests/second rate."""
    size = max(CHUNK_MIN, min(CHUNK_MAX, int(CHUNK_SECONDS * max(1, int(rate)))))
    if total:
        size = min(size, max(1, int(total)))
    return max(1, size)


def _chunk_timeout(count: int, rate: int) -> int:
    """Timeout for one chunk: request time + startup/teardown slack."""
    needed = int(count / max(1, int(rate))) + 90
    return max(60, min(TIMEOUT, needed))


def _digest(words: list[str]) -> str:
    return hashlib.sha256("\n".join(words).encode("utf-8", "replace")).hexdigest()


def _state_path(project: Project) -> Path:
    return Path(project.project_dir) / STATE_NAME


def _load_state(project: Project, words: list[str], wordlist: Path) -> dict:
    """Load the cursor file; a changed wordlist resets every offset."""
    fresh = {"version": 1,
             "wordlist": {"path": str(wordlist), "count": len(words),
                          "digest": _digest(words)},
             "hosts": {}}
    try:
        data = json.loads(_state_path(project).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return fresh
    if not isinstance(data, dict):
        return fresh
    meta = data.get("wordlist") if isinstance(data.get("wordlist"), dict) else {}
    if meta.get("digest") != fresh["wordlist"]["digest"]:
        return fresh
    hosts = data.get("hosts") if isinstance(data.get("hosts"), dict) else {}
    fresh["hosts"] = {str(host): dict(row) for host, row in hosts.items()
                      if isinstance(row, dict)}
    return fresh


def _save_state(project: Project, state: dict) -> None:
    path = _state_path(project)
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_text(json.dumps(state, indent=2, sort_keys=True),
                       encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("content_discovery: could not write state %s: %s", path, exc)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _host_override() -> list[str]:
    raw = os.environ.get("UDJAT_CONTENT_HOSTS", "")
    return [host.strip() for host in raw.split(",") if host.strip()]


def baseline_rejects(status: int, content_type: str, body: bytes = b"") -> bool:
    """True when the unknown-path response makes brute force pure noise.

    A 2xx on a random path is a soft-404 (SPA fallback returns 200 for every
    route), and 403/429/503 is a WAF/challenge wall. Neither can tell a real
    path from a missing one.
    """
    if 200 <= int(status) < 300:
        return True
    return int(status) in (403, 429, 503)


def _usable_base(host: str) -> str | None:
    """Probe one random path; return the usable base URL or None to skip."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}{BASELINE_PATH}"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with target_urlopen(req, timeout=12) as resp:
                status = int(getattr(resp, "status", 200) or 200)
                ctype = (resp.headers.get("content-type", "")
                         if getattr(resp, "headers", None) else "")
                if baseline_rejects(status, ctype):
                    log.info("content_discovery: skipped %s (baseline %s %s)",
                             host, status, ctype)
                    return None
                return f"{scheme}://{host}"
        except urllib.error.HTTPError as exc:
            ctype = ((exc.headers.get("content-type") or "")
                     if exc.headers else "")
            if baseline_rejects(exc.code, ctype):
                log.info("content_discovery: skipped %s (baseline HTTP %s)",
                         host, exc.code)
                return None
            return f"{scheme}://{host}"
        except PermissionError as exc:
            log.warning("content_discovery: baseline refused for %s: %s",
                        host, exc)
            return None
        except urllib.error.URLError as exc:
            last = exc
            continue
        except (OSError, ValueError, TimeoutError) as exc:
            log.warning("content_discovery: baseline failed for %s: %s",
                        host, exc)
            return None
    log.warning("content_discovery: unreachable %s: %s", host, last)
    return None


def parse_feroxbuster_report(text: str) -> list[dict]:
    """Pure parser: feroxbuster --json NDJSON -> {url,status} rows."""
    rows: list[dict] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict) or item.get("type") != "response":
            continue
        url = str(item.get("url") or "")
        status = item.get("status")
        if not url or url in seen or not isinstance(status, int):
            continue
        if status not in KEEP_STATUS:
            continue
        seen.add(url)
        rows.append({"url": url, "status": status, "source": "feroxbuster"})
        if len(rows) >= MAX_ROWS:
            break
    return rows


def parse_dirsearch_report(text: str) -> list[dict]:
    """Pure parser: dirsearch --format=json -> {url,status} rows."""
    try:
        data = json.loads(text or "{}")
    except (TypeError, ValueError):
        return []
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return []
    rows: list[dict] = []
    seen: set[str] = set()
    for item in results:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        status = item.get("status")
        if not url or url in seen or not isinstance(status, int):
            continue
        if status not in KEEP_STATUS:
            continue
        seen.add(url)
        rows.append({"url": url, "status": status, "source": "dirsearch"})
        if len(rows) >= MAX_ROWS:
            break
    return rows


def _base_for(host: str) -> str | None:
    for scheme in ("https", "http"):
        req = urllib.request.Request(f"{scheme}://{host}/",
                                     headers={"User-Agent": UA})
        try:
            with target_urlopen(req, timeout=12):
                return f"{scheme}://{host}"
        except urllib.error.HTTPError:
            return f"{scheme}://{host}"
        except (OSError, ValueError, TimeoutError):
            continue
    return None


def _limits(project: Project) -> tuple[int, int]:
    """(max_hosts, requests_per_second) for this project.

    The old constants (10 hosts, 20 req/s) ignored the project's saved target
    budget: a programme that allows 1 req/s still got a 20 req/s bruteforce,
    and a 70-host scope had directories on only 10 hosts (measured
    2026-12-14 on coindcx-vdp/bitoasis-vdp). The engine rate is now capped by
    the project's configured rate, and the host cap follows
    UDJAT_CONTENT_MAX_HOSTS for large scopes (default MAX_HOSTS).
    """
    rate = float(RATE)
    try:
        from app import target_budget
        rate = float(target_budget.get(project).get("rate") or rate)
    except (ValueError, TypeError, OSError):
        pass
    per_second = max(1, min(RATE, int(rate)))
    try:
        cap = int(os.environ.get("UDJAT_CONTENT_MAX_HOSTS", MAX_HOSTS))
    except ValueError:
        cap = MAX_HOSTS
    return max(1, min(HOST_CAP_LIMIT, cap)), per_second


def _engine(base: str, out: Path, words: Path,
            rate: int = 1) -> tuple[list[str], str] | None:
    if _shell.which("feroxbuster"):
        return ([
            "feroxbuster", "-u", base, "-w", str(words), "--json",
            "-o", str(out), "-t", str(THREADS), "-d", "1",
            "--rate-limit", str(max(1, int(rate))), "--no-state", "--quiet",
            "--status-codes", "200,204,301,302,307,401",
        ], "feroxbuster")
    if _shell.which("dirsearch"):
        return ([
            "dirsearch", "-u", base, "-w", str(words),
            "--format=json", "-o", str(out), "-t", str(THREADS),
            "--exclude-status=404", "--no-color",
        ], "dirsearch")
    return None


def _alive_hosts(project: Project, cap: int = MAX_HOSTS) -> list[str]:
    try:
        summary = db.host_finding_summary(project.db_path)
    except (OSError, ValueError):
        summary = []
    alive = [row["hostname"] for row in summary if row["status"] == "alive"]
    if alive:
        return alive[:cap]
    return (db.scan_hostnames(project) or [project.root_target])[:cap]


def _candidates(project: Project, cap: int) -> tuple[list[str], int]:
    """Hosts to try now, and the effective cap.

    UDJAT_CONTENT_HOSTS is an explicit operator list (programme scope rules
    such as excluded Zendesk hosts stay outside the code); without it the
    alive hosts are considered up to the normal cap.
    """
    override = _host_override()
    if override:
        return override[:HOST_CAP_LIMIT], HOST_CAP_LIMIT
    return _alive_hosts(project, HOST_CAP_LIMIT), cap


def run(project: Project, workdir: Path) -> list[Finding]:
    words_path = _wordlist()
    if words_path is None:
        log.warning("content_discovery: no directory wordlist under %s",
                    WORDLISTS_DIR)
        return []
    words = _read_words(words_path)
    if not words:
        log.warning("content_discovery: wordlist %s is empty", words_path)
        return []
    state = _load_state(project, words, words_path)
    findings: list[Finding] = []
    attempted = 0
    timed_out_chunks = 0
    cap, rate = _limits(project)
    candidates, cap = _candidates(project, cap)
    size = chunk_size(rate)
    try:
        chunks_per_host = max(1, int(os.environ.get(
            "UDJAT_CONTENT_CHUNKS_PER_HOST", "1")))
    except ValueError:
        chunks_per_host = 1
    for host in candidates:
        if attempted >= cap:
            break
        prior = state["hosts"].get(host) or {}
        try:
            offset = max(0, int(prior.get("offset") or 0))
        except (TypeError, ValueError):
            offset = 0
        if prior.get("done") or offset >= len(words):
            if prior:
                state["hosts"][host] = {**prior, "done": True,
                                        "offset": len(words)}
            continue
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("content_discovery: out-of-scope host skipped: %s", exc)
            continue
        base = _usable_base(host)
        if base is None:
            continue
        entry = prior if prior else {"offset": 0, "done": False}
        state["hosts"][host] = entry
        for _ in range(chunks_per_host):
            if offset >= len(words):
                entry["done"] = True
                entry["offset"] = len(words)
                break
            chunk = words[offset:offset + size]
            if not chunk:
                entry["done"] = True
                entry["offset"] = len(words)
                break
            safe = SAFE.sub("-", host)
            chunk_file = workdir / f"content-{safe}-{offset}.txt"
            chunk_file.write_text("\n".join(chunk) + "\n", encoding="utf-8")
            out = workdir / f"content-{safe}-{offset}.json"
            spec = _engine(base, out, chunk_file, rate)
            if spec is None:
                log.warning("content_discovery: no engine on PATH — skipped")
                return findings
            argv, engine = spec
            attempted += 1
            timeout = _chunk_timeout(len(chunk), rate)
            res = _shell.run(argv, timeout=timeout)
            if res.returncode in (126, 127):
                log.warning("content_discovery: %s skipped for %s (rc=%d): %s",
                            engine, host, res.returncode,
                            (res.stderr or "")[:200])
                return findings
            try:
                text = out.read_text(encoding="utf-8", errors="replace")
            except OSError:
                log.debug("content_discovery: no report for %s (%s)",
                          host, engine)
                text = ""
            rows = (parse_feroxbuster_report(text) if engine == "feroxbuster"
                    else parse_dirsearch_report(text))
            for row in rows:
                path = _norm_path(row["url"])
                findings.append(Finding(
                    hostname=host, category="INFO", kind="endpoint",
                    value=(host + path)[:300], endpoint_path=path,
                    endpoint_source="content_discovery",
                    service_url=row["url"],
                    raw_json=json.dumps({"status": row["status"],
                                         "engine": engine,
                                         "chunk_start": offset,
                                         "url": row["url"]})))
            entry["updated"] = _now()
            if res.timed_out:
                # Keep the partial rows, but do not move the cursor past words
                # the engine may never have reached: retry this chunk later.
                timed_out_chunks += 1
                entry["last_timed_out"] = True
                log.warning("content_discovery: %s chunk at word %d timed out "
                            "after %ss; kept %d row(s), cursor kept",
                            host, offset, timeout, len(rows))
                _save_state(project, state)
                break
            offset += len(chunk)
            entry["offset"] = offset
            entry["done"] = offset >= len(words)
            entry["last_timed_out"] = False
            _save_state(project, state)
    (workdir / "content_discovery.txt").write_text(
        f"hosts={attempted} findings={len(findings)} rate={rate} cap={cap} "
        f"chunk={size} words={len(words)} timed_out={timed_out_chunks}\n",
        encoding="utf-8")
    log.info("content_discovery: %d hosts attempted, %d rows, chunk=%d rate=%d",
             attempted, len(findings), size, rate)
    return findings
