"""param_discovery: find hidden/unlinked params on discovered endpoints.

`arjun` first (per endpoint). Where arjun is missing/unsupported, a built-in
miner tries common parameter names and keeps those whose name or canary value
reflects — same outputs either way:
- endpoints rows (source param_discovery) so the Fuzzer has real targets, and
- findings (kind discovered_param, INFO) naming the parameter.
Pure GET recon, rate-polite, hard-capped. Never invents params: only
reflection-confirmed names are recorded.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.config import WORDLISTS_DIR
from app.models import Finding, Project

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat gapfill)"
TIMEOUT = 12
MAX_ENDPOINTS = 30
MAX_PARAMS = 120
# 14.10: per-HOST probe budget (was one global MAX_PROBES shared by every
# host — the first ~12 endpoints could starve the rest). Fairness costs
# depth: each host gets a full mine of its first few endpoints instead.
MAX_PROBES_PER_HOST = 600
RUN_DEADLINE = 300.0  # seconds max for the whole collector — bounded scans
SLEEP = 0.1
CANARY = "UdjatProbe9371"

# Probing is parallel only as far as the TARGET allows. PHP's default file
# session handler serialises every request that carries the same session id, so
# on an authenticated crawl 16 workers buy no throughput and cost the rest of
# the scan its HTTP budget: measured on DVWA 2026-10-26, a 16-way flood left the
# registration-capture worker unable to finish (35/59 endpoints pending when
# matching started, 0 forms parsed). Four workers still parallelise an anonymous
# target and stop starving the evidence pipeline.
PROBE_WORKERS = 4

# Static assets carry no parameters and cannot be mined; spending the first
# MAX_ENDPOINTS slots on them is how DVWA's 17 vulnerability pages never got
# probed at all (the crawl returns /README.*.md and /dvwa/css/* first).
_STATIC_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp",
    ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".md", ".txt", ".yml",
    ".yaml", ".xml", ".rss", ".atom", ".toml", ".ini", ".conf", ".log",
    ".csv", ".xls", ".xlsx",
    ".doc", ".docx", ".ppt", ".pptx", ".mp4", ".mp3", ".webm",
)


def _probe_priority(path: str) -> int:
    """Lower sorts first. Dynamic, parameter-bearing routes outrank assets."""
    clean = (path or "/").split("?")[0].lower()
    if clean.endswith(_STATIC_SUFFIXES):
        return 3
    if "?" in (path or ""):
        return 0
    if clean.endswith(("/", ".php", ".asp", ".aspx", ".jsp", ".jspx", ".do",
                       ".action", ".cgi", ".pl", ".py", ".rb")):
        return 0
    # A bare segment like /admin or /api is still worth a probe, just later.
    return 1



def _param_names() -> list[str]:
    path = WORDLISTS_DIR / "params" / "params.txt"
    try:
        names = [l.strip() for l in path.read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.startswith("#")]
    except OSError:
        names = ["id", "q", "page", "file", "url", "redirect", "next"]
    return names[:MAX_PARAMS]


def _get(url: str) -> tuple[int, str, str]:
    """(status, body, failure) — the third element is why there was no body.

    PermissionError is an OSError, so a budget refusal used to look exactly
    like a dead connection, and both looked exactly like "the parameter is not
    reflected". Measured 2026-11-01 on demo.testfire.net: 0 findings from 600
    probes and no way to tell which of the three it was.
    """
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with target_urlopen(req, timeout=TIMEOUT) as resp:
            ctype = resp.headers.get("Content-Type", "")
            if "html" not in ctype and "text" not in ctype and "json" not in ctype and ctype:
                return resp.status, "", ""
            return resp.status, resp.read(300_000).decode("utf-8", "replace"), ""
    except urllib.error.HTTPError as exc:
        return exc.code, "", ""
    except PermissionError as exc:
        return -1, "", f"refused: {exc}"
    except (OSError, ValueError, TimeoutError) as exc:
        return -1, "", f"{type(exc).__name__}: {exc}"


_arjun_unmetered_logged = False


def _arjun(url: str, workdir: Path, tag: str,
           timeout: float = 600) -> list[str] | None:
    """Returns confirmed param names, None if arjun unusable here."""
    global _arjun_unmetered_logged
    out = workdir / f"arjun-{tag}.json"
    argv = ["arjun", "-u", url, "-m", "GET", "--stable", "-oJ", str(out)]
    # arjun exposes no proxy flag (help checked 2026-10-30: -u -o -oT -oB -d -t
    # -w -m -i -T -c -q --rate-limit --headers --passive --stable --include
    # --disable-redirects --casing), so its requests cannot be forced through
    # the scope-checking loopback gateway. The budget gate is right to refuse
    # it, and it is refused for the same reason whatever its install looks
    # like. Ask once, in the gate's own terms, instead of firing a doomed
    # request per endpoint and recording each refusal as lost coverage — the
    # built-in miner below is this collector's declared fallback, so nothing
    # is actually missing when arjun cannot be metered.
    if _shell.budget_blocked(argv):
        if not _arjun_unmetered_logged:
            _arjun_unmetered_logged = True
            log.warning("param_discovery: arjun has no proxy flag, so its traffic "
                        "cannot be metered by the scope-checking budget gateway; "
                        "using the built-in miner for every endpoint")
        return None
    res = _shell.run(argv, timeout=timeout)
    if res.missing_binary:
        return None
    if res.returncode != 0 or not out.exists():
        log.debug("arjun failed for %s (rc=%d), using built-in miner",
                  url, res.returncode)
        return None
    try:
        data = json.loads(out.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    found: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "params" and isinstance(v, list):
                    found.extend(str(p) for p in v)
                else:
                    walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return sorted(set(found))


def _miner(base: str, path: str, names: list[str], budget: list[int],
           lock: threading.Lock,
           stop_at: float | None = None) -> tuple[list[str], list[str]]:
    """Bounded parallel reflection miner. budget[0] caps probes for THIS host.

    ``stop_at`` is an absolute monotonic deadline shared with the caller. It is
    checked before every probe, including queued futures, so the run-level
    RUN_DEADLINE cannot be overrun by one endpoint that fans out many probes.
    """
    import concurrent.futures

    confirmed: list[str] = []
    failures: list[str] = []

    def one(name: str) -> str | None:
        if stop_at is not None and time.monotonic() >= stop_at:
            return None
        with lock:
            if budget[0] <= 0:
                return None
            budget[0] -= 1
        # Unique canary per param: a shared value can't tell WHICH parameter
        # reflected, but a per-name one attributes the hit exactly.
        marker = f"{CANARY}-{name}"
        url = base + path + ("&" if "?" in path else "?") + \
            f"{urllib.parse.quote(name, safe='')}={urllib.parse.quote(marker, safe='')}"
        code, body, failure = _get(url)
        time.sleep(SLEEP)
        if failure:
            with lock:
                failures.append(failure)
        if code in (200, 301, 302) and marker in body:
            return name
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
        from contextvars import copy_context
        futures = [pool.submit(copy_context().run, one, name) for name in names]
        for future in futures:
            hit = future.result()
            if hit is not None:
                with lock:
                    confirmed.append(hit)
    return sorted(set(confirmed)), failures


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        alive = {h["hostname"] for h in db.host_finding_summary(project.db_path)
                 if h["status"] == "alive"}
    except (OSError, ValueError):
        alive = set()
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
    # Reachable hosts first — dead ones just burn timeouts.
    hosts = sorted(hosts, key=lambda h: 0 if h in alive else 1)[:15]
    endpoints = db.list_endpoints(project.db_path, limit=MAX_ENDPOINTS * 4)
    by_host: dict[str, list[str]] = {}
    for ep in endpoints:
        # `advertised` links (for example an external download advertised in
        # an FTP listing) and `legacy-unresolved` template paths are inventory
        # notes, not live routes. Probing them against a SPA's catch-all yields
        # a 200 and a fake `v` parameter, never coverage.
        if str(ep.get("resolution") or "resolved") != "resolved":
            continue
        by_host.setdefault(ep["hostname"], []).append(ep["path"])
    probes_failed: list[str] = []
    probes_attempted: list[int] = []
    for h in hosts:
        by_host.setdefault(h, []).append("/")
    # MAX_ENDPOINTS is a hard cut, so ORDER IS THE BUDGET. Sorting by probe
    # priority first means the cut falls on assets instead of on the routes that
    # can actually carry a parameter.
    for h in by_host:
        by_host[h] = sorted(dict.fromkeys(by_host[h]), key=_probe_priority)

    names = _param_names()
    findings: list[Finding] = []
    base_cache: dict[str, str | None] = {}
    started = time.monotonic()
    deadline = started + RUN_DEADLINE
    lock = threading.Lock()

    # A target created with an explicit port has a scope rule that a bare host
    # never matches, and its origin is not the default port. Both are project
    # state now: use the recorded origin and treat the bare host as a discovery
    # filter (the request itself is authorized per URL by target_urlopen).
    from app.runtime import current as _current
    _ctx = _current.get()
    lines = (_ctx["scope"] if _ctx else scope.load_scope_lines(project.project_dir))
    from app.scan import project_base_url
    recorded = project_base_url(project)

    def base_for(host: str) -> str | None:
        if host not in base_cache:
            base_cache[host] = None
            if recorded and urllib.parse.urlsplit(recorded).hostname == host:
                base_cache[host] = recorded
                return base_cache[host]
            for scheme in ("https", "http"):
                code, _, _ = _get(f"{scheme}://{host}/")
                if code != -1:
                    base_cache[host] = f"{scheme}://{host}"
                    break
        return base_cache[host]

    for host, paths in by_host.items():
        if not scope.host_is_candidate(host, lines):
            log.warning("out-of-scope target skipped: %s is NOT in scope", host)
            continue
        if time.monotonic() - started > RUN_DEADLINE:
            log.info("param_discovery: run deadline hit")
            break
        base = base_for(host)
        if base is None:
            continue
        budget = [MAX_PROBES_PER_HOST]
        for i, path in enumerate(paths[:MAX_ENDPOINTS]):
            if budget[0] <= 0:
                log.info("param_discovery: per-host probe budget exhausted for %s",
                         host)
                break
            # G-15: the deadline used to be checked ONCE PER HOST, and a scan
            # normally has one host — so it never fired and the collector ran
            # 14 minutes on testaspnet.vulnweb.com (2026-10-30) while the
            # constant said 300s. Checked per path now, and arjun's own
            # timeout is bounded by what is left, so one slow call cannot
            # overrun it either.
            remaining = RUN_DEADLINE - (time.monotonic() - started)
            if remaining <= 0:
                log.info("param_discovery: run deadline hit at %s (%.0fs)",
                         path, time.monotonic() - started)
                break
            # A static asset cannot carry a server-side parameter, and the SPA
            # fallback answers 200 for every historical path, so probing those
            # rows manufactures reflection evidence instead of finding it.
            if _probe_priority(path) >= 3:
                continue
            url = base + path
            params = _arjun(url, workdir, f"{len(findings)}-{i}",
                            timeout=max(10.0, min(600.0, remaining)))
            if params is None:
                params, failures = _miner(base, path, names, budget, lock,
                                         stop_at=deadline)
                probes_failed.extend(failures)
                probes_attempted.append(len(names))
            for param in params[:25]:
                findings.append(Finding(
                    hostname=host, category="INFO", kind="discovered_param",
                    value=f"{host}{path} ? {param}",
                    endpoint_path=path,
                    raw_json=json.dumps({"host": host, "path": path,
                                         "param": param,
                                         "source": "param_discovery"})))
    # A probe that never reached the target is not evidence that the parameter
    # is absent. Report it, so "0 confirmed" can never again mean "0 responses"
    # without saying so (measured 2026-11-01: demo.testfire.net returned 0 on
    # three scans and the scan said nothing about why).
    if probes_failed:
        from app.runtime import mark_outcome
        attempted = sum(probes_attempted)
        first = probes_failed[0][:120]
        # The RATIO is the verdict: 22 of 600 means the site echoes nothing,
        # 22 of 22 means the zero says nothing at all.
        mark_outcome('partial',
                     f'param_discovery: {len(probes_failed)} of {attempted} '
                     f'probe(s) got no response — {first}')
    log.info("param_discovery: %d confirmed params", len(findings))
    return findings
