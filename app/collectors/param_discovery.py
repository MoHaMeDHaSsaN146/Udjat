"""param_discovery: find hidden/unlinked params on discovered endpoints.

Engine order per endpoint, and why: `arjun` is asked first but exposes no
proxy flag, so the metered budget gateway refuses it — it is skipped with one
warning instead of one doomed request per endpoint (see `_arjun`). `x8` is
metered and takes over for the first X8_MAX_RUNS_PER_HOST routes per host
(it is expensive: learning requests + one per wordlist entry). The built-in
reflection miner reads everything else. All three produce the same outputs:
- endpoints rows (source param_discovery) so the Fuzzer has real targets, and
- findings (kind discovered_param, INFO) naming the parameter.
Pure GET recon, rate-polite, hard-capped. Never invents params: only
reflection-confirmed names are recorded.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db, scope, sessions
from app.collectors import _shell
from app.config import WORDLISTS_DIR
from app.models import Finding, Project

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat gapfill)"
TIMEOUT = 12
#: Endpoints this collector will touch per run. PracticeB's menu enumeration took
#: the recorded surface from 46 to 264 endpoints, so a 120 cut left more than
#: half the routes (including whole POST-form pages) unread. The real bounds
#: are RUN_DEADLINE, the per-host probe budget and the shared request budget.
MAX_ENDPOINTS = 400
MAX_PARAMS = 120
# 14.10: per-HOST probe budget (was one global MAX_PROBES shared by every
# host — the first ~12 endpoints could starve the rest). Fairness costs
# depth: each host gets a full mine of its first few endpoints instead.
MAX_PROBES_PER_HOST = 600
# Reading a page's own form is one request per route, and it must not consume a
# probe slot: MAX_PROBES_PER_HOST counts probes, and the budget test pins that.
# It gets its own per-host allowance; the run deadline and the shared request
# budget (paid by every urlopen) still bound the total.
PAGE_READS_PER_HOST = 200
#: Wall-clock bound for the whole collector. PracticeB's enumerated surface is
#: 204 routes on one host; at 300s the run died at route 100 and left the rest
#: unread. Bounded, but sized to actually finish a single-host sweep.
RUN_DEADLINE = 900.0
SLEEP = 0.1
CANARY = "UdjatProbe9371"

#: netloc -> session headers for this run. A probe without the operator
#: session reads the login page, not the route: on PracticeB every path
#: redirects to login.php, so 600 probes confirmed 0 parameters
#: (measured 2026-11-09) while the same URLs reflected immediately with
#: the cookie. Host-locked by construction: one entry per netloc.
_AUTH: dict[str, dict[str, str]] = {}

# Probing is parallel only as far as the TARGET allows. PHP's default file
# session handler serialises every request that carries the same session id, so
# on an authenticated crawl 16 workers buy no throughput and cost the rest of
# the scan its HTTP budget: measured on PracticeA 2026-10-26, a 16-way flood left the
# registration-capture worker unable to finish (35/59 endpoints pending when
# matching started, 0 forms parsed). Four workers still parallelise an anonymous
# target and stop starving the evidence pipeline.
PROBE_WORKERS = 4

#: x8 is metered (it has a proxy flag), so it replaces arjun as the primary
#: engine whenever arjun's unmetered transport is refused. It is expensive
#: (learning requests + one request per wordlist entry), so only the first few
#: routes per host use it; the built-in miner reads the rest.
X8_MAX_RUNS_PER_HOST = 3
X8_MAX_WORDS = 120

#: paramspider is passive (it queries web.archive.org only, never the target),
#: so it has no gateway requirement. One call per host, capped, and its
#: query-bearing URLs become extra routes for the miner/x8 to test.
PARAMSPIDER_MAX_HOSTS = 3
PARAMSPIDER_TIMEOUT = 120
PARAMSPIDER_MAX_PATHS = 40

# Static assets carry no parameters and cannot be mined; spending the first
# MAX_ENDPOINTS slots on them is how PracticeA's 17 vulnerability pages never got
# probed at all (the crawl returns /README.*.md and /PracticeA/css/* first).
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
    reflected". Measured 2026-11-01 on demo.example.test: 0 findings from 600
    probes and no way to tell which of the three it was.
    """
    parts = urllib.parse.urlsplit(url)
    headers = {"User-Agent": UA}
    headers.update(_AUTH.get(parts.netloc) or {})
    req = urllib.request.Request(url, headers=headers)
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


def parse_x8_report(text: str) -> list[str]:
    """Pure parser: x8 JSON (one object or an array) -> parameter names.

    Measured 2026-12-06 against a local reflecting server: x8 writes
    ``[{"method":"GET","url":...,"found_params":[...]}]``. Tolerant on key
    names and on dict-shaped entries because the JSON writer is not a stable
    contract.
    """
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    found: list[str] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        params = item.get("found_params")
        if params is None:
            params = item.get("params")
        if not isinstance(params, list):
            continue
        for param in params:
            name = ""
            if isinstance(param, str):
                name = param
            elif isinstance(param, dict):
                name = str(param.get("name") or param.get("param")
                           or param.get("key") or "")
            name = name.strip()
            if name and name not in found:
                found.append(name)
    return sorted(found)


def parse_paramspider_urls(text: str, host: str) -> list[str]:
    """Pure parser: paramspider streamed URLs -> same-host path?query rows.

    The archive returns URLs for the whole domain, including subdomains; a
    collector running for `host` must not hand another host's route to the
    target-facing probe loop.
    """
    paths: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith(("http://", "https://")):
            continue
        parts = urllib.parse.urlsplit(line)
        if (parts.hostname or "").lower() != host.lower() or not parts.query:
            continue
        path = (parts.path or "/") + "?" + parts.query
        if path not in paths:
            paths.append(path)
        if len(paths) >= PARAMSPIDER_MAX_PATHS:
            break
    return paths


def _paramspider(host: str, workdir: Path) -> list[str]:
    """Passive archive seed; no target request is made by this call."""
    res = _shell.run(["paramspider", "-d", host, "-s"],
                     timeout=PARAMSPIDER_TIMEOUT, cwd=workdir)
    if res.returncode in (126, 127) or res.timed_out:
        log.debug("paramspider unusable for %s (rc=%d): %s", host,
                  res.returncode, (res.stderr or "")[:160])
        return []
    paths = parse_paramspider_urls(res.stdout, host)
    if not paths:
        for candidate in (workdir / "results").glob(f"{host}.txt"):
            try:
                paths = parse_paramspider_urls(
                    candidate.read_text(encoding="utf-8", errors="replace"),
                    host)
            except OSError:
                paths = []
            break
    return paths


def _x8(url: str, workdir: Path, tag: str,
        timeout: float = 300) -> list[str] | None:
    """Returns confirmed names, None when x8 cannot run metered here.

    The shell spine attaches the run's gateway as ``-x``: the profile in
    ``_shell.BOUNDED_PROFILES`` has no other admission path. Outside a scan
    (no gateway) the command is refused, which is why this returns None and
    the miner takes over.
    """
    names = _param_names()[:X8_MAX_WORDS]
    if not names:
        return None
    words = workdir / "x8-params.txt"
    try:
        words.write_text("\n".join(names) + "\n", encoding="utf-8")
    except OSError:
        return None
    out = workdir / f"x8-{tag}.json"
    argv = ["x8", "-u", url, "-w", str(words), "-X", "GET",
            "-O", "json", "-o", str(out), "--disable-colors",
            "--disable-progress-bar", "-c", "1", "-W", "1",
            "--learn-requests", "4", "--timeout", "10"]
    res = _shell.run(argv, timeout=timeout)
    if res.returncode in (126, 127) or res.timed_out:
        log.debug("x8 unusable for %s (rc=%d): %s", url, res.returncode,
                  (res.stderr or "")[:160])
        return None
    try:
        text = out.read_text(encoding="utf-8")
    except OSError:
        return None
    return parse_x8_report(text)


_FIELD_RE = re.compile(
    r"""<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']""",
    re.I)


_TAG_RE = re.compile(r"<(input|button|select|textarea)\b([^>]*)>", re.I)
_NAME_RE = re.compile(r"""\bname\s*=\s*["']([^"']+)["']""", re.I)
_VALUE_RE = re.compile(r"""\bvalue\s*=\s*["']([^"']*)["']""", re.I)
_TYPE_RE = re.compile(r"""\btype\s*=\s*["']([^"']+)["']""", re.I)
_CONTROLS = ("submit", "image", "button")


def declared_form(base: str, path: str,
                  limit: int = 12) -> tuple[list[str], list[tuple[str, str]]]:
    """(field names, control pairs) the page declares for its own form.

    Both halves matter. A field name alone is not a request the app acts on:
    PracticeB's sqli_1.php answers 200 and echoes nothing unless the form's own
    submit control (`action=search`) is in the query, which is why 600
    wordlist probes confirmed zero parameters while the page declared `title`
    in plain sight (measured 2026-11-09). Declared controls are static,
    server-supplied values from the page — never invented.
    """
    try:
        code, body, failure = _get(base + path)
    except (TypeError, ValueError):
        # A caller that stubs _get with something unpythonic must not take the
        # whole collector down: no page means no declared fields, nothing more.
        return [], []
    if failure or not body:
        return [], []
    names: list[str] = []
    controls: list[tuple[str, str]] = []
    for tag, attrs in _TAG_RE.findall(body[:200_000]):
        attrs = attrs.lower()
        kind = ("" if tag.lower() == "button"
                else (_TYPE_RE.search(attrs).group(1).lower()
                      if _TYPE_RE.search(attrs) else ""))
        name_match = _NAME_RE.search(attrs)
        if not name_match:
            continue
        name = name_match.group(1).strip()
        if not name:
            continue
        value_match = _VALUE_RE.search(attrs)
        value = value_match.group(1) if value_match else ""
        if tag.lower() == "button" or kind in _CONTROLS:
            controls.append((name, value or "submit"))
        elif kind in ("hidden", "checkbox", "radio"):
            controls.append((name, value))
        elif name not in names:
            names.append(name)
        if len(names) >= limit:
            break
    return names, controls


def declared_names(base: str, path: str, limit: int = 12) -> list[str]:
    """The page's declared field names (see declared_form for the controls)."""
    return declared_form(base, path, limit)[0]


def _miner(base: str, path: str, names: list[str], budget: list[int],
           lock: threading.Lock,
           stop_at: float | None = None,
           extra: tuple[tuple[str, str], ...] = ()
           ) -> tuple[list[str], list[str]]:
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
        tail = (f"{urllib.parse.quote(name, safe='')}"
                f"={urllib.parse.quote(marker, safe='')}")
        for key, value in extra:
            tail += (f"&{urllib.parse.quote(key, safe='')}"
                     f"={urllib.parse.quote(value, safe='')}")
        url = base + path + ("&" if "?" in path else "?") + tail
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
    # Repeated scans must EXPAND, not re-mine the same first N routes. A
    # route that already carries a discovered parameter sorts last, so each
    # run reaches further into the surface than the one before it.
    covered: set[str] = set()
    try:
        conn = db.get_conn(project.db_path)
        try:
            covered = {row[0] for row in conn.execute(
                "SELECT endpoint_path FROM findings WHERE "
                "kind IN ('discovered_param','declared_param') AND "
                "endpoint_path IS NOT NULL")}
        finally:
            conn.close()
    except Exception:
        covered = set()
    for h in by_host:
        by_host[h] = sorted(dict.fromkeys(by_host[h]),
                            key=lambda p: (_probe_priority(p),
                                           p in covered))

    names = _param_names()
    findings: list[Finding] = []
    base_cache: dict[str, str | None] = {}
    paramspider_hosts = 0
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
        if paramspider_hosts < PARAMSPIDER_MAX_HOSTS:
            paramspider_hosts += 1
            archive_paths = _paramspider(host, workdir)
            if archive_paths:
                paths = list(dict.fromkeys(archive_paths + paths))
                log.info("param_discovery: paramspider added %d archived "
                         "route(s) for %s", len(archive_paths), host)
        netloc = urllib.parse.urlsplit(base).netloc
        if netloc not in _AUTH:
            for scheme in ("http", "https"):
                for meta in sessions.list_sessions(project):
                    got = sessions.headers_for(project, meta["name"],
                                               netloc, scheme)
                    if got:
                        _AUTH[netloc] = got
                        break
                if netloc in _AUTH:
                    break
            if _AUTH.get(netloc):
                log.info("param_discovery: probing %s with a stored session",
                         netloc)
        budget = [MAX_PROBES_PER_HOST]
        page_reads = [0]
        x8_runs = 0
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
            declared: list[str] = []
            controls: list[tuple[str, str]] = []
            if page_reads[0] < PAGE_READS_PER_HOST:
                page_reads[0] += 1
                declared, controls = declared_form(base, path)
            params = _arjun(url, workdir, f"{len(findings)}-{i}",
                            timeout=max(10.0, min(600.0, remaining)))
            if params is None and x8_runs < X8_MAX_RUNS_PER_HOST:
                x8_runs += 1
                x8_params = _x8(url, workdir, f"{len(findings)}-{i}",
                                timeout=max(10.0, min(300.0, remaining)))
                if x8_params:
                    params = x8_params
                    log.info("param_discovery: x8 confirmed %d param(s) "
                             "on %s", len(x8_params), path)
            if params is None:
                # Declared names outrank a guessed wordlist: when the page
                # names its own fields, probing 120 guesses over it spends
                # the budget the next route needs and dilutes attribution.
                candidates = declared or names
                params, failures = _miner(
                    base, path, candidates, budget, lock,
                    stop_at=deadline,
                    extra=tuple(controls) if declared else ())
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
            # A parameter the page declares for itself is a real input even
            # when the app never echoes it (PracticeB's sqli_1.php queries with
            # `title` and prints a table, never the value). Its own kind on
            # purpose: declared, NOT reflection-confirmed.
            for param in declared:
                findings.append(Finding(
                    hostname=host, category="INFO", kind="declared_param",
                    value=f"{host}{path} ? {param}",
                    endpoint_path=path,
                    raw_json=json.dumps({"host": host, "path": path,
                                         "param": param,
                                         "source": "declared_form",
                                         "controls": [k for k, _v in controls]})))
    # A probe that never reached the target is not evidence that the parameter
    # is absent. Report it, so "0 confirmed" can never again mean "0 responses"
    # without saying so (measured 2026-11-01: demo.example.test returned 0 on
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
