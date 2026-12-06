"""Registration-layer response capture: one dual-mode observation per endpoint.

Operator rule (2026-10-25): evidence capture belongs to the ENDPOINT
REGISTRATION layer, not to the crawler. Whatever discovers a path — the
crawler, content discovery / dirsearch-style probing, wayback/CDX, JS
analysis, API-spec import, HAR import, role diff, the fuzzer, or any future
discovery tool — creates an ``endpoints`` row through
``app.services.add_endpoint``. That single funnel calls
``note_registration``; no collector needs to know this module exists.

Guarantees:

- **Exactly once per unique endpoint.** ``endpoint_captures.endpoint_id`` is
  the primary key and the pending row is reserved with ``INSERT OR IGNORE``
  at registration time. The second tool that rediscovers the same route
  costs one ignored insert and never triggers a fetch.
- **Dual mode, always.** The capture reuses ``crawl_modes.compare_urls``:
  anonymous first, then the operator's saved session when one is bound to
  that host. This is also what closes the "the fuzzer does not inherit the
  operator session" gap — the fuzzer's endpoints go through the same funnel.
  Cookies remain host-bound through ``sessions.jar_for``; a destructive
  route (logout) is never fetched with the session.
- **Same redaction policy as crawl_modes.** Response headers keep only the
  safe set and sensitive values are redacted. The body is read (bounded to
  100 KB here) only to derive format ids and JSON key NAMES; raw bytes are
  never stored, so credentials and PII cannot leak through this path.
- **Priority backfill.** Existing endpoints with no capture row are ordered
  by whether their path carries a token from a registered draft (git, env,
  admin, config, metrics, actuator, ...) before the rest. The scan hook
  backfills only that priority set; an explicit ``backfill`` call continues
  with everything else.

Capture runs in a daemon worker started by ``scan.run_scan``. Registration
happens in collector threads, so it only reserves + enqueues; the worker
performs the network calls at a bounded rate. Outside a scan the function is
a no-op, which keeps unit tests and imports network-free.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
import urllib.parse
from collections import deque
from pathlib import Path

from app import crawl_modes, db, scope, sessions

log = logging.getLogger(__name__)

# Bounded body read for the capture. It is *not* persisted; only the derived
# format ids / JSON keys / length are. 100 KB is enough for every format in
# BODY_FORMATS and for a JSON envelope's top-level keys.
MAX_CAPTURE_BODY = 100_000
# Backfill only this many draft-token endpoints at scan start, so a huge
# legacy project cannot turn a scan into a fetch storm. The explicit backfill
# has no cap unless the caller passes one.
BACKFILL_PRIORITY_CAP = 200
# How long ``close()`` may spend draining the registration queue before it gives
# up. It exits early as soon as the queue is empty, so a generous cap costs
# nothing on a small inventory and only bites when a large one is genuinely
# still being fetched. 120 s was measured too short: 59 endpoints at ~1.4 s each
# already exceeds it once the worker shares the HTTP budget with a collector.
from app.config import CLOSE_WAIT_SECONDS  # noqa: E402

MAX_CLOSE_WAIT = float(os.environ.get("UDJAT_CAPTURE_DRAIN_WAIT", str(CLOSE_WAIT_SECONDS)))

# Tokens that make an existing endpoint high-value enough to capture first.
# They are derived from the registered drafts (their structural tokens +
# declared keywords) and merged with this small list for the cases every
# operator expects to be covered even if a draft phrases it differently.
_ALWAYS_PRIORITY = frozenset({
    "git", "env", "admin", "config", "metrics", "actuator", "phpinfo",
    "backup", "openapi", "swagger", "debug", "server-status", "heapdump",
})

_active: dict[str, "CaptureRun"] = {}
_active_lock = threading.Lock()


def _key(db_path) -> str:
    return str(Path(db_path).resolve())


def draft_tokens() -> set[str]:
    """Path tokens named by the registered drafts (shipped + drafts)."""
    from app import playbook_engine as pe

    tokens: set[str] = set(_ALWAYS_PRIORITY)
    try:
        playbooks = pe.load_playbooks()
    except (OSError, ValueError) as exc:  # unreadable library: still backfill
        log.debug("capture: draft token load skipped: %s", exc)
        return tokens
    for playbook in playbooks:
        text = " ".join(str(part or "") for part in (
            playbook.id, playbook.trigger.indicator, playbook.trigger.context,
            playbook.technique, playbook.tool_hint, *(playbook.steps or [])))
        for token in pe.structural_tokens(text):
            bare = token.partition(":")[2].strip().lower()
            if len(bare) >= 3:
                tokens.add(bare)
        for token in playbook.keywords or ():
            bare = str(token).strip().lower()
            if len(bare) >= 3:
                tokens.add(bare)
    return tokens


def priority_paths(paths: list[str], tokens: set[str] | None = None) -> set[int]:
    """Indexes into `paths` whose route carries a draft token."""
    tokens = draft_tokens() if tokens is None else tokens
    hits: set[int] = set()
    for index, path in enumerate(paths):
        words = set(re.findall(r"[a-z0-9]+", (path or "").lower()))
        if words & tokens:
            hits.add(index)
    return hits


def _origin(project, row: dict) -> str | None:
    """scheme://host:port for an endpoint row (service row first)."""
    service_id = row.get("service_id")
    if service_id is not None:
        origin = db.service_source(project.db_path, service_id)
        if origin:
            return origin
    host = row.get("hostname") or ""
    if not host:
        return None
    from app import origins
    preferred = origins.origin_for(project, host)
    if preferred:
        return preferred
    try:
        seeds = [url for url in scope.seed_urls(host, project.project_dir)
                 if urllib.parse.urlsplit(url).path in ("/", "")]
    except (OSError, ValueError):
        seeds = []
    seeds.sort(key=lambda url: urllib.parse.urlsplit(url).port is None)
    if seeds:
        parts = urllib.parse.urlsplit(seeds[0])
        return f"{parts.scheme}://{parts.netloc}"
    return f"http://{host}"


def url_for(project, row: dict) -> str | None:
    origin = _origin(project, row)
    if not origin:
        return None
    path = row.get("path") or "/"
    if not path.startswith("/"):
        path = "/" + path
    query = row.get("query") or ""
    return origin.rstrip("/") + path + (("?" + query) if query else "")


def _record_pii(project, scan_id, endpoint_id: int, row: dict,
                anon: dict, auth: dict | None) -> None:
    """Store one finding when a captured body carried labeled PII.

    The exposure is first-hand (this session received the data), so it is a
    finding, not a suggestion. Values never leave ``crawl_modes.detect_pii``:
    what is recorded is the kind, the label that justified it and a masked
    tail. A storage failure must never abort a capture.
    """
    if not scan_id:
        return
    hits = []
    for mode, observed in (("anonymous", anon), ("authenticated", auth or {})):
        for item in (observed.get("pii") or [])[:5]:
            hits.append({"mode": mode, **item})
    if not hits:
        return
    hostname = str(row.get("hostname") or project.root_target or "").lower()
    if not hostname:
        return
    try:
        host_id = db.upsert_host(
            project.db_path, hostname, project.root_target.lower(), scan_id,
            is_root=(hostname == project.root_target.lower()))
        kinds = ", ".join(sorted({str(hit.get("kind")) for hit in hits}))
        modes = ", ".join(sorted({str(hit.get("mode")) for hit in hits}))
        db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id, "INFO", "pii_exposure",
            f"labeled PII ({kinds}) on {row.get('path') or '/'} [{modes}]",
            json.dumps({"endpoint": row.get("path") or "/", "items": hits},
                       sort_keys=True))
    except Exception as exc:  # never let evidence storage kill a capture
        log.warning("PII finding not stored for endpoint %s: %s", endpoint_id, exc)


def _record_directory_listing(project, scan_id, endpoint_id: int, row: dict,
                              anon: dict, auth: dict | None) -> None:
    """Store a finding when the captured body is a served directory index.

    The endpoint row alone only says the route exists; the exposure is that
    the server enumerates its contents to an unauthenticated client. One
    finding per (scan, endpoint) so a capture refresh cannot multiply it.
    """
    if not scan_id:
        return
    mode = ""
    for label, observed in (("anonymous", anon), ("authenticated", auth or {})):
        if (observed or {}).get("directory_listing"):
            mode = label
            break
    if not mode:
        return
    hostname = str(row.get("hostname") or project.root_target or "").lower()
    if not hostname:
        return
    try:
        for existing in db.get_scan_findings(project.db_path, scan_id):
            if (existing.get("endpoint_id") == endpoint_id
                    and existing.get("kind") == "directory_listing"):
                return
        host_id = db.upsert_host(
            project.db_path, hostname, project.root_target.lower(), scan_id,
            is_root=(hostname == project.root_target.lower()))
        path = row.get("path") or "/"
        db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id, "INFO",
            "directory_listing", f"directory listing on {path} [{mode}]",
            json.dumps({"endpoint": path, "mode": mode,
                        "status": (anon if mode == "anonymous" else auth or {}).get("status"),
                        "title": str(anon.get("title") or "")[:120],
                        "length": anon.get("length")}, sort_keys=True))
    except Exception as exc:  # never let evidence storage kill a capture
        log.warning("directory-listing finding not stored for endpoint %s: %s",
                    endpoint_id, exc)


def _register_form_actions(project, scan_id, row: dict,
                           anon: dict, auth: dict | None) -> None:
    """Put POST form actions in the inventory under their own method.

    The crawler only requests GETs, so a form that posts to its own route
    existed solely as a field on the page that renders it: /bank/main.jsp
    declares action=/bank/showTransactions and the endpoint table never had
    that route (measured 2026-11-02). Registering it is inventory only —
    nothing is submitted; execution still requires the operator's post_allow
    entry and the normal approval gate.
    """
    if not scan_id:
        return
    hostname = str(row.get("hostname") or project.root_target or "").lower()
    if not hostname:
        return
    actions: dict[str, str] = {}
    for observed in (anon, auth or {}):
        for form in (observed.get("forms") or []):
            if not isinstance(form, dict):
                continue
            method = str(form.get("method") or "get").lower()
            if method == "get":
                continue
            action = str(form.get("action") or form.get("action_path") or "")
            if not action:
                continue
            parts = urllib.parse.urlsplit(action)
            netloc = (parts.hostname or "").lower()
            if parts.scheme not in ("http", "https") or netloc != hostname:
                continue
            actions.setdefault(parts.path or "/", action)
    if not actions:
        return
    try:
        host_id = db.upsert_host(
            project.db_path, hostname, project.root_target.lower(), scan_id,
            is_root=(hostname == project.root_target.lower()))
        for path, action in list(actions.items())[:10]:
            endpoint_id = db.add_endpoint(
                project.db_path, host_id, path, scan_id, source="form_action",
                method="POST", url=action)
            db.add_finding(
                project.db_path, scan_id, host_id, endpoint_id, "INFO",
                "form_endpoint", f"POST {path}",
                json.dumps({"action": action, "method": "post",
                            "page": row.get("path") or "/"}, sort_keys=True))
    except Exception as exc:  # inventory only: never fail a capture for it
        log.warning("POST form action not registered for %s: %s",
                    row.get("path") or "/", exc)


def _capture_row(project, session: dict | None, lines: list[str],
                 row: dict, scan_id: int | None = None) -> dict:
    """Observe one endpoint in both modes and persist the redacted result."""
    endpoint_id = int(row["id"])
    url = url_for(project, row)
    if not url:
        db.finish_endpoint_capture(project.db_path, endpoint_id, "skipped",
                                   error="no resolvable origin")
        return {"status": "skipped", "url": ""}
    if not scope.is_in_scope(url, lines):
        db.queue_endpoint_capture(project.db_path, endpoint_id, None,
                                  row.get("hostname") or "",
                                  row.get("path") or "/", url)
        db.finish_endpoint_capture(project.db_path, endpoint_id, "skipped",
                                   error="out-of-scope")
        return {"status": "skipped", "url": url}
    # Normal flow reserved this row at registration/backfill; a direct call
    # (tests, manual backfill) gets the same reservation here. INSERT OR IGNORE.
    db.queue_endpoint_capture(project.db_path, endpoint_id, None,
                              row.get("hostname") or "",
                              row.get("path") or "/", url)
    try:
        observed = crawl_modes.compare_urls(
            project, [url], session=session, cap=1,
            max_body=MAX_CAPTURE_BODY)[0]
    except (OSError, ValueError) as exc:
        db.finish_endpoint_capture(project.db_path, endpoint_id, "error",
                                   error=f"{type(exc).__name__}: {exc}")
        return {"status": "error", "url": url, "error": str(exc)}
    error = ""
    anon = observed.get("anon") or {}
    auth = observed.get("auth") or {}
    if anon.get("error"):
        error = str(anon["error"])
    elif auth.get("error"):
        error = str(auth["error"])
    db.finish_endpoint_capture(
        project.db_path, endpoint_id,
        "error" if error and not anon.get("status") else "captured",
        observed.get("classification"), anon, auth or None, error)
    # Structured, value-free inputs for the operator inventory and the
    # matcher. Union of both modes; a field seen only behind the login is
    # still a form the operator can choose to test.
    try:
        db.replace_endpoint_inputs(project.db_path, endpoint_id,
                                   {"anon": anon, "auth": auth or None},
                                   discovery_source=str(row.get("source") or ""))
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("input extraction store failed for %s: %s", endpoint_id, exc)
    _record_pii(project, scan_id, endpoint_id, row, anon, auth)
    _record_directory_listing(project, scan_id, endpoint_id, row, anon, auth)
    _register_form_actions(project, scan_id, row, anon, auth)
    return {"status": "captured", "url": url,
            "classification": observed.get("classification"),
            "anon_status": anon.get("status"),
            "auth_status": auth.get("status") if auth else None,
            "formats": anon.get("formats") or (auth.get("formats") or [])}


class CaptureRun:
    """Worker that owns one scan's registration captures."""

    def __init__(self, project, scan_id: int | None, session_name: str | None,
                 lines: list[str], session: dict | None = None):
        self.project = project
        self.scan_id = scan_id
        self.session = session
        if session is not None:
            self.session_name = str(session.get("name") or "adhoc-capture")
        else:
            self.session_name = session_name
            if session_name:
                try:
                    found = sessions.get_session(project, session_name)
                    self.session = {**found, "name": session_name}
                except sessions.SessionError as exc:
                    log.warning("capture: session %s unavailable: %s",
                                session_name, exc)
        self.lines = list(lines)
        self._queue: deque[int] = deque()
        self._scheduled: set[int] = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop,
                                        name="endpoint-capture", daemon=True)
        self.captured = 0
        self.skipped = 0
        self.failed = 0
        self.owners = 1  # scan + a fuzzer job can share one worker

    def attach_session(self, session: dict | None, name: str | None) -> bool:
        """Bind a session to a worker that was started anonymously.

        ``start`` reuses the active worker across scans; without this, a
        scan launched with credentials inherits the anonymous worker's
        evidence and every route it captures stays ``uncompared``.
        """
        if session is not None:
            self.session = session
            self.session_name = str(session.get("name") or "adhoc-capture")
            return True
        if not name:
            return False
        try:
            found = sessions.get_session(self.project, name)
        except sessions.SessionError as exc:
            log.warning("capture: session %s unavailable: %s", name, exc)
            return False
        self.session = {**found, "name": name}
        self.session_name = name
        return True

    def start(self) -> "CaptureRun":
        self._thread.start()
        return self

    def schedule(self, endpoint_id: int) -> bool:
        with self._lock:
            if endpoint_id in self._scheduled:
                return False
            self._scheduled.add(endpoint_id)
            self._queue.append(endpoint_id)
        return True

    def schedule_registered(self, endpoint_id: int) -> bool:
        """Reserve + enqueue one newly registered endpoint."""
        row = db.get_endpoint(self.project.db_path, endpoint_id)
        if not row:
            return False
        url = url_for(self.project, row)
        if not url:
            return False
        if not db.queue_endpoint_capture(
                self.project.db_path, endpoint_id, self.scan_id,
                row.get("hostname") or "", row.get("path") or "/", url,
                force_unauth=bool(self.session)):
            return False
        return self.schedule(endpoint_id)

    def schedule_backfill(self, priority_only: bool = False,
                          cap: int | None = None,
                          unauth_only: bool = False) -> int:
        candidates = db.list_endpoint_capture_candidates(
            self.project.db_path, unauth_only=unauth_only)
        if priority_only:
            paths = [row.get("path") or "/" for row in candidates]
            keep = priority_paths(paths)
            candidates = [row for i, row in enumerate(candidates) if i in keep]
        if cap is not None:
            candidates = candidates[:cap]
        count = 0
        for row in candidates:
            url = url_for(self.project, row)
            if not url:
                continue
            if db.queue_endpoint_capture(
                    self.project.db_path, int(row["id"]), self.scan_id,
                    row.get("hostname") or "", row.get("path") or "/", url,
                    force_unauth=bool(self.session)):
                if self.schedule(int(row["id"])):
                    count += 1
        return count

    def _loop(self) -> None:
        # The worker is a fresh thread: ContextVars do not cross threads, and
        # scope.urlopen refuses to send anything without an explicit run
        # context. Bind one for the lifetime of this worker.
        from app.runtime import run_context
        with run_context(self.project, self.scan_id, self.lines,
                         session=self.session_name):
            while True:
                with self._lock:
                    item = self._queue.popleft() if self._queue else None
                if item is None:
                    if self._stop.is_set():
                        return
                    self._stop.wait(0.2)
                    continue
                try:
                    row = db.get_endpoint(self.project.db_path, item)
                    if not row:
                        self.skipped += 1
                        continue
                    result = _capture_row(self.project, self.session, self.lines,
                                          row, self.scan_id)
                    if result["status"] == "captured":
                        self.captured += 1
                    else:
                        self.skipped += 1
                except Exception as exc:  # one bad endpoint must not kill the run
                    self.failed += 1
                    text = str(exc).lower()
                    blocked = ("readonly" in text or "read only" in text
                               or "locked" in text)
                    self.write_failures = (getattr(self, "write_failures", 0) + 1
                                           if blocked else 0)
                    if blocked and self.write_failures == 3:
                        # A read-only or locked project file turns every
                        # remaining capture into silence. One scan on
                        # demo.example.test (2026-11-01) logged 248 of these
                        # and still reported itself as a normal run.
                        self.write_blocked = f"{type(exc).__name__}: {exc}"
                        log.error("capture worker stopped: project DB writes "
                                  "are failing (%s); %d queued endpoint(s) have "
                                  "no evidence", exc, len(self._queue))
                        with self._lock:
                            self._queue.clear()
                        continue
                    log.warning("capture failed for endpoint %s: %s", item, exc)

    def close(self, timeout: float = MAX_CLOSE_WAIT) -> None:
        """Drain, then stop. A pending capture is a finding with no evidence.

        ``scan.run_scan`` calls this immediately before matching, and the
        matcher can only score what the capture produced: forms, body formats,
        JSON keys and the response block all come from here. So returning while
        the queue is still non-empty does not merely lose a nice-to-have — it
        silently converts every un-captured endpoint into a suggestion-less
        route.

        Measured on PracticeA (2026-10-26, 192.168.1.13): the old code joined for
        120 s, logged "remaining endpoints stay pending", and matching then ran
        with 35 of 59 endpoints un-captured — 0 form rows, 3 discovered params
        and 0 suggestions on any of the 17 vulnerability pages. The same scan
        without the competing param-discovery flood captured 59/59, parsed 17
        forms and produced suggestions for 4 modules. The wait is therefore
        queue-aware, not clock-only: it exits as soon as the worker is idle.
        """
        with _active_lock:
            self.owners -= 1
            remaining = self.owners
        if remaining > 0:
            return
        queued_at_close = len(self._queue)
        self._stop.set()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self._thread.is_alive():
                break
            if not self._queue:
                # Queue empty: the worker is either finishing the last item or
                # already parked. Give the in-flight item a moment to land.
                self._thread.join(min(2.0, max(0.05, deadline - time.monotonic())))
                break
            time.sleep(0.1)
        if self._thread.is_alive():
            self._thread.join(min(5.0, max(0.0, deadline - time.monotonic())))
        if self._thread.is_alive() or self._queue:
            log.warning("capture worker still running after %.0fs with %d "
                        "endpoint(s) still queued (of %d at close); those stay "
                        "pending and will be suggestion-less",
                        timeout, len(self._queue), queued_at_close)
        elif queued_at_close:
            log.info("capture drain: %d queued at close, all processed",
                     queued_at_close)
        with _active_lock:
            if _active.get(_key(self.project.db_path)) is self:
                _active.pop(_key(self.project.db_path), None)
        log.info("capture: %d captured, %d skipped/failed, %d errors",
                 self.captured, self.skipped, self.failed)


def refresh(project, session_name: str, match: str = "", limit: int = 25,
            scan_id: int | None = None) -> dict:
    """Re-observe matching endpoints now, in both modes, with this session.

    The scan-time worker is rate-limited and shared with every collector, so a
    session-bound scan can close with the routes that matter still 'pending'
    (measured 2026-11-02 on /bank/main.jsp). This is the operator's explicit,
    bounded refresh: N matching routes, anon + auth, written to the same
    capture table the matcher and the form registry read. GET only.
    """
    session = None
    if session_name:
        found = sessions.get_session(project, session_name)
        session = {**found, "name": session_name}
    lines = scope.load_scope_lines(project.project_dir)
    seen = [int(r["endpoint_id"]) for r in
            db.capture_rows(project.db_path, match, limit)]
    rows = [dict(row) for row in (db.get_endpoint(project.db_path, i)
                            for i in seen) if row]
    stats = {"matched": len(rows), "captured": 0, "skipped": 0,
             "classifications": {}}
    for row in rows:
        url = url_for(project, row)
        if not url:
            stats["skipped"] += 1
            continue
        db.queue_endpoint_capture(project.db_path, int(row["id"]), scan_id,
                                  row.get("hostname") or "",
                                  row.get("path") or "/", url,
                                  force_unauth=bool(session))
        result = _capture_row(project, session, lines, row, scan_id)
        stats["captured" if result["status"] == "captured" else "skipped"] += 1
        label = result.get("classification") or result.get("error") or "?"
        stats["classifications"][label] = (
            stats["classifications"].get(label, 0) + 1)
    log.info("capture refresh: %s", stats)
    return stats


def session_for_host(project, host: str, cookie_header: str = ""):
    """An ad-hoc capture session: job cookie first, saved session second.

    Used by tools that run outside scan.run_scan (the fuzzer is the first):
    the capture still observes the route in both modes with the operator's
    own credentials instead of inheriting nothing.
    """
    try:
        bound = sessions.normalize_host(host)
    except sessions.SessionError:
        return None
    if cookie_header:
        try:
            pairs = sessions.parse_cookies(cookie_header)
        except sessions.SessionError:
            pairs = []
        if pairs:
            return {"name": "adhoc-capture", "role": "operator",
                    "host": bound, "cookies": pairs,
                    "https_only": False}
    for listed in sessions.list_sessions(project):
        if (sessions.canonical_host(listed["host"])
                == sessions.canonical_host(bound)):
            full = sessions.get_session(project, listed["name"])
            return {**full, "name": listed["name"]}
    return None


def start(project, scan_id: int | None, session_name: str | None = None,
          *, lines: list[str] | None = None,
          session: dict | None = None,
          backfill_priority: bool = True) -> CaptureRun:
    key = _key(project.db_path)
    with _active_lock:
        run = _active.get(key)
        reused = run is not None
        if reused:
            run.owners += 1
        else:
            run = CaptureRun(project, scan_id, session_name,
                             lines if lines is not None
                             else scope.load_scope_lines(project.project_dir),
                             session=session)
            _active[key] = run
    if reused:
        if run.session is None and (session is not None or session_name):
            run.attach_session(session, session_name)
    else:
        run.start()
    if backfill_priority:
        # Highest-value existing gaps close first; everything else waits for
        # the explicit full backfill.
        n = run.schedule_backfill(priority_only=True, cap=BACKFILL_PRIORITY_CAP)
        if n:
            log.info("capture: %d priority endpoint(s) queued for backfill", n)
    if run.session:
        # A stored capture with no authenticated observation can only be
        # classified ``uncompared``, and the TTL would keep serving it for
        # a week. Re-observe those routes now that credentials exist.
        n = run.schedule_backfill(cap=400, unauth_only=True)
        if n:
            log.info("capture: %d endpoint(s) re-queued for an "
                     "authenticated observation (session %s)",
                     n, run.session_name)
    try:
        db.set_meta(project.db_path, f"capture_session:{scan_id}",
                    f"{run.session_name or '-'}|{1 if run.session else 0}")
    except Exception:  # a diagnostic write must never break capture
        log.warning("capture: could not record the session binding")
    return run


def note_registration(db_path, endpoint_id: int, scan_id: int | None) -> bool:
    """Called by services.add_endpoint for every NEW endpoint row.

    No active scan => no fetch (tests and ad-hoc imports stay offline).
    """
    with _active_lock:
        run = _active.get(_key(db_path))
    if run is None:
        return False
    try:
        return run.schedule_registered(int(endpoint_id))
    except (OSError, ValueError) as exc:
        log.warning("capture: registration capture skipped: %s", exc)
        return False


def evidence_map(db_path, endpoint_ids: list[int]) -> dict[int, dict]:
    """endpoint_id -> the ``response`` block findings/matcher read.

    Same shape crawl_modes attaches, so the scorer cannot tell (and must not
    care) which discovery path produced it.
    """
    out: dict[int, dict] = {}
    for endpoint_id, row in db.endpoint_captures(db_path, list(endpoint_ids)).items():
        if row.get("status") not in ("captured", "error"):
            continue
        try:
            anon = json.loads(row.get("anon_json") or "null")
            auth = json.loads(row["auth_json"]) if row.get("auth_json") else None
        except (TypeError, ValueError):
            continue
        if not isinstance(anon, dict):
            continue
        out[int(endpoint_id)] = crawl_modes.endpoint_evidence({
            "anon": anon, "auth": auth,
            "classification": row.get("classification")})
    return out


def backfill(project, scan_id: int | None = None,
             session_name: str | None = None, *,
             priority_only: bool = False, limit: int | None = None) -> dict:
    """Capture existing endpoints with no row, draft-token routes first.

    Ordering is the point: ``git``/``env``/``admin``/``config``/``metrics``
    gaps close before the long tail. ``priority_only`` stops after those.
    """
    session = None
    if session_name:
        found = sessions.get_session(project, session_name)
        session = {**found, "name": session_name}
    lines = scope.load_scope_lines(project.project_dir)
    candidates = db.list_endpoint_capture_candidates(project.db_path)
    paths = [row.get("path") or "/" for row in candidates]
    priority = priority_paths(paths)
    if priority_only:
        candidates = [row for i, row in enumerate(candidates) if i in priority]
    else:
        candidates = ([row for i, row in enumerate(candidates) if i in priority]
                      + [row for i, row in enumerate(candidates) if i not in priority])
    if limit is not None:
        candidates = candidates[:limit]
    stats = {"candidates": len(candidates), "priority": len(priority),
             "captured": 0, "skipped": 0, "error": 0}
    for row in candidates:
        url = url_for(project, row)
        if not url:
            stats["skipped"] += 1
            continue
        if not db.queue_endpoint_capture(project.db_path, int(row["id"]),
                                         scan_id, row.get("hostname") or "",
                                         row.get("path") or "/", url):
            stats["skipped"] += 1
            continue
        result = _capture_row(project, session, lines, row, scan_id)
        stats["captured" if result["status"] == "captured" else "skipped"] += 1
    log.info("capture backfill: %s", stats)
    return stats
