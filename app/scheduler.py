"""Scheduled re-scanning (Phase 8.5): plain thread + sleep.

Deliberately un-fancy (per spec: single-operator tool, don't over-engineer):
a daemon thread wakes every CHECK_INTERVAL, finds projects whose `schedule`
meta (off/daily/weekly) is due, and runs a normal default scan for each —
which then flows through the playbook engine, diff logic, and watchlist sync
exactly like a manual trigger. A project is due only when it has at least
one FINISHED scan older than its interval (setting a schedule never fires an
immediate surprise scan on a fresh project).
"""

from __future__ import annotations

import logging
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from app import db
from app.config import PROJECTS_DIR
from app.models import Project

log = logging.getLogger(__name__)

INTERVALS = {"daily": 86_400, "weekly": 604_800}
CHECK_INTERVAL = 300
WATCHLIST_SYNC_INTERVAL = 86_400
WATCHLIST_META_KEY = "last_sync_at"
_VALID = ("off", "daily", "weekly")


def get_schedule(db_path: Path) -> str:
    value = (db.get_meta(db_path, "schedule") or "off").strip().lower()
    if value not in _VALID:
        log.warning("bad schedule %r, treating as off", value)
        return "off"
    return value


def set_schedule(db_path: Path, value: str) -> str:
    value = (value or "").strip().lower()
    if value not in _VALID:
        raise ValueError(f"schedule must be one of {_VALID}")
    db.set_meta(db_path, "schedule", value)
    return value


def _last_finished_iso(db_path: Path) -> str | None:
    scans = db.list_scans(db_path, 100000)
    finished = [s["finished_at"] or s["started_at"] for s in scans
                if s["status"] in ("done", "partial", "failed") and (s["finished_at"] or s["started_at"])]
    return max(finished) if finished else None


def is_due(db_path: Path, now: float | None = None) -> bool:
    schedule = get_schedule(db_path)
    if schedule == "off":
        return False
    last = _last_finished_iso(db_path)
    if last is None:
        return False
    try:
        last_ts = datetime.fromisoformat(last).timestamp()
    except ValueError:
        return False
    return (now if now is not None else time.time()) - last_ts >= INTERVALS[schedule]


def watchlist_sync_due(now: float | None = None) -> bool:
    """True when the global watchlist has fingerprints and is a day stale.

    The watchlist is global, so this check is not per project.  A fresh
    install with no fingerprints is never synced (there is nothing to match),
    and an unreadable meta value fails closed to "due" rather than skipping
    forever.
    """
    from app.watchlist import store as watch_store

    try:
        if not watch_store.list_tech():
            return False
        last = watch_store.get_meta(WATCHLIST_META_KEY)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("watchlist scheduler: state unreadable: %s", exc)
        return False
    if not last:
        return True
    try:
        last_ts = datetime.fromisoformat(last).timestamp()
    except ValueError:
        return True
    return (now if now is not None else time.time()) - last_ts >= WATCHLIST_SYNC_INTERVAL


def sync_watchlist_once(now: float | None = None) -> dict | None:
    """Run the daily watchlist sync once; never raises into the loop."""
    from app import notify
    from app.watchlist import store as watch_store
    from app.watchlist import sync as watch_sync

    # The caller gates on watchlist_sync_due(); checking again here would race
    # with the meta write and could silently skip a sync that was just due.
    try:
        summary = watch_sync.sync_all()
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        log.warning("watchlist scheduler sync failed (ignored): %s", exc)
        return None
    try:
        watch_store.set_meta(
            WATCHLIST_META_KEY,
            datetime.now(timezone.utc).isoformat())
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("watchlist scheduler could not record sync time: %s", exc)
    new = sum(int(summary.get(key) or 0) for key in
              ("nvd_new", "osv_new", "exploitdb_new"))
    if new or summary.get("kev_marked"):
        try:
            notify.send(
                "watchlist",
                f"[Udjat] watchlist sync: {new} new, "
                f"{summary.get('kev_marked', 0)} KEV-marked, "
                f"{len(summary.get('errors') or [])} source errors",
                {"new": new, "kev": summary.get("kev_marked", 0),
                 "errors": (summary.get("errors") or [])[:10]})
        except (OSError, ValueError, RuntimeError) as exc:
            log.warning("watchlist notify failed (ignored): %s", exc)
    return summary


def check_once() -> list[tuple[str, int]]:
    """Run one due-check pass. Returns [(project_name, scan_id)] started."""
    from app.scan import ensure_project, run_scan

    started: list[tuple[str, int]] = []
    if not PROJECTS_DIR.exists():
        return started
    for child in sorted(PROJECTS_DIR.iterdir()):
        if not child.is_dir() or not db.project_db_exists(child):
            continue
        db_path = db.db_path_for(child)
        try:
            if not is_due(db_path):
                continue
            target = db.get_meta(db_path, "root_target") or child.name
            project = resolve_project(child.name)
            scan_id = run_scan(project)  # default collectors (nuclei stays opt-in)
            log.info("scheduler: project %s auto-scan %d", child.name, scan_id)
            started.append((child.name, scan_id))
            try:
                from app import diff as _diff
                from app import notify as _notify

                older = [s["id"] for s in db.list_scans(db_path, 100000)
                         if s["status"] == "done" and s["id"] != scan_id]
                if older:
                    d = _diff.diff_scans(db_path, max(older), scan_id)
                    n = len(d["new"]) + len(d["changed"]) + len(d["gone"])
                    _notify.send(
                        "scans",
                        f"[Udjat] scheduled scan #{scan_id} on {child.name}: "
                        f"{len(d['new'])} new, {len(d['changed'])} changed, "
                        f"{len(d['gone'])} gone",
                        {"project": child.name, "scan_id": scan_id,
                         "new": len(d["new"]), "changed": len(d["changed"]),
                         "gone": len(d["gone"])})
                else:
                    _notify.send("scans",
                                 f"[Udjat] scheduled scan #{scan_id} on {child.name}",
                                 {"project": child.name, "scan_id": scan_id})
            except (OSError, ValueError, RuntimeError) as exc:
                log.warning("scheduler notify/diff failed (ignored): %s", exc)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            log.exception("scheduler: project %s failed: %s", child.name, exc)
    try:
        request_watchlist_sync()
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        log.warning("scheduler: watchlist pass failed (ignored): %s", exc)
    return started


def loop(stop: threading.Event, interval: int = CHECK_INTERVAL) -> None:
    while not stop.wait(interval):
        try:
            check_once()
        except (OSError, ValueError, RuntimeError) as exc:
            log.exception("scheduler pass failed: %s", exc)


_WATCHLIST_RUNNING = False
_WATCHLIST_LOCK = threading.Lock()
_SCHEDULER_STARTED = False
_SCHEDULER_LOCK = threading.Lock()


def request_watchlist_sync(now: float | None = None) -> bool:
    """Start the daily sync in its own thread; False when not due/running.

    The sync talks to NVD/OSV/KEV and can take minutes.  Running it inside
    check_once() would hold the scheduler thread and delay every due scan, so
    the pass only asks for it and the network work happens in parallel.
    """
    global _WATCHLIST_RUNNING

    # The scheduler starts when the app is built, and a test process builds
    # the app many times.  A background NVD/OSV call inside that process is
    # invisible to the test that owns the mocked socket or shell runner, so it
    # shows up as a foreign connection/command in an unrelated assertion
    # (measured 2026-12-05: test_desync saw api.osv.dev, test_phase14 saw an
    # extra searchsploit argv).  Auto-sync stays a runtime feature; tests can
    # still call sync_watchlist_once() explicitly.
    if "unittest" in sys.modules:
        return False
    with _WATCHLIST_LOCK:
        if _WATCHLIST_RUNNING or not watchlist_sync_due(now):
            return False
        _WATCHLIST_RUNNING = True

    def run() -> None:
        global _WATCHLIST_RUNNING
        try:
            summary = sync_watchlist_once(now)
            if summary is not None:
                log.info("scheduler: watchlist sync %s", summary)
        finally:
            with _WATCHLIST_LOCK:
                _WATCHLIST_RUNNING = False

    threading.Thread(target=run, daemon=True, name="udjat-watchlist-sync").start()
    return True


def ensure_started() -> bool:
    """Start the daemon scheduler once per process. Returns True if started."""
    global _SCHEDULER_STARTED
    with _SCHEDULER_LOCK:
        if _SCHEDULER_STARTED:
            return False
        stop = threading.Event()
        thread = threading.Thread(target=loop, args=(stop,), daemon=True,
                                  name="udjat-scheduler")
        thread.start()
        _SCHEDULER_STARTED = True
        log.info("scheduler started (interval %ds)", CHECK_INTERVAL)
        return True


def resolve_project(name: str) -> Project:
    """Re-open an existing project by name (for scheduler/CLI reuse)."""
    from app.scan import ensure_project

    project_dir = PROJECTS_DIR / name
    db_path = db.db_path_for(project_dir, name)
    if not db_path.exists():
        raise ValueError(f"unknown project {name!r}")
    target = db.get_meta(db_path, "root_target") or name
    from app.models import Project
    return Project(name, target, project_dir, db_path, project_dir / ".scope")
