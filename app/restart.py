"""Self-restart: reload edited code without an operator on the box.

POST /system/restart lets the dashboard operator (or an agent driving the
dashboard over HTTP) respawn the server exactly the way it was launched.
A one-shot worker process (``python -m app._restart_worker``, see that
module) sleeps briefly — the port is free and the HTTP response has already
reached the caller — then launches the relaunch command via Popen with
proper argument quoting and exits. The current server hard-exits right
after scheduling, so the fresh interpreter imports the edited sources.

Safety rails:
- restart is refused while scans/fuzz jobs are running unless forced,
- a second request while a restart is in flight is rejected,
- argv is reconstructed, never blindly trusted (module vs script vs
  uvicorn console script are told apart), and nothing secret is logged.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

log = logging.getLogger(__name__)

DEFAULT_RESPAWN_DELAY = 2.0   # worker waits this long before relaunching (port release)
DEFAULT_GRACE = 0.8           # let the HTTP response reach the caller first

_pending = {"on": False}
_lock = threading.Lock()


def relaunch_command(argv: list[str] | None = None) -> list[str]:
    """Best-effort reconstruction of the command that started this server.

    Handles the three launch styles seen in practice: `python -m app.web`
    (sys.argv[0] is the module file), `python app/web.py`, and uvicorn both
    as a console script and via `python -m uvicorn`.
    """
    args = list(sys.argv if argv is None else argv)
    if not args:
        return [sys.executable, "-m", "app.web"]
    head = args[0].replace("\\", "/").lower()
    rest = args[1:]
    if head.endswith("app/web.py"):
        return [sys.executable, "-m", "app.web", *rest]
    if head.endswith("uvicorn/__main__.py") or Path(head).name in ("uvicorn", "uvicorn.exe"):
        return [sys.executable, "-m", "uvicorn", *rest]
    return [sys.executable, *args]


def build_respawn_cmd(config_path: str | Path) -> list[str]:
    """The one-shot worker command: `python -m app._restart_worker <json>`."""
    return [sys.executable, "-m", "app._restart_worker", str(config_path)]


def active_jobs() -> list[str]:
    """Running scans/fuzz jobs a restart would interrupt, across projects."""
    from app import db
    from app.config import PROJECTS_DIR

    busy: list[str] = []
    if not PROJECTS_DIR.is_dir():
        return busy
    for db_path in sorted(PROJECTS_DIR.glob("*/project.db")):
        name = db_path.parent.name
        try:
            for scan in db.list_scans(db_path, limit=20):
                if scan.get("status") == "running":
                    busy.append(f"{name}: scan {scan['id']}")
            for job in db.list_fuzz_jobs(db_path, limit=20):
                if job.get("status") == "running":
                    busy.append(f"{name}: fuzz job {job['id']}")
        except (OSError, ValueError, sqlite3.Error):
            # an unreadable project DB must not hide possibly-running jobs
            busy.append(f"{name}: <database unreadable — verify manually>")
    return busy


def request_restart(grace: float = DEFAULT_GRACE,
                    delay: float = DEFAULT_RESPAWN_DELAY,
                    marker: str = "", argv: list[str] | None = None) -> None:
    """Mark a restart pending and perform it in a daemon thread.

    Returns immediately (the HTTP response still has to go out). Raises
    RuntimeError when another restart is already in flight.
    """
    with _lock:
        if _pending["on"]:
            raise RuntimeError("restart already in progress")
        _pending["on"] = True
    threading.Thread(target=_perform_restart, args=(grace, delay, marker, argv),
                     name="udjat-restart", daemon=True).start()


def _perform_restart(grace: float, delay: float, marker: str,
                     argv: list[str] | None) -> bool:
    """Stage the worker config, spawn the worker, then exit hard.

    Any staging/spawn failure leaves the current server running and clears
    the pending flag — a broken restart never takes the service down.
    os._exit (not sys.exit) is deliberate: uvicorn must not get a chance to
    keep the process alive from another thread.
    """
    cfg_path = Path(tempfile.gettempdir()) / f"udjat-restart-{os.getpid()}.json"
    try:
        if grace > 0:
            time.sleep(grace)
        relaunch = relaunch_command(argv)
        # A shared-folder cwd puts hgfs/FUSE in the execution path, where a
        # host re-sync raises SIGBUS mid-read (see app/localrun.py). Sync to
        # local disk first and respawn there; a failed sync keeps the current
        # cwd so a restart never depends on the copy succeeding.
        cwd = os.getcwd()
        try:
            from app import localrun
            # No argument: the process may already run from the local copy,
            # and passing that cwd made the sync a no-op (see localrun).
            local = localrun.ensure_local_copy()
            if local is not None:
                cwd = str(local)
        except Exception as exc:  # never let the copy break the restart
            log.warning("restart: local run copy unavailable (%s) — staying on %s", exc, cwd)
        cfg_path.write_text(json.dumps({
            "delay": delay, "cmd": relaunch, "cwd": cwd,
            "marker": marker}), encoding="utf-8")
        cmd = build_respawn_cmd(cfg_path)
    except Exception as exc:  # staging must never take the service down
        with _lock:
            _pending["on"] = False
        log.error("restart: could not stage the worker (%s) — staying up", exc)
        return False
    # Stop any local MITM proxy children before the hard exit, otherwise the
    # mitmdump process is reparented and keeps the proxy port and CA store open.
    try:
        from app import proxy
        proxy.stop_all()
    except Exception as exc:
        log.warning("restart: MITM proxy cleanup failed (%s)", exc)
    try:
        subprocess.Popen(cmd, cwd=os.getcwd(), close_fds=True)
    except OSError as exc:
        with _lock:
            _pending["on"] = False
        try:
            cfg_path.unlink()
        except OSError:
            pass
        log.error("restart: respawn helper failed to start (%s) — staying up", exc)
        return False
    log.warning("restart: respawning in %.1fs via %s%s", delay,
                " ".join(relaunch), f" ({marker})" if marker else "")
    os._exit(0)
    return True  # unreachable in production; the contract tests assert it
