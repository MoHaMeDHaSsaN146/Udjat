"""Scan a local mirror of a project DB and export it atomically.

hgfs refuses writes while a stale ``-wal`` sits next to a DB that another
process once owned. The scan therefore writes to a local copy under ``data/``
and exports with SQLite's own backup API, so:
  * a failed write costs one scan, not the project;
  * a crash between export steps is recoverable from the journal;
  * the project file is only ever replaced wholesale.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

import tempfile

JOURNAL = ".sync-journal.json"


class LocalDbError(RuntimeError):
    """A local scan could not be exported; the journal names the saved copy."""


def local_dir() -> Path:
    base = os.environ.get("UDJAT_LOCAL_DB_DIR")
    path = Path(base) if base else Path(tempfile.gettempdir()) / "udjat-local-db"
    path.mkdir(parents=True, exist_ok=True)
    return path


def local_path(project_db: Path) -> Path:
    return local_dir() / f"{Path(project_db).parent.name}.db"


def _backup(src: Path, dst: Path) -> None:
    """Copy a SQLite DB with its writer lock respected, never by file copy."""
    src, dst = Path(src), Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=30)
    try:
        target = sqlite3.connect(str(dst), timeout=30)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()


def export(local: Path, target: Path) -> None:
    """Replace the project DB atomically; fall back to an in-place backup."""
    target, local = Path(target), Path(local)
    tmp = target.with_name(target.name + ".sync-tmp")
    _backup(local, tmp)
    for _ in range(5):
        try:
            os.replace(tmp, target)
            return
        except OSError:
            time.sleep(0.2)
    # The project file may be held open by the dashboard; writing into it via
    # SQLite still gives a consistent snapshot.
    if tmp.exists():
        tmp.unlink(missing_ok=True)
    _backup(local, target)


def _journal(project_dir: Path) -> Path:
    return Path(project_dir) / JOURNAL


def _write_journal(project_dir: Path, phase: str, **extra) -> None:
    payload = {"phase": phase, "at": time.time()}
    payload.update(extra)
    _journal(project_dir).write_text(json.dumps(payload), encoding="utf-8")


def _clear_journal(project_dir: Path) -> None:
    _journal(project_dir).unlink(missing_ok=True)


def recover(project) -> str | None:
    """Finish an interrupted run before starting a new one.

    The journal is written *before* the first scan write and cleared only
    after the export committed, so its presence means the local copy is the
    newest data and must win.
    """
    project_dir = Path(project.project_dir)
    jpath = _journal(project_dir)
    if not jpath.is_file():
        return None
    try:
        state = json.loads(jpath.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        _clear_journal(project_dir)
        return None
    local = Path(state.get("local", ""))
    target = Path(state.get("target") or project.db_path)
    if local.is_file():
        try:
            export(local, target)
        except Exception as exc:
            # Keep the newest copy and the journal: the next run must retry
            # this export before it is allowed to overwrite the local copy.
            _write_journal(project_dir, "failed", local=str(local),
                           target=str(target),
                           error=f"{type(exc).__name__}: {exc}")
            raise LocalDbError(
                f"recovery export failed; newest data remains at {local}") from exc
        _clear_journal(project_dir)
        return "recovered"
    _clear_journal(project_dir)
    return None


@contextmanager
def local_scan(project, enabled: bool = True):
    """Yield the DB path the scan should write to."""
    if not enabled:
        yield project.db_path
        return
    target = Path(project.db_path)
    local = local_path(target)
    recover(project)
    if target.is_file():
        _backup(target, local)
    _write_journal(project.project_dir, "scanning", local=str(local), target=str(target))
    original = project.db_path
    project.db_path = local
    try:
        yield local
    finally:
        project.db_path = original
        _write_journal(project.project_dir, "syncing", local=str(local), target=str(target))
        try:
            export(local, target)
        except Exception as exc:
            _write_journal(project.project_dir, "failed", local=str(local),
                           target=str(target),
                           error=f"{type(exc).__name__}: {exc}")
            raise
        _clear_journal(project.project_dir)
