"""Retention: remove old ``projects/<name>/runs/<timestamp>`` directories.

Findings, scans, reports and the project DB are never touched — only the
per-run workspace (server logs, downloaded artifacts, temporary captures).
Dry-run is the default at the CLI; deletion needs an explicit flag, because a
mistyped age on an engagement box is not recoverable.

The fuzz job directories are deliberately out of scope: their rows stay in the
DB and the job page links to the merged lists, so deleting the files would
leave a broken view.  A future migration can prune both together.
"""

from __future__ import annotations

import logging
import shutil
import time
from pathlib import Path

from app.config import PROJECTS_DIR

log = logging.getLogger(__name__)

MIN_DAYS = 7


def _dir_stats(path: Path) -> tuple[int, int]:
    files = size = 0
    for child in path.rglob("*"):
        try:
            if child.is_file() and not child.is_symlink():
                files += 1
                size += child.stat().st_size
        except OSError:
            continue
    return files, size


def prune_project(project_dir: Path, days: int, *, dry_run: bool = True,
                  now: float | None = None) -> dict:
    """Delete run directories older than ``days``; return what was/would go."""
    if days < MIN_DAYS:
        raise ValueError(f"refusing to prune newer than {MIN_DAYS} days")
    cutoff = (now if now is not None else time.time()) - days * 86_400
    runs = Path(project_dir) / "runs"
    result = {"project": Path(project_dir).name, "candidates": 0,
              "removed": 0, "files": 0, "bytes": 0, "errors": []}
    if not runs.is_dir():
        return result
    for child in sorted(runs.iterdir()):
        if not child.is_dir() or child.is_symlink():
            continue
        try:
            mtime = child.stat().st_mtime
        except OSError as exc:
            result["errors"].append(f"{child.name}: {exc}")
            continue
        if mtime >= cutoff:
            continue
        files, size = _dir_stats(child)
        result["candidates"] += 1
        result["files"] += files
        result["bytes"] += size
        if dry_run:
            continue
        try:
            shutil.rmtree(child)
        except OSError as exc:
            result["errors"].append(f"{child.name}: {exc}")
            continue
        result["removed"] += 1
        log.info("prune: removed %s (%d files, %d bytes)", child, files, size)
    return result


def prune_all(days: int, *, dry_run: bool = True,
              project_names: list[str] | None = None,
              now: float | None = None) -> dict:
    """Prune every project (or the named ones). Missing dirs are skipped."""
    root = PROJECTS_DIR
    wanted = set(project_names or [])
    rows: list[dict] = []
    if not root.exists():
        return {"projects": rows, "removed": 0, "files": 0, "bytes": 0,
                "errors": []}
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        if wanted and child.name not in wanted:
            continue
        try:
            rows.append(prune_project(child, days, dry_run=dry_run, now=now))
        except (OSError, ValueError) as exc:
            rows.append({"project": child.name, "candidates": 0, "removed": 0,
                         "files": 0, "bytes": 0, "errors": [str(exc)]})
    return {
        "projects": rows,
        "removed": sum(row["removed"] for row in rows),
        "files": sum(row["files"] for row in rows),
        "bytes": sum(row["bytes"] for row in rows),
        "errors": [f"{row['project']}: {err}" for row in rows
                   for err in row["errors"]],
    }


__all__ = ["MIN_DAYS", "prune_all", "prune_project"]
