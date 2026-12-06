"""Execute the server from a local copy of the tree, not the shared mount.

The sources live on a VMware shared folder (``/mnt/hgfs/Udjat``). Running the
interpreter, importing modules and keeping SQLite/WAL files on that mount puts
hgfs/FUSE in the execution path: when the host re-syncs the share mid-read the
kernel delivers SIGBUS and the process dies. Observed 2026-11-02 as
``zsh: bus error bash scripts/kali/run.sh`` on two consecutive scans, with a
clean dmesg and free RAM — an mmap/truncate fault, not OOM.

This module mirrors the runtime tree to a local directory (default
``~/udjat-run``) and hands that path back so the caller can chdir before the
next import. The copy is one-way and incremental: edits stay in the share,
only changed files are rewritten, and the local tree is disposable. It is a
no-op when the source already sits on local disk, so a normal checkout keeps
running in place.
"""
from __future__ import annotations

import logging
import os
import shutil
import sys
from pathlib import Path

log = logging.getLogger(__name__)

RUN_DIR_ENV = "UDJAT_RUN_DIR"
FORCE_ENV = "UDJAT_LOCAL_RUN"
SOURCE_ENV = "UDJAT_SRC"
#: Written next to the copy so a later restart still knows where the sources
#: are. Without it the process runs from the copy, sees a local cwd, and syncs
#: the copy onto itself: the first restart worked, every later one silently
#: kept the old code (measured 2026-11-02 — a fix was "restarted" twice and
#: never loaded).
SOURCE_MARKER = ".udjat-src"
DEFAULT_DIR = "udjat-run"

# Everything the server reads at runtime. tests/, labs/, docs/, tools/,
# curriculum/ and .git are development-only and never copied.
RUNTIME_DIRS = (
    "app", "techniques", "templates", "playbooks", "playbooks_chains",
    "playbooks_drafts", "config", "wordlists", "watchlist", "data",
    "projects",
)
SKIP_DIRS = {"__pycache__", ".git", ".venv", "venv", "node_modules",
             ".mypy_cache", ".pytest_cache", ".ruff_cache"}
SKIP_FILES = {".kali-token", ".env"}
# Runtime state written by the local process. Copied once so a fresh run dir
# starts from the share's history, then never overwritten: the local DB is the
# newer one after the first scan, and a one-way code sync must not resurrect
# the older share copy on every restart.
COPY_ONCE_DIRS = {"projects", "data"}
SHARED_PREFIXES = ("/mnt/hgfs/", "/mnt/vmhgfs/")


def local_run_dir() -> Path:
    configured = os.environ.get(RUN_DIR_ENV, "").strip()
    return Path(configured).expanduser() if configured else Path.home() / DEFAULT_DIR


def _on_shared_mount(path: Path) -> bool:
    try:
        resolved = str(path.resolve())
    except OSError:
        return False
    return resolved.startswith(SHARED_PREFIXES)


def should_run_local(source: Path) -> bool:
    if os.environ.get(FORCE_ENV, "").strip().lower() in {"1", "true", "yes", "on"}:
        return True
    return _on_shared_mount(source)


def sync_tree(source: Path, dest: Path) -> tuple[int, int]:
    """Copy only new/changed runtime files. Returns (copied, skipped)."""
    copied = skipped = 0
    dest.mkdir(parents=True, exist_ok=True)
    for top in RUNTIME_DIRS:
        src_top = source / top
        if not src_top.is_dir():
            continue
        for root, dirnames, filenames in os.walk(src_top):
            root_path = Path(root)
            rel_root = root_path.relative_to(source)
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            target_dir = dest / rel_root
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                log.warning("localrun: cannot create %s (%s)", target_dir, exc)
                skipped += len(filenames)
                continue
            for name in filenames:
                if name in SKIP_FILES:
                    continue
                src = root_path / name
                try:
                    if not src.is_file():
                        continue
                    st = src.stat()
                except OSError:
                    skipped += 1
                    continue
                dst = target_dir / name
                if rel_root.parts and rel_root.parts[0] in COPY_ONCE_DIRS and dst.exists():
                    continue
                try:
                    if (dst.is_file() and dst.stat().st_size == st.st_size
                            and int(dst.stat().st_mtime) == int(st.st_mtime)):
                        continue
                except OSError:
                    pass
                try:
                    shutil.copy2(src, dst)
                    copied += 1
                except OSError as exc:
                    skipped += 1
                    log.warning("localrun: could not copy %s (%s)", src, exc)
    return copied, skipped


def _configured_source() -> Path | None:
    """Where the editable sources live, from the environment or the marker."""
    raw = os.environ.get(SOURCE_ENV, "").strip()
    if raw:
        path = Path(raw).expanduser()
        if path.is_dir():
            return path
    try:
        value = (local_run_dir() / SOURCE_MARKER).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if value:
        path = Path(value)
        if path.is_dir():
            return path
    return None


def _resolve_source(source: Path | None) -> Path:
    """Prefer a shared-mount source, even when the caller passes the copy."""
    if source is not None and should_run_local(source):
        return source
    configured = _configured_source()
    if configured is not None and should_run_local(configured):
        return configured
    if source is not None:
        return source
    return Path(__file__).resolve().parent.parent


def ensure_local_copy(source: Path | None = None) -> Path | None:
    """Sync the runtime tree to local disk and return the path to run from.

    Returns None when the source is already local or the sync cannot complete;
    the caller then keeps its current working directory rather than failing.
    """
    src = _resolve_source(Path(source) if source is not None else None)
    if not should_run_local(src):
        return None
    dest = local_run_dir()
    try:
        dest.mkdir(parents=True, exist_ok=True)
        if dest.resolve() == src.resolve():
            return None
        copied, skipped = sync_tree(src, dest)
        try:
            (dest / SOURCE_MARKER).write_text(str(src), encoding="utf-8")
        except OSError as exc:
            log.warning("localrun: could not record source in %s (%s)", dest, exc)
    except OSError as exc:
        log.error("localrun: sync failed (%s) — staying on %s", exc, src)
        return None
    log.warning("localrun: %s -> %s (%d copied, %d skipped)", src, dest, copied, skipped)
    return dest


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    positional = [a for a in args if not a.startswith("-")]
    src = Path(positional[0]).resolve() if positional else Path(__file__).resolve().parent.parent
    dest = ensure_local_copy(src)
    if "--print" in args:
        print(dest or src)
    return 0 if dest is not None or not should_run_local(src) else 1


if __name__ == "__main__":
    raise SystemExit(main())
