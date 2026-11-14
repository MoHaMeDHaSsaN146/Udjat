"""Bounded, redacted terminal/application log capture.

The dashboard process runs on Kali, often far from the operator's browser. A
small in-memory ring buffer plus an append-only file gives the operator (and a
later agent turn) a way to read what the process actually saw without opening a
terminal on the VM. The buffer is bounded, the file is rotated, and every line
is redacted before it is stored.

This is deliberately a *diagnostic* surface, not a command runner: it never
spawns a process and never exposes a raw environment. The caller must still pass
the dashboard's normal AccessGuard/Basic-auth layer.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

MAX_LINES = 2000
MAX_MESSAGE = 2000
DEFAULT_LIMIT = 200
TERMINAL_MAX_BYTES = 2 * 1024 * 1024

_lock = threading.Lock()
_buffer: deque[str] = deque(maxlen=MAX_LINES)
_installed = False
_log_file: Path | None = None
_handler: logging.Handler | None = None

# Keep this local and conservative: the dashboard's sessions.redact_text()
# handles the richer credential formats, while these patterns cover messages
# emitted before/outside an HTTP session.
_ANSI_RE = re.compile(r"\x1B(?:\[[0-?]*[ -/]*[@-~]|[@-_])")

_LOCAL_PATTERNS = (
    re.compile(r"(?i)\b(authorization|proxy-authorization)\s*:\s*[^\r\n]+"),
    re.compile(r"(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n]+"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access_token|refresh_token)\b\s*[=:]\s*[^\s,;&]+"),
    re.compile(r"(?i)([?&](?:token|key|password|secret)=)[^&\s]+"),
)


def redact(text: str) -> str:
    """Best-effort secret removal; never raises and never returns raw input."""
    value = str(text or "")
    for pattern in _LOCAL_PATTERNS:
        value = pattern.sub(
            lambda m: (m.group(1) + "=[REDACTED]")
            if m.lastindex and m.group(m.lastindex) and m.lastindex == 2
            else "[REDACTED]",
            value,
        )
    try:
        from app.sessions import redact_text
        value = redact_text(value)
    except Exception:
        # Redaction is a safety boundary; if the richer helper is unavailable,
        # the local patterns above still apply. Never fail the logging call.
        pass
    return value[:MAX_MESSAGE]



def terminal_path() -> Path:
    """Path written by run.sh; never accepts a caller-supplied path."""
    return Path(os.environ.get("UDJAT_TERMINAL_LOG") or (Path("logs") / "terminal.log"))


def _strip_ansi(value: str) -> str:
    return _ANSI_RE.sub("", value)


def _level_matches(line: str, wanted: str) -> bool:
    if not wanted:
        return True
    wanted = wanted.upper()
    if wanted == "WARN":
        wanted = "WARNING"
    return bool(re.search(
        rf"(?i)(?<![A-Za-z]){re.escape(wanted)}(?![A-Za-z])", line
    ))


def _tail_lines(path: Path) -> tuple[list[str], int, bool]:
    """Read a bounded tail, dropping a partial first line when truncated."""
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        start = max(0, size - TERMINAL_MAX_BYTES)
        handle.seek(start)
        data = handle.read(TERMINAL_MAX_BYTES)
    text = data.decode("utf-8", "replace")
    if start:
        newline = text.find("\n")
        text = text[newline + 1:] if newline >= 0 else ""
    return text.splitlines(), size, start > 0


def _recent_terminal(limit: int, wanted: str, needle: str) -> dict:
    path = terminal_path()
    available = False
    size = 0
    truncated = False
    raw_lines: list[str] = []
    try:
        if path.is_file():
            available = True
            raw_lines, size, truncated = _tail_lines(path)
    except OSError:
        available = False
    lines: list[str] = []
    for raw in raw_lines[-MAX_LINES:]:
        line = redact(_strip_ansi(raw))
        if not line:
            continue
        if not _level_matches(line, wanted):
            continue
        if needle and needle not in line.lower():
            continue
        lines.append(line)
    lines = lines[-limit:]
    return {
        "lines": lines,
        "count": len(lines),
        "limit": limit,
        "level": wanted,
        "query": needle,
        "source": "terminal",
        "available": available,
        "log_file": str(path),
        "file_bytes": size,
        "truncated": truncated,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "pid": os.getpid(),
    }


class _RedactingFormatter(logging.Formatter):
    """Format once, after removing credential-shaped values.

    Both the ring buffer and the rotating file use this formatter. Formatting
    at the handler boundary is important: a file handler must never receive
    the original record after the in-memory copy was redacted.
    """

    converter = time.gmtime

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def _formatter() -> logging.Formatter:
    return _RedactingFormatter(
        fmt="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )


class _CaptureHandler(logging.Handler):
    """Store redacted lines in memory and append them to a rotated file."""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.setFormatter(_formatter())
        self.file_handler: RotatingFileHandler | None = None

    def set_file(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            path, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(_formatter())
        self.file_handler = handler

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record)
        except Exception:
            return
        with _lock:
            _buffer.append(line)
        handler = self.file_handler
        if handler is not None:
            try:
                handler.emit(record)
            except Exception:
                # A full/removed log file must never take the dashboard down.
                pass

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802
        # Logging failures are diagnostics, not recursion sources.
        return


def configure(path: str | Path | None = None) -> Path:
    """Install the capture handler once and return the active log file path."""
    global _installed, _log_file, _handler
    if _installed:
        return _log_file or Path("logs/udjat.log")
    target = Path(
        path
        or os.environ.get("UDJAT_LOG_FILE")
        or (Path("logs") / "udjat.log")
    )
    handler = _CaptureHandler()
    try:
        handler.set_file(target)
        _log_file = target
    except OSError:
        # In-memory capture still works if the runtime checkout is read-only.
        _log_file = None
    root = logging.getLogger()
    root.addHandler(handler)
    if root.level == logging.NOTSET or root.level > logging.INFO:
        root.setLevel(logging.INFO)
    # Uvicorn configures its own loggers; attach to the named loggers too so
    # startup/shutdown and access messages reach the same buffer. They are
    # already printed to the terminal by uvicorn's own handlers.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).addHandler(handler)
    _handler = handler
    _installed = True
    logging.getLogger(__name__).info(
        "log capture installed: %s (file=%s)", target, _log_file or "unavailable"
    )
    return _log_file or target


def install() -> None:
    """Idempotent startup hook used by app.web.create_app()."""
    configure()


def recent(limit: int = DEFAULT_LIMIT, level: str = "", query: str = "",
           source: str = "app") -> dict:
    """Return redacted lines, newest last, with bounded query parameters."""
    try:
        limit = max(1, min(int(limit), MAX_LINES))
    except (TypeError, ValueError):
        limit = DEFAULT_LIMIT
    wanted = (level or "").strip().upper()
    needle = (query or "").strip()[:200].lower()
    selected = "terminal" if str(source or "").strip().lower() == "terminal" else "app"
    if selected == "terminal":
        return _recent_terminal(limit, wanted, needle)

    with _lock:
        lines = list(_buffer)
    lines = [line for line in lines if _level_matches(line, wanted)]
    if needle:
        lines = [line for line in lines if needle in line.lower()]
    lines = lines[-limit:]
    path = str(_log_file) if _log_file else ""
    return {
        "lines": lines,
        "count": len(lines),
        "limit": limit,
        "level": wanted,
        "query": needle,
        "source": "app",
        "available": bool(_log_file),
        "log_file": path,
        "file_bytes": file_size(),
        "truncated": False,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "pid": os.getpid(),
    }


def clear() -> None:
    """Testing/operator helper; does not delete the on-disk log."""
    with _lock:
        _buffer.clear()


def file_size() -> int:
    try:
        return (_log_file.stat().st_size if _log_file else 0)
    except OSError:
        return 0
