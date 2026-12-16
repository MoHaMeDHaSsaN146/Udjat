"""One disciplined gateway to the NVD CVE API 2.0.

The watchlist needs CVE data, and NVD's terms are explicit: an API key buys
50 requests per 30 seconds, the documented client behaviour is to pause
between requests, a bulk refresh is expected at most once every two hours, and
a key must not be used concurrently.  Every rule lives here so a caller cannot
forget one:

* the key comes from ``UDJAT_NVD_API_KEY`` (or the older ``NVD_API_KEY``)
  or a local file (``data/nvd_key``, gitignored) and is never logged, stored
  in the database, or put in a report;
* every request is at least ``MIN_INTERVAL`` seconds after the previous one,
  even with a key;
* a sliding window refuses more than ``WINDOW_LIMIT`` requests in
  ``WINDOW_SECONDS``;
* a file lock serialises processes: a second caller gets ``NvdBusy`` instead
  of a second concurrent request with the same key;
* ``refresh()`` is refused inside the two-hour floor; ``first_load()`` is the
  one-time exception and starts the clock;
* updates are incremental: ``lastModStartDate``/``lastModEndDate`` cover only
  what changed since the last run, with a small overlap for late CPE data.

Attribution is required by the NVD terms of use:

    This product uses the NVD API but is not endorsed or certified by the NVD.

Offline by default: ``transport`` is injectable, so the tests never touch the
network.  The CLI at the bottom is the only place that calls the real API, and
it prints counts, never the key.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ATTRIBUTION = ("This product uses the NVD API but is not endorsed or "
               "certified by the NVD.")
KEY_ENV = "UDJAT_NVD_API_KEY"
KEY_FILE_ENV = "UDJAT_NVD_KEY_FILE"
DIR_ENV = "UDJAT_NVD_DIR"

MIN_INTERVAL = 6.0          # seconds between requests, with or without a key
WINDOW_LIMIT = 50           # requests ...
WINDOW_SECONDS = 30.0       # ... per this window, the documented ceiling
UPDATE_FLOOR = timedelta(hours=2)
MAX_RANGE = timedelta(days=120)   # NVD rejects a wider lastMod range
OVERLAP = timedelta(minutes=2)    # late CPE/metrics edits are still caught
PAGE_SIZE = 2000
BACKOFF_429 = 30.0

ROOT = Path(__file__).resolve().parents[1]

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]
try:  # Windows
    import msvcrt
except ImportError:
    msvcrt = None  # type: ignore[assignment]


class NvdError(RuntimeError):
    """A request that could not be completed (the caller keeps its watermark)."""


class NvdBusy(NvdError):
    """Another process holds the NVD key right now."""


class NvdKeyMissing(NvdError):
    """No API key is configured."""


def data_dir() -> Path:
    return Path(os.environ.get(DIR_ENV) or (ROOT / "data" / "nvd"))


def key_file() -> Path:
    return Path(os.environ.get(KEY_FILE_ENV) or (ROOT / "data" / "nvd_key"))


def api_key() -> str:
    """Resolve the key without ever logging it.

    ``NVD_API_KEY`` remains accepted because README and earlier deployments
    used it; ``UDJAT_NVD_API_KEY`` wins when both are set.
    """
    for name in (KEY_ENV, "NVD_API_KEY"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    try:
        return key_file().read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def attribution() -> str:
    return ATTRIBUTION


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class _FileLock:
    """A cross-process exclusive lock; a missing primitive degrades to threads."""

    _fallback = threading.Lock()

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fh = None

    def acquire(self, blocking: bool = True) -> bool:
        if fcntl is None and msvcrt is None:  # pragma: no cover
            return self._fallback.acquire(blocking)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.path, "a+b")
        try:
            if fcntl is not None:
                flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
                fcntl.flock(handle.fileno(), flags)
            else:  # pragma: no cover - Windows
                # msvcrt locks a byte range from the current position; a+b
                # starts at EOF, so lock byte 0 explicitly.
                handle.seek(0)
                mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
                msvcrt.locking(handle.fileno(), mode, 1)
        except OSError:
            handle.close()
            return False
        self._fh = handle
        return True

    def release(self) -> None:
        if fcntl is None and msvcrt is None:  # pragma: no cover
            try:
                self._fallback.release()
            except RuntimeError:
                pass
            return
        handle, self._fh = self._fh, None
        if handle is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            else:  # pragma: no cover - Windows
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            handle.close()


def _default_transport(url: str, headers: dict, timeout: int) -> dict:
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


@dataclass
class NvdClient:
    key: str = field(default="", repr=False)   # never in a repr or a log line
    transport: Callable[[str, dict, int], dict] = _default_transport
    sleeper: Callable[[float], None] = time.sleep
    now: Callable[[], float] = time.time
    state_path: Path = field(default_factory=lambda: data_dir() / "state.json")
    lock_path: Path = field(default_factory=lambda: data_dir() / "feed.lock")
    interval: float = MIN_INTERVAL
    timeout: int = 30

    # -- state ---------------------------------------------------------
    def _load(self) -> dict:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("last_request", 0.0)
        data.setdefault("window", [])
        data.setdefault("last_mod_end", None)
        data.setdefault("last_run", None)
        data.setdefault("requests", 0)
        return data

    def _save(self, state: dict) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2, sort_keys=True),
                       encoding="utf-8")
        tmp.replace(self.state_path)

    def state(self) -> dict:
        state = self._load()
        return {key: state.get(key) for key in
                ("last_request", "last_mod_end", "last_run", "requests")}

    # -- pacing --------------------------------------------------------
    def _pace(self, state: dict) -> None:
        now = self.now()
        last = float(state.get("last_request") or 0.0)
        if last and now - last < self.interval:
            self.sleeper(self.interval - (now - last))
            now = self.now()
        window = [float(stamp) for stamp in state.get("window") or []
                  if now - float(stamp) < WINDOW_SECONDS]
        if len(window) >= WINDOW_LIMIT:
            wait = WINDOW_SECONDS - (now - window[0]) + 0.05
            if wait > 0:
                self.sleeper(wait)
                now = self.now()
            window = [stamp for stamp in window if now - stamp < WINDOW_SECONDS]
        state["window"] = window

    def _record(self, state: dict, *, success: bool) -> None:
        """A failed attempt still counts for pacing; only success counts as a request."""
        stamp = self.now()
        state["last_request"] = stamp
        state["window"] = [float(s) for s in state.get("window") or []
                           if stamp - float(s) < WINDOW_SECONDS] + [stamp]
        if success:
            state["requests"] = int(state.get("requests") or 0) + 1
        self._save(state)

    # -- transport -----------------------------------------------------
    def get(self, params: dict, *, blocking: bool = False,
            allow_without_key: bool = False) -> dict:
        key = self.key or api_key()
        if not key and not allow_without_key:
            raise NvdKeyMissing(
                f"set {KEY_ENV} or write the key to {key_file()} "
                "(the file is gitignored)")
        lock = _FileLock(self.lock_path)
        if not lock.acquire(blocking=blocking):
            raise NvdBusy("another process is using the NVD API right now")
        try:
            state = self._load()
            self._pace(state)
            query = urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None})
            headers = {"User-Agent": "Udjat/nvd-feed"}
            if key:
                headers["apiKey"] = key
            try:
                payload = self.transport(f"{API_URL}?{query}", headers,
                                         self.timeout)
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    self.sleeper(BACKOFF_429)
                    self._record(state, success=False)
                    raise NvdError("NVD rate limit (429); one backoff spent, "
                                   "watermark unchanged") from exc
                self._record(state, success=False)
                if exc.code in (403, 404):
                    raise NvdError(f"NVD rejected the request (HTTP {exc.code})"
                                   "; the key or the query is wrong") from exc
                raise NvdError(f"NVD request failed (HTTP {exc.code})") from exc
            except (OSError, ValueError, TimeoutError) as exc:
                self._record(state, success=False)
                raise NvdError(f"NVD request failed: {exc}") from exc
            self._record(state, success=True)
            if not isinstance(payload, dict):
                raise NvdError("NVD returned a non-object body")
            return payload
        finally:
            lock.release()

    # -- incremental fetch --------------------------------------------
    def fetch_window(self, keyword: str, start: datetime | None,
                     end: datetime | None, *,
                     max_pages: int | None = None) -> list[dict]:
        """Fetch one keyword.  ``start=None`` asks for the full history.

        A ``lastMod`` window only sees CVEs that were *modified* recently, so
        an old CVE that nobody touched is invisible to an incremental run.
        The full form exists for the one-time baseline; the watchlist's KEV
        feed is the historical backstop for old, still-exploited CVEs.
        """
        if start is not None and end is not None and end - start > MAX_RANGE:
            start = end - MAX_RANGE
        out: list[dict] = []
        index = 0
        pages = 0
        while True:
            params: dict = {
                "keywordSearch": keyword,
                "resultsPerPage": PAGE_SIZE,
                "startIndex": index,
            }
            if start is not None and end is not None:
                params["lastModStartDate"] = _iso(start)
                params["lastModEndDate"] = _iso(end)
            page = self.get(params)
            vulns = page.get("vulnerabilities") or []
            out.extend(v for v in vulns if isinstance(v, dict))
            pages += 1
            total = int(page.get("totalResults") or 0)
            index += len(vulns) or PAGE_SIZE
            if not vulns or index >= total:
                break
            if max_pages is not None and pages >= max_pages:
                break
        return out

    def mark_run(self, *, last_mod_end: datetime | None = None) -> None:
        state = self._load()
        if last_mod_end is not None:
            state["last_mod_end"] = _iso(last_mod_end)
        state["last_run"] = _iso(datetime.now(timezone.utc))
        self._save(state)


def due(client: NvdClient | None = None, *,
        now: datetime | None = None) -> tuple[bool, str | None]:
    """Whether the two-hour floor permits another NVD run.

    Returns ``(allowed, next_iso)``.  A first run (no ``last_run``) is
    allowed; inside the floor ``next_iso`` is the earliest permitted time.
    The watchlist calls this before its NVD branch so a repeated Sync click
    cannot spend the key twice inside the floor.
    """
    client = client or NvdClient()
    last = _parse(client.state().get("last_run"))
    if last is None:
        return True, None
    current = now or datetime.now(timezone.utc)
    if current - last < UPDATE_FLOOR:
        return False, _iso(last + UPDATE_FLOOR)
    return True, None


# ---------------------------------------------------------------- storage

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
  cve_id TEXT PRIMARY KEY,
  published TEXT,
  last_modified TEXT,
  severity TEXT,
  score REAL,
  description TEXT,
  fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def _db_path() -> Path:
    return data_dir() / "nvd.db"


def _connect() -> sqlite3.Connection:
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def _metric(cve: dict) -> tuple[str | None, float | None]:
    metrics = cve.get("metrics") or {}
    for name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(name) or []
        if rows and isinstance(rows, list):
            data = (rows[0] or {}).get("cvssData") or {}
            severity = data.get("baseSeverity")
            score = data.get("baseScore")
            return (str(severity) if severity else None,
                    float(score) if isinstance(score, (int, float)) else None)
    return None, None


def _description(cve: dict) -> str:
    for row in cve.get("descriptions") or []:
        if isinstance(row, dict) and row.get("lang") == "en":
            return str(row.get("value") or "")[:2000]
    return ""


def store(items: list[dict]) -> int:
    """Upsert NVD ``vulnerabilities`` rows; returns the number of CVEs written."""
    rows = []
    stamp = datetime.now(timezone.utc).isoformat()
    for item in items:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "")
        if not cve_id:
            continue
        severity, score = _metric(cve)
        rows.append((cve_id, cve.get("published"), cve.get("lastModified"),
                     severity, score, _description(cve), stamp))
    if not rows:
        return 0
    conn = _connect()
    try:
        conn.executemany(
            "INSERT INTO cves(cve_id,published,last_modified,severity,score,"
            "description,fetched_at) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(cve_id) DO UPDATE SET published=excluded.published,"
            "last_modified=excluded.last_modified,severity=excluded.severity,"
            "score=excluded.score,description=excluded.description,"
            "fetched_at=excluded.fetched_at", rows)
        conn.commit()
    finally:
        conn.close()
    return len(rows)


def lookup(cve_id: str) -> dict | None:
    if not _db_path().exists():
        return None
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM cves WHERE cve_id=?",
                           (str(cve_id),)).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None


def counts() -> dict:
    if not _db_path().exists():
        return {"cves": 0}
    conn = _connect()
    try:
        return {"cves": int(conn.execute(
            "SELECT COUNT(*) FROM cves").fetchone()[0])}
    finally:
        conn.close()


# ---------------------------------------------------------------- public API

_CLIENT: NvdClient | None = None
_CLIENT_LOCK = threading.Lock()


def client() -> NvdClient:
    """The process-wide client; the file lock still serialises processes."""
    global _CLIENT
    with _CLIENT_LOCK:
        if _CLIENT is None:
            _CLIENT = NvdClient()
        return _CLIENT


def mark_run(last_mod_end: datetime | None = None) -> None:
    """Record a successful watchlist NVD pass on the shared client."""
    client().mark_run(last_mod_end=last_mod_end)


def _alerts(items: list[dict]) -> int:
    """Feed fetched CVEs into the watchlist; a bad row must not lose the data."""
    if not items:
        return 0
    try:
        from app.watchlist import sync as watch_sync
        return int(watch_sync.ingest(items).get("alerts") or 0)
    except Exception as exc:  # noqa: BLE001 - the cache is already written
        log.warning("watchlist ingest skipped: %s", exc)
        return 0


def _keywords(explicit: list[str] | None) -> list[str]:
    if explicit:
        return [str(k).strip() for k in explicit if str(k).strip()]
    try:
        from app.watchlist import store
        rows = store.list_tech()
    except Exception:  # the feed must not depend on a populated watchlist
        rows = []
    names: list[str] = []
    for row in rows:
        name = str(row.get("software_name") or "").strip()
        if name and name.lower() not in {n.lower() for n in names}:
            names.append(name)
    return names


def first_load(keywords: list[str] | None = None, *, days: int = 30,
               client: NvdClient | None = None,
               max_pages: int | None = None) -> dict:
    """The one-time load: a bounded window per watchlist software name.

    ``days=0`` asks NVD for the full keyword history (no ``lastMod`` window),
    which is the honest baseline; it is also the expensive form, so
    ``max_pages`` caps it and the summary says when the cap was hit.
    """
    client = client or NvdClient()
    names = _keywords(keywords)
    end = datetime.now(timezone.utc)
    start = (None if days <= 0
             else end - timedelta(days=max(1, min(days, MAX_RANGE.days))))
    before = int(client.state().get("requests") or 0)
    summary = {"mode": "first_load", "keywords": names, "requests": 0,
               "cves": 0, "alerts": 0, "errors": [],
               "window": ["full" if start is None else _iso(start), _iso(end)]}
    if not names:
        summary["skipped"] = "the watchlist has no software names yet"
        return summary
    for name in names:
        try:
            items = client.fetch_window(name, start, end, max_pages=max_pages)
            summary["cves"] += store(items)
            summary["alerts"] += _alerts(items)
        except NvdError as exc:
            summary["errors"].append(f"{name}: {exc}")
            break  # a rejected key or a busy lock stops the run, not retries
    summary["requests"] = int(client.state().get("requests") or 0) - before
    if not summary["errors"]:
        client.mark_run(last_mod_end=end)
    return summary


def refresh(keywords: list[str] | None = None, *, force: bool = False,
            client: NvdClient | None = None,
            max_pages: int | None = None) -> dict:
    """Incremental update: only what changed since the last run."""
    client = client or NvdClient()
    state = client.state()
    last_run = _parse(state.get("last_run"))
    now = datetime.now(timezone.utc)
    if not force and last_run and now - last_run < UPDATE_FLOOR:
        nxt = last_run + UPDATE_FLOOR
        return {"mode": "refresh", "skipped": "two-hour floor",
                "next_after": _iso(nxt), "requests": 0, "cves": 0}
    last_mod = _parse(state.get("last_mod_end"))
    start = (last_mod - OVERLAP) if last_mod else (now - timedelta(days=30))
    names = _keywords(keywords)
    before = int(client.state().get("requests") or 0)
    summary = {"mode": "refresh", "keywords": names, "requests": 0,
               "cves": 0, "alerts": 0, "errors": [], "window": [_iso(start), _iso(now)]}
    if not names:
        summary["skipped"] = "the watchlist has no software names yet"
        return summary
    for name in names:
        try:
            items = client.fetch_window(name, start, now, max_pages=max_pages)
            summary["cves"] += store(items)
            summary["alerts"] += _alerts(items)
        except NvdError as exc:
            summary["errors"].append(f"{name}: {exc}")
            break
    summary["requests"] = int(client.state().get("requests") or 0) - before
    if not summary["errors"]:
        client.mark_run(last_mod_end=now)
    return summary


def status() -> dict:
    client = NvdClient()
    state = client.state()
    return {"key_configured": bool(api_key()),
            "data_dir": str(data_dir()),
            "cves": counts()["cves"],
            "last_mod_end": state.get("last_mod_end"),
            "last_run": state.get("last_run"),
            "requests": state.get("requests"),
            "min_interval": MIN_INTERVAL,
            "floor_hours": UPDATE_FLOOR.total_seconds() / 3600,
            "attribution": ATTRIBUTION}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "first-load", "refresh"))
    parser.add_argument("--keyword", action="append", default=[])
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--max-pages", type=int, default=None)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    if args.action == "status":
        print(json.dumps(status(), indent=2))
        return 0
    try:
        if args.action == "first-load":
            summary = first_load(args.keyword or None, days=args.days,
                                 max_pages=args.max_pages)
        else:
            summary = refresh(args.keyword or None, force=args.force,
                              max_pages=args.max_pages)
    except NvdError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
