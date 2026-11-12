"""Authorized stored-XSS phase for the bWAPP lab (2026-11-12).

Preconditions enforced before any write:

* a fresh copy of the project database;
* a fresh ``mysqldump`` of the lab's ``bWAPP`` database (the blog/secret store);
* the current ``users.secret`` value for the lab account is read in memory so
  the Change-Secret write can be put back exactly.

The phase then stages four ``stored-markup-probe`` / ``stored-header-markup``
suggestions and runs them through ``auto_checks``.  The two blog writes are
append-only by design and stay (recorded as an accepted side effect); the
Change-Secret write is restored and verified.  No executable content is sent.

Usage (on Kali, inside the repo):
    python3 labs/bwapp/tools/run_stored_xss.py
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import checks, db  # noqa: E402
from labs.bwapp.tools import _build_common as common  # noqa: E402

OUT = ROOT / "labs" / "bwapp" / "stored-xss-results-2026-11-12.json"
BACKUPS = Path.home() / "udjat-backups"
MYSQL = Path.home() / "bwapp-mysql"
SOCKET = MYSQL / "mysql.sock"

TARGETS = [
    {"bug_id": 57, "route": "/xss_stored_1.php", "playbook": "stored-markup-probe",
     "inputs": {"param": "entry",
                "fields": json.dumps({"blog": "submit", "entry_add": "on",
                                      "entry_all": "on"})}},
    {"bug_id": 4, "route": "/htmli_stored.php", "playbook": "stored-markup-probe",
     "inputs": {"param": "entry",
                "fields": json.dumps({"blog": "submit", "entry_add": "on",
                                      "entry_all": "on"})}},
    {"bug_id": 58, "route": "/xss_stored_3.php", "playbook": "stored-markup-probe",
     "inputs": {"param": "secret", "fields": json.dumps({"action": "change"}),
                "read_url": common.BASE + "/secret.php"}},
    {"bug_id": 61, "route": "/xss_stored_4.php", "playbook": "stored-header-markup",
     "inputs": {"header": "User-Agent"}},
]

BLOCKED = [
    {"bug_id": 59, "route": "/xss_stored_2.php",
     "reason": "the route stores movie_genre in a cookie, but no page in this "
               "bWAPP build renders that cookie; there is no consuming sink"},
    {"bug_id": 60, "route": "/xss_sqlitemanager.php",
     "reason": "SQLiteManager is not present in this tree (bee-box only)"},
]


def _mysql(sql: str) -> str:
    proc = subprocess.run(
        ["mysql", f"--socket={SOCKET}", "-u", "root", "-N", "-B", "bWAPP"],
        input=sql, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip()[:400])
    return proc.stdout.strip()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _backup(project) -> dict:
    BACKUPS.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out: dict = {"at": stamp}
    project_copy = BACKUPS / f"project-bwapp-r4-{stamp}.db"
    shutil.copy2(project.db_path, project_copy)
    out["project_db"] = {"path": str(project_copy), "bytes": project_copy.stat().st_size,
                         "sha256": _sha256(project_copy)}
    dump = BACKUPS / f"bwapp-mysql-{stamp}.sql.gz"
    with dump.open("wb") as handle:
        proc = subprocess.run(
            ["mysqldump", f"--socket={SOCKET}", "-u", "root", "--databases", "bWAPP"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.decode(errors="replace")[:400])
        import gzip
        handle.write(gzip.compress(proc.stdout))
    out["mysql_dump"] = {"path": str(dump), "bytes": dump.stat().st_size,
                         "sha256": _sha256(dump)}
    return out


def main() -> int:
    project = common.project()
    scan = common.scan_id(project)
    backup = _backup(project)
    print(json.dumps({"backup": backup}, ensure_ascii=False))

    original_secret = _mysql("SELECT secret FROM users WHERE login='bee' LIMIT 1;")
    rows: list[dict] = []
    previous = None
    from app import auto_checks
    previous = auto_checks.configured(project)
    try:
        auto_checks.save(project, sorted({t["playbook"] for t in TARGETS}))
        for target in TARGETS:
            playbook = target["playbook"]
            inputs = {"url": common.BASE + target["route"],
                      "confirm": "on",
                      "cookie": common.cookie_for(project, target["route"])}
            inputs.update({str(k): str(v) for k, v in target["inputs"].items()})
            match_id, status = common.stage(
                project, scan, target["route"], playbook,
                f"stored XSS bug {target['bug_id']} (authorized write)")
            if status != "suggested":
                rows.append({"bug_id": target["bug_id"], "route": target["route"],
                             "playbook": playbook, "match_id": match_id,
                             "verdict": "skipped",
                             "summary": f"match is already {status}"})
                continue
            result = common.execute(project, scan, match_id, inputs)
            rows.append({"bug_id": target["bug_id"], "route": target["route"],
                         "playbook": playbook, "match_id": match_id,
                         "verdict": result.get("verdict"),
                         "summary": str(result.get("summary") or "")[:600]})
            print(json.dumps(rows[-1], ensure_ascii=False))
    finally:
        auto_checks.save(project, previous)
        if original_secret:
            escaped = original_secret.replace("'", "''")
            _mysql(f"UPDATE users SET secret='{escaped}' WHERE login='bee';")
            restored = _mysql("SELECT secret FROM users WHERE login='bee' LIMIT 1;")
            print(json.dumps({"secret_restored": restored == original_secret}))

    payload = {"generated_at": db.now_iso(), "scan": scan, "target": common.BASE,
               "backup": backup, "rows": rows, "blocked": BLOCKED,
               "counts": common.summary(rows),
               "accepted_side_effect": "two append-only blog rows (inert <b> markers) "
                                       "remain in the lab database; the whole DB was "
                                       "dumped immediately before the writes"}
    common.write_json(OUT, payload)
    print(json.dumps(payload["counts"], ensure_ascii=False))
    print(f"written: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
