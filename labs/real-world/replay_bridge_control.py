"""Replay the input bridge over a stored DVWA inventory (control for a bridge change).

The live DVWA control has to run on a port the tool can address, and Udjat's
target parser currently drops an explicit port (documented in
REPORT-2026-10-29-round11.md): ensure_project("127.0.0.1:8081") stores
root_target = 127.0.0.1, so the saved session (host-locked to 127.0.0.1:8081) is
never applied and the crawl sees only the login redirect.

This replay measures the part that changed instead of pretending to measure the
whole scanner: it copies the frozen round-9 DVWA-low project, points every
stored URL/form action at the live lab, deletes the bridge's own suggestion
rows, re-runs scan._bridge_form_inputs over the SAME endpoint inventory, and
diffs the regenerated (playbook, path, param) set against the deleted baseline.
Quote probes go to the live DVWA at low, so both gates are exercised for real;
only the crawl is replayed.

    python labs/real-world/replay_bridge_control.py \
        --source projects/t815-ctl-low4 --origin 127.0.0.1:8081 \
        --work projects/ctl-r11-replay --apply
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine  # noqa: E402
from app import scan  # noqa: E402
from app.models import Project  # noqa: E402

OLD_HOST = "192.168.1.15"


def _rows(db_path: Path, sql: str, args: tuple = ()) -> list[dict]:
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute(sql, args)]
    finally:
        con.close()


def _bridge_rows(db_path: Path) -> list[dict]:
    return _rows(
        db_path,
        "select m.id, m.playbook_id, f.value as finding, m.result "
        "from playbook_matches m join findings f on f.id = m.finding_id "
        "where m.result like '%form/param bridge%' "
        "   or m.result like '%quote signal%' "
        "   or m.result like '%type-based%' "
        "order by m.id")


def _key(row: dict) -> tuple:
    """(playbook, path, param), host-independent so the replay can move the lab."""
    finding = str(row.get("finding") or "")
    param = finding.rsplit("?", 1)[-1].strip() if "?" in finding else ""
    left = finding.split("?", 1)[0].split("::")[-1].strip()
    path = "/" + left.split("/", 1)[1] if "/" in left else left
    return (row.get("playbook_id"), path.rstrip("/"), param)


def _relocate(db_path: Path, origin: str) -> None:
    """Point every stored endpoint at the live lab.

    The inventory builds origins from hosts.hostname + services.scheme + port,
    but forms keep an absolute action and captures keep an absolute URL, so all
    three have to move or the quote probes measure a dead host.
    """
    host, _, port = origin.partition(":")
    port = port or ("443" if origin.startswith("https") else "80")
    scheme = "https" if origin.startswith("https") else "http"
    base = f"{scheme}://{host}:{port}"
    con = sqlite3.connect(db_path)
    target = con.execute("select id from hosts where hostname=?", (host,)).fetchone()
    if target is None:
        raise SystemExit(f"no {host} host row in the copy")
    loopback_id = target[0]
    old = con.execute("select id from hosts where hostname=?", (OLD_HOST,)).fetchone()
    if old is not None and old[0] != loopback_id:
        for table in ("endpoints", "findings"):
            try:
                con.execute(f"update {table} set host_id=? where host_id=?",
                            (loopback_id, old[0]))
            except sqlite3.OperationalError as exc:
                print(f"  [skip] {table}.host_id: {exc}")
        con.execute("update services set host_id=? where host_id=?",
                    (loopback_id, old[0]))
        con.execute("delete from hosts where id=?", (old[0],))
    con.execute("update services set port=?, scheme=?", (int(port), scheme))
    con.execute("update endpoints set service_id="
                "(select id from services order by id limit 1) where service_id is null")
    replacements = ((f"http://{OLD_HOST}:80", base),
                    (f"https://{OLD_HOST}:443", base),
                    (f"http://{OLD_HOST}", base),
                    (f"https://{OLD_HOST}", base),
                    (OLD_HOST, f"{host}:{port}"))
    for table, column in (("endpoint_forms", "action"),
                          ("endpoint_captures", "url"),
                          ("findings", "raw_json")):
        try:
            for before, after in replacements:
                con.execute(f"update {table} set {column} = replace({column}, ?, ?)",
                            (before, after))
        except sqlite3.OperationalError as exc:
            print(f"  [skip] {table}.{column}: {exc}")
    con.commit()
    con.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default="projects/t815-ctl-low4")
    ap.add_argument("--origin", default="127.0.0.1:8081")
    ap.add_argument("--work", default="projects/ctl-r11-replay")
    ap.add_argument("--apply", action="store_true",
                    help="actually replay; without it only report the baseline")
    a = ap.parse_args()

    source = ROOT / a.source
    work = ROOT / a.work
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(source, work)
    db_path = work / "project.db"
    _relocate(db_path, a.origin)

    baseline = _bridge_rows(db_path)
    print(f"baseline bridge suggestions: {len(baseline)}")
    for row in baseline:
        print("  -", row["playbook_id"], "|", _key(row)[1], "|", _key(row)[2])

    if not a.apply:
        return 0

    project = Project(name=work.name, root_target=a.origin,
                      project_dir=work, db_path=db_path,
                      scope_path=work / ".scope")
    (work / ".scope").write_text(f"{a.origin}\n{a.origin.split(':')[0]}\n",
                                 encoding="utf-8")

    con = sqlite3.connect(db_path)
    con.execute(
        "delete from playbook_matches where result like '%form/param bridge%' "
        "or result like '%quote signal%' or result like '%type-based%'")
    con.commit()
    con.close()

    made = scan._bridge_form_inputs(project, 1, playbook_engine)
    after = _bridge_rows(db_path)
    print(f"replayed suggestions: {made} new / {len(after)} bridge rows")

    before_keys = {_key(r) for r in baseline}
    after_keys = {_key(r) for r in after}
    added = sorted(after_keys - before_keys)
    lost = sorted(before_keys - after_keys)
    print(f"same: {len(before_keys & after_keys)}  added: {len(added)}  lost: {len(lost)}")
    for row in added:
        print("  + ", row)
    for row in lost:
        print("  - ", row)
    report = {"source": a.source, "origin": a.origin,
              "baseline": len(baseline), "replayed": len(after),
              "same": len(before_keys & after_keys),
              "added": added, "lost": lost, "rows": after}
    (ROOT / "labs/real-world/ctl-r11-replay.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
