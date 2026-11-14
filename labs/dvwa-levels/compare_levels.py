"""Cross-level detection matrix: one row per DVWA module, one column per level.

Reads each level's project DB directly (same source `analyze.py` uses: the
PERSISTED `playbook_matches`, so the form/param bridge is included).

A module that has ZERO endpoints at every level is reported as ABSENT, not as
a miss — DVWA ships different module sets per version, and counting a module
that does not exist would overstate the failure rate.

  python compare_levels.py --levels low medium high impossible
  python compare_levels.py --levels low medium high impossible --md out.md
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze import EXPECT, MODULE_PATH  # noqa: E402


def collect(project: str) -> dict:
    db_path = PROJECTS_DIR / project / "project.db"
    if not db_path.exists():
        return {"error": f"missing {db_path}"}
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        return {"error": "no scan"}
    scan = scans[0]
    if scan.get("finished_at") is None:
        return {"error": f"scan {scan['id']} still running"}
    conn = db.get_conn(db_path)
    try:
        caps = dict((r["status"], r["n"]) for r in conn.execute(
            "select status, count(*) n from endpoint_captures group by status"))
        n_forms = conn.execute("select count(*) from endpoint_forms").fetchone()[0]
        n_params = conn.execute("select count(*) from endpoint_params").fetchone()[0]
        rows = conn.execute(
            "select path from endpoints where path like '/vulnerabilities/%'").fetchall()
        matches = conn.execute(
            "select m.playbook_id as pb, f.value as value, e.path as epath "
            "from playbook_matches m join findings f on f.id = m.finding_id "
            "left join endpoints e on e.id = f.endpoint_id").fetchall()
        params = conn.execute(
            "select ep.name as name, e.path as path from endpoint_params ep "
            "join endpoints e on e.id = ep.endpoint_id").fetchall()
    finally:
        conn.close()

    mods = {}
    for module, prefix in MODULE_PATH.items():
        eps = [r for r in rows if str(r["path"]).startswith(prefix)]
        pbs = []
        for m in matches:
            if (str(m["epath"] or "").startswith(prefix)
                    or (m["value"] or "").split("?")[0].startswith(prefix)):
                if m["pb"] not in pbs:
                    pbs.append(m["pb"])
        rank = (next((i + 1 for i, p in enumerate(pbs) if p in EXPECT[module]),
                      None) if EXPECT[module] else None)
        mods[module] = {
            "endpoints": len(eps),
            "params": sorted({r["name"] for r in params
                              if str(r["path"]).startswith(prefix)}),
            "playbooks": pbs,
            "rank": rank,
            "scored": bool(EXPECT[module]),
            "hit": rank is not None,
        }
    return {"scan": scan["id"], "captures": caps, "forms": n_forms,
            "params": n_params, "modules": mods}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--levels", nargs="+",
                    default=["low", "medium", "high", "impossible"])
    ap.add_argument("--prefix", default="dvwaL2-")
    ap.add_argument("--md", default="")
    a = ap.parse_args()

    data = {}
    for lv in a.levels:
        data[lv] = collect(f"{a.prefix}{lv}")

    lines: list[str] = []
    def emit(s: str = "") -> None:
        print(s)
        lines.append(s)

    emit("## Run health")
    for lv in a.levels:
        d = data[lv]
        if "error" in d:
            emit(f"  {lv:11s} ERROR {d['error']}")
            continue
        emit(f"  {lv:11s} scan={d['scan']} captures={d['captures']} "
             f"forms={d['forms']} params={d['params']}")

    emit()
    emit("## Module x level (OKn = expected playbook at rank n, -- = fired wrong, none = silent)")
    head = f"  {'module':14s} " + " ".join(f"{lv:12s}" for lv in a.levels) + "  verdict"
    emit(head)
    emit("  " + "-" * (len(head) - 2))

    tally = {lv: {"hit": 0, "miss": 0, "absent": 0} for lv in a.levels}
    for module in MODULE_PATH:
        cells = []
        present_any = False
        for lv in a.levels:
            d = data[lv]
            if "error" in d:
                cells.append("err".ljust(12))
                continue
            m = d["modules"][module]
            if m["endpoints"] == 0:
                cells.append("ABSENT".ljust(12))
                continue
            present_any = True
            if not m["scored"]:
                # No playbook in the library answers this class: reported, but
                # excluded from the denominator (see analyze.UNSCORED).
                cells.append("n/a".ljust(12))
            elif m["hit"]:
                cells.append(f"OK{m['rank']}".ljust(12))
                tally[lv]["hit"] += 1
            elif m["playbooks"]:
                cells.append("--".ljust(12))
                tally[lv]["miss"] += 1
            else:
                cells.append("none".ljust(12))
                tally[lv]["miss"] += 1
        if not present_any:
            verdict = "module absent in this DVWA build"
            for lv in a.levels:
                if "error" not in data[lv]:
                    tally[lv]["absent"] += 1
        else:
            verdict = ""
        emit(f"  {module:14s} " + " ".join(cells) + "  " + verdict)

    emit()
    emit("## Totals (absent and unscored modules excluded from the denominator)")
    for lv in a.levels:
        t = tally[lv]
        denom = t["hit"] + t["miss"]
        pct = f"{100.0 * t['hit'] / denom:.0f}%" if denom else "n/a"
        emit(f"  {lv:11s} hit={t['hit']:2d}/{denom:2d} ({pct})  absent={t['absent']}")

    if a.md:
        Path(a.md).write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"\nwrote {a.md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
