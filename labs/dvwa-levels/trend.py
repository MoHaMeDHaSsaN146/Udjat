"""Per-module trend between two scan tags (e.g. dvwa7 -> dvwa8).

Reuses the EXPECT / MODULE_PATH tables and the same source `analyze.py` reads:
the PERSISTED `playbook_matches`, so the form/param bridge is included and the
numbers match the published matrix exactly.

A module with no endpoints at either tag is ABSENT, not a miss -- DVWA ships
different module sets per version and counting a missing module would overstate
the failure rate.

  python trend.py --before dvwa7 --after dvwa8
  python trend.py --before dvwa7 --after dvwa8 --md trend.md
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import db  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from analyze import EXPECT, MODULE_PATH  # noqa: E402

LEVELS = ("low", "medium", "high", "impossible")
MODULES = list(EXPECT)


def module_state(project: str, module: str) -> str:
    """'hit', 'miss', 'absent', 'unscored', or 'norun'."""
    # No expected playbook exists for this class (see analyze.UNSCORED): the
    # module is not scored at either tag, so it can neither improve nor
    # regress, and it stays out of the denominator.
    if not EXPECT[module]:
        return "unscored"
    db_path = PROJECTS_DIR / project / "project.db"
    if not db_path.exists():
        return "norun"
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        return "norun"
    scan = scans[0]
    if scan.get("finished_at") is None:
        return "norun"
    conn = db.get_conn(db_path)
    try:
        prefix = MODULE_PATH[module]
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM endpoints e JOIN hosts h ON h.id=e.host_id "
            "WHERE e.path LIKE ?", (prefix + "%",)).fetchone()
        if not row or not row["n"]:
            return "absent"
        hits = conn.execute(
            "SELECT DISTINCT m.playbook_id FROM playbook_matches m "
            "JOIN findings f ON f.id=m.finding_id "
            "LEFT JOIN endpoints e ON e.id=f.endpoint_id "
            "WHERE e.path LIKE ?", (prefix + "%",)).fetchall()
        got = {r["playbook_id"] for r in hits}
        return "hit" if got & set(EXPECT[module]) else "miss"
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--md", default=None)
    a = ap.parse_args()

    table = {}
    for lvl in LEVELS:
        for m in MODULES:
            b = module_state(f"{a.before}-{lvl}", m)
            n = module_state(f"{a.after}-{lvl}", m)
            if b == "hit" and n == "hit":
                t = "same"
            elif b == "miss" and n == "hit":
                t = "IMPROVED"
            elif b == "hit" and n == "miss":
                t = "REGRESSED"
            elif b in ("norun",) or n in ("norun",):
                t = "?"
            else:
                t = "same"
            table[(lvl, m)] = (b, n, t)

    out = []
    out.append(f"# Trend {a.before} -> {a.after}\n")
    head = "| module | " + " | ".join(f"{l} before | {l} after | trend"
                                      for l in LEVELS) + " |"
    sep = "|---|" + "---|" * (len(LEVELS) * 3)
    out.append(head)
    out.append(sep)
    for m in MODULES:
        cells = []
        for lvl in LEVELS:
            b, n, t = table[(lvl, m)]
            mark = {"hit": "OK", "miss": "—", "absent": "ABSENT",
                    "unscored": "n/a", "norun": "?"}[b] + " → " + {
                        "hit": "OK", "miss": "—", "absent": "ABSENT",
                        "unscored": "n/a", "norun": "?"}[n]
            cells.append(mark + " | " + t)
        out.append(f"| {m} | " + " | ".join(cells) + " |")

    out.append("")
    for lvl in LEVELS:
        b = sum(1 for m in MODULES if table[(lvl, m)][0] == "hit")
        n = sum(1 for m in MODULES if table[(lvl, m)][1] == "hit")
        den = sum(1 for m in MODULES if table[(lvl, m)][1] in ("hit", "miss"))
        out.append(f"- **{lvl}**: {b}/{den} → {n}/{den}"
                   f" ({100*b/den:.0f}% → {100*n/den:.0f}%)")

    text = "\n".join(out)
    print(text)
    if a.md:
        Path(a.md).write_text(text + "\n", encoding="utf-8")
        print(f"\nwritten to {a.md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
