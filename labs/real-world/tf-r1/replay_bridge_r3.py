"""Re-run the form/param bridge over attempt 3's stored inventory.

Works on a COPY of the project so the original scan's evidence is unchanged.
Each match is still only a suggestion; the bridge sends at most one read-only
quote probe per (origin, path, parameter) through the normal budget transport.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from app import db, playbook_engine, runtime, scan  # noqa: E402

SRC = ROOT / "projects" / "testfire-r3"
DST = ROOT / "projects" / "testfire-r3-replay"
if DST.exists():
    shutil.rmtree(DST)
shutil.copytree(SRC, DST)
# A clean matcher run: drop the previous suggestions and the discovered_param
# findings they were built from, then let the bridge rebuild both.
import sqlite3
con = sqlite3.connect(DST / "project.db")
con.execute("delete from playbook_matches")
con.execute("delete from findings where kind='discovered_param'")
con.commit(); con.close()
print("replay project:", DST.name, "(matches + discovered_param cleared)")

project = scan.Project(name=DST.name, root_target="demo.testfire.net",
                       project_dir=DST, db_path=DST / "project.db",
                       scope_path=DST / ".scope")
scan_id = 1
with runtime.run_context(project, scan_id,
                         scope_lines=["http://demo.testfire.net:8080"]):
    added = scan._bridge_form_inputs(project, scan_id, playbook_engine)
print("bridge added:", added)

con = db.get_conn(project.db_path)
rows = con.execute("""
  select m.playbook_id, f.value, count(*) c
  from playbook_matches m join findings f on f.id = m.finding_id
  where f.value like '%/search.jsp%' and f.value like '%query%'
  group by m.playbook_id, f.value order by m.playbook_id
""").fetchall()
print("search.jsp?query matches:")
for row in rows:
    print("  ", row["c"], row["playbook_id"], "|", row["value"])
totals = con.execute("select playbook_id, count(*) c from playbook_matches group by playbook_id order by c desc").fetchall()
print("all matches by playbook:", {r["playbook_id"]: r["c"] for r in totals})
