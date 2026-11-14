"""G-13 replay: does `id` survive a second input on attempt 4?

Works on a COPY of `projects/vw-aspnet-kali-r1` so the original scan evidence
is unchanged. It clears only the input-bridge suggestions (the tech matches
stay), then runs `_bridge_form_inputs()` at the same 1 req/s pace used for the
round. Every request the bridge makes is a read-only GET; no POST is sent.

The two target shapes are the ones measured by hand on 2026-10-30:

  /ReadNews.aspx?id=0&NewsAd=ads/def.html   (two query inputs)
  /Comments.aspx?id=0                       (one query input + a POST form)

Before G-13, `n_inputs > 1` rejected `id` on both pages even though the name
is the record selector. The replay asserts that the parser now returns `id`
and that the bridge records a sqlmap suggestion for each route.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

os.environ.setdefault("UDJAT_DISABLE_RECONCILE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine, runtime, scan  # noqa: E402
from app.budget import Budget  # noqa: E402

SRC = ROOT / "projects" / "vw-aspnet-kali-r1"
DST = ROOT / "projects" / "vw-aspnet-kali-r1-g13-replay"
OUT = ROOT / "labs" / "real-world" / "vw" / "g13-replay-result.json"
TARGET = "testaspnet.vulnweb.com"
SCAN_ID = 1
WANTED_PATHS = {"/ReadNews.aspx", "/Comments.aspx"}

if DST.exists():
    shutil.rmtree(DST)
shutil.copytree(SRC, DST)

# Remove only the input-bridge output; the scan's tech/live-host suggestions
# are not part of this question and stay untouched.
con = sqlite3.connect(DST / "project.db")
con.execute(
    "delete from playbook_matches where finding_id in "
    "(select id from findings where kind='discovered_param')")
con.execute("delete from findings where kind='discovered_param'")
con.commit()
con.close()

project = scan.Project(
    name=DST.name,
    root_target=TARGET,
    project_dir=DST,
    db_path=DST / "project.db",
    scope_path=DST / ".scope",
)

# Same conservative pace as the live round.
Budget().configure(TARGET, rate=1, burst=1, inflight=1)

rows = db.list_endpoint_inventory(project.db_path, SCAN_ID)
wanted = [r for r in rows if r.get("path") in WANTED_PATHS]
before = []
for row in wanted:
    candidates = scan._input_candidates(row)
    before.append({
        "endpoint_id": row.get("id"),
        "path": row.get("path"),
        "query": row.get("query"),
        "params": [p.get("name") for p in row.get("params") or ()],
        "candidates": [
            {"name": c["name"], "type": c["type"],
             "playbooks": scan._input_playbooks(c["name"], c["type"])}
            for c in candidates
        ],
    })

with runtime.run_context(project, SCAN_ID):
    added = scan._bridge_form_inputs(project, SCAN_ID, playbook_engine)

con = db.get_conn(project.db_path)
try:
    matches = [dict(r) for r in con.execute(
        "select m.playbook_id, m.status, m.result, f.value, f.id as finding_id "
        "from playbook_matches m join findings f on f.id=m.finding_id "
        "where f.kind='discovered_param' order by m.id")]
finally:
    con.close()

id_matches = [m for m in matches
              if " ? id" in (m.get("value") or "")
              and m.get("playbook_id") == "sqlmap-injection-probe"]
result = {
    "target": TARGET,
    "source_project": str(SRC.relative_to(ROOT)),
    "replay_project": str(DST.relative_to(ROOT)),
    "pacing": "1 req/s, burst=1, inflight=1",
    "added": added,
    "parser_before_bridge": before,
    "id_sqlmap_matches": id_matches,
    "matches_by_playbook": {
        pid: sum(1 for m in matches if m.get("playbook_id") == pid)
        for pid in sorted({m.get("playbook_id") for m in matches})
    },
}
OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
               encoding="utf-8")

print(json.dumps({
    "added": added,
    "parser": [
        {"path": b["path"], "query": b["query"],
         "candidates": [c["name"] for c in b["candidates"]]}
        for b in before
    ],
    "id_sqlmap_matches": id_matches,
    "matches_by_playbook": result["matches_by_playbook"],
}, indent=2, ensure_ascii=False))
print("wrote", OUT)
