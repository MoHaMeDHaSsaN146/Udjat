"""Run the new check against the case that was confirmed by hand.

Read-only: the check issues GETs only. The session cookie comes from the jar
created during the approved login and is never printed or written into the
evidence — the check reports statuses, sizes and marker flags.
"""
from __future__ import annotations

import http.cookiejar
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import runtime
from app.checks_pilot_batch3.Opencode3_idor_anonymous_read import (
    check_idor_anonymous_read,
)
from app.models import Project

OUT = Path("labs/real-world/gj-r15")
jar = http.cookiejar.LWPCookieJar(str(OUT / "idor-session.jar"))
jar.load(ignore_discard=True, ignore_expires=True)
cookie = "; ".join(f"{c.name}={c.value}" for c in jar
                   if c.name.lower() == "session")
print("session cookie loaded:", bool(cookie), "| jar names:",
      [c.name for c in jar])

inputs = {
    "url": "https://ginandjuice.shop/order/details?orderId=0254809",
    "cookie": cookie,
    "runs": 2,
}

# checks._http needs a run context (budget + scope); a throwaway project with a
# scope file is the same path the engine uses, not a bypass of it.
work = OUT / "run-project"
work.mkdir(parents=True, exist_ok=True)
(work / ".scope").write_text("ginandjuice.shop\n", encoding="utf-8")
project = Project(name="gj-r15-idor", root_target="ginandjuice.shop",
                  project_dir=work, db_path=work / "project.db",
                  scope_path=work / ".scope")
with runtime.run_context(project):
    result = check_idor_anonymous_read({"hostname": "ginandjuice.shop"},
                                       inputs, project)

payload = {
    "verdict": result.verdict,
    "summary": result.summary,
    "evidence": result.evidence,
    "request_line": result.request_line,
    "response_excerpt": result.response_excerpt,
}
print(json.dumps(payload, indent=2, ensure_ascii=False))
(OUT / "check-idor-live.json").write_text(
    json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
