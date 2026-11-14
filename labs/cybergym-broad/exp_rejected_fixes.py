"""Two fixes I wanted, measured, and did not ship.

A) Promote the weak formats to strong. `bash-history`, `dot-env`,
   `python-settings`, `php-config-file` all need corroboration today. A strong
   format floors a suggestion by itself, so promoting them would raise recall on
   the classes that matter most. Measured cost: nothing. Measured gain: nothing.
   A change that buys no detection is not worth weakening a guard for.

B) Teach the tokenizer that a bare `Server` header is structural evidence.
   This is the one that would fix `broad-server-banner-eol`, a real miss: the
   `Server` banner is the whole class, and `_HEADER_RE` only recognises
   hyphenated header names, so no draft can ever claim `hdr:server`. The fix
   looks like one line. The measurement below is why it is not one line: every
   draft that says "server" in its trigger would gain a token that EVERY
   response carries, so it becomes a free match for anything.

    python labs/cybergym-broad/exp_rejected_fixes.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

PROMOTE = ["bash-history", "dot-env", "python-settings", "php-config-file"]
LABS = ["known-class-recall", "lookalike-lab", "dvwa-lab",
        "exposure-library-lab", "cybergym-batch", "cybergym-broad"]


def _suggestions(db_path: Path) -> set[tuple[str, str]]:
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        return set()
    findings = db.get_scan_findings(db_path, scans[0]["id"])
    return {(s.playbook_id, str(s.finding_value or ""))
            for s in pe.match_all(pe.load_playbooks(), findings)}


def experiment_a() -> dict:
    before = {n: _suggestions(PROJECTS_DIR / n / "project.db") for n in LABS}
    saved = pe.STRONG_BODY_FORMATS
    pe.STRONG_BODY_FORMATS = frozenset(saved | set(PROMOTE))
    try:
        after = {n: _suggestions(PROJECTS_DIR / n / "project.db") for n in LABS}
    finally:
        pe.STRONG_BODY_FORMATS = saved
    print("A) promote weak formats to strong")
    total = 0
    for name in LABS:
        new = after[name] - before[name]
        total += len(new)
        print(f"   {name:24} {len(before[name]):3} -> {len(after[name]):3}"
              f"  ({len(new)} new)")
    print(f"   TOTAL new suggestions: {total}\n")
    return {"new_total": total}


def experiment_b() -> dict:
    """Patch the tokenizer so a bare `server` word yields hdr:server."""
    original = pe.structural_tokens

    def patched(text):
        out = dict(original(text))
        if text and re.search(r"\bserver\b", text, re.I):
            out.setdefault("hdr:server", "hdr")
        return out

    print("B) teach the tokenizer the bare Server header")
    before = {n: _suggestions(PROJECTS_DIR / n / "project.db") for n in LABS}
    pe.structural_tokens = patched
    try:
        after = {n: _suggestions(PROJECTS_DIR / n / "project.db") for n in LABS}
    finally:
        pe.structural_tokens = original
    total = 0
    details = {}
    for name in LABS:
        new = after[name] - before[name]
        total += len(new)
        details[name] = sorted(new)
        print(f"   {name:24} {len(before[name]):3} -> {len(after[name]):3}"
              f"  ({len(new)} new)")
        for pid, route in sorted(new)[:6]:
            print(f"      + {pid:50} {route[:40]}")
    print(f"   TOTAL new suggestions: {total}")
    print("   (each one is a suggestion on a route that was not the class the "
          "draft describes — a Server header is on every response)\n")
    return {"new_total": total, "details": details}


def main() -> int:
    a = experiment_a()
    b = experiment_b()
    Path(__file__).with_name("exp_rejected_fixes.json").write_text(
        json.dumps({"promote_weak": a, "bare_server_header": b}, indent=2),
        encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
