"""Emit labs/PracticeB/bug-status.md: one PracticeB vulnerability per row.

The ground truth is the target's own `bugs.txt` (label,script per line). The
status of each row comes only from rows this project recorded: a confirmed
verdict, an executed check that did not confirm, a suggestion that was never
executed, or nothing at all. No row is upgraded because its name sounds like a
vulnerability, and `not_reached` is the honest answer for a script the scan
never saw.

Run on Kali (the only execution host):
    python3 .bench/gen_PracticeB_bug_status.py
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/mnt/hgfs/Udjat")

from app.scheduler import resolve_project  # noqa: E402

PROJECT = "PracticeB-r4"
BASE = Path("/mnt/hgfs/Udjat/labs/PracticeB")
BUGS = BASE / "bugs.txt"
COVER = BASE / "coverage.json"
OUT = BASE / "bug-status.md"

_VERDICT_RE = re.compile(r"verdict=([A-Za-z_]+)")
_CONFIRMED = {"confirmed", "vulnerable", "true_positive"}

LABEL = {
    "finding": "فايند مؤكّد",
    "probe_negative": "فحص نفي نظيف (not_found)",
    "probe_inconclusive": "فحص مالوش حكم (سقف/غير حاسم)",
    "suggestion": "اقتراح (مش اتنفّذ)",
    "route_only": "المسار اتكشف بس مفيش اقتراح",
    "not_reached": "أصلًا مجاش",
}

#: A probe that ran counts as a negative only when the tool said no. Every
#: other non-confirmed verdict (a cap, a heuristic-only pass, an error) is
#: inconclusive and must never be read as "tested and clean".
_NEGATIVE = {"not_found"}


def _route(path: str, raw_json: str, result: str = "") -> str:
    """The route a finding belongs to; the payload path wins over the join.

    `endpoint_inventory` can point two routes at one endpoint row (measured
    2026-11-10: a finding for /xss_href-2.php carried /xss_href-1.php's id),
    so the endpoint join alone credits the wrong page and leaves the real one
    reading `suggestion` while coverage already counts its verdict.
    """
    try:
        payload = json.loads(raw_json or "{}")
    except (TypeError, ValueError):
        payload = {}
    route = str(payload.get("path") or path or "").split("?")[0]
    owner = re.search(r"the verdict belongs to (\S+)", result or "")
    return owner.group(1) if owner else route


def _param(raw_json: str, value: str) -> str:
    """The input a verdict belongs to; "" when the run names none."""
    try:
        payload = json.loads(raw_json or "{}")
    except (TypeError, ValueError):
        payload = {}
    name = str(payload.get("param") or "").strip()
    if name:
        return name
    value = str(value or "")
    if " ? " in value:
        return value.split(" ? ", 1)[1].strip()
    return ""


_POSITIVE = ("is injectable", "appears to be an injectable", "injection point", "[poc][v]")


def _confirmed_stands(entry: dict, project_dir) -> bool:
    """A stored `confirmed` may outlive a later cap only if its own log agrees.

    The three 2026-11-09 /login.php rows claim `confirmed` while their sqlmap
    log says "might not be injectable" — the old single-stage check confirmed
    on a heuristic. Their own evidence decides, not the label.
    """
    pointer = re.search(r"tool_logs/([\w.\-]+)", entry.get("result") or "")
    if not pointer:
        return True
    path = Path(project_dir) / "tool_logs" / pointer.group(1)
    if not path.exists():
        return False
    text = path.read_text(errors="replace").lower()
    return any(marker in text for marker in _POSITIVE)


def _fold_newest(rows, project_dir=None) -> list[dict]:
    """Standing row per (route, param, playbook).

    Two rules, both measured on 2026-11-10:
    - a run on a different input cannot refute this one (a 300s cap on the
      empty `login` field said nothing about `title`);
    - a timeout or heuristic-only pass cannot either. Only an explicit
      negative re-run does. Match 373 confirmed `title`; match 543 reran the
      same input and hit the 300s cap — the cap is absence of evidence, not
      evidence of absence, and must not delete the confirmation.
    """
    grouped: dict[tuple[str, str, str], list[dict]] = {}
    for row in rows:
        grouped.setdefault((row["path"], row["param"], row["playbook"]), []).append(row)
    kept: list[dict] = []
    for entries in grouped.values():
        entries = sorted(entries, key=lambda entry: entry["id"])
        newest = entries[-1]
        if newest["verdict"] in _CONFIRMED:
            kept.append(newest)
            continue
        confirmed = [entry for entry in entries
                     if entry["status"] == "executed" and entry["verdict"] in _CONFIRMED]
        kept_entry = newest
        if confirmed and newest["verdict"] != "not_found":
            kept_entry = confirmed[-1]
            for entry in reversed(confirmed):
                if project_dir is None or _confirmed_stands(entry, project_dir):
                    kept_entry = entry
                    break
            else:
                kept_entry = newest
        kept.append(kept_entry)
    return kept


def _probe_status(executed: list[dict]) -> str:
    """`probe_negative` only for a clean not_found; a cap is inconclusive."""
    verdicts = {str(item.get("verdict") or "") for item in executed}
    if verdicts and verdicts <= _NEGATIVE:
        return "probe_negative"
    return "probe_inconclusive"


def parse_bugs(text: str) -> list[tuple[str, str, str]]:
    """[(category, label, script)] from the target's own bugs.txt."""
    bugs: list[tuple[str, str, str]] = []
    category = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or "," not in line:
            continue
        label, script = line.rsplit(",", 1)
        label, script = label.strip(), script.strip()
        if label.startswith("/") and label.endswith("/"):
            category = label.strip("/ ").strip()
            continue
        # Three rows carry an inline default inside the script field
        # (`xss_eval.php?date=Date()`, `directory_traversal_1.php?page=message.txt`,
        # `directory_traversal_2.php?directory=documents`). Testing
        # `endswith('.php')` on the whole field rejected exactly those three, so
        # the table showed 130 of the menu's 133 rows. 127 is neither number: it
        # is the count of distinct pages (133 rows, six scripts listed twice),
        # and it used to be typed by hand into coverage.json.
        script = script.split("?", 1)[0].strip()
        if not script.endswith(".php") or script == "portal.php":
            continue
        bugs.append((category, label, script))
    return bugs


def main() -> int:
    project = resolve_project(PROJECT)
    covered = {row["route"].split("?")[0]: row
               for row in json.loads(COVER.read_text(encoding="utf-8"))["routes"]}

    conn = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    kinds: dict[str, Counter] = {}
    for row in conn.execute(
            "SELECT e.path AS path, f.raw_json AS raw_json, f.kind AS kind "
            "FROM findings f LEFT JOIN endpoints e ON e.id = f.endpoint_id"):
        route = _route(row["path"], row["raw_json"])
        if route:
            kinds.setdefault(route, Counter())[row["kind"]] += 1
    matches: dict[str, list[dict]] = {}
    collected: list[dict] = []
    suggested: list[dict] = []
    for row in conn.execute(
            "SELECT e.path AS path, pm.id AS match_id, pm.status AS status, "
            "pm.result AS result, pm.playbook_id AS playbook, "
            "f.raw_json AS raw_json, f.value AS value "
            "FROM playbook_matches pm "
            "JOIN findings f ON f.id = pm.finding_id "
            "LEFT JOIN endpoints e ON e.id = f.endpoint_id"):
        match = _VERDICT_RE.search(row["result"] or "")
        path = _route(row["path"], row["raw_json"], row["result"])
        item = {
            "path": path, "id": row["match_id"], "status": row["status"],
            "playbook": row["playbook"],
            "param": _param(row["raw_json"], row["value"]),
            "result": row["result"] or "",
            "verdict": match.group(1) if match else ""}
        if not path:
            continue
        if row["status"] in ("executed", "approved"):
            collected.append(item)
        elif row["status"] == "suggested":
            suggested.append(item)
    # The newest executed/approved row per (route, input, playbook) is the
    # verdict that stands; an older 'confirmed' cannot survive the re-run that
    # refuted that same input, and a run on another input cannot refute it.
    for item in _fold_newest(collected, project.project_dir):
        matches.setdefault(item["path"], []).append(item)
    # A re-match creates a NEWER suggestion for the same key without running
    # anything (measured 2026-11-10: scan 9 re-suggested sqlmap on /sqli_1.php
    # and would have hidden match 373's confirmation). Suggestions therefore
    # fold separately and never displace a verdict.
    for item in _fold_newest(suggested):
        matches.setdefault(item["path"], []).append(item)
    conn.close()

    confirmed_all: list[tuple[str, str, str]] = []
    for path, found in matches.items():
        for item in found:
            if item["status"] == "executed" and item["verdict"] in _CONFIRMED:
                confirmed_all.append((path, item["playbook"], item["verdict"]))

    rows = []
    for category, label, script in parse_bugs(BUGS.read_text(encoding="utf-8")):
        route = "/" + script
        found = matches.get(route, [])
        confirmed = [m for m in found
                     if m["status"] == "executed" and m["verdict"] in _CONFIRMED]
        executed = [m for m in found if m["status"] == "executed"]
        suggested = [m for m in found if m["status"] == "suggested"]
        if confirmed:
            status = "finding"
            evidence = ", ".join(f"{m['playbook']}={m['verdict']}" for m in confirmed)
        elif executed:
            status = _probe_status(executed)
            counts = Counter(m["verdict"] or "no_verdict" for m in executed)
            evidence = ", ".join(f"{k}×{v}" for k, v in counts.most_common())
        elif suggested:
            status = "suggestion"
            evidence = ", ".join(sorted({m["playbook"] for m in suggested}))
        elif route in covered:
            status = "route_only"
            params = covered[route].get("params") or []
            evidence = ("params: " + ", ".join(params)) if params else "no input"
        else:
            status = "not_reached"
            evidence = "-"
        rows.append({"category": category, "label": label, "script": script,
                     "route": route, "status": status, "evidence": evidence,
                     "params": len((covered.get(route) or {}).get("params") or ()),
                     "kinds": dict(kinds.get(route, {}))})

    total = len(rows)
    counts = Counter(row["status"] for row in rows)
    by_category: dict[str, Counter] = {}
    for row in rows:
        by_category.setdefault(row["category"], Counter())[row["status"]] += 1

    lines = [
        "# PracticeB 2.2 — حالة كل ثغرة في Udjat",
        "",
        f"المرجع: `bugs.txt` الخاص بالهدف نفسه ({total} ثغرة بعد استبعاد عناوين الأقسام و`portal.php`).",
        "الحالة مأخوذة من صفوف المشروع `" + PROJECT + "` فقط: حكم مؤكّد، أو فحص نُفِّذ ولم يؤكّد،",
        "أو اقتراح لم يُنفَّذ، أو لا شيء. لا صفّ يُرفَع لأن اسمه يوحي بثغرة.",
        "",
        "## الإجمالي",
        "",
        f"- **فايند مؤكّد: {counts['finding']}**",
        f"- فحص نفي نظيف (`not_found`): {counts['probe_negative']}",
        f"- فحص مالوش حكم (سقف/غير حاسم): {counts['probe_inconclusive']}",
        f"- اقتراح موجود ومش منفَّذ: {counts['suggestion']}",
        f"- المسار اتكشف بس مفيش اقتراح: {counts['route_only']}",
        f"- أصلًا مجاش: {counts['not_reached']}",
        f"- **الإجمالي: {total}** — فاضل بلا أي دليل: "
        f"{counts['not_reached'] + counts['route_only']}",
        "",
        "## لكل قسم",
        "",
        "| القسم | ثغرات | فايند | نفي نظيف | غير حاسم | اقتراح | مسار فقط | مجاش |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for category, counter in by_category.items():
        lines.append(
            f"| {category or '—'} | {sum(counter.values())} | {counter['finding']} | "
            f"{counter['probe_negative']} | {counter['probe_inconclusive']} | "
            f"{counter['suggestion']} | {counter['route_only']} | "
            f"{counter['not_reached']} |")

    known_routes = {row["route"] for row in rows}
    outside = sorted({(path, playbook, verdict) for path, playbook, verdict
                      in confirmed_all
                      if path.split("?")[0] not in known_routes})
    lines += ["", "## أحكام مؤكّدة خارج قائمة الثغرات", ""]
    if outside:
        lines.append("هذه ليست من صفحات `bugs.txt`، لذلك لا تظهر في الجدول أدناه — "
                     "لكنها أحكام مؤكّدة فعلًا:")
        lines.append("")
        lines += [f"- `{path}` — {playbook} → **{verdict}**" for path, playbook, verdict in outside]
    else:
        lines.append("لا يوجد.")

    lines += ["", "## الجدول الكامل", "",
              "| # | الثغرة | المسار | الحالة | الدليل |",
              "|---|---|---|---|---|"]
    current = None
    for index, row in enumerate(rows, 1):
        if row["category"] != current:
            current = row["category"]
            lines.append(f"| | **{current or '—'}** | | | |")
        lines.append(
            f"| {index} | {row['label']} | `{row['script']}` | "
            f"{LABEL[row['status']]} | {row['evidence']} |")
    lines += ["", "## ملاحظات صادقة", "",
              "- `فحص نفي نظيف` معناه أن الأداة قالت لا صراحة (`not_found`). أما",
              "  `فحص مالوش حكم` فهو سقف وقت أو تحذير heuristic أو خطأ — مش دليل على غياب",
              "  الثغرة، ومش بيتعدّ ضمن \"اتنفّذ وما أثبتش\".",
              "- `اقتراح` يعني أن المطابق رشّح الفحص ولم يُعتمد تنفيذه بعد.",
              "- بعض الثغرات تشترك في نفس السكربت، فالحالة مشتركة بينها بالسجل الحالي",
              "  وليست حكمًا مستقلًا لكل واحدة.",
              ""]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"total": total, **counts}, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
