"""Detection-only sqlmap rerun with every technique (B E U S T Q).

The script never uses --dump, --os-*, --sql-shell, --file-read or any write
flag.  It sends the existing benign parameter value plus sqlmap's own
detection payloads, reuses the operator's existing lab cookie, and stores one
raw log per attempt.  Stage 1 is a 90-second all-technique pass; only a
``might be injectable``/cap result earns the 300-second level-3 pass.
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DB = Path("/home/kali/.local/share/udjat/projects/bwapp-manual-20261113b/project.db")
EVIDENCE = ROOT / "labs/bwapp/evidence/sqlmap-all-techniques-2026-11-14"
SUMMARY = ROOT / "labs/bwapp/sqlmap-all-techniques-2026-11-14.json"
IDS = [468, 472, 480, 484, 501, 508, 447, 451, 454, 458, 461,
       491, 500, 529, 417, 419, 421]
# insecure_crypt_storage_2 appends to passwords/accounts.txt when its insert
# button is submitted.  It is a state-changing file write, not a SQL query,
# so it is recorded without a request and left for the operator.
SKIP_STATEFUL = {447}
STAGE1 = 90
STAGE2 = 300
WORKERS = 2


def verdict(text: str) -> str:
    low = text.lower()
    if "might not be injectable" in low:
        return "inconclusive"
    if ("identified the following injection point" in low
            or ("injectable" in low and ("appears to be" in low or " is '" in low))
            or ("parameter:" in low and "type:" in low and "payload:" in low)):
        return "confirmed"
    if ("do not appear to be injectable" in low
            or "does not seem to be injectable" in low
            or "not injectable" in low):
        return "not_found"
    if "might be injectable" in low:
        return "might"
    return "inconclusive"


def request_for(con: sqlite3.Connection, mid: int) -> tuple[str, str, str, str, str]:
    row = con.execute(
        "select m.id, m.finding_id, f.value, f.raw_json "
        "from playbook_matches m join findings f on f.id=m.finding_id "
        "where m.id=?", (mid,)).fetchone()
    if row is None:
        raise ValueError(f"match {mid} not found")
    raw = json.loads(row[3] or "{}")
    param = str(raw.get("param") or "").strip()
    url = str(raw.get("url") or "").strip()
    if not url:
        url = "http://%s%s" % (raw.get("host"), raw.get("path"))
    method = str(raw.get("form_method") or raw.get("method") or "GET").upper()
    names = [str(x) for x in (raw.get("post_fields")
                              or raw.get("form_fields") or [])]
    if param and param not in names:
        names.insert(0, param)
    # bWAPP's selections.php treats form_bug/form_security_level as global
    # navigation buttons and redirects to portal.php before the vulnerable
    # handler runs.  Those two fields must never be part of a probe body.
    names = [n for n in names
             if n not in {"form_bug", "form_security_level", "bug", "security_level"}]
    submit = {"form": "submit", "insert": "Insert", "delete": "Delete"}
    pairs = [(name, submit.get(name, "test")) for name in names]
    data = ""
    if method in {"POST", "PUT", "PATCH"}:
        if "form" not in names and "insert" not in names and "delete" not in names:
            pairs.append(("form", "submit"))
        data = urllib.parse.urlencode(pairs)
        method = "POST"
    else:
        method = "GET"
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        if pairs:
            query.update({name: [value] for name, value in pairs})
        else:
            query.setdefault(param, ["test"])
        base = urllib.parse.urlsplit(url)
        url = urllib.parse.urlunsplit((base.scheme, base.netloc, base.path,
                                        urllib.parse.urlencode(query, doseq=True),
                                        base.fragment))
    return url, param, method, data, str(row[2])


def run(mid: int, stage: int, url: str, param: str, method: str,
        data: str, cookie: str) -> dict:
    log = EVIDENCE / f"match-{mid}-stage{stage}.log"
    cmd = ["sqlmap", "-u", url, "-p", param, "--cookie", cookie,
           "--batch", "--threads=1", "--flush-session",
           "--technique=BEUSTQ", "--time-sec=2"]
    if data:
        cmd += ["--data", data, "--method", method]
    if stage == 1:
        cmd += ["--level=2", "--risk=2", "--smart"]
    else:
        cmd += ["--level=3", "--risk=2", "--skip-heuristics"]
    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              errors="replace", timeout=STAGE1 if stage == 1 else STAGE2)
        out = (proc.stdout or "") + (proc.stderr or "")
        timed_out, rc = False, proc.returncode
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        out += err
        timed_out, rc = True, -1
    elapsed = round(time.time() - started, 1)
    log.write_text(out, encoding="utf-8", errors="replace")
    v = verdict(out)
    return {
        "match_id": mid, "stage": stage, "cap_seconds": STAGE1 if stage == 1 else STAGE2,
        "elapsed_seconds": elapsed, "returncode": rc, "timed_out": timed_out,
        "verdict": v, "log": str(log.relative_to(ROOT)),
        "techniques": "BEUSTQ", "level": 2 if stage == 1 else 3,
        "risk": 2, "url": url, "param": param, "method": method,
    }


def main() -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB)
    session = json.loads((ROOT / "projects/bwapp-manual-20261113b/sessions.json")
                         .read_text(encoding="utf-8"))
    cookie = "; ".join(session["sessions"]["login"]["cookies"])
    cases = {mid: request_for(con, mid) for mid in IDS}
    results = []
    stage1_rows = []
    skipped = []
    for mid in sorted(SKIP_STATEFUL):
        value = con.execute(
            "select f.value from playbook_matches m join findings f "
            "on f.id=m.finding_id where m.id=?", (mid,)).fetchone()
        skipped.append({
            "match_id": mid, "verdict": "not_tested_state_changing",
            "reason": ("insecure_crypt_storage_2 appends to the accounts file; "
                       "no detection request was sent"),
            "finding_value": value[0] if value else "",
        })

    def stage1(mid):
        url, param, method, data, value = cases[mid]
        result = run(mid, 1, url, param, method, data, cookie)
        result["finding_value"] = value
        return result

    active_ids = [mid for mid in IDS if mid not in SKIP_STATEFUL]
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(stage1, mid): mid for mid in active_ids}
        for future in as_completed(futures):
            result = future.result()
            stage1_rows.append(result)
            print(json.dumps({k: result[k] for k in
                              ("match_id", "verdict", "elapsed_seconds",
                               "timed_out", "url", "param")}, ensure_ascii=False),
                  flush=True)

    # A confirmed stage 1 needs no second run; a timeout or a heuristic
    # "might be injectable" earns the deep all-technique pass.
    deep_ids = [r["match_id"] for r in stage1_rows
                if r["verdict"] == "might" or r["timed_out"]]

    def stage2(mid):
        url, param, method, data, value = cases[mid]
        result = run(mid, 2, url, param, method, data, cookie)
        result["finding_value"] = value
        return result

    stage2_rows = []
    if deep_ids:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            futures = {pool.submit(stage2, mid): mid for mid in deep_ids}
            for future in as_completed(futures):
                result = future.result()
                stage2_rows.append(result)
                print(json.dumps({k: result[k] for k in
                                  ("match_id", "verdict", "elapsed_seconds",
                                   "timed_out", "url", "param")}, ensure_ascii=False),
                      flush=True)

    by_id = {r["match_id"]: r for r in stage1_rows}
    for deep in stage2_rows:
        first = by_id[deep["match_id"]]
        first["deep"] = deep
        first["final_verdict"] = (
            "confirmed" if deep["verdict"] == "confirmed" else
            "inconclusive" if deep["verdict"] in {"might", "inconclusive"}
            else deep["verdict"])
    for result in stage1_rows:
        result.setdefault("final_verdict",
                          "confirmed" if result["verdict"] == "confirmed" else
                          "inconclusive" if result["verdict"] in {"might", "inconclusive"}
                          else result["verdict"])

    counts = {key: sum(r["final_verdict"] == key for r in stage1_rows)
              for key in ("confirmed", "inconclusive", "not_found", "error")}
    counts["not_tested_state_changing"] = len(skipped)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": "http://127.0.0.1:8081",
        "scope": "17 sqlmap-inconclusive matches from scan 7",
        "techniques": "BEUSTQ (boolean, error, union, stacked, time, inline)",
        "stage1": {"cap_seconds": STAGE1, "level": 2, "risk": 2},
        "stage2": {"cap_seconds": STAGE2, "level": 3, "risk": 2,
                   "trigger": "might/confirmed/timeout"},
        "no_data_extraction": True,
        "results": sorted(stage1_rows, key=lambda r: r["match_id"]),
        "skipped_state_changing": skipped,
        "counts": counts,
        "deep_attempted": sorted(deep_ids),
    }
    SUMMARY.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
    print(json.dumps({"done": len(stage1_rows), "counts": counts,
                      "deep_attempted": len(deep_ids)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
