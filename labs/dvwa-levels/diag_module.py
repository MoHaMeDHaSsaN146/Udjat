"""Why does module X produce no suggestion?

For every DVWA module endpoint on a project DB, print the evidence the matcher
actually sees and the score the *expected* playbooks get, so a miss can be
attributed to one of: endpoint not found / evidence empty / playbook needs a
param signal / playbook outranked / suppressed.

Usage:
  diag_module.py --project dvwal-low-fix1 [--module xss_r]
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import db as dbmod  # noqa: E402
from app import playbook_engine as pe  # noqa: E402

EXPECT = {
    "brute": ["brute"],
    "csrf": ["csrf"],
    "fi": ["lfi"],
    "upload": ["upload"],
    "captcha": ["captcha"],
    "sqli": ["sqlmap"],
    "sqli_blind": ["sqlmap"],
    "weak_id": ["session"],
    "xss_d": ["xss"],
    "xss_r": ["xss"],
    "xss_s": ["xss"],
    "csp": ["csp"],
    "javascript": ["jwt", "javascript"],
    "authbypass": ["auth"],
    "open_redirect": ["redirect"],
    "cryptography": ["crypto", "encoding"],
    "exec": ["command"],
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--module", default=None)
    ap.add_argument("--top", type=int, default=4)
    args = ap.parse_args()

    project_db = REPO / "projects" / args.project / "project.db"
    if not project_db.exists():
        raise SystemExit(f"no such project db: {project_db}")

    conn = sqlite3.connect(project_db)
    conn.row_factory = sqlite3.Row
    scan_id = conn.execute("select max(id) from scans").fetchone()[0]
    conn.close()

    findings = dbmod.get_scan_findings(project_db, scan_id)
    playbooks = pe.load_playbooks()
    suggestions = pe.match_all(playbooks, findings)
    top_by_finding: dict[int, list] = {}
    for s in suggestions:
        top_by_finding.setdefault(s.finding_id, []).append(s)

    # Rebuild exactly what match_all computes, so we can score a playbook that
    # did not fire (match_all only returns winners).
    model = pe.build_corpus_model(playbooks)
    ev_by_id = {}
    fields_by_id = {}
    for f in findings:
        if pe._leading_kind(f):
            continue
        ev_by_id[f["id"]] = pe._finding_evidence(f)
        fields_by_id[f["id"]] = pe._finding_evidence_fields(f)
    pop = pe._population_evidence(findings, [ev_by_id.get(f["id"]) for f in findings])
    fdf: dict[str, int] = {}
    for ev in pop:
        for tok in ev or ():
            fdf[tok] = fdf.get(tok, 0) + 1
    model["finding_df"] = fdf
    model["finding_n"] = sum(1 for ev in pop if ev is not None)

    pbkws = {}
    for pb in playbooks:
        ind = pe.keywords_of(pb.trigger.indicator)
        for tok in pb.keywords:
            if tok not in ind:
                ind.append(tok)
        pbkws[pb.id] = (ind, pe.keywords_of(pb.trigger.context))

    rows = [
        f for f in findings
        if f.get("kind") == "endpoint" and "/vulnerabilities/" in str(f.get("value") or "")
    ]
    rows.sort(key=lambda f: str(f.get("value")))
    print(f"scan={scan_id}  findings={len(findings)}  suggestions={len(suggestions)}  "
          f"dvwa-endpoints={len(rows)}")

    for f in rows:
        value = str(f.get("value") or "")
        mod = value.rstrip("/").rsplit("/", 1)[-1]
        if args.module and mod != args.module:
            continue
        print(f"\n{'=' * 78}\n{value}")
        raw = f.get("raw_json") or {}
        if isinstance(raw, str):
            import json as _json
            try:
                raw = _json.loads(raw)
            except Exception:
                raw = {}
        resp = raw.get("response") or {}
        anon = resp.get("anon") or {}
        body = str(anon.get("body") or "")
        print(f"  status={anon.get('status')} body={len(body)}b "
              f"params={raw.get('params')} forms={str(raw.get('forms'))[:120]}")

        mine = top_by_finding.get(f["id"], [])
        for s in mine[: args.top]:
            print(f"  FIRED {s.playbook_id:40s} score={s.score:.3f}")

        want = EXPECT.get(mod, [])
        if not want:
            continue
        print(f"  --- expected ({', '.join(want)}) ---")
        ev = ev_by_id.get(f["id"])
        if ev is None:
            print("    (lead-kind finding: matcher never scores it)")
            continue
        cands = [pb for pb in playbooks if any(w in pb.id.lower() for w in want)]
        scored = []
        for pb in cands:
            ind, ctx = pbkws[pb.id]
            try:
                sc, matched = pe._score_with(
                    pb, str(f.get("kind")), None, ind, ctx,
                    pe._main_tokens(f), set(pe._TOKEN_RE.findall(str(raw).lower())),
                    model=model, evidence=ev, evidence_fields=fields_by_id.get(f["id"], {}),
                    observed=f.get("observed") or {})
            except TypeError:
                sc, matched = pe._score_with(
                    pb, str(f.get("kind")), None, ind, ctx,
                    pe._main_tokens(f), set(pe._TOKEN_RE.findall(str(raw).lower())),
                    model=model, evidence=ev, evidence_fields=fields_by_id.get(f["id"], {}))
            scored.append((sc, pb.id, matched))
        scored.sort(reverse=True)
        for sc, pid, matched in scored[: args.top]:
            thr = pe.SUGGEST_THRESHOLD
            flag = "PASS" if sc >= thr else "fail"
            print(f"    {flag} {pid:40s} {sc:.3f}  {matched[:6]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
