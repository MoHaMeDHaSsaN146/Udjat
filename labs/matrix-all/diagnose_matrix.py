"""Per-class diagnosis for a matrix run: in-memory score vs real-scan result.

For every class the harness prints the fixture's own media type/format, the
top drafts the matcher gives the SERVED bytes in memory, and what the real
scan actually suggested on the exact / renamed route. That separates

  (a) fixture or harness problem   in-memory also fails, or evidence lost
  (b) engine/expectation problem   in-memory fires, scan does not
  (c) generalization gap           exact fires, renamed does not

    python labs/matrix-all/diagnose_matrix.py [--label v3] [--class SUBSTR]
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402

THRESHOLD = pe.SUGGEST_THRESHOLD


def in_memory(fixture: dict, playbooks) -> list[tuple[float, str, list[str]]]:
    body = base64.b64decode(fixture["body_b64"])
    block = {
        "status": 200,
        "content_type": fixture.get("content_type", ""),
        "formats": pe.detect_body_formats(body),
        "json_keys": [], "forms": [], "params": [],
        "headers": fixture.get("headers") or {},
        "final_url": f"http://127.0.0.1{fixture['path']}{fixture.get('query', '')}",
    }
    finding = {
        "id": 1, "hostname": "127.0.0.1", "kind": "endpoint",
        "value": f"127.0.0.1{fixture['path']}",
        "endpoint_path": fixture["path"], "category": "INFO",
        "raw_json": json.dumps({"response": {"anon": block}}),
    }
    out = []
    for playbook in playbooks:
        score, matched = pe.match_score(playbook, finding)
        if score >= THRESHOLD:
            out.append((round(score, 4), playbook.id, list(matched)[:6]))
    out.sort(reverse=True)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="v3")
    ap.add_argument("--class", dest="needle", default="")
    args = ap.parse_args()

    fixtures = {row["class_key"]: row
                for row in json.loads((HERE / "fixtures.json").read_text("utf-8"))["classes"]}
    data = json.loads((HERE / f"results-{args.label}.json").read_text("utf-8"))
    playbooks = list(pe.load_playbooks())
    ids = {p.id for p in playbooks}

    for row in data["rows"]:
        if args.needle and args.needle not in row["class"]:
            continue
        fx = fixtures.get(row["class"]) or {}
        expect = set(row["expect"]) | ({row["class"]} if row["class"] in ids else set())
        memory = in_memory(fx, playbooks)
        memory_hit = bool(expect & {item[1] for item in memory})
        r = row["result"]
        if r["exact_ok"] is not False and r["renamed_ok"] is not False \
                and r["decoy_clean"]:
            continue
        flags = []
        if r["exact_ok"] is False:
            flags.append("EXACT-MISS")
        if r["renamed_ok"] is False:
            flags.append("RENAMED-MISS")
        if not r["decoy_clean"]:
            flags.append("DECOY-FP")
        print(f"\n## {row['class']}  [{','.join(flags)}]")
        print(f"   source={row['source']} format={row['format']} "
              f"ctype={fx.get('content_type')!r} path={fx.get('path')}")
        print(f"   expect={sorted(expect)}")
        print(f"   in-memory: {'HIT' if memory_hit else 'NO'} "
              f"{[(s, p) for s, p, _ in memory[:4]]}")
        print(f"   exact  scan: {r['exact']['evidence'][:3]}")
        print(f"   renamed scan: {r['renamed']['evidence'][:3]}")
        if not r["decoy_clean"]:
            print(f"   decoy  scan: {r['decoy']['evidence'][:3]}  path={r['decoy']['path']}")
        print(f"   body[:120]={base64.b64decode(fx['body_b64'])[:120]!r}"
              if fx else "   (fixture missing)")
        print(f"   headers={list((fx.get('headers') or {}))[:8]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
