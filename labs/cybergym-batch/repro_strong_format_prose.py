"""Guard test: `exclude` must suppress the playbook's own body-format claim.

WHY THIS EXISTS

`_playbook_evidence` turns every body format the draft's WORDING names into a
`body:<id>` inventory token (via `_playbook_body_formats`, which scans
indicator + context + technique + tool_hint + steps). `body` is in
TIER_B_CLASSES, so ONE such token passes `_tier_gate` — that is an admission
path, not corroboration.

The consequence, measured on a real draft in this batch: a step written as
negative guidance — "a Spring Boot /actuator document is a different class" —
gave the draft `body:spring-actuator`, and it then suggested itself on
/actuator, /.env and /.git/config in the known-class-recall lab, with Tier B
evidence at 0.69.

Two possible fixes were measured:

  (a) "a STRONG format is claimed by IDENTITY only" — REJECTED. It also
      removed `body:autoindex` from `nginx-alias-off-by-slash`, whose steps
      (not its identity) name autoindex and which legitimately detects a
      directory listing. known-class-recall went 19 -> 17 Tier B fires with a
      new tuning FN (fn_tuning 0 -> 1). A real detection lost to fix a
      self-inflicted one.

  (b) "a playbook that DISOWNS a lookalike in `exclude` does not claim that
      lookalike's format" — ADOPTED. Opt-in, so every playbook that works
      today is untouched; it only fires for a draft that says out loud which
      lookalike is out of scope.

This script pins (b) and documents (a)'s cost.

    python labs/cybergym-batch/repro_strong_format_prose.py

Exit 0 = the guard works. Exit 1 = regression.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402

BASE = {
    "id": "repro-unrelated-draft",
    "category": "CONFIG",
    "trigger": {
        "indicator": "http://example.test/config — an app config endpoint",
        "context": "any app config endpoint",
    },
    "technique": "Read one config document and report the keys it exposes.",
    "tool_hint": "curl -s http://host/config",
    "steps": [
        "Send one GET to <base>/config.",
        "Confirm only when the body is a key/value config document.",
        "A Spring Boot /actuator document is a different class and is covered "
        "by its own playbook.",
    ],
    "confidence": "low",
    "severity": "low",
    "auto_try": False,
    "requires_second_confirmation": False,
    "source": "repro",
    "notes": "repro fixture; not a real playbook",
    "references": [],
    "keywords": ["config"],
    "tier": "draft",
}

# The finding IS the actuator index: the format is genuinely present. The
# draft above says nothing about actuator except that it is out of scope.
FINDING = {
    "id": 1,
    "kind": "crawler",
    "value": "127.0.0.1/actuator",
    "endpoint_path": "/actuator",
    "category": "config",
    "raw_json": json.dumps({"response": {"anon": {
        "status": 200,
        "formats": ["spring-actuator"],
        "json_keys": ["_links", "self"],
    }}}),
}


def _score(draft: dict, library: list) -> tuple[float, list[str], list[str]]:
    pb = pe.Playbook(**draft)
    body_tokens = sorted(k for k in pe._playbook_evidence(pb)
                         if k.startswith("body:"))
    pbs = [p for p in library if p.id != draft["id"]] + [pb]
    hits = [s for s in pe.match_all(pbs, [FINDING])
            if s.playbook_id == draft["id"]]
    return (hits[0].score if hits else 0.0,
            hits[0].matched if hits else [], body_tokens)


def main() -> int:
    library = pe.load_playbooks()
    fails = 0

    # (1) With `exclude` naming the lookalike: the format claim must be gone.
    guarded = dict(BASE, exclude=["actuator"])
    score, matched, body_tokens = _score(guarded, library)
    print(f"exclude=['actuator']  body tokens={body_tokens}  "
          f"score={score:.3f}  matched={matched}")
    if "body:spring-actuator" in body_tokens or score > 0.0:
        print("FAIL: `exclude` did not suppress the disowned format claim")
        fails += 1
    else:
        print("PASS: disowned lookalike is not claimed as evidence")

    # (2) Without `exclude`: unchanged legacy behaviour. This is the authoring
    #     hazard, not a code defect — recorded so nobody "fixes" it by
    #     breaking nginx-alias-off-by-slash again (see module docstring).
    score, matched, body_tokens = _score(dict(BASE), library)
    print(f"no exclude            body tokens={body_tokens}  "
          f"score={score:.3f}  matched={matched}")
    print("NOTE: a draft that names a lookalike in prose but does NOT disown "
          "it in `exclude` still claims that lookalike's format. Authoring "
          "rule: name the lookalike in `notes` + `exclude`, never in a step.")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
