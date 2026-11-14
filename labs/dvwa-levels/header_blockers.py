"""Of the playbooks whose `hdr:` evidence names a header the capture drops,
which ones are actually blocked by it?

`dead_by_design.py` flags any playbook where *every* `hdr:` token is outside
`SAFE_HEADERS`. That over-reports: a playbook can name a dropped header as
context and still reach the matcher through a Tier-B class from another
evidence type (a body marker, a form param, a status). This script applies the
tier gate to decide.

The gate (app/playbook_engine.py `_tier_gate`): a suggestion needs at least one
hit whose class is Tier B (`hdr`, `cve`, `tmpl`, `param`, `file`, `status`,
`tech`, `body`, `form`) — except `status`, which cannot admit alone. Tier A
(`prose`, `seg`) needs two distinct tokens with differing field sets.

So a playbook is BLOCKED only when:
  * every Tier-B class it declares is either `hdr` with an uncaptured header,
    or `status`; and
  * it has no non-header Tier-B class (`body`, `form`, `param`, `file`,
    `tech`, `tmpl`, `cve`) that the capture can actually populate.

Usage:
  header_blockers.py [--verbose]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import playbook_engine as pe  # noqa: E402
from app.crawl_modes import SAFE_HEADERS  # noqa: E402

DIRS = [REPO / "playbooks", REPO / "playbooks_drafts"]

# Classes the capture can populate without a header at all.
NON_HEADER_TIER_B = {"body", "form", "param", "file", "tech", "tmpl", "cve"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    pbs = []
    for d in DIRS:
        if d.exists():
            pbs.extend(pe.load_playbooks(d))

    blocked, benign = [], []
    for pb in pbs:
        ev = pe._playbook_evidence(pb)
        hdr_tokens = [t.split(":", 1)[1] for t in ev if t.startswith("hdr:")]
        if not hdr_tokens:
            continue
        missing = [h for h in hdr_tokens if not SAFE_HEADERS.match(h)]
        if not missing or len(missing) != len(hdr_tokens):
            continue  # not the shape we are auditing

        classes = {cls for _, cls in ev.values()}
        alt = classes & NON_HEADER_TIER_B
        if alt:
            benign.append((pb.id, sorted(set(missing)), sorted(alt)))
        else:
            blocked.append((pb.id, sorted(set(missing)),
                            sorted(classes)))

    print(f"audited (all hdr: tokens uncaptured): {len(blocked) + len(benign)}")
    print(f"\n{len(blocked)}  BLOCKED — no path through the tier gate")
    for pid, hdrs, classes in blocked:
        print(f"       {pid}")
        print(f"         dropped headers : {hdrs}")
        print(f"         classes present : {classes}")
    print(f"\n{len(benign)}  benign — the header is context, a Tier-B "
          f"class carries the match")
    for pid, hdrs, alt in benign:
        print(f"       {pid}")
        print(f"         dropped headers : {hdrs}")
        print(f"         alternative     : {alt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
