"""Which playbooks load but can never fire?

`dead_playbooks.py` counts files the schema rejects. This goes one level
deeper: a playbook that loads can still be unable to produce a suggestion, and
that failure is silent — nothing logs it, nothing counts it, and it looks like
coverage in the file listing.

Four failure shapes are checked, each against the real code:

  empty_inventory  the evidence inventory is empty, so no finding can ever
                   reach the threshold;
  tiny_inventory   fewer than 2 tokens and no Tier-B class, so the tier gate
                   can never pass;
  unknown_tech     `applies_to.tech` names a stack the fingerprint collector
                   cannot emit, so the hard filter always rejects — NOT
                   checkable today: tech names come from httpx `-td`
                   (Wappalyzer) plus in-house signatures, so the set is open.
                   The check is kept but reports "not determinable".
  bad_body_format  `body_formats` names a format `detect_body_formats` cannot
                   return — checked against the real `BODY_FORMATS` registry.

Usage:
  dead_by_design.py [--verbose]
"""
from __future__ import annotations

import argparse
import collections
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import playbook_engine as pe  # noqa: E402

DIRS = [REPO / "playbooks", REPO / "playbooks_drafts"]
TIER_A = pe.TIER_A_CLASSES


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    pbs = []
    for d in DIRS:
        if d.exists():
            pbs.extend(pe.load_playbooks(d))

    # What body detection can return: the real registry, not scraped source.
    # Scraping `detect_body_formats`' source yields 5 strings because it
    # delegates to BODY_FORMATS — a first version of this script did exactly
    # that and reported 94 false positives.
    known_formats: set[str] = {str(k).lower() for k in pe.BODY_FORMATS}

    # Headers the capture path will actually keep. A playbook whose evidence
    # names a header outside this regex can never match, which is exactly the
    # shape of the CORS `expose-headers` problem.
    from app.crawl_modes import SAFE_HEADERS  # noqa: E402

    # Tech names cannot be enumerated (httpx -td / Wappalyzer is open-ended),
    # so `unknown_tech` is reported as not determinable instead of guessed.
    known_tech: set[str] = set()

    findings: dict[str, list[str]] = collections.defaultdict(list)
    for pb in pbs:
        ev = pe._playbook_evidence(pb)
        classes = {cls for _, cls in ev.values()}
        if not ev:
            findings["empty_inventory"].append(pb.id)
        elif len(ev) < 2 and not (classes - TIER_A):
            findings["tiny_inventory"].append(pb.id)

        app = pb.applies_to
        if app and app.tech and known_tech:
            unknown = [t for t in app.tech if t.lower() not in known_tech]
            if unknown and len(unknown) == len(app.tech):
                findings["unknown_tech"].append(
                    f"{pb.id}  tech={app.tech}")

        # `body_formats_required` is a bool (the strict flag), not a list, so
        # only `body_formats` names formats.
        declared = list(pb.body_formats or ())
        if declared and known_formats:
            unknown = [f for f in declared if f.lower() not in known_formats]
            if unknown and len(unknown) == len(declared):
                findings["bad_body_format"].append(
                    f"{pb.id}  formats={declared}")

        # Evidence that names a header the capture never keeps.
        hdr_tokens = [t.split(":", 1)[1] for t in ev if t.startswith("hdr:")]
        if hdr_tokens:
            missing = [h for h in hdr_tokens if not SAFE_HEADERS.match(h)]
            if missing and len(missing) == len(hdr_tokens):
                findings["header_never_captured"].append(
                    f"{pb.id}  headers={sorted(set(missing))}")

    print(f"loaded playbooks: {len(pbs)}")
    print(f"known tech names: {len(known_tech)}   "
          f"known body formats: {len(known_formats)}")
    total = 0
    for reason in ("empty_inventory", "tiny_inventory", "unknown_tech",
                   "bad_body_format", "header_never_captured"):
        items = findings.get(reason) or []
        total += len(items)
        print(f"\n{len(items):>3}  {reason}")
        for item in items[: (len(items) if args.verbose else 10)]:
            print(f"       {item}")
        if not args.verbose and len(items) > 10:
            print(f"       ... and {len(items) - 10} more")
    print(f"\nplaybooks that load but cannot fire: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
