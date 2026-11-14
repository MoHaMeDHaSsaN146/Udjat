"""Before/after for the five duplicate-band merge decisions.

The five bands, and the fixture's own opinion of them (`class_key` names the
canonical side, `expect` lists both — the harness admitting they are
interchangeable):

    etcd         broad-etcd-version-anonymous       -> cybergym-etcd-version-exposure
    crossdomain  broad-crossdomain-policy-wildcard  -> crossdomain-wildcard-trust-observation
    graphql      broad-graphql-field-suggestions    -> opencode4-graphql-suggestions
    saml         broad-saml-metadata-public         -> r3-saml-metadata-exposure
    cors         cors-live-probe / opencode3-cors-credentials  (kept: both load-bearing)

Three states are measured on ONE frozen snapshot, so the population cannot move
under the measurement:

  B0  the library as it is on disk right now
  B1  the absorbed ids removed, survivors left byte-identical
      -> isolates the pure de-duplication effect, no merged content anywhere
  B2  the absorbed ids removed AND the survivors replaced by the merged files in
      labs/disambig/merge-decisions/after/ -> the decision as applied

B1 is the control for B2: B2 minus B1 is the value of the merge, B1 minus B0 is
the value of de-duplication. A merge scoring below B1 made the survivor weaker
than the file it absorbed.

Two kinds of change are reported separately, because they mean different things:

  material  a (finding, playbook) pair that entered or left the suggestion set
            — this changes what the operator is told
  drift     a score that moved while the pair stayed on the same side of the
            0.35 threshold. `build_corpus_model` makes specificity
            corpus-relative ((1+ln(N/df))/(1+ln N), N = library size), so
            removing four playbooks shifts every score by a hair. Measured, not
            assumed away, and reported with its worst case.

Exit status is 1 if any MATERIAL change lands outside the five bands.

    python labs/disambig/measure_merges.py --db labs/matrix-all/snapshots/exact-208-stable.db
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402

# band -> (absorbed, survivor). Survivor is the fixture `class_key` in all four
# mergeable bands; see REPORT-2026-10-26-merges.md for why, per band.
BANDS: dict[str, tuple[str, str]] = {
    "etcd": ("broad-etcd-version-anonymous",
             "cybergym-etcd-version-exposure"),
    "crossdomain": ("broad-crossdomain-policy-wildcard",
                    "crossdomain-wildcard-trust-observation"),
    "graphql": ("broad-graphql-field-suggestions",
                "opencode4-graphql-suggestions"),
    "saml": ("broad-saml-metadata-public", "r3-saml-metadata-exposure"),
    # Kept apart on purpose: both are wired into product code, so neither can
    # be absorbed. Listed so the change log can attribute anything they touch.
    "cors": ("", "cors-live-probe"),
}

BAND_PATHS = {
    "/version": "etcd",
    "/crossdomain.xml": "crossdomain",
    "/graphql": "graphql",
    "/saml/metadata": "saml",
    "/api/profile": "cors",
}

ALL_IDS = {"broad-etcd-version-anonymous", "cybergym-etcd-version-exposure",
           "broad-crossdomain-policy-wildcard",
           "crossdomain-wildcard-trust-observation",
           "broad-graphql-field-suggestions", "opencode4-graphql-suggestions",
           "broad-saml-metadata-public", "r3-saml-metadata-exposure",
           "cors-live-probe", "opencode3-cors-credentials"}
ABSORBED = {a for a, _ in BANDS.values() if a}


def fixture_expect() -> dict[str, list[str]]:
    """path -> expect, from the fixture file itself (not restated by hand)."""
    data = json.loads((ROOT / "labs/matrix-all/fixtures.json")
                      .read_text(encoding="utf-8"))
    out = {}
    for cls in data["classes"]:
        path = cls.get("path")
        if path in BAND_PATHS:
            out[path] = list(cls.get("expect") or [])
    return out


def load(path: Path):
    scans = db.list_scans(path, limit=1)
    if not scans:
        raise SystemExit(f"no scan in {path}")
    scan = scans[0]
    if scan.get("finished_at") is None:
        raise SystemExit(f"{path} holds a scan that never finished")
    return db.get_scan_findings(path, scan["id"]), scan


def merged_playbooks(playbooks, after_dir: Path | None):
    """B1 (after_dir=None) or B2 (survivors replaced from after_dir).

    Only meaningful before the change is applied to the library on disk.
    """
    out, replaced = [], []
    for pb in playbooks:
        if pb.id in ABSORBED:
            continue
        if after_dir is not None:
            path = after_dir / f"{pb.id}.yaml"
            if path.exists():
                loaded = pe.Playbook.model_validate(
                    yaml.safe_load(path.read_text(encoding="utf-8")))
                if loaded.id != pb.id:
                    raise SystemExit(f"{path} declares id {loaded.id!r}")
                out.append(loaded)
                replaced.append(pb.id)
                continue
        out.append(pb)
    return out, replaced


def before_library(playbooks):
    """Reconstruct the pre-merge library from the recorded files.

    `merge-decisions/before/` holds the four survivors as they were, and
    `merge-decisions/absorbed/` holds the four duplicates. Reading them back
    makes this script work AFTER the change is applied, which is the only way
    to re-check the before/after claim later without a git checkout.
    """
    before_dir = ROOT / "labs/disambig/merge-decisions/before"
    absorbed_dir = ROOT / "labs/disambig/merge-decisions/absorbed"
    out, restored = [], []
    for pb in playbooks:
        path = before_dir / f"{pb.id}.yaml"
        if path.exists():
            loaded = pe.Playbook.model_validate(
                yaml.safe_load(path.read_text(encoding="utf-8")))
            if loaded.id != pb.id:
                raise SystemExit(f"{path} declares id {loaded.id!r}")
            out.append(loaded)
            restored.append(pb.id)
        else:
            out.append(pb)
    for path in sorted(absorbed_dir.glob("*.yaml")):
        out.append(pe.Playbook.model_validate(
            yaml.safe_load(path.read_text(encoding="utf-8"))))
    return out, restored


def index(suggestions):
    return {(s.finding_id, s.playbook_id): s for s in suggestions}


def path_of(finding: dict) -> str:
    return (finding.get("endpoint_path") or "").split("?")[0]


# id -> band, including the CORS draft that BANDS cannot name as a survivor
# (the CORS band keeps both sides, so its tuple has no absorbed member).
ID_BAND: dict[str, str] = {i: band for band, (a, s) in BANDS.items()
                           for i in (a, s) if i}
ID_BAND["opencode3-cors-credentials"] = "cors"


def band_of(path: str, playbook_id: str) -> str:
    if playbook_id in ID_BAND:
        return ID_BAND[playbook_id]
    if path in BAND_PATHS:
        return BAND_PATHS[path]
    return "other"


def report(name: str, base, other, findings):
    b, o = index(base), index(other)
    by_finding = {f["id"]: f for f in findings}
    added = sorted(set(o) - set(b))
    removed = sorted(set(b) - set(o))
    drift = sorted(k for k in set(b) & set(o)
                   if abs(b[k].score - o[k].score) > 1e-9)

    print(f"\n== {name} ==")
    print(f"  suggestions={len(other)}  before={len(base)}  "
          f"delta={len(other) - len(base):+d}")
    print(f"  material: added={len(added)} removed={len(removed)}  "
          f"drift: {len(drift)} pair(s) with a moved score")

    def show(tag, rows):
        for finding_id, playbook_id in rows:
            path = path_of(by_finding.get(finding_id, {}))
            print(f"    {tag:5} f{finding_id:<5} {path:22} {playbook_id:44} "
                  f"band={band_of(path, playbook_id)}")

    show("NEW", added)
    show("GONE", removed)

    # Threshold crossings are the only way an unrelated playbook changes what
    # the operator is told; name them and say whether they are in scope.
    material_outside = [k for k in added + removed
                        if band_of(path_of(by_finding.get(k[0], {})), k[1])
                        == "other"]
    print(f"  material changes outside the five bands: {len(material_outside)}")

    if drift:
        inside = collections.Counter()
        outside = []
        for finding_id, playbook_id in drift:
            path = path_of(by_finding.get(finding_id, {}))
            delta = o[(finding_id, playbook_id)].score - b[(finding_id, playbook_id)].score
            if band_of(path, playbook_id) == "other":
                outside.append((finding_id, path, playbook_id, delta))
            else:
                inside[(playbook_id, round(delta, 6))] += 1
        print(f"  drift inside the five bands: {sum(inside.values())} pairs")
        for (playbook_id, delta), count in sorted(inside.items()):
            print(f"    {playbook_id:44} delta={delta:+.6f} x{count}")
        print(f"  drift outside the five bands: {len(outside)} pairs")
        if outside:
            worst = max(outside, key=lambda r: abs(r[3]))
            print(f"    max |delta| = {abs(worst[3]):.6f} "
                  f"({worst[2]} on {worst[1]})")
            for finding_id, path, playbook_id, delta in outside[:12]:
                print(f"    f{finding_id:<5} {path:22} {playbook_id:44} "
                      f"delta={delta:+.6f}")
            if len(outside) > 12:
                print(f"    ... {len(outside) - 12} more")
    else:
        print("  drift: none — every surviving score is bit-identical")
    return added, removed, material_outside


def route_view(findings, suggestions):
    by_finding = {f["id"]: f for f in findings}
    out = collections.defaultdict(list)
    for s in suggestions:
        path = path_of(by_finding.get(s.finding_id, {}))
        if path in BAND_PATHS:
            out[path].append((s.playbook_id, round(s.score, 4)))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--after-dir", default=None,
                    help="directory of merged survivor YAMLs (B2); omit for B1")
    ap.add_argument("--label", default=None)
    args = ap.parse_args()

    snap = Path(args.db)
    findings, scan = load(snap)
    on_disk = list(pe.load_playbooks())
    before_lib, restored = before_library(on_disk)
    print(f"snapshot={snap.name}  scan={scan['id']}  "
          f"finished={scan.get('finished_at')}  findings={len(findings)}")
    print(f"library on disk={len(on_disk)}  reconstructed before={len(before_lib)} "
          f"(survivors restored={len(restored)}, absorbed re-added="
          f"{len(before_lib) - len(on_disk)})")

    after_dir = Path(args.after_dir) if args.after_dir else None
    if after_dir is not None and not after_dir.is_dir():
        raise SystemExit(f"--after-dir {after_dir} is not a directory")

    # B0: every band id must be present in the reconstructed library.
    missing = ALL_IDS - {pb.id for pb in before_lib}
    if missing:
        raise SystemExit(f"band ids not in the reconstructed library: "
                         f"{sorted(missing)}")

    base = pe.match_all(before_lib, findings)
    if after_dir is None:
        merged = on_disk
        replaced = []
    else:
        # Built from the RECONSTRUCTED library, not the on-disk one, so B1/B2
        # stay reproducible after the merge has been applied for real.
        merged, replaced = merged_playbooks(before_lib, after_dir)
    print(f"after-library={len(merged)}  "
          f"survivors replaced={len(replaced)}"
          f"{'' if after_dir is None else ' from ' + after_dir.name}")
    if after_dir is not None and len(replaced) != 4:
        print(f"  WARNING: expected 4 survivors replaced, got {len(replaced)}: "
              f"{sorted(replaced)}")
    after = pe.match_all(merged, findings)

    name = args.label or ("B2 merged" if after_dir else "B1 drop-only")
    added, removed, outside = report(name, base, after, findings)

    print("\n== the five fixture routes ==")
    bv, av = route_view(findings, base), route_view(findings, after)
    for path in sorted(BAND_PATHS):
        print(f"  {path}  [{BAND_PATHS[path]}]")
        print(f"    before: {sorted(bv.get(path) or [], key=lambda t: -t[1])}")
        print(f"    after : {sorted(av.get(path) or [], key=lambda t: -t[1])}")

    print("\n== fixture expectation still covered ==")
    expect = fixture_expect()
    bset, aset = collections.defaultdict(set), collections.defaultdict(set)
    by_finding = {f["id"]: f for f in findings}
    for s in base:
        bset[path_of(by_finding.get(s.finding_id, {}))].add(s.playbook_id)
    for s in after:
        aset[path_of(by_finding.get(s.finding_id, {}))].add(s.playbook_id)
    lost = 0
    for path in sorted(expect):
        kept = sorted(aset.get(path, set()) & set(expect[path]))
        before_kept = sorted(bset.get(path, set()) & set(expect[path]))
        ok = bool(kept)
        lost += 0 if ok else 1
        print(f"  {path:20} expect={expect[path]}")
        print(f"    {'before':7}={before_kept}")
        print(f"    {'after':7}={kept}  {'ok' if ok else 'LOST'}")

    print("\n== verdict ==")
    if outside:
        print(f"  FAIL: {len(outside)} material change(s) outside the five bands")
        return 1
    if lost:
        print(f"  FAIL: {lost} fixture expectation(s) lost a class")
        return 1
    print("  unrelated behaviour: no material change outside the five bands")
    print(f"  de-duplicated suggestions: {len(removed) - len(added):+d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
