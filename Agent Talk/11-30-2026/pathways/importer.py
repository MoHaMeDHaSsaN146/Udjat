"""Article-level import: one fixture is one source, not one detector count.

The batch modules prove the structural shapes.  This importer reads every
``tests/fixtures/articles/*.json`` and attaches the fixture id to the entry node
of that detector's tree.  It never creates a new step shape and never copies a
parameter name: the corpus supplies provenance, the detector supplies structure.

Fixtures whose detector is class B/C are counted as skipped, not silently
dropped.  The result is a draft tree set, ready for operator promotion.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[3]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.pathways.model import Pathway, PathTree  # noqa: E402


@dataclass
class ImportStats:
    fixtures: int = 0
    attached: int = 0
    skipped: int = 0
    trees: int = 0
    per_detector: dict[str, int] = field(default_factory=dict)
    skipped_detectors: dict[str, int] = field(default_factory=dict)

    def summary(self) -> str:
        return (f"fixtures={self.fixtures} attached={self.attached} "
                f"skipped={self.skipped} trees={self.trees} "
                f"detectors={len(self.per_detector)}")


def load_fixtures(directory: str | Path) -> list[dict]:
    root = Path(directory)
    out: list[dict] = []
    for path in sorted(root.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["_fixture_path"] = path.name
        out.append(data)
    return out


def detector_for_tree(tree: PathTree) -> str:
    """Read the detector id from a node's provenance, never from its label."""
    for node in tree.nodes.values():
        for source in node.sources:
            raw = str(source.get("source", ""))
            if raw.startswith("corpus:"):
                return raw[len("corpus:"):].split("/", 1)[0]
    return ""


def import_articles(trees: list[PathTree], fixtures: list[dict],
                    added_at: str = "2026-11-30") -> ImportStats:
    by_detector = {detector_for_tree(tree): tree
                   for tree in trees if detector_for_tree(tree)}
    stats = ImportStats(fixtures=len(fixtures), trees=len(by_detector))
    for fixture in fixtures:
        detector = str(fixture.get("detector") or "")
        tree = by_detector.get(detector)
        if tree is None:
            stats.skipped += 1
            stats.skipped_detectors[detector] = \
                stats.skipped_detectors.get(detector, 0) + 1
            continue
        entry = tree.nodes[tree.entries[0]]
        verdict = str(fixture.get("expected") or "candidate")
        if verdict not in ("confirmed", "candidate", "negative"):
            verdict = "candidate"
        entry.add_source(Pathway(
            family=tree.family, source=str(fixture.get("id") or ""),
            steps=[entry.step], verdict=verdict, added_at=added_at),
            entry.step.oracle.accept)
        stats.attached += 1
        stats.per_detector[detector] = stats.per_detector.get(detector, 0) + 1
    return stats


def main() -> int:
    from app.pathways.trees_a1 import TREES as A1
    from app.pathways.trees_a2 import TREES as A2

    root = Path(__file__).resolve().parents[3]
    fixtures = load_fixtures(root / "tests" / "fixtures" / "articles")
    stats = import_articles(list(A1) + list(A2), fixtures)
    print(stats.summary())
    for detector in ("verbose_error_probe", "serialized_blob_probe",
                     "debug_surface_probe", "reflection_probe"):
        print(f"{detector:28} sources={stats.per_detector.get(detector, 0)}")
    print("skipped classes B/C:", sum(stats.skipped_detectors.values()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
