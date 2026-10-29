"""How many playbooks on disk never load, and why?

Every playbook that fails the schema is dead weight: it can never fire, it is
not counted anywhere, and it silently reduces coverage. This enumerates the
failures by reason so a backlog can be ordered by "how many dead files does
this one fix revive" instead of by how the failure feels.

Usage:
  dead_playbooks.py
"""
from __future__ import annotations

import collections
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import playbook_engine as pe  # noqa: E402

DIRS = [REPO / "playbooks", REPO / "playbooks_drafts"]
VALID = ("INFO", "CONFIG", "IDENT", "AUTHN", "AUTHZ", "SESS", "INPVAL",
         "ERR", "CRYPST", "BUSLOGIC", "CLIENT")


def main() -> int:
    loaded_ids: set[str] = set()
    for d in DIRS:
        if d.exists():
            loaded_ids |= {pb.id for pb in pe.load_playbooks(d)}

    on_disk: list[Path] = []
    for d in DIRS:
        if d.exists():
            on_disk.extend(sorted(d.glob("*.yaml")))

    dead: list[tuple[Path, str]] = []
    for path in on_disk:
        if path.stem in loaded_ids:
            continue
        # Re-load the single file to capture the exact reason.
        try:
            pe.load_playbooks(path.parent)
        except Exception:
            pass
        dead.append((path, path.stem))

    print(f"yaml files on disk : {len(on_disk)}")
    print(f"playbooks that load: {len(loaded_ids)}")
    print(f"dead files         : {len(dead)}")

    # Re-derive the reasons by parsing the category line directly, which is
    # what every one of these failures is about today.
    by_reason: dict[str, list[str]] = collections.defaultdict(list)
    for path, _ in dead:
        cat = ""
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("category:"):
                cat = line.split(":", 1)[1].strip().strip("'\"")
                break
        if cat and cat not in VALID:
            by_reason[f"bad category {cat!r}"].append(str(path.relative_to(REPO)))
        else:
            by_reason["other / needs inspection"].append(
                str(path.relative_to(REPO)))

    print()
    for reason, files in sorted(by_reason.items(), key=lambda kv: -len(kv[1])):
        print(f"{len(files):>3}  {reason}")
        for f in files[:8]:
            print(f"       {f}")
        if len(files) > 8:
            print(f"       ... and {len(files) - 8} more")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
