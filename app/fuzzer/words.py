"""Wordlist manager: inventory by vuln class + merge/dedupe for jobs.

Library layout (seeded at build; extend freely on Kali with SecLists):
    wordlists/dirs/*.txt  wordlists/params/*.txt  wordlists/xss/*.txt
    wordlists/sqli/*.txt  wordlists/lfi/*.txt     wordlists/custom/*.txt
    wordlists/backups/*.txt (backup-file names: .bak/.old/.swp/.git/...)
The operator picks MULTIPLE lists per job; merge() dedupes them into the one
file ffuf (or the fallback prober) actually consumes.
"""

from __future__ import annotations

import logging
from pathlib import Path

from app.config import WORDLISTS_DIR

log = logging.getLogger(__name__)

CLASSES = ("dirs", "params", "xss", "sqli", "lfi", "backups", "custom")


def list_wordlists() -> dict[str, list[dict]]:
    """{class: [{name, path, lines}]} — unreadable files are skipped, not fatal."""
    out: dict[str, list[dict]] = {}
    for cls in CLASSES:
        items: list[dict] = []
        d = WORDLISTS_DIR / cls
        if d.is_dir():
            for path in sorted(d.glob("*.txt")):
                try:
                    with path.open(encoding="utf-8", errors="replace") as fh:
                        n = sum(1 for line in fh
                               if line.strip() and not line.startswith("#"))
                except OSError as exc:
                    log.warning("wordlist unreadable %s: %s", path, exc)
                    continue
                items.append({"name": f"{cls}/{path.name}", "path": str(path),
                              "lines": n})
        out[cls] = items
    return out


def resolve(names: list[str]) -> list[Path]:
    """Validate operator-chosen names (must stay inside wordlists/)."""
    base = WORDLISTS_DIR.resolve()
    out: list[Path] = []
    for name in names:
        candidate = (WORDLISTS_DIR / name).resolve()
        if base not in candidate.parents and candidate != base:
            raise ValueError(f"wordlist escapes library: {name!r}")
        if candidate.suffix.lower() != ".txt" or not candidate.is_file():
            raise ValueError(f"unknown wordlist: {name!r}")
        out.append(candidate)
    if not out:
        raise ValueError("pick at least one wordlist")
    return out


def merge(paths: list[Path], dest: Path, cap: int = 200_000) -> int:
    """Merge + dedupe (sort -u equivalent) into dest. Returns word count."""
    seen: set[str] = set()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding="utf-8") as out:
        for path in paths:
            try:
                fh = path.open(encoding="utf-8", errors="replace")
            except OSError as exc:
                log.warning("skipping unreadable wordlist %s: %s", path, exc)
                continue
            with fh:
                for line in fh:
                    word = line.strip()
                    if not word or word.startswith("#") or word in seen:
                        continue
                    seen.add(word)
                    out.write(word + "\n")
                    if len(seen) >= cap:
                        log.warning("wordlist cap %d reached at %s", cap, path)
                        return len(seen)
    return len(seen)
