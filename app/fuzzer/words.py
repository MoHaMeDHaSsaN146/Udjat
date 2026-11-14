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
import os
from pathlib import Path

from app.config import WORDLISTS_DIR

log = logging.getLogger(__name__)

CLASSES = ("dirs", "params", "xss", "sqli", "lfi", "backups", "custom",
           "seclists")
# Optional host library, discovered at runtime. Nothing is copied into the
# project: operators may have SecLists installed system-wide (Kali package).
SECLISTS_ROOT = Path(os.environ.get("UDJAT_SECLISTS_DIR", "/usr/share/seclists"))
SECLISTS_LISTS = (
    "Discovery/Web-Content/common.txt",
    "Discovery/Web-Content/raft-small-words.txt",
    "Discovery/Web-Content/burp-parameter-names.txt",
    "Fuzzing/LFI/LFI-Jhaddix.txt",
)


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
    external: list[dict] = []
    for rel in SECLISTS_LISTS:
        path = SECLISTS_ROOT / rel
        if not path.is_file():
            continue
        try:
            with path.open(encoding="utf-8", errors="replace") as fh:
                n = sum(1 for line in fh
                        if line.strip() and not line.startswith("#"))
        except OSError as exc:
            log.warning("SecLists file unreadable %s: %s", path, exc)
            continue
        external.append({"name": f"seclists/{rel}", "path": str(path),
                         "lines": n})
    out["seclists"] = external
    return out


def resolve(names: list[str]) -> list[Path]:
    """Validate operator-chosen names (local library or installed SecLists)."""
    base = WORDLISTS_DIR.resolve()
    seclists_base = SECLISTS_ROOT.resolve()
    out: list[Path] = []
    for name in names:
        if name.startswith("seclists/"):
            rel = name.split("/", 1)[1]
            candidate = (SECLISTS_ROOT / rel).resolve()
            if seclists_base not in candidate.parents:
                raise ValueError(f"wordlist escapes SecLists: {name!r}")
        else:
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
