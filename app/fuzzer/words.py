"""Wordlist manager: inventory by vuln class + merge/dedupe for jobs.

Library layout (seeded at build; extend freely on Kali with SecLists):
    wordlists/dirs/*.txt  wordlists/params/*.txt  wordlists/xss/*.txt
    wordlists/sqli/*.txt  wordlists/lfi/*.txt     wordlists/custom/*.txt
    wordlists/backups/*.txt (backup-file names: .bak/.old/.swp/.git/...)

The operator picks MULTIPLE lists per job; ``merge()`` dedupes them into the
one file ffuf (or the fallback prober) actually consumes.  An installed
SecLists tree is offered as a second, read-only library: the operator selects
``seclists/<relative path>`` and the file is read in place, never copied into
the project.  ``merge()`` can also sort the result and keep/drop lines by a
regular expression, so one job can combine a local seed list with a large
SecLists payload list without hand-editing either.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path

from app.config import WORDLISTS_DIR

log = logging.getLogger(__name__)

CLASSES = ("dirs", "params", "xss", "sqli", "lfi", "backups", "custom",
           "seclists")
# Optional host library, discovered at runtime. Nothing is copied into the
# project: operators may have SecLists installed system-wide (Kali package).
SECLISTS_ROOT = Path(os.environ.get("UDJAT_SECLISTS_DIR", "/usr/share/seclists"))
#: Always offered first, even if the tree is large or partially installed.
SECLISTS_LISTS = (
    "Discovery/Web-Content/common.txt",
    "Discovery/Web-Content/raft-small-words.txt",
    "Discovery/Web-Content/burp-parameter-names.txt",
    "Fuzzing/LFI/LFI-Jhaddix.txt",
    "Fuzzing/XSS/XSS-Jhaddix.txt",
    "Fuzzing/SQLi/Generic-SQLi.txt",
    "Fuzzing/command-injection-commix.txt",
    "Fuzzing/XXE-Fuzzing.txt",
    "Fuzzing/template-engines-expression.txt",
)
#: Directories scanned for the picker.  Passwords/ is deliberately absent:
#: this tool does not spray credentials, and listing it invites it.
SECLISTS_DIRS = ("Fuzzing", "Discovery/Web-Content", "Usernames")
SECLISTS_MAX_FILES = 200
SECLISTS_MAX_BYTES = 8_000_000
#: Operator-added lists are named ``custom-<slug>.txt``.  The prefix is what
#: makes deletion safe: a built-in seed list can never be removed from the UI.
CUSTOM_PREFIX = "custom-"
CUSTOM_MAX_BYTES = 2_000_000
CUSTOM_MAX_LINES = 200_000


def _count_lines(path: Path) -> int:
    """Visible word count: blank lines and ``#`` comments are not words."""
    with path.open(encoding="utf-8", errors="replace") as handle:
        return sum(1 for line in handle
                   if line.strip() and not line.startswith("#"))


def _entry(name: str, path: Path) -> dict:
    try:
        lines = _count_lines(path)
    except OSError as exc:
        log.warning("wordlist unreadable %s: %s", path, exc)
        return {"name": name, "path": str(path), "lines": 0,
                "custom": path.name.startswith(CUSTOM_PREFIX)}
    return {"name": name, "path": str(path), "lines": lines,
            "custom": path.name.startswith(CUSTOM_PREFIX)}


def list_wordlists() -> dict[str, list[dict]]:
    """{class: [{name, path, lines}]} — unreadable files are skipped, not fatal."""
    out: dict[str, list[dict]] = {}
    for cls in CLASSES:
        if cls == "seclists":
            continue
        items: list[dict] = []
        directory = WORDLISTS_DIR / cls
        if directory.is_dir():
            for path in sorted(directory.glob("*.txt")):
                items.append(_entry(f"{cls}/{path.name}", path))
        out[cls] = items
    out["seclists"] = seclists_inventory()
    return out


def seclists_inventory(root: Path | None = None) -> list[dict]:
    """The installed SecLists files this tool may use, in a stable order.

    The curated names come first (so the picker is useful before the scan
    reaches the long tail), then every ``*.txt`` under the declared
    directories.  Huge wordlists are still listed — the size is shown — but
    the line count is bounded by ``SECLISTS_MAX_BYTES`` to keep the page fast.
    """
    base = Path(root) if root is not None else SECLISTS_ROOT
    if not base.is_dir():
        return []
    seen: dict[str, dict] = {}
    for rel in SECLISTS_LISTS:
        path = base / rel
        if path.is_file():
            seen[str(path.resolve())] = _entry(f"seclists/{rel}", path)
    count = len(seen)
    for directory in SECLISTS_DIRS:
        top = base / directory
        if not top.is_dir():
            continue
        for path in sorted(top.rglob("*.txt")):
            if count >= SECLISTS_MAX_FILES:
                return list(seen.values())
            try:
                if path.stat().st_size > SECLISTS_MAX_BYTES:
                    continue
            except OSError:
                continue
            key = str(path.resolve())
            if key in seen:
                continue
            rel = path.relative_to(base).as_posix()
            seen[key] = _entry(f"seclists/{rel}", path)
            count += 1
    return list(seen.values())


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


def default_dir_lists() -> list[str]:
    """Directory-discovery defaults: SecLists when installed, else the seed."""
    wanted = ("Discovery/Web-Content/common.txt",
              "Discovery/Web-Content/raft-small-words.txt")
    out = [f"seclists/{rel}" for rel in wanted
           if (SECLISTS_ROOT / rel).is_file()]
    return out or ["dirs/dirs.txt"]


def _slug(name: str) -> str:
    raw = re.sub(r"[^a-z0-9._-]+", "-", (name or "").strip().lower())
    raw = re.sub(r"-{2,}", "-", raw).strip("-._")
    return raw[:60]


def save_custom(cls: str, name: str, text: str, *, replace: bool = False) -> dict:
    """Create/replace an operator list under ``wordlists/<cls>/custom-*.txt``.

    Lines are trimmed, comments/blank lines dropped and duplicates removed in
    first-seen order, so the file on disk is already the payload the operator
    meant.  Raises ValueError with an operator-readable reason on bad input.
    """
    cls = (cls or "custom").strip().lower()
    if cls not in CLASSES or cls == "seclists":
        raise ValueError(f"unknown wordlist class {cls!r}")
    slug = _slug(name)
    if not slug:
        raise ValueError("wordlist needs a name (letters, digits, . _ -)")
    body = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    if len(body.encode("utf-8", errors="replace")) > CUSTOM_MAX_BYTES:
        raise ValueError(f"wordlist is larger than {CUSTOM_MAX_BYTES} bytes")
    seen: dict[str, None] = {}
    for line in body.splitlines():
        word = line.strip()
        if not word or word.startswith("#"):
            continue
        seen.setdefault(word, None)
        if len(seen) >= CUSTOM_MAX_LINES:
            raise ValueError(f"wordlist has more than {CUSTOM_MAX_LINES} "
                             "unique lines")
    if not seen:
        raise ValueError("wordlist has no payload lines")
    directory = WORDLISTS_DIR / cls
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{CUSTOM_PREFIX}{slug}.txt"
    if path.exists() and not replace:
        raise ValueError(f"{cls}/{path.name} already exists")
    path.write_text("\n".join(seen) + "\n", encoding="utf-8")
    return _entry(f"{cls}/{path.name}", path)


def delete_custom(cls: str, name: str) -> bool:
    """Delete one operator list; built-in seed files are never removable."""
    cls = (cls or "").strip().lower()
    if cls not in CLASSES or cls == "seclists":
        raise ValueError(f"unknown wordlist class {cls!r}")
    base = (WORDLISTS_DIR / cls).resolve()
    filename = Path(name or "").name
    if not filename.startswith(CUSTOM_PREFIX) or not filename.endswith(".txt"):
        raise ValueError("only custom-*.txt lists can be deleted")
    path = (base / filename).resolve()
    if path.parent != base or not path.is_file():
        return False
    path.unlink()
    return True


def merge_preview(names: list[str], *, sort: bool = False,
                  include: str | None = None, exclude: str | None = None,
                  sample: int = 12, cap: int = 200_000) -> dict:
    """Count what ``merge()`` would produce without writing a file.

    Reads the same sources and applies the same filters as the real merge, so
    the dashboard can show "12,431 unique from 18,902 lines, 6 duplicates"
    before the operator commits a job.  No network request is made here.
    """
    keep = compile_filter(include, "include filter")
    drop = compile_filter(exclude, "exclude filter")
    paths = resolve(names)
    seen: dict[str, None] = {}
    lines = duplicates = 0
    per_source: list[dict] = []
    capped = False
    for path in paths:
        try:
            handle = path.open(encoding="utf-8", errors="replace")
        except OSError as exc:
            log.warning("preview skipping unreadable %s: %s", path, exc)
            per_source.append({"name": path.name, "lines": 0, "kept": 0})
            continue
        local_lines = local_kept = 0
        with handle:
            for line in handle:
                word = line.strip()
                if not word or word.startswith("#"):
                    continue
                if keep is not None and not keep.search(word):
                    continue
                if drop is not None and drop.search(word):
                    continue
                local_lines += 1
                lines += 1
                if word in seen:
                    duplicates += 1
                    continue
                seen[word] = None
                local_kept += 1
                if len(seen) >= cap:
                    capped = True
                    break
        per_source.append({"name": path.name, "lines": local_lines,
                           "kept": local_kept})
        if capped:
            break
    ordered = sorted(seen) if sort else list(seen)
    return {"sources": len(paths), "lines": lines, "unique": len(seen),
            "duplicates": duplicates, "capped": capped,
            "sample": ordered[:max(0, min(sample, 100))],
            "per_source": per_source}


def compile_filter(pattern: str | None, label: str) -> re.Pattern | None:
    """Compile an optional include/exclude regex, or raise a clear error."""
    text = (pattern or "").strip()
    if not text:
        return None
    try:
        return re.compile(text)
    except re.error as exc:
        raise ValueError(f"{label} is not a valid regex: {exc}") from exc


def merge(paths: list[Path], dest: Path, cap: int = 200_000, *,
          sort: bool = False, include: str | None = None,
          exclude: str | None = None) -> int:
    """Merge + dedupe into ``dest``; optionally sort and filter by regex.

    Default order is the order words were first seen (the previous
    behaviour).  ``sort=True`` writes a sorted unique file.  ``include``
    keeps only matching words; ``exclude`` drops matching words; both are
    Python regexes searched anywhere in the line.  Returns the word count.
    """
    keep = compile_filter(include, "include filter")
    drop = compile_filter(exclude, "exclude filter")
    seen: dict[str, None] = {}
    reached_cap = False
    for path in paths:
        try:
            handle = path.open(encoding="utf-8", errors="replace")
        except OSError as exc:
            log.warning("skipping unreadable wordlist %s: %s", path, exc)
            continue
        with handle:
            for line in handle:
                word = line.strip()
                if not word or word.startswith("#"):
                    continue
                if keep is not None and not keep.search(word):
                    continue
                if drop is not None and drop.search(word):
                    continue
                seen.setdefault(word, None)
                if len(seen) >= cap:
                    log.warning("wordlist cap %d reached at %s", cap, path)
                    reached_cap = True
                    break
        if reached_cap:
            break
    ordered = sorted(seen) if sort else list(seen)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding="utf-8") as out:
        for word in ordered:
            out.write(word + "\n")
    return len(ordered)
