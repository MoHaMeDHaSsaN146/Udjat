"""Shared Hard Rule 7 safety: the weapon-content denylist and lane gates.

`offline.py` (web-form lane) drops matching lines and counts them;
`miners.py` / `extractor.py` / `batch.py` (auto-saving lanes) refuse the
document and name the family. Extend WEAPON_PATTERNS and its negative
controls together — never one without the other.
"""

from __future__ import annotations

import re

# Concrete weapon-content denylist (name, pattern). The label is returned
# verbatim in refusal reasons, so keep it a stable machine token.
WEAPON_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("reverse-shell-devtcp", re.compile(r"/dev/tcp/\S+/\d+")),
    ("reverse-shell-bash-i", re.compile(r"\bbash\s+-i\b")),
    ("reverse-shell-powershell-iex", re.compile(r"(?i)\bIEX\b|Invoke-Expression|Invoke-Mimikatz")),
    ("reverse-shell-python", re.compile(r"(?i)\bsocket\b.{0,200}?\bsubprocess\b", re.DOTALL)),
    ("reverse-shell-php-fsock", re.compile(r"(?i)\bfsockopen\b")),
    ("netcat-exec", re.compile(r"(?i)\bnc(at)?\b[^\n]*(?:\s-[a-z]*e\b|\s--exec\b)")),
    ("downloader-pipe-shell", re.compile(r"(?i)\b(curl|wget)\b[^\n]*\|\s*(ba)?sh\b")),
    ("base64-pipe-shell", re.compile(r"base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh\b")),
    ("msfvenom", re.compile(r"(?i)\bmsfvenom\b")),
    ("msfconsole-exploit", re.compile(r"(?i)\bmsfconsole\b|^\s*use\s+exploit/", re.MULTILINE)),
    ("credential-dump", re.compile(r"(?i)\bmimikatz\b|secretsdump\.py|\bntdsutil\b")),
    ("sqlmap-exfil", re.compile(r"(?i)\bsqlmap\b[^\n]*--(dump|os-shell|os-pwn|os-cmd)\b")),
    ("commix-shell", re.compile(r"(?i)\bcommix\b[^\n]*--(os-cmd|shell)\b")),
]

# Human-facing fields screened on every lane (notes included: it is shown
# in the review form and promoted with the playbook).
_FIELD_ORDER = ("steps", "technique", "tool_hint", "notes")


def _is_weapon(text: str) -> str | None:
    """Name of the first denylist family matching, else None."""
    for name, rx in WEAPON_PATTERNS:
        if rx.search(text or ""):
            return name
    return None


def _values(pb) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for field in _FIELD_ORDER:
        value = getattr(pb, field, None)
        if field == "steps":
            out.extend((field, str(line)) for line in (value or []))
        elif value:
            out.append((field, str(value)))
    return out


def scan_playbook(pb) -> tuple[str, str] | None:
    """First (family, "field: preview") hit across human-facing fields."""
    for field, value in _values(pb):
        family = _is_weapon(value)
        if family:
            return family, f"{field}: {value.strip()[:200]}"
    return None


def assert_clean(pb) -> None:
    """Auto-saving gate: raise naming the family and the offending field.

    Used by miners (they must never emit weapon content) and batch lanes.
    """
    found = scan_playbook(pb)
    if found:
        family, preview = found
        raise ValueError(f"unsanitized {family} in draft {pb.id!r} ({preview})")


def sanitize_playbook(pb) -> dict:
    """Web-form lane: strip weapon lines/fields in place, return a report.

    A mostly-good draft is never wasted over one payload line: matching
    step/note lines are dropped, a matching technique is replaced with a
    neutral placeholder, and a matching tool_hint is cleared. The caller
    shows the counted banner.
    """
    dropped = 0
    families: list[str] = []

    if pb.steps:
        kept: list[str] = []
        for line in pb.steps:
            family = _is_weapon(line)
            if family:
                dropped += 1
                families.append(family)
                continue
            kept.append(line)
        pb.steps = kept or None

    if pb.technique and (family := _is_weapon(pb.technique)):
        dropped += 1
        families.append(family)
        pb.technique = ("Removed by the safety gate (weapon-family content: "
                        f"{family}); re-author the detection methodology.")

    if pb.tool_hint and (family := _is_weapon(pb.tool_hint)):
        dropped += 1
        families.append(family)
        pb.tool_hint = None

    if pb.notes:
        kept_notes: list[str] = []
        for line in pb.notes.splitlines():
            family = _is_weapon(line)
            if family:
                dropped += 1
                families.append(family)
                continue
            kept_notes.append(line)
        pb.notes = "\n".join(kept_notes).strip() or None

    return {"dropped": dropped, "families": sorted(set(families))}
