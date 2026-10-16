"""Offline assisted extractor (16.3): deterministic write-up parsing, no LLM.

Paste a write-up -> local heuristics fill a Playbook draft the operator
reviews and saves through the same review-before-save UI as the LLM path.
No network, no model, works with the LLM unconfigured (and offline).

Hard Rule 7 is enforced by construction, not intention: WEAPON_PATTERNS
is a concrete, tested denylist — any step/block matching it is dropped
(logged + counted, never imported). A draft full of weapon content still
parses (technique falls back to a capped head excerpt) because the
operator review screen is the safety net, not silence.
"""

from __future__ import annotations

import logging
import re

from app.ingestion.extractor import read_text_source
from app.playbook_engine import Playbook

log = logging.getLogger(__name__)

MAX_STEPS = 20
STEP_CAP = 2000
HINT_CAP = 300

# Concrete weapon-content denylist (name, pattern). Each family has a
# negative-control test proving it strips — extend the list AND the tests
# together, never one without the other.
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

# heading -> role. TEST roles feed steps; IMPACT feeds notes; anything
# describing exploitation purely as attack is NOT a steps source.
TEST_HEADING_RES = [
    re.compile(r"(?i)^\s*(how to test|testing|test procedure|steps? to reproduce|reproduction|verification|checklist|proof of concept|poc)\b"),
]
IMPACT_HEADING_RES = [
    re.compile(r"(?i)^\s*(impact|severity|risk|remediation|fix|recommendation)\b"),
]

# vuln-class keyword -> WSTG category (fixed mapping; first max wins ties
# by dict order, which is deliberate and deterministic).
VULN_KEYWORDS: dict[str, list[str]] = {
    "INPVAL": ["xss", "cross-site scripting", "sqli", "sql injection", "sqli",
               "lfi", "rfi", "traversal", "path traversal", "ssrf",
               "server-side request forgery", "xxe", "ssti",
               "template injection", "command injection", "os command",
               "code injection", "ldap injection", "xpath"],
    "AUTHN": ["authentication", "login bypass", "jwt", "oauth", "password",
              "brute force", "credential", "2fa", "otp", "mfa"],
    "SESS": ["session fixation", "session hijack", "cookie flag",
             "secure flag", "httponly", "samesite"],
    "AUTHZ": ["idor", "access control", "privilege escalation",
              "horizontal", "vertical privilege", "forced browsing"],
    "CONFIG": ["cors", "security headers", "csp", "hsts", "graphql",
               "open redirect", "http methods", "trace", "debug", "csrf"],
    "CRYPST": ["ssl", "tls", "cipher", "certificate", "crypto", "heartbleed",
               "weak encryption", "hash"],
    "CLIENT": ["clickjacking", "open redirect", "postmessage", "dom clobbering"],
    "INFO": ["information disclosure", "verbose error", "stack trace",
             "directory listing", "fingerprint"],
}

_HASH_HEADING_RE = re.compile(r"(?m)^\s{0,3}#{1,4}\s+(.+?)\s*$")
_UNDER_HEADING_RE = re.compile(r"(?m)^\s{0,3}(.+?)\s*\n\s{0,3}[-=]{3,}\s*$")
_FENCE_RE = re.compile(r"```(?:\w+)?\n(.*?)```", re.DOTALL)
_INDENT_RE = re.compile(r"(?m)^(?: {4}|\t)(.+)$")
_BULLET_RE = re.compile(r"^\s*(?:\d+[.)]|[-*+])\s+(.+)$")
_URL_RE = re.compile(r"https?://[^\s\"'`<>\\]+", re.IGNORECASE)
_HEADER_TOKEN_RE = re.compile(r"((?:X-[\w-]+|Authorization|Cookie|Set-Cookie|Origin|Referer|Content-Type|Host):\s*[^\s\"'`<>\\]+)", re.IGNORECASE)
_QUOTED_RE = re.compile(r'''"([^"\n]{4,200})"''')


def _is_weapon(text: str) -> str | None:
    """Name of the first denylist family matching, else None."""
    for name, rx in WEAPON_PATTERNS:
        if rx.search(text or ""):
            return name
    return None


def _sections(text: str) -> list[tuple[str, str]]:
    """Split into (heading, body) by markdown/underline headings.

    Heading-less lead text becomes ("", body). Deterministic.
    """
    marks: list[tuple[int, int, str]] = []
    for rx in (_HASH_HEADING_RE, _UNDER_HEADING_RE):
        for m in rx.finditer(text):
            marks.append((m.start(), m.end(), m.group(1).strip()))
    marks.sort()
    if not marks:
        return [("", text)]
    out: list[tuple[str, str]] = []
    if marks[0][0] > 0:
        out.append(("", text[:marks[0][0]]))
    for i, (start, end, heading) in enumerate(marks):
        stop = marks[i + 1][0] if i + 1 < len(marks) else len(text)
        out.append((heading, text[end:stop]))
    return out


def _body_lines(body: str) -> list[str]:
    return [l.strip() for l in body.splitlines() if l.strip()]


def _extract_steps(text: str) -> tuple[list[str], int]:
    """Steps from test-section lines (bullets preferred, then any line).

    Weapon lines are dropped and COUNTED (transparency in notes).
    Falls back to bullets anywhere, then to [] (caller excerpts technique).
    """
    steps: list[str] = []
    dropped = 0

    def take(lines: list[str]) -> None:
        nonlocal dropped
        for line in lines:
            if len(steps) >= MAX_STEPS:
                return
            if _is_weapon(line):
                dropped += 1
                continue
            if len(line) > STEP_CAP:
                line = line[:STEP_CAP]
            if line not in steps:
                steps.append(line)

    for heading, body in _sections(text):
        if any(rx.search(heading) for rx in TEST_HEADING_RES):
            lines = _body_lines(body)
            bulleted = [m.group(1).strip() for l in lines
                        if (m := _BULLET_RE.match(l))]
            take(bulleted or lines)
    if not steps:
        bulleted = []
        for _, body in _sections(text):
            for line in _body_lines(body):
                if (m := _BULLET_RE.match(line)):
                    bulleted.append(m.group(1).strip())
        take(bulleted)
    return steps, dropped


def _extract_hint(text: str) -> tuple[str | None, int]:
    """First fenced/indented code block that is NOT weapon content.

    Returns (hint, skipped_weapon_blocks). Single invocation only.
    """
    blocks = _FENCE_RE.findall(text)
    blocks += _INDENT_RE.findall(text)
    skipped = 0
    for block in blocks:
        first = next((l.strip() for l in block.splitlines() if l.strip()), "")
        if not first:
            continue
        if _is_weapon(block):
            skipped += 1
            continue
        return first[:HINT_CAP], skipped
    return None, skipped


def _classify(text: str) -> tuple[str, dict[str, int]]:
    """WSTG category by keyword hits (deterministic fixed order)."""
    low = text.lower()
    scores = {cat: sum(low.count(k) for k in keys)
              for cat, keys in VULN_KEYWORDS.items()}
    best = max(VULN_KEYWORDS, key=lambda c: scores[c])
    return (best if scores[best] > 0 else "INFO"), scores


def _indicator(text: str) -> str:
    """First URL, header token, or quoted error string — else head excerpt.

    Candidates living on a weapon line are skipped (the denylist already
    dropped that line from the steps — its attacker IP must not become
    the indicator either). Excerpt lines skip weapon lines and markdown
    markers for the same reason.
    """
    lines = text.splitlines()

    def line_of(pos: int) -> str:
        idx = text.count("\n", 0, pos)
        return lines[idx] if 0 <= idx < len(lines) else ""

    for rx in (_URL_RE, _HEADER_TOKEN_RE, _QUOTED_RE):
        for m in rx.finditer(text):
            candidate = (m.group(1) if m.lastindex else m.group(0))[:300]
            if not _is_weapon(line_of(m.start())):
                return candidate
    for line in lines:
        clean = re.sub(r"^#{1,4}\s+", "", line.strip())
        if clean and not _is_weapon(clean):
            return clean[:300]
    return "imported technique"


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60].strip("-")
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", slug or ""):
        slug = "imported-technique"
    return slug


def extract_offline(writeup_text: str) -> tuple[Playbook, dict]:
    """Deterministic parse -> (unstamped Playbook draft, report).

    No network, no model, no randomness: same input always yields the
    same draft. The caller stamps tier/source before saving.
    """
    text = read_text_source(writeup_text)
    steps, dropped = _extract_steps(text)
    hint, skipped_blocks = _extract_hint(text)
    category, _scores = _classify(text)
    sections = _sections(text)
    title = next((h for h, _ in sections if h), "")
    notes = [ln for h, b in sections for ln in _body_lines(b)
             if any(rx.search(h) for rx in IMPACT_HEADING_RES)][:8]
    technique = None
    if not steps:
        head = " ".join(_body_lines(text)[:3])[:500]
        technique = head or None
    pb = Playbook.model_validate({
        "id": _slug(title or text[:80]),
        "category": category,
        "trigger": {"indicator": _indicator(text), "context": None},
        "technique": technique,
        "steps": steps or None,
        "tool_hint": hint,
        "confidence": "low",
        "severity": None,
        "auto_try": False,
        "source": None,
        "notes": ("Offline parse: %d weapon line(s) and %d code block(s) "
                  "dropped by the denylist. Unreviewed heuristic — operator "
                  "must edit before saving. " % (dropped, skipped_blocks)
                  + " ".join(notes)[:800]) or None,
    })
    return pb, {"dropped_steps": dropped, "skipped_blocks": skipped_blocks,
                "category": category}
