"""Write-up parsing: raw document in, separated sections out.

The corpus needs one thing from a write-up — the sentences that describe what
was *observed* — and it is surrounded by three kinds of text that must not
reach it: the request/payload, the exploitation steps, and the author's
commentary. Mixing them is the failure mode this module exists to prevent, so
the split is explicit and inspectable rather than a single "extract the
important part" pass.

Two axes, kept separate because conflating them was the first version's main
bug:

- **source** — where a line sits in the document (a `Summary` heading, a
  `Steps To Reproduce` heading, a fenced block, ...). Recorded in `by_source`.
- **kind** — what the sentence actually is (observation, step, payload,
  opinion). This decides the output bucket, and it is allowed to disagree with
  the source: a `How to Test` section routinely contains the one sentence that
  states the observable evidence, and a `Summary` routinely contains the
  author's opinion.

Rule-based and deterministic on purpose: the same document must produce the
same sections on every machine, so a corpus entry can be re-derived from its
source at review time. It is not a general document understander; the review
harness (`labs/disambig/parser_review.py`) measures where it is wrong instead
of claiming it is right.

Formats: markdown, html (copied or fetched), pdf (via pypdf), plain text, and
the HackerOne report shape, which is markdown with a fixed set of headings.
"""

from __future__ import annotations

import html as _html
import io
import re
from dataclasses import dataclass, field

SECTION_ALIASES = {
    "summary": "description",
    "description": "description",
    "overview": "description",
    "details": "description",
    "detail": "description",
    "background": "description",
    "vulnerability": "description",
    "vulnerability details": "description",
    "issue": "description",
    "finding": "description",
    "what happened": "description",
    "introduction": "description",
    "threats": "description",
    "test objectives": "description",
    "steps to reproduce": "steps",
    "steps to reproduction": "steps",
    "reproduction steps": "steps",
    "steps": "steps",
    "reproduce": "steps",
    "reproduction": "steps",
    "how to reproduce": "steps",
    "how to test": "steps",
    "testing": "steps",
    "test": "steps",
    "poc": "payload",
    "proof of concept": "payload",
    "proof-of-concept": "payload",
    "payload": "payload",
    "request": "payload",
    "http request": "payload",
    "exploit": "payload",
    "exploitation": "payload",
    "impact": "opinion",
    "security impact": "opinion",
    "business impact": "opinion",
    "analysis": "opinion",
    "discussion": "opinion",
    "root cause": "opinion",
    "recommendation": "opinion",
    "recommendations": "opinion",
    "remediation": "opinion",
    "fix": "opinion",
    "mitigation": "opinion",
    "references": "other",
    "reference": "other",
    "timeline": "other",
    "credit": "other",
    "thanks": "other",
    "appendix": "other",
    "tools": "other",
}

_HEADING_MD = re.compile(r"^(#{1,6})\s+(.*?)\s*#*$")
_HEADING_NUMBERED = re.compile(r"^\s*(?:\d+[.)]|[A-Z][.)])\s+(.{2,60})$")
_HEADING_BOLD = re.compile(r"^\s*\*\*(.{2,60})\*\*\s*:?\s*$")
_FENCE = re.compile(r"^\s*(```|~~~)")
_REQUEST_LINE = re.compile(
    r"^\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)\s+\S+(\s+HTTP/[\d.]+)?\s*$",
    re.I)
_RESPONSE_LINE = re.compile(r"^\s*HTTP/[\d.]+\s+\d{3}\b")
_TOOL_LINE = re.compile(
    r"^\s*(?:\$|>)?\s*(curl|wget|sqlmap|nmap|ffuf|nuclei|httpie|http|nc|openssl)\s+[-\w]",
    re.I)
_HEADER_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9-]{1,40}):\s*\S")
_NOISE = (
    re.compile(r"^\s*!\[[^\]]*\]\([^)]*\)\s*$"),          # image only
    re.compile(r"^\s*\[[^\]]*\]\([^)]*\)\s*$"),            # link only
    re.compile(r"^\s*\[[^\]]+\]:\s*\S+\s*$"),              # reference definition
    re.compile(r"^\s*\|.*\|\s*$"),                          # table row
    re.compile(r"^\s*[-*_]{3,}\s*$"),                       # rule
    re.compile(r"^\s*(?:<a\s|<img\s|<div)", re.I),          # raw html fragments
    re.compile(r"^\s*(?:Table of Contents|Contents|Skip to)\b", re.I),
)

_OPINION_CUES = (
    r"\bi (?:think|believe|feel|suspect|guess|assume|was surprised)\b",
    r"\bin my opinion\b", r"\bimho\b", r"\bimo\b", r"\bpersonally\b",
    r"\bprobably\b", r"\bperhaps\b", r"\bmaybe\b", r"\bseems? to\b",
    r"\bappears? to be (?:a|an|the)?\s*(?:bug|issue|problem)\b",
    r"\bunfortunately\b", r"\bthankfully\b", r"\binterestingly\b",
    r"\b(?:huge|critical|severe|serious) (?:issue|problem|bug|impact)\b",
    r"\bshould (?:be|have been) (?:fixed|patched|reported)\b",
    r"\bbounty\b", r"\btriager?\b", r"\bworth (?:reporting|noting)\b",
)
# Sentences that describe an action the reader performs are documentation, not
# observations, even when they contain a cue like "displays".
_INSTRUCTION_CUES = (
    r"\bto (?:display|show|enable|disable|configure|install|run|use|see)\b",
    r"\byou (?:can|may|should|must|will need)\b",
    r"\b(?:click|select|choose|navigate|run the following|use the following)\b",
    r"\bsee (?:the|our|below)\b", r"\bcheck out\b", r"\blearn more\b",
    r"\bfollow(?:ing)? (?:the )?(?:steps|instructions)\b",
)
_EVIDENCE_CUES = (
    r"\breturns?\b", r"\bresponds?\b", r"\bresponse\b", r"\bstatus(?:\s+code)?\b",
    r"\bheader\b", r"\bbody\b", r"\bcontains?\b", r"\bdiscloses?\b",
    r"\bexposes?\b", r"\bleaks?\b", r"\bdisplays?\b", r"\bserves?\b",
    r"\boutputs?\b", r"\blists?\b", r"\breveals?\b",
    r"\bHTTP/[\d.]+", r"\b[1-5]\d{2}\b",
    r"\bcontent-type\b", r"\bserver:\b", r"\bx-powered-by\b",
    r"\bvisible\b", r"\brendered\b", r"\bshown\b", r"\bemits?\b",
    r"\baccessible (?:at|on)\b", r"\bavailable at\b", r"\bserved (?:as|at|from)\b",
)
_STEP_CUES = (
    r"^\s*(?:\d+[.)]|[-*])\s+(?:Then|Next|First|Finally|Navigate|Send|Open|Run|Visit|Request|Click|Go to|Enter|Submit|Start|Add|Set|Use)\b",
    r"\bfirst,\b", r"\bnext,\b", r"\bfinally,\b", r"\bto reproduce\b",
    r"\bnavigate to\b", r"\bsend (?:a|an|the)\b",
)
_PAYLOAD_CUES = (
    r"%2e|%2f|%00|%252e",
    r"<script",
    r"'\s*or\s*'?1'?\s*=\s*'?1",
    r"\bunion\s+(?:all\s+)?select\b",
    r"\bsleep\(\s*\d",
    r"\$\{[^}]+\}",
    r"\{\{[^}]+\}\}",
    r"--\s*(?:$|#)",
)

_OPINION_RE = re.compile("|".join(_OPINION_CUES), re.I)
_EVIDENCE_RE = re.compile("|".join(_EVIDENCE_CUES), re.I)
_INSTRUCTION_RE = re.compile("|".join(_INSTRUCTION_CUES), re.I)
_STEP_RE = re.compile("|".join(_STEP_CUES), re.I | re.M)
_PAYLOAD_RE = re.compile("|".join(_PAYLOAD_CUES), re.I)
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])")
_URL_RE = re.compile(r"https?://|www\.", re.I)
# An observation names something concrete: a path, a status code, a header,
# a file extension, or a quoted literal. Without this, every documentation
# sentence containing "outputs"/"displays" is read as evidence — measured on
# the first pass: 455 "evidence" sentences on the Docker registry API page.
_CONCRETE_RE = re.compile(
    r"(?:^|\s)/[A-Za-z0-9_.~/-]{1,80}"          # a path
    r"|\b[1-5]\d{2}\b"                          # a status code
    r"|\b[A-Za-z][A-Za-z0-9-]{1,30}:\s"         # a header / field
    r"|\.[a-z]{2,5}\b"                          # a file extension
    r"|\"[^\"]{2,40}\"|'[^']{2,40}'"            # a quoted literal
    # or names a piece of response structure. Without this the rule drops real
    # observations such as "the page lists every job": there is no path or
    # status code in that sentence, only a named artifact.
    r"|\b(?:page|table|listing|list|file|document|json|xml|yaml|html|"
    r"form|endpoint|directory|body)\b",
    re.I,
)
# A heading the alias table does not know still ends the previous section: an
# unknown heading is a boundary, never content.
_ANY_HEADING = re.compile(r"^(#{1,6})\s+\S")
_HTML_HEADING_MARK = "\u00a7 "  # sentinel written by html_to_text for <h1..h6>


@dataclass
class Sections:
    """Separated document text. `evidence` is the only field the corpus uses."""

    evidence: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)
    payload: list[str] = field(default_factory=list)
    opinion: list[str] = field(default_factory=list)
    other: list[str] = field(default_factory=list)
    by_source: dict[str, int] = field(default_factory=dict)
    dropped: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"evidence": self.evidence, "steps": self.steps,
                "payload": self.payload, "opinion": self.opinion,
                "other": self.other, "by_source": self.by_source,
                "dropped": self.dropped}


def html_to_text(raw: str) -> str:
    raw = re.sub(r"<(script|style|nav|footer|header|aside|title)[^>]*>.*?</\1>", " ", raw,
                 flags=re.I | re.S)
    # Headings must survive as headings: mark them before the tags are dropped,
    # otherwise an <h2> is indistinguishable from a paragraph and every section
    # boundary in the document disappears.
    raw = re.sub(r"<h([1-6])[^>]*>(.*?)</h\1>",
                 lambda m: "\n" + _HTML_HEADING_MARK + re.sub(r"<[^>]+>", "", m.group(2)) + "\n",
                 raw, flags=re.I | re.S)
    raw = re.sub(r"</?(?:p|div|br|li|tr|h[1-6]|section|article|pre|blockquote|dd|dt|table)[^>]*>",
                 "\n", raw, flags=re.I)
    raw = re.sub(r"<[^>]+>", " ", raw)
    text = _html.unescape(raw)
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def pdf_to_text(data: bytes) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:
        raise RuntimeError("PDF parsing needs 'pypdf' (already in requirements.txt)")
    reader = PdfReader(io.BytesIO(data))
    return "\n".join((page.extract_text() or "") for page in reader.pages)


def _canonical_heading(line: str) -> str | None:
    text = line.strip()
    if text.startswith(_HTML_HEADING_MARK):
        text = text[len(_HTML_HEADING_MARK):].strip()
    if not text or len(text) > 80:
        return None
    md = _HEADING_MD.match(text)
    if md:
        text = md.group(2)
    else:
        bold = _HEADING_BOLD.match(text)
        if bold:
            text = bold.group(1)
        else:
            num = _HEADING_NUMBERED.match(text)
            if num:
                text = num.group(1)
    key = re.sub(r"[^a-z0-9 ]+", "", text.strip().lower()).strip()
    return SECTION_ALIASES.get(key)


def _looks_like_heading(line: str) -> bool:
    """A heading the alias table does not know. It still ends a section."""
    text = line.strip()
    return bool(text.startswith(_HTML_HEADING_MARK)
                or _ANY_HEADING.match(text)
                or _HEADING_BOLD.match(text))


def _is_noise(line: str) -> bool:
    return any(pattern.match(line) for pattern in _NOISE)


def _blocks(text: str) -> list[tuple[str | None, list[str]]]:
    out: list[tuple[str | None, list[str]]] = []
    current: str | None = None
    buf: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if _FENCE.match(line):
            in_fence = not in_fence
            buf.append(line)
            continue
        if not in_fence:
            section = _canonical_heading(line)
            if section is not None:
                if buf:
                    out.append((current, buf))
                current, buf = section, []
                continue
            if _looks_like_heading(line):
                if buf:
                    out.append((current, buf))
                current, buf = None, []
                continue
        buf.append(line)
    if buf:
        out.append((current, buf))
    return out


def _fence_kind(body: list[str], source: str | None) -> str:
    """What a fenced/indented block is: payload, evidence, or an example."""
    content = [line.strip() for line in body if line.strip()]
    if not content:
        return "other"
    head = content[0]
    if _REQUEST_LINE.match(head) or _TOOL_LINE.match(head):
        return "payload"
    if _RESPONSE_LINE.match(head):
        return "evidence"
    # A block that is mostly prose is prose, whatever section it sits in: a
    # README's fenced example often opens with a command and continues with
    # paragraphs, and calling the whole block "payload" buried 240 lines of
    # prose in the payload bucket on the first pass.
    prose = [line for line in content
             if len(line) > 60 and (". " in line or line.endswith("."))]
    if len(prose) >= 2:
        return "other"
    if source == "payload":
        return "payload"
    joined = " ".join(content)
    if _PAYLOAD_RE.search(joined) and len(content) <= 6:
        return "payload"
    return "other"


def _looks_like_data(line: str) -> bool:
    """Inside a `Payload`/`Request` section, only data is payload.

    A heading called "Payload" often introduces an explanation of what a
    payload *is* (the WSTG JWT page does exactly that). Treating the whole
    section as payload buried 91 lines of prose in the payload bucket on the
    first run of this parser.
    """
    text = line.strip()
    if not text:
        return False
    if text[0] in "{[<" or text.startswith("HTTP/"):
        return True
    if _HEADER_LINE.match(text) and len(text.split()) <= 8:
        return True
    if _PAYLOAD_RE.search(text):
        return True
    return bool(re.match(r"^[\w.-]+\s*=\s*\S", text))


def split(text: str) -> Sections:
    out = Sections()
    in_fence = False
    fence: list[str] = []
    fence_source: str | None = None

    def close_fence() -> None:
        nonlocal fence
        kind = _fence_kind(fence, fence_source)
        body = [line.strip() for line in fence if line.strip()
                and not _FENCE.match(line.strip())]
        target = {"payload": out.payload, "evidence": out.evidence,
                  "other": out.other}[kind]
        target.extend(body)
        fence = []

    for source, lines in _blocks(text):
        for line in lines:
            stripped = line.strip()
            if _FENCE.match(stripped):
                if in_fence:
                    close_fence()
                else:
                    fence_source = source
                in_fence = not in_fence
                continue
            if in_fence:
                fence.append(stripped)
                continue
            if not stripped or _is_noise(stripped):
                continue
            key = source or "other"
            out.by_source[key] = out.by_source.get(key, 0) + 1

            if _REQUEST_LINE.match(stripped) or _TOOL_LINE.match(stripped):
                out.payload.append(stripped)
                continue
            if _RESPONSE_LINE.match(stripped):
                out.evidence.append(stripped)
                continue
            if source == "payload" and _looks_like_data(stripped):
                out.payload.append(stripped)
                continue
            if source == "steps":
                out.steps.append(stripped)
                continue
            if source == "opinion":
                out.opinion.append(stripped)
                continue
            if _STEP_RE.match(stripped) and len(stripped) < 220:
                out.steps.append(stripped)
                continue
            for sentence in _SENTENCE.split(stripped):
                sentence = sentence.strip(" -*\t")
                if len(sentence) < 20:
                    continue
                if sentence.endswith(":"):
                    # introduces a block; the block carries the content
                    out.other.append(sentence)
                    continue
                if _PAYLOAD_RE.search(sentence):
                    out.payload.append(sentence)
                    out.dropped["payload-in-prose"] = out.dropped.get(
                        "payload-in-prose", 0) + 1
                elif _OPINION_RE.search(sentence):
                    out.opinion.append(sentence)
                    out.dropped["opinion-in-prose"] = out.dropped.get(
                        "opinion-in-prose", 0) + 1
                elif _URL_RE.search(sentence):
                    out.other.append(sentence)
                elif _INSTRUCTION_RE.search(sentence):
                    out.other.append(sentence)
                elif _EVIDENCE_RE.search(sentence) and _CONCRETE_RE.search(sentence):
                    out.evidence.append(sentence)
                else:
                    out.other.append(sentence)
    if in_fence and fence:
        close_fence()
    return out


def parse_document(raw: str | bytes, fmt: str) -> Sections:
    if fmt == "pdf":
        if not isinstance(raw, (bytes, bytearray)):
            raise TypeError("pdf input must be bytes")
        text = pdf_to_text(bytes(raw))
    else:
        text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else raw
        if fmt == "html":
            text = html_to_text(text)
    return split(text)


def evidence_text(sections: Sections, limit: int = 1200) -> str:
    """Join evidence sentences, preserving source order, up to `limit` chars."""
    out: list[str] = []
    used = 0
    for sentence in sections.evidence:
        if used + len(sentence) + 1 > limit:
            break
        out.append(sentence)
        used += len(sentence) + 1
    return " ".join(out)
