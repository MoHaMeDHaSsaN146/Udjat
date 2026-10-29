"""Corpus schema for the probabilistic disambiguation layer.

One line of `data/writeups/corpus.jsonl` is one confirmed evidence→class pair.
This module is the gate: anything that does not validate never reaches the
layer. The rules implemented here are the ones written down in
`docs/CONTRIBUTING-writeups.md`; when the two disagree, the document wins and
this file is the bug.

Two deliberate omissions:

- no `confidence` field — an entry is confirmed or it is absent. A hedge in the
  training signal is exactly the noise the layer is supposed to remove.
- no free-text `notes` — free text is where an unverified claim survives a
  review it should have failed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = 1
# Deliberately NOT under data/: that tree is gitignored runtime state, and the
# corpus is reviewed source material that must travel with the code.
CORPUS_PATH = Path(__file__).resolve().parent / "corpus.jsonl"

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_CWE = re.compile(r"^CWE-\d{1,4}$")
_EVIDENCE_MIN, _EVIDENCE_MAX = 40, 1200
# A discriminator is matched as a lowercase substring of the observation, so it
# is constrained to what a response actually contains: no uppercase, no leading
# or trailing space, nothing so short that it would fire on every route.
_DISCRIMINATOR = re.compile(r"^[a-z0-9][a-z0-9 _./:-]{1,47}$")

# A request line, a payload assignment, or a tool invocation in the evidence
# field means the author stored the action instead of the observation. These
# are rejected by review (§3) and caught here as a cheap second line of
# defence — deliberately narrow, because a false rejection is visible (the
# operator sees the entry refused) while a false acceptance is silent.
_ACTION_MARKERS = (
    re.compile(r"^\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP/", re.I),
    re.compile(r"\bcurl\s+-", re.I),
    re.compile(r"\bnmap\s+-", re.I),
    re.compile(r"\bsqlmap\s+-", re.I),
    re.compile(r"\bffuf\s+-", re.I),
)


class CorpusEntry(BaseModel):
    """One confirmed class assignment. Extra keys are refused, not ignored."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    class_: str = Field(alias="class")
    cwe: str | None = None
    title: str = Field(min_length=5, max_length=160)
    source_url: str
    source_kind: Literal["disclosure", "documentation", "advisory", "standard"]
    retrieved: str
    license: str = Field(min_length=1, max_length=80)
    evidence: str
    negative_control: str = Field(min_length=10, max_length=400)
    confirmed_by: Literal["human", "operator"]
    format: Literal["html", "markdown", "pdf", "text"]
    # Hand-written, per class, and only where a measured collision justified it.
    # Empty by default: a general "improvement" list would be an unmeasured
    # claim, while a list added after a named failure is an auditable one.
    discriminators: list[str] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _id_is_slug(cls, value: str) -> str:
        if not _SLUG.match(value):
            raise ValueError(f"id must be a kebab-case slug, got {value!r}")
        return value

    @field_validator("cwe")
    @classmethod
    def _cwe_shape(cls, value: str | None) -> str | None:
        if value is not None and not _CWE.match(value):
            raise ValueError(f"cwe must be CWE-<digits> or null, got {value!r}")
        return value

    @field_validator("source_url")
    @classmethod
    def _url_absolute(cls, value: str) -> str:
        if not re.match(r"^https?://[^\s]+$", value):
            raise ValueError("source_url must be an absolute http(s) URL")
        return value

    @field_validator("retrieved")
    @classmethod
    def _date_shape(cls, value: str) -> str:
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", value):
            raise ValueError("retrieved must be YYYY-MM-DD")
        return value

    @field_validator("evidence")
    @classmethod
    def _evidence_is_an_observation(cls, value: str) -> str:
        text = " ".join(value.split())
        if not _EVIDENCE_MIN <= len(text) <= _EVIDENCE_MAX:
            raise ValueError(
                f"evidence must be {_EVIDENCE_MIN}-{_EVIDENCE_MAX} chars "
                f"after whitespace collapse, got {len(text)}")
        for marker in _ACTION_MARKERS:
            if marker.search(text):
                raise ValueError(
                    "evidence looks like a request/payload/tool invocation, "
                    "not an observation — store what came back, not what was sent")
        return text

    @field_validator("discriminators")
    @classmethod
    def _discriminators_are_matchable(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        for item in value:
            if not _DISCRIMINATOR.match(item):
                raise ValueError(
                    f"discriminator {item!r} must be lowercase, 2-48 chars, "
                    "and contain no leading/trailing space")
            if item in seen:
                raise ValueError(f"duplicate discriminator {item!r}")
            seen.add(item)
        return value

    @property
    def label(self) -> str:
        return self.class_


class CorpusError(ValueError):
    """A corpus line is unusable; the message names the line and the reason."""


def parse_line(line: str, *, line_no: int = 0) -> CorpusEntry:
    try:
        raw = json.loads(line)
    except json.JSONDecodeError as exc:
        raise CorpusError(f"line {line_no}: not JSON ({exc})")
    if not isinstance(raw, dict):
        raise CorpusError(f"line {line_no}: expected an object")
    if "reject" in raw:
        raise CorpusError(f"line {line_no}: parser asked for rejection: {raw['reject']}")
    try:
        return CorpusEntry.model_validate(raw)
    except Exception as exc:  # pydantic ValidationError, message is precise
        raise CorpusError(f"line {line_no}: {exc}")


def load_corpus(path: Path | str | None = None,
                known_classes: set[str] | None = None
                ) -> tuple[list[CorpusEntry], list[str]]:
    """Read and validate the corpus. Returns (entries, errors).

    `known_classes` is the playbook id set. An entry pointing at a class that
    does not exist is an error, not a silent skip: a typo in `class` would
    otherwise remove that entry from the layer with no trace.
    """
    path = Path(path) if path is not None else CORPUS_PATH
    errors: list[str] = []
    entries: list[CorpusEntry] = []
    if not path.exists():
        return [], [f"corpus not found: {path}"]
    seen_ids: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()
    version_seen = False
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        if not version_seen:
            header = json.loads(line) if line.startswith("{") else {}
            if header.get("schema") is not None:
                version_seen = True
                if header["schema"] != SCHEMA_VERSION:
                    errors.append(
                        f"line {line_no}: schema {header['schema']} != "
                        f"{SCHEMA_VERSION} — re-review every entry")
                continue
        try:
            entry = parse_line(line, line_no=line_no)
        except CorpusError as exc:
            errors.append(str(exc))
            continue
        if entry.id in seen_ids:
            errors.append(f"line {line_no}: duplicate id {entry.id}")
            continue
        if known_classes is not None and entry.label not in known_classes:
            errors.append(
                f"line {line_no}: class {entry.label!r} is not in the playbook "
                "library")
            continue
        key = (entry.label, " ".join(entry.evidence.lower().split()))
        if key in seen_pairs:
            errors.append(f"line {line_no}: duplicate (class, evidence) pair")
            continue
        seen_ids.add(entry.id)
        seen_pairs.add(key)
        entries.append(entry)
    if not version_seen:
        errors.append(f"missing schema header (expected {{\"schema\": {SCHEMA_VERSION}}})")
    return entries, errors
