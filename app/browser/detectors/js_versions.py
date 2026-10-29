"""FX3 — JavaScript library inventory + local CVE range check.

Two evidence grades, kept strictly apart in the finding:

* ``runtime`` — the library exposed its own version object on ``window``
  (jQuery.fn.jquery, Vue.version, lodash._.VERSION, ...).  High confidence.
* ``source`` — only the script URL looks like ``jquery-1.12.4.min.js``.  The
  filename can be renamed, so a source-only match is medium confidence and the
  evidence says so.

The CVE data is a local, human-curated YAML file (``app/browser/cve-db.yaml``)
with ranges in PEP 440 syntax.  No feed, no network, no target-specific entry.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from app.browser.detectors.base import Candidate, Detector, Finding, Probe
from app.browser.manager import Observation

RUNTIME_LABELS = {
    "jquery": "jQuery",
    "bootstrap": "Bootstrap",
    "angular": "AngularJS",
    "vue": "Vue",
    "lodash": "Lodash",
    "react": "React",
    "moment": "Moment.js",
    "dompurify": "DOMPurify",
    "backbone": "Backbone.js",
    "ember": "Ember.js",
}

# /path/jquery-1.12.4.min.js, /vendor/lodash.4.17.15.js, ...
_SOURCE_RE = re.compile(
    r"/([A-Za-z][A-Za-z0-9_.-]{1,30}?)[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js(?:\?|$)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CveEntry:
    cve: str
    affects: str
    severity: str
    summary: str
    reference: str


def _normalise(name: str) -> str:
    name = name.lower()
    for suffix in ("-min", ".min", "_min"):
        name = name.replace(suffix, "")
    return name.replace("jquery-ui", "jqueryui").replace("jquery", "jquery")


def load_cve_db(path: Path) -> dict[str, list[CveEntry]]:
    if not path.exists():
        raise FileNotFoundError(f"CVE database not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    libraries = raw.get("libraries") or {}
    if not isinstance(libraries, dict):
        raise ValueError("cve-db: libraries must be a mapping")
    out: dict[str, list[CveEntry]] = {}
    for name, block in libraries.items():
        entries = (block or {}).get("entries") or []
        parsed: list[CveEntry] = []
        for item in entries:
            if not isinstance(item, dict):
                raise ValueError(f"cve-db: {name} entry must be a mapping")
            missing = {"cve", "affects", "severity", "summary", "reference"} - set(item)
            if missing:
                raise ValueError(f"cve-db: {name} entry missing {sorted(missing)}")
            parsed.append(CveEntry(
                cve=str(item["cve"]),
                affects=str(item["affects"]),
                severity=str(item["severity"]),
                summary=str(item["summary"]),
                reference=str(item["reference"]),
            ))
        out[str(name).lower()] = parsed
    return out


def matching_cves(version: str, entries: list[CveEntry]) -> list[CveEntry]:
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    from packaging.version import InvalidVersion, Version

    try:
        parsed = Version(version)
    except InvalidVersion:
        return []
    hits: list[CveEntry] = []
    for entry in entries:
        try:
            spec = SpecifierSet(entry.affects)
        except InvalidSpecifier:
            continue
        if parsed in spec:
            hits.append(entry)
    return hits


def source_versions(scripts: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for url in scripts:
        match = _SOURCE_RE.search(url)
        if not match:
            continue
        name = _normalise(match.group(1))
        found.setdefault(name, match.group(2))
    return found


class JsVersionsDetector(Detector):
    name = "js_versions"
    category = "INFO"
    needs_params = False

    def __init__(self, cve_db: dict[str, list[CveEntry]] | None = None):
        self.cve_db = cve_db or {}

    def probes(self, candidate: Candidate) -> list[Probe]:
        return [Probe(
            detector=self.name,
            candidate_url=candidate.url,
            url=candidate.url,
            token="",
            note="inventory only: no parameter is touched",
        )]

    def evaluate_many(self, probe: Probe, obs: Observation) -> list[Finding]:
        runtime = {str(k).lower(): str(v) for k, v in (obs.snapshot.get("runtime") or {}).items()}
        source = source_versions([str(s) for s in (obs.snapshot.get("scripts") or [])])
        findings: list[Finding] = []
        for lib, entries in self.cve_db.items():
            version = runtime.get(lib)
            grade = "runtime"
            if not version:
                version = source.get(lib)
                grade = "source"
            if not version:
                continue
            hits = matching_cves(version, entries)
            if not hits:
                continue
            label = RUNTIME_LABELS.get(lib, lib)
            evidence = [
                f"{label} {version} detected from {grade} "
                + ("(version object exposed on window)" if grade == "runtime"
                   else "(inferred from script URL, may be renamed)"),
            ]
            for hit in hits:
                evidence.append(f"{hit.severity.upper()} {hit.cve}: {hit.summary} "
                                f"(affects {hit.affects}) — {hit.reference}")
            findings.append(Finding(
                detector=self.name,
                category=self.category,
                url=probe.candidate_url,
                param=lib,
                source=("window runtime version" if grade == "runtime"
                        else "script src filename"),
                sink=f"{label} {version}",
                evidence=tuple(evidence),
                confidence="high" if grade == "runtime" else "medium",
            ))
        return findings

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        runtime = obs.snapshot.get("runtime") or {}
        if runtime:
            return "runtime versions seen: " + ", ".join(
                f"{k}={v}" for k, v in sorted(runtime.items()) if k in self.cve_db
            ) + " (no CVE range matched)"
        return "no runtime version object and no versioned script filename matched"


def build_detector(cve_db_path: Path) -> JsVersionsDetector:
    return JsVersionsDetector(load_cve_db(cve_db_path))
