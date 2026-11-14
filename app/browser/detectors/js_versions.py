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

_VERSION = r"\d+\.\d+(?:\.\d+)?"
#: A build flavour between the version and the extension: .min, .slim.min, ...
_FLAVOUR = (r"(?:[.-](?:min|slim|packed|prod|production|esm|umd|cjs|es5|es6"
            r"|bundle|full))*")

#: Where a version can live in a script URL, most specific first. Measured on
#: the shapes that actually ship: the flat filename was the only one recognised,
#: so an npm path (jquery@3.6.0/dist/jquery.min.js), a version directory
#: (vue/2.6.14/vue.min.js) or a cache-busting query (jquery.min.js?ver=3.6.0)
#: all produced "no version" — and therefore no CVE check at all.
_SOURCE_PATTERNS = (
    # /js/jquery-1.12.4.min.js, /vendor/lodash.4.17.15.js, jquery-3.6.0.slim.min.js
    re.compile(rf"/([A-Za-z][\w.-]{{1,30}}?)[.-]({_VERSION}){_FLAVOUR}\.js(?:\?|$)",
               re.IGNORECASE),
    # npm/CDN: /jquery@3.6.0/dist/jquery.min.js, /@scope/pkg@1.2.3/index.js
    re.compile(rf"/@?([A-Za-z][\w.-]{{1,30}}?)@({_VERSION})(?:/|\?|$)", re.IGNORECASE),
    # version as a path segment: /vue/2.6.14/vue.min.js
    re.compile(rf"/([A-Za-z][\w.-]{{1,30}})/({_VERSION})/(?=[^/]*\.js(?:\?|$))",
               re.IGNORECASE),
)

#: ?v=1.2.3 next to an otherwise unversioned script name (WordPress does this).
_QUERY_VERSION = re.compile(r"[?&](?:v|ver|version)=(\d+\.\d+(?:\.\d+)?)",
                            re.IGNORECASE)
_SCRIPT_NAME = re.compile(
    rf"/([A-Za-z][\w.-]{{1,30}}?)"
    r"(?:[.-](?:min|slim|packed|bundle|prod|production|esm|umd|cjs))*\.js(?:\?|$)",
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


#: A flavour that belongs to a filename, not to a version: a bundled build can
#: report ``3.6.0.min`` or ``1.12.4-slim`` as its own version string.
_FLAVOUR_SUFFIX = re.compile(r"[-_.](?:min|slim|packed|prod|production|esm|umd)$",
                             re.IGNORECASE)


def parse_version(raw: str):
    """The comparable form of a version string, or ``None``.

    Measured against ``packaging`` before writing this: ``3.6.0.1``,
    ``1.2.3+build`` and ``2.0.0-rc.1`` are all **valid** PEP 440 — the audit
    that called them invalid was wrong. What ``Version()`` really refuses is a
    vendor suffix (``3.6.0-custom``, ``1.12.4-patched``) or a filename flavour
    that leaked into the string (``3.6.0.min``).

    The defect being fixed is not the parse, it is the silence: ``matching_cves``
    returned ``[]`` for an unparsable version, so a library carrying a known CVE
    was reported as clean. The flavour suffix is now stripped (it says nothing
    about ordering); anything still unparsable is reported by the detector
    instead of vanishing.
    """
    from packaging.version import InvalidVersion, Version

    text = str(raw or "").strip().lstrip("vV")
    if not text:
        return None
    for candidate in (text, _FLAVOUR_SUFFIX.sub("", text)):
        try:
            return Version(candidate)
        except InvalidVersion:
            continue
    return None


def matching_cves(version: str, entries: list[CveEntry]) -> list[CveEntry]:
    from packaging.specifiers import InvalidSpecifier, SpecifierSet

    parsed = parse_version(version)
    if parsed is None:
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


def _read_url(url: str) -> tuple[str, str] | None:
    """The (name, version) a single script URL declares, if any."""
    for pattern in _SOURCE_PATTERNS:
        match = pattern.search(url)
        if match:
            return match.group(1), match.group(2)
    query = _QUERY_VERSION.search(url)
    if query:
        name = _SCRIPT_NAME.search(url)
        if name:
            return name.group(1), query.group(1)
    return None


def source_versions(scripts: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for url in scripts:
        reading = _read_url(str(url))
        if not reading:
            continue
        name = _normalise(reading[0])
        if name:
            found.setdefault(name, reading[1])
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
            label = RUNTIME_LABELS.get(lib, lib)
            if parse_version(version) is None:
                # Silence here reads as "no known CVE". The library was
                # detected; what failed is our ability to order its version
                # against the ranges, and the report has to say which.
                findings.append(Finding(
                    detector=self.name,
                    category=self.category,
                    url=probe.candidate_url,
                    param=lib,
                    source=("window runtime version" if grade == "runtime"
                            else "script src filename"),
                    sink=f"{label} {version} (version not comparable)",
                    evidence=(
                        f"{label} {version} detected from {grade}, but the version "
                        "string cannot be ordered against the local CVE ranges "
                        "(PEP 440)",
                        "this is not a clean result: no CVE verdict was produced "
                        "for this library",
                        "the raw version is reported so the range check can be "
                        "done by hand",
                    ),
                    confidence="low",
                ))
                continue
            hits = matching_cves(version, entries)
            if not hits:
                continue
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
        return ("no runtime version object and no versioned script filename "
                "matched (nothing to compare against the CVE ranges)")


def build_detector(cve_db_path: Path) -> JsVersionsDetector:
    return JsVersionsDetector(load_cve_db(cve_db_path))
