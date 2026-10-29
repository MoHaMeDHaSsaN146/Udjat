"""Emit one draft playbook per broad-batch scenario (56 files).

Every draft is INVENTED: it describes a plausible exposed service, not a real
CVE, not an advisory and not a write-up. The `source` and `notes` fields say so
on the face of the file, so nothing in the library can be mistaken for a
provenance claim it does not have.

The drafts are emitted from the scenario table (not hand-copied 56 times) so
the batch stays auditable: one place shows the indicator, the detection logic
and the keywords for every class, and the runner reads the same table.

    python labs/cybergym-broad/make_drafts.py [--write]

Without `--write` it only checks and prints what it would create.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
OUT = ROOT / "playbooks_drafts"
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("broad_scenarios",
                                               HERE / "scenarios.py")
_sc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_sc)

from app import playbook_engine as pe  # noqa: E402  (needs sys.path first)

SOURCE = ("synthetic: cybergym-broad 2026-10-27 "
          "(INVENTED scenario — not a CVE, not a write-up, no real report)")
PROVENANCE = (
    "PROVENANCE: input_kind=invented_scenario; batch=cybergym-broad-2026-10-27; "
    "no external source exists for this scenario and none is claimed. "
    "UNTESTED by any automated check — methodology only, never auto-run. "
    "Detection here is passive: one bounded GET, verdict from the served "
    "document, no payloads, no mutation."
)

# The scenario class decides the WSTG category; the class is what the reviewer
# sees, so the mapping is explicit rather than inferred.
CATEGORY = {
    "build leftover": "CONFIG",
    "dependency manifest": "INFO",
    "config backup": "CONFIG",
    "backup exposure": "CONFIG",
    "config exposure": "CONFIG",
    "cross-domain policy": "CLIENT",
    "API descriptor": "INFO",
    "API behaviour": "CLIENT",
    "legacy API": "INPVAL",
    "user enumeration": "IDENT",
    "token in URL": "SESS",
    "token in asset": "SESS",
    "session in URL": "SESS",
    "auth flow": "AUTHN",
    "auth scheme": "AUTHN",
    "federation metadata": "CONFIG",
    "version disclosure": "INFO",
    "method exposure": "CONFIG",
    "cache layer": "CONFIG",
    "internal host disclosure": "INFO",
    "admin console": "AUTHN",
    "debug console": "CONFIG",
    "debug endpoint": "CONFIG",
    "cloud misconfig": "CONFIG",
    "container/orchestration": "AUTHN",
    "CI/CD exposure": "CONFIG",
}

KEYWORD_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")

# Keywords that are ordinary vocabulary rather than evidence. A keyword is
# matched against the finding's prose tokens, so "git" or "docker" makes the
# draft fire on any page that mentions the product — measured: the git-head
# draft fired on `/.git/config` (a different class), the docker-engine draft
# fired on a registry `/v2/` ping, and the consul-catalog draft fired on
# `/v1/agent/self`. Each of those was a suggestion on a PRE-EXISTING lab, i.e.
# a false positive this batch would have shipped into someone else's project.
GENERIC_KEYWORDS = frozenset({
    "git", "docker", "consul", "catalog", "server", "api", "token", "env",
    "actuator", "settings", "entries", "refs", "head", "users", "projects",
    "production", "suggestions", "callback", "allow", "trace", "insert",
    "dump", "realm", "credentials", "config", "console", "admin",
})


def draft_id(scenario: dict) -> str:
    return f"broad-{scenario['id']}"


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render(scenario: dict) -> str:
    body_text = " ".join([scenario["indicator"], scenario["technique"],
                          " ".join(scenario["steps"])]).lower()
    lines = [
        f"id: {draft_id(scenario)}",
        f"category: {CATEGORY[scenario['cls']]}",
        "trigger:",
        f"  indicator: {_quote(scenario['indicator'])}",
        "confidence: low",
        "auto_try: false",
        "requires_second_confirmation: false",
        f"source: {_quote(SOURCE)}",
        f"notes: {_quote(PROVENANCE + ' Class: ' + scenario['cls'] + '. Stack: ' + scenario['stack'] + '.')}",
        "exclude: []",
        "steps:",
    ]
    lines += [f"- {_quote(step)}" for step in scenario["steps"]]
    # Keywords are kept for every draft. Dropping them for strong formats was
    # measured: it cost two scenarios (`session-id-in-url` and
    # `nexus-repository-browse`) and did NOT remove the `.git/config` false
    # positive, because that one comes from the single prose token "git" in the
    # indicator — which the draft cannot avoid saying. The FP is the engine's
    # one-shared-token = 0.53 behaviour, not a keyword problem.
    keywords = scenario["keywords"]
    lines += [
        "references: []",
        "tier: draft",
        "keywords: [" + ", ".join(_quote(k) for k in keywords) + "]",
    ]
    # An explicit format claim is the WHOLE claim: the matcher then stops
    # inferring other strong formats from product words in the same sentence.
    # Without it the git-head draft also claimed the sibling `git-config`
    # document, and the docker-engine draft claimed whatever a registry ping
    # names — both measured as suggestions on pre-existing labs.
    if scenario.get("fmt"):
        lines.append(f"body_formats: [{_quote(scenario['fmt'])}]")
    assert body_text  # the matcher reads this text as evidence
    return "\n".join(lines) + "\n"


def check() -> list[str]:
    """Problems that would make a draft unable to claim its own evidence."""
    problems = []
    for scenario in _sc.SCENARIOS:
        if scenario["cls"] not in CATEGORY:
            problems.append(f"{scenario['id']}: no category for {scenario['cls']!r}")
        for keyword in scenario["keywords"]:
            if not KEYWORD_RE.match(keyword):
                problems.append(f"{scenario['id']}: bad keyword {keyword!r}")
            # A format-backed draft anchors on its declared format; keywords
            # there are only loose words that match a sibling document (a git
            # config's fetch refspec contains "refs/heads", so the `heads`
            # keyword fired the HEAD draft on `.git/config`). Keywords are for
            # drafts that have no format to anchor on.
            if keyword in GENERIC_KEYWORDS and not scenario.get("fmt"):
                problems.append(
                    f"{scenario['id']}: keyword {keyword!r} is generic — it "
                    f"matches any page that mentions the product")
        fmt = scenario.get("fmt")
        if not fmt:
            continue
        phrases = pe.BODY_FORMATS.get(fmt, {}).get("phrases", ())
        text = " ".join([scenario["indicator"], scenario["technique"],
                         " ".join(scenario["steps"])]).lower()
        if not any(p in text for p in phrases):
            problems.append(
                f"{scenario['id']}: draft text names no phrase of format "
                f"{fmt!r} {phrases} — it could never claim body:{fmt}")
        # The fixture must actually satisfy its own format. A marker with a
        # stray quote (`"blobstore"` against `"blobStoreName"`) detects nothing,
        # and the scenario then scores from keywords alone — which is how the
        # Nexus case passed a first run while its format was never detected.
        if fmt not in pe.detect_body_formats(scenario["body"]):
            problems.append(
                f"{scenario['id']}: the fixture body does not detect format "
                f"{fmt!r} (got {pe.detect_body_formats(scenario['body'])})")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    problems = check()
    for problem in problems:
        print("PROBLEM", problem)
    if problems:
        return 1
    OUT.mkdir(exist_ok=True)
    written = 0
    for scenario in _sc.SCENARIOS:
        path = OUT / f"{draft_id(scenario)}.yaml"
        text = render(scenario)
        if args.write:
            path.write_text(text, encoding="utf-8")
            written += 1
        else:
            print(f"would write {path.name} ({len(text)} bytes)")
    print(f"{'wrote' if args.write else 'would write'} {written or len(_sc.SCENARIOS)} drafts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
