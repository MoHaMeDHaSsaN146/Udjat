"""Prepend a SUPERSEDED header to each archived duplicate.

A YAML comment is the only marker that survives being moved out of the load
path without touching the schema (`extra="forbid"`), and it keeps the file
loadable if an operator ever moves it back.
"""
from pathlib import Path

HERE = Path("playbooks_drafts/superseded")
NOTES = {
    "broad-etcd-version-anonymous": (
        "cybergym-etcd-version-exposure",
        "same GET /version, same markers (etcdserver + etcdcluster), identical "
        "score (0.7957). Category AUTHN dropped: the observable is a version "
        "string, so the class is INFO; the mTLS rationale survives as step 4."),
    "broad-crossdomain-policy-wildcard": (
        "crossdomain-wildcard-trust-observation",
        "same GET /crossdomain.xml, same wildcard marker, identical score "
        "(0.7288). Its keywords/body_formats declarations were absorbed, and "
        "its CLIENT category replaced CONFIG in the survivor (WSTG-CLNT-08)."),
    "broad-graphql-field-suggestions": (
        "opencode4-graphql-suggestions",
        "same class and marker, identical score (0.5919); its GET request "
        "shape was absorbed as the first step of the survivor, whose own "
        "method is POST. Complementary, not redundant."),
    "broad-saml-metadata-public": (
        "r3-saml-metadata-exposure",
        "same GET /saml/metadata, same EntityDescriptor marker, identical "
        "score (0.8224). Its `entitydescriptor` keyword and its "
        "\"report the entity ID only\" restraint were absorbed."),
}

for path in sorted(HERE.glob("*.yaml")):
    stem = path.stem
    if stem not in NOTES:
        print(f"skip {path.name}: not in the merge list")
        continue
    survivor, why = NOTES[stem]
    header = (
        f"# SUPERSEDED 2026-10-26 -- merged into {survivor}.\n"
        f"# {why}\n"
        "#\n"
        "# Retained verbatim because AGENTS.md forbids deleting a playbook\n"
        "# without explicit operator approval. It is NOT loaded: the loader\n"
        "# globs playbooks_drafts/*.yaml and does not descend into subfolders.\n"
        "# Deleting it is a separate, operator-approved action. The full diff\n"
        "# and the per-band reasoning are in\n"
        "# labs/disambig/REPORT-2026-10-26-merges.md\n"
    )
    text = path.read_text(encoding="utf-8")
    if text.startswith("# SUPERSEDED"):
        print(f"skip {path.name}: already headed")
        continue
    path.write_text(header + text, encoding="utf-8")
    print(f"headed {path.name}")
