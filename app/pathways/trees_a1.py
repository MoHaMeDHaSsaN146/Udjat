"""Batch A1 — first conversion batch (PD-10 class A).

Twelve fixture-backed detectors.  No detector without a fixture is included:
``graphql_depth_probe`` stays a gap until it has a real fixture (operator Q5).
Every tree is role/mechanism based: no parameter, header, field or cookie name
appears anywhere.

Provenance is at detector level (``corpus:<detector>``) on purpose: the article
ids and per-location merge are produced by the importer on Kali, which is where
the 153 fixtures can be read.  Building article-level sources here would be a
guess, and this batch is not allowed to guess.
"""
from __future__ import annotations

from app.pathways.model import Oracle, Pathway, PathTree, Step

ADDED = "2026-11-30"


def _o(kind: str, control: str = "baseline-clean",
       accept: tuple[str, ...] = ()) -> Oracle:
    return Oracle(kind=kind, control=control, accept=accept)


def _path(*steps: Step) -> list[Step]:
    return list(steps)


def _tree(tree_id: str, family: str, detector: str, steps: list[Step],
          emit: dict | None = None) -> PathTree:
    tree = PathTree(family=family, id=tree_id)
    tree.insert(Pathway(
        family=family, source=f"corpus:{detector}", steps=steps,
        verdict="candidate", emit=emit or {"name": "finding"}, added_at=ADDED))
    return tree.lint()


# ---------------------------------------------------------------------------
# 1. Error disclosure — three attempt nodes merge on one vocabulary node.
# ---------------------------------------------------------------------------

_VERBOSE_ACCEPT = ("mysql", "postgresql", "mssql", "oracle", "sqlite",
                   "db2", "msaccess", "framework-trace")


def _verbose_step(mechanism: str, transport: str) -> Step:
    return Step(
        role="query-syntax", transport=transport, mechanism=mechanism,
        oracle=_o("error-signature", "baseline-clean",
                  ("dbms-error", "stack-trace")),
        preconditions=("scalar-value",), cost_requests=2)


_VERBOSE_VOCAB = Step(
    role="query-syntax", transport="inherited", mechanism="read-only",
    oracle=_o("vocabulary-read", "same-response", _VERBOSE_ACCEPT),
    produces=("parser-error-vocabulary",), cost_requests=0)


def _verbose_error() -> PathTree:
    tree = PathTree(family="error-disclosure", id="verbose_error_disclosure")
    for source, step in (
            ("corpus:verbose_error_probe/non-numeric-query",
             _verbose_step("non-numeric", "query")),
            ("corpus:verbose_error_probe/quote-query",
             _verbose_step("quote-break", "query")),
            ("corpus:verbose_error_probe/non-numeric-json",
             _verbose_step("non-numeric", "json-body"))):
        tree.insert(Pathway(family="error-disclosure", source=source,
                            steps=[step, _VERBOSE_VOCAB], verdict="candidate",
                            emit={"name": "dbms-family"}, added_at=ADDED))
    return tree.lint()


# ---------------------------------------------------------------------------
# 2-12. Single-oracle trees, one node each.
# ---------------------------------------------------------------------------

def _serialized() -> PathTree:
    return _tree(
        "serialized_object_surface", "deserialization-exposure",
        "serialized_blob_probe",
        _path(Step(
            role="response-surface", transport="query",
            mechanism="presence-signature",
            oracle=_o("signature-presence", "no-signature",
                      ("java", "dotnet", "php", "python", "ruby", "node",
                       "yaml")),
            preconditions=("response-document",),
            produces=("deserialization-surface",), cost_requests=1)))


def _debug_surface() -> PathTree:
    return _tree(
        "management_surface", "operational-surface-exposure",
        "debug_surface_probe",
        _path(Step(
            role="response-surface", transport="path-segment",
            mechanism="path-enumeration",
            oracle=_o("signature-presence", "application-html",
                      ("actuator-env", "pprof", "debug-vars", "profiler",
                       "server-status")),
            preconditions=("declared-route",),
            produces=("route-inventory",),
            optional_consumes=("internal-network-reach",),
            cost_requests=20)))


def _config_disclosure() -> PathTree:
    return _tree(
        "config_disclosure", "configuration-exposure",
        "config_disclosure_probe",
        _path(Step(
            role="response-surface", transport="path-segment",
            mechanism="presence-signature",
            oracle=_o("structure-present", "random-sibling-html",
                      ("json", "yaml", "properties", "ini")),
            preconditions=("declared-route",),
            produces=("credential-material",), cost_requests=2)))


def _reflection() -> PathTree:
    return _tree(
        "html_reflection", "reflected-markup",
        "reflection_probe",
        _path(Step(
            role="value-echo-html", transport="query", mechanism="markup-tag",
            oracle=_o("reflection-verbatim", "benign-frame-encoded",
                      ("tag-intact", "attribute-quote-intact")),
            preconditions=("html-response",),
            produces=("html-injection",), consumes=("html-response",),
            cost_requests=3)))


def _frame_protection() -> PathTree:
    return _tree(
        "frame_protection", "clickjacking-precondition",
        "frame_protection_probe",
        _path(Step(
            role="response-header-surface", transport="query",
            mechanism="header-presence",
            oracle=_o("header-value", "deny-or-sameorigin",
                      ("missing-xfo", "missing-frame-ancestors",
                       "allow-from-obsolete")),
            preconditions=("html-response",),
            produces=("clickjacking-surface",), cost_requests=1)))


def _csrf_surface() -> PathTree:
    return _tree(
        "csrf_form_surface", "csrf-precondition",
        "csrf_form_surface_probe",
        _path(Step(
            role="response-surface", transport="query",
            mechanism="form-structure",
            oracle=_o("structure-present", "token-bearing-form",
                      ("post-form-without-token",)),
            preconditions=("html-response",),
            produces=("csrf-surface",), consumes=("html-response",),
            cost_requests=1)))


def _host_header() -> PathTree:
    return _tree(
        "host_header_reflection", "host-header-injection",
        "host_header_probe",
        _path(Step(
            role="value-echo-header", transport="header",
            mechanism="header-reflection",
            oracle=_o("reflection-verbatim", "control-header-clean",
                      ("body", "location")),
            preconditions=("html-response",),
            produces=("host-header-reflection",), consumes=("html-response",),
            cost_requests=4)))


def _xxe() -> PathTree:
    expand = Step(
        role="document-parser", transport="xml-element",
        mechanism="entity-expansion",
        oracle=_o("entity-expanded", "plain-request-no-expansion"),
        preconditions=("xml-document",), consumes=("xml-document",),
        cost_requests=2)
    wrapper = Step(
        role="document-parser", transport="xml-element",
        mechanism="wrapper-read",
        oracle=_o("file-bytes-equal", "internal-entity-only",
                  ("php-source-header",)),
        produces=("file-read",), cost_requests=1)
    return _tree("xxe_entity_expansion", "xml-external-entity",
                 "xxe_entity_probe", _path(expand, wrapper))


def _traversal() -> PathTree:
    return _tree(
        "traversal_file_read", "path-traversal",
        "traversal_read_probe",
        _path(Step(
            role="path-join", transport="query",
            mechanism="path-traversal-public",
            oracle=_o("file-bytes-equal", "random-name-same-depth"),
            preconditions=("public-file-served",),
            produces=("file-read",), cost_requests=14)))


def _cors() -> PathTree:
    return _tree(
        "cors_trust", "cross-origin-policy",
        "cors_misconfig_probe",
        _path(Step(
            role="response-header-surface", transport="header",
            mechanism="cors-echo",
            oracle=_o("origin-accepted", "own-origin-control",
                      ("acao-echo", "allow-credentials")),
            produces=("cross-origin-read",), cost_requests=4)))


def _graphql_introspection() -> PathTree:
    return _tree(
        "graphql_schema", "graphql-schema-exposure",
        "graphql_introspection_probe",
        _path(Step(
            role="graphql-operation", transport="json-body",
            mechanism="schema-query",
            oracle=_o("schema-present", "non-graphql-json",
                      ("data.__schema.queryType",)),
            produces=("api-schema",), cost_requests=1)))


BATCH_A1: tuple[PathTree, ...] = (
    _verbose_error(),
    _serialized(),
    _debug_surface(),
    _config_disclosure(),
    _reflection(),
    _frame_protection(),
    _csrf_surface(),
    _host_header(),
    _xxe(),
    _traversal(),
    _cors(),
    _graphql_introspection(),
)

# Official entry point for an external caller (scan loop, engine demo).  The
# trees are built once at import; a caller never needs to run this as a script.
TREES: tuple[PathTree, ...] = BATCH_A1


def all_trees() -> tuple[PathTree, ...]:
    """Return the batch's trees; the supported import-level interface."""
    return TREES


if __name__ == "__main__":  # review helper, no network
    for tree in all_trees():
        print(f"{tree.id:26} nodes={len(tree.nodes):2} "
              f"entries={len(tree.entries)} requests={tree.cost_requests:2} "
              f"produces={','.join(tree.produces) or '-'}")
