"""Path-tree model v2 (post-approval): ports, layered DAG, no names.

This supersedes ``tree_demo/tree_lib.py`` for conversion work.  The merge rule is
unchanged — a node is ``(depth, K(step))`` and an ordered ``on_success`` list lets
a shared prefix continue through different children — but a step now carries
``produces``/``consumes`` so trees can be chained by the engine in
``pathways/engine.py``.

A step never contains a parameter, field, header or cookie name.  There is no
slot for one: identity is the closed role/mechanism/oracle tuple.  Article
provenance lives in ``Node.sources`` (source ids only).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Iterable

# ---------------------------------------------------------------------------
# Closed vocabularies.  Unknown value = schema error, by construction.
# ---------------------------------------------------------------------------

ROLES = frozenset({
    # demo roles, kept
    "query-syntax", "path-join", "value-echo-html", "value-echo-attribute",
    "value-echo-header", "value-echo-json", "template-eval",
    "object-reference", "redirect-target", "url-fetch", "session-material",
    "command-fragment", "file-write-path", "unbound",
    # conversion roles
    "response-surface", "response-header-surface", "graphql-operation",
    "document-parser", "method-surface", "websocket-handshake",
    "business-parameter", "stylesheet-surface",
})

TRANSPORTS = frozenset({
    "query", "json-body", "form-urlencoded", "multipart", "path-segment",
    "header", "cookie", "xml-element", "graphql-variable", "websocket",
    "http-method", "inherited",
})

MECHANISMS = frozenset({
    # demo mechanisms
    "non-numeric", "negative", "oversized", "quote-break", "numeric-overflow",
    "duplicate-parameter", "path-traversal-public", "path-traversal-encoded",
    "markup-tag", "attribute-quote", "template-arithmetic", "crlf-sequence",
    "url-canary", "object-id-swap", "read-only",
    # conversion mechanisms
    "presence-signature", "path-enumeration", "header-presence",
    "form-structure", "header-reflection", "entity-expansion", "wrapper-read",
    "cors-echo", "schema-query", "graphql-depth",
    # batch A2 mechanisms (one per detector family, so unrelated detectors
    # cannot collapse into one node by accident)
    "path-normalization", "operator-injection", "origin-check", "shell-syntax",
    "schema-document", "dom-structure", "redirect-canary", "session-gate",
    "unicode-folding", "authz-flag", "token-forgery", "method-enumeration",
    "policy-parse", "cookie-attribute", "json-envelope", "identifier-version",
    "header-trust", "server-directive", "source-reference", "numeric-bounds",
    "alias-amplification", "data-store-rules", "formula-cell", "comment-parse",
    "xslt-transform", "xml-tag", "url-parse", "trace-echo", "lookup-eval",
    "alias-traversal", "stream-read", "tag-integrity", "secret-pattern",
    "xml-policy", "content-disposition", "stylesheet-import", "bearer-link",
    "discovery-document", "log-write", "model-catalogue", "jsonp-wrapper",
    "schema-suggestion", "query-batching", "format-conversion",
    "flag-evaluation", "etag-format", "edge-directive", "document-markup",
    "nonce-reuse", "policy-document", "bucket-listing", "cache-policy",
    "version-rewrite",
})

ORACLE_KINDS = frozenset({
    "error-signature", "reflection-verbatim", "reflection-encoded",
    "header-injection", "file-bytes-equal", "template-evaluated",
    "status-delta", "length-delta", "object-owner-mismatch",
    "location-target", "timing-delta", "vocabulary-read",
    # conversion oracle kinds
    "signature-presence", "structure-present", "header-value",
    "entity-expanded", "origin-accepted", "schema-present", "count-increase",
    "identity-match",
})

SAFETY_CLASSES = frozenset({"read_only", "state_change", "auth_attempt"})

PRECONDITIONS = frozenset({
    "scalar-value", "numeric-sample", "json-document", "xml-document",
    "anonymous", "owner-session", "peer-session", "public-file-served",
    "html-response", "json-response",
    # conversion preconditions
    "declared-route", "response-document",
})

# Mechanisms whose *implementation* can reach execution or read outside the
# public root, so they cannot be marked read_only.  template-arithmetic is not
# here: the SSTI capability evaluates a product only and never sends an object
# traversal, filter, command or file read (its own docstring is the contract).
CRITICAL_MECHANISMS = frozenset({
    "url-canary", "path-traversal-encoded",
})

# ---------------------------------------------------------------------------
# Chain ports (PD-11).  A producer emits one of these; a consumer needs one.
# `consumes` may also name an operator-supplied fact that no detector produces
# (owner-session, peer-session, captured-token) — the engine never invents it.
# ---------------------------------------------------------------------------

PRODUCES = frozenset({
    "browser-execution-context", "html-injection", "template-evaluation",
    "file-read", "source-disclosure", "credential-material",
    "internal-network-reach", "redirect-target-control",
    "host-header-reflection", "token-forgery", "authenticated-session",
    "session-hijack", "predictable-identity", "cross-tenant-object-read",
    "restricted-function-access", "api-schema", "parser-error-vocabulary",
    "route-inventory", "deserialization-surface", "cross-origin-read",
    "shared-cache-entry", "header-injection", "query-language-control",
    "business-rule-bypass", "websocket-hijack", "clickjacking-surface",
    "csrf-surface", "missing-browser-hardening", "supply-chain-execution",
    "graphql-cost-amplification", "content-disposition-control",
    "filesystem-metadata", "username-enumeration", "host-header-poisoning",
    "model-catalogue", "identity-surface-map", "bucket-enumeration",
    "document-markup-injection", "formula-injection", "log-injection",
    "request-echo", "cookie-prefix-violation", "distributed-auth-attempt",
    "privilege-write", "predictable-token", "command-syntax-oracle",
    "reverse-tabnabbing", "pre-mfa-session-access", "input-canonicalization",
    "object-existence-oracle", "parameter-parsing-differential",
    "xml-markup-injection", "real-time-stream-leak", "saml-signing-waiver",
    "stylesheet-import-control", "bearer-order-access",
    # operator-supplied facts a consumer can require
    "owner-session", "peer-session", "captured-token", "session-material",
})

CONSUMES = frozenset({
    "html-response", "json-response", "xml-document", "api-schema",
    "parser-error-vocabulary", "authenticated-session", "credential-material",
    "file-read", "route-inventory", "internal-network-reach",
    "host-header-reflection", "redirect-target-control",
    "browser-execution-context", "owner-session", "peer-session",
    "captured-token", "session-material", "model-catalogue",
    "cross-tenant-object-read", "source-disclosure", "query-language-control",
})

FORBIDDEN_NODE_KEYS = frozenset({
    "param", "parameter", "params", "field", "fields", "selector",
    "header_name", "query_name", "form_field", "cookie_name",
})

MAX_CHAIN_DEPTH = 3
MAX_CHAIN_REQUESTS = 40


class TreeError(ValueError):
    """A tree is malformed, name-bound, or unsafe."""


# ---------------------------------------------------------------------------
# Step model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Oracle:
    kind: str
    control: str
    accept: tuple[str, ...] = ()
    min_markers: int = 1

    def __post_init__(self) -> None:
        if self.kind not in ORACLE_KINDS:
            raise TreeError(f"unknown oracle kind {self.kind!r}")
        if not self.control:
            raise TreeError("an oracle without a control is not allowed")


@dataclass(frozen=True)
class Step:
    role: str
    transport: str
    mechanism: str
    oracle: Oracle
    preconditions: tuple[str, ...] = ()
    safety_class: str = "read_only"
    # Capability ports.  Deliberately NOT part of canonical(): two articles that
    # teach the same step must merge even if one names an extra downstream use.
    produces: tuple[str, ...] = ()
    consumes: tuple[str, ...] = ()
    cost_requests: int = 1
    # A capability the step can use if some other tree produces it, but does
    # not need in order to run (e.g. a public management surface is reachable
    # directly, and also through an SSRF primitive).
    optional_consumes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.role not in ROLES:
            raise TreeError(f"unknown structural role {self.role!r}")
        if self.transport not in TRANSPORTS:
            raise TreeError(f"unknown transport {self.transport!r}")
        if self.mechanism not in MECHANISMS:
            raise TreeError(f"unknown mechanism {self.mechanism!r}")
        if self.safety_class not in SAFETY_CLASSES:
            raise TreeError(f"unknown safety class {self.safety_class!r}")
        for token in self.produces:
            if token not in PRODUCES:
                raise TreeError(f"unknown produces token {token!r}")
        for token in self.consumes + self.optional_consumes:
            if token not in CONSUMES:
                raise TreeError(f"unknown consumes token {token!r}")
        for precondition in self.preconditions:
            if precondition not in PRECONDITIONS:
                raise TreeError(
                    f"unknown precondition {precondition!r}; preconditions are "
                    "typed facts, not names")
        if self.transport == "inherited" and self.mechanism != "read-only":
            raise TreeError("transport 'inherited' is only valid for a read-only step")
        if self.mechanism == "read-only" and self.transport != "inherited":
            raise TreeError("a read-only step must inherit the previous observation")
        if self.mechanism in CRITICAL_MECHANISMS and self.safety_class == "read_only":
            raise TreeError(f"mechanism {self.mechanism!r} cannot be read_only")

    def canonical(self) -> list:
        return [
            self.role, self.transport, self.mechanism, self.oracle.kind,
            sorted(self.preconditions), self.safety_class,
        ]


@dataclass(frozen=True)
class VerdictRule:
    kind: str = "marker-count"
    confirmed_at: int = 2
    candidate_at: int = 1
    require_control: bool = True

    def evaluate(self, obs) -> str:
        if obs is None:
            return "negative"
        markers = len(obs.markers)
        if markers >= self.confirmed_at:
            return "confirmed"
        if markers >= self.candidate_at:
            return "candidate"
        return "negative"


@dataclass
class Pathway:
    family: str
    source: str
    steps: list[Step]
    verdict: str = "candidate"
    emit: dict = field(default_factory=dict)
    added_at: str = ""

    def __post_init__(self) -> None:
        if not self.steps:
            raise TreeError("a pathway needs at least one step")
        if self.verdict not in ("confirmed", "candidate", "negative"):
            raise TreeError(f"bad pathway verdict {self.verdict!r}")


@dataclass
class Node:
    id: str
    step: Step
    depth: int = 0
    children: list[str] = field(default_factory=list)
    on_failure: str = "next-entry"
    terminal: bool = False
    verdict_rule: VerdictRule | None = None
    emit: dict = field(default_factory=dict)
    sources: list[dict] = field(default_factory=list)
    accept: set[str] = field(default_factory=set)
    cost_requests: int = 1
    label: str = ""

    def add_child(self, node_id: str) -> None:
        if node_id and node_id not in self.children:
            self.children.append(node_id)

    def add_source(self, pathway: Pathway, accept: Iterable[str] = ()) -> None:
        if any(item.get("source") == pathway.source for item in self.sources):
            return
        self.sources.append({
            "source": pathway.source,
            "observed_verdict": pathway.verdict,
            "added_at": pathway.added_at,
        })
        self.accept |= set(accept)


@dataclass
class PathTree:
    family: str
    id: str
    nodes: dict[str, Node] = field(default_factory=dict)
    entries: list[str] = field(default_factory=list)
    requires_approval: bool = False
    _index: dict = field(default_factory=dict, repr=False)
    _outcomes: dict = field(default_factory=dict, repr=False)

    # -- merge ------------------------------------------------------------
    def insert(self, pathway: Pathway) -> str:
        parent: Node | None = None
        first = ""
        for depth, step in enumerate(pathway.steps):
            key = (depth, json.dumps(step.canonical(), sort_keys=True))
            nid = self._index.get(key)
            if nid is None:
                nid = "n-" + hashlib.sha1(
                    json.dumps([depth, step.canonical()], sort_keys=True)
                    .encode("utf-8")).hexdigest()[:10]
                self.nodes[nid] = Node(id=nid, step=step, depth=depth,
                                       cost_requests=step.cost_requests,
                                       label=f"{step.role}/{step.mechanism}")
                self._index[key] = nid
            node = self.nodes[nid]
            node.add_source(pathway, step.oracle.accept)
            if parent is None:
                first = nid
            else:
                parent.add_child(nid)
            parent = node
        terminal = self._intern_outcome(pathway)
        if parent is not None:
            parent.add_child(terminal)
        if first and first not in self.entries:
            self.entries.append(first)
        return first

    def _intern_outcome(self, pathway: Pathway) -> str:
        rule = VerdictRule()
        key = json.dumps({"family": pathway.family,
                          "rule": [rule.kind, rule.confirmed_at,
                                   rule.candidate_at, rule.require_control],
                          "emit": pathway.emit}, sort_keys=True)
        oid = self._outcomes.get(key)
        if oid is None:
            oid = "done-" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:8]
            self._outcomes[key] = oid
            self.nodes[oid] = Node(
                id=oid, depth=-1,
                step=Step(role="unbound", transport="inherited",
                          mechanism="read-only",
                          oracle=Oracle(kind="vocabulary-read",
                                        control="same-response")),
                terminal=True, verdict_rule=rule, emit=dict(pathway.emit),
                label="terminal")
        self.nodes[oid].add_source(pathway)
        return oid

    # -- ports ------------------------------------------------------------
    @property
    def consumes(self) -> tuple[str, ...]:
        out: list[str] = []
        for entry in self.entries:
            for token in self.nodes[entry].step.consumes:
                if token not in out:
                    out.append(token)
        return tuple(out)

    @property
    def optional_consumes(self) -> tuple[str, ...]:
        out: list[str] = []
        for entry in self.entries:
            for token in self.nodes[entry].step.optional_consumes:
                if token not in out:
                    out.append(token)
        return tuple(out)

    @property
    def produces(self) -> tuple[str, ...]:
        out: list[str] = []
        for node in self.nodes.values():
            if node.terminal:
                continue
            for token in node.step.produces:
                if token not in out:
                    out.append(token)
        return tuple(out)

    @property
    def safety_class(self) -> str:
        classes = {n.step.safety_class for n in self.nodes.values()
                   if not n.terminal}
        if "auth_attempt" in classes:
            return "auth_attempt"
        if "state_change" in classes:
            return "state_change"
        return "read_only"

    @property
    def executable(self) -> bool:
        return self.safety_class == "read_only" and not self.requires_approval

    @property
    def cost_requests(self) -> int:
        return sum(n.cost_requests for n in self.nodes.values() if not n.terminal)

    # -- validation -------------------------------------------------------
    def lint(self) -> "PathTree":
        if not self.entries:
            raise TreeError("a tree needs at least one entry")
        for entry in self.entries:
            if entry not in self.nodes:
                raise TreeError(f"entry {entry!r} is not a node")
        for node in self.nodes.values():
            if node.terminal:
                if node.verdict_rule is None:
                    raise TreeError(f"terminal {node.id} has no verdict rule")
                continue
            if not node.children:
                raise TreeError(f"{node.id}: a non-terminal node needs an on_success edge")
            for child in node.children:
                if child not in self.nodes:
                    raise TreeError(f"{node.id}: on_success {child!r} is missing")
        self._assert_acyclic()
        return self

    def _assert_acyclic(self) -> None:
        state: dict[str, int] = {}

        def walk(nid: str) -> None:
            mark = state.get(nid, 0)
            if mark == 1:
                raise TreeError(f"cycle at {nid}")
            if mark == 2:
                return
            state[nid] = 1
            for nxt in self.nodes[nid].children:
                walk(nxt)
            state[nid] = 2

        for entry in self.entries:
            walk(entry)


# ---------------------------------------------------------------------------
# Loader for reviewable mappings (future YAML import).  Rejects names.
# ---------------------------------------------------------------------------

def tree_from_mapping(data: dict) -> PathTree:
    _reject_name_keys(data)
    tree = PathTree(family=str(data["family"]), id=str(data["id"]),
                    requires_approval=bool(data.get("requires_approval")))
    for nid, raw in (data.get("nodes") or {}).items():
        _reject_name_keys(raw, where=f"node {nid}")
        if raw.get("terminal"):
            node = Node(
                id=nid, depth=-1,
                step=Step(role="unbound", transport="inherited",
                          mechanism="read-only",
                          oracle=Oracle(kind="vocabulary-read",
                                        control="same-response")),
                terminal=True,
                verdict_rule=VerdictRule(**(raw.get("verdict_rule") or {})),
                emit=dict(raw.get("emit") or {}), label="terminal")
        else:
            oracle_raw = raw.get("oracle") or {}
            successors = raw.get("on_success") or ()
            if isinstance(successors, str):
                successors = [successors]
            node = Node(
                id=nid, depth=int(raw.get("depth") or 0),
                step=Step(
                    role=str(raw.get("role") or ""),
                    transport=str(raw.get("transport") or ""),
                    mechanism=str(raw.get("mechanism") or ""),
                    oracle=Oracle(
                        kind=str(oracle_raw.get("kind") or ""),
                        control=str(oracle_raw.get("control") or ""),
                        accept=tuple(str(x) for x in oracle_raw.get("accept") or ()),
                        min_markers=int(oracle_raw.get("min_markers") or 1)),
                    preconditions=tuple(str(x) for x in raw.get("preconditions") or ()),
                    safety_class=str(raw.get("safety_class") or "read_only"),
                    produces=tuple(str(x) for x in raw.get("produces") or ()),
                    consumes=tuple(str(x) for x in raw.get("consumes") or ()),
                    optional_consumes=tuple(
                        str(x) for x in raw.get("optional_consumes") or ())),
                children=[str(x) for x in successors],
                cost_requests=int(raw.get("cost_requests") or 1),
                label=str(raw.get("label") or ""))
        node.sources = list(raw.get("sources") or [])
        tree.nodes[nid] = node
    tree.entries = [str(x) for x in data.get("entry") or ()]
    return tree.lint()


def _reject_name_keys(raw, where: str = "tree") -> None:
    if not isinstance(raw, dict):
        return
    for key, value in raw.items():
        if str(key).lower() in FORBIDDEN_NODE_KEYS:
            raise TreeError(f"{where}: name-bound key {key!r} is not allowed")
        if isinstance(value, dict):
            _reject_name_keys(value, where)
