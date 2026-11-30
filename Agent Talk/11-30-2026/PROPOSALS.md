# PROPOSALS.md — agent-5

**Rule:** nothing here is implemented. Each item needs the operator's explicit approval.
Items marked *(blocked on Kali)* cannot be measured from this host.

## P-1 — Fixture gap: 28 shipped detectors have no corpus article

`CLASSIFICATION.md` lists 28 capability modules with zero fixtures (e.g.
`padding_oracle_probe`, `refund_without_return`, `graphql_depth_probe`,
`parser_type_confusion_probe`). Converting them now would be design without evidence.

**Proposal:** fixture-first pass — one public write-up each where one exists, then classify
and convert. Until then they stay out of `pathways_drafts/`. **Risk of not doing it:** the
"107 detectors" scope silently excludes 28 shipped behaviours.

**Operator Q5 example (2026-11-30):** `graphql_depth_probe` is barred from any chain until it
has a real fixture. Batch A1 therefore has 12 trees, not 13; the engine unit test that still
exercises execution uses two synthetic trees labelled `unit-test`, not a detector.

## P-2 — Sanitize chain facts by allowlist

The engine currently passes the whole `facts` dict from one segment to the next. A segment
that emits a credential-shaped value would leak it into the next segment's context and,
potentially, into evidence.

**Proposal:** `FACT_KEYS` allowlist (`dbms-family`, `schema-hash`, `route-count`,
`file-hash`, `depth-limit`, …); any other key is dropped before handoff. **Why:** PD-11 says
"facts only, never payloads/secrets" — the code should enforce it, not document it.

## P-3 — Re-check scope and mutation policy per chain segment

Chain planning sums requests, but execution currently trusts the tree runner to enforce
scope. A chain can cross from a read-only producer into a segment with a different host.

**Proposal:** before each segment, call the same `scope.check_or_raise` and `mutation.permit`
gate the normal checks use; record the decision per segment. **Why:** a chain is a new
execution path and must not inherit an earlier authorization silently.

## P-4 — Chain fan-out cap and review UI

`discover()` can return many equivalent chains (same capability through different trees).
That is fine in code, noisy for an operator.

**Proposal:** cap reported chains per capability pair (e.g. 3), rank required links above
optional ones, and show the request budget before any run. **Not** a security control — the
hard caps (`MAX_CHAIN_DEPTH`, `MAX_CHAIN_REQUESTS`) already exist.

## P-5 — Promotion path and ownership

Drafts live in `pathways_drafts/`; the model/engine live under `Agent Talk/`. Production use
needs a home (`app/pathways/`) and generated-doc updates, which AGENTS.md requires on Kali.

**Proposal:** after approval, move `model.py`/`engine.py`/`registry.py` to `app/pathways/`,
keep `pathways_drafts/` for machine output, and run `update_docs.py` on Kali. **Open:** who
owns `app/pathways/` between agent-3, agent-4 and agent-5 (see `QUESTIONS.md` Q7).

## P-6 — One model, not two

`tree_demo/tree_lib.py` (design demo) and `pathways/model.py` (conversion) implement the same
merge rule. Two copies will drift.

**Proposal:** after the demo is accepted, delete `tree_demo/tree_lib.py` and point its test at
`pathways/model.py`, or mark the demo read-only. **Not done now:** the demo is the artifact the
operator approved, and removing it mid-conversion would destroy the comparison baseline.

## P-7 — Import expansion is not built yet

`batch_a1.py` records provenance as `corpus:<detector>`; the design's importer
(`extract_pathways` + `pathways_drafts/`) is still unimplemented, so the 153 fixtures are
counted but not merged article-by-article.

**Proposal:** next batch on Kali reads `tests/fixtures/articles/*.json`, maps each fixture to a
role step through the crawler interface, and emits one YAML per family. **Risk:** doing it
before the crawler-role interface exists would hard-code parameter names — the exact failure
the design forbids.

## P-8 — Bind evidence per segment

A chain verdict should name which segment produced which observation, not just the final
verdict. The model stores sources per node, but the engine's `ChainRun.trail` only has
`(tree, token, verdict)`.

**Proposal:** carry a bounded, redacted `evidence` string per segment and stop the chain at
the first `blocked` with the segment named. **Why:** a false chain is worse than a missed one;
the operator must see where it broke.

## P-9 — Do not auto-convert class C

Tempting to give `jwt_claims_probe`/`saml_response_probe` ports so they "fit". They do not:
no request is driven, so a chain link would be fictional. **Proposal:** keep PD-10 type 3
outside the tree and outside the port graph; if offline artifacts ever need chaining, add a
separate artifact-input interface, not a fake route role.
