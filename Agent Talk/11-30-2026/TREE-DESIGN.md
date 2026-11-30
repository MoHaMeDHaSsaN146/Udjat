# Path trees — one vulnerability, many routes

**Author:** agent-5 · **Date:** 2026-11-30 · **Status:** design only, nothing in
`app/`, `tests/`, `playbooks/` or `techniques/` was edited.

**Read before writing:** `AGENTS.md`, `docs/PROGRAM_MAP.md`, `docs/CODE_MAP.md`,
`PROGRESS.md`, `Agent Talk/11-29-2026/log.md` (+ agent-3/agent-4 PROGRESS),
`app/capabilities/base.py`, `app/capabilities/_query.py`,
`app/capabilities/verbose_error_probe.py`, `app/capabilities/reflection_probe.py`,
`app/capabilities/traversal_read_probe.py`, `app/collectors/capabilities.py`,
`app/crawl_modes.py::capture`, `app/endpoint_capture.py`, `app/signals.py`,
`app/playbook_engine.py::structural_tokens`, `app/techniques/schema.py`,
`app/ingestion/extractor.py`, `app/ingestion/prompts.py`, `app/web.py` (import
route), `tests/test_article_corpus.py`, `tests/lab_app/detector_levels.py`,
`labs/levels3/run.py`, and the article fixtures named below.

Measured baseline (Windows edit host, read-only):

| Fact | Value |
|---|---|
| HEAD | `674f699` on `precision-review-2026-11-15` |
| Article fixtures | **378** |
| Distinct detectors named by those fixtures | **107** |
| Capability modules (`NAME =`) | **135** |
| `check_*` functions in `app/checks.py` | **58** |
| `verbose_error_probe` fixtures | **19**, every one `GET` + query |

---

## 0. The one rule that decides everything

> **A node may never know a parameter's name. It knows the role the value plays.**

A tree that matches on `id=`, `file=`, `q=`, `X-Forwarded-Host` is rejected at
load time, before it can run. Names are allowed in exactly one place: the
*addressing* argument used to put a value into the site that was already selected
by role. They are never part of a node's identity, its conditions, or its source
of truth.

That rule is testable, not aspirational:

1. Every node value is drawn from a closed vocabulary (`role`, `transport`,
   `mechanism`, `oracle.kind`, `preconditions`); a free string is a schema
   error. This matters for preconditions too: `numeric-sample` is a fact,
   `id_is_numeric` would be a name smuggled back in.
2. `PathTree.lint()` rejects any node that carries a `param` / `field` / `header` /
   `selector` key, and rejects a role/mechanism token that is not in the
   vocabulary.
3. The acceptance test runs the same tree against renamed parameters
   (`labs/levels3` already has `id` → `code` → `key` variants) and requires the
   same verdicts. A tree that only works on `id` fails that test.

`tests/lab_app/detector_levels.py` (the `verbose_error_probe` row, L1/L2/L3 +
control) is the closest thing the project has today. It renames the parameter, but
the *profile* still hands the detector the name (`fields.param: "key"`). The tree
removes that crutch: the role probe measures the behaviour, and the name is only
used to address the input afterwards.

---

## 1. Vocabulary

### 1.1 The four axes of one step

| Axis | Question it answers | Closed values (v1) |
|---|---|---|
| `role` | **What does the server do with the value?** | `query-syntax`, `path-join`, `value-echo-html`, `value-echo-attribute`, `value-echo-header`, `value-echo-json`, `template-eval`, `object-reference`, `redirect-target`, `url-fetch`, `session-material`, `command-fragment`, `file-write-path`, `unbound` |
| `transport` | **Where does the value enter?** | `query`, `json-body`, `form-urlencoded`, `multipart`, `path-segment`, `header`, `cookie`, `xml-element`, `graphql-variable`, `inherited` |
| `mechanism` | **What benign mutation is sent?** | `non-numeric`, `negative`, `oversized`, `quote-break`, `numeric-overflow`, `duplicate-parameter`, `path-traversal-public`, `path-traversal-encoded`, `markup-tag`, `attribute-quote`, `template-arithmetic`, `crlf-sequence`, `url-canary`, `object-id-swap`, `read-only` |
| `oracle.kind` | **What observation decides this step?** | `error-signature`, `reflection-verbatim`, `reflection-encoded`, `header-injection`, `file-bytes-equal`, `template-evaluated`, `status-delta`, `length-delta`, `object-owner-mismatch`, `location-target`, `timing-delta`, `vocabulary-read` |

`transport: inherited` exists only for analysis steps: the step reads the
observation the previous step already received, so the same analysis node can be
shared by a query path and a JSON path (see §4.3). It never sends a request.

`role` is the **sink**, `transport` is the **channel**. The operator's rule —
"same payload, different injection location = two paths" — is encoded exactly
here: role stays `query-syntax`, transport changes `query` → `json-body`, and the
merge key differs, so the tree branches. Move the same value from a query string
to a JSON body and the downstream *reading* of the error still merges into one
node, because that node's transport is `inherited`.

### 1.2 Role measurement (the anti-name mechanism)

A role is assigned only when a bounded, read-only probe distinguishes the
response from a control. The table is the contract; the implementation is
`app/pathways/roles.py`.

| Role | Probe (benign) | Positive evidence | Negative control |
|---|---|---|---|
| `query-syntax` | value = `udjat-non-numeric-<tok>`; then `'` | error family changes vs baseline and names a parser/database | a same-length random string does **not** change the family |
| `path-join` | value = `../../robots.txt` (1–6 parents, plain/encoded/double) | bytes equal the site's own `/robots.txt` | random filename at the same depth returns different bytes |
| `value-echo-html` | value = `udjat<tok><b>udjatmark</b>` | the `<b>` tag comes back intact | a benign frame is reflected first; an entity-encoded tag = `reflection-encoded`, not this role |
| `value-echo-attribute` | value = `udjat<tok>"><b>udjatmark</b>` | the quote breaks out of the attribute | tag stripped but frame left = `unbound` |
| `value-echo-header` | value with `%0d%0aX-Udjat-Role: <tok>` | the new header appears in the response | same value without CRLF does not create it |
| `value-echo-json` | `udjat<tok>` as a JSON scalar | the scalar is present unchanged | a JSON-typed error for the same value fails the role |
| `template-eval` | `{{7*7}}`, `${7*7}`, `#{7*7}` | `49` appears and was absent from the baseline | a literal `{{7*7}}` body with no `49` is not a hit |
| `object-reference` | replay a known object id, then a foreign id | the response carries the *other* object's declared owner/id | an absent id must not return the same envelope |
| `redirect-target` | absolute URL as the value | `Location` equals it (first hop, no redirect followed) | a non-URL value must not produce a `Location` |
| `url-fetch` | operator callback URL only | callback observed | no callback = not this role; **dossier only** |
| `session-material` | observation only: cookie/token shape | the value is consumed as identity | never replayed, never mutated |
| `command-fragment` | timing marker | delay vs baseline | **critical → dossier only, never assigned automatically** |
| `file-write-path` | write destination | not measured | **critical → dossier only** |
| `unbound` | — | no role proved | default; never guessed from a name |

Hard limits on measurement: one baseline + at most three markers per site; at
most 40 sites per host; 5 req/s; the shared request budget; `READ_ONLY` intent
only (`Context.request(intent=READ_ONLY)` already routes non-GET through the
mutation log without sending). A site behind a state-changing method is not
role-probed at all; it becomes `unmeasured` and the tree reports `blocked`, not
`negative`.

**Names are not evidence — not even as a tie-breaker.** A parameter called `file`
is not `path-join` until the public-file control returns the same bytes. A
parameter called `id` is not `query-syntax` until a non-numeric value changes
the parser's answer. This is why the crawler interface in §6 emits observations,
not names.

---

## 2. Node schema

```yaml
schema: path-tree/1
id: verbose-error-disclosure          # family id, kebab-case, unique
family: error-disclosure
category: INFO                        # WSTG category (unchanged taxonomy)
severity: low
safety_class: read_only               # read_only | state_change | auth_attempt
description: "A malformed value makes the server describe its own internals."
inputs:                               # ports: roles this tree can consume
  - role: query-syntax
    transport: query
  - role: query-syntax
    transport: json-body
outputs:                              # ports: facts this tree can emit
  - name: dbms-family
    type: dbms-vocabulary
entry: [non-numeric-query, non-numeric-json]   # quote-query is reached via on_failure

nodes:
  non-numeric-query:
    label: "A non-numeric value changes the error signature"
    role: query-syntax
    transport: query
    mechanism: non-numeric
    oracle:
      kind: error-signature
      control: baseline-clean          # the baseline must not already carry the marker
      accept: [dbms-error, stack-trace] # vocabulary families this step may meet
      min_markers: 1
    preconditions: [scalar-value]      # typed facts about the site
    on_success: dbms-vocabulary
    on_failure: quote-query            # next variant entry
    safety_class: read_only
    cost_requests: 2
    sources:
      - source: hacktricks-mysql-sqli-precursor
        url: https://hacktricks.wiki/en/pentesting-web/sql-injection/mysql-injection/index.html
        added_at: 2026-11-30
        quote: "You have an error in your SQL syntax; check the manual..."
        observed_verdict: candidate
  dbms-vocabulary:
    label: "Read the engine vocabulary from the error already received"
    role: query-syntax
    transport: inherited               # no request; consumes the previous observation
    mechanism: read-only
    oracle:
      kind: vocabulary-read
      control: same-response
      accept: [mysql, mssql, oracle, postgresql, sqlite, msaccess, framework-trace]
    on_success: done
    on_failure: next-entry              # analysis failed: try the next variant
    safety_class: read_only
    cost_requests: 0
    sources: [...]                     # union of every article that reached this node
  done:
    terminal: true
    verdict_rule:                      # the tree routes; the target decides the claim
      kind: marker-count
      confirmed_at: 2
      candidate_at: 1
      require_control: true
    emit:
      name: dbms-family
      type: dbms-vocabulary
```

Field-by-field:

| Field | Meaning | Invariant |
|---|---|---|
| `id` | stable node id | content-derived in the store (`H(depth, step key)`), human label for display |
| `role` | structural sink, from §1.1 | never a name, never free text |
| `transport` | injection channel | `inherited` only for `read-only` mechanisms |
| `mechanism` | benign mutation | must be in the closed vocabulary; critical mechanisms cannot be `read_only` |
| `oracle` | how this step is judged | `control` is mandatory; a step without a control is invalid |
| `preconditions` | typed site facts from a closed set: `scalar-value`, `numeric-sample`, `json-document`, `xml-document`, `anonymous`, `owner-session`, `peer-session`, `public-file-served`, `html-response`, `json-response` | facts, never names; an unknown token is a schema error |
| `on_success` | next node id, or an **ordered list** when several variants share this step; `done` is the terminal | must exist; the list is how the 4+1 case keeps one shared node |
| `on_failure` | next variant entry, or `negative` | must not create a cycle; it is a fallback edge, not a path edge |
| `safety_class` | inherits the AGENTS.md classification | a node may be *more* restrictive than its tree, never less |
| `cost_requests` | worst-case requests | used for ordering and the budget |
| `sources[]` | provenance: source id, URL, date added, quoted evidence, the verdict that source claimed | append-only; a merge never drops a source |

**Terminal nodes carry a rule, not a claim.** The operation "confirmed" is
computed from the response in hand (`marker count ≥ 2` for a traceback), not read
from the tree. This is deliberate: two articles can describe the same step and
report different verdicts because their targets differed. Merging them must not
merge their confidence. The tree's job is *routing*; evidence still decides.

---

## 3. Merge / branch algorithm

### 3.1 Canonical step key

```text
K(step) = H( role, transport, mechanism, oracle.kind,
            sorted(preconditions), safety_class )
```

Deliberately **excluded** from the key:

- `oracle.accept` (the vocabulary: `mysql` vs `mssql` vs `framework-trace`),
- `oracle.min_markers` (a threshold on the same observation),
- `sources`, `label`, `evidence` prose, `cost_requests`.

Rationale: those are *interpretation and provenance*, not routing. Two articles
that send the same probe to the same kind of sink and read the same kind of
signal are the same step, even if one target answered in MySQL and the other in
Oracle. The six DBMS fixtures and the three framework-traceback fixtures therefore
merge into one node; their vocabularies become one `accept` set and their quoted
evidence stays attached as separate `sources[]`. Branching there would recreate
the 19-copies problem the corpus already has.

Everything that changes *how the target is reached* stays in the key:
role, transport, mechanism, oracle kind, preconditions. That is the operator's
rule, verbatim.

### 3.2 Layered DAG (the merge is structural)

A node is interned by **`(depth, K(step))`**.  Inserting a pathway walks it from
step 1 to step n; a node that already exists at that depth is reused, and a new
one is added only when the step itself differs:

```python
parent = None
for depth, step in enumerate(pathway.steps):
    node = nodes.get((depth, canonical(step)))
    if node is None:
        node = create_node(depth, step)
    node.sources.append(pathway.source)
    node.accept |= set(step.oracle.accept)
    if parent is not None:
        parent.add_child(node.id)          # ordered, deduplicated
    parent = node
parent.add_child(terminal_for(pathway.outcome))
```

The result is a DAG layered by step position. Consequences, all intentional:

1. **Identical pathways from two articles produce the same node chain.** The
   second insert finds every node already present and only appends a source.
   ("نفس الخطوات، نفس مكان الحقن، نفس الإشارة = عقدة واحدة".)
2. **A shared prefix is one node.** If steps 1-4 are identical and step 5
   differs, there is exactly one node at each of depths 1-4; the depth-4 node
   carries **two ordered success edges**, one per variant. This is the operator's
   example, directly: the four stable steps are one shared chain, the fifth
   branches. A shared suffix at the same depth merges for the same reason.

   ```text
   step1 → step2 → step3 → step4 ─┬─► step5a → done
                                  └─► step5b → done
   ```

   Four shared steps stay four nodes; only step 5 is two nodes. The depth-4
   node's `on_success` is `[step5a, step5b]`; the runner tries them in order and
   each keeps its own source list and its own verdict evidence.
3. **Convergence is free.** Query + non-numeric and JSON + non-numeric differ at
   depth 1 and merge again at the `dbms-vocabulary` node at depth 2
   (`transport: inherited`). The analysis is written once and has two parents.
4. **The graph is a DAG; every *route* is still a path.** The word "tree" is the
   operator-facing view. Failure edges (`on_failure`) are *not* path edges: they
   name the next attempt to try when this route dies, and a failure cycle is
   rejected at load.

Known limitation: depth is positional.  A write-up that adds one extra request
step before the same sink keys that sink one level deeper, so it branches instead
of merging.  That is intentional for now (the extra request is a different route),
but PD-9 records the option of excluding read-only observation steps from depth
if real corpora show the same sink drifting.

Node ids are `H(depth + ":" + K(step))[:10]`; a human `label` is display-only.
Rename a parameter, a route, or a source article and no id changes. Change the
mechanism, the transport or the depth and the id changes — which is the point.

### 3.3 Branch decision table

| Difference between two pathways | Same tree? | Result |
|---|---|---|
| `role` differs (`query-syntax` vs `path-join`) | **No** | different family tree; if one feeds the other, a chain (§5) |
| same role, `transport` differs | yes | **branch** at the injection node; both point at the same downstream analysis node |
| same role+transport, `mechanism` differs | yes | **branch**; the second becomes `on_failure` of the first (an alternate attempt) |
| same role+transport+mechanism, `oracle.kind` differs (`error-signature` vs `timing-delta`) | yes | **branch**; alternates linked by `on_failure` |
| only `oracle.accept` differs (mysql vs mssql) | yes | **merge**; `accept` is unioned |
| only `min_markers` differs | yes | **merge**; keep the stricter rule and record both source verdicts |
| only `preconditions` differ | yes | **branch**; order more specific first |
| only source/article/label/date differ | yes | **merge**; append provenance |

Ordering of `entry` and of `on_failure` alternates: `confidence` desc, then
`cost_requests` asc, then number of independent sources desc, then id (stable).
Deterministic, so two runs over the same corpus produce byte-identical YAML.

### 3.4 Worked merge (the real corpus)

All 19 `verbose_error_probe` fixtures (every one is `GET` + query) plus two
labelled synthetic alternates: a quote break and a JSON-body probe.

```text
mysql (hacktricks + portswigger)   ─┐
mssql (hacktricks)                 ─┤
oracle (hacktricks)                ─┤
postgresql (hacktricks)            ─┼─► [non-numeric · query · error-signature] ─► [dbms-vocabulary] ─► done
sqlite (hacktricks)                ─┤            (19 sources)                     (accept: 7 families,
msaccess (hacktricks)              ─┤                                                 21 sources)
framework trace (3)                ─┘

quote break (synthetic)            ──► [quote-break · query · error-signature] ──► (same dbms-vocabulary)
JSON body (synthetic)              ──► [non-numeric · json-body · error-signature] ─► (same dbms-vocabulary)
```

Result: **21 pathways → 5 nodes** (3 attempt nodes + 1 analysis node + 1
terminal). One genuine branch (the injection
transport), one extra attempt (the quote break), one genuine merge of 19 articles
into one step, and a converged analysis node. The 19 existing
`verbose_error_probe` fixtures collapse to **one** canonical technique plus
vocabulary annotations — which is the honest answer: the corpus measured one
technique nineteen times, not nineteen techniques.

---

## 4. Chains — two trees, one route

A chain is not a bigger tree. It is a typed composition of existing trees:

```yaml
# pathways_chains/error-to-union.yaml
schema: path-chain/1
id: error-to-union
inputs:
  - role: query-syntax
    transport: query
steps:
  - tree: verbose-error-disclosure
    until: done
    require_output: dbms-family
    accept_values: [mysql, mssql]
  - tree: sql-injection-union
    requires: {dbms-family: [mysql, mssql]}
    bind: {role: query-syntax, transport: query}
safety_class: dossier_only          # state-changing chains are never auto-run
```

Rules:

1. **Ports are typed.** `require_output` names an output port of tree A;
   `requires` names the same type with the values it accepts. A mismatch is a
   load-time error; the chain never runs. No condition language beyond a typed
   value set.
2. **Only facts cross.** The artifact is a typed observation (dbms family, a
   discovered path, a secret *hash* as `signals.py` already stores), never a
   payload, never a credential value, never a session token. This keeps the
   project's "no secrets in evidence" rule.
3. **No duplicated nodes.** Tree B is loaded unchanged; the chain only supplies
   its input port. A bug fix in `dbms-vocabulary` fixes every chain that uses it.
4. **Classification still wins.** A chain whose steps are `state_change` or
   `AUTHN` is `dossier_only` (AGENTS.md §B). The existing
   `playbooks_chains/` correlation surface (`app/chains.py`) is untouched and
   unrelated: it correlates *suggestions*, this composes *routes*.
5. **Failure is explicit.** If A never emits the required output, the chain
   reports `blocked` with the last node and the missing port. It never falls
   through to B on a guess.

---

## 5. Crawler ↔ tree interface

### 5.1 What the crawler emits

The registration funnel already exists: every discovery tool creates an
`endpoints` row through `app/services.add_endpoint`, and `endpoint_capture`
performs one dual-mode observation per endpoint. That is the right place to
attach role discovery, not the crawler itself.

```python
@dataclass(frozen=True)
class InputSite:
    site_id: str          # ep:<endpoint_id>:<transport>:<selector-hash>
    endpoint_id: int
    method: str
    transport: str        # query | json-body | form-urlencoded | ...
    selector: str         # ADDRESSING ONLY; never enters a node key
    value_grammar: str    # scalar | numeric | url | path | json-scalar | unknown
    auth: str             # anonymous | owner | peer
    baseline_status: int
    baseline_digest: str  # sha256[:16] of the baseline body
    content_type: str

@dataclass(frozen=True)
class RoleObservation:
    site_id: str
    role: str             # §1.1 vocabulary
    confidence: str       # high | medium | low
    evidence: str         # what changed, plus the control result
    control_ok: bool      # False => role must not be trusted at run time
    measured_at: str
```

Where each field comes from today:

| Field | Existing source |
|---|---|
| `selector` (query) | `endpoint_params` (written by `db.replace_endpoint_inputs` from `crawl_modes.capture()["params"]` → `inputs.query_params()`) |
| `selector` (form) | `endpoint_forms` (field name/type only, from `capture()["forms"]` → `inputs.parse_forms()`) |
| `selector` (JSON) | `endpoint_captures.anon_json/auth_json` → `capture()["json_keys"]` (`_json_keys(body, content_type)`, names only) |
| `selector` (path) | `db.list_endpoints()` numeric segments + the existing `tmpl:resource/*/#` shape |
| `selector` (header) | only the bounded allowlist (`Origin`, `Referer`, `X-Forwarded-For`, `X-Original-URL`, `X-Rewrite-URL`), and only after a role probe shows the app reads it |
| baseline | `endpoint_captures`: status, `formats`, `length`, plus a body digest taken at role time |
| auth mode | `crawl_modes.classify()` + the bound session (`anon_json` / `auth_json`) |

This means **no new discovery path is needed**: `endpoint_forms` and
`endpoint_params` are already the value-free input inventory
(`app/db.py::replace_endpoint_inputs`, called from
`app/endpoint_capture.py` after every registration capture). The tree layer adds
roles on top of that inventory, not another crawler.

The crawler never emits "this is probably an `id`". It emits "this site exists;
here is its baseline". The role probe then measures.

### 5.2 What changes in the code (design, not applied)

| File | Change | Risk |
|---|---|---|
| `app/capabilities/base.py` | add `sites: list[InputSite]` and `roles: list[RoleObservation]` to `Context` (defaults empty), plus `Context.bind(role, transport)`. Existing modules untouched. | low — additive dataclass fields |
| `app/pathways/__init__.py` | new package: `model.py`, `roles.py`, `store.py`, `runner.py`, `chain.py`, `lint.py` | none until enabled |
| `app/pathways/roles.py` | bounded role probes, reusing `Context.request(intent=READ_ONLY)` and the shared budget | medium — new active reads; must be `READ_ONLY` and rate-limited |
| `app/collectors/pathways.py` | new collector (off unless `UDJAT_PATH_TREES=on`), runs trees over `sites`+`roles`, writes `Finding(kind="capability_<verdict>", raw_json={path_nodes: [...]})` | medium — new collector |
| `app/collectors/capabilities.py` | build `sites` from `_routes()` + capture fields, pass into `Context`; keep the profile path exactly as it is | low — additive |
| `app/endpoint_capture.py` | after `replace_endpoint_inputs`, persist `endpoint_roles` rows for the endpoint's params/forms; no new network path in the capture worker itself | low |
| `app/db.py` | `CREATE TABLE IF NOT EXISTS endpoint_roles (...)` — additive only | low |
| `app/crawl_modes.py` | **no change** — it already records `params`, `forms`, `formats` | — |
| `app/signals.py` | **no change** — value-free signals stay as they are | — |
| `app/playbook_engine.py` | **no change**; `structural_tokens` stays the matcher's name-based layer | — |
| `app/techniques/schema.py` | **no change**; the pack schema is frozen (`_TOP_LEVEL` is `extra=forbid`) and is reused only as the human-facing card | — |

Two rules for the runner:

1. **Roles are re-measured at run time.** The `endpoint_roles` table is a hint and
   a cache; before a node binds a site, the runner re-runs the control once and
   checks the node's `preconditions` against the site (transport, content type,
   auth mode). A stale role from last week must not become a finding; a failed
   precondition is `unbound`, not `negative`.
2. **Unbound is not negative.** If no site measures the role a tree needs, the
   verdict is `blocked` with `reason: no-site-with-role`, and it is shown as a
   coverage gap. This is the same distinction `crawl_modes` makes with
   `uncompared`.

### 5.3 Why `endpoint_archetype` was not enough

`techniques/*.yaml` already has `endpoint_archetype` and `preconditions`
(`app/techniques/schema.py`), which looks like a proto-node. It is not usable as
the tree node for two reasons:

- `probe.mutate` is name-bound (`query.id`, `header.X-Forwarded-Host`), and the
  schema's `_MUTATE_KEY_RE` explicitly requires a literal name after the dot;
- `endpoint_archetype` is a single label for the whole endpoint
  (`reflected_parameter`), not a measured role per input.

The tree keeps those packs as cards and as the manual/dossier recipe; it does not
extend their frozen schema.

---

## 6. Write-up import — the exact change

### 6.1 What happens today

```text
/playbooks/import (web.py)
  → extractor.read_*            (text | file | url)
  → extractor.extract_raw       (LLM, one YAML Playbook)
  → extractor.parse_model_output
  → safety.sanitize_playbook    (web lane: strip + count)
  → preview form → save as playbooks_drafts/<id>.yaml

import_writeup (chat lane, via ai_control)
  → extractor.extract_many      (1–8 Playbooks)
  → safety.scan_playbook        (whole-document refusal)
  → dedupe: id, _technique_key, related_id (token overlap)
  → write_draft_new             (never overwrite)
```

The write-up becomes **one Playbook**, i.e. one suggestion. Its `steps` field, if
present, is prose. Nothing decomposes the article into a route, and nothing
compares it with the other articles about the same vulnerability. `_technique_key`
is a hash of (category, indicator, context, technique, tool_hint): two articles
about PostgreSQL time-based injection with different wording are "different";
two copies of the same wording are "duplicates". Neither outcome is a merge of
routes.

### 6.2 New flow (additive, same review surface)

```text
write-up
  → extract_raw / extract_many        (unchanged: Playbook for suggestions)
  → extract_pathways  [NEW]           (LLM, strict YAML: 1..8 pathways)
  → safety.scan_pathway [NEW]         (same denylist, all-or-nothing)
  → pathways.merge(pathway) [NEW]     (layered DAG, §3)
      → merged_into: [node ids]  |  branched_at: <node id>  |  new_leaf
  → preview shows the merge report    (web.py, same page)
  → save: playbooks_drafts/<id>.yaml  (unchanged)
          pathways_drafts/<family>.yaml  [NEW, draft tier, auto_try: false]
```

**Exact insertion points.**

1. `app/ingestion/prompts.py`: add `PATHWAY_EXTRACTION_RULES` beside
   `EXTRACTION_RULES`. It asks for a YAML list; each item:

   ```yaml
   family: error-disclosure
   category: INFO
   steps:
     - role: query-syntax          # only the closed vocabulary
       transport: query
       mechanism: non-numeric
       oracle: {kind: error-signature, accept: [mysql]}
       quote: "the sentence in the article that shows this step"
   verdict: candidate
   evidence_quotes: ["..."]
   ```

   Rules in the prompt: never output a parameter/path/header *name* as an
   identity; if the article does not show the input location, use
   `transport: unknown` and `role: unbound` and say so in `quote`; if the article
   only reports a result with no reproducible step, return `steps: []`.
   `unknown` is a **draft-only** sentinel: `PathTree.insert` refuses it, so an
   unmeasured draft can be reviewed but can never become a node.

2. `app/ingestion/extractor.py`:
   - new `extract_pathways(writeup) -> list[PathwayDraft]` (same two-message
     split as `extract_raw`: rules as system, article as untrusted user data);
   - in `import_writeup`, after the `extract_many` call and **after the existing
     all-or-nothing refusal check** (a refused document must write no pathway
     either), call `pathways = extract_pathways(...)` on the same write-up body;
     run `safety.scan_pathway` on each; merge; write draft files. A refused
     pathway is reported in `skipped` with its family, and the Playbook save
     path is unaffected.
   - keep `_technique_key` / `related_id` for the Playbook suggestion library.
     They are not the tree's dedupe.

3. `app/web.py` `/playbooks/import` (the block that currently calls
   `extract_raw` → `parse_model_output` → `sanitize_playbook`): after the
   Playbook is parsed, call `extract_pathways` and pass
   `pathway_report = {merged_into, branched_at, new_nodes}` into the same
   `playbook_form.html` response. The operator sees "this article merged into
   node `dbms-vocabulary` (nth source)" or "this article opened a new branch at
   `non-numeric-json`" **before** saving. No new page, no new form.

4. `app/ingestion/offline.py` (deterministic, no LLM — `/playbooks/import-offline`
   calls `offline.extract_offline`): add a small parser for
   request/response blocks — request line → `transport`; payload → `mechanism`;
   response marker → `oracle`. If a role cannot be determined, write
   `role: unbound, transport: unknown` and a `suggestion_only` status. Never
   guess a name into a role.

5. `app/ingestion/batch.py` has its own path — it calls `extract_many`
   directly (`batch.py:126-130`) and then its own `save_drafts`, so it does **not**
   inherit `import_writeup`. Add the same `extract_pathways` + merge step there
   before its write. `app/ai_control.py` calls `extractor.import_writeup`
   (`ai_control.py:300`) and inherits the change without an edit; `app/chat.py`
   goes through `ai_control`.

**Storage.** One file per family: `pathways/<family>.yaml`, plus
`pathways_drafts/<family>.yaml` for machine-extracted trees. Loader mirrors
`load_playbooks()`: validate every file, skip + log an invalid one, hot-reload per
scan. Chosen over SQLite because a tree is reviewed knowledge (git diff is the
review surface) and the project already treats `playbooks/` that way. Provenance
is append-only; a merge only adds a source, a node, or a success edge, and never
removes an existing source or edge.

**Merge report is part of provenance.** Every node keeps the article URL, the
quoted sentence, the date, and the verdict the article claimed. A merged node
with nineteen sources is a stronger claim than one with one source, and the
report says which is which.

---

## 7. Migration — 107 detectors, 378 fixtures, no broken suite

The 107 is the number of distinct detectors *exercised by the article corpus*;
the codebase has 135 capability modules and 58 `check_*` functions in
`app/checks.py`. Not all of them become trees, and the 378 fixtures are not
migrated one-to-one.

### 7.1 Classification of every detector (script, Phase 0)

`scripts/pathway_inventory.py` (new, read-only) walks
`app/capabilities/*.py` + `app/checks.py` and classifies:

| Class | Criterion | Fate |
|---|---|---|
| **A — single-step, read-only** | verdict decided by 1–2 responses; no session, no state | **convert** to a tree; the module becomes a thin adapter or is retired |
| **B — session / multi-step** | needs owner+peer, a stored object, or a sequence | **chain** of trees (§4), converted later |
| **C — state-changing / AUTHN / critical** | `safety_class != read_only`, or AGENTS.md §A | **never converted to an auto-run tree**; stays a dossier/card |

The inventory also records, per detector: the fixture ids that reference it, the
distinct `(role, transport, mechanism, oracle)` tuples those fixtures imply, and
the number of *distinct* tuples. A detector whose 19 fixtures imply one tuple is
a merge candidate, not a 19-node tree.

Output: `docs/PATHWAY_MIGRATION.md` (generated, not hand-written), with one row
per detector and the class. No code changes in this phase.

### 7.2 Phases and gates

| Phase | What lands | Gate (on Kali) | Rollback |
|---|---|---|---|
| **0. Inventory** | `scripts/pathway_inventory.py`, generated migration doc | `update_docs.py --check`, full suite (no runtime change) | delete the script |
| **1. Shadow** | `app/pathways/*`, role probes, tree runner behind `UDJAT_PATH_TREES=shadow`; old verdict still decides; `raw_json` gets `tree_verdict` + `tree_trail` | article corpus unchanged + full suite; no finding changes | env var off |
| **2. Parity per family** | for a family whose fixtures all reach the same verdict through the tree, flip that family to `on`; legacy stays as `legacy_verdict` in `raw_json` | `tests/test_pathway_parity.py` for the family, plus the existing detector's own tests | per-family env var |
| **3. New work tree-only** | new detection work must add a pathway + a technique card; no new single-shot module accepted | review rule, `pathway_lint` in CI | — |
| **4. Retire legacy** | delete the converted module only after two full-suite + corpus runs and operator sign-off | full suite + corpus, twice | git revert |

Phase 1 is the important one: it proves the tree on the *existing* corpus without
changing a single finding. Nothing is "converted" until the tree reproduces the
fixture verdicts.

### 7.3 Fixtures

- **No fixture is edited, deleted, or regenerated in this design.** They remain
  the regression oracle.
- A new `tests/test_pathway_parity.py` derives a `(site, step, oracle)` from each
  fixture's *shape* (request transport, response behaviour, expected verdict) —
  never from `profile.fields.param` — runs the tree, and compares. Fixtures whose
  stub shape cannot be expressed as a step are listed as `unconvertible` with the
  reason; their detector stays legacy.
- The corpus stub currently lives inside `tests/test_article_corpus.py`. Parity
  needs the same stub, so Phase 1 extracts it to
  `tests/lab_app/article_stub.py` (a move, no behaviour change). Because that
  test file is shared, the extraction needs a claim entry + 50 s wait, and it is
  a separate commit by whoever owns the file at that time.
- **Expected collapse:** the 19 `verbose_error_probe` fixtures become one parity
  case with a vocabulary assertion; the 14 `reflection_probe` fixtures become
  three cases (HTML, attribute, encoded) plus transports. This is not "losing
  tests": the fixtures stay as the corpus, and the parity test asserts the same
  verdicts through the canonical step. `docs/PATHWAY_MIGRATION.md` records the
  mapping so a deleted duplicate is never mistaken for lost coverage.

### 7.4 What does not convert

- `command-fragment`, `file-write-path`, `session-material` roles: critical or
  state-changing; dossier-only. The tree can *describe* them (so a write-up can
  reference them) but the runner never executes those nodes.
- `checks.py` detectors that are orchestration (network scan, port scan, TLS,
  browser verification): they are not single-request route checks. They stay as
  collectors/checks; a tree may consume their findings as preconditions.
- Anything whose verdict needs a peer session and a stored object: class B,
  chain later, not "single-step with a name".

---

## 8. Worked example — `verbose_error_probe`

### 8.1 The tree

The demo tree is `Agent Talk/11-30-2026/tree_demo/verbose_error_tree.yaml`.
Its shape (abridged):

```text
entry: [non-numeric-query, non-numeric-json]

non-numeric-query  (query-syntax · query · non-numeric · error-signature)
  success → dbms-vocabulary
  failure → quote-query

quote-query        (query-syntax · query · quote-break · error-signature)
  success → dbms-vocabulary
  failure → next entry (non-numeric-json)

non-numeric-json   (query-syntax · json-body · non-numeric · error-signature)
  success → dbms-vocabulary
  failure → negative

dbms-vocabulary    (query-syntax · inherited · read-only · vocabulary-read)
  success → done
  failure → next variant

done: verdict_rule {marker-count: confirmed≥2, candidate=1}, emit dbms-family
```

Three injection nodes, one shared analysis node, one terminal. The 19 fixtures
all map onto it as one `non-numeric-query` step with 19 sources; the three
framework-traceback sources share that step and differ only in vocabulary
(`framework-trace` in the analysis node's `accept` set). `quote-break` exists as
the second attempt because the article set contains quote-based error oracles
even though no current fixture models one; the JSON node is the demonstration
branch (synthetic, labelled). The demo test asserts exactly this: 19 fixture
pathways + 2 synthetic ones → 5 nodes, 2 entries, 19 sources on the query step.

### 8.2 The demo files

| File | Purpose |
|---|---|
| `tree_demo/tree_lib.py` | closed vocabularies, `Step`/`Oracle`/`Pathway`/`Node`, canonical key, layered DAG merge, `lint`, role classifier, minimal runner |
| `tree_demo/verbose_error_tree.yaml` | the static tree above, hand-authored and schema-checked |
| `tree_demo/demo.py` | merges the 19 fixture-derived pathways + 2 synthetic alternates, prints the merge report, then runs the tree against a local read-only stub with four sites: a normal one, a renamed one (`colour` instead of `sku`), a reflection-only decoy, and a silent one |
| `tree_demo/test_tree_demo.py` | 11 unittest methods: 21 pathways collapse to 5 nodes and one terminal; renaming a selector in the fixture leaves every step key unchanged; the tree confirms on the renamed site, does not bind the reflection decoy, goes negative on the reachable-but-unaccepted site, and blocked on the silent one |

**Not executed.** Kali is unreachable from the edit host at every recorded
address; AGENTS.md forbids running Python/Udjat on Windows. The files are written
and reviewed by inspection only. The exact commands for the next agent on Kali:

```bash
cd /mnt/hgfs/Udjat
python "Agent Talk/11-30-2026/tree_demo/test_tree_demo.py"
python "Agent Talk/11-30-2026/tree_demo/demo.py"
```

Expected (asserted by the test, not claimed as measured):

- 21 pathway drafts → 5 nodes: 3 step nodes (`non-numeric-query`,
  `quote-query`, `non-numeric-json`) + 1 analysis node + 1 terminal;
- no node key contains a selector (asserted), and `/catalog` confirms under
  three different selector names `colour`, `paint`, `sku`;
- `/catalog?colour=` (SQL error, renamed) → `confirmed`;
- `/search?q=` (reflection only) → `blocked` (role `value-echo-html`);
- `/weak` (parser error with no accepted vocabulary) → `negative`;
- `/silent` (no measurable role) → `blocked` (role `unbound`).

### 8.3 Why this detector and not another

It has 19 fixtures (the third-largest detector set), all of one shape, plus three
different vocabularies (DBMS, framework trace) and a single-marker candidate rule.
It therefore exercises merge (19→1), branch (query→JSON), convergence
(analysis node shared), and evidence-driven verdicts in one small tree. A
reflection tree would show only branch-on-context; a traversal tree would show
only branch-on-encoding.

---

## 9. What the design review of the corpus found (no files edited)

These are observations for the owners, not changes:

1. **`portswigger-sqli-list-contents-oracle`** says "the same listing against
   Oracle, where the parser message names ORA", but its fixture response is the
   MySQL error text and its `expected` is `candidate`. The fixture models MySQL,
   not the article's Oracle path.
2. **`hacktricks-login-bypass`** reuses the MS Access/JET error case (same
   `/catalog/item` stub, same JET message) with a different technique sentence;
   it is not a login-bypass shape.
3. **All 19 `verbose_error_probe` fixtures are `GET` + query**, including
   `portswigger-sqli-xml-encoding-bypass`, whose article is about carrying the
   value through XML encoding. The corpus therefore cannot distinguish
   transport-level variants, which is exactly the branch the tree adds.
4. **`techniques/*.yaml` is a proto-node** (`endpoint_archetype`,
   `preconditions`, `oracle`) but `probe.mutate` is name-bound; it cannot be
   reused as-is. The tree reuses the pack as a *card*, not as a node.
5. **`playbook_engine.structural_tokens`** puts literals in namespaces
   (`param:`, `hdr:`, `cookie:`) and cannot express a role. This is not a bug —
   it is the matcher's job — but it is why matching cannot be the tree's
   identity layer.

Items 1–3 belong to the fixture owners (agent-3/agent-4); I did not touch them.

---

## 10. Pending decisions (operator)

| # | Decision | Recommendation |
|---|---|---|
| PD-1 | Store: YAML per family vs SQLite | YAML + git review; SQLite only if the tree count exceeds ~200 |
| PD-2 | Does an `oracle.accept` vocabulary difference ever branch? | No — merge; branching on wording recreates the 19-copy problem |
| PD-3 | Is `transport: inherited` allowed to merge analysis across channels? | Yes — that is the convergence that prevents duplicated logic |
| PD-4 | Who may write `pathways/`? | Machine writes only to `pathways_drafts/`; promotion is operator-only, same as playbooks |
| PD-5 | Do trees replace Playbook suggestions? | No — trees route execution; playbooks remain the suggest-only library |
| PD-6 | Do `checks.py` detectors migrate? | Only class A; leave orchestration checks alone |
| PD-7 | Are header role probes allowed? | Only the bounded read-only allowlist, on GET, 1 request/site; everything else stays observation-only |
| PD-8 | Does the corpus fixture schema gain a `pathway` block? | Not now; parity derives the step from the existing shape. Adding a block is a separate, owner-approved change |
| PD-9 | Does an extra request step before the same sink shift every later depth and block a merge? | Keep positional depth for now; if real corpora show it, exclude `read-only` observation steps from depth (they consume an answer, they do not reach the sink) |

---

## 11. Operator summary (Arabic)

**التصميم في جملتين:** كل ثغرة بقت شجرة قرار، عقدتها = **دور بنيوي مقاس**
(الباراميتر بيرجع في إيرور SQL، الباراميتر بيتحول لمسار ملف، الهيدر بيرجع في
الرد…) + **مكان الحقن** + **نوع الطعنة** + **إشارة النجاح**، مش اسم الباراميتر.
الطرق المتطابقة بتتدمج في عقدة واحدة بغض النظر عن اسم الباراميتر أو أسماء
الداتابيز، والاختلاف في مكان الحقن أو نوع الطعنة بيفتح فرع جديد، والبرنامج بيجرب
الفرع الأول ولو فشل ينتقل للتالي.

**مثال محسوس من النموذج:** 19 مقال عن *verbose error* كلهم GET + query +
non-numeric + error signature (6 عائلات DBMS + 3 framework traceback + 10 مقالات
تقنية) → **عقدة حقن واحدة** فيها 19 مصدر، وبعدها **عقدة تحليل واحدة** بتقرأ نوع
الداتابيز (7 عائلات في `accept`). لكن مسار JSON body — نفس القيمة ونفس الإشارة —
**اتفرّع** عند عقدة الحقن (`non-numeric-json`) لأنه مكان حقن مختلف، وبعدين رجع
**اندمج** تاني مع نفس عقدة قراءة النوع. ومسار quote-break (اصطناعي) بقى محاولة
تانية عبر `on_failure` بدل ما يتكرر. يعني 21 مسار = 5 عقد: 3 محاولات + عقدة
تحليل + terminal، ومن غير أي اسم باراميتر في الشجرة.

**الحالة:** التصميم والنموذج مكتوبين في `Agent Talk/11-30-2026/`، لكن Kali مش
موجودة من جهاز التحرير (كل العناوين المسجلة refused/timeout)، وممنوع تشغيل
Python على Windows، فالنموذج **متجربش**. أول ما Kali ترجع: الأمرين المكتوبين في
§8.2. مفيش أي detector أو fixture اتلمس، ومفيش commit أو push.

---

# Appendix A — `produces` / `consumes` vocabulary (PD-11)

**Status:** built from the 107 fixture-backed detectors' actual oracles (see
`CLASSIFICATION.md`), not from a generic capability list. Implementation and
validation live in `pathways/model.py` (`PRODUCES`, `CONSUMES`); the engine in
`pathways/engine.py` matches them.

## A.1 Rules

1. A token is a **fact about a capability**, never a payload, credential or
   parameter name. "The server fetches a URL I chose" is
   `internal-network-reach`; the URL itself is not part of the token.
2. `produces` belongs to a **step that establishes** the capability; `consumes`
   belongs to a **step that needs** it. A tree's entry steps declare
   `consumes`; any step may declare `produces` (the exit is the honest place).
3. Ports are excluded from the canonical step key. Two articles teaching the
   same step merge even if one names an extra downstream use; otherwise a
   single new write-up would fork every existing node.
4. Class C (offline/static) has **no ports** — no route is driven, so no
   capability is handed to a chain.
5. Class B exposes ports but stays code; the engine marks such a chain
   non-executable until its own harness is authorized.
6. The engine is bounded: max depth 3, max 40 requests, one use per segment,
   and no execution of any chain containing `state_change` or `auth_attempt`.

## A.2 Core tokens (each named by the detector that establishes it)

| Token | Meaning in a chain | Established by (examples) |
|---|---|---|
| `internal-network-reach` | the target makes an outbound request to a URL the caller chooses | `ssrf_url_fetch` (B) |
| `credential-material` | a secret, key, token or config value is readable | `config_disclosure_probe`, `dotenv_exposure_probe`, `secret_pattern_probe` |
| `source-disclosure` | source/commit/backup bytes are readable | `vcs_exposure_probe`, `backup_file_probe`, `source_map_probe` |
| `file-read` | a caller-chosen path returns file bytes | `traversal_read_probe`, `lfi_wrapper_probe`, `xxe_entity_probe` |
| `parser-error-vocabulary` | a query/parser error names its engine | `verbose_error_probe`, `orm_injection_probe`, `xpath_error_probe`, `coupon_sqli` |
| `api-schema` | a machine-readable API definition is available | `graphql_introspection_probe`, `api_schema_exposure_probe` |
| `route-inventory` | hidden/management routes are enumerated | `debug_surface_probe`, `robots_disclosure_probe`, `directory_listing_probe` |
| `html-injection` | caller markup survives unencoded in a document | `reflection_probe`, `dangling_markup_probe` |
| `browser-execution-context` | injected input can reach an executable browser sink | `csp_weakness_probe`, `csp_nonce_reuse_probe` |
| `template-evaluation` | caller syntax is evaluated server-side | `ssti_probe`, `text_interpolation_probe`, `xslt_injection_probe` |
| `token-forgery` | a token can be minted with attacker claims | `jwt_alg_none` |
| `authenticated-session` | a usable session is obtained | `default_credentials_probe` (B), `weak_password_policy_probe` (B) |
| `session-hijack` | a session identifier can be fixed/stolen | `session_fixation_probe` (B) |
| `cross-tenant-object-read` | another account's object is readable | `bola_object_read`, `unauth_object_read`, `firebase_rules_probe` |
| `restricted-function-access` | a denied route/function answers | `path_normalization_bypass`, `trusted_header_bypass`, `admin_bfla` |
| `cross-origin-read` | another origin can read the response | `cors_misconfig_probe`, `jsonp_probe`, `xssi_probe` |
| `host-header-reflection` | a caller host appears in a link/redirect | `host_header_probe` |
| `redirect-target-control` | the caller chooses a redirect target | `open_redirect_probe`, `oauth_redirect_probe` |
| `shared-cache-entry` | a private page can be stored by a shared cache | `cache_deception_probe` (B), `authenticated_cache_probe` |
| `deserialization-surface` | a serialized object format is exposed | `serialized_blob_probe` |
| `query-language-control` | the caller controls a query operator | `nosql_operator_probe`, `rsql_injection_probe` |
| `business-rule-bypass` | a pricing/quantity rule is not enforced | `negative_quantity_probe`, `numeric_bounds_probe` |
| `graphql-cost-amplification` | one request can multiply resolver work | `graphql_alias_probe`, `graphql_batching_probe` |

## A.3 Remaining closed tokens (terminal findings today)

`header-injection`, `websocket-hijack`, `clickjacking-surface`, `csrf-surface`,
`missing-browser-hardening`, `supply-chain-execution`, `content-disposition-control`,
`filesystem-metadata`, `username-enumeration`, `host-header-poisoning`,
`model-catalogue`, `identity-surface-map`, `bucket-enumeration`,
`document-markup-injection`, `formula-injection`, `log-injection`,
`request-echo`, `cookie-prefix-violation`, `distributed-auth-attempt`,
`privilege-write`, `predictable-token`, `predictable-identity`,
`command-syntax-oracle`, `reverse-tabnabbing`, `pre-mfa-session-access`,
`input-canonicalization`, `object-existence-oracle`,
`parameter-parsing-differential`, `xml-markup-injection`,
`real-time-stream-leak`, `saml-signing-waiver`, `stylesheet-import-control`,
`bearer-order-access`.

They are closed and validated even where no consumer exists yet; adding a token
requires editing `PRODUCES` **and** `CLASSIFICATION.md`, so the vocabulary cannot
drift silently.

## A.4 Operator-supplied consumes

`owner-session`, `peer-session`, `captured-token`, `session-material` are never
produced by a detector: the operator supplies them. The engine can use them as a
link only if a producer tree really produces the token, which none does — they
are preconditions, not exploits.

## A.5 Discovered chains and Kali verification

- No read-only chain is currently discovered from the fixture-backed batch.
  `graphql_introspection_probe` produces `api-schema`, but its only consumer,
  `graphql_depth_probe`, has no fixture and is barred by operator Q5.
- `ssrf_url_fetch → debug_surface_probe` via optional `internal-network-reach`
  is discovered and **withheld** (SSRF is `state_change` and external).

**Measured on Kali** at 2026-11-30 10:10 UTC (Python 3.14.7, HEAD `674f699`):
10/10 tests OK (`TEST_RC=0`); batch printer `BATCH_RC=0` with **12 trees**
(5-node/3-entry verbose error tree; 20-request management surface; GraphQL
schema producer without a consumer). Raw output is in
`KALI-RUN-2026-11-30.txt`. Batch A1 is a **draft**, not production code.
