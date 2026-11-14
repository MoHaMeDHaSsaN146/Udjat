# Playbook authoring standard

Status: authored 2026-10-19 against revision `b90ace3`.
Scope: curriculum and didactic packaging only. Nothing in this document
changes engine behavior, matching, approval, scope, or the playbook loader.

This is the prerequisite for every other curriculum artifact: a pack, card,
drill, or gallery entry that contradicts this document is wrong even if it
is useful prose.

## 1. What this standard governs

It governs the content an operator or author adds to:

- `playbooks/*.yaml` — the `steps`, `verification`, `references`, `notes`
  and `tier` fields the schema already accepts;
- `curriculum/<pack>/` — manifests, SKILL.md, evidence examples, drill
  sheets;
- generated reference output from `scripts/build_curriculum_index.py`
  (census) and hand-authored learning paths.

It does **not** govern:

- matching, scoring, priors, tiers, `applies_to` or `exclude` behavior;
- approval, scope, budget, OAST or evidence-store implementation;
- the meaning or reliability of a verdict.

The test for every artifact: if the engine were rebuilt tomorrow with the
same behavior, would the artifact still be true? If it teaches engine
behavior, it must cite the symbol that owns that behavior, not restate it.

## 2. Two vocabularies, never conflated

Udjat has two different questions:

- **GATES** — where the tool stops a learner. This is about the obstacle.
- **CONSENT** — what the operator does to authorize passing that obstacle.
  This is about the action.

A gate is not consent. A consent layer is not a gate. Curriculum artifacts
must use these words consistently so a learner can answer two separate
questions: *what will stop me?* and *what do I have to do?*

## 3. GATES taxonomy

### 3.1 Suggestion filter

The matcher proposes; it does not permit. `app/playbook_engine.py`
`match_score` compares a playbook against a finding, `applies_to` and
`exclude` suppress unsafe or irrelevant matches, and results below
`SUGGEST_THRESHOLD` are filtered before ordering and priors. The `reason`
string records the matched terms.

Teaching consequence: a suggestion means "this trigger matched", not "this
target is vulnerable" and not "you may run this". A missing suggestion is
not evidence of safety either — precision is deliberately favored.

### 3.2 Approval requirement

Hard Rule 2 in `AGENTS.md`: `auto_try` is false on every playbook, always.
The engine may only execute an explicitly approved match. Approval is
per-match, and `app/checks.py` `run_check` re-checks scope through
`app/scope.py` `check_or_raise` before anything active runs. A scope
refusal is recorded and returned as an error; it is never silently skipped.

Teaching consequence: there is no "run all suggested checks" path. Approval
of a match is layer 0 consent for that one target and that one check.

### 3.3 In-check confirmations

Inside an approved run there may be another stop:

- the YAML field `requires_second_confirmation` on `Playbook`, resolved by
  `app/checks.py` `needs_second_confirmation` (legacy ids are a fallback,
  not the authoring path);
- a required `confirm` checkbox in `INPUT_SPECS`;
- the authorization-matrix preview digest: `web.py` binds approval to
  `preview_digest`, so what the operator previewed is what runs.

Teaching consequence: approving the suggestion is not the same as confirming
the specific loud action. Cards must name which one they are asking for.

### 3.4 Environment refusals

These are conditions the operator cannot approve away per run:

- **Scope refusal** — target is not in `.scope`; `check_or_raise` refuses.
- **Budget/adapter refusal** — `app/collectors/_shell.py` `budget_blocked`
  refuses a binary whose per-message enforcement is not bounded; the
  adapter may also refuse an unapproved argument shape.
- **Tool absence** — an in-house bounded fallback or a declared skip,
  never a fake verdict.
- **A-32 input whitelist** — `_validate_inputs` rejects unknown non-empty
  keys and says what the check accepts; nothing runs.
- **Evidence/environment preconditions** — an OAST confirmation without an
  active session, or a scan-bound match that does not exist.

A refusal must surface as an explicit `error` (“did not run …”), never as
`inconclusive` or `not_found`. `checks._shell_blocked` owns the returncode
126 translation. Teaching consequence: an `error` is an infrastructure
fact, not a vulnerability result.

## 4. CONSENT patterns

Base approval is layer 0 and is always required. Three additional layers
exist, and a playbook may combine them.

| Layer | Mechanism | What it authorizes | Where it lives |
|---|---|---|---|
| 0 | Approve one `playbook_matches` row | Running this check once, on this finding, in scope | Suggestions UI; `auto_try: false` |
| 1 | `requires_second_confirmation: true` | A loud or credential-adjacent action beyond ordinary approval | Playbook YAML; `needs_second_confirmation` |
| 2 | Required `confirm` checkbox in `INPUT_SPECS` | The same second confirmation, rendered as an explicit field | `app/checks.py` `INPUT_SPECS` / `_validate_inputs` |
| 3 | OAST double gate: `oob_confirm` plus an active `oast_session` | Sending an out-of-band callback payload | `INPUT_SPECS`; `check_ssrf_probe` / XXE check |

Rules for reading the table:

- Layer 1 and layer 2 often express the same intent; the YAML flag is the
  authoritative declaration and the checkbox is the enforceable surface.
  Some checks use only the checkbox (`lfi-traversal-probe`,
  `otp-rate-limit-check`, `session-fixation-check`,
  `timing-attack-user-enum`); that is still a consent layer, not a lesser
  check.
- Layer 3 is **not** merely another checkbox. It authorizes traffic to an
  external OAST listener. It requires both the `oob_confirm` opt-in and a
  registered session, and it confirms only a correlated event, never a body
  guess.
- The SSRF `allow_metadata` checkbox is a **payload-class opt-in**, not a
  consent layer. It widens what may be contacted (cloud metadata ranges)
  and is default-deny; it does not replace approval or OAST consent.
- `authorization-matrix` has layer 1 plus a preview-digest binding rather
  than a `confirm` field; the operator authorizes the exact matrix that was
  previewed.
- **G12 boundary (authoring rule, not engine behavior):** the automatic
  `requires_second_confirmation` convention used when ingesting drafts
  covers only the `AUTHN` and `SESS` categories. `INPVAL` techniques whose
  confirmation depends on an out-of-band callback are **not** auto-flagged;
  authors and reviewers must set `requires_second_confirmation` (and the
  OAST `oob_confirm` opt-in where applicable) explicitly.

### 4.1 Environment gate: documented acceptance, not per-run consent

The environment gate is not consent-free. Its only through-path is the
per-tool "record live acceptance" act with a mandatory evidence note:
`app/adapters.py` `record_live_acceptance` writes the note, and
`live_verified` reads it. `app/collectors/_shell.py` `budget_blocked` passes
only when both the bounded-profile half and the recorded-evidence half
hold. This is **documented acceptance**: a deliberate, auditable statement
that the tool was accepted in a live environment, not a per-run approval.
A report may not claim live coverage without that evidence. Cite this rule
by name in any card whose environment behavior can refuse a run.

## 5. Cards, INPUT_SPECS, and the zero-input class

A SKILL CARD renders:

- the playbook's trigger, technique and safety notes;
- the operator contract from `INPUT_SPECS`: field names, labels, defaults,
  caps, required-ness and confirmation class;
- consent layers and exam lane;
- one example outcome pair (confirmed / not_found);
- one "how this can lie" note;
- a prefill lesson when a URL/param field can be prefilled from a finding.

Rendering `INPUT_SPECS` is mandatory, not optional: for most checks the
real contract exists only there, and a card that hides it teaches the
trigger while hiding the exam rules.

Three checks have no operator input fields at all:
`http-methods-xst`, `heartbleed-weak-ssl`, `shellshock-cgi-probe`. Their
cards must say plainly that they run with defaults, and must not invent
fields.

## 6. Mandatory SKILL.md boilerplate

Every pack's `SKILL.md` must contain a section that answers, in the
learner's own words:

> Which gate you stand before, and what that gate accepts as authorization.

That sentence is the non-negotiable boilerplate. A pack that lists playbook
ids without it is a table of contents, not a skill.

## 7. Tier-floor policy

The convention "a playbook may be raised to `trusted` when `steps`,
`verification` and `references` are all present" governs the **authored YAML
floor** only. It is review-time policy, not code.

`app/playbook_engine.py` `effective_tier` remains stats-derived and
per-project. Curriculum artifacts never render it as an authored property,
never rank packs by it, and never write it back. The census may show a
labeled "tier floor (authored)" column, sourced from the YAML field.

## 8. Citation and revision pin

1. Cite **file + symbol** in every hand-authored curriculum artifact.
   Line ranges are allowed only in generated output (the census), because
   they are re-derived each run.
2. Cite logic; never paraphrase decision code. Walkthroughs may quote
   runtime artifacts verbatim (reason strings, verdict lines, redacted
   evidence excerpts) because those are outputs, not logic.
3. Every artifact carries a revision pin. Against committed work: the
   commit hash. Against uncommitted work: the commit hash plus
   `uncommitted @ <date/time>`, or an explicit `uncommitted @ <date/time>`
   tag. A pin against a moving tree without one of those is a lie.
4. Gallery entries inherit the pin, are dated, cite symbols and quote
   outputs. They grow one real event at a time; they are never bulk-rewritten.

## 9. Review checklist

Before a playbook or pack is accepted:

- [ ] `steps` at most 20 entries, each at most 2000 characters
      (`Playbook._steps_capped`).
- [ ] `references` at most 10, `http`/`https` only
      (`Playbook._refs_http`).
- [ ] `verification` states true-positive and false-positive hooks.
- [ ] The card renders the actual `INPUT_SPECS` fields, including defaults
      and caps.
- [ ] Consent layers named explicitly; gates and consent not conflated.
- [ ] Environment refusals named where relevant, using "documented
      acceptance" for the live-acceptance path.
- [ ] Exam lane stated: loopback-graded or declared-external.
- [ ] Example outcome pair exists and is redacted/synthetic.
- [ ] "How this can lie" note exists.
- [ ] Prefill lesson present for URL/param cards.
- [ ] Tier-floor claim matches the YAML, never `effective_tier`.
- [ ] No engine, web-form or loader change accompanies the content.

## 10. Enrollment order

1. This standard.
2. Worked-example pack: `ssrf-oob-probe` and `xxe-oob-probe` (simplest
   automated path; layer 3 already documented in the YAML notes).
3. The seven second-confirmation cards: `ssti-probe`,
   `sqlmap-injection-probe`, `dalfox-xss-probe`,
   `command-injection-probe`, `http-smuggling-probe`,
   `password-spray-check`, `authorization-matrix`.
4. The rest of the current corpus (32 playbooks at this pin).
5. Optional, only after 1–4: target the ingestion prompt at this standard.
   Until then, ingested drafts must not be treated as curriculum.

Reading depth is progressive disclosure over existing fields: a novice
reads `steps`; an expert reads `technique`, `verification` and `references`.
One corpus, two depths, no duplicate prose.

## 11. Non-goals

- No pack data into matching, `web.py` forms, or the loader.
- No new drill runner or parallel drill schema.
- No auto-grader for report prose.
- No engine behavior change, no second model dependency, no model training.
- No reorganization of `playbooks/`.

## 12. Ingestion boundaries (declared)

These fences are deliberate, not pending work:

- The single write-up web path stays `extract_raw` → **one** draft → **one**
  review form. Multi-item volume belongs to
  `python -m app.ingestion.batch`; the web path never extracts additional
  items in the background and never silently discards any.
- Reference scrapers and robots-driven feeds are out of scope. Only
  operator-supplied files/URLs enter ingestion; `read_url` remains the
  single-URL primitive.
- `api_specs.py` and the global exploit/CVE sync lanes stay context/reference
  lanes. They are not detection-pattern learning and are not hooked into
  ingestion.
- `EXTRACTION_PROMPT` keeps its spec-verbatim rules; the web path only
  splits transport (rules as system, write-up as an untrusted user
  attachment). This is not a claim that prompt injection is solved.

## `steps`/`verification` are matcher input, `notes` is not

`playbook_engine._playbook_evidence` builds the playbook's evidence tokens from the
identity (`id`, `trigger`) **and** from `steps` + `verification`. `notes` is never read
by the matcher. A promoted playbook whose detail moved into `notes` therefore scores
`0.0` on exactly the findings it used to match — measured 2026-11-11 on the CSRF
playbook: the draft scored `0.7975` (`csrf [Tier A]`, `no-samesite (cookie) [Tier B]`),
the same text with the detail in `notes` scored `0.0`.

Consequences for authors:

- Keep the `steps`/`verification` block when a playbook moves between
  `playbooks_drafts/` and `playbooks/`; do not "clean it up" into `notes`.
- A structural token the capture emits (e.g. `cookie:no-samesite`, `body:<format>`) only
  matches when the playbook text names it. Naming the token is the intended mechanism,
  not a workaround — the prose around it still has to be true of the check.
- A Tier A token alone is not enough: the pair needs at least one Tier B hit, so a
  read-only check that only ever sees a route word needs its real observation named.
- Do **not** name verdict words (`confirmed`, `not_found`, `inconclusive`) in a playbook
  that the engine also feeds findings *about*: they tokenise as `param:<word>` and
  `test_endpoint_inputs.SecondOrderBridgeTests` rejects a suggestion that carries its own
  evidence.
