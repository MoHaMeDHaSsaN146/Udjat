# Five duplicate bands: what they were, what was merged, what it measured

2026-10-26. Population: `labs/matrix-all/snapshots/exact-208-stable.db` — scan 1,
finished `2026-10-26T08:00:56.862923+00:00`, **223 findings / 208 endpoints**
(the frozen snapshot from the stability round). Library before the change:
**313** playbooks; after: **309** (five invalid `opencode4-cors-*` drafts are
skipped on every load and are not part of this count).

Status: **AUTHOR'S NUMBERS, RE-RUN IN A SELF-REVIEW, WITH OPERATOR SIGN-OFF ON
THE JUDGEMENT CALLS (2026-10-26).** `labs/disambig/REVIEW-RESULT-2026-10-26.md`
re-ran every claim from source (four confirmed, one only partially
reproducible). The category rulings are recorded in §7. Hard Rule 8 still wants
a reviewer who did not write the round.

**Round status: four of the five bands are merged and measured; the fifth
(cors) is an adopted exception (2026-10-26), final by operator decision — not a
TASK 2 merge, not a measurement, and not a code fix.** The earlier wording that
called it option (b) was wrong: (b) requires a discriminator, and none was
added. See §2 and §7.

---

## 1. TASK 1 — the five bands, exactly

They came from `gap_list.py` ("expected classes that sit in a tie but cannot be
judged" with `have=0`) and `_probe_dupes.py` (the same pair at the top of one
finding with the same score). The fixture names the canonical side in
`class_key` and lists both ids in `expect` — i.e. the harness itself treats them
as interchangeable spellings of one class.

| band | pair (absorbed → survivor) | shared observable | score before | categories | fixture `class_key` |
| --- | --- | --- | --- | --- | --- |
| etcd | `broad-etcd-version-anonymous` → `cybergym-etcd-version-exposure` | one GET `/version`, both confirm on `etcdserver` + `etcdcluster` | **0.7957 = 0.7957** | AUTHN vs INFO | `cybergym-etcd-version-exposure` |
| crossdomain | `broad-crossdomain-policy-wildcard` → `crossdomain-wildcard-trust-observation` | one GET `/crossdomain.xml`, `<allow-access-from domain="*">` | **0.7288 = 0.7288** | CLIENT vs CONFIG | `crossdomain-wildcard-trust-observation` |
| graphql | `broad-graphql-field-suggestions` → `opencode4-graphql-suggestions` | a "Did you mean" list of field names for an invalid field | **0.5919 = 0.5919** | INFO vs INFO | `opencode4-graphql-suggestions` |
| saml | `broad-saml-metadata-public` → `r3-saml-metadata-exposure` | one GET `/saml/metadata`, body is an `EntityDescriptor` | **0.8224 = 0.8224** | CONFIG vs AUTHN | `r3-saml-metadata-exposure` |
| cors | `cors-live-probe` ↔ `opencode3-cors-credentials` (**kept apart**) | ACAO reflects an arbitrary origin together with `Allow-Credentials: true` | **0.7467 = 0.7467** | CLIENT vs CONFIG | `opencode3-cors-credentials` |

Where the overlap does actual harm, per band (not "double counting" in general):

- **etcd**: finding f207 (`/version`) gets two suggestions at 0.7957, one
  claiming an authentication bypass and one a version disclosure — for the same
  44-byte body. The operator has to decide which class they are looking at from
  two rows that cite the same two markers.
- **crossdomain**: f110 gets two rows for one policy file, filed under CONFIG
  and CLIENT. `/crossdomain.xml` has no server configuration effect at all; the
  CONFIG label is simply the wrong shelf.
- **graphql**: f127 (`/graphql`) opens with **five** classes at 0.5919. The pair
  is one of them; removing it takes the tie from five to four, not to one. That
  is the band where the merge is necessary and demonstrably not sufficient.
- **saml**: f172 gets AUTHN and CONFIG rows at 0.8224 for the same metadata
  document. Publishing federation metadata bypasses no authentication mechanism,
  so at least one of the two labels is a claim the evidence does not support.
- **cors**: `/api/profile` gets two rows at 0.7467 — a passive header observation
  (draft, `requires_second_confirmation: true`, severity high) and the shipped
  live probe that actually sends the canary-origin and preflight requests. Here
  the two rows are **different stages of the same question**, not two spellings
  of one class, which is why this band is not merged.

Why the disambiguation layer could not fix any of this: an exemplar separates
classes by *evidence*, and these pairs produce the same matched-token list on
the same finding (`_probe_evidence.py`). No corpus entry, weight or
negative-control can split identical bytes. The overlap had to be resolved in
the library.

---

## 2. TASK 2 — four decisions and one exception

### etcd — merge (a). Confidence: high on identity, medium on category.
Same request, same path, same two markers, identical score on both snapshots
tested. Survivor is the fixture `class_key`. Category: **AUTHN**, operator
sign-off 2026-10-26 (the absorbed file's category). The endpoint answered
without the client certificate the mTLS gate should require — an
authentication-boundary failure — so the version pair is the observable, not
the whole class. INFO, kept in the first draft, is recorded as the rejected
alternative. Absorbed content that survived: "Report the version pair only. Do not read a
key." and the `etcd-version` body format.

### crossdomain — merge (a). Confidence: high on identity, medium on category.
Same GET, same wildcard grant, identical score. The survivor is the fixture
`class_key`. The absorbed file's `keywords` (`cross-domain`,
`allow-access-from`) and `body_formats` (`crossdomain-policy`) were previously
only inferred from the survivor's prose; they are now declared. Its
"report the policy path and the wildcard only" restraint was absorbed.
Category: **kept CONFIG** (2026-10-26). The operator approved the merge with a
reservation but did not sign off a category change, so none was applied. The
CONFIG → CLIENT proposal is recorded, not shipped: the mechanism is client-side
trust in a legacy policy file and OWASP WSTG v4.2 covers it under Client-side
Testing (WSTG-CLNT-08, Test Cross Site Flashing), but test location is not
classification authority and the category has no measured effect in this
round. Applying it needs explicit human sign-off.

### graphql — merge (a), as a sequence. Confidence: high on identity, high on the fix below.
Same class, same marker, identical score, but genuinely different request
shapes: the survivor POSTs a query, the absorbed file GETs an invalid field.
Servers differ on which one answers, so the merge keeps both — GET first, at
most one POST if GET says nothing. The absorbed `typename` keyword and the
`graphql-suggestions` body format were taken. **Not taken: exclusivity.** See
§4 for the false positive that the first draft of this merge introduced and how
it was removed.

### saml — merge (a). Confidence: high on identity, medium on category.
Same GET, same `EntityDescriptor` marker, identical score. Survivor is the
fixture `class_key` and the stricter of the two (its body format was already
exclusive). Absorbed: the `entitydescriptor` keyword and "report the entity ID
only". Category: **CONFIG**, operator sign-off 2026-10-26 (the absorbed
file's category). Publishing federation metadata bypasses no authentication
mechanism, and the artefact is a configuration document; AUTHN, the survivor's
original category, is recorded as the rejected alternative. This is a ruled
change, not a silent one: the question was raised in §5 and decided by the
operator.

### cors — **adopted exception (2026-10-26). Final by operator decision, not a TASK 2 merge.** Confidence: medium on "not a duplicate"; the exception is a product decision, not a measurement.
As first written this section claimed option (b) ("keep both") while also saying
"no new discriminator". That is a contradiction: **option (b) is defined as
keeping them apart *with* a discriminating exemplar or signal**, and none was
added. So this band does not satisfy the brief, and it is recorded here as an
exception rather than a decision.

Why none of the three options is available as things stand:

- **(a) merge** would have to pick one stage and remove a playbook that a
  working check depends on: `cors-live-probe` is shipped and wired into
  `checks.py` + `scan._bridge_cors_and_hygiene`; `opencode3-cors-credentials`
  has its own entry in `checks_pilot_batch3/opencode3_registry.py`. A merge
  without a code change leaves a check with no playbook (or the reverse).
- **(b) keep + discriminator** needs an engine capability the matcher does not
  have: a per-playbook "requires this token" constraint, or a queue-level
  preference. Editing keywords cannot separate two rows that both clear the
  same threshold, and `body_formats_required` is a body-document gate, not a
  header gate. Adding the signal is a small feature plus its own measurement —
  a separate round, not a silent edit here.
- **(c) cancel one** deletes a load-bearing class and needs explicit operator
  approval every time (AGENTS.md duplicate policy). The fixture also names
  `opencode3-cors-credentials` as `class_key`, so cancelling it would make the
  ground truth point at a class the library no longer has.

The pair is best read as **two stages of one condition** (passive header
observation vs the live 4-request confirmation), which is why the tie is not
"two spellings of one class" in the same sense as the other four bands. The
gap list grouped them because both had zero corpus coverage and tied on one
route, not because their evidence is identical. That makes the residual row a
**queue-presentation problem** (two rows for one finding), not a library
defect.

**Adopted 2026-10-26 (operator decision):** both stay, no merge, no
discriminator, and **no code or playbook change**. This is recorded as an
**adopted exception, not a code fix**: the operator explicitly accepted that
the queue will keep showing a double row for this condition. The residual is accepted on
purpose: the queue can still show two rows for one CORS condition on
`/api/profile`, and that is a conscious trade — the alternatives were orphaning
a wired check (a), adding an unmeasured new mechanism (b), or deleting a
load-bearing class and the fixture's `class_key` (c). A future queue-level rule
("prefer the executable confirmation and collapse the passive observation") is a
separate change with its own before/after; it is **not** part of this round and
is not a pending decision on this band. **4 of 5 bands closed by a documented
decision, 1 adopted exception.**

**No file was deleted.** The four absorbed files were moved to
`playbooks_drafts/superseded/`, each with a `# SUPERSEDED` header naming the
survivor and the reason. `load_playbooks_with_errors` globs
`playbooks_drafts/*.yaml` and does not descend, so they are out of the load
path; all four still parse as valid `Playbook` objects (checked), so a one-line
`mv` restores any of them. Deleting them is a separate action that needs
explicit operator approval.

---

## 3. TASK 3 — before/after on the frozen snapshot

Three states on **one** snapshot, so the population cannot move under the
measurement:

- **B0** the reconstructed pre-merge library (313: four survivors restored from
  `merge-decisions/before/`, four absorbed files re-added);
- **B1** the four absorbed ids dropped, survivors left byte-identical — the
  pure de-duplication control;
- **B2** the four absorbed ids dropped **and** the survivors replaced by
  `merge-decisions/after/` — the decision as applied.

| state | suggestions | added | removed | material change outside the bands |
| --- | --- | --- | --- | --- |
| B0 | **266** | — | — | — |
| B1 drop-only | **262** | 0 | 4 | **0** |
| B2 merged | **262** | 0 | 4 | **0** |

**B1 and B2 are identical** (`diff` of the two runs differs only in the label
line). The merged content — declared keywords, body formats, the GET-then-POST
sequence — changes **no score and no suggestion** on this snapshot. Its value is
knowledge preservation and coverage on documents this fixture does not contain;
it is not a measured recall gain, and this report does not claim one.

Per-band attribution of the four removed rows:

| band | finding | route | removed playbook |
| --- | --- | --- | --- |
| crossdomain | f110 | `/crossdomain.xml` | `broad-crossdomain-policy-wildcard` |
| graphql | f127 | `/graphql` | `broad-graphql-field-suggestions` |
| saml | f172 | `/saml/metadata` | `broad-saml-metadata-public` |
| etcd | f207 | `/version` | `broad-etcd-version-anonymous` |

Score of the survivors at their fixture route (B0 → B2):

| route | before | after | delta |
| --- | --- | --- | --- |
| `/version` | 0.7957 | **0.8455** | +0.0498 |
| `/crossdomain.xml` | 0.7288 | **0.7604** | +0.0316 |
| `/saml/metadata` | 0.8224 | **0.8455** | +0.0231 |
| `/graphql` (suggestions) | 0.5919 | **0.6046** | +0.0127 |
| `/api/profile` (cors, unchanged) | 0.7467 | 0.7465 | −0.0002 |

The rises are a side effect of the library shrinking, not of the merged text:
specificity is `(1 + ln(N/df)) / (1 + ln N)` and N went 313 → 309. The same
mechanism moves **95 pairs outside the bands**, with a worst case of
**|0.0046|**; no score crossed the 0.35 admission line anywhere, which is why
the material count outside the bands is zero. "Moved a little" and "changed
what the operator is told" are reported separately on purpose.

Second population, to check the claim is not snapshot-shaped:
`exact-206-0157.db` (206 findings, scan 1, finished
`2026-10-25T22:57:12Z`) → **270 → 266**, added 0, removed 4 (f102, f118, f160,
f191), **no material change outside the bands**, and every fixture expectation
still covered. Same direction, same per-band rows.

Double-count residue, measured (`merge_ties.py`):

| | findings whose top score is shared | redundant tie suggestions |
| --- | --- | --- |
| before | **19** | **22** |
| after | **16** | **18** |

The merge removed 4 redundant rows; 18 remain. Inside the five bands the residue
is exactly two: `/api/profile` (the cors pair, kept on purpose) and `/graphql`,
where four GraphQL classes still tie at 0.6046. The rest is unrelated and
pre-existing (`password-reset-user-enumeration` ×3, `web-cache-deception`,
`golang-pprof-debug-exposed`, `r3-oauth-implicit-flow-exposure`, …). The band
list was a sample of the problem, not the whole of it.

---

## 4. The graphql near-miss (found and fixed in this round)

The first applied version of the graphql merge rewrote the survivor's
`technique` to:

> … discloses schema field names **without introspection being enabled**.

and set `body_formats_required: true` on the survivor.

Two separate problems, both measured:

1. **A new false positive.** Format inference (`_playbook_body_formats`) is
   phrase-based and scanned the technique; "introspection" was read as a
   *claim* of the `graphql-introspection` format. On f83 (`/c2/graphql`, an
   introspection body with no suggestion list) the draft fired with
   `matched=[graphql, graphql-introspection (body format)]`, score **0.6362** —
   a different class, raised by this merge alone. Text negation ("without") is
   invisible to the inference.
2. **An unforced narrowing.** `body_formats_required` was present in **neither**
   source file. It hid problem 1 by making the declared format the whole claim,
   which also means a capture that cannot label the body would stop matching the
   class entirely.

Fix: the flag is gone (the survivor keeps its original firing conditions, with
`body_formats: [graphql-suggestions]` declared but not exclusive), and the
technique now says "even when the server intends to expose none" — same meaning,
no format phrase. Re-measured: f83 **0 suggestions before and after**, and
B1 == B2 again (262, added 0). The incident is recorded in the playbook's own
notes so the wording is not "cleaned up" back into the bug.

This is the one place where the round changed a draft's *behaviour* beyond
removing the duplicate, and it changed it back to the pre-merge behaviour.

---

## 5. Open questions and disagreements (recorded, not silently decided)

- **Categories — RESOLVED by operator sign-off (2026-10-26), see §7.** SAML is
  CONFIG (publishing metadata bypasses no authentication); etcd is AUTHN (the
  endpoint answered without the mTLS client certificate — an
  authentication-boundary failure); crossdomain stays CONFIG (the merge is
  approved, the CONFIG → CLIENT proposal is recorded but not adopted). These
  are taxonomy rulings with zero measured score effect, not matcher changes.
- **graphql, remaining tie — DECIDED AS AN OPEN ITEM, not this round.** Four
  GraphQL classes still tie at 0.6046 on `/graphql`
  (`opencode3-graphql-introspection`, `opencode4-graphql-batching`,
  `opencode4-graphql-get-query`, `opencode4-graphql-suggestions`). They are
  different classes, and the recorded evidence on that route does not contain a
  token that separates them: the capture for `/c2/graphql` has an **empty
  body**, and the `/graphql` finding carries only the introspection format. Any
  tie-break written now would be a guess dressed as a measurement. Closing it
  needs collector work (capture the GraphQL error body / response shape) and a
  real second route, so it is deferred to a dedicated round with that
  measurement — not folded into a merge review.
- **cors, adopted exception (2026-10-26), not a fix.** Both stay, no
  discriminator, no code change (see §2). The operator accepted the double row
  on `/api/profile` explicitly; a queue-level collapse is future work, not a
  pending decision on this band.
- **The fixture still lists retired ids in `expect`** (e.g.
  `["broad-etcd-version-anonymous", "cybergym-etcd-version-exposure"]`).
  Deliberate: `expect` is "any acceptable spelling", and retro-editing ground
  truth to match the implementation is how a fixture stops being evidence. The
  harness's check is "at least one expected class survives", which passes.
- **Five `playbooks_drafts/opencode4-cors-*.yaml` still fail schema validation**
  (`bad category 'CORS'`) and have never been matchable. Pre-existing, out of
  scope, not touched.

---

## 6. Reproduce

```
python labs/disambig/measure_merges.py --db labs/matrix-all/snapshots/exact-208-stable.db \
    --after-dir labs/disambig/merge-decisions/before --label "B1 drop-only"   # 262, -4, 0 added
python labs/disambig/measure_merges.py --db labs/matrix-all/snapshots/exact-208-stable.db \
    --after-dir labs/disambig/merge-decisions/after --label "B2 merged"       # identical to B1
python labs/disambig/measure_merges.py --db labs/matrix-all/snapshots/exact-206-0157.db \
    --after-dir labs/disambig/merge-decisions/after --label "B2 exact-206"    # 266, -4
python labs/disambig/merge_ties.py                                            # 22 -> 18 redundant
python labs/disambig/_post_merge_check.py                                     # 309 loaded, 5 known invalid
```

Raw runs: `merges-B1.txt`, `merges-B2.txt`, `merges-B2-206.txt`. Recorded
inputs: `merge-decisions/{before,absorbed,after}/`. Changed files:
`playbooks_drafts/{cybergym-etcd-version-exposure,crossdomain-wildcard-trust-observation,opencode4-graphql-suggestions,r3-saml-metadata-exposure}.yaml`,
the four files under `playbooks_drafts/superseded/`, `playbooks_drafts/superseded/README.md`,
and the scripts named above. `app/` was not touched. Nothing pushed.

---

## 7. Resolution (2026-10-26)

Reviewed in `labs/disambig/REVIEW-RESULT-2026-10-26.md` — a self-review that
re-ran every number from source. Four of five claims reproduced; the pre-fix
graphql score (0.6362) is author-log-only because the intermediate file was
overwritten before the commit. Operator sign-off on the judgement calls:

| band | ruling | shipped category |
| --- | --- | --- |
| etcd | merge (a) stands; **AUTHN** | AUTHN (`cybergym-etcd-version-exposure`) |
| saml | merge (a) stands; **CONFIG** | CONFIG (`r3-saml-metadata-exposure`) |
| crossdomain | merge (a) approved with reservation; **category unchanged** | CONFIG; CLIENT is a proposal, not adopted |
| graphql | merge (a) stands; 4-way tie deferred | INFO (unchanged) |
| cors | adopted exception; both stay; no discriminator; no code change | unchanged |

Consequences: the category edits are applied to the three playbooks and to
`merge-decisions/after/`; they change no score (category is not scored), so the
measured merge is unchanged (B2 262 / 266, 0 added, 4 removed, nothing material
outside the bands). The CORS residual is accepted on purpose and recorded as an
**adopted exception, not a code fix** — the queue can still emit two rows for
one condition. The graphql tie remains an open item with named missing evidence
(the captured body for `/c2/graphql` is empty). The self-review reduces author
bias but is not an independent review; Hard Rule 8 close-out still wants a
reviewer who did not write the round.
