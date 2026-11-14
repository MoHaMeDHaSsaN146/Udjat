# Independent-style review result — five bands (2026-10-26)

**Status (2026-10-26): operator sign-off recorded in "Resolution" at the end.
The self-review limitation below still stands.**

Reviewer: the author wearing a second hat. **This is a self-review, not an
independent one.** It re-runs every number from source and argues against the
decisions, but it cannot remove author bias; the Hard Rule 8 sign-off still
needs a person who did not write this round.

Input reviewed: `labs/disambig/REVIEW-REQUEST-2026-10-26.md`, the report, the
committed tree at `bb8e809`, and fresh runs of the existing scripts. Nothing
below is accepted because the report says it; each claim has a command and an
output behind it.

Raw runs (this session): `.tmp/review-b1.txt`, `.tmp/review-b2.txt`,
`.tmp/review-b2-206.txt`, `.tmp/review-ties.txt`, `.tmp/review-loader.txt`,
`.tmp/review-f83.txt`.

---

## 1. The five claims

| # | claim | verdict | what the re-run showed |
| --- | --- | --- | --- |
| 1 | The five bands are the right five | **✅ (with a scope limit)** | `gap_list.py` shows the five bands' `have=0 unlocks=2` members: both crossdomain and etcd ids, the graphql and saml sides, and `cors-live-probe` (the CORS partner comes from `_probe_dupes.py` and the fixture, not from that list). `_probe_dupes.py` reports **0 identical-inventory groups** in the 309-playbook library — no pair shares an identical evidence inventory. That is a **sufficient** condition for an unfixable tie, not an exhaustive proof that no other pair can tie; the five are the gap-list pairs, and the report does not claim they are all ties. Limit: 18 redundant tie rows remain, including the 4-way `/graphql` tie, which is out of scope. |
| 2 | 266 → 262, 0 added, 4 removed, no material change outside the bands | **✅** | `measure_merges.py --after-dir before` → **262 / before 266**, `added=0 removed=4`, `material changes outside the five bands: 0`. `--after-dir after` gives the same numbers; `diff` of B1 vs B2 differs only in the "replaced from before/after" line. Removed: f110 `/crossdomain.xml`, f127 `/graphql`, f172 `/saml/metadata`, f207 `/version`. |
| 3 | `exact-206` reproduces 270 → 266 | **✅** | Fresh run: **266 / before 270**, `added=0 removed=4`, outside bands **0**, every expectation `ok`, exit 0. Same four rows (f102/f118/f160/f191). |
| 4 | The graphql false positive is gone | **⚠️ partially verified** | Current state is confirmed: `_probe_f83.py` → **0 before, 0 after**; the technique no longer contains "introspection"; `body_formats_required` is off. **But the pre-fix 0.6362 and the exact causal chain are author-log-only**: the intermediate `after/opencode4-graphql-suggestions.yaml` (with the old wording + flag) was overwritten before the commit, so it cannot be reconstructed from the tree. The fix is real; the incident's magnitude is not independently reproducible. |
| 5 | Nothing was deleted; four files moved; still parse; loader does not descend | **✅ (with a semantic caveat)** | Four YAMLs + README under `playbooks_drafts/superseded/`, each headed `# SUPERSEDED …`; originals absent from `playbooks_drafts/*.yaml`; all four parse as valid `Playbook` (checked); loader **309 valid / 5 invalid**, absorbed ids MISSING from the loaded set. Caveat: from the matcher's point of view the four classes **are** gone — "no deletion" is true on disk and reversible by `mv`, not true behaviourally. |

Supporting numbers re-measured, not copied:

- ties: **19 findings / 22 redundant** before → **16 / 18** after;
- drift: 106 pairs move, 95 outside the bands, max **|0.0046|**, no score crosses 0.35;
- band scores B0 → B2: `/version` 0.7957 → 0.8455, `/crossdomain.xml` 0.7288 →
  0.7604, `/saml/metadata` 0.8224 → 0.8455, `/graphql` 0.5919 → 0.6046,
  `/api/profile` 0.7467 → 0.7465;
- library 313 → 309; commits: `bb8e809`.

---

## 2. The four decisions

### SAML — AUTHN kept vs CONFIG absorbed
**Counterargument tested:** publishing federation metadata is a configuration
disclosure; no authentication mechanism is bypassed, so CONFIG is the honest
shelf and AUTHN may overstate the finding. The survivor's own note concedes
this. **Rebuttal:** SAML metadata is part of the authentication fabric (entity
IDs, ACS URLs, signing certificates), and its exposure can enable SSO-level
attacks, so AUTHN is defensible. No external authority settles it; the fixture
names the survivor `class_key`.
**Verdict: موافق بتحفظ.** The merge is sound; the category is a judgement call.
If category drives severity/triage, it needs **human sign-off**.

### etcd — INFO kept vs AUTHN absorbed
**Counterargument tested:** the finding is not merely a version string — the
endpoint answered **without the client certificate** the mTLS gate should
require. That is an authentication-boundary failure, and AUTHN names it better
than INFO. The playbook itself says the 2379 API being reachable is what makes
it matter. **Rebuttal:** the *observed artefact* is a version pair; the mTLS
consequence is a step in the same playbook, and INFO avoids claiming a bypass
the capture did not prove.
**Verdict: موافق بتحفظ.** No measurement distinguishes the labels. If the
category is used for prioritisation, a human should choose; the observable
supports INFO, the boundary failure supports AUTHN.

### crossdomain — CONFIG → CLIENT
**Counterargument tested:** `crossdomain.xml` is a server-served policy file;
CONFIG is the natural shelf. WSTG places the *test* under client-side testing
(WSTG-CLNT-08, Cross Site Flashing), but test location does not automatically
reclassify the finding, and the category has **zero** measured effect in this
round. Changing it also moves historical category counts without a migration
note. **Rebuttal:** the risk is cross-origin data read, a client-side trust
failure; the absorbed file already claimed CLIENT, and WSTG is an authority.
**Verdict: موافق بتحفظ على الدمج؛ تغيير الفئة يحتاج human sign-off.**
Recommendation if no human is available: keep the merge, **revert the category
to CONFIG** and record CLIENT as a proposed taxonomy change — a dedup round
should not silently reclassify.

### CORS — adopted exception
**Counterargument tested:** TASK 2 required (a), (b) or (c); an exception means
the band is **not resolved**. The queue still emits two rows for one condition.
The "two stages" rationale is a product claim, not a matcher measurement: the
two playbooks' evidence on `/api/profile` is close enough to tie at 0.7465, and
the stage difference lives in the check registries, not in the evidence. So the
exception is an **accepted defect**, not a fix. **Rebuttal:** merging would
orphan a wired check, (b) needs a new engine/queue mechanism, and (c) would
delete a load-bearing class and the fixture's `class_key`; the operator has
explicitly adopted the residual.
**Verdict: موافق بتحفظ.** Legitimate as an operator-accepted exception,
documented as such; **not** legitimate as "5/5 closed". Needs **human sign-off**
on accepting the double row, and a separate measured queue rule if it is ever
removed.

---

## 3. Contradictions and gaps found

1. **The merge is behaviourally a de-duplication, not a merge.** B1 == B2 means
   the absorbed keywords, body formats and GET→POST sequence change **no score**
   on either snapshot. The round is honest about this; the gap is that the
   "merged content" is unproven, so it must not be cited as a recall improvement.
2. **"No deletion" is a disk statement, not a library statement.** The four
   classes are out of the matcher's load path. Reversible by `mv`, but gone from
   behaviour now.
3. **The three category calls are unmeasured.** The round measures suggestions
   and scores; category changes have no effect on either. They are taxonomy
   decisions, and two of the three have a credible opposite reading.
4. **The graphql incident's magnitude is not preserved.** The fix is verified;
   the 0.6362 pre-fix number lives only in the author's log because the
   intermediate file was overwritten. For a future audit, keep the pre-fix
   variant (or at least its hash/output) next to the fix.
5. **The fixture's `expect` is a set of acceptable spellings, not a uniqueness
   check.** Keeping the retired ids there is defensible ground truth, but it
   means the fixture cannot catch a future regression where both spellings
   return. A separate assertion ("the absorbed id must not be suggested") is
   missing.
6. **The 4-way `/graphql` tie is still open and correctly deferred.** The exact
   missing evidence is now named: f83 `/c2/graphql` stores `status=200`,
   `application/json`, `content-length=178`, **body `''`**; the `/graphql`
   finding carries only `body:graphql-introspection`. No tie-break should be
   attempted before that body is captured.
7. **This review is a self-review.** Re-running scripts catches arithmetic and
   reproducibility errors; it does not catch shared assumptions. The external
   sign-off is still missing.

---

## 4. Is the round ready to close?

**No — not in the Hard Rule 8 sense.** The measured de-duplication is
reproducible and safe to keep (four merges, 0 additions, no material change
outside the bands, second population reproduces). The **classification** part is
not closed:

- **Needs human sign-off (explicitly):**
  1. SAML category (AUTHN vs CONFIG).
  2. etcd category (INFO vs AUTHN).
  3. crossdomain category (CONFIG → CLIENT); if not signed off, revert to
     CONFIG and keep the merge.
  4. CORS adopted exception: accepting the double row / the future queue rule.
  5. External review of the numbers (this self-review is not a substitute).
- **Deferred, not blocking this round:** the graphql 4-way tie, with the exact
  missing evidence and the starting point recorded above.
- **Can be closed now:** the four merges themselves and the "no material change
  outside the bands" claim, because they are re-run and reproducible.

Bottom line: **ready to close the measured merge; not ready to close the
classification decisions or the CORS residual.** The round should be recorded as
"4/5 merged + 1 adopted exception + 1 open item", not "done".

> **Update 2026-10-26:** items 1–4 of the sign-off list were ruled by the
> operator — see "Resolution" below. Item 5 (external review) and the graphql
> open item still stand.

---

## Resolution — operator sign-off (2026-10-26, appended after the review)

The operator ruled on the open judgement calls. Nothing above is rewritten;
this section records the ruling and what changed on disk.

| item | ruling | applied |
| --- | --- | --- |
| SAML category | **CONFIG** (AUTHN rejected) | `r3-saml-metadata-exposure` AUTHN → CONFIG |
| etcd category | **AUTHN** (INFO rejected) | `cybergym-etcd-version-exposure` INFO → AUTHN |
| crossdomain | **merge approved with reservation; category change NOT signed off** | category stays CONFIG; CLIENT remains a proposal |
| CORS | **adopted exception accepted**, double row accepted | no change; recorded as an adopted exception, not a code fix |

Consequences:

- The "needs human sign-off" blockers on SAML and etcd are closed by this
  ruling. The crossdomain **category** blocker is still open; the merge itself
  is not blocked.
- The self-review limitation stands: this was not an independent review.
- The graphql 4-way tie is untouched: the captured body for f83 `/c2/graphql`
  is still the missing evidence.
- Post-edit re-run: `measure_merges.py` B2 is still 262/266, 0 added, 4
  removed; loader 309/5; the five suites 180 OK (category is not scored, so the
  numbers must not move).
