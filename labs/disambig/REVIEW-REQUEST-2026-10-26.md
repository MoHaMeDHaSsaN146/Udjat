# Independent review request — five duplicate bands (2026-10-26)

Reviewer: someone other than the author, with the shared checkout and a working
shell. This round changes classification (Hard Rule 8), so the author's own
numbers are not the close-out.

**Status (2026-10-26): reviewed — see `REVIEW-RESULT-2026-10-26.md`; the
category rulings are in its "Resolution" section. This file is kept as the
original request, not rewritten.**

Read first: `labs/disambig/REPORT-2026-10-26-merges.md`. The short version is in
`PROGRESS.md` under "Disambiguation: five duplicate bands…". The recorded inputs
are in `labs/disambig/merge-decisions/{before,absorbed,after}/`.

## Claims to verify

1. **The five bands are the right five.** Each pair scores identically on one
   fixture route before the change: etcd 0.7957, crossdomain 0.7288, graphql
   0.5919, saml 0.8224, cors 0.7467. Check the list against `gap_list.py` and
   `fixtures.json`; check that no sixth band was missed by the same rule.
2. **Four merges preserve behaviour.** On `exact-208-stable.db` (223 findings):
   B0 266 → B1 262 → B2 262; 0 added, exactly 4 removed (f110, f127, f172,
   f207); no material change outside the bands. **B1 and B2 are identical**, so
   the absorbed text is unmeasured — do not accept a claim that it improves
   recall.
3. **Second population.** `exact-206-0157.db`: 270 → 266, same four rows
   (f102/f118/f160/f191), 0 added, expectations covered.
4. **The movement is corpus-size drift, not content.** 95 pairs outside the
   bands move by |≤0.0046| because N falls 313 → 309 in
   `(1+ln(N/df))/(1+ln N)`; no score crosses 0.35.
5. **The graphql false positive is really gone.** f83 `/c2/graphql` had fired
   with `matched=[graphql, graphql-introspection (body format)]` at 0.6362 when
   the technique said "without introspection being enabled". It is 0 before and
   after now; the technique no longer names a format phrase and
   `body_formats_required` is off. Re-run `_probe_f83.py`.
6. **Nothing was deleted.** Four files under `playbooks_drafts/superseded/`,
   each with a `# SUPERSEDED` header, each still parsing as a `Playbook`. The
   loader does not descend. Deleting them is a separate approval.

## Judgment calls that need a ruling (not arithmetic)

- **saml:** survivor AUTHN vs absorbed CONFIG. Does publishing federation
  metadata belong under AUTHN, or is CONFIG the honest shelf?
- **etcd:** survivor INFO vs absorbed AUTHN. Version string as INFO, with the
  mTLS consequence in a step — defensible, or is AUTHN the class?
- **crossdomain:** CONFIG → CLIENT is the only category change, justified by
  WSTG-CLNT-08. Accept, or revert to CONFIG?
- **cors:** the operator **adopted the exception on 2026-10-26** — both stay,
  no merge, no discriminator, no code change. The reviewer should still test the
  rationale (two stages of one condition) and decide whether the accepted
  double row plus the unmeasured "stage" distinction is defensible, or whether
  (c) / a queue rule was the honest choice.
- **graphql 4-way tie:** deferred, because the `/c2/graphql` capture has an
  empty body and `/graphql` carries only the introspection format. Is deferral
  to a capture round right, or should a queue rule land first?

## Reproduce

```
python labs/disambig/measure_merges.py --db labs/matrix-all/snapshots/exact-208-stable.db \
    --after-dir labs/disambig/merge-decisions/before --label "B1 drop-only"
python labs/disambig/measure_merges.py --db labs/matrix-all/snapshots/exact-208-stable.db \
    --after-dir labs/disambig/merge-decisions/after --label "B2 merged"   # must equal B1
python labs/disambig/measure_merges.py --db labs/matrix-all/snapshots/exact-206-0157.db \
    --after-dir labs/disambig/merge-decisions/after --label "B2 exact-206"
python labs/disambig/merge_ties.py          # 19/22 -> 16/18
python labs/disambig/_post_merge_check.py   # 309 valid, 5 known CORS schema failures
python labs/disambig/_probe_f83.py          # 0 before, 0 after
PYTHONPATH=".;tests" python -m unittest tests.test_disambiguation \
    tests.test_a21_cors_hygiene tests.test_matcher_evidence \
    tests.test_doc_copy_guard tests.test_phase16                         # 180 OK
```

## Known limitations of this round

- **Handoff state: uncommitted working tree.** At handoff the round had not been
  committed: the local command runner could not start (`resources/git/usr/bin/`
  is missing its executables, including `bash.exe`). Review the files listed
  above, not a commit; the author's intended commit message and file list are in
  the handoff note.

- Primary measurement is one snapshot; the second is the same lab, not a
  different environment. Neither is an external target.
- One route per band; no test of a same-class route at another path.
- B1 == B2 means the merged prose/keywords/sequence has **no measured value**;
  only knowledge preservation and unmeasured coverage are claimed.
- The cors residue (one extra row on `/api/profile`) is real and unresolved.
- The round was written while `app/` already carried unrelated uncommitted
  changes from earlier rounds; `git diff` cannot isolate this round's hunks in
  `PROGRESS.md`.

## Sign-off

| claim / call | accept | reject | notes |
| --- | --- | --- | --- |
| five bands are the right five |  |  |  |
| four merges behaviour-preserving (B1==B2) |  |  |  |
| exact-206 reproduces |  |  |  |
| graphql FP fix |  |  |  |
| saml category |  |  |  |
| etcd category |  |  |  |
| crossdomain category |  |  |  |
| cors adopted exception |  |  |  |
| graphql tie deferred |  |  |  |
