# Playbook curriculum rollout — progress

Source of truth: `Play Book Talk/FINAL_agreed.txt` (Parts A–G, plus the
DeepSeek/GLM Case B addenda). Discussion folder is never committed.

Revision pin: `b90ace3` (2026-10-19). Every artifact authored in this
rollout carries this same pin, or an explicit `uncommitted @ <date/time>`
tag once the tree moves ahead of it.

Protocol: one checkbox per step. A step is checked only after its evidence
is real and the relevant gate has run. On resume, re-verify the LAST
checked step independently before continuing.

Hard non-goal (all steps): no engine behavior change, no pack data into
matching / `web.py` forms / the playbook loader, no second model
dependency, no reorganization of `playbooks/`.

Corpus note: FINAL_agreed was written against 19 shipped playbooks. The
live library now loads **32** valid YAMLs (six PracticeA detection companions
and later additions landed after the debate). Enrollment therefore covers
the full current corpus; counts in the source document are historical,
not a cap.

## Steps

- [x] 1. Write `docs/PLAYBOOK_AUTHORING.md`: GATES taxonomy, CONSENT
      patterns (layer 0 + three additional layers, environment gate =
      documented acceptance), mandatory SKILL.md boilerplate, tier-floor
      policy, citation/pin rules.
- [x] 2. Create sibling `curriculum/` scaffold and the worked-example pack
      (`ssrf-oob-probe` + `xxe-oob-probe`): `pack.yaml`, `SKILL.md`,
      `evidence/`, `drills/`; prove the loader globs are untouched.
- [x] 3. Render SKILL CARDs from playbook YAML + `INPUT_SPECS` (operator
      contract, consent class, exam lane, example outcome pair, "how this
      can lie", prefill lesson), citing symbols and never duplicating
      check logic.
- [x] 4. Enroll the 7 second-confirmation playbooks (ssti, sqlmap,
      dalfox, command-injection, smuggling, password-spray,
      authorization-matrix) with `steps`, `verification`, `references`,
      plus their cards.
- [x] 5. In-fixture enrichment pass on
      `tests/lab_app/training_ground_truth.json` (`teaches`, `level`,
      `phase`) with one explained baseline regeneration, and the ordered
      drill wrapper (no new runner, no parallel schema tree).
- [x] 6. Enroll the remaining playbooks and create
      `curriculum/_mistakes/` with the five seeded, code-anchored FP/FN
      entries; cross-reference them from packs.
- [x] 7. Build the reporting pack: human-scored rubric sourced from real
      code gates, forbidden-outcome reporting drills, separate from the
      detection track.

## Evidence log

(Append one dated line per completed+verified step.)

- 2026-10-19 — Step 1 done: `docs/PLAYBOOK_AUTHORING.md` (11 sections,
  GATES/CONSENT separated, layer 3 OAST and metadata opt-in distinguished,
  environment gate named "documented acceptance", tier floor scoped to the
  authored YAML). Verified: `update_docs --check` → "Documentation is
  current."; no `.py` diff; no line-number citations in the doc.
- 2026-10-19 — Step 2 done: `curriculum/` scaffold (`README.md`,
  `oob-probes/{pack.yaml,SKILL.md,evidence/*,drills/*}`) and enrichment of
  `playbooks/ssrf-oob-probe.yaml` (8 steps, verification, 4 refs) and
  `playbooks/xxe-oob-probe.yaml` (7 steps, verification, 4 refs). Loader
  still reports 32 valid / 0 invalid; `_library_dirs` still returns only
  `PLAYBOOKS_DIR` + `PLAYBOOKS_DRAFTS_DIR`; no `app/` diff. `test_phase16`
  58 OK after replacing the obsolete "old files have no steps" assertion
  with `test_corpus_keeps_behavior_fields` + a synthetic
  `test_optional_skill_fields_default_off`; `update_docs --check` current.
- 2026-10-19 — Step 4 done: seven second-confirmation YAMLs each carry
  7 steps + `verification` TP/FP + 4 references (loader: 32 valid / 0
  invalid). Added `curriculum/loud-injection/` (5 members, evidence pair)
  and `curriculum/credential-and-access/` (2 members, evidence pair),
  each with `pack.yaml`, `SKILL.md` and the mandatory gate/consent
  sentence; census regenerated and `--check` current. `test_phase16`
  58 OK, `test_curriculum_index` 4 OK. Note: `app/ingestion/*` edits and
  `PROGRESS_framework_training.md` belong to the concurrent framework
  training rollout — not authored or gated here.
- 2026-10-19 — Step 3 done (evidence recorded on resume):
  `scripts/build_curriculum_index.py` renders cards from YAML +
  `INPUT_SPECS` (consent layers, exam lane, check symbol, operator
  contract, verification text, prefill lesson) and has a `--check` gate;
  `curriculum/learning-path.md` is the hand-authored on-ramp; and
  `tests/test_curriculum_index.py` 4 OK (index current, cards cover all 32
  shipped playbooks, zero-input class explicit, pack members load).
  `--check` stable across repeated runs; no line-number citations in
  curriculum artifacts.
- 2026-10-19 — Step 5 done: added `teaches`/`level`/`phase` to all 28
  fixtures (mapped to owning card ids; declared-external rows carry their
  own card). Baseline regenerated once via the documented `write_baseline`
  path: digest changed, all 21 `observed` maps byte-identical (zero
  diffs); explanation appended to `agent work/Opencode/work-log.txt`.
  Added `curriculum/training-lab/drills/ordered-drill.md` (fixture order,
  prerequisites, evidence draft, human scoring; no runner),
  `debriefs.md` (prose keyed by fixture id, digest-neutral) and
  `drills/PracticeA-live-drill.md` (scope line, 7 cards, rubric, retest-closure
  vocabulary). `test_lab_training_ground_truth` 17 OK (tp=33 fp=0 fn=0,
  precision=recall=1.0); census lanes now show loopback-graded for
  session/oauth/graphql/http-methods/OTP/matrix; `CURRICULUM_INDEX
  --check` and `test_curriculum_index` 4 OK.
- 2026-10-19 — Step 6 done: the remaining 23 shipped YAMLs now carry
  `steps`, `verification` (TP/FP) and 3–4 http(s) references — coverage
  check: 32/32 have steps, verification and >=3 refs; loader still 32
  valid. YAML second-confirmation cards rose to 19 (fixing four cards that
  required the layer-2 checkbox without the layer-1 flag:
  `session-fixation-check`, `otp-rate-limit-check`,
  `timing-attack-user-enum`, `lfi-traversal-probe`). New packs, each with
  `pack.yaml` + `SKILL.md` + a redacted example pair:
  `web-boundary` (8), `session-hygiene` (4), `lab-detection` (7),
  `file-and-path` (4). `curriculum/_mistakes/` seeds five code-anchored
  FP/FN entries (`check_role_page`, `check_timing_user_enum`,
  `check_shellshock_cgi`, `check_price_tamper_reflect`,
  `check_open_redirect`/`check_oauth_redirect`/`check_iis_shortname`/
  `check_lfi_traversal_probe`) plus an index; every new pack cross-links
  the relevant entry. `curriculum/README.md` packs table and
  `curriculum/learning-path.md` updated. Gates: `build_curriculum_index`
  regenerated and `--check` current; `test_curriculum_index` 4 OK;
  `test_phase16` 58 OK. No `.py` file changed by this step.
- 2026-10-19 — Step 7 done: `curriculum/reporting/` (`pack.yaml` with zero
  playbook members, `SKILL.md` with the mandatory gate/consent sentence,
  `rubric.md` — 9 human-scored criteria, each sourced to a code gate such as
  `CHECK_FUNCS`, `check_timing_user_enum`, `_redact`/`_input_secrets`,
  `scope.check_or_raise` — and `drills/write-a-report.md` +
  `drills/spot-the-laundering.md` with forbidden-outcome scenarios). The
  pack is separate from the detection track: no runner, no fixtures, human
  review against the rubric. `curriculum/README.md` packs table and
  `learning-path.md` expert capstone updated; census regenerated and
  `test_curriculum_index` 4 OK.

- 2026-10-19 — Final gate: `python scripts/check.py` → **714 tests OK
  (skipped=1)** in 332.5s; 34 templates compiled. `update_docs` regenerated
  and `--check` current — `FUNCTION_INDEX.md`/`CODE_MAP.md` differences come
  from the concurrent framework-training rollout under `app/ingestion/*` and
  `app/web.py`, not from this curriculum work (this rollout changed no
  `.py`). `build_curriculum_index --check` current.

ALL STEPS COMPLETE — 2026-10-19.
