# STATE-agent5 — 2026-11-30 (path-tree conversion)

**Task:** apply the approved design (PD-1..PD-9, PD-7 corrected) to the whole program,
under PD-10 (three classes) and PD-11 (automatic produces/consumes chains).

**Branch / HEAD:** `precision-review-2026-11-15` / `29f4154`.
No push, `main` untouched. `tests/fixtures/articles.zip` is the only repo-untracked path and is
not mine.

**Gate:** operator approval of `CLASSIFICATION.md` and the draft batch before promotion (PD-4).
The operator approved the design and ordered batch A2 + article import + production wiring on
2026-11-30.

**VERIFIED ON KALI (2026-11-30 10:10 UTC):**

- Host `192.168.1.35`, user `kali`, Python 3.14.7, share `/home/kali/hgfs/Udjat`
  (`/mnt/hgfs/Udjat` does not exist on this host).
- `python "Agent Talk/11-30-2026/pathways/test_pathways.py" -v` → **Ran 10 tests, OK,
  TEST_RC=0**.
- `cd "Agent Talk/11-30-2026" && python -m pathways_drafts.batch_a1` → **12 trees,
  BATCH_RC=0**; verbose error = 5 nodes / 3 entries / 6 requests; management surface = 20
  requests; GraphQL schema = api-schema producer with no consumer.
- Raw output: `KALI-RUN-2026-11-30.txt`.

**VERIFIED ON KALI (2026-11-30 10:27:51 UTC):**

- `test_pathways.py -v` → **Ran 13 tests, OK, TEST_RC=0** (A2 shape, boundary flags,
  article importer, plus the original 10).
- `python -m pathways_drafts.batch_a2` → **TREES=78 SPECS=78, A2_RC=0**.
- `python -m pathways.importer` → **fixtures=378 attached=326 skipped=52 trees=90
  detectors=90, IMPORT_RC=0**. Spot counts: verbose 19, serialized 22, debug 20,
  reflection 14. The 52 skipped are exactly class B/C.
- First A2 attempt failed with `TreeError: mechanism 'template-arithmetic' cannot be
  read_only`; `ssti_probe` evaluates a product only and never sends traversal/filter/command/
  file-read. Removed `template-arithmetic` from `CRITICAL_MECHANISMS`; rerun passed. Raw
  failure and fix are in `KALI-RUN-2026-11-30.txt`.
- Raw output: `KALI-RUN-2026-11-30.txt`.

**Operator answers applied:** Q1 state-changing is dossier-only forever; Q5 no unfixtured node
in a chain (`graphql_depth` removed); Q7 agent-5 owns `app/pathways/` until promotion;
Q8 no executable code committed before the Kali run passes — the A1 run passed at 10:10, A2 +
importer at 10:27, so the verified draft is committed as `29f4154`.

**Boundary rulings (CLASSIFICATION.md):** `username_enum_probe` B; `account_lockout_scope_probe`
B; `admin_bfla` A with the `DELETE` branch excluded; `jwt_alg_none` A with
`safety_class=auth_attempt` and `requires_approval`. Encoded in batch A2 and tested.

**Files:**

| Area | File | State |
|---|---|---|
| 107-detector classification | `CLASSIFICATION.md` | 90 A / 10 B / 7 C; boundary rulings |
| closed ports + model | `pathways/model.py` | executed indirectly by tests |
| chain engine | `pathways/engine.py` | discovery/refusal tested |
| class-B external nodes (10) | `pathways/registry.py` | ports only |
| class-C (7) | `pathways/registry.py` | no ports |
| batch A1 entry point | `pathways_drafts/batch_a1.py` | `TREES` + `all_trees()`, 12 trees |
| batch A2 entry point | `pathways_drafts/batch_a2.py` | `TREES` + `all_trees()`, 78 trees |
| article importer | `pathways/importer.py` | 378 fixtures → 326 attached, 52 B/C skipped |
| tests (13) | `pathways/test_pathways.py` | Kali: OK |
| progress | `PROGRESS-agent5.md` | updated after each part |
| docs | `TREE-DESIGN.md` App. A, `PROPOSALS.md`, `QUESTIONS.md` | committed |

**Commits:** `b906dfb` — docs only (4 files, 1298 insertions). `7a60594` — AGENTS.md Kali
address only. `29f4154` — batch A2 + importer + model/tests + classification/state/progress
(11 files, 1841 insertions), after the 10:27 Kali pass. No push; `main` untouched.

**Not done / next:** production wiring of `discover()`/`execute()` into the scan loop is
blocked on a real decision: PD-4 promotion (`app/pathways/`) and a role-bound runner. The
approved design puts live execution behind a shadow phase (`UDJAT_PATH_TREES=shadow`) where
the old verdict still decides and no finding changes; role probes (`app/pathways/roles.py`)
are not built. No live target has been touched.

**Ownership:** no `app/`, `tests/`, `playbooks/`, `techniques/`, `labs/` or 11-29 file edited.
