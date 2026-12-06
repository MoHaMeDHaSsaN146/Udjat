# PROGRESS-agent5 — path-tree conversion

**Branch:** `precision-review-2026-11-15`. No push, `main` untouched.
**Verification host:** Kali `192.168.1.35`, share `/home/kali/hgfs/Udjat`, Python 3.14.7.
Windows was used for editing only.

## 2026-11-30 — boundary rulings

| Detector | Ruling | Why |
|---|---|---|
| `username_enum_probe` | B | two failed logins; counter/lockout can outlive the response |
| `account_lockout_scope_probe` | B | stateful counter across three source addresses, not a one-response oracle |
| `admin_bfla` | A | executed half is one read-only `OPTIONS`; `DELETE` is a separate dossier and excluded |
| `jwt_alg_none` | A, `auth_attempt`, approval required | GET-only forged-token replay, but AUTHN-critical |

Recorded in `CLASSIFICATION.md` → “Boundary rulings”.

## 2026-11-30 — batch A2

- Added `pathways_drafts/batch_a2.py`: **78** remaining class-A detectors, one structural
  step each, with ports and costs. A1 (12) + A2 (78) = **90 class-A trees**.
- Extended the closed vocabularies in `pathways/model.py` for the A2 roles/mechanisms/oracles.
- One model correction found by the first Kali run: `template-arithmetic` was classified
  critical, so `ssti_probe` could not be `read_only`. The detector evaluates a product only
  and never sends traversal/filter/command/file-read; it was removed from
  `CRITICAL_MECHANISMS`. The failure and fix are in `KALI-RUN-2026-11-30.txt`.
- Kali: `test_pathways.py -v` → **Ran 13 tests, OK, TEST_RC=0**;
  `python -m pathways_drafts.batch_a2` → **TREES=78 SPECS=78, A2_RC=0**.

## 2026-11-30 — article-level importer

- Added `pathways/importer.py`: reads every `tests/fixtures/articles/*.json`, maps its
  `detector` to the tree whose provenance names that detector, and attaches the fixture id to
  the tree's entry node. No step shape is invented and no parameter name is copied.
- Kali result: **fixtures=378 attached=326 skipped=52 trees=90 detectors=90**.
  The 52 skipped are exactly the class-B/C fixtures; they are counted, not silently dropped.
- Spot counts: verbose 19, serialized 22, debug 20, reflection 14.
- Raw output: `KALI-RUN-2026-11-30.txt`.

## 2026-11-30 — promotion + shadow (operator approved)

- Promoted `model.py`, `engine.py`, `registry.py`, `trees_a1.py` (12) and `trees_a2.py`
  (78) into `app/pathways/`; added `loader.py` and `shadow.py`.
- Added `app/collectors/pathways.py` and registered it in `DEFAULT_ORDER`, off unless
  `UDJAT_PATH_TREES=shadow` (or `on`/`1`). It writes `pathways-shadow.json`, returns no
  Finding and sends no request. `execute()` is called with a no-role runner that returns
  `blocked`; a synthetic read-only chain test proves that path.
- Report on the real corpus: trees=90, chains=31, executable=0, withheld=31,
  live_requests=0, findings_changed=False. The zero executable count is the corpus’s true
  state: consumers are class-B external nodes or the removed unfixtured graphql-depth node.
- Focused Kali: `test_pathways.py` 13/13, `test_pathways_shadow.py` 5/5, A2 78/78, importer
  exit 0, `update_docs.py` updated and `--check` current.
- Full suite on Kali: **Ran 4371 tests in 1414.792s, OK (skipped=2), RC=0**
  (10:36:27–11:00:50 UTC). Raw output in `KALI-RUN-2026-11-30.txt`.
- No live target touched; state-changing and auth-attempt trees remain dossier-only.

## 2026-11-30 — PracticeA Low read-only trial

- Operator confirmed PracticeA already runs at `http://192.168.1.35:8080/setup.php`.
  Database was already set up; manual admin login reached `security=low`. The
  trial used the manual cookie via `PracticeA_COOKIE`, not a saved Udjat session.
- `discover()` over the promoted corpus: **90 trees, 31 chains, 0 executable,
  31 withheld**; every chain blocked by an external node or non-read-only
  segment. `execute()` result: `blocked: no-role-bound-site`, zero tree requests.
- Independent read-only probes (9 requests): reflected XSS **candidate**; LFI
  **confirmed** through a lab-only `php://filter` read of `include.php`;
  verbose-error on the SQLi page **negative** (not a SQLi oracle); CSRF
  form-surface **negative** (POST-only probe; PracticeA's form is GET); stored XSS and
  command injection withheld as write/critical dossiers.
- The promoted `lfi_wrapper_probe` derived `index.php` and self-included, which
  hung PracticeA's single-threaded PHP server. The server was restarted and the
  harness switched to an explicit `include.php` read; recorded as a gap.
- Artifacts: `PracticeA-TRIAL.md`, `labs/PracticeA-trial/PracticeA-TRIAL.json`,
  `labs/PracticeA-trial/pathways-shadow.json`, `labs/PracticeA-trial/run_trial.py`
  (`/labs/` is locally excluded from Git by `.git/info/exclude`). No commit yet.

## Next

Live role probes (`app/pathways/roles.py`) and a site binder are a separate approval. They
are the only way `execute()` can move from `blocked` to a real read-only verdict.
