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

## Next

Production wiring of `discover()`/`execute()` is **not started**. It needs the PD-4 promotion
decision (`app/pathways/`) and a role-bound runner; the approved design puts live execution
behind a shadow phase first. No `app/`, `tests/`, `playbooks/`, `techniques/` or `labs/` file
has been edited in this session.
