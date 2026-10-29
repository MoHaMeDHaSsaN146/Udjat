# The 195-class run: regressions and threshold variants inside one population (2026-10-29)

Author's own numbers, fresh scans — no re-scored file, no `--reuse`. This closes
the gap the heading run left on purpose: that run served `--no-regressions` to
keep its before/after population identical, so the eight permanent regression
classes (four doc-copy regressions + four threshold variants) had only been
measured in a one-role exact scan (`results-gray.json`) or in unit tests.

## Method

Three fresh CLI scans, one per role, into separate projects
(`--project-suffix 195b`), the same invocation the heading run used:

```
python labs/matrix-all/run_matrix.py --label reg195b --roles exact   --project-suffix 195b
python labs/matrix-all/run_matrix.py --label reg195b --roles renamed --project-suffix 195b --resume
python labs/matrix-all/run_matrix.py --label reg195b --roles decoy   --project-suffix 195b --resume
```

| role | routes | findings | suggestions | seconds |
|---|---|---|---|---|
| exact | 195 | 233 | 280 | 265 |
| renamed | 195 | 270 | 295 | 305 |
| decoy | 195 | 201 | 3 (none on a fixture route) | 233 |

## Totals

| population | exact | renamed | decoy clean |
|---|---|---|---|
| all classes (161 scored) | **143/161** | **138/161** | **195/195** |
| 187-class subset | **135/153** | **130/153** | **187/187** |
| 8 regression classes | **8/8** | **8/8** | **8/8** |

The 187-class subset reproduces the heading numbers exactly inside a larger
population; the added routes did not move a single class. Top-1: exact
133/145, renamed 117/140.

## The four threshold variants, through the real pipeline

| class | exact route | evidence | renamed | decoy |
|---|---|---|---|---|
| variant-passwd-three-records | `/docs/advisory/apache-2-4-49` | `broad-htpasswd-served` 0.35 — `passwd-file (body format) [Tier B]` | `/alt/190/advisory` fires the same | `/docs/advisory/passwd-fragment` clean |
| variant-reset-form-table | `/docs/account/reset` | `password-reset-user-enumeration` (bridge, no token) | fires | `/docs/account/recovery-flow` clean |
| variant-openapi-octet-yml | `/shared/spec.yml` | `opencode2-api-doc-exposure` 0.35 — `openapi-spec (body format) [Tier B]` | fires | `/shared/notes.txt` clean |
| variant-gitconfig-single-section | `/internal/config` | `exposed-git-config` 0.5179 — `config [Tier A]`, `git-config (body format) [Tier B]` | fires | `/docs/config-reference` clean |

All four thresholds hold on the second shape: 3 colon records at the exact
boundary on a nested doc path, a reset form laid out in a table, a spec served
as `application/octet-stream` behind `.yml`, and a one-section git config.

**Corrected expectation.** The passwd variant first expected
`lfi-traversal-probe` — a draft id that does not exist in the corpus. A real
scan scored the class `False` while its evidence line already carried
`passwd-file (body format)`. The corpus has no dedicated `/etc/passwd` draft;
the only consumer of that token is `broad-htpasswd-served` at the weak-format
floor. The expectation now names that draft; the format token, not the
attribution, is what the class asserts.

## Two harness defects found by this run

1. **A stale lab satisfied the readiness check.** `wait_ready()` accepted any
   response containing `matrix-all` on port 80. When a previous role's lab was
   still listening, the next role scanned the *previous* role's routes:
   renamed produced **83** suggestions instead of **295**, and the decoy
   capture then stalled **9 minutes** against a target that had gone away.
   Fixed: `/__lab_id__` now returns the role list and route count, the runner
   requires an exact match, checks the child is still alive, and fails with the
   lab's own stderr instead of waiting out the timeout.
2. **The lab's stderr was discarded** (`stderr=DEVNULL`), which makes a lab
   that dies mid-scan indistinguishable from a slow capture. It is now kept in
   `labs/matrix-all/lab-<role>.log`. On Windows a project directory whose
   `run.log` is still held by a dead run cannot be deleted either;
   `--project-suffix` scans into a fresh project instead.

## Residual, not a class decoy

The decoy role produced **3** suggestions that belong to no fixture route:
`php-config-file-exposed` 0.55 and `phpmyadmin-no-auth-dashboard` 0.55 on a
`phpmyadmin` tech claim, and `opencode4-server-banner-disclosure` 0.3726 on a
banner finding. The lab never serves phpMyAdmin. These are host/tech-claim
false positives present in every role; they do not touch per-class decoy
cleanliness and are reported for a separate weak-tech decision.

## Gray zone in this population

0 candidates across the 187-class three roles; **6** across the 195-class decoy
role — every one of them a decoy (`/docs/passwd-reference`,
`/docs/advisory/passwd-fragment`, `/docs/config-reference`, `/p/189`,
`/page/194`, `/shared/notes.txt`). Enabling the reviewer here would spend calls on
documents the deterministic guard must keep suppressed, which is the same risk
the gray-zone lab measured: at the 0.70 confidence floor the reviewer restored
the YAML paste.

## Reproduce

```
python labs/matrix-all/run_matrix.py --label reg195b --roles exact   --project-suffix 195b
python labs/matrix-all/run_matrix.py --label reg195b --roles renamed --project-suffix 195b --resume
python labs/matrix-all/run_matrix.py --label reg195b --roles decoy   --project-suffix 195b --resume
```

Raw: `results-reg195b.json`.
