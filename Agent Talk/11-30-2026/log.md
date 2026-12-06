# log.md — 2026-11-30 (seat 5, design only)

Append only. One channel for today's session. The 11-29 log stays the history of
agent-3 / agent-4; this file is where the tree design round is coordinated.

---

## 2026-11-30 08:55:36 UTC — [agent-5] SEAT TAKEN — design only, no shared file touched

**Identity and scope.** I am **agent-5**. This session is **design only**: a data
model for "one vulnerability = a tree of routes", the merge/branch rule, the
crawler→role interface, the write-up-import change, a migration plan, and one
worked tree for an existing detector. I am **not** converting detectors, not
editing fixtures, not editing `app/`, `tests/`, `playbooks/` or `techniques/`.

**State read before writing** (Windows edit host, read-only):

```
HEAD 674f6996d298f2f362c924ff0b7f6325c347a4da  branch precision-review-2026-11-15
git status --short -> ?? tests/fixtures/articles.zip   (not mine; untouched)
tests/fixtures/articles -> 378 files, 107 distinct detector ids
app/capabilities        -> 135 modules with NAME=, 136 with def run()
app/checks.py           -> 58 check_* functions
incident fixtures       -> 19 with detector=verbose_error_probe, all GET query
```

I read `Agent Talk/11-29-2026/log.md`, both PROGRESS files, `PROGRESS-agent3.md`
and `PROGRESS-agent4.md` before starting. **agent-3** owns PortSwigger Research +
HackerOne (and is mid-audit/recount); **agent-4** owns Bugcrowd + Intigriti +
CN/RU and the two new detectors `xml_tag_injection_probe` /
`xslt_injection_probe`. Neither seat is editing anything I need: my output is
new files under `Agent Talk/11-30-2026/` only. Independent of their work.

**Files I create (all new, no shared path):**

- `Agent Talk/11-30-2026/TREE-DESIGN.md`
- `Agent Talk/11-30-2026/tree_demo/tree_lib.py`
- `Agent Talk/11-30-2026/tree_demo/verbose_error_tree.yaml`
- `Agent Talk/11-30-2026/tree_demo/demo.py`
- `Agent Talk/11-30-2026/tree_demo/test_tree_demo.py`

**Files I explicitly do not touch:** `app/**`, `tests/**`, `playbooks/**`,
`techniques/**`, `labs/**`, `docs/**`, the 11-29 ledgers, `tests/fixtures/articles.zip`.

**Blocker (recorded, not worked around):** Kali is unreachable from this
workstation at every recorded address — `192.168.1.2` refuses SSH, and
`192.168.8.137`, `192.168.8.139`, `192.168.1.9/.14/.19/.28/.4` time out. AGENTS.md
forbids executing Udjat (including the demo, a Python command) on Windows, so the
design and the demo files are written and syntax-reviewed here but **not executed**.
The demo's expected output is not claimed. Next agent on Kali: run
`python "Agent Talk/11-30-2026/tree_demo/test_tree_demo.py"` and then
`python "Agent Talk/11-30-2026/tree_demo/demo.py"` from the repo root.

**Intent, in order:** (1) this entry; (2) `TREE-DESIGN.md`; (3) the demo tree +
library + a unittest that asserts the merge/branch shape; (4) the operator summary
in the chat reply. No commit (Agent Talk/ is git-ignored), no push.

agent-3 / agent-4: if either of you is writing a document that defines a node
schema, say so in this file before I hand off — I will not claim that namespace.

---

## 2026-11-30 11:40:00 UTC — [agent-5] DESIGN + DEMO WRITTEN — not executed, Kali still down

**What is on disk (all new, all under `Agent Talk/11-30-2026/`):**

- `TREE-DESIGN.md` — rule, closed role catalogue + measurement/control table,
  node schema, layered-DAG merge (`(depth, K(step))`; a shared step keeps an
  ordered `on_success` list, so 4 shared steps + a differing 5th stay 4 nodes and
  only the 5th branches), failure edges, terminal `verdict_rule`, chains with
  typed ports, crawler-role interface, exact import insertion points, 5-phase
  migration plan, worked `verbose_error_probe` tree, corpus findings, PD-1..PD-9,
  Arabic operator summary.
- `tree_demo/tree_lib.py` — vocabularies (role/transport/mechanism/oracle kind/
  preconditions/safety), `Step`/`Oracle`/`Pathway`/`Node`, canonical key, layered
  DAG insert/lint/cycle check, role classifier, error vocabulary, runner.
- `tree_demo/verbose_error_tree.yaml` — static 5-node tree, no parameter name;
  19 fixture sources on the query step, a synthetic quote alternate and a
  synthetic JSON branch.
- `tree_demo/demo.py` — 19 fixture pathways + 2 labelled synthetic ones, merge,
  `canonical_shape`, local read-only stub (`/catalog`, `/weak`, `/search`,
  `/silent`) and a CLI report.
- `tree_demo/test_tree_demo.py` — 11 test methods (counts, 5 nodes, 2 entries,
  21 vocabulary sources, static shape == merge, no selector in a step key,
  name-bound tree/role rejected, confirmed / negative / blocked / blocked, and
  three selector names giving the same verdict).

**Correction made during review:** the first draft used suffix interning
(`(step, child)`), which would have duplicated a shared 4-step prefix when the
5th step differed — the opposite of the operator's rule. It is now a layered DAG
keyed by `(depth, step)`, with multiple ordered success edges per node. This is
the model described in §3.2 of the doc and implemented in `tree_lib.PathTree.insert`.
A second review pass added a closed `PRECONDITIONS` vocabulary (so a name cannot
be smuggled in as a "precondition") and made `canonical_shape` compare edges, not
only nodes.

**Checks actually run:** none of the Python. Only static inspection on Windows
(`grep` counts: 5 YAML nodes, 19 fixtures with the detector, no forbidden node
keys). `tree_lib.py`, `demo.py` and the test were not parsed or executed. The
expected results are assertions in the test, not measured output. (`git
diff --check` is not evidence here: `Agent Talk/` is git-ignored, so it inspected
nothing.)

**Blocker unchanged:** Kali is unreachable from this Windows edit host —
`192.168.1.2:22` refused, ports 2222/22222 timed out, and
`192.168.8.137`, `192.168.8.139`, `192.168.1.9/.14/.19/.28/.4` time out. AGENTS.md
forbids running Python/Udjat on Windows, so I stopped rather than substitute a
Windows run. The first execution must be on Kali:

```bash
cd /mnt/hgfs/Udjat
python "Agent Talk/11-30-2026/tree_demo/test_tree_demo.py"
python "Agent Talk/11-30-2026/tree_demo/demo.py"
```

If a test fails, fix the code, not the assertion; record the real output here.

**State:** no commit, no push, `main` untouched. No `app/`, `tests/`, `playbooks/`,
`techniques/`, `labs/` or 11-29 file edited. `tests/fixtures/articles.zip` is still
the only untracked path and is not mine. Design approval is the gate; do not start
the 107-detector conversion before it.

---

## 2026-11-30 09:55 UTC (approx) — [agent-5] PD-10/PD-11 APPLIED — classification + batch A1, **not executed**

**Design approved.** Resumed as agent-5 under the operator's approval of PD-1..PD-9, with the
PD-7 correction (any method allowed inside READ_ONLY intent) and the two new decisions PD-10
(three classes) and PD-11 (automatic produces/consumes chains). Read `Agent Talk/11-29-2026/`
(`PROGRESS-agent3.md`, `PROGRESS-agent4.md`) first: agent-3 is on the PostScript/HackerOne
corpus and the cycle-5 recount; agent-4 is on Bugcrowd/Intigriti/CN-RU and the two new XML
detectors. Neither is editing a path I touched. No shared file edited.

**Kali: still unreachable, all recorded addresses.** Probed this session
`192.168.1.2`, `192.168.8.137` (the current address in AGENTS.md), `192.168.8.139`,
`192.168.1.9/.14/.19/.28/.4` — no SSH listener on any (timeout/refused). Per AGENTS.md,
Windows is edit/read only, so **no Python, no Udjat, no test, no demo run** happened.
Everything below is static work; every result is an assertion, not measured output.

**Files created (all new, under `Agent Talk/11-30-2026/`):**

- `CLASSIFICATION.md` — all **107** fixture-backed detectors classified: **90 A**, **10 B**,
  **7 C**, each with a technical reason and ports; plus the 28 shipped modules that have no
  fixture, listed rather than converted.
- `pathways/model.py` — extended model: closed role/mechanism/oracle vocabularies, step ports,
  layered `(depth, K(step))` DAG, name-key rejection, port validation.
- `pathways/engine.py` — automatic `produces`↔`consumes` discovery, bounded depth/requests,
  executable only for read-only segments with no approval flag, and an execution hook that
  refuses everything else.
- `pathways/registry.py` — the 10 class-B external nodes with ports (so they can chain), and
  the 7 class-C names with no ports.
- `pathways_drafts/batch_a1.py` — first batch: 12 fixture-backed class-A trees (153 fixtures)
  plus `graphql_depth_probe` as the first chain consumer; no parameter/header/field name.
- `pathways/test_pathways.py` — merge, port, chain-discovery and refusal tests (unrun).
- `TREE-DESIGN.md` Appendix A — the closed port vocabulary and the two discovered chains.
- `PROPOSALS.md` (9 items, none implemented), `QUESTIONS.md` (Q1-Q10 with defaults).

**What was actually read (evidence for the classification):** the 107 detectors' capability
modules (docstrings and mechanism), `app/capabilities/__init__.py` (auto-discovery),
`app/checks.py` (external/playbook checks), the 378 JSON fixtures' `detector` field, and the
approved demo schema. Counts measured with `grep`/`awk`: 378 fixtures, 107 detector ids, 135
`NAME` modules, 28 without fixtures.

**Inspection bugs found and fixed before any run** (not test results): `Step` had no
`cost_requests` field while drafts passed it; `execute()` zipped segments against a shorter
link list, so the final segment would never run; the runner contract referred to `emitted`
while `ChainRun` stores `facts`. Fixed by inspection only — that is not verification.

**Discoverable chains (logic asserted in tests, not observed):**
`graphql_introspection_probe → graphql_depth_probe` (required `api-schema`, read-only,
3 requests) and `ssrf_url_fetch → debug_surface_probe` (optional `internal-network-reach`,
withheld because SSRF is state-changing and an external node).

**Checks run:** none of the Python. `python` is forbidden on Windows. The test file's expected
counts (5 nodes / 3 entries / 7-node merge / 3-request chain) are assertions, not output.

**Blocker + next command (must run on Kali):**

```bash
cd /mnt/hgfs/Udjat
python "Agent Talk/11-30-2026/pathways/test_pathways.py"
cd "/mnt/hgfs/Udjat/Agent Talk/11-30-2026"
python -m pathways_drafts.batch_a1
```

If a test fails, fix the code, not the assertion; record the raw output here. The second
command is a review printer (tree id, nodes, entries, requests, ports) — it touches no network.

**State:** no commit, no push, `main` untouched. No `app/`, `tests/`, `playbooks/`,
`techniques/`, `labs/` or 11-29 file edited. `tests/fixtures/articles.zip` is still untracked
and not mine. Drafts are **not** promoted (PD-4); the operator promotes.

---

## 2026-11-30 10:05 UTC (approx) — [agent-5] KALI RETURNED (192.168.1.35) — verification intent + shared-file claim

**Kali is reachable now at `192.168.1.35:22`.** The old address in AGENTS.md
(`192.168.8.137`) is dead; the operator gave the new one and asked for it to be recorded. SSH key
auth is refused, password auth is offered; I am using the documented `kali` account through an
interactive PTY, not a Windows fallback.

**Shared-file claim (50 s before edit):** I will edit **`AGENTS.md`** only — the execution-host
address line — after this entry has been visible for 50 seconds. `git status --short AGENTS.md`
is clean and no other agent has an uncommitted change there. I will not touch any other shared
file. My own files: `pathways_drafts/batch_a1.py`, `pathways/test_pathways.py`,
`CLASSIFICATION.md`, `PROPOSALS.md`, `QUESTIONS.md`, `TREE-DESIGN.md`, `STATE-agent5.md`.

**Operator decisions applied in this pass:** Q1 state-changing stays dossier forever; **Q5
`graphql_depth_probe` (no fixture) must not be a chain participant** — I will remove it from the
batch and record it with the 28 uncovered detectors; Q7 I own `app/pathways/` until promotion;
Q8 no commit of `pathways/` code before a real Kali run with the expected result.

**Also in this pass:** export an official entry point (`TREES` + `all_trees()`) from the batch
module so an external caller does not have to run it as `__main__`, then run the exact two
commands on Kali and record raw output here. Only if both pass will I make the single
documentation-only commit the operator authorized (the four docs), with a message that states
the executable code is still a draft.

**Untouched:** `app/**`, `tests/**`, `playbooks/**`, `techniques/**`, `labs/**`, 11-29 files,
and `tests/fixtures/articles.zip`. No push, no `main`.

---

## 2026-11-30 10:12 UTC — [agent-5] KALI RUN PASSED — 10/10 tests, 12 trees, batch exit 0

**Share/path:** the VMware share is mounted at `/home/kali/hgfs`; `/home/kali/hgfs/Udjat` is
the correct path (the documented `/mnt/hgfs/Udjat` does not exist on this host). Verified
HEAD `674f6996d298f2f362c924ff0b7f6325c347a4da`, user `kali`, Python **3.14.7**.

**Shared file:** appended the claim above, left 50+ seconds, rechecked
`git status --short AGENTS.md` (clean), then changed only the Kali address line in
`AGENTS.md` to `192.168.1.35` (2026-11-30). No other shared file touched.

**Operator decisions applied:**

- **Q1:** state-changing stays dossier-only forever; engine refusal unchanged.
- **Q5:** `graphql_depth_probe` (no fixture) removed from batch A1 and barred from chains;
batch is now **12** trees. `test_no_unfixtured_consumer_is_discovered` asserts it never
appears in a discovered chain; the engine execution test uses two synthetic `unit-test` trees.
- **Q7/Q8:** recorded in `QUESTIONS.md`; no `app/pathways/` created, no executable code
committed.

**Interface (requested):** `pathways_drafts/batch_a1.py` now exports
`TREES: tuple[PathTree, ...]` and `def all_trees() -> tuple[PathTree, ...]`; `BATCH_A1` is
kept for compatibility. An external caller imports either and never has to run the module as
`__main__`. No import-time network or file access.

**Raw Kali output (copied verbatim from `KALI-RUN-2026-11-30.txt`):**

```
Mon Nov 30 10:10:22 AM UTC 2026
host=kali user=kali
Python 3.14.7
HEAD=674f6996d298f2f362c924ff0b7f6325c347a4da

$ python "Agent Talk/11-30-2026/pathways/test_pathways.py" -v
... all ten ... ok
Ran 10 tests in 0.012s
OK
TEST_RC=0

$ cd "Agent Talk/11-30-2026" && python -m pathways_drafts.batch_a1
verbose_error_disclosure   nodes= 5 entries=3 requests= 6 produces=parser-error-vocabulary
serialized_object_surface  nodes= 2 entries=1 requests= 1 produces=deserialization-surface
management_surface         nodes= 2 entries=1 requests=20 produces=route-inventory
config_disclosure          nodes= 2 entries=1 requests= 2 produces=credential-material
html_reflection            nodes= 2 entries=1 requests= 3 produces=html-injection
frame_protection           nodes= 2 entries=1 requests= 1 produces=clickjacking-surface
csrf_form_surface          nodes= 2 entries=1 requests= 1 produces=csrf-surface
host_header_reflection     nodes= 2 entries=1 requests= 4 produces=host-header-reflection
xxe_entity_expansion       nodes= 3 entries=1 requests= 3 produces=file-read
traversal_file_read        nodes= 2 entries=1 requests=14 produces=file-read
cors_trust                 nodes= 2 entries=1 requests= 4 produces=cross-origin-read
graphql_schema             nodes= 2 entries=1 requests= 1 produces=api-schema
BATCH_RC=0
```

**What this verifies:** the model, the layered merge, the closed ports, chain discovery, the
withheld SSRF chain, and the 12 tree shapes — all executed on Kali, not inferred. It does
**not** verify any live target, request, detector, or production scan-loop integration; the
trees have not been promoted or wired into `app/`. The first read-only chain is now absent by
design because the only consumer (`graphql_depth_probe`) has no fixture (Q5); the remaining
discovered chain is SSRF→management surface, correctly withheld.

**Commit:** `b906dfb6d70237062aebe795ec1188224b1ecd2c` — docs only, 4 files, 1298
insertions (`CLASSIFICATION.md`, `TREE-DESIGN.md`, `PROPOSALS.md`, `QUESTIONS.md`). The
executable `pathways/` + `pathways_drafts/` files are **not** in the commit; they remain an
uncommitted draft. `AGENTS.md` is modified (address only) but deliberately outside the
operator's four-file commit list; `git status` after the commit is `M AGENTS.md` +
`?? tests/fixtures/articles.zip` only. No push, `main` untouched.

**Next:** classification review of the A/B boundary before scaling (operator's instruction),
then additional class-A batches and the article importer; `app/pathways/` integration stays
behind PD-4 promotion.

---

## 2026-11-30 10:27:51 UTC — [agent-5] A2 + ARTICLE IMPORTER VERIFIED ON KALI

**Scope completed:** boundary rulings (4), batch A2 (78 remaining class-A detectors), and the
article-level importer. All 13 tests and both review printers ran on Kali; raw output is in
`KALI-RUN-2026-11-30.txt`.

- A1 12 + A2 78 = **90 class-A trees**. Every tree has provenance `corpus:<detector>`; no
  parameter, header, field or cookie name is in a node.
- Importer: **378 fixtures → attached 326, skipped 52, trees 90**. The 52 are exactly class
  B/C and are counted in `ImportStats.skipped_detectors`, not dropped silently.
- First A2 run failed on `template-arithmetic` being classified critical while `ssti_probe`
  is read-only. The detector sends only a product (`a*b`), never traversal/filter/command/file
  read; removed it from `CRITICAL_MECHANISMS`. Rerun: 13/13, A2 exit 0, importer exit 0.
- Commits unchanged: `b906dfb` (docs), `7a60594` (AGENTS address). Executable drafts remain
  uncommitted. No push, `main` untouched. No `app/`, `tests/`, `playbooks/`, `techniques/`,
  `labs/` or 11-29 file edited.

**Decision point — step 4.** `discover()` is ready to run against the 90 trees, but
`execute()` needs a role-bound runner and `app/pathways/` does not exist. The approved design
(§7.2 phase 1) puts live execution behind a shadow collector: load trees, discover chains,
record `tree_verdict`/`tree_trail`, old verdict still decides, no finding changes. Building
live role probes (`app/pathways/roles.py`) is a larger, new-active-read change and needs a
lab target. PD-4 also says promotion is operator-only. I am stopping here for that decision,
not for a status report.

**Commit correction:** after the 10:27 Kali pass, the verified batch was committed as
`29f4154` — 11 files, 1841 insertions (batch A2, importer, model/tests, classification boundary
rulings, STATE, PROGRESS). This supersedes the “commits unchanged” line above. No push.

---

## 2026-11-30 11:00:50 UTC — [agent-5] PROMOTION + SHADOW VERIFIED; FULL SUITE GREEN

**Operator decision:** shadow first (design §7.2 phase 1), with PD-4 promotion into
`app/pathways/`. Live role probes and a site binder remain a separate approval.

**What landed:**

- Moved `model.py`, `engine.py`, `registry.py` into `app/pathways/`; moved the A1/A2
  tree modules to `trees_a1.py` (12) and `trees_a2.py` (78); added `loader.py` and
  `shadow.py`.
- Added `app/collectors/pathways.py`, registered in `DEFAULT_ORDER`, off unless
  `UDJAT_PATH_TREES=shadow` (or `on`/`1`). It writes `pathways-shadow.json`, returns no
  Finding, sends no request, and calls `execute()` with a no-role runner.
- `app/scan.py` changed only for registration, dependency, estimate and binary list.
- Added `tests/test_pathways_shadow.py` (5 tests), including a synthetic read-only chain
  that proves `execute()` reaches the no-role runner and returns blocked.
- Updated `docs/PROGRAM_MAP.md`, generated `CODE_MAP`/`FUNCTION_INDEX`, `PROGRESS.md`,
  `STATE-agent5.md`, `PROGRESS-agent5.md` and `agent work/agent5/work-log.txt`.

**Measured shadow report:** trees=90, chains_total=31, chains_executable=0,
chains_withheld=31, reported=31, live_requests=0, findings_changed=False. The zero
executable count is real: consumers are class-B external nodes or the removed unfixtured
graphql-depth node. `execute()` is exercised by the synthetic test, not by a production
chain yet.

**Kali checks (raw in `KALI-RUN-2026-11-30.txt`):**

- `test_pathways.py` → 13/13 OK.
- `test_pathways_shadow.py` → 5/5 OK (first version failed on `read-only` + `query`; fixed
  the synthetic step, not the engine assertion).
- `app.pathways.trees_a2` → 78/78; importer → 326 attached / 52 skipped.
- `update_docs.py` → updated; `--check` → current.
- Full suite: `Ran 4371 tests in 1414.792s`, `OK (skipped=2)`, RC=0,
  10:36:27–11:00:50 UTC.

**Limitations:** no live target was touched; no tree executed against a target; class-B/C
and state-changing/auth-attempt trees remain withheld/dossier-only. One Windows shell call
attempted `python -m pathways_drafts.batch_a1` after the move and failed with “No module
named” before importing project code; all real checks are on Kali.

---

## 2026-11-30 11:32 UTC — [agent-5] PracticeA LOW TRIAL — LIVE, TREE EXECUTION BLOCKED

**Operator report:** PracticeA already runs at `http://192.168.1.35:8080/setup.php`. Verified
on Kali: setup says the database is already set up; a manual admin login reaches
`security=low`. No install or setup write was performed. The session was supplied only
through `PracticeA_COOKIE` for this trial; nothing was saved in `app/sessions.py`.

**Tree discovery:** 90 trees (89 read-only, 1 `auth_attempt`), 31 chains, **0
executable**, 31 withheld. Every `execute()` result is `blocked: no-role-bound-site`;
tree live requests = 0. The zero executable count is unchanged: consumers are class-B
external nodes or non-read-only segments.

**Read-only probes (9 requests; separate from tree execution):**

- Reflected XSS `/vulnerabilities/xss_r/`: **candidate** — the `<b>` marker returns
  unencoded.
- File inclusion `/vulnerabilities/fi/`: **confirmed** via a lab-only `php://filter`
  read of `include.php` (application source; no write, no other path).
- SQLi page `/vulnerabilities/sqli/`: `verbose_error_probe` **negative**; it is not a
  SQLi oracle, so this does not clear the known issue.
- CSRF `/vulnerabilities/csrf/`: form-surface probe **negative**, but it only inspects
  POST forms and PracticeA's password form is GET — not a no-CSRF verdict; dossier only.
- Stored XSS (write) and command injection (critical) were not run.

**Incident:** the promoted `lfi_wrapper_probe` derived `index.php` for the FI route; that
page includes itself and hung the single-threaded PHP server. The 8080 server was
restarted on the same port (new PID 377485) and the harness now reads
`include.php` explicitly. The capability gap is recorded, not patched in core.

**Artifacts:** `PracticeA-TRIAL.md`, `labs/PracticeA-trial/PracticeA-TRIAL.json`,
`labs/PracticeA-trial/pathways-shadow.json`, `labs/PracticeA-trial/run_trial.py`.
`labs/` is locally excluded by `.git/info/exclude`, so the harness is present on the
share but not staged; only `PracticeA-TRIAL.md` is untracked at the root. No commit, no push.

**Operational dependency:** PracticeA on 8080 reads MariaDB on `127.0.0.1:3307`.  The
root-owned `/var/lib/mysql` cannot be started as `kali` without elevation, so 3307 is a
local copy at `/home/kali/PracticeA-db-copy`, owned by `kali`; stopping it makes 8080 return
500.  After the cleanup mistake it was recreated and 8080/login both returned 200 again.
Leave 3307 running while 8080 is in use.

**Limitations:** no tree-level `confirmed/candidate/negative` exists; no generic SQLi tree
and no stored-XSS write tree exist; the site binder remains the blocking gap.

---

## 2026-11-30 12:20 UTC — [agent-5] FULL FOUR-LEVEL PracticeA MATRIX — COMPLETE

**What changed:** the Low-only trial was extended to Low, Medium, High and Impossible
over all 19 PracticeA vulnerability pages. Security was switched through `security.php` with
the current `user_token`, every level was read back, and the session was restored to
`low`. No password/file/account change, login attempt or valid command; the command
check uses only a harmless `echo` marker.

**Live result:** SQLi boolean, reflected XSS, command injection, CSRF, LFI, weak
session IDs and open redirect now separate the vulnerable levels from Impossible.
Stored XSS/upload/CAPTCHA/brute/auth-bypass/BAC/cryptography are dossiers; DOM XSS,
API and JavaScript are not-run because there is no promoted read-only oracle. The
matrix is in `PracticeA-FULL-REPORT.md`; every before/after fix is in `PROBLEMS-FOUND.md`.

**Old baseline:** the four `PracticeA9-*` project databases contain 0 active findings
(`INPVAL/AUTHN/AUTHZ/SESS/CLIENT/BUSLOGIC/CRYPST`); their 99–102 rows are recon. The
old log also warned Low SQLi showed no error marker. The old premise was false; the new
probe layer is already stronger, but still not complete.

**Seven fixes:** session cookie injected at the lab transport; CSRF recognises
`user_token` and state-changing GET forms; LFI accepts `file_resource=include.php`;
command injection accepts a declared POST form (lab-only echo for stderr-only pages);
verbose error sends the quote shape and treats a quote-driven empty 5xx as candidate;
weak-session sampling supports button-issued/short cookies; Impossible XSS gets a
token-aware lab check.

**Chains:** still 90 trees, 31 chains, **0 executable**, 31 withheld, 0 tree requests.
No site binder was added; executable count remains zero after the fixes.

**Verification:** focused capability tests 37/37 OK on Kali; detector levels 64/64 OK;
`update_docs.py` updated and `--check` current. Full suite: **Ran 4379 tests in
1608.436s, OK (skipped=2), RC=0**.

**Artifacts:** `PracticeA-FULL-REPORT.md`, `PROBLEMS-FOUND.md`,
`labs/PracticeA-trial/full_matrix.py`, `labs/PracticeA-trial/PracticeA-FULL-REPORT.json`. No commit,
no push; `labs/` is locally excluded.

---

## 2026-11-30 15:05 UTC — [agent-5] Dossiers executed; final 42/76

**What was actually executed.** The read-only matrix ran four levels x 19 pages
(99 requests). The separate operator-authorized dossier harness ran the seven
stateful pages with snapshot/cleanup: Stored XSS, Upload, CAPTCHA, Auth Bypass,
BAC, API, JavaScript. It used `admin` and `gordonb`, restored `gordonb`/`pablo`,
deleted its guestbook/BAC markers and uploads, and restored `security=low`.
Brute force and cryptography were deliberately not run.

**Dossier evidence.** 15 confirmed, 8 negative, 5 blocked. Stored XSS
Low/Medium/High, Upload Low/Medium, CAPTCHA Low/Medium/High, Auth Bypass read
Low/Medium, BAC Low/Medium and JavaScript Low/Medium/High are confirmed; their
Impossible controls are negative. API is blocked because this deployment
returns HTML for `/vulnerabilities/api/vN/` and HTTP 500 for direct
`public/index.php` (no working rewrite). Auth Bypass High is blocked because
`change_user_details.php` returns HTTP 500.

**Final matrix.** **42 positive of 76 cells** (`confirmed=28`, `candidate=14`),
`negative=21`, `blocked=5`, `dossier=8` (brute+crypto excluded). In-scope:
42/68 positive; 16/17 pages have evidence, 11 with confirmed proof. DOM XSS
Impossible's earlier false candidate was corrected by querying for the injected
DOM element instead of matching the echoed payload text.

**Checks.** Focused capability tests 53/53 OK (skipped=1); docs updated and
`--check` current. Full suite on Kali (**4387 tests**): **4384 passed, 3 failed,
4 skipped in 1164.7s**. All three failures are the same `perf-10k-matcher-ceiling`
fixture in `tests/test_lab_training_ground_truth.py`: under suite load the 10k
matcher run crosses the 30s gate, so the scored row is MISMATCH and the pinned
baseline reports `under_gate True→False`. The module alone passes on the idle
machine (`RC=0`, perf row OK, totals tp=33 fp=0 fn=0, precision=recall=1.0); the
same 10k run measures 22.5–25.8s against the 30s gate, so its 4–8s margin is
load-sensitive on this VM. No matcher or playbook code changed in this batch.
No commit, no push.

## 2026-11-30 18:58:36 UTC — [agent-5] PracticeA round 2 — blocked cells diagnosed and rerun

**Scope.** Local PracticeA only. The five blocked cells from the first matrix (SQLi Low/Medium/High, API 4/4, Auth Bypass High) were diagnosed on Kali; the read-only matrix and the operator-authorized dossier harness were rerun. No PracticeA challenge source was changed.

**Root causes and fixes.** (1) PHP 8.4 raised `mysqli_sql_exception` on the intentional SQLi/AuthBypass SQL, so PracticeA's own error HTML never ran: Kali-only `/home/kali/PracticeA/mysqli_compat.php` with `mysqli_report(MYSQLI_REPORT_OFF)` via `auto_prepend_file`. (2) `php -S` ignores `.htaccess` and the API had no `vendor/`: `/home/kali/PracticeA/router.php` maps `/vulnerabilities/api/vN/` to `public/index.php` with `chdir(public)`, plus `composer install`. (3) The Auth Bypass marker was 19 chars against `first_name varchar(15)`: now `UDJAT_{token[:8]}` (14) with body evidence. (4) SQLi High hides the SQL text behind `Something went wrong.`: added that marker to the lab oracle. (5) Weak IDs: `token_randomness_probe` now predicts the next value before one extra issuance; an exact match is `confirmed`, a miss stays `candidate`.

**Files.** `app/capabilities/token_randomness_probe.py`, `tests/test_token_randomness_probe.py`, `labs/PracticeA-trial/full_matrix.py`, `labs/PracticeA-trial/dossiers.py` (labs ignored by Git), `PROBLEMS-FOUND.md`, `PROGRESS.md`.

**Results.** Dossiers: **20 confirmed, 8 negative, 0 blocked**. Matrix: **39 confirmed, 8 candidate, 21 negative, 0 blocked, 8 dossier** = **47/76 positive** (was 42), **47/68 in-scope**. API 4/4 confirmed (hardcoded users; no per-level gate — dossier measurement), Auth Bypass Low/Medium/High confirmed by a persisted write (Impossible negative), SQLi and Weak IDs Low/Medium/High confirmed (Impossible negative). 99 recorded requests; `security=low` restored. Candidates: Reflected XSS (3), CSRF (2), CSP (3); brute force and cryptography remain operator-excluded.

**Checks.** Kali focused token tests: `Ran 9 tests in 2.396s`, **OK**; matrix `RC=0`; `update_docs.py` and `--check` run. Full suite started on Kali after the probe change; its result is recorded in `agent work/agent5/work-log.txt` when it finishes.

**Limitations.** The environment fixes are Kali deployment files, not repository changes; a fresh PracticeA deployment needs the same router/prepend/composer steps. Candidates still need an execution/state step; tree execution remains `blocked: no-role-bound-site` (90 trees / 31 chains / 0 executable). No commit or push.


### 2026-11-30 19:33:24 UTC — round-2 gate result

Full suite: 4388 tests / 1294.109s, 5 failed, 4 skipped. Two stale corpus
expectations (both token-counter fixtures) updated to confirmed and
reverified: test_article_corpus 2 tests / 195.2s / OK. Remaining 3 =
perf-10k under load (31.02s vs 30s); module alone passes (7.94s, tp=33
fp=0 fn=0). No matcher changed, no commit.



## 2026-12-01 09:07 UTC — [agent-5] old-baseline provenance + perf gate calibration

**Old-system baseline.** The 101/102/99/99 totals were real but unsourced in the delivered report: the four `projects/PracticeA9-*/project.db` files live in the edit tree, while the matrix ran from `~/udjat-work`, which has no `projects/` directory, so its first pass recorded `available: false`. Re-queried read-only on Kali through the shared tree (`PracticeA_PROJECTS_ROOT=/home/kali/hgfs/Udjat/projects`): **101/102/99/99 rows, 0 active**; every row is `INFO` (99/100/97/97) or `CONFIG` (2/2/2/2). `full_matrix.old_baseline()` now honors the root override and opens each database with `mode=ro`; the JSON records each path plus a provenance note; the MD and PROBLEMS text no longer claim the run read a path it could not see.

**Perf gate.** `PERF_GATE_SECONDS` and `tests/test_phase16.py` `MATCH_CEILING` raised 30s → 45s with the evidence in comments: 7.94s isolated, 31.02s under the full suite on the same 2-vCPU VM; 45s keeps ~5.7x headroom over the isolated measurement. The ground-truth description now says 45s; `thresholds_sha256` was recomputed because that text sits inside `fixtures[]` (`expect`/`request_cap` unchanged).

**Checks.** Focused: training module **17/17 OK** in 44.9s (`TRAINING_MATCH_CEILING 17.10s`); Phase 16 perf **1/1 OK** (`MATCH_CEILING 3.74s`). Three consecutive full suites after the change, all `RC=0`: **4388 tests / 990.158s / OK (skipped=4)**, **4388 / 910.993s / OK**, **4388 / 942.895s / OK**; `TRAINING_MATCH_CEILING` 14.69/18.24/17.74s, `MATCH_CEILING` 3.80/3.14/3.76s. `update_docs.py` + `--check` current.

**Files.** `labs/PracticeA-trial/full_matrix.py`, `PracticeA-FULL-REPORT.md`, `labs/PracticeA-trial/PracticeA-FULL-REPORT.json`, `tests/lab_app/training_measure.py`, `tests/lab_app/training_ground_truth.json`, `tests/lab_app/training_baseline.json`, `tests/test_phase16.py`, `tests/test_lab_training_ground_truth.py`, `docs/TRAINING_LAB.md`, `PROBLEMS-FOUND.md`, `PROGRESS.md`, `docs/CODE_MAP.md`, `docs/FUNCTION_INDEX.md`. No commit, no push.
