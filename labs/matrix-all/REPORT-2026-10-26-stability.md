# matrix-all stability — why three scans of the same 187 routes returned 223 / 200 / 206 findings

**Date:** 2026-10-26 · **Branch:** `disambig/negative-control-json-keys` · **Status:** AUTHOR'S NUMBERS, NOT INDEPENDENTLY REVIEWED

The brief asked for one thing before any more disambiguation work: find out
whether the varying finding count is *concurrency* (two sessions on one port and
one project directory) or *internal non-determinism*, name it, fix it or bound
it, and only then continue the exemplar path. This report answers in that order.

Short version: **concurrency was the cause, and it was not the only defect.**
Two processes were scanning one project directory — same project name, same port,
`prepare()` deleting the directory outside any lock — and the surviving snapshot
proves it (a service row for `https:443` on a lab that only serves HTTP on 80;
197 endpoints in that run versus 208 in a clean one). The lock in §1 refuses that
by construction, and eight consecutive runs then agree **route for route**, not
just in total.

Two more defects were found on the way, and both are closed or documented:

* the harness killed the lab while the registration-capture queue was still
  draining, so the last routes of a run got no evidence — proven on a frozen
  snapshot (272 → 270 suggestions from one pending row) and visible in the 01:57
  snapshot (2 pending rows). **Latent**: it did not fire in the eight clean runs,
  because the queue happened to empty inside the product's own 120 s join. It
  fires under load, which is exactly when the first defect was live. Closed by
  waiting for the queue with the lab still up.
* a `https:443` service row with three `URLError` captures appears **only** in the
  contaminated snapshot — all eight clean runs produced a single `http:80`
  service and zero capture errors. So it is a fingerprint of the contamination,
  not a recurring defect, and it is recorded rather than fixed.

---

## 1. Is it concurrency? (step 1 of the brief)

### 1.1 What the old harness allowed

Three separate holes, all in `labs/matrix-all/run_matrix.py`:

1. **No mutual exclusion.** `prepare()` does `shutil.rmtree(project_dir)` and
   then re-creates the project — outside the product's own lock.
   `app/runtime.py:ProjectLock` only covers `run_scan`, so two runs could delete
   each other's database between the delete and the scan.
2. **Port check was a TOCTOU snapshot.** `port_free()` was evaluated once at
   startup; nothing stopped a second lab binding after that check passed.
3. **`wait_ready()` accepted any lab.** It only asked whether the thing on port
   80 answered `{"lab": "matrix-all"}` — not *which* roles it served. A stale lab
   from another session satisfied it, and the scan then walked the wrong route
   set. (Already fixed earlier; the docstring at `run_matrix.py:216` records the
   83-suggestion run that proved it.)

### 1.2 Evidence that concurrency actually happened

`projects/matrix-all-exact/project.db` (the 01:57 snapshot) contains **two
services for one host**:

```
services: (1, 1, 80, 'http', 0, None), (2, 1, 443, 'https', 1, None)
endpoints per service: {1: 194, 2: 3}
```

The lab serves plain HTTP on port 80 and nothing else. A row for `https:443`
means something wrote into that database that this lab never answered — and two
`PID`s (`26144`/`21944` running `run_matrix.py --label gw-exact --roles exact`,
`4440` running `lab_app.py --port 80 --roles exact`) were confirmed alive in the
same repo at 01:43. The 223-finding scan and the 200-finding scan were not two
measurements of the same thing.

### 1.3 The fix, and its test

`runner_lock()` (`run_matrix.py:64`) takes a non-blocking exclusive lock on
`labs/matrix-all/.runner.lock` for the whole run — lab process, project
directory, scan, capture drain and the read-back — and refuses to start a second
one with a one-line message instead of queueing silently:

```
$ python labs/matrix-all/run_matrix.py --label x --roles exact
another matrix-all run holds D:\Udjat\labs\matrix-all\.runner.lock
(pid=… started=…) — refusing to start a second one (a concurrent run deletes
the same project directory and shares port 80)
```

Non-blocking is deliberate: a measurement that queues behind another run is
exactly the "which number came from which scan" confusion the lock exists to
prevent. The first draft read the file before locking, which on Windows raises
`PermissionError` on *reads* of a locked range and produced a traceback instead
of the refusal — replaced with `os.fstat` for the size check.

---

## 2. Two mechanisms, two signatures (step 2)

A "finding count" and a "suggestion count" are produced by different layers, and
conflating them is what made this look like one mystery. Separating them was the
whole job:

| number | produced by | varies when |
| ------ | ----------- | ----------- |
| findings | how many endpoints the scan registered | the project directory is shared, or discovery is cut short |
| suggestions | how many findings carried a `response` block | the capture queue was not drained before the process died |

### 2.1 The finding spread (223 / 200 / 206) is a population difference

The two recorded runs that produced 223 and 206 findings were both scans of the
**same 195-route set** (`results-gw-exact.json`, `results-gw-exact2.json`:
`classes=195 routes=195`), so the route set is not the variable. What differs is
how many endpoints each scan ended up with: the 01:57 snapshot holds **197
endpoints**, while a clean run of a *smaller* 187-route set holds **208** — more
endpoints from fewer routes, which is only possible if the contaminated run lost
some.

Two processes were scanning the same project directory at the time. Both
sessions used the project name `matrix-all-exact`; `prepare()` deletes that
directory with `shutil.rmtree` outside any lock, and the port check was a single
snapshot taken at startup. The surviving snapshot carries the fingerprint: a
**service row for `https:443` on a lab that only ever served plain HTTP on 80** —
something wrote into that database that this lab did not produce.

So the 23-finding spread is not noise in the matcher or the crawler; it is two
scans interleaving into one database. That is what the lock in §1 removes, and
§3 shows the number is then identical eight times running.

### 2.2 The suggestion spread is a second, latent defect — and it is real

Independently of the above, the harness lost suggestions by killing the lab while
the capture queue was still being drained:

1. `app/scan.py:951` starts the registration-capture worker before discovery, so
   every endpoint any collector creates is queued for a two-mode observation.
2. `app/scan.py:1053` calls `capture.close()` — deliberately, *before* matching:
   *"Drain registration captures BEFORE matching, so every suggestion sees the
   evidence of every endpoint this scan registered."*
3. `app/endpoint_capture.py:311` is where that intention stops being a guarantee:
   `close()` sets `_stop` and does `self._thread.join(timeout)` with
   `MAX_CLOSE_WAIT = 120.0` (`:61`). If the join times out it logs *"capture
   worker still running after 120s; remaining endpoints stay pending"* and
   **returns anyway** — no count, nothing the caller can act on.
4. The worker's loop (`:289-296`) exits only when the queue is **empty** and
   `_stop` is set, so after `close()` returns the daemon thread keeps draining.
   Fine for the product — but the harness did `lab.terminate()` in a `finally`
   the moment `run_scan` returned, and then the process ended, killing the daemon
   thread mid-queue.
5. A `pending` capture is not a cosmetic row. `app/db.py:515-535` gives every
   endpoint finding the registration capture as its `response` block, and
   `evidence_map` (`app/endpoint_capture.py:407`) **skips anything not in
   `("captured", "error")`**. A pending row therefore means: finding exists, no
   evidence, no suggestion.

**Measured on a frozen snapshot, with no scan involved.**
`labs/matrix-all/prove_capture_link.py` copies a snapshot, flips one endpoint's
capture to `pending`, and re-reads the suggestions through the same
`db.get_scan_findings` + `match_all` path the harness uses:

| endpoint flipped to `pending` | total suggestions |
| ----------------------------- | ----------------- |
| — (baseline)                  | 272               |
| `/composer.lock`              | **270**           |
| `/app.js.map`                 | **271**           |

One unfinished capture removes one or two suggestions, deterministically. The
finding is still there and still counted; `has_response=False` is the only
difference.

**And it did fire.** `projects/matrix-all-exact` at 01:57 held **197 endpoints,
192 captured, 2 pending, 3 error**:

```
pending:  132 /manager/html      133 /metrics
error:    193 /            (service 2, https:443)
          194 /robots.txt     (service 2, https:443)
          195 /sitemap.xml    (service 2, https:443)
```

Those five endpoints account for exactly the six classes that differed between
the two recorded runs — `tomcat-manager-reachable`, `prometheus-metrics-exposed`,
`composer-lock-served`, `javascript-source-map-file-exposure`,
`robots-sensitive-path-disclosure-scan`, `sourcemap-sourcescontent-source-
disclosure`. Nothing else moved.

It is **latent, not constant**: in the eight clean runs of §3 the queue happened to
empty inside the 120 s join, so `pending=0` every time. It fires when the machine
is loaded — which is precisely when a second session is running, which is when
the 01:57 snapshot was taken. A defect that only appears under load is exactly
the kind that must be closed by construction rather than by observation.

### 2.3 The `https:443` rows are the contamination fingerprint, not a defect

The 01:57 snapshot also holds three `URLError` captures on a `https:443` service.
They are not a recurring problem: **all eight clean runs of §3 produced a single
`http:80` service, 208/208 captures and zero errors**, and the clean snapshot
frozen from the last of them (`labs/matrix-all/snapshots/exact-208-stable.db`)
contains exactly one service row. So the 443 service is something that only the
contaminated database has, which is one more reason to read the 197-endpoint
snapshot as *two writers*, not as a scan that behaved differently.

Recorded, not chased further: with a single writer the row does not appear, and
whether it came from the other session's code path or from a TLS check that ran
against a database another process was rewriting cannot be decided from what
survived.

---

## 3. Eight consecutive runs, same code, same 187 routes (step 3)

Two arms, one variable:

* **A (control)** `--no-drain-wait` — the pre-fix behaviour, the lab killed the
  moment `run_scan` returns.
* **B (fix)** the harness waits, with the lab still answering, until
  `endpoint_captures` has no `pending` rows (`CAPTURE_DRAIN_WAIT = 600 s`), then
  reads back and reports what the capture actually achieved.

Every run is a fresh process, the same 187-route set (`--no-regressions`), port
80, nothing else running, and `runner_lock` refusing any second run.

| run | arm | findings | endpoints | captured | pending | failed | seconds | exact | decoy clean |
|---|---|---|---|---|---|---|---|---|---|
| stabA1 | A (control) | 223 | 208 | 208 | 0 | 0 | 323.9 | 135/153 | 187/187 |
| stabA2 | A (control) | 223 | 208 | 208 | 0 | 0 | 315.6 | 135/153 | 187/187 |
| stabA3 | A (control) | 223 | 208 | 208 | 0 | 0 | 332.0 | 135/153 | 187/187 |
| stabB1 | B (fix) | 223 | 208 | 208 | 0 | 0 | 320.1 | 135/153 | 187/187 |
| stabB2 | B (fix) | 223 | 208 | 208 | 0 | 0 | 310.6 | 135/153 | 187/187 |
| stabB3 | B (fix) | 223 | 208 | 208 | 0 | 0 | 329.0 | 135/153 | 187/187 |
| stabB4 | B (fix) | 223 | 208 | 208 | 0 | 0 | 341.0 | 135/153 | 187/187 |
| stabB5 | B (fix) | 223 | 208 | 208 | 0 | 0 | 321.9 | 135/153 | 187/187 |

| run | arm | seconds | findings | endpoints | captured | pending | error | routes with a suggestion | exact fired | drain wait |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | control (no drain) | 324 | 223 | 208 | 208 | 0 | 0 | 148 | 135/153 | 0 s |
| A2 | control | 316 | 223 | 208 | 208 | 0 | 0 | 148 | 135/153 | 0 s |
| A3 | control | 332 | 223 | 208 | 208 | 0 | 0 | 148 | 135/153 | 0 s |
| B1 | fix (drain wait) | 320 | 223 | 208 | 208 | 0 | 0 | 148 | 135/153 | 0 s |
| B2 | fix | 311 | 223 | 208 | 208 | 0 | 0 | 148 | 135/153 | 0 s |
| B3 | fix | 329 | 223 | 208 | 208 | 0 | 0 | 148 | 135/153 | 0 s |
| B4 | fix | 341 | 223 | 208 | 208 | 0 | 0 | 148 | 135/153 | 0 s |
| B5 | fix | 322 | 223 | 208 | 208 | 0 | 0 | 148 | 135/153 | 0 s |

**Eight runs, one answer: 223 findings, 208 endpoints, 208 captures, 0 pending,
0 error, 267 suggestions, 135/153 exact firing.** Run time varies by 30 s
(311–341 s); nothing else does.

The honest reading of the two arms: **the drain wait changed nothing here**,
because in all eight runs the queue had already emptied inside the product's own
120 s join (`drain_wait=0s`). Its value is that the *next* run cannot be the one
where it does not, which is the run under load — the 01:57 one. The number was
made stable by the lock, not by the drain.


A matching total can hide two different populations, so the real test is
route-by-route: `labs/matrix-all/compare_stability.py` compares every route's
top-1 **and** its full ordered suggestion list with scores.

| run vs stabA1 | shared routes | identical | differ | extra |
|---|---|---|---|---|
| stabA2 | 187 | 187 | 0 | 0 |
| stabA3 | 187 | 187 | 0 | 0 |
| stabB1 | 187 | 187 | 0 | 0 |
| stabB2 | 187 | 187 | 0 | 0 |
| stabB3 | 187 | 187 | 0 | 0 |
| stabB4 | 187 | 187 | 0 | 0 |
| stabB5 | 187 | 187 | 0 | 0 |

```
== 2. per-route agreement ==
results-stabA2.json    shared=187 identical=187 differ=  0 missing=0 extra=0
results-stabA3.json    shared=187 identical=187 differ=  0 missing=0 extra=0
results-stabB1.json    shared=187 identical=187 differ=  0 missing=0 extra=0
results-stabB2.json    shared=187 identical=187 differ=  0 missing=0 extra=0
results-stabB3.json    shared=187 identical=187 differ=  0 missing=0 extra=0
results-stabB4.json    shared=187 identical=187 differ=  0 missing=0 extra=0
results-stabB5.json    shared=187 identical=187 differ=  0 missing=0 extra=0
```

"Identical" here means the top-1 *and* the full ordered suggestion list with
every score, per route — not the totals. `labs/matrix-all/stability-comparison.txt`
holds the full output; `results-stab{A1..B5}.json` are the eight runs.

A clean snapshot of the population is frozen at
`labs/matrix-all/snapshots/exact-208-stable.db` (223 findings, 208 endpoints,
208 captured, one `http:80` service) — that is the file to measure a corpus
change against from now on.



---

## 4. The exemplar path, continued on a frozen snapshot (step 4 of the brief)

The brief allows this only after the harness question is settled, and requires
every addition to be measured on **one frozen snapshot**. Both are now possible:
`measure_layer.py --db <file>` reads a snapshot instead of `projects/<name>`, so
the baseline cannot move while a corpus change is being measured.

```
python labs/disambig/measure_layer.py \
    --db labs/matrix-all/snapshots/exact-208-stable.db --roles exact
== provider: from_env() gamma=default ... entries=47 with_discriminators=4 ==
  exact    findings= 223 suggestions= 266 added=0 removed=0 permutation_ok=True
  exact    routes=148 harness-accepted before=133 after=136 delta=+3
  exact    strict            before=127 after=130 delta=+3 (routes scored=137)
  reordered within the tie band by corpus similarity 9
  fallback: fewer than 2 band members have corpus coverage 6
```

`+3` on this snapshot, reproducible by construction, and it is the same
population every time it is quoted. (The contaminated snapshot gives `+4` on
272 suggestions — same direction, different population, which is exactly why the
snapshot must be named with the number.)

One discrepancy worth recording rather than hiding: the live run printed
**267** suggestions, and replaying the same database now gives **266** — three
separate processes, repeated calls in each, identical order every time. So
`match_all` is deterministic; the live process saw one suggestion the replay does
not, and with only the database surviving I cannot say which input differed. It
is 1 in 267 and it does not touch anything measured here, which compares runs
against each other, all at 267.

`gap_list.py` on the fresh 187-route run names the next targets — 19 bands
contain the expected class, and in **five** of them *neither* side has a corpus
entry, so the layer falls back with *"fewer than 2 band members have corpus
coverage"* (6 such fallbacks in the measurement above):

| band (both sides uncovered) |
| --------------------------- |
| `broad-crossdomain-policy-wildcard` / `crossdomain-wildcard-trust-observation` |
| `broad-etcd-version-anonymous` / `cybergym-etcd-version-exposure` |
| `broad-graphql-field-suggestions` / `opencode4-graphql-suggestions` |
| `broad-saml-metadata-public` / `r3-saml-metadata-exposure` |
| `cors-live-probe` / `opencode3-cors-credentials` |

Reading the five pairs answers the brief's question before any document is
fetched: **these are not vocabulary gaps, they are duplicate playbooks.** Each
pair sends the same request to the same path and confirms on the same marker,
and differs only in `category` and provenance:

```
broad-etcd-version-anonymous    category: AUTHN   GET /version → "etcdserver" + "etcdcluster"
cybergym-etcd-version-exposure  category: INFO    GET /version → "etcdserver" + "etcdcluster"

broad-crossdomain-policy-wildcard      category: CLIENT  GET /crossdomain.xml → <allow-access-from domain="*">
crossdomain-wildcard-trust-observation category: CONFIG  GET /crossdomain.xml → <allow-access-from domain="*">

broad-saml-metadata-public  category: CONFIG  GET /saml/metadata → SAML EntityDescriptor
r3-saml-metadata-exposure   category: AUTHN   GET /saml/metadata → SAML EntityDescriptor
```

No exemplar can separate two classes whose evidence is the same bytes: any
document added for one is, by construction, a document for the other. Adding ten
entries here would unlock five decisions and hand them to a coin toss — the same
failure mode measured for `negative_control` in round 4, and worse, because it
would look like progress.

**So the exemplar path stops here, and it stops for a reason that is a finding in
itself:** round 4 showed exemplars beat every alternative *where the two classes
describe different artifacts*. The remaining uncovered bands are not that. They
are one artifact with two names, and the fix is a merge decision in the playbook
corpus — which is a different session's file (`playbooks_drafts/`, merge policy),
not something a similarity layer can or should paper over.

The one decidable tie that does move on this snapshot is a real reorder:

```
SIDEWAYS  exact  golang-pprof-debug-exposed  /debug/pprof/
          broad-go-pprof-index -> golang-pprof-debug-exposed
```

which is the layer doing what it was built for, on a band where both sides have
evidence.

---

## 5. What every future efficacy number must carry

The brief's third success criterion is that no efficacy number is ever quoted
again without its stability context. Concretely, the harness now makes that the
easy path: every run prints one line, and the same data is stored in the results
JSON under `scans[].capture_report` and `scans[].drain_wait`.

```
[stabB1] role=exact 332s routes=187 findings=223 suggestions=267
         scan=partial captures=208/208 pending=0 error=0 drain_wait=0s
```

Rules that follow from the measurements:

1. **Quote the snapshot, not the tool.** A number belongs to a `project.db`
   file. `measure_layer.py --db <file>` reads a frozen one, so a corpus change
   can be measured against a baseline that cannot move. Every number in
   `REPORT-2026-10-26-v4.md` measured on a live project should be re-quoted with
   its snapshot or treated as indicative.
2. **A number with `pending != 0` is not a number.** It is a lower bound, and the
   missing part is exactly the routes whose capture never finished.
3. **Never run two matrix-all scans at once.** The lock enforces it; do not work
   around it. It is released by the OS when the process dies, so there is no
   stale-lock state to clean up.
4. **`--no-drain-wait` is the control arm, never a measurement.**
5. **Product-side, not changed here** (needs its own review, and it would move
   the baseline): `CaptureRun.close()` returns `None` on timeout, so
   `app/scan.py:1053` cannot tell a drained queue from an abandoned one. Returning
   the remaining count would let the scan row say "evidence incomplete: N
   endpoints" instead of only writing a log line nobody reads. This is the one
   product change this round's evidence supports; everything else in `app/` is
   left alone.
6. **Freeze before measuring anything else.** `labs/matrix-all/snapshots/` now
   holds `exact-208-stable.db` (223 findings, 208 endpoints, 0 pending, one
   `http:80` service — the clean population, use this one) and
   `exact-206-0157.db` (197 endpoints, 2 pending, 3 error, two services — the
   contaminated state, kept as a regression fixture).

## 6. Not reached

* Only the `exact` role was run eight times. `renamed` and `decoy` go through the
  same `capture_role()` path and the same lock, but they were not re-measured
  here, so "stable" is claimed for the role that showed the instability and
  inferred for the other two.
* The drain defect was never observed firing in a clean run — the fix is
  justified by the frozen-snapshot arithmetic and by the 01:57 snapshot, not by a
  delta in this experiment. Deliberately not manufactured by loading the machine
  or shortening `MAX_CLOSE_WAIT`, because both would change the thing being
  measured.
* The `https:443` row in the contaminated snapshot was not traced to its writer
  (§2.3): with a single writer it does not appear, so there is nothing left to
  reproduce against.
* The full `tests/` suite still has not run to completion in this session: it
  binds port 80, which the matrix lab held for ~45 minutes during this test.
  `tests/test_disambiguation.py` is green at 42 tests.
* Nine `projects/matrix-all-stab*` directories are left on disk. They are the
  per-run project copies (the test avoids `rmtree` because a workspace guard
  blocks a fifth bulk delete in a session); deleting them is a separate, explicit
  action.
* No new corpus entry was written this round. §4 explains why the five obvious
  targets cannot be separated by one (they are duplicate playbooks), and the one
  remaining candidate — `password-reset-user-enumeration`, which appears as a
  band member on three routes where it is *not* the expected class — would need
  the same per-route diagnosis round 4 did for `/x/085/` before anything is
  written into `corpus.jsonl`.
* Nothing was committed or pushed. Changed and needing independent review:
  `labs/matrix-all/run_matrix.py`, `labs/matrix-all/{stability.sh,
  compare_stability.py, prove_capture_link.py}`, `labs/disambig/measure_layer.py`
  (`--db`). `app/` is untouched by this round — the product-side recommendation
  above is deliberately left as a recommendation.

