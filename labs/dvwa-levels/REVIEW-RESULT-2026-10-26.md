# Independent review — DVWA round changes

Reviewer hat on. Every number below was **re-run**, not copied from
`REPORT-2026-10-26-dvwa-levels.md`. Verdicts are per file and per concern.
Nothing pushed.

Scope reviewed:

| file | state | owner |
|---|---|---|
| `app/endpoint_capture.py` | **untracked** (not in HEAD at all) | this round |
| `app/scan.py` | modified, +286 | this round |
| `app/budget.py` | modified, +69 | this round |
| `app/collectors/param_discovery.py` | modified, +42 | this round |
| `playbooks/lfi-traversal-probe.yaml` | modified | this round |
| `playbooks_drafts/broad-jwt-in-reset-url.yaml` | modified | this round |

`app/playbook_engine.py` and `app/web.py` were **not touched** (parallel
session). Their presence in `git status` predates this round.

---

## 1. `app/endpoint_capture.py` — drain before close

**The change.** `close()` used to join for `MAX_CLOSE_WAIT = 120.0` and return
regardless. It now polls the queue and only returns once the worker is idle:

```python
queued_at_close = len(self._queue)
self._stop.set()
deadline = time.monotonic() + timeout
while time.monotonic() < deadline:
    if not self._thread.is_alive(): break
    if not self._queue:
        self._thread.join(min(2.0, max(0.05, deadline - time.monotonic())))
        break
    time.sleep(0.1)
if self._thread.is_alive():
    self._thread.join(min(5.0, max(0.0, deadline - time.monotonic())))
if self._thread.is_alive() or self._queue:
    log.warning(... "those stay pending and will be suggestion-less")
```

**Re-run.** `dvwa6-{low,medium,high,impossible}`:
`captured 59/60/60/59, error 3/3/3/3, pending 0/0/0/0` in every level.
Before the change `dvwal-low` was `captured 23, error 1, pending 35`.
The warning path never fired in any of the eight runs of this round.

**Edge case not covered.** `if not self._queue` breaks out after a 2 s join,
then a 5 s join. The capture fetch timeout is 12 s. So an item **in flight**
whose request takes 8–12 s can still land *after* `close()` returns and after
`match_all` has already run. The endpoint keeps its `pending` row and the
suggestion is lost for that run. This is a narrower version of the original
defect, not a different one — it needs a request slower than 7 s on the last
queued item.

**Second edge case.** When `remaining > 0` (a fuzzer job shares the worker) the
function returns **immediately without draining**. That is correct for the
non-final owner, but it means the drain guarantee only holds for whoever
happens to be last. Nothing in `close()` records which owner drained.

**Cross-target impact.** None outside capture. Cost is wall-clock: the poll
loop can add up to `timeout` (120 s) per scan when the queue is large.

**Verdict: موافق بتحفظ.** The 2 s + 5 s grace is shorter than the 12 s request
timeout; the grace should be `min(2.0, ...)` → the fetch timeout, or `close()`
should assert `self._queue` is empty rather than warn. Recorded as a known
residual, not fixed here.

---

## 2. `app/scan.py` — record selector + logging context

### 2a. `_input_candidates` keeps a lone record selector

**The change.** The generic-name filter gains one exception:

```python
if (low in GENERIC_FORM_NAMES and low not in STRONG_FORM_PARAMS
        and field_type != "file"
        and not (lone_lookup and (low in ("id", "ids")
                                  or _ID_SHAPED_RE.search(name)))):
    return
```

where `lone_lookup = (text-shaped inputs on the route) == 1`, computed by
counting `params` + query pairs + non-skipped form fields **before** the loop.

**Re-run (function called directly, no scanner):**

| shape | inputs kept |
|---|---|
| one text field `id` | `['id']` |
| `username` + `password` | `[]` |
| `name` + `email` + `message` | `[]` |
| one text field `name` | `[]` |

**Edge case not covered — the important one.** `lone_lookup` counts *all* text
inputs on the route, including query parameters. A route that has **both** a
query string and a one-field form — e.g. `/search?lang=en` with a form field
`id` — has `n_inputs == 2`, so `id` is dropped even though it is the only form
input. DVWA never shows this shape, which is why it did not appear in the
measurement; a real target can.

**Second edge case.** `_ID_SHAPED_RE` matches `productId`, so on a lone-input
route `productId` survives but on a two-input route it does not. The rule is
therefore not "record selector", it is "record selector *and* the route is a
lookup". That is the intent, but the naming overstates it.

**Cross-target impact.** Widens the candidate set only for single-input routes.
No route that previously produced a candidate loses one.

**Verdict: موافق بتحفظ.** Correct for the measured case; the
query-string + form combination is an unhandled shape and should be a
follow-up test before this is called general.

### 2b. Collector exceptions are logged inside the run context

**The change.** `log.exception` moved inside `with run_context(...)`; the outer
handler now says `failed outside its context`.

**Re-run.** The defect was reproduced first (`repro_collector.py` patched
`Logger.exception` to stderr because the run log was dropping it), then the
budget fault was fixed and the collector completed. After the change a
deliberately broken collector would log a traceback into `run.log`; not
separately exercised, because breaking a collector means editing it.

**Cross-target impact.** Logging only. No behaviour change.

**Verdict: موافق.**

---

## 3. `app/budget.py` — sidecar recovery, self-heal, env override

**The change.** Three parts:

1. `connect()` walks `-journal`/`-wal`/`-shm` and `chmod(0o644)` any sidecar
   that `os.access(..., W_OK)` reports as unwritable, then connects.
2. `__init__` wraps schema creation; on `sqlite3.DatabaseError` it renames the
   store to `.corrupt-<ts>`, renames the sidecars to `.orphan-<ts>`, and
   retries once.
3. `store_path()` honours `UDJAT_BUDGET_DB`.

**Re-run.**

| experiment | result |
|---|---|
| two processes × 200 `Budget()` writes, WAL | **1 failure** (`attempt to write a readonly database`) |
| two processes × 200 `Budget()` writes, default journal | **0 failures / 400** |
| `kill -9` mid-write, then reopen | integrity `ok`, write succeeds |
| `UDJAT_BUDGET_DB` override | store created at the given path; default unchanged when unset |

WAL was therefore **rejected on measurement**, and the default rollback journal
kept. This is the one place where the "obvious" fix lost.

**Edge case the user asked about — can the quarantine itself fail? Yes.**

```python
try:
    self._init_schema()
except sqlite3.DatabaseError as exc:
    log.warning(...)
    try:
        self.path.rename(...)
    except OSError:
        pass                      # <-- swallowed
    ...
    self._init_schema()           # <-- re-raises, uncaught
```

If the rename fails (the file is held open by another process — the exact
condition that produces a poisoned store in the first place) the `OSError` is
swallowed and the retry runs against the **same unusable file**. The second
`_init_schema()` then raises `sqlite3.DatabaseError`, which is **not caught**
and propagates out of `Budget()`. `budget_http.do_open` calls `Budget()` on the
request path, so the collector dies — the failure mode this code was written to
remove, just with a different exception.

**Second edge case.** `_init_schema` catches only `sqlite3.DatabaseError`. A
disk-full `OSError` (`unable to open database file` is `OperationalError`, but
`mkdir`/rename failures are `OSError`) propagates immediately, before the
self-heal. Partial mitigation exists in `connect()`, but not for `mkdir`.

**Third edge case.** `connect()` now performs three `os.access` calls (and
possibly a `chmod`) on **every** connection. `Budget()` is constructed once per
HTTP request, and each construction opens at least one connection. That is
~3 extra syscalls per request against a store that is already the scan's
serialisation point. Not measured; the 400-write stress test showed no failure,
but not the latency cost.

**Cross-target impact — the largest of any change here.** This store is shared
by **every project on the machine**, not just DVWA. A bug here breaks every
scan. The self-heal also silently discards rate-limit history (documented in
the code comment as acceptable because permits fail closed and are
re-derivable — I agree with that reasoning, but it is a policy statement that
should be the operator's, not a comment's).

**Verdict: محتاج human sign-off.** Two reasons, both concrete:

1. The quarantine can fail and then propagate — the code needs a fallback
   (return a read-only/no-op Budget rather than raising on the request path).
2. Discarding the shared store is a machine-wide decision. It should be
   explicit (`UDJAT_BUDGET_DB` is already there; a `UDJAT_BUDGET_RESET=1`
   guard would make the self-heal opt-in instead of automatic).

---

## 4. `app/collectors/param_discovery.py`

**The change.** `PROBE_WORKERS = 4` (was 16), plus `_probe_priority()` sorting
each host's endpoint list so the `MAX_ENDPOINTS` cut falls on static assets
instead of on dynamic routes.

**Re-run.** With the change, every one of the eight runs of this round
discovered 6–9 parameters and produced 13–17 form rows. Before, `dvwal-low`
had 3 discovered params and 0 form rows.

**Edge case.** `_STATIC_SUFFIXES` contains `.txt` and `.md`. A route like
`/export.txt?format=csv` is a real parameter-bearing route and is now ranked
last, behind every dynamic route. With `MAX_ENDPOINTS` as a hard cut, a target
that is mostly assets will still reach its dynamic routes (good), but a target
whose only parameter-bearing routes are `.txt`/`.md`/`.csv` will be cut before
them (bad). `.csv` and `.xls` are in the list; `.json` is not.

**Cross-target impact.** Real and measurable: 16 → 4 workers is a **4×
reduction in probe throughput** on anonymous targets. `RUN_DEADLINE = 300 s` is
unchanged, so the number of `(endpoint, param)` pairs probed per scan drops by
roughly 4× for a target that is not session-serialised. DVWA improved because
its bottleneck was session serialisation, not throughput; a fast anonymous
target may lose parameter recall. **This was not measured on a non-DVWA
target** and is the main open risk in this file.

**Verdict: موافق بتحفظ.** The throughput trade-off needs one measurement on an
anonymous target (the `matrix-all` lab is the obvious one) before this ships.

---

## 5. Playbook indicators

### 5a. `lfi-traversal-probe`

**Change.** `include` removed from the indicator (it stays in `context`, where
it scores at half weight):

```
- indicator: "path/file parameter (file, path, page, download, include) used in a server-side file operation"
+ indicator: "path/file parameter (file, path, page, download) used in a server-side file operation"
```

**Why the old wording misled.** `?include=` is a CSP *directive* on DVWA's CSP
page as often as it is a file operation, and the indicator named it as a
first-class signal. `indicator_hits.py` on `dvwa6-low`:

| route | before | after |
|---|---|---|
| `/vulnerabilities/fi/` | `ind=['page']` (one variant also `include`) | `ind=['page']` |
| `/vulnerabilities/csp/` | `ind=['include']` → fired | **no indicator hit** |

### 5b. `broad-jwt-in-reset-url`

**Change.** The indicator was a prose sentence whose words became keywords —
`http`, `example`, `test`, `account`, `reset`, `password`, `token`, `url`,
`carried`, `eyj`. `password` alone matched any route with a
`password_new` field.

```
- indicator: "http://example.test/account/reset?token=eyJ... — password-reset token carried in the URL"
+ indicator: "jwt compact token (eyj prefix) in a reset URL query parameter"
```

After: no indicator hit on `/vulnerabilities/cryptography/` or
`/vulnerabilities/javascript/` (both previously matched through `password` /
`token`). `keywords: ["jwt", "eyj"]` is unchanged and still carries the
intent.

### 5c. `dalfox-xss-probe` — **not changed, deliberately**

Its indicator is *"endpoint reflects a query parameter or form field back into
the HTML response"*, which yields the keyword `endpoint` — a word present on
**every** endpoint finding. Measured on `dvwa6-low`: it matches `/`,
`/README.ar.md`, `/README.es.md`, … i.e. the whole route set. It is the single
broadest indicator in the library.

I did **not** tighten it, because the breadth is load-bearing:
`/vulnerabilities/xss_s/` matches dalfox only through `endpoint` +
`param:txtname`. Removing `endpoint` from the indicator removes dalfox from
`xss_s`, which is a **regression at all four levels** on a module that is
currently correct. The honest description is that `dalfox-xss-probe` is a
generic "there is a sink-shaped parameter here" probe, not an XSS classifier,
and the wrong assignment on `/vulnerabilities/javascript/` is a **ranking**
problem (nothing better-scoring exists for that route) rather than a firing
problem. Fixing it belongs in the engine or in a stronger
`javascript-source-map-file-exposure` indicator, both outside this round's
scope.

**Verdict on 5a/5b: موافق.** Verified by re-running the hit computation, not by
reading the YAML. **Verdict on 5c: محتاج human sign-off** — it is a known
false positive left in place with a measured reason.

---

## 6. TASK 1 (weak Tier-B for generic fields) — **blocked, not skipped**

The requested mechanism cannot be implemented without editing
`app/playbook_engine.py`, which this brief forbids.

The evidence weights and the admission gate both live there:

* `app/playbook_engine.py:1818-1823` — the skip that drops generic form names
  (`name in _GENERIC_FORM_NAMES and name not in STRONG_FORM_PARAMS and
  field_type != "file": continue`).
* `app/playbook_engine.py:1826-1827` — the surviving names are emitted as
  `(1.0, "form")`, i.e. full-weight Tier B.
* `app/playbook_engine.py:2341` `_tier_gate` — admission is decided by explicit
  `TIER_B_CLASSES` / `TIER_A_CLASSES` membership. A new `"param-weak"` class
  that is in neither set contributes **nothing** to admission; one added to
  `TIER_B_CLASSES` admits **alone**, which is the false-positive behaviour the
  policy exists to prevent.

The minimal correct patch, for whoever owns that file, is two edits:

```python
# 1. near TIER_A_CLASSES
TIER_A_CLASSES = {...existing..., "param-weak"}

# 2. replace the `continue` at ~1820
if (name in _GENERIC_FORM_NAMES
        and name not in STRONG_FORM_PARAMS
        and field_type != "file"):
    out.setdefault(f"param:{name}", (0.5, "param-weak"))
    continue
```

Why this gives exactly the semantics asked for:

* weight `0.5` instead of `1.0` → it contributes to the score but cannot
  dominate a route word;
* class `param-weak` in `TIER_A_CLASSES` (not B) → it **cannot** admit a pair
  on its own, because the Tier-A rule needs **two distinct tokens with
  differing field sets**;
* a route word (`xss`) plus the weak param → two distinct tokens, differing
  fields → admits. That is "needs to combine with a second signal".

Expected effect on the nine misses, from the evidence inventory in the report:
`xss_r` (`name`), `xss_d` (`default`), `brute` (`username`) would gain a weak
param; `weak_id` and `authbypass` would not (no form at all); `csrf`/`captcha`
would not change (their playbooks are methodology-only).

I have not applied it. `app/playbook_engine.py` belongs to the parallel
session, and a change there alters what the matcher suggests for **every**
target — the same Hard Rule 8 escalation the report already flagged.
