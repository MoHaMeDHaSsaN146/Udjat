# Udjat against DVWA — four security levels

Author's numbers. **Not independently reviewed.** Nothing pushed.
Run date 2026-10-26. Target DVWA at `192.168.1.13` (PHP 8.4.21).
Reference projects: `projects/dvwa6-{low,medium,high,impossible}`.

## How "caught it" is decided

A module counts as **caught** when a suggestion exists on one of its routes and
its playbook id is in that module's expected set (`analyze.py:EXPECT`).
`OKn` = expected playbook at rank n. `--` = a suggestion fired but with the
wrong playbook. `none` = no suggestion at all.
A module with **zero routes** is reported `ABSENT`, never as a miss.

Every number below comes from the persisted `playbook_matches` table, i.e. what
the operator actually sees — not from replaying the matcher.

---

## 1. Four product defects had to be fixed before any level could be measured

Each of these produced `0/17` for reasons unrelated to detection quality.

### 1.1 Registration capture abandoned its queue

`app/endpoint_capture.py` `close()` joined the worker with
`MAX_CLOSE_WAIT = 120.0` and returned even when the queue was still full, so the
harness killed the lab while 35 of 59 endpoints were `pending`. `evidence_map`
skips any status outside `("captured", "error")`, so a pending capture means
*finding exists, no evidence, no suggestion*.

* **Measured**: `dvwal-low` → 35/59 pending → **0/17 modules**.
* **Fixed**: drain before close. Every final run: **59–60 captured, 0 pending**.

### 1.2 A lone `id` field was discarded as a "generic name"

`app/scan.py` `_input_candidates` applies the shared generic-name rule
(`name`, `username`, `message`, …) before the playbook bridge sees the field.
DVWA's SQLi form at `low` is a GET form whose **only** field is `id`, so the
canonical injection parameter was dropped and the sqlmap branch was unreachable.

* **Fixed**: a record selector (`id`, `ids`, `*Id`) is kept **only when it is
  the route's sole input**. Verified by calling the function directly:

| shape | inputs kept |
|---|---|
| `/vulnerabilities/sqli/` — one text field `id` | `['id']` |
| login form `username` + `password` | `[]` |
| contact form `name` + `email` + `message` | `[]` |
| `/vulnerabilities/xss_r/` — one text field `name` | `[]` |

The last row is the remaining gap and is **policy**, not a defect (§4).

### 1.3 One interrupted scan poisoned every later scan

`app/budget.py` keeps one SQLite token-bucket store per machine. A scan killed
mid-transaction leaves a hot rollback journal; on Windows that leftover can keep
a read-only mode bit, and SQLite then refuses **every** later connection with
`unable to open database file`. Three consecutive DVWA runs produced
`endpoints=0` for exactly this reason while the same collector ran fine
standalone.

* **Fixed**: `connect()` clears the mode bit on `-journal`/`-wal`/`-shm`;
  `__init__` self-heals by quarantining an unusable store (renamed to
  `.corrupt-<ts>`, never deleted) and rebuilding it.
* **WAL was tried and rejected on measurement**: two-process contention gave
  `attempt to write a readonly database` on **1/200** WAL writes versus
  **0/400** on the default rollback journal. The default stays.
* **Isolation added**: `UDJAT_BUDGET_DB` overrides the store path. Four runs in
  a row corrupted the shared store three times; with one store per level the
  four final runs completed with 62/63/63/62 endpoints and **no failed
  collector**.

### 1.4 Collector failures logged no traceback

`app/scan.py` logged `log.exception` *after* `run_context` exited, and the
run-log handler filters every record by that context — so three scans reported
`crawler failed` with no reason at all. **Fixed**: the exception is logged
inside the context.

---

## 2. The matrix

Run health, all four levels:

| level | endpoints | captured | error | pending | forms | params |
|---|---|---|---|---|---|---|
| low | 62 | 59 | 3 | 0 | 17 | 10 |
| medium | 63 | 60 | 3 | 0 | 17 | 10 |
| high | 63 | 60 | 3 | 0 | 13 | 10 |
| impossible | 62 | 59 | 3 | 0 | 14 | 10 |

The 3 errors in every run are the same three `https://` URLs (`login.php`,
`dvwaPage.js`, `add_event_listeners.js`): `_https_ports()` always appends 443,
so a TLS service is invented on an HTTP-only lab and its captures fail with
`URLError`. Harmless to detection — the `http://` twin of each route captures
fine — but it is a known product defect, not a lab artifact.

| module | low | medium | high | impossible |
|---|---|---|---|---|
| exec | OK1 | OK1 | OK1 | OK1 |
| fi | OK1 | OK1 | OK1 | OK1 |
| upload | OK1 | OK1 | OK1 | OK1 |
| xss_s | OK1 | OK1 | OK1 | OK1 |
| open_redirect | OK1 | OK1 | OK1 | OK1 |
| sqli | OK1 | **none** | **none** | OK1 |
| sqli_blind | OK1 | **none** | **none** | OK1 |
| brute | none | none | none | none |
| csrf | none | none | none | none |
| captcha | none | none | none | none |
| weak_id | none | none | none | none |
| xss_d | none | none | none | none |
| xss_r | none | none | none | none |
| authbypass | none | none | none | none |
| csp | -- | -- | none | none |
| javascript | -- | -- | -- | none |
| cryptography | none | -- | -- | -- |

| level | caught | rate |
|---|---|---|
| low | 7/17 | **41%** |
| medium | 5/17 | **29%** |
| high | 5/17 | **29%** |
| impossible | 7/17 | **41%** |

---

## 3. Why each miss happens

The matcher promotes two kinds of evidence: **Tier A** (words from the route
path) and **Tier B** (structural facts from the captured response — header
names, served body formats, `form-param:<name>`, `form-type:file`). A route word
alone can never admit a suggestion, so a module whose only input carries a
generic name has no Tier-B partner and stays silent.

### 3.1 Level-independent misses (same at all four levels)

| module | Tier-B tokens actually present | cause |
|---|---|---|
| brute | `hdr:x-powered-by` only | the form has a `password` field, so `_input_candidates` skips **all** its text fields as credential slots; `form-param:username` is never produced |
| xss_r | `hdr:x-xss-protection`, `hdr:x-powered-by` | sole field is `name` (generic) → no `form-param:name`. The page title literally reads *"Vulnerability: Reflected Cross Site Scripting"*, but page text is deliberately **not** evidence |
| xss_d | see above | sole field is a `select` named `default`; `select` is in the skipped-type list |
| weak_id | `hdr:x-powered-by` | no form and no parameter — the module is a link that sets a cookie; nothing structural is exposed |
| authbypass | `hdr:x-powered-by` | no form; the route answers 302 even when authenticated |
| csrf | **`form-param:password_new`, `form-param:password_conf`** | evidence *is* present and all three csrf playbooks load, but their indicators are written against a PortSwigger-style app (`POST /my-account/change-email`) with `auto_try: false` — methodology-only notes, not matcher targets |
| captcha | **`form-param:password_new`, `form-param:step`** | same class as csrf: `otp-rate-limit-check` is methodology-only |

### 3.2 The level-dependent case: SQLi

This is the only module whose result genuinely changes with the level, and the
cause is the module's own HTML, measured per level:

| level | SQLi form as captured | outcome |
|---|---|---|
| low | `GET`, one field `id` type `text` | **fires** — the crawler finds `?id=` links, so `param:id` exists as Tier B |
| medium | `POST`, one field `id` type **`select`** | **silent** — a POST form yields no query string, and `select` is a skipped type, so no `param:id` and no `form-param:id` |
| high | **no form at all** | **silent** — nothing to bridge from; DVWA's high variant takes a raw session-encoded value |
| impossible | `GET`, `id` `text` + `user_token` hidden | **fires** |

So the tool does not get "worse at higher levels" in any general sense: it
tracks whether the module still exposes a GET parameter. Medium is a POST form
and high has no form, and the form bridge has no POST path that survives the
generic-name filter.

### 3.3 Wrong playbook (`--`)

| module | what fires instead | why |
|---|---|---|
| csp | `lfi-traversal-probe` | the route takes `?include=`, which is sink-shaped, so the LFI playbook wins on `include` + path words. Correct route, **wrong classification** |
| javascript | `broad-jwt-in-reset-url`, `dalfox-xss-probe` | the route takes `?phrase=`; the module's real subject (client-side source maps / obfuscated JS) is never observed structurally |
| cryptography | `broad-jwt-in-reset-url` | the module posts `password_new`/`password_conf`-shaped fields; a JWT playbook matches the `token` vocabulary |

These are **false positives by classification**, not missed routes. They are
arguably worse than a miss: the operator is pointed at the wrong mechanism with
a confident rank 1.

---

## 4. What I did not change, and why

The nine policy-driven misses share one cause: a form field named `name`,
`username`, `default` or `id` is not treated as mechanism evidence. Relaxing
that rule would give every route with a form a Tier-B partner — exactly the
false-positive pressure the rule exists to prevent. That is a **classification
decision for the operator**, not a bug fix, so it is left open with the numbers
above rather than changed silently.

The three wrong-playbook cases (§3.3) are a separate question: the playbooks
match on shared vocabulary (`include`, `phrase`, `token`) without requiring the
route to look like their own subject. Fixing that means tightening three
indicators, which changes what the matcher suggests for every target, not just
DVWA.

## 5. Review status

Needs independent review before this is called closed (Hard Rule 8):

* `app/scan.py` — `_input_candidates` record-selector exception; collector
  exception now logged inside the run context.
* `app/budget.py` — sidecar mode-bit recovery, self-healing store, and the
  `UDJAT_BUDGET_DB` override.
* `app/endpoint_capture.py`, `app/collectors/param_discovery.py` — drain-before-
  close and bounded probe budget (earlier in this round).
* `labs/dvwa-levels/*` — harness and analysis scripts.

Nothing is pushed. `app/playbook_engine.py` and `app/web.py` were not touched
(owned by a parallel session).
