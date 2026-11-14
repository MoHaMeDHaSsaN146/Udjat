# Five probes, one false positive, and three numbers that were wrong (2026-10-26, Kali API)

Everything below was produced against the dashboard running on Kali
(`http://192.168.8.49:8000`, Basic `operator:<token>`), not by running a
harness on Windows. Code edits were made in the shared folder and loaded with
`POST /system/restart`.

## 1. Audit of the queue: 6 suggestions -> 5 after one guard

The six rows in `real-ginandjuice-kali` (scan 1) are **probe candidates**, not
findings: every one comes from a scan-time bridge that makes an observed input
visible to the matcher queue. Nothing was executed; each still needs the
operator's approval, and four of the six additionally require the in-check
`confirm` (they send payloads).

| # | playbook | route | input | premise the queue used | decision |
|---|---|---|---|---|---|
| 6 | `sqlmap-injection-probe` | `/catalog/product` | `productId` (query, GET) | id-shaped name on a DB-backed catalog page | **run first** — the strongest candidate here |
| 3 | `sqlmap-injection-probe` | `/blog/` | `search` (form text, GET) | text search on a legacy app | **run second** — same premise, one more step from a sink |
| 5 | `dalfox-xss-probe` | `/catalog` | `searchTerm` (text, GET) | a text field *might* reflect | review — reflection is the playbook's own trigger and it was never observed; dalfox verifies it in one bounded run |
| 4 | `dalfox-xss-probe` | `/blog/post` | `postId` (query, GET) | name is a "form-ish" type | **hold — misrouted class**: an id-shaped query parameter is a sqlmap question, not a reflection question (`_input_playbook` routes by name only; `postId` is not in `_SQLI_INPUTS`) |
| 2 | `file-upload-probe` | `/image/scanme/blog/posts/1.jpg` | (path word `image`) | directory name looked like an upload surface | **false positive** — a JPEG GET; guard added (§2) |
| 1 | `transport-hygiene-check` | `ginandjuice.shop/` | live host | coverage nudge, one GET, no payload | not a finding; low value by the playbook's own notes (missing HSTS alone is inconclusive) |

Answer to "does a human still have to look at these?": **yes, for all five**.
None is confirmed and none can be escalated on the evidence collected — the
evidence is "this input exists", which is what the bridge is for. Two of the
five (the two sqlmap rows) are worth spending the approval on immediately
because their premise is structural (a named parameter on a database-backed
page); the two dalfox rows need one more premise (reflection) that only the
probe can supply.

## 2. The upload bridge's first real-target false positive

`ginandjuice.shop/image/scanme/blog/posts/1.jpg` queued `file-upload-probe`
because `image` is in `UPLOAD_PATH_WORDS`. The bridge could not tell a directory
that *holds* media from a route that *accepts* an upload.

Rule now in `app/checks.py:upload_surface_path` (one place, used by the bridge):

- a segment that spells an upload verb anywhere is a surface
  (`/uploads/1.jpg`, `/account/avatar/9`, `/upload.php`);
- otherwise the **last** segment decides: an extensionless or script-named
  route that names the word is the surface (`/image`, `/files`, `/upload.php`);
- a served static file under a non-upload directory is a read surface
  (`/image/.../1.jpg`, `/files/report.pdf`, `/resources/images/avatar.svg`).

Effect on the real inventory:

```
real-ginandjuice-kali2  endpoint values 100
old rule would queue    26   (25 x .jpg under /image/scanme/blog/posts/, 1 x .../saved)
new rule keeps           0
```

Before/after on the same target, same profile, through the API:

| | scan 1 (`real-ginandjuice-kali`) | scan 1 (`real-ginandjuice-kali2`) |
|---|---|---|
| findings | 182 | 181 |
| endpoint rows / distinct paths | 176 / 100 | 175 / 100 |
| captures | 175 captured | 175 captured |
| suggestions | **6** | **5** |
| `file-upload-probe` | 1 (`.../1.jpg`) | 0 |

The one-row endpoint difference is not a narrower crawl: both runs hold the
same 100 distinct `host path` values, and the only delta is `/sitemap.xml`
recorded twice in the first run (two resolved services for one path). Both
inventories carry the same 26 old-rule candidates and the new rule keeps zero
in both, so the 6 -> 5 delta is the guard, nothing else.

Tests: `tests/test_a22_upload.py` (16 tests, OK) — static assets are not
surfaces, a verb directory keeps `/uploads/1.jpg`, and the route-named cases
(`/files`, `/image`, `/upload.php`, `/account/avatar`, `/attachments/9`) still
queue.

## 3. Three numbers from earlier reports that do not hold

1. **`results-real-8.json` reported 5 suggestions for Firing Range; the scan's
   own queue held 125.** The local project DB (`projects/real-firingrange`)
   still stores 125 `playbook_matches` rows for that scan — the same
   bare-`match_all` artifact already documented for label 7, now with a second
   victim. The 5 the report described (banner, robots, cache-poisoning,
   authorization-matrix, transport) are exactly the 5 matcher rows; the 120
   form/param-bridge rows were invisible to the bare call.
2. **"172 of 548 captures are status `error` with an empty error string" is
   wrong.** They are `status='pending'`: `CaptureRun.close()` waits
   `MAX_CLOSE_WAIT = 120 s` and then leaves the rest of the queue untouched. A
   548-endpoint crawl cannot drain two-mode captures in two minutes. Nothing
   errored; the queue was cut. (Same target via API: 97 pending of 560.)
3. `results-real-1.json` (first Firing Range run) recorded 0 suggestions and 1-2
   findings; that run reached almost nothing (both hosts were dead at the time),
   so it is not a data point about the matcher at all — it is a connectivity
   data point.

No code was changed for these three: 1 is a harness defect already fixed, 2 is
a reporting mislabel, 3 is a dead target. The corrected Firing Range numbers
are below.

## 4. Second target, measured only through the API: Firing Range

`POST /projects/real-firingrange-kali/scan` (same collectors, `perf_profile=low`,
katana merged), scan 2, finished `partial` in 7m43s:

```
findings        683   endpoint 560, discovered_param 120, live_host 1, tech 2
endpoint rows   560   distinct paths 309
captures        463 captured, 97 pending   (no errors)
suggestions     125
```

Breakdown of the 125:

| source | n | note |
|---|---|---|
| form/param bridge | **120** | the cap `_MAX_INPUT_SUGGESTIONS = 120`, hit exactly |
| — of those, sqlmap | 114 | almost all on `?q=`, Firing Range's universal parameter |
| — of those, dalfox | 4 | |
| — of those, open-redirect | 2 | |
| matcher rows | 5 | banner, robots, cache-poisoning, authorization-matrix, transport |

Two things follow, and neither is target-specific:

- **The queue saturates before it ranks.** 221 parameters were inventoried; the
  bridge stops at 120 in inventory order, so the operator sees an arbitrary
  first 120 rather than the 120 most likely. On ginandjuice (4 parameters) this
  is invisible; on any real application it is the whole queue.
- **Captures are still the bottleneck.** 97 endpoints were never observed in
  either mode because the close budget expired, so a third of the surface
  contributes inventory but no evidence.

No new finding appeared beyond the five matcher rows — Firing Range's planted
vulnerabilities are active (XSS/CSRF) and this run exercises the passive layer
only. As a coverage measurement it is now honest: 309 paths, 463 captured, 125
queued probes, 0 confirmed.

## 5. Token

`UDJAT_ACCESS_TOKEN` is still `1111` and the dashboard answers over plain HTTP on
the LAN. **Operator decision (2026-10-26): leave it as is for now**, and treat
"4-digit token over plain HTTP on `0.0.0.0`" as the known limitation — the real
fix is a network boundary (SSH tunnel or a trusted-only interface) rather than
a longer string that still crosses the LAN in cleartext. Rotation, when wanted,
is **not** reachable over the API: `POST /system/restart`
respawns the server by reconstructing its argv, inheriting the environment, so
the new value has to exist where uvicorn was started. `.kali-token` was
deliberately left unchanged (writing the new token before the server accepts it
would lock the client out). Two lines on the Kali box do it, after which this
side only needs the file updated (kept here as the procedure for that day):

```bash
openssl rand -hex 16           # copy the value
export UDJAT_ACCESS_TOKEN=<value> && cd /path/to/Udjat && UDJAT_HOST=0.0.0.0 \
    python -m app.web          # restart however the box normally starts it
```

Then: `printf '%s' '<value>' > /d/Udjat/.kali-token` (git-ignored) and
`python labs/kali/remote_scan.py ping` should answer 302.

Unrelated but worth recording: `playbooks_drafts/opencode4-cors-*.yaml` (5 files)
fail schema validation (`bad category 'CORS'`) and are silently skipped on every
load — they have never been matchable.
