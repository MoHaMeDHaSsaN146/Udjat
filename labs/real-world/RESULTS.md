# First run against an environment we did not build (2026-10-29)

Author's own numbers, not independently reviewed. The tool is run unmodified:
ordinary CLI collectors, ordinary capture, ordinary matcher, ordinary database.
Nothing in `app/` was changed for these runs.

## Target and its limits

`ginandjuice.shop` — PortSwigger's deliberately vulnerable shop, the app used in
their Academy material. PortSwigger **Academy lab instances** were the first
choice, but an instance only exists after an authenticated launch, so there is
nothing to scan without an account; this is reported as a limitation, not
worked around.

## Raw result (fresh scan, 4 collectors, low profile)

```
target          ginandjuice.shop
status          partial
seconds         184.1
findings        166
  endpoint      159
  discovered_param 4
  live_host     1
  tech          1
  subdomain     1
endpoints       159
unique paths    85
captured routes 26   (crawl_modes: 26 compared, 0 diff — uncompared baseline)
formats         none detected on any captured route
suggestions     21 across 8 drafts
scan rc         0, no exception
```

The 21 suggestions rest on two benign observations and one page shape:

| draft | n | score | evidence |
|---|---|---|---|
| `broad-allow-header-methods` | 3 | 0.356 | `allow (header)` |
| `broad-trace-method-enabled` | 3 | 0.356 | `allow (header)` |
| `clickjacking-frame-protection-missing` | 3 | 0.368 | `allow`, `x-frame-options` |
| `crossdomain-wildcard-trust-observation` | 3 | 0.373 | `allow`, `4xx (status)` |
| `http-methods-xst` | 3 | 0.373 | `allow`, `4xx` |
| `oauth-redirect-uri-check` | 3 | 0.373 | `allow`, `4xx` |
| `opencode2-api-unused-endpoint` | 1 | 0.384 | `allow`, `product` |
| `response-file-download-json` | 2 | 0.463 | `search` form field + parameter |

`/catalog/product/stock` and `/catalog/subscribe` really do answer `405` with
`Allow: POST`; that header is genuine evidence. The two `/blog` suggestions
(`search` box -> "response file download JSON") are a clear false positive, and
`broad-trace-method-enabled` firing on `Allow: POST` (no `TRACE` anywhere) is a
second one. **Recall on this target: 0 confirmed findings** — the tool produced
noise, not vulnerabilities.

## Coverage blockers (the honest part)

Status `partial` for every collector except `crawl_modes`:

- `httpx`, `hakrawler`, `katana` are absent, and the adapter refuses to run them
  anyway: `exit 126: BUDGET BLOCKED: adapter has no enforceable shared
  per-request transport`. `live_hosts` and `tech_fingerprint` fall back to the
  Python probe.
- `subdomain_enum` has the same budget-block warning and still returns the host.
- The crawler's own fallback found 159 endpoints; `crawl_modes` captured 26
  routes. The counter `crawled_urls` reads `work/crawled_urls.txt`, which this
  path does not write, so it reports **0** even though 159 endpoints exist —
  a reporting mismatch, not a crawl failure.

## The first run failed at the first hop (kept for the record)

The earlier 2-target run (`results-real-1.json`) recorded:

```
ginandjuice.shop                live_hosts: 0 alive of 1 probed -> 0 URLs -> 0 suggestions
public-firing-range.appspot.com live_hosts: 0 alive of 1 probed -> 0 URLs -> 0 suggestions
```

Both hosts answered `200` to `urllib` from the same machine minutes before and
after, and the rerun of `ginandjuice.shop` probed 1/1 alive. The failure was in
the Python fallback probe (`_fetch` raised for both schemes) and was transient;
it is recorded because a real third-party scan can silently produce a
"clean" zero this way, and there is no warning above `debug` when it does.

## What a reviewer should check

1. Re-run `python labs/real-world/run_real.py --label 3 --only ginandjuice.shop`
   and confirm 166/21/8 reproduce. The host is public and changes over time.
2. Read the `405 Allow: POST` captures: are 6 of 21 suggestions from that single
   header reasonable, or is the weak-format threshold too permissive outside the
   lab population? This is the same weak-token question as matrix Task 7, now
   with an external example.
3. `response-file-download-json` on a search form is a measured FP; check
   whether any real detection depends on the same pair (`search` form field +
   `search` parameter).
4. The `live_hosts` fallback: decide whether a probe failure for both schemes
   should surface at WARNING (and mark the scan degraded) instead of silently
   reporting zero alive hosts.
5. No active collectors were used (no nuclei, no fuzzing, no port scan): this
   measures the passive pipeline only.

## Files

`run_real.py` (runner), `results-real-1.json` (first run), `results-real-2.json`
(this run, full per-draft rows), `llm_live.py` (reviewer fallback check).

## Crawler integration round (2026-10-30)

### What the machine actually had

`which katana hakrawler kr` on this host: all **missing**. No WSL (`wsl -l -v`
says the subsystem is not installed), no Docker, no Go toolchain. The snapshot
in `data/adapter_snapshots.json` pinned katana **0.85 at /usr/local/bin/katana
on linux-x86_64** — a different machine — which is why the binary looked
"installed" in the record while nothing was on PATH here.

Installed for this round: katana **1.8.0** (official
`katana_1.8.0_windows_amd64.zip`) at `tools/bin/katana.exe`, not committed.
`hakrawler` publishes **source only** (release 2.1 has zero assets), so it cannot
be installed without a Go toolchain; it stays a declared fallback.

### The real blocker was not detection

With katana on PATH, `adapters.probe` returns `status=ok` (all required flags
present) and the shell gate still answers:

```
rc=126  BUDGET BLOCKED: adapter has no enforceable shared per-request transport
```

`budget_blocked()` admits only local/passive tools and A-42 bounded profiles
(sqlmap/dalfox/commix/smuggler). `katana` had no profile, so **every** katana
command was refused on every platform, installed or not. The gate also reported
a missing binary with the same 126 (budget is checked before `which`), which is
exactly how the previous round concluded "the tools are installed and merely
unrecognised". The message now appends `(note: <tool> is not on PATH either)`.

A second, separate defect surfaced in the same probe: the snapshot recorded
katana **1.8.0 as "0.85"**. `-h` carries no version banner, so the first decimal
in the help text is a flag default (`-pcst … default 0.85`). Contracts may now
declare `version_probe=('-version',)`; katana does, and the same probe reports
**1.8.0** (measured before/after on this machine). A failed version probe keeps
the old help-derived value instead of blanking it.

### The transport that made admission possible

`app/collectors/gateway.py`: a loopback HTTP proxy that scope-checks every
CONNECT authority and absolute-URI request against the project's `.scope`,
claims a shared budget permit before the first byte, caps exchanges/bytes/time,
and writes one JSONL audit line per exchange. Admission is a bounded profile
(`-u -proxy -dr -cs -rl -silent`, loopback proxy required, headless forbidden)
**plus** the operator live-acceptance record — the same A-42 composition, with
the gateway as the transport half. Measured on the matrix lab:

```
gate before acceptance      : blocked
non-loopback proxy          : blocked
after record_live_acceptance: admitted
lab crawl: 243 exchanges, 7 out-of-scope refusals (katana tried http://burpsuite/),
           0 budget refusals, 0 errors
```

HTTPS is the honest limitation: inside a CONNECT tunnel the gateway sees bytes,
not messages, so TLS is accounted **per tunnel** and byte-capped, not
per request. That is why admission still needs the explicit acceptance record.

### Before/after on ginandjuice.shop

| run | crawler | guards | findings | suggestions | endpoints |
|---|---|---|---|---|---|
| label 2 (previous round) | Python only | no | 166 | 21 | 159 |
| label 5 | Python only | yes | 166 | **3** | 159 |
| label 6 | katana + Python merged | yes | 182 | **4** | **175** |
| label 3/4 (katana only, gateway bug) | katana only | yes | 95/96 | 8 | 89 |

- **The guards removed 18 of 21 suggestions on identical input** (label 2 ->
  label 5, same 166 findings): `broad-allow-header-methods` (3),
  `broad-trace-method-enabled` (3), `clickjacking-frame-protection-missing` (3),
  `crossdomain-wildcard-trust-observation` (3), `http-methods-xst` (3),
  `oauth-redirect-uri-check` (3). Each one's own steps were contradicted by the
  response (no TRACE in `Allow`, `X-Frame-Options` present, 4xx where the draft
  requires 200 or calls 4xx inconclusive).
- **katana alone is a coverage regression on this target**: 89 endpoints vs 159
  from the bounded Python crawl. Merging both views gives 175 (+16 over Python,
  +86 over katana). The crawler therefore merges instead of ranking them.
- label 3 (gateway with uncaught `database is locked`) is kept only as the
  defect record: tunnels died mid-flight and katana returned 88 endpoints.

Remaining suggestions after everything, and why they stay:

| draft | n | score | root cause |
|---|---|---|---|
| `response-file-download-json` | 2 | 0.463 | draft's own step accepts `text/*`, and `/blog`'s search form supplies `form-param:search`; confirming would need the reflected canary, which passive evidence cannot show. Draft-level gap. |
| `opencode2-info-backup-source` | 2 | 0.374 | draft requires a served `.bak` Java source; it fired on `robots.txt` because that file name is Tier B evidence. No `java-source` body format exists to claim. Draft-level gap. |

The wider coverage added 16 endpoint rows and **zero new suggestions**: the four rows above are the same two (draft, route) pairs the
Python-only run produced. Wider crawling found more surface, not new signal —
which is the honest result, not a disappointment.

### Captured routes and the `crawled_urls` counter

Row counts on this target mix two services: the same path exists on
`http://…:80` and `https://…:443`, so 175 endpoint rows are 175 distinct
(scheme, path) pairs, **100** distinct `path?query` values and **78** distinct
paths. Each row is a real endpoint on a real service; none is a duplicate row. The merged run, measured on the stored scan
(`results-real-6-distinct.json`):

| metric | baseline (label 2) | merged (label 6) |
|---|---|---|
| endpoint rows (scheme, path) | 159 | **175** |
| "unique paths" as recorded then | 85 (the field's definition was not written down, and the project dir is wiped per run, so it cannot be recomputed) | 100 `path?query` / 78 paths |
| capture rows | 26 | **175** |
| distinct captured paths | 26 | **78** |
| discovered paths never captured | 59 of 85, arithmetic on the two recorded numbers | **0 of 78** (1 capture error) |

- Captured routes: **26 compared -> 175 rows / 78 distinct paths**, and every
  path the merged crawl discovered now has a stored capture (0 uncaptured, 1 row
  errored). Query-string variants (`/blog/post?postId=N`) collapse to their path
  in the capture table, which is why 100 `path?query` endpoints give 78 captured
  paths.
- The baseline's "85 unique paths" cannot be recomputed: `run_real.py` wipes the
  project directory between labels, so only the last run's database survives.
  That is a harness limitation, not a matcher result; the row-level 159 -> 175 is
  the only same-definition comparison available.
- `crawled_urls` still reported **0** with 175 endpoints present, and this is a
  counter bug, not a crawl failure: the crawler writes
  `runs/<timestamp>/crawled_urls.txt`, while `run_real.py` read
  `work/crawled_urls.txt`. Fixed in the lab runner (newest `runs/*/` wins, with
  the old two paths kept as fallbacks). After the fix, `analyse()` on the same
  stored run reports `crawled_urls: 175` and a non-empty `sample_urls` —
  measured, not assumed. Nothing in `app/` reads this file.
- `hakrawler` was requested in both engines' merge (the crawler attempts
  `hakrawler` and `katana` concurrently and merges whatever answers), so the
  fallback path is wired, but it cannot run on this host: release 2.1 ships no
  binaries and there is no Go toolchain. It contributes 0 endpoints here; the
  merge falls through to katana plus the Python crawl. Not claimed as tested.

Environment notes that affect reproducibility: two captures failed with
`SQLITE_FULL` on a 99%-full disk, and label 3/4 also hit `database is locked`
in the scan DB. Both are host conditions, not matcher results; label 5/6 ran
with `TMP`/`TEMP` pointed at the project drive.

### Reproduce

```
PATH="$PWD/tools/bin:$PATH" python labs/real-world/run_real.py --label N --only ginandjuice.shop
python -m unittest tests.test_crawler_gateway tests.test_capture_contradiction
```

Binary evidence for the install claim (run this round, not copied from a
snapshot):

```
$ ls tools/bin
katana.exe                       # 50,167,296 bytes, katana 1.8.0 windows_amd64
$ which katana                   # with tools/bin on PATH
/d/Udjat/tools/bin/katana
$ katana -version
… projectdiscovery.io
[INF] Current version: v1.8.0
$ which hakrawler kr
which: no hakrawler in (…)
which: no kr in (…)
$ go version
go: command not found
```

Raw: `results-real-2.json` (baseline), `results-real-3.json`, `results-real-4.json`,
`results-real-5.json` (guards, no katana), `results-real-6.json` (merged).
The `crawled_urls` fix landed after label 6, so `results-real-6.json` still
records `0`; the stored run's capture table is what the 175 above comes from.

## The last two false positives, closed by their own steps (2026-10-26)

Both were reported as "draft-level gaps". Two narrow gates now read the drafts'
own confirmation text, in the same style as the earlier 18:

| gate | draft text it reads | rule | draft affected |
|---|---|---|---|
| reflection | "confirm only when the body reflects the canary" | if the finding has no query string and no parameter, nothing was reflected → not evidence | `response-file-download-json` |
| served artifact | a `.bak/.old/.orig/.save/.swp` file named as **served**, and the draft claims no body format | the finding must be that artifact; a discovery page is not it | `opencode2-info-backup-source` |

The artifact gate is explicitly disabled for drafts that declare `body_formats`
— `broad-wp-config-backup-served` claims `wp-config-backup`, and its RENAMED
matrix fixture deliberately loses the `.bak` suffix; a suffix rule would have
turned a true RENAMED detection into a miss. That case is a pinned test.

Measured on the **same stored 182 findings** (re-match, no scan):
**4 suggestions -> 0**, on 2 distinct routes. Fresh scan (`results-real-7.json`,
same profile, katana merged): **0 suggestions**, 182 findings, 175 endpoint rows,
0 capture errors. Matrix exact role after the gates: **135/153** unchanged,
decoy **187/187** clean, and exactly one per-route change across 187 classes:
the `opencode2-info-backup-source` suggestion on the robots-shaped fixture is
gone while its correct class keeps top-1 (`results-gates2.json`).

## katana's 16 extra endpoints: two thirds are parser artifacts

The merged crawl reported 175 endpoint rows where the Python-only crawl had 159.
Sixteen are katana-only; every one is a static resource path, none is app
surface, and the capture answers split them cleanly:

| outcome | n | examples |
|---|---|---|
| 404 (JS-parser artifacts) | **8** | `/resources/js/Node.js`, `/resources/js/ReactElement.js`, `/resources/js/MyComponent`, `/resources/js/g`, `/resources/js/binary/`, `/resources/images/g` |
| 200 static asset | 5 | `/resources/css/labsEcommerce.css`, `/resources/labsScanme.css`, `/resources/labheader/css/scanMeHeader.css`, 2 images |
| 302 | 1 | `/robots.txt` |
| capture error | 1 | `/resources/css/labsBlog.css` |

So the "+16" is +7 real static files and 8 junk URLs, with no new page or form —
which is exactly why no new suggestion appeared. Widening coverage is not the
same as widening the *evidenced* surface.

## hakrawler on this host (2026-10-26, second check)

```
$ which -a hakrawler katana        -> no hakrawler; katana only via tools/bin
$ where.exe hakrawler              -> Could not find files for the given pattern(s)
$ go version                       -> command not found
```
`PATH` was scanned entry by entry (no match), and there is no `%USERPROFILE%\go\bin`.
The reported Kali installation cannot be reached from here either: `192.168.1.12:8000`
times out at TCP connect from this machine. The crawler still *attempts*
hakrawler in the parallel engine set and merges whatever answers, so the day it
appears on `PATH` it contributes without a code change; on this host it
contributes 0 endpoints and is recorded as unavailable, not as tested.

## Second target: an environment built to be scanned (2026-10-26)

`public-firing-range.appspot.com` — Google's public scanner testbed, i.e. a
target we did not build and one that is *supposed* to be crawled. Fresh scan,
same profile, katana merged (`results-real-8.json`):

```
findings      673      endpoints (rows) 548     distinct paths 297
suggestions     5      status partial          capture errors 172
katana-only     6      python-only 542         both 0
```

- **The zero-new-findings result is not ginandjuice-specific, but the katana
  effect is target-shaped.** On this much larger site katana contributed 6
  endpoints (2 `.txt`, 2 `.xml`, 2 extensionless) and overlapped the Python
  crawl on **zero** rows, while on ginandjuice it contributed 16 (mostly
  static) and overlapped on 71. The merge remains safe; the engine's marginal
  value shrinks as the Python crawl gets deeper.
- **Five suggestions, no confirmed vulnerability**: a live homepage with
  `Cache-Control` (`cache-poisoning-probe`, 0.546), a Shockwave-Flash
  remote-include URL whose path tokens read as `object`/`application`
  (`authorization-matrix`, 0.363), a `Server: Google Frontend` banner
  (`opencode4-server-banner-disclosure`, 0.373 — the vendor edge, not the app),
  and `robots.txt` (`robots-sensitive-path-disclosure-scan`, 0.440, arguably
  true but low value). Two of the five are clear false positives on
  inspection; the rest are weak-one-token suggestions.
- **Capture coverage is the limitation, not the matcher**: 172 of 548 captures
  are status `error` with an **empty error string**, so the harness cannot say
  why. That is a product-side reporting gap (recorded, not fixed here): a
  failed capture should carry its exception text.
- Nothing here claims recall on this target: Firing Range's vulnerabilities are
  active (XSS, CSRF), and this run only exercises the passive evidence layer.

## The Kali API run is the authoritative one (2026-10-26)

Everything below was executed on the Kali box through the dashboard HTTP API
(`http://192.168.8.49:8000`, Basic `operator:<token>`), not by running
`app.cli` on Windows.

```
GET  /                         401 -> 302 with the token (realm "Udjat")
GET  /projects                 500 before the fix, 200 after (see below)
POST /system/restart --force   accepted; PID 148404 -> 150719 (started 10:09 UTC)
POST /projects/real-ginandjuice-kali/scan   -> scan 1
GET  /api/.../scans/1/status   running ... partial
GET  /api/.../scans/1/findings 182 findings
GET  /projects/.../report.md   6 suggested
```

```
findings        182   (endpoint 176, discovered_param 4, live_host 1, tech 1)
endpoint rows   176   distinct path?query 100
suggestions       6
status          partial
```

Two product defects blocked the restart and the project list, both fixed here
and verified on the box:

| symptom | cause | fix | verification |
|---|---|---|---|
| `GET /projects` 500 | one project predates the `service_id` column; `list_matches` raises `sqlite3.OperationalError`, which `project_summaries` did not catch | catch `sqlite3.Error` and skip that project | page 500 -> **200** (18 KB) |
| `POST /system/restart` refused: "scan/fuzz job is running" | six scans left `running` by a previous interpreter (no thread, no events, findings frozen for 20 s), and `restart.active_jobs()` reads rows, not threads | `reconcile_interrupted_scans()` at startup marks leftover `running` rows `failed` | after restart `/system` reports **"Running right now: none"** |

### The local "0 suggestions" was a harness artifact

The same scan, run locally (`results-real-7.json`), reported **0 suggestions**
while the Kali API reported **6**. Both are the same code and the same 182
findings; the difference was in the *lab's* measurement:

- `app.scan` records suggestions through `match_and_record`, which feeds the
  project's tech map, playbook stats and exploit-ordering boosts into the
  matcher;
- `labs/real-world/run_real.py` re-ran a bare `pe.match_all(playbooks,
  findings)` and reported *that* count, which cannot see any of the project
  context.

Measured directly: the local scan's own `matches` table holds the **same 6**
rows (sqlmap-injection-probe ×2, dalfox-xss-probe ×2, file-upload-probe,
transport-hygiene-check), byte-identical to the Kali queue. The harness is
fixed to read the stored queue (`suggestions`, with `in_memory_suggestions`
kept as a diagnostic); `results-real-7b.json` now reports **6 / in_memory 0**.

Endpoint comparison: 176 rows on Kali vs 175 locally, but the **same 100
distinct `host path?query`** endpoints — the extra row is a second service
(http vs https) for one path, not new surface.

The two closed false positives (`response-file-download-json`,
`opencode2-info-backup-source`) appear in **neither** run: the gates hold on
the real box.

Rule going forward: a number is only a product number when the running server
produced it. The lab harness is for before/after on identical evidence, and
must read the product's queue, not a parallel matcher call.

### Corrections to this file (2026-10-26, second pass)

- The Firing Range section above reports **5 suggestions**. That number came
  from the same bare-`match_all` artifact: the scan's stored queue holds
  **125** rows (120 of them from the form/param bridge, which the bare call
  never runs). `results-real-8.json` is stale on that field.
- "172 of 548 captures are status `error` with an empty error string" is
  wrong: they are `status='pending'`. `CaptureRun.close()` waits
  `MAX_CLOSE_WAIT = 120 s` and leaves the remainder of the queue unreserved —
  a cut queue, not an error path.
- The corrected second-target measurement (560 endpoint rows, 309 paths, 125
  suggestions, 97 pending) and the audit of the five remaining probe
  suggestions are in `results-kali2-audit.md`.
- `file-upload-probe`'s first real-target false positive
  (`/image/scanme/blog/posts/1.jpg`) is now guarded by
  `checks.upload_surface_path`; ginandjuice's queue went 6 -> 5 on a fresh
  API scan with the same 100 distinct paths.
