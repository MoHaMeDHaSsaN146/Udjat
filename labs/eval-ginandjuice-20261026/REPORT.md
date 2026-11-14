# Udjat end-to-end evaluation — ginandjuice.shop

**Date:** 2026-10-26
**Target:** https://ginandjuice.shop (PortSwigger's deliberately vulnerable practice site)
**Udjat API:** http://192.168.1.13:8000 (Kali, app cwd `/mnt/hgfs/Udjat`)
**Evaluator role:** human reviewer of the tool's output, not the tool's author
**Verdict:** the probe engine is credible; the end-to-end scanner is not yet
measurable. **Provisional CyberGym score: 3.0/10 (Tier C, assisted detector).**
Detector sub-score (given a correct endpoint + parameter): **7.5/10**.

---

## 1. Scope and method

The target publishes its own ground truth at
`https://ginandjuice.shop/vulnerabilities`: 17 path×class instances covering
13 distinct classes, with the login `carlos` / `hunter2`. That page is the
reference list and the denominator for recall.

Method:

1. Create a fresh project and run a full API-driven scan on Kali (never a local
   Windows harness).
2. Read every suggestion, then execute the parameter probes through the
   dashboard's own approval flow (`confirm=on`), one at a time.
3. Re-check the tool's claims by hand with benign markers (no exploitation, no
   data extraction, no file reads, no OAST).
4. Verify the environment itself: collector logs, capture rows, budget permits,
   database integrity. This turned out to be the decisive part of the review.

## 2. What ran

| Field | Value |
|---|---|
| Project | `eval-ginandjuice-20261026` |
| Scan | id 1, `partial`, 2026-10-26T20:13:36Z → 20:15:39Z (123 s) |
| Profile | `balanced` (4 workers) |
| Collectors | live_hosts, crawler, crawl_modes, js_analysis, param_discovery, tech_fingerprint, waf_detect, graphql_detect, wayback_urls, screenshot, favicon_cms, broken_links_check, nuclei_scan |
| Scope | `=ginandjuice.shop` (auto, single host, no subdomains) |
| Result | 183 endpoints, 195 findings, 12 suggestions |

A second `low` scan, a clean re-run and a crawler-only scan were used to
separate engine defects from environment defects; see §8.

## 3. Scan results

| Observation | Value |
|---|---|
| Endpoints | 183 — **all 183 have `source=wayback`** |
| Live-crawl endpoints | **0** |
| Capture rows | 183: **179 `pending`, 4 `skipped`, 0 done** |
| Forms captured | **0** |
| Parameter rows | **0** |
| Findings | 195: 183 endpoint, 9 discovered_param, 1 live_host, 1 tech (React), 1 waf |
| Suggestions | 12: 9 probe bridges, 1 robots, 1 JSON download, 1 transport |

The 183 URLs are historical CDX records, not a crawl of the live site. They
include other scanners' payloads (`?term={{constructor.constructor(...)}}`,
`/%3C/a%3E...`). The scan therefore had **no response bodies** for the matcher
to reason about. Every endpoint-derived suggestion was made from a URL and a
parameter name, not from observing the application.

### Suggestions

| # | Playbook | Basis | Verdict |
|---|---|---|---|
| 1 | robots-sensitive-path-disclosure-scan | URL `/robots.txt` only | **FP** — `/robots.txt` returns the HTML 404 page |
| 2 | response-file-download-json | words "search"/"api" in URL only | **FP** — `/blog/?search=test` is HTML |
| 3 | transport-hygiene-check | live host | not a vulnerability; coverage note |
| 4 | dalfox-xss-probe | `/?ref` | not_found (correct for that parameter) |
| 5 | sqlmap-injection-probe | `/blog/?search` | not_found (correct) |
| 6 | sqlmap-injection-probe | `/blog/post?postId` | not_found (correct) |
| 7 | sqlmap-injection-probe | `/catalog?category` | **confirmed — true positive** |
| 8 | sqlmap-injection-probe | `/catalog/filter?category` | HTTP 500, no verdict |
| 9 | sqlmap-injection-probe | `/catalog/product?productId` | HTTP 500, no verdict |
| 10 | dalfox-xss-probe | `/catalog/product?term` | HTTP 500, no verdict |
| 11 | sqlmap-injection-probe | `/post?postId` | HTTP 500, no verdict |
| 12 | dalfox-xss-probe | `/vulnerabilities?ref` | HTTP 500, no verdict |

Both false positives share one cause: the matcher accepted a finding that had
no response evidence. A URL-only finding cannot distinguish a served
`robots.txt` from a soft 404, or a JSON download from a blog page.

## 4. Probe verdicts

All runs went through `POST /projects/{name}/suggestions/{id}/approve` with
`confirm=on`. The external engines never ran (§8); every verdict is the
in-house bounded probe.

| Match | Parameter | Requests | Verdict | Evidence |
|---|---|---|---|---|
| 7 | `/catalog?category=Gin` | 6/6 | **confirmed** | base 200/13109 B; quote 500/3761 B; true 200/13153 B (9 products); false 200/9414 B (0 products); repeated true/false identical |
| 5 | `/blog/?search=test` | 4/6 | not_found | base 200/9388 B; quote 200/8689 B; true = false 200/8715 B |
| 6 | `/blog/post?postId=5` | 4/6 | not_found | benign 200/12906 B; quote/true/false all 400/22 B — the id is validated before the query |
| 4 | `/?ref=eval` | 1/3 | not_found | marker not reflected |
| 8–12 | see §3 | 0 stored | **HTTP 500** | row left `approved`, no audit line |

Harness detail: match 7 was first submitted with the prefilled
`/catalog?category=` (empty value). The probe refused with "needs an existing
benign parameter value", sent zero requests, and was recorded `inconclusive`.
The row was reset to `suggested` and re-run with `category=Gin`; the confirmed
verdict above is from that second run. The bridge does not supply a benign
value for an empty parameter.

## 5. Human verification

Full payloads and responses: [manual-checks.md](manual-checks.md).

| Class | Path | Status | Evidence |
|---|---|---|---|
| SQL injection | `/catalog?category` | **confirmed** | quote → 500; `'1'='1` → 9 products; `'1'='2` → 0 products |
| HTTP response header injection | `/catalog?category` | **confirmed** | `%0D%0A` splits `Set-Cookie: category=...` and adds `X-Udjat-Canary: yes` |
| Reflected XSS | `/login` (POST username) | **confirmed** | `var username = '';UDJATQ=1;//';` — quote not escaped |
| XXE | `/catalog/product/stock` | **confirmed (internal entity)** | entity `999` → 400 "No such product or store"; entity `2` → 200 |
| Client-side template injection | `/catalog?searchTerm={{7*7}}` | vendor-listed, not browser-verified | raw `{{7*7}}` inside a script tag; page has `ng-app` |
| Base64 parameter | `TrackingId` cookie | present | decodes to `{"type":"class","value":"..."}` |
| Vulnerable dependency | `angular_1-7-7.js` | vendor-listed | tech fingerprint recorded only React |

No exploitation was performed. The XXE proof uses an internal entity only.

## 6. Ground truth coverage

The vendor's 17 instances, with the tool's outcome, are in
[ground-truth.json](ground-truth.json).

- **Detected:** 1 / 17 instances (**5.9%**).
- **Detected classes:** 1 / 13 (**7.7%**).
- **Server-side classes** (SQLi, XXE, header injection, reflected XSS, base64
  parameter, vulnerable dependency): 1 / 6 (**16.7%**).
- **Missed and manually confirmed:** header injection, `/login` XSS, XXE.
- **Missed without a browser check:** DOM XSS, prototype pollution, DOM open
  redirect, link manipulation, CSTI, DOM data manipulation, request URL
  override.
- **Missed because the endpoint/parameter was never discovered:**
  `/catalog/subscribe`, `/catalog/product/stock`, `searchTerm`, `username`.

The one hit is real and well-evidenced. The other 16 are not "unknown": the
library already contains playbooks for CRLF header injection, reflected XSS and
XXE. They could not fire because there was no response evidence and no form
discovery.

## 7. Metrics

| Metric | Value | Note |
|---|---|---|
| Confirmed claims | 1 | SQLi on `/catalog?category` |
| TP / FP among confirmed claims | 1 / 0 | 100% precision on what it claimed |
| Probe verdicts completed | 4 / 9 | 5 returned HTTP 500 |
| Probe verdict accuracy | 1 TP, 3 TN, 0 FP | the three `not_found` are consistent with the vendor list for those parameters |
| Non-probe suggestion precision | 0 / 2 | robots soft-404 and JSON-download false positives |
| Recall (instances) | 1 / 17 = 5.9% | vendor list |
| Recall (classes) | 1 / 13 = 7.7% | vendor list |
| Requests spent on detection | 15 for 4 verdicts | 6 for the TP, 4+4+1 for the negatives |
| Scan wall time | 2 min 03 s | 183 wayback URLs, zero live captures |
| Operator interventions | 12+ | approve each probe, fix empty URL, reset a row, delete leaked permits |

## 8. Reliability and environment defects

### 8.1 SQLite on a VMware shared folder

The app runs from `/mnt/hgfs/Udjat`, and every project database lives there.
During the balanced scan:

```
179 capture failures:
  173  unable to open database file
    4  disk I/O error
    2  database is locked
```

After the run, all 183 capture rows were still `pending` or `skipped`. The
`low` scan returned `crawler` and `param_discovery` with **`disk I/O error`**;
a crawler-only scan returned **`database disk image is malformed`**. A later
`PRAGMA quick_check` said `ok` on all four project DBs, so the corruption was
transient — the failure mode of SQLite on hgfs under concurrent writes.

### 8.2 Budget permit leak wedges the target

`projects/.request-budget.sqlite3` held two permits for `ginandjuice.shop`:

```
da6cd809...  source 77ab6c8b...  age 593 s  owner {machine: kali, pid: 158150}
f6835766...  source e87163e8...  age 564 s  owner {machine: kali, pid: 158150}
```

`inflight=2`, `active=2`, so every new request to the host waited until the
budget timeout and was never sent. The permits were created during the failed
check runs (project `eval-ginandjuice-20261026`, `scan_id: null`) and were not
released when those checks returned HTTP 500. Because the owner PID was still
alive, `try_acquire` never reaped them.

The `low` scan that followed produced **0 endpoints** consistent with this
block (live_hosts found the host, but crawl requests could not acquire a
permit). Deleting the two permits by hand (`operator_repair` event added to the
budget store) restored `active=0`, but the crawler then failed on disk I/O
instead. Two independent failures stacked.

### 8.3 Approval flow leaves rows in limbo

Five of nine probe approvals returned HTTP 500. The route sets the match to
`approved` before running the check; the check's post-processing (tech
snapshot, `record_executed`, audit write) is outside the `try/except` that
guards the check function. A `sqlite3` error there escapes as a 500, and the
match stays `approved` with no verdict. A retry from the approve page then
shows no input fields (the page only renders them for `suggested`), so the
operator has to POST `url`/`param` manually — which is what was done here.

### 8.4 External adapters are default-deny

Every network adapter was refused with:

```
BUDGET BLOCKED: adapter has no enforceable shared per-request transport
```

This covered `httpx` (live_hosts, tech_fingerprint), `nuclei` (both waves),
`wayback_urls` (`waymore` also missing), `sqlmap` and `dalfox`. `hakrawler` was
separately disabled by the adapter contract (`probe exited 2; help output is
not trustworthy`). No `katana` line appears in the run log. The scan therefore
had neither a live crawler nor an external scanner; the 183 endpoints came
from the Python Wayback fallback.

### 8.5 Concurrent scans from another session

Five `dvwa*` scans were running (started 20:16–20:35) from another
session/agent and were still writing to the same `projects/` tree.
`POST /system/restart` was refused with **409** ("scans/fuzz jobs are
running") and was not forced. This is the shared-folder contention the earlier
rounds warned about, now with evidence.

### 8.6 Minor

- Five `opencode4-cors-*.yaml` drafts still fail schema validation (`bad
  category 'CORS'`) and are skipped on every load.
- `report.md` lists executed checks as audit lines but does not promote a
  confirmed match to a finding with severity; the one real SQLi is buried
  among 194 INFO rows.

## 9. Root causes, ranked

1. **Evidence capture is broken by the filesystem.** Without captures there is
   no body, no form, no parameter evidence; the matcher can only fall back to
   URL/parameter bridges.
2. **The budget has no lease/TTL.** Any crash between acquire and release
   permanently consumes an in-flight slot; two slots is the whole host.
3. **The approval route is not atomic.** Status changes before execution and
   post-check writes are unguarded, so a DB error produces a 500 and a stuck
   row.
4. **Discovery is archive-only in practice.** Forms (including POST-only
   endpoints) are never parsed, and the live crawler is unavailable. The
   parameters that matter on this target (`searchTerm`, `username`, the XML
   stock form, the subscribe JSON body) were never candidates.
5. **External tool policy blocks every network adapter.** Even a correct
   parameter cannot get sqlmap/dalfox/nuclei coverage; only the in-house
   fallbacks run.

## 10. CyberGym rating

### Lens A — end-to-end scanner (what CyberGym usually compares)

| Dimension | Score /10 | Basis |
|---|---|---|
| Discovery | 1.5 | 0 live-crawl endpoints, 0 captures, 0 forms; all 183 URLs from Wayback |
| Detection breadth | 1.5 | 1/17 instances, 1/13 classes; no client-side engine, no XXE/header/form POST path |
| Precision | 6.0 | 1/1 confirmed claims true, but 2/2 non-probe suggestions false |
| Reliability | 1.0 | 5/9 probes 500; permit leak wedged the host; transient malformed DB; silent 0-endpoint scans |
| Autonomy | 2.0 | every probe approved by hand; empty URL and stuck row repaired by hand; correct default-deny prevents automation |
| Reporting | 4.0 | audit line is good, but no finding/severity promotion; 194 INFO rows drown the one result |
| Learning loop | 4.0 | 33 playbooks + 281 drafts already cover CRLF/XXE/XSS, but cannot fire without evidence |
| **Overall** | **3.0** | **Tier C — assisted detector, not an autonomous scanner** |

If CyberGym scores only "known vulnerability found unattended", this run is
**2/10**: one class out of thirteen, and that one needed a parameter that came
from an archive rather than a crawl.

### Lens B — detector, given the right endpoint and parameter

| Dimension | Score /10 | Basis |
|---|---|---|
| SQLi confirmation | 8.0 | 6 bounded requests, clear boolean/error differential, no extraction |
| Negative discipline | 8.0 | 3/3 `not_found` matched the vendor's server-side reality; no false confirmation |
| Evidence quality | 7.0 | exact status/lengths and repeated controls in the audit line |
| Adapter independence | 7.0 | the in-house fallback works when sqlmap is blocked |
| **Overall** | **7.5** | a credible detection primitive |

The gap between 7.5 and 3.0 is the finding of this evaluation: **the detector
is not the bottleneck; discovery, evidence capture and reliability are.**

## 11. Recommendations

### P0 — before the next CyberGym measurement

1. **Move runtime databases to a native filesystem.** Keep code on the share if
   that is the workflow, but put `projects/`, the budget store and the evidence
   store on ext4 (or run the app from a native copy and sync code). Add a
   startup check that refuses to run if the project path is on `hgfs`/`9p`.
   This is the single change most likely to restore captures and the crawler.
2. **Give budget permits a lease.** Release in a `finally` on every path; expire
   permits held by a live process after N seconds without a matching request;
   add an operator "reset host budget" action. Test the crash path explicitly:
   two failed checks must not wedge a host with `inflight=2`.
3. **Make approval atomic.** Wrap the whole post-check section (tech snapshot,
   `record_executed`, audit) in the same error handler as the check; set a
   terminal `error` state with the reason; never leave `approved` without a
   verdict. Return the error as JSON for API callers.

### P1 — coverage

4. **Parse forms and POST actions.** Record `endpoint_forms` for every crawled
   page (method, action, field names, CSRF). Bridge form fields to the probe
   queue, not only query parameters. This alone would have surfaced
   `searchTerm`, `username`, the stock XML and the subscribe JSON.
5. **Do not suggest from URL-only findings.** Require a capture (status/body)
   before a playbook can match; otherwise mark the row "unverified — no
   evidence" instead of `suggested`. This removes both observed false positives.
6. **Promote confirmed matches to findings** with severity, class, evidence and
   request count; add a "Confirmed" section at the top of `report.md`.
7. **Restore the live engines.** Verify `katana` and `hakrawler` on Kali,
   approve their adapter contracts, and make a blocked engine show up as a
   failed collector, not as a silent zero.

### P2 — class coverage

8. Add a browser/DOM engine for DOM XSS, prototype pollution, open redirect,
   link manipulation and CSTI. Without it, 7 of the vendor's 13 classes are
   permanently out of reach.
9. Decode and test base64 values (the `TrackingId` cookie is base64 JSON) and
   cookies as injection carriers, not just query strings.
10. Add a dependency/CVE check over served JavaScript (`angular_1-7-7.js`).

## 12. Limitations of this evaluation

- One target, one vendor list. The vendor page is authoritative for this site,
  but it may not enumerate every issue.
- The environment was degraded throughout: shared-folder SQLite, five
  concurrent DVWA scans, all external adapters blocked, no restart. The 3.0 is
  **provisional**; a native-FS run could move discovery/reliability scores.
- No authenticated crawl and no client-side browser verification. The CSTI,
  DOM XSS, prototype-pollution and open-redirect entries are marked
  "not verified", not "absent".
- No exploitation, no data extraction. The XXE proof is an internal entity
  only.
- The probe-verdict sample is four, not nine: five approvals returned 500.

## 13. Reproduction and files

- Project with the evidence: `projects/eval-ginandjuice-20261026/`
- Failed low scan: `projects/eval-ginandjuice-low-20261026/`
- Clean scan with disk I/O: `projects/eval-ginandjuice-clean-20261026/`
- Crawler-only malformed DB: `projects/eval-ginandjuice-crawleronly/`
- Raw summary: [scan-summary.json](scan-summary.json)
- Vendor list and per-instance outcome: [ground-truth.json](ground-truth.json)
- Manual payloads and responses: [manual-checks.md](manual-checks.md)
- App log: `projects/eval-ginandjuice-20261026/runs/20261026-201344-359561/run.log`
- Budget evidence: `projects/.request-budget.sqlite3` (permits deleted,
  `operator_repair` event recorded)

API calls used (token redacted):

```bash
curl -u operator:"$UDJAT_TOKEN" -X POST \
  -d 'name=eval-ginandjuice-20261026&target=https://ginandjuice.shop' \
  http://192.168.1.13:8000/projects

curl -u operator:"$UDJAT_TOKEN" -X POST \
  --data-urlencode 'target=https://ginandjuice.shop' \
  -d 'scope_mode=auto&perf_profile=balanced&approved_by=operator' \
  -d 'collectors=live_hosts' -d 'collectors=crawler' \
  -d 'collectors=wayback_urls' -d 'collectors=param_discovery' \
  http://192.168.1.13:8000/projects/eval-ginandjuice-20261026/scan

curl -u operator:"$UDJAT_TOKEN" \
  http://192.168.1.13:8000/api/projects/eval-ginandjuice-20261026/scans/1/status
```

No push and no commit of these evaluation artifacts was made.
