# Research sources — completion record (2026-11-23)

This is the answer to “why were the listed sources not all finished?”  All
**24** operator-listed sources were opened or attempted on 2026-11-23; four
index sources were added on 2026-12-02 (see the follow-up section), so the
catalogue now holds **28**. The
machine-readable form is `app/data/research_sources.yaml`; the loader and
summary are `app/research_sources.py`:

```bash
PYTHONPATH=. python -m app.research_sources
PYTHONPATH=. python -m app.research_sources --json
```

The catalog is **not** a scraper and makes no network request. It records what
was read, the access result, and whether each extracted pattern became code,
a manual dossier, or reference-only material.

## Result

| Sources | Readable | Partial | Moved | Binary | Unavailable |
|---:|---:|---:|---:|---:|---:|
| 28 | 24 | 3 | 0 | 0 | 1 |

**110 patterns** are recorded: **44 implemented**, **20 dossier**, **46
reference-only** (recounted with `python -m app.research_sources` on 2026-12-02;
the dossier count fell by two when Assetnote's `cve-detection-engineering`
(mapped to a playbook for a different technique) and Qianxin's
`vulnerability-intelligence-and-poc` (mapped to `app/nvd_feed.py`, which is
code) were reclassified to `reference_only`;
the 81/27/16/38 line above was the 2026-11-24 snapshot, stale after the
later pattern imports). An “implemented” mapping must point at a real file (the test
enforces it); it is a representation, not a claim that every source sentence
was converted into a probe.  **25 references** are recorded (15 read in full,
10 house-index level): every dossier carries at least one, and the test fails
if that stops being true.

| # | Source | Access | Main pattern(s) mapped | Status |
|---:|---|---|---|---|
| 1 | [PortSwigger Research](https://portswigger.net/research) | readable | request smuggling/desync, CSPT, cache deception, SAML wrapping, CSWSH, URL bypass | implemented + dossier |
| 2 | [Google Project Zero](https://projectzero.google) | readable | memory corruption, race tracing, browser/parser escapes, fuzzing | reference-only + race dossier |
| 3 | [Assetnote](https://www.assetnote.io/resources) | readable | path-normalization bypass, API schema, debug surface, CVE detection | implemented + reference |
| 4 | [ProjectDiscovery](https://projectdiscovery.io/blog) | partial | Nuclei templates, attack-surface recon, interactsh OOB | implemented + dossier |
| 5 | [Trail of Bits](https://blog.trailofbits.com) | readable | code audit, cryptography, supply chain, state divergence | reference-only + dossier |
| 6 | [HackerOne Hacktivity](https://hackerone.com/hacktivity) | readable | object-existence IDOR, BOLA, secondary-object reference, GraphQL object reference, destructive delete IDOR | implemented + dossier |
| 7 | [Bugcrowd Blog](https://www.bugcrowd.com/blog/) | readable | request smuggling, RCE pathways, API security, MFA conditional-access trust | dossier |
| 8 | [Pentester Land](https://pentester.land/writeups) | readable | writeup index, IDOR/access-control, XSS/SSRF | reference-only |
| 9 | [Intigriti Blog](https://www.intigriti.com/blog) | readable | web/API hacking, AI/LLM security, recon | reference-only + dossier |
| 10 | [HackTricks](https://book.hacktricks.wiki/) | readable | web methodology, JWT, cloud/container, Swagger/OpenAPI | reference-only + implemented |
| 11 | [OWASP](https://owasp.org/) | readable | WSTG, ASVS, API Top 10, Juice Shop | implemented + reference |
| 12 | [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | readable | CSPT, prototype pollution, cache deception, IDOR/mass assignment, prompt injection | implemented + dossier |
| 13 | [Exploit Database](https://www.exploit-db.com/) | readable | CVE/PoC mapping, jQuery extend gadget, searchsploit sync | implemented |
| 14 | [NVD](https://nvd.nist.gov/) | readable | CVE/CVSS/CPE feed, incremental lastMod, KEV cross-reference | implemented |
| 15 | [Seebug](https://www.seebug.org/) | unavailable | Chinese vulnerability/PoC index, Citrix/ModelContext items | reference-only + dossier |
| 16 | [360 Netlab](https://blog.netlab.360.com/) | readable | botnets/DNS, AI-agent supply chain, phishing | reference-only |
| 17 | [Tencent Xuanwu Lab](https://xlab.tencent.com/) | readable | agentic-coding supply chain, AI browser/crawler, OS/browser bugs, XXE-to-NTLM relay, Domain Borrowing, IIS WebDAV RCE | reference-only + dossier |
| 18 | [Knownsec](https://www.knownsec.com/) | partial | threat intelligence/offensive research, Seebug/ZoomEye | reference-only |
| 19 | [Qianxin XLab / QTI](https://ti.qianxin.com/) | partial | APT tracking, CVE/PoC intelligence, AI threats | reference-only |
| 20 | [Kaspersky Securelist](https://securelist.com/) | readable | APT, malware/exploit analysis, web/phishing | reference-only |
| 21 | [Positive Technologies](https://global.ptsecurity.com/en/research/analytics/) | readable | web attack statistics, access-control patterns, IR/compromise | reference-only + dossier |
| 22 | [BI.ZONE](https://bi.zone/) | readable | threat intelligence/DFIR, email/phishing config, red team | reference-only |
| 23 | [F.A.C.C.T. / F6](https://www.facct.ru/) | moved | cybercrime/fraud, forensics/IR, APT/malware | reference-only |
| 24 | [PT SWARM](https://swarm.ptsecurity.com/) | readable | product RCE chains, SQLi edge cases, clickjacking/business logic, NUL-byte SQLi, ASP.NET cookieless disclosure, XXE in PHP | dossier + implemented |
| 25 | [Orange Tsai](https://blog.orange.tw/) | readable | parser/proxy/web-server edge cases (101 sitemap URLs) | reference-only |
| 26 | [watchTowr Labs](https://labs.watchtowr.com/) | readable | appliance/edge-device auth bypass (104 posts) | reference-only |
| 27 | [STAR Labs](https://starlabs.sg/blog/) | readable | web/browser exploit research (411 URLs) | reference-only |
| 28 | [GitHub Security Lab](https://github.blog/security/) | readable | supply-chain/CodeQL research (341 security-tagged posts) | reference-only |

## Why not every pattern is an automatic detector

The project’s fixed classification decides the form, not enthusiasm:

- **State-changing or account-affecting** operations (secondary-object
  reference, most business-logic chains, credential abuse) are dossier-only;
  the agent never sends them. `app/capabilities/secondary_object_reference.py`
  renders a ready-to-run request and proves it sent nothing.
- **Memory corruption, browser/OS sandbox escapes, malware/APT and threat
  intelligence** are not web requests a scanner can honestly send. They stay
  reference-only or become prioritization context.
- **Third-party indexes** (Pentester Land, Hacktivity, Bugcrowd, Intigriti)
  are report collections; their value is pattern vocabulary, not a live feed.
  The catalog links them and the extracted pattern names, without copying
  writeups.
- **A version hit is not exploitability.** jQuery <3.4.0 is recorded in the
  local CVE range table, but the gadget still needs a page-specific property
  read into a DOM sink. The new local Chromium lab proves the two halves
  separately; the scanner reports the version/sink inventory, not “XSS”.

## What was added this round

| Item | Evidence |
|---|---|
| `object_existence_oracle_probe` | agent-2’s read-only known-vs-two-random comparison; 7 tests; H1 #1848176. Agent-1’s earlier two-read duplicate was retired to avoid a double probe. |
| `secondary_object_reference` | dossier-only, zero requests; 2 regression tests; H1 #2442008 |
| jQuery static inventory | `jquery-extend` + `jquery-html` sink vocabulary; 3 assertions |
| jQuery gadget lab | `labs/jquery-extend/` + Playwright/Chromium on Kali; 2 tests pass. The runtime playbook is agent-2’s `jquery-extend-pp`; agent-1’s overlapping static playbook was removed. |
| CVE range table | CVE-2020-7656 added beside CVE-2019-11358 |
| Source catalog | `app/data/research_sources.yaml`, loader, 5 tests, this document |

## Access notes (not assumptions)

- **Seebug** is recorded `unavailable`: the origin answered HTTP 521 (837
  bytes, Cloudflare error page) from the Windows host on 2026-12-02, exactly as
  it had from Kali on 2026-11-23. No article was read; the three pattern names
  predate the outage.
- **Knownsec** returns HTTP 200 but only a 2.5 KB JavaScript shell (title, IE
  redirect, analytics), so it is `partial`: nothing was extracted from it.
- **F.A.C.C.T.** resolves to F6; recorded as `moved`, with the F6 landing as
  the current source. Agent-2 saw a corporate landing with no research list.
- **Pentester Land**’s old `list-of-bug-bounty-writeups` URL returns 404; the
  current index is `/writeups` and `/writeups.json`.
- **ProjectDiscovery**’s blog shell loaded but article bodies did not; recorded
  as `partial`, with Nuclei represented by the collector.
- **Qianxin** and **PT SWARM** are also `partial`: the agent fetch saw an index,
  while agent-2 on Kali saw a 1.6 KB JS shell and HTTP 000 respectively. The
  pattern names are kept, but neither is claimed as a successful extraction.

## Reconciliation with agent-2’s source sweep

Agent-2 independently produced `docs/SOURCE-COVERAGE-2026-11-23.md`; it is the
more detailed per-URL account and records Seebug/PT SWARM as blocked from Kali,
and Knownsec/Qianxin as JavaScript shells. This catalog does not overwrite that
record: it keeps the machine-readable mapping and marks the access result
`partial`/`binary` where the two observations disagree. Both statements are
true of different network paths; neither is a substitute for a successful Kali
read.

No source was used to scan a real third-party site. The only live HTTP checks
this round are the NVD API calls permitted by its terms and the local loopback
Chromium lab.

## 2026-12-01 follow-up

The residual reading round added four dossier rows without authoring a check:

| Source | Pattern | Dossier |
|---|---|---|
| Tencent Xuanwu | `xxe-to-ntlm-relay` (Ghidra XXE → Net-NTLM capture) | `docs/CHECK_DOSSIER_xxe-ntlm-relay-2026-12-01.md` |
| HackerOne | `graphql-operation-object-reference` (#2207248) | `docs/CHECK_DOSSIER_object-reference-2026-12-01.md` |
| HackerOne | `destructive-object-delete-idor` (#3401612) | `docs/CHECK_DOSSIER_object-reference-2026-12-01.md` |
| Bugcrowd | `mfa-conditional-access-trust` (CAP whitelist bypass) | `docs/CHECK_DOSSIER_otp-2fa.md` |

Both HackerOne read cases (#2528293 path IDOR, #3219944 parameter BOLA) are
already covered by `bola_object_read` and `bola_query_read`; no new tree was
needed.

The 2026-12-02 round finished the remaining readable sources from the Windows
host: Xuanwu中文 (4 pages, 35 posts), PT SWARM (7 pages, 62 posts, 7 read),
Intigriti's feed, F.A.C.C.T. (now reachable; still not from Kali) and the PT
analytics index.  Three new dossiers were added for genuinely new mechanisms:
NUL-byte SQL truncation, ASP.NET cookieless source disclosure, and the PHP
`php://filter` XXE variant (appended to the existing XXE dossier).  Domain
Borrowing, IIS CVE-2017-7269, the Dell Wyse chain, clickjacking-to-RCE,
CORS/ETP exploitability and nested-parser XSS are reference-only: none is a
target-side oracle a scanner may send.
 HackerOne hacktivity has no public JSON index and remains a sampled
source; the Bugcrowd blog's technical categories were paginated to the end and
are marketing/CVE-news apart from the MFA writeup.

## 2026-12-02 provenance schema (decision #13)

Every dossier now carries `references:` in `app/data/research_sources.yaml`:

```yaml
references:
  - source: pt-swarm            # must be a source id in this file
    url: https://swarm.ptsecurity.com/source-code-disclosure-in-asp-net-apps/
    confidence: read            # read | excerpt | index
    date_added: "2026-12-02"
    note: "Cookieless session segment splitting /bin; read in full."
```

The loader (`app/research_sources.py`) validates the reference: `source` must
exist, `url` must be https and on that source's own host (or an alias), and
`confidence`/`date_added` are a fixed vocabulary/format.  A reference to a
foreign host is rejected, so a copy-paste cannot attach the wrong provenance.
`coverage()` reports the counts and lists any dossier without a reference; the
test asserts that list is empty, which is what makes the rule apply to entries
added later without anyone remembering it.

## Access re-check from Windows (decision #14)

All three "blocked" sources were retried from the Windows host on 2026-12-02,
never from Kali:

| Source | Result from Windows | Catalog status |
|---|---|---|
| Seebug | HTTP 521 both times (837 B Cloudflare error page) | `unavailable` |
| Knownsec | HTTP 200, 2.5 KB JS shell (title + IE redirect + analytics) | `partial` |
| Qianxin XLab | HTTP 200, 1.6 KB Vue shell ("requires JavaScript") | `partial` |

`tests/test_research_sources.py` no longer asserts "no source may be
unavailable". It asserts that the unavailable set is a **subset of a named
allowlist** (`{"seebug"}`) and that every name in that allowlist is still
unavailable — so a new source cannot rot silently, and the exception cannot outlive its reason.

## 2026-12-02 Module 0 — coverage counters and the closing ledger

Decisions D1–D6 (2026-12-02 plan) are now encoded in the catalog.  Every
source carries a `coverage:` block:

```yaml
    coverage:
      basis: reading          # reading | data_coverage (NVD and Exploit-DB)
      items_total: 166        # 0 = the index could not be enumerated
      items_read: 0           # full text at the strict round-one definition
      items_partial: 100      # subset of items_remaining
      items_index_only: 66    # subset of items_remaining
      items_remaining: 166    # items not read in full
      ledger: ""              # per-item ledger, required once closed
      closed: false
      last_item_read_at: ""
```

`items_read + items_remaining == items_total` and `items_partial +
items_index_only <= items_remaining` are enforced at load, so a counter cannot
silently drift.  `basis: reading` means an item is covered when its full text
was read; `basis: data_coverage` (only NVD and Exploit-DB, decision D1) means
it is covered when the row is searchable in the local index, so those two close
on a built and validated index rather than on the catalogue's ~486k human reads.  `items_total: 0` means *not enumerable* (an outage or a
JavaScript shell), never “zero items”; such a source cannot report reads and
cannot be closed.  `closed: true` requires a positive total, zero remaining,
`items_read == items_total` and a per-item ledger; `closing_ledger_problem()`
then requires that ledger to exist, name the source and record the same
`items_read` count.  `items_read > 0` requires `last_item_read_at`.

| # | Source | Total | Read | Partial | Index only | Remaining | Untouched |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | PortSwigger Research | 164 | 164 | 0 | 0 | 0 | 0 |
| 2 | Google Project Zero | 240 | 240 | 0 | 0 | 0 | 0 |
| 3 | Assetnote / Searchlight | 116 | 116 | 0 | 0 | 0 | 0 |
| 4 | ProjectDiscovery | 171 | 171 | 0 | 0 | 0 | 0 |
| 5 | Trail of Bits | 536 | 536 | 0 | 0 | 0 | 0 |
| 6 | HackerOne (surrogate) | 15,219 | 12,669 | 0 | 0 | 2,550 | 2,550 |
| 7 | Bugcrowd Blog | 1,056 | 1,056 | 0 | 0 | 0 | 0 |
| 8 | Pentester Land | 6,526 | 6,328 | 0 | 0 | 198 | 198 |
| 9 | Intigriti Blog | 665 | 665 | 0 | 0 | 0 | 0 |
| 10 | HackTricks (EN) | 1,244 | 1,244 | 0 | 0 | 0 | 0 |
| 11 | OWASP + WSTG | 259 | 257 | 0 | 0 | 2 | 2 |
| 12 | PayloadsAllTheThings | 64 | 64 | 0 | 0 | 0 | 0 |
| 13 | Exploit-DB | 48,055 | 48,055 | 0 | 0 | 0 | 0 |
| 14 | NVD | 437,865 | 437,865 | 0 | 0 | 0 | 0 |
| 15 | Seebug | 0 | 0 | 0 | 0 | 0 | 0 |
| 16 | 360 Netlab | 249 | 249 | 0 | 0 | 0 | 0 |
| 17 | Tencent Xuanwu | 56 | 56 | 0 | 0 | 0 | 0 |
| 18 | Knownsec | 0 | 0 | 0 | 0 | 0 | 0 |
| 19 | Qianxin XLab | 0 | 0 | 0 | 0 | 0 | 0 |
| 20 | Kaspersky Securelist | 3,396 | 3,396 | 0 | 0 | 0 | 0 |
| 21 | Positive Technologies | 1,790 | 1,772 | 0 | 0 | 18 | 18 |
| 22 | BI.ZONE | 1,452 | 1,452 | 0 | 0 | 0 | 0 |
| 23 | F.A.C.C.T. / F6 | 597 | 597 | 0 | 0 | 0 | 0 |
| 24 | PT SWARM | 62 | 62 | 0 | 0 | 0 | 0 |
| 25 | Orange Tsai | 101 | 101 | 0 | 0 | 0 | 0 |
| 26 | watchTowr Labs | 104 | 104 | 0 | 0 | 0 | 0 |
| 27 | STAR Labs | 411 | 411 | 0 | 0 | 0 | 0 |
| 28 | GitHub Security Lab | 341 | 341 | 0 | 0 | 0 | 0 |
| | **Total** | **520,739** | **517,971** | **0** | **0** | **2,768** | **2,768** |

**Reading of the numbers.** 32,051 of the 34,819 reading-basis items were read
in full (92.1%). The two data-coverage indexes are now **485,920** rows
(NVD 437,865 + Exploit-DB 48,055 = 46,990 exploits + 1,065 shellcodes), built
and validated at **500/500**; `items_read` for `basis: data_coverage` means
"covered by the searchable index", not a human read. **Nineteen
sources are closed** — five after Wave 1 (PT SWARM, Tencent Xuanwu,
PayloadsAllTheThings, Orange Tsai, watchTowr Labs), nine after Wave 2
(PortSwigger, Project Zero, Assetnote, ProjectDiscovery, Trail of Bits, GitHub
Security Lab, 360 Netlab, STAR Labs, F.A.C.C.T.), four after Wave 3
(Bugcrowd, Intigriti, HackTricks, BI.ZONE) and Kaspersky Securelist in Wave 4 —
each with `items_read == items_total` and a per-item ledger that records the
same count. Two OWASP items are untouched: the two OWASP pages that are JavaScript
application shells with no server-rendered prose. The WSTG repository files were
read in Wave 3, so nothing is left at index level for OWASP; the source stays
open only because of those two shells. The plan’s 519,908 figure counted the 79
OWASP site pages but not the repository; D4 puts the repository in scope. The
catalog total is now 520,739: the pre-read re-enumerations corrected
PayloadsAllTheThings 75 → 64, Tencent 58 → 56, PortSwigger 166 → 164, Assetnote
433 → 116, Trail of Bits 551 → 536, 360 Netlab 282 → 249, Bugcrowd 1,001 →
1,056, Intigriti 664 → 665, HackTricks 1,241 → 1,244, OWASP 240 → 259, Positive
Technologies 1,036 → 1,790 and BI.ZONE 1,456 → 1,452 live URLs (four stale
posts are gone); Wave 4 corrected Pentester Land 6,554 → 6,526 unique writeups.
Wave 3 added **6,369 reads**, Wave 4 added **9,724**, and Wave 5 added
**12,663** (12,489 direct + 180 recovered from Wayback snapshots).

**Measured data-coverage index (2026-12-03).** `python3 -m app.data_coverage
status` on Kali reports NVD **437,865** + Exploit-DB **48,055** (46,990
exploits + 1,065 shellcodes) = **485,920** rows in
`data/coverage/coverage.db` (1.31 GB, git-ignored); `validate --sample 500`
passed **500/500** (451 NVD + 49 EDB, 11.6 s). This is **+1,645** NVD (live
growth) and **−1,395** Exploit-DB (49,450 was a catalogue expectation, not the
installed CSV), a net **+250** over the pre-build 485,670. The table and tests
now carry these measured numbers; the catalogue total is **520,739**.

**Decisions carried into the schema (D1–D6).**

| # | Decision | Encoding |
|---:|---|---|
| D1 | NVD / Exploit-DB are data coverage, not human reading and not one detector per row | `basis: data_coverage`; close on a built searchable index plus the 500-row lookup validation, never on 485k reads |
| D2 | HackerOne uses the 15,219-row CSV as a provisional index, but full disclosed-report coverage is required | total stays 15,219 until the real disclosed count is confirmed; re-enumerate before the source starts, not a sample |
| D3 | Bugcrowd tail from WordPress REST | REST (`?rest_route=/wp/v2/posts`) reports X-WP-Total **1,056** and paginates in 11 pages; the 406 sitemap tail is no longer needed |
| D4 | OWASP: 79 pages + the whole WSTG repository | `items_total: 259` = 79 + **180** repository files at commit 97d915f; 257 read, 2 site shells open |
| D5 | Strict “read in full”: ≥90% text, word count, sha256, `non_text` class | applies to this one-time comprehensive pass only; later on-demand single articles may use a lighter standard, which is a separate future decision, not this round |
| D6 | Single reader; Waves 0–1 only, then stop | no Wave 2 or parallel reading until the operator reviews the measured speed and quality report |

For NVD and Exploit-DB the Read column counts rows covered by the local
searchable index: 1 means one verified row, not one human read.  Their close
condition is the built index and the 500-row lookup sample, per D1.

Seebug, Knownsec and Qianxin are listed with total 0: the first answers HTTP
521 and the other two serve only a JavaScript shell, so no item count exists.
They are reported as `unmeasured_sources` and are excluded from the aggregate,
not treated as finished.  HackerOne’s 15,219 is the `reddelexc/hackerone-reports`
CSV surrogate and Bugcrowd’s 1,001 is the post-sitemap1 lower bound; both are
re-enumerated before their source starts (decisions D2/D3).

Verification on Kali: `PYTHONPATH=… python3 -m unittest tests.test_research_sources`
→ `Ran 35 tests in 0.184s — OK`; `python3 -m app.research_sources` → RC 0.

## Wave 0 + Wave 1 — 468 items read (2026-12-02)

**Wave 0 — the three non-enumerable sources, re-tested from Windows.** Seebug
answered **HTTP 521** on both `www.seebug.org` (896 bytes) and `seebug.org`
(864 bytes): a Cloudflare error page, no article. Knownsec answered 200 with
2,554 bytes, **0 anchors** and 757 characters of shell; `knownsec.com/blog`
answered 404. Qianxin `ti.qianxin.com` answered 200 with 1,647 bytes and
**0 anchors**; `xlab.qianxin.com` did not answer. The catalog is unchanged and
correct: access `unavailable` / `partial`, `items_total: 0`, excluded from the
aggregate, and none of the three can be closed.

**Wave 1 — acquisition.** Six sources, **468 items**, six parallel streams at
1.0 s per host: enumeration of the real index first, then one full fetch per
item, `sha256` of the response, Latin words + CJK characters/2, and
`text_ratio` = the share of the page's paragraph text captured in the
article/main container (or the container's whole visible text when the prose
sits in bare divs). **848,520 words** were extracted. The harness lives in
`.tmp/wave1/` (`enumerate.py`, `fetch.py`, `reclassify.py`, `summarize.py`,
`ledgers.py`) and is git-ignored.

| Source | Items | Read | Classes | Words | Median |
|---|---:|---:|---|---:|---:|
| PT SWARM | 62 | 62 | text 62 | 203,626 | 2,151 |
| watchTowr Labs | 104 | 104 | text 104 | 348,127 | 2,904 |
| Orange Tsai | 101 | 101 | text 85, media 16 | 96,596 | 410 |
| Tencent Xuanwu | 56 | 56 | text 56 (+2 gone) | 110,251 | 1,511 |
| PayloadsAllTheThings | 64 | 64 | text 64 | 72,884 | 894 |
| OWASP site pages | 79 | 77 | text 66, media 10, low 1, js 2 | 17,036 | 100 |
| **Total** | **468** | **464** | | **848,520** | |

**Re-enumeration before reading (the D3/D2 rule, applied here).** PT SWARM: 7
pages, 62 posts (`swarm.ptsecurity.com` redirects to `ptswarm.com`; the saved
`pt-swarm-urls.txt` snapshot was a 404 page, which is why the old count looked
unstable). Tencent: the archive lists 58 entries but two
(`cn/2025/03/16/DeepSeek-671B`, `cn/2023/12/05/hide`) are 404 at origin in
every spelling tried, so the measured set is **56** and the two are recorded as
`gone` in the ledger. PayloadsAllTheThings: **64**, not 75 — the measured unit
is a technique folder that carries a README, plus the repository README index;
`.github`, `_LEARNING_AND_SOCIALS` and `_template_vuln` are not technique
items. OWASP: the 79 is exactly the `owasp.org/sitemap.xml` page set. Orange
101 and watchTowr 104 came straight from their sitemaps.

**What the reading changed.** The one substantive gap was
PayloadsAllTheThings: a fully read catalogue exposed **17 families with no row
in this file**. Six map to code that already exists — headless browser
(`app/browser`), encoding folding (`unicode_normalization_probe`), XXE external
variables (`xxe_entity_probe`), tabnabbing (`tabnabbing_probe`), CSS
exfiltration (`techniques/css-exfiltration.yaml`), ORM leak
(`orm_injection_probe`). Eleven stay `reference_only`: zip-slip and LaTeX
injection need an upload plus a server-side render/extract step; GWT, Java RMI
and dependency confusion are product or supply-chain paths; ReDoS and generic
denial of service are prohibited; virtual hosts and DNS rebinding need
third-party DNS; type juggling needs an application-specific oracle; XS-Leaks
need a browser and a cross-site position. **No new detector is justified by
this wave**, which is the same conclusion the earlier single-source rounds
reached for their corpora: the remaining families either have code or need
state a read-only probe cannot obtain.

The other five sources were overwhelmingly product research. PT SWARM (39 CVE
mentions, 29 RCE) is appliance and desktop chains — its five existing dossier
rows are the right shape, and its eight non-web posts (Android deep links, a
bridge hack, Ghidra/IDA notes) add nothing to a web oracle. watchTowr (98 CVE,
78 RCE) is the clearest single shape in the catalog: pre-auth chains in Citrix,
Fortinet, Ivanti, MOVEit, Sitecore and Commvault appliances, which is what the
nuclei collector plus the product-RCE dossier already cover. Orange Tsai (85
prose posts) is parser, proxy and path-confusion research, whose code-relevant
subset is already `path_normalization_bypass` and the desync work. Tencent (56
live posts) is browser, kernel and agent security, with eight prompt-injection
and AI-agent posts that the `llm_surface_probe` dossier row represents. The
OWASP site pages are organisational (mission, board, chapters, supporters):
useful as provenance, not as a technique source — the technique substance of
that source is the 161 WSTG repository files, which are the next unit of work.

**Quality and limits, stated plainly.** D5 is a mechanical standard: the item
was fetched completely, hashed, its prose extracted and measured. It is not a
claim that 848,520 words were comprehended line by line; the family decisions
come from titles plus a fixed family vocabulary over the extracted text, with
close reading of every item that could change code. 26 items are `media_post`
(image/slide posts under 40 words of prose; Orange 16, OWASP 10) and one OWASP
page is `low_text` (47 words): they are counted as read with that class, not as
prose. Four items are not read: two OWASP JavaScript shells and the two dead
Tencent entries.

**Verification.** On Kali, `tests.test_research_sources` → **Ran 35 tests in
0.642s — OK**, `RC 0`; `python3 -m app.research_sources` → RC 0 with
`items_total 520,056`, `items_read 480`, `sources_closed 5` and
`closed_sources_without_matching_ledger: []`. The six per-item ledgers are in
`Agent Talk/12-02-2026/source-wave1-*.md`.

**Next.** Wave 2 completed on 2026-12-02 (section below); the OWASP WSTG 161
files remain the next reading unit.

## Wave 2 — 2,825 items read (2026-12-02)

**Enumeration before reading.** Each of the nine sources was re-enumerated
before a single item was fetched, and four catalog numbers did not survive it.
PortSwigger’s sitemap lists 166 research URLs, of which `/research/rss` and
`/research/newssitemap` are feeds, not articles: **164**. Assetnote’s site is
now a Searchlight Cyber landing page and `blog.assetnote.io` robots-disallows
the archive; the live research index is `www.slcyber.io/research` with **116**
posts (the old 433 is not reproducible). Trail of Bits: **536** dated posts
(the other 286 sitemap URLs are author/category pages, and the old 551 counted
15 of them). 360 Netlab: the REST API and both sitemap spellings are disabled,
so the archive was paginated (13 pages; page 13 is a 404) for **249** posts,
not 282. Project Zero 240, ProjectDiscovery 171, GitHub Security Lab 341, STAR
Labs 411 and F.A.C.C.T. 597 were confirmed. The measured set is **2,825 items**,
not the 3,192 of the plan.

| Source | Items | Read | Classes | Words | Median |
|---|---:|---:|---|---:|---:|
| PortSwigger Research | 164 | 164 | text 163, low 1 | 280,065 | 1,087 |
| Google Project Zero | 240 | 240 | text 236, low 4 | 956,058 | 3,372 |
| Assetnote / Searchlight | 116 | 116 | text 116 | 261,563 | 2,073 |
| ProjectDiscovery | 171 | 171 | text 171 | 206,022 | 1,091 |
| Trail of Bits | 536 | 536 | text 536 | 917,084 | 1,550 |
| GitHub Security Lab | 341 | 341 | text 341 | 597,451 | 1,147 |
| 360 Netlab | 249 | 249 | text 249 | 484,811 | 1,435 |
| STAR Labs | 411 | 411 | text 311, low 100 | 447,910 | 610 |
| F.A.C.C.T. / F6 | 597 | 597 | text 596, media 1 | 724,825 | 808 |
| **Total** | **2,825** | **2,825** | | **4,875,789** | |

**Acquisition method.** Same harness as Wave 1 (`.tmp/wave2/`): one full fetch
per item from the Windows host at 1.0 s per host, `sha256` of the response,
Latin + Cyrillic + Greek + Arabic + Hebrew words plus CJK/2, and `text_ratio`
as the share of paragraph text captured in the article/main container. The
word counter had to be widened: the first pass scored every Russian F.A.C.C.T.
page at 0 words and would have classed it as a JavaScript shell. robots.txt is
now fetched with the Udjat user agent, because `RobotFileParser`'s own fetch was
blocked on several hosts and the whole site was then treated as disallowed.

**What the reading changed.** Two genuinely new, target-agnostic techniques
came out of 2,825 items, and both are now code with tests:

* **Unicode codepoint truncation** (PortSwigger, *Bypassing character
  blocklists with unicode overflows*): a single-byte store keeps the low byte
  of a codepoint, so `U+4E3C` arrives as `<`. This is not NFKC folding —
  nothing is normalized, the codepoint is cut. `unicode_overflow_probe` sends a
  framed character whose low byte is a printable ASCII byte and reads whether
  the frame comes back with that byte; escaped reflections count and are
  recorded as escaped. `candidate`, never `confirmed`: whether a filter ran
  before the store cannot be seen from outside.
* **H2C smuggling** (Assetnote, *H2C Smuggling in the Wild*): an edge that
  authorizes the path it sees but forwards `Upgrade: h2c` to the back-end. A
  header probe through `urllib` cannot test this at all, because `urllib`
  overwrites `Connection` with `close`; `h2c_smuggling_probe` writes the request
  with `http.client`, checks scope explicitly, and only confirms when the plain
  GET is denied, the upgrade GET is answered, an upgrade without
  `Connection: Upgrade` stays denied, the same headers on a missing path stay
denied, and the plain GET is still denied afterwards.

The remaining material is product research, and the catalog already has the
right shape for it. PortSwigger’s other 162 items are the web techniques the
catalog has mapped since round 1 (desync, CSPT, cache deception, SAML, CSWSH,
CSP nonce reuse, PRSSI, TRACE, cookie prefixes, CORS); the close reading added
no family without a row. Assetnote’s 116 are product RCE/auth-bypass chains
(Citrix, MOVEit, Sitecore, ServiceNow, Ivanti, AEM, Magento) plus detection
engineering. Project Zero’s 240 are memory-corruption, browser-sandbox and
fuzzing research. Trail of Bits is audits and cryptography; GitHub Security Lab
is CodeQL/supply-chain; 360 Netlab and F.A.C.C.T. are threat intelligence
(botnets, ransomware, phishing, mobile); STAR Labs is browser and exploit-chain
work. Each maps to a `reference_only` row or to the existing nuclei collector
and product dossiers, and none justifies a new target-side oracle.

**Quality and limits, stated plainly.** D5 is mechanical here too: fetch, hash,
extract, measure — decisions come from titles plus a fixed family vocabulary
over the text, with close reading of the items that could change code. The
Assetnote extraction includes the site’s trailing “related research” block, so
its family counts are inflated by chrome; the decision for that source was made
from titles, not counts. 106 items are `low_text` (STAR Labs 100, Project Zero
4, PortSwigger 1) and one F.A.C.C.T. item is `media_post`; they are counted as
read with that class. Project Zero’s Blogspot sitemap answered 429 for 127
items and was completed through the feed API and the `projectzero.google`
mirror, with the `via` recorded per row. Enumeration and fetching ran on
Windows only; Kali ran the tests.

**Verification.** `tests.test_research_sources` → **Ran 35 tests — OK, RC 0**;
`python3 -m app.research_sources` → RC 0 with **items_total 519,689**,
**items_read 3,305**, **sources_closed 14** and
`closed_sources_without_matching_ledger: []`. The nine per-item ledgers are in
`Agent Talk/12-02-2026/source-wave2-*.md`. The two new modules carry nine
tests (`tests/test_unicode_overflow_probe.py`, `tests/test_h2c_smuggling_probe.py`)
and are counted in the catalog: 129 patterns, 52 implemented. Full suite on the
final tree: **Ran 4513 tests in 1469.108s — OK (skipped=2), EXIT=0**
(`/tmp/suite_wave2.log`); `update_docs.py --check` → "Documentation is current".


## Wave 3 — 6,369 items read (2026-12-02)

**Enumeration before reading.** Each of the six sources was re-enumerated
before a single item was fetched, and three catalog numbers did not survive it.
**Bugcrowd** (D3): `wp-json/` is 404 and `post-sitemap2.xml` still answers 406,
so the sitemap can never be the full list; the WordPress REST collection
(`?rest_route=/wp/v2/posts`) reports **X-WP-Total 1,056** and paginates in 11
pages, and all 1,056 were read. **Positive Technologies**: the old 1,036 counted
the analytics archive only; `sitemap-site.xml` publishes **1,790** research leaf
pages (analytics 366, threatscape 820, trending vulnerabilities 254, webinars
231, PT ESC 73, knowledge base 31, hacker groups 15). **BI.ZONE** lists 1,456
URLs, but nine were stale at read time: five were recovered from the Wayback
snapshot of the same URL and four English news posts answer 404 with no
snapshot, so the live set is **1,452**. Intigriti: 665 blog posts of 776 sitemap
URLs. HackTricks: the English sitemap has **1,244** pages (the old 1,241 came
from an earlier snapshot). **OWASP WSTG** (D4): the item set is the official
repository at commit `97d915f`, not the site pages — **180** markdown files
under `document/` (21 README/index pages, 8 appendices, the
foreword/about/introduction set, 148 test and framework pages), not 161. The
measured set is **6,387 live items**, of which **6,369 were read**.

| Source | Items | Read | Classes | Words | Median |
|---|---:|---:|---|---:|---:|
| Bugcrowd Blog | 1,056 | 1,056 | text 1,056 | 1,015,360 | 758 |
| Intigriti Blog | 665 | 665 | text 665 | 1,021,030 | 1,429 |
| Positive Technologies | 1,790 | 1,772 | text 1,664, low 108, binary 2, blocked 16 | 2,242,864 | 278 |
| HackTricks (EN) | 1,244 | 1,244 | text 1,148, low 96 | 2,401,831 | 1,413 |
| BI.ZONE | 1,452 | 1,452 | text 1,420, media 27, low 5 | 485,906 | 319 |
| OWASP WSTG (97d915f) | 180 | 180 | text 176, low 4 | 258,252 | 1,360 |
| **Total** | **6,387** | **6,369** | | **7,425,243** | |

**Acquisition method.** Same harness as Wave 2 (`.tmp/wave3/`), with three
additions the sources forced. GitBook serves HackTricks slugs containing a
literal `+` only when it is percent-encoded, so those eight URLs were re-read as
`%2B`. Research PDFs are documents, not binary: `pypdf` extracts their text
before the word count, and the classification no longer marks a PDF binary just
because of its content type. Body prose in bare `<div>`s (no `<article>`) now
falls back to the page's visible text minus header/footer/nav/aside, so listing
pages are `low_text` instead of looking unread. The PT host's certificate chain
does not verify on this Windows host; that host's fetches disabled verification
and every row records `tls_verified: false`.

**What the reading changed.** One genuinely new, target-agnostic surface:
**Agent2Agent (A2A) agent cards** (`app/capabilities/a2a_agent_card_probe.py`,
HackTricks *AI-A2A-Protocol*). `/.well-known/agent-card.json` (and the legacy
`agent.json`) advertises an agent's skills, endpoint and security schemes; the
probe reads the card once, reports the skill count and whether the card
declares any security scheme, and never contacts a listed skill. Two GETs,
`INFO`, auto-discovered like every capability. The rest of the HackTricks
material without a family row is binary/desktop work (format strings, macOS
application injection) and WSTG section 17 (WebAssembly); they are recorded as
`reference_only`, not forced into a GET oracle. Everything else — Bugcrowd and
Intigriti web/API writeups, PT and BI.ZONE threat intelligence — maps to
existing rows, the nuclei collector and the product dossiers.

**Quality and limits, stated plainly.** 16 Positive Technologies analytics pages
sit behind a Qrator JavaScript challenge (HTTP 401 with `qauth.js`, no Wayback
snapshot): they exist but cannot be read without a JS runtime, so PT stays open
at 1,772/1,790. Two PDFs are non-text (one scanned, one corrupt after the byte
cap). BI.ZONE's four deleted posts are counted as gone, not read, and its four
client-rendered listing pages were recovered from the Wayback snapshot. OWASP
stays open only because of the two JavaScript-shell site pages carried over from
Wave 1. D5 remains mechanical: fetch, hash, extract, measure; family decisions
come from titles plus a fixed vocabulary, with close reading of anything that
could change code.

**Verification.** `tests.test_research_sources` → **Ran 35 tests — OK, RC 0**;
`python3 -m app.research_sources` → RC 0 with **items_total 520,517**,
**items_read 9,665**, **sources_closed 18** and
`closed_sources_without_matching_ledger: []`. The A2A module carries four tests
(`tests/test_a2a_agent_card_probe.py`). The six ledgers are in
`Agent Talk/12-02-2026/source-wave3-*.md`. Catalog: 133 patterns, 53
implemented. Full suite and `update_docs.py --check` are recorded in PROGRESS.

## Wave 4 — 9,724 items read (2026-12-03)

**Enumeration before reading.** Both remaining prose sources were re-counted
before a byte was fetched, and both catalog numbers moved. **Kaspersky
Securelist** (3,396) is confirmed exactly: its four post sitemaps carry
1,000 + 1,000 + 1,000 + 396 URLs, and the non-post sitemaps (webinars 120,
threat_response 24, pages 22, authors 321) are not articles, so they stay out of
the item set. **Pentester Land**: `/writeups.json` carries 6,421 entries and
6,553 writeup links; 27 URLs repeat across entries, so the denominator is
**6,526 unique writeups** — the old 6,554 was the raw link count, not items.

| Source | Items | Read | Classes | Words | Median |
|---|---:|---:|---|---:|---:|
| Kaspersky Securelist | 3,396 | 3,396 | text 3,396 | 6,112,739 | 1,180 |
| Pentester Land | 6,526 | 6,328 | text 6,075, low 229, media 24, gone 34, blocked 24, unreachable 138, binary 1 | 7,984,271 | 781 |
| **Total** | **9,922** | **9,724** | | **14,097,010** | |

**Acquisition method.** Same harness as Wave 3 (`.tmp/wave4/`). Securelist
answered every request directly. Pentester Land did not: its links point at
Medium and small security blogs, and from this host Cloudflare answered 429
(1,130) or 403 (447) for most of the Medium hosts, whatever the delay. The
harness therefore asks the Wayback availability API for each refused URL first
(`.tmp/wave4/wayback_map.py`), stores the closest snapshot as `archive_url`,
drops the old row and re-reads the snapshot; **1,145 of 1,309 refused URLs had a
snapshot (87%)**, and the fetcher read those with `text/html` extraction. Two
further retry passes drained the archive timeouts. Securelist needed only one
retry pass for 21 timeouts.

**What the reading changed.** Nothing new to build. Securelist is threat
intelligence — APT campaigns, malware and exploit analysis, spam and phishing —
and every item maps to the existing threat-intel, malware, phishing, ransomware
and CVE families, the nuclei collector and the product dossiers. Pentester Land
is a bug-bounty writeup index; its families are xss, cve-exploit, browser,
access-control, cloud-container, mobile, command-injection and csrf, and the
unmatched titles (Phrack issue 71, an AWS organization-ID enumeration, an MSSQL
injection without a database, HTML injection in reviews) map to existing
patterns (`cloud_enum`, `sqli`, `xss`) rather than to a missing oracle. No
capability was added, so the catalog stays at 133 patterns, 53 implemented.

**Quality and limits, stated plainly.** Pentester Land ends at **6,328 of 6,526
(97.0%)**: 138 rows are Wayback snapshots that timed out on every attempt, 34
posts now answer 404/410 with no snapshot (counted as gone, not read), 24 pages
answer 403 to this host with no snapshot, one item is a non-text binary, and one
row could not be written because its host never answered within the request
timeout. Securelist is closed 3,396/3,396. D5 remains mechanical: fetch, hash,
extract, measure; family decisions come from titles plus a fixed vocabulary,
with close reading of anything that could change code.

**Verification.** `tests.test_research_sources` → **Ran 35 tests — OK, RC 0**;
`python -m app.research_sources` → RC 0 with **items_total 520,489**,
**items_read 19,389**, **sources_closed 19** and
`closed_sources_without_matching_ledger: []`. The two ledgers are
`Agent Talk/12-02-2026/source-wave4-*.md`. Full suite on Kali:
**4,517 tests in 1,363.0s — OK (skipped=2), RC 0**; `scripts/update_docs.py
--check` RC 0.

## Wave 5 — 12,669 HackerOne reports read (2026-12-03)

**The surrogate, re-checked.** HackerOne’s own hacktivity is a JavaScript shell
with no public list, and its sitemap lists programs rather than reports, so the
public index is `reddelexc/hackerone-reports`. At its 2026-11-07 update the CSV
carries **15,219 rows and 15,219 unique report ids** (the old 15,213 was an
earlier snapshot); the newest id is 4,166,602 and the next 300 ids contain no
disclosed report, so the tail is current. Every id was requested from
`https://hackerone.com/reports/<id>.json`, which returns the disclosed
`vulnerability_information` without authentication; 15,219 rows were written and
**12,489** were read directly in the first pass (3,533,088 words). A 429 is
handled with a bounded 20/40/60/80 s backoff at one worker and a 0.6 s pace.

**Recovery.** The unread set is not a fetch defect: HackerOne removes reports
after disclosure, and 2,723 of the ids answered 404 in the first pass, with 3
more answering 502 and 3 unreachable. The Wayback availability API was asked
for all 2,730 unread URLs and found **306 captures**. A capture only counts when
the archived JSON still carries a body; captures taken after removal
(`visibility: no-content`) are recorded as `gone`. The raw `if_` playback URL is
required — the plain playback URL returns the toolbar wrapper — and the
availability API returns `http://` links while this network refuses port 80, so
the capture is read over https. Recovery added **180 reads** (title, severity,
weakness, program and report body); 114 captures had no body and 12 snapshots
stayed unreachable after retries.

| Source | Items | Read | Classes | Words |
|---|---:|---:|---|---:|
| HackerOne (CSV surrogate) | 15,219 | 12,669 | text 9,664, low 3,005, error 2,418, gone 114, unreachable 15, blocked 3 | 3,580,548 |
| **Total Wave 5** | **15,219** | **12,669** | | **3,580,548** |

**What the reading changed.** Nothing new to build. The families are xss,
cve-exploit, access-control, cloud-container, info-disclosure,
command-injection, crypto-finance and threat-intel, and every one maps to an
existing pattern. The catalog stays at 133 patterns: 52 implemented, 21
dossiers and 60 reference-only.

**Final accounting.** The reading-basis sources hold **34,819 items, 32,051 read
(92.1%), 2,768 remaining**: HackerOne 2,550 (2,418 origin error pages, 114
body-less Wayback captures, 12 unreachable snapshots, 3 origin 502 and 3 origin
unreachable), Pentester Land 198 (138 archive timeouts, 34 gone, 24 blocked 403,
one binary, one unwritten), OWASP 2 JavaScript shells, and Positive Technologies
18. The data-coverage index holds **485,920** rows (NVD 437,865 + Exploit-DB
48,055), validated 500/500; those rows are index coverage, not human reading.
The reading-basis sources hold 34,819 items, 32,051 read, 2,768 remaining.
Catalogue total: **520,739**; total items covered/read: **517,971**;
nineteen sources closed.

**Verification.** `tests.test_research_sources` → **Ran 35 tests — OK, RC 0**;
`python -m app.research_sources` → RC 0 with **items_total 520,739**,
**items_read 517,971**, **sources_closed 19** and
`closed_sources_without_matching_ledger: []`; `scripts/update_docs.py --check`
→ “Documentation is current.”, RC 0. The ledger is
`Agent Talk/12-02-2026/source-wave5-hackerone-hacktivity-ledger.md`; the report
is `source-wave5-report.md`. Full suite on Kali: **4,517 tests in 2,245.6s — OK (skipped=3)**.

