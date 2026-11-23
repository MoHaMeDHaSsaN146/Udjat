# Research sources — completion record (2026-11-23)

This is the answer to “why were the listed sources not all finished?”  All
**24** operator-listed sources were opened or attempted on 2026-11-23. The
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
| 24 | 18 | 4 | 1 | 1 | 0 |

**81 patterns** are recorded: **27 implemented**, **16 dossier**, **38
reference-only**. An “implemented” mapping must point at a real file (the test
enforces it); it is a representation, not a claim that every source sentence
was converted into a probe.

| # | Source | Access | Main pattern(s) mapped | Status |
|---:|---|---|---|---|
| 1 | [PortSwigger Research](https://portswigger.net/research) | readable | request smuggling/desync, CSPT, cache deception, SAML wrapping, CSWSH, URL bypass | implemented + dossier |
| 2 | [Google Project Zero](https://projectzero.google) | readable | memory corruption, race tracing, browser/parser escapes, fuzzing | reference-only + race dossier |
| 3 | [Assetnote](https://www.assetnote.io/resources) | readable | path-normalization bypass, API schema, debug surface, CVE detection | implemented + dossier |
| 4 | [ProjectDiscovery](https://projectdiscovery.io/blog) | partial | Nuclei templates, attack-surface recon, interactsh OOB | implemented + dossier |
| 5 | [Trail of Bits](https://blog.trailofbits.com) | readable | code audit, cryptography, supply chain, state divergence | reference-only + dossier |
| 6 | [HackerOne Hacktivity](https://hackerone.com/hacktivity) | readable | object-existence IDOR, BOLA, secondary-object reference | implemented + dossier |
| 7 | [Bugcrowd Blog](https://www.bugcrowd.com/blog/) | readable | request smuggling, RCE pathways, API security | dossier |
| 8 | [Pentester Land](https://pentester.land/writeups) | readable | writeup index, IDOR/access-control, XSS/SSRF | reference-only |
| 9 | [Intigriti Blog](https://www.intigriti.com/blog) | readable | web/API hacking, AI/LLM security, recon | reference-only + dossier |
| 10 | [HackTricks](https://book.hacktricks.wiki/) | readable | web methodology, JWT, cloud/container, Swagger/OpenAPI | reference-only + implemented |
| 11 | [OWASP](https://owasp.org/) | readable | WSTG, ASVS, API Top 10, Juice Shop | implemented + reference |
| 12 | [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | readable | CSPT, prototype pollution, cache deception, IDOR/mass assignment, prompt injection | implemented + dossier |
| 13 | [Exploit Database](https://www.exploit-db.com/) | readable | CVE/PoC mapping, jQuery extend gadget, searchsploit sync | implemented |
| 14 | [NVD](https://nvd.nist.gov/) | readable | CVE/CVSS/CPE feed, incremental lastMod, KEV cross-reference | implemented |
| 15 | [Seebug](https://www.seebug.org/) | partial | Chinese vulnerability/PoC index, Citrix/ModelContext items | reference-only + dossier |
| 16 | [360 Netlab](https://blog.netlab.360.com/) | readable | botnets/DNS, AI-agent supply chain, phishing | reference-only |
| 17 | [Tencent Xuanwu Lab](https://xlab.tencent.com/) | readable | agentic-coding supply chain, AI browser/crawler, OS/browser bugs | reference-only |
| 18 | [Knownsec](https://www.knownsec.com/) | binary | threat intelligence/offensive research, Seebug/ZoomEye | reference-only |
| 19 | [Qianxin XLab / QTI](https://ti.qianxin.com/) | partial | APT tracking, CVE/PoC intelligence, AI threats | reference-only + dossier |
| 20 | [Kaspersky Securelist](https://securelist.com/) | readable | APT, malware/exploit analysis, web/phishing | reference-only |
| 21 | [Positive Technologies](https://global.ptsecurity.com/en/research/analytics/) | readable | web attack statistics, access-control patterns, IR/compromise | reference-only + dossier |
| 22 | [BI.ZONE](https://bi.zone/) | readable | threat intelligence/DFIR, email/phishing config, red team | reference-only |
| 23 | [F.A.C.C.T. / F6](https://www.facct.ru/) | moved | cybercrime/fraud, forensics/IR, APT/malware | reference-only |
| 24 | [PT SWARM](https://swarm.ptsecurity.com/) | partial | product RCE chains, SQLi edge cases, clickjacking/business logic | dossier + implemented |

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

- **Seebug** is recorded `partial`, not fully readable: the agent fetch read
  the index (CVE/PoC counters) on 2026-11-23, while agent-2 on Kali got HTTP
  521 at the origin. The discrepancy is the honest record; no deep crawl.
- **Knownsec** returned a compressed/binary body to the agent reader; agent-2
  on Kali saw a 2.5 KB JavaScript-only shell. Recorded as `binary`, not “read”.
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
