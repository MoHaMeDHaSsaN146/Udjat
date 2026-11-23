# Source coverage — every URL from the brief, 2026-11-23

Status legend: **full** = the article/report body was read; **index** = the
listing was read and the titles judged (no body read); **integrated** = the
source is now a live data feed inside the tool; **blocked** = the origin
refused this network, with the code.

| # | Source | URL | Status | What was extracted | Where it went |
|---|---|---|---|---|---|
| 1 | PortSwigger Research | portswigger.net/research | full (agent-1) | client-side path traversal, alias traversal, smuggling/desync, cache deception, SAML | CSPT + alias detectors; desync/cache/SAML dossiers |
| 2 | Google Project Zero | projectzero.google | full (agent-1) | JSON duplicate-key parser differential, cookie parsing, XS-Leaks | dossiers (parser harness, browser origin) |
| 3 | Assetnote | assetnote.io/resources | full (agent-1) | nginx/Apache path confusion to auth bypass | `static_alias_traversal_probe` |
| 4 | ProjectDiscovery | projectdiscovery.io/blog | index | detection→validation discipline, version-match noise, 6% CVE exploitation | design principle; no detector |
| 5 | Trail of Bits | blog.trailofbits.com | full (agent-1) | inline `data:` source maps | `source_map_probe` inline decode |
| 6 | HackerOne | hackerone.com/reports/3382343, /1848176, /2442008 | full (3 reports) | BOLA on a user-id route; existence oracle through a permission endpoint; endpoint shadowing | matrix row (covered); `object_existence_oracle_probe`; shadowing pending |
| 7 | Bugcrowd | bugcrowd.com/blog (TE.0, RCE pathways) | full (agent-1) | TE.0 request smuggling; RCE pathway list | dossier; RCE list fed the command-injection class |
| 8 | Pentester Land | pentester.land/writeups/ | full (archive, ~50 writeups) | host-header ATO, CSRF domain confusion, parameter tampering, debug→LFI, CSP parser bypass | already covered / dossiers |
| 9 | Intigriti | intigriti.com/blog | index | no technique detail in the teasers | none (honest zero) |
| 10 | HackTricks | hacktricks.wiki | full (SUMMARY, Swagger, command injection, 403 bypass) | schema discovery, schema mining, shell error oracle, 403-vs-404 | `api_schema_exposure_probe`, `command_injection_probe`, VCS 403 candidate |
| 11 | OWASP | owasp.org (API9:2023, WSTG) | full (API9) / index (WSTG) | exposed docs, old/non-prod API versions, shadow APIs | `api_schema_exposure_probe` |
| 12 | PayloadsAllTheThings | github.com/swisskyrepo/PayloadsAllTheThings | full (4 pages) | 12 redirect shapes, 11 SCM surfaces, 6 pollution signals, 10 command shapes | redirect + VCS improvements; command detector |
| 13 | Exploit-DB | exploit-db.com (read from the local `searchsploit` mirror) | full (2 entries) | jQuery `$.extend` PP (CVE-2019-11358); GraphQL env-var disclosure | `jquery_extend_pp_probe`; GraphQL dossier |
| 14 | NVD | nvd.nist.gov (API 2.0) | **integrated** | CVE data, CVSS, CPE, `lastMod` windows | `app/nvd_feed.py` + watchlist |
| 15 | Seebug | seebug.org / paper.seebug.org | **blocked 521** | — | recorded, not retried |
| 16 | 360 Netlab | blog.netlab.360.com | index | AI-security weeklies, financial monitoring; no web-app technique | none |
| 17 | Tencent Xuanwu | xlab.tencent.com | index | AI/LLM, crypto, wireless, EDR; one server-side browser whitepaper | none (browser-sandboxing dossier) |
| 18 | Knownsec | knownsec.com | index (JS-only shell, 2.5 KB) | no server-rendered research index | none |
| 19 | Qianxin XLab | ti.qianxin.com | index (JS-only shell, 1.6 KB) | no server-rendered research index | none |
| 20 | Kaspersky Securelist | securelist.com | index | ransomware, APT backdoors, USB worm; no web-app technique | none |
| 21 | Positive Technologies | global.ptsecurity.com/en/research/analytics/ | full (2025–2026 incident report) | 50.8% web-app initial access, 60.7% of exploited CVEs ≥2 years, 1C external processing, TrueConf parameter injection | NVD/KEV design note; command-injection class |
| 22 | BI.ZONE | bi.zone | index (corporate) | product/service landing, no research list | none |
| 23 | F.A.C.C.T. | facct.ru | index (corporate) | product/service landing, no research list | none |
| 24 | PT SWARM | swarm.ptsecurity.com | **blocked 000** | — | recorded |

## What the sweep produced

| Detector | Class | Source |
|---|---|---|
| `command_injection_probe` | shell syntax-error oracle (read-only) | HackTricks + PayloadsAllTheThings + PT |
| `object_existence_oracle_probe` | enumeration through status delta | HackerOne #1848176 |
| `jquery_extend_pp_probe` | browser PP through `$.extend` | Exploit-DB 52141 |
| `api_schema_exposure_probe` | anonymous API definition | HackTricks + OWASP API9 |
| `check_open_redirect` (5 new shapes) | filter bypass | PayloadsAllTheThings |
| `vcs_exposure_probe` (4 new surfaces + 403) | artifact disclosure | PayloadsAllTheThings + HackTricks |
| `client_side_path_traversal_probe` | static CSPT | PortSwigger (agent-1) |
| `static_alias_traversal_probe` | off-by-slash alias | Assetnote (agent-1) |

## Scenario-specific is allowed

The brief opened the door to narrow detectors, not only generic ones.  The
three new ones are deliberately scenario-shaped:

* command injection needs a parameter that reaches a shell — the probe asks
  for a syntax error instead of running anything;
* the existence oracle needs an object route and one known id — it reports the
  status difference, not an object read;
* the jQuery probe needs a page with a jQuery global — it tests the shipped
  library in Chromium, not a version string.

Each one carries a technique card and a playbook, so the finding reaches the
suggestion list with steps and a false-positive note.

## What remains unread, and why

- Seebug (521) and PT SWARM (000) never answered; they are recorded as
  unavailable, not as covered.
- Knownsec and Qianxin serve a JavaScript shell with no server-rendered text;
  reading them would need a browser session, which is the next round's work.
- The four threat-intelligence sources (360, Securelist, BI.ZONE, F.A.C.C.T.)
  publish incident and malware reporting; their indexes carried no
  web-application technique this round.
