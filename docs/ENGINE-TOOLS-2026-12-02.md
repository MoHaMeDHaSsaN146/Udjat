# Engine tool and library inventory — 2026-12-02

This is what **Udjat itself** uses to inspect a target. It is not the agent's
reading toolchain (a browser/`curl` from the Windows host), and it is not a
wish list: every row below was read out of the code with
`grep -rhoE "^(import|from) …"` and the subprocess argv lists.

## 1. HTTP transports

| Layer | What | Where | Notes |
|---|---|---|---|
| scoped HTTP/1.1 | `urllib.request` through `app/scope.urlopen` | `app/scope.py`, every collector | redirect-safe, scope-checked, mutation-gated, budget-metered |
| raw HTTP/1.1 | `socket` + `ssl` | `app/raw_http.py`, `app/desync.py`, `app/race_window.py`, `app/client_desync.py` | needed for framing differentials, single-packet/last-byte races, CL.0 |
| HTTP/2 | `h2` (hyper-h2) | `app/raw_http.py` (h2 downgrade probe), `app/h2_header.py` | ALPN `h2`, prior-knowledge h2c in the lab; no silent h1 fallback |
| async server | `fastapi` + `uvicorn` + `websockets` | `app/web.py` | dashboard, live scan/fuzz progress |
| templates/forms | `jinja2`, `python-multipart` | dashboard | server-rendered pages, uploads |

No `requests`, `httpx`, `aiohttp`, `bs4`, `lxml` or `selenium` anywhere in
`app/` — verified by the import sweep. That is deliberate: one scoped transport
is easier to audit than five.

## 2. Browser

| What | Where | Notes |
|---|---|---|
| Playwright (Python) | `app/browser/` | `playwright>=1.44` |
| Chromium | `python -m playwright install --with-deps chromium` | the only browser engine referenced in `app/browser/` |
| Instrumentation + detectors | `app/browser/instrumentation.py`, `app/browser/detectors/` | DOM sinks, prototype pollution, JS version inventory, canaries |

**jQuery is a target-side library, not an engine dependency.** The engine
detects jQuery versions (`app/browser/detectors/js_versions.py`,
`app/browser/cve-db.yaml`), reads `jQuery.extend`/`.html()` sinks statically
(`app/collectors/js_analysis.py`), probes the `extend` gadget
(`app/capabilities/jquery_extend_pp_probe.py`), and reproduces EDB 52141 in
`labs/jquery-extend/`. It never ships jQuery into a target.

## 3. Parsers and data libraries

`json`, `html`, `urllib.parse`, `email`, `xml` (defused-style pre-checks in the
collectors, no external XML parser), `pydantic` (schemas), `pyyaml` (playbooks,
catalog), `dnspython` (DNS), `mmh3` + `cryptography` (favicon hashing, cookie
signing), `pypdf` (write-up ingestion), `packaging` (version comparison),
`sqlite3` (project DB), `mcp` (AI access layer).

## 4. External binaries the collectors shell out to

Discovery/scan:
`subfinder`, `alterx`, `asnmap`, `dnsx`, `httpx`, `naabu`, `nmap`,
`katana`, `hakrawler`, `waybackurls`, `waymore`, `gotator`,
`hakoriginfinder`, `gowitness`, `wafw00f`, `theHarvester`, `nuclei`.

Testing/fuzzing:
`ffuf` (fuzzer), `dalfox`, `sqlmap`, `arjun` (param discovery),
`searchsploit` (local Exploit-DB), `smuggler`/`smuggler.py` (smuggling probes).

Secrets/repos:
`git`, `gitleaks`, `noseyparker`, `exiftool`.

Each one is optional: the collector reports `blocked`/`partial` with the missing
binary name instead of pretending it ran. `app/collectors/_shell.py` clamps
every call to 3600 s.

## 5. Wordlists

`wordlists/{dirs,params,sqli,xss,lfi,backups,custom}` — seeded from SecLists;
the fuzzer merges and de-duplicates multiple lists (`sort -u` semantics) before
invoking `ffuf`, and every job keeps the rate cap (Hard Rule 4).

## 6. What the engine does *not* have

- no third-party HTTP client that could bypass `scope.urlopen`;
- no headless browser other than Chromium/Playwright;
- no automatic exploitation step: confirmed findings stop at detection, and
  critical/state-changing items produce dossiers (`MANUAL VERIFICATION REQUIRED`);
- no raw-socket runner without an audited context, a scope check and an exact
  plan digest (`desync`, `race`, `client_desync`, `h2_header`).

## Added in module 4 (2026-12-02)

No new third-party dependency: every module below uses the standard library plus
what the engine already declared (`h2`, Playwright/Chromium, FastAPI for labs).

| module | role | transport it actually uses |
|---|---|---|
| `app/accounts.py` | per-project test-account registry (owner / peer / admin / other), bound to the project's root target, session held by name in the existing session store | `sqlite3` via `app.db`, `app.sessions` |
| `app/capabilities/graphql_object_read_probe.py` | GraphQL BOLA branch: inline ids and variables, soft-404 control, null-node denial treated as a negative | `scope.urlopen` (urllib), JSON |
| `app/capabilities/mfa_trust_header_probe.py` | conditional-access trust branch: 11 proxy/SSO trust headers + 2 route-override headers, critical-gated | `scope.urlopen`, `http.client` for byte-exact header order |
| `app/capabilities/session_path_segment_probe.py` | session-path shapes in one table (`(S(...))`, `;jsessionid=`, `PHPSESSID`) instead of one handler per form | `scope.urlopen` |
| `app/race_window.py` | single-packet attack and last-byte-sync, with a sequential baseline measured in the same run | raw `socket`, TLS via `ssl` |
| `app/client_desync.py` | client-side desync / request-queue poisoning | raw `socket`, `ssl` |
| `app/h2_header.py` | h2 header injection through a non-validating converter | `h2` (hyper-h2, lazy import), `ssl`, ALPN |

Fixture labs: `labs/mfa-idp` (stdlib HTTP), `labs/race` (raw socket server that
reports its own request ordering), `labs/queue`, `labs/h2-inject` (h2c upgrade).

Honest scope limit for the last three rows: they prove the mechanism against a
fixture that reports its parser state. A validating stack (hyper-h2 validates
outbound and inbound header values by default) rejects CRLF on both sides, so
"h2 injection" only exists where the converter does not validate — that is a
property of the target, not something the module can assume.

## Current verification (2026-12-06)

The P1–P12d round added **no new Python package and no new external binary**.
`requirements.txt` and `requirements.lock` remain the install contract;
`tech_fingerprint` still uses the ProjectDiscovery `httpx` binary plus optional
`whatweb`. P12d changed only the collector dependency tier so the stored
`live_hosts` tech rows are available before the `tech_fingerprint` decision.
Run `python -m app.cli --doctor` for the installed-tool picture; it does not
certify live behavior.
