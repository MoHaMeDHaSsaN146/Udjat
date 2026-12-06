# Udjat — Operator Usage Guide

**Language:** English | [العربية](USAGE.ar.md)

Last updated: 2026-12-06

This is the practical guide for running Udjat. The architecture and file maps are
in `PROJECT_PROFILE.md`, `PROGRAM_MAP.md` and `CODE_MAP.md`; this page is about
using the program without accidentally weakening its safety gates.

## 1. What Udjat does

Udjat is a local, single-operator reconnaissance and detection workspace:

- discovers hosts, endpoints, technologies and relationships;
- stores each target in its own SQLite project;
- matches findings to playbooks and produces suggestions;
- runs a bounded active check only after an explicit operator approval;
- keeps scope, request budgets, mutation decisions and results auditable;
- exports evidence, reports, diffs and a target graph.

It is **not** an autonomous exploitation framework. It does not chain an exploit,
establish persistence, or turn a suggestion into an action by itself.

## 2. Safety boundary

Before the first scan:

1. Use only a target you own or are explicitly authorized to test.
2. Run Udjat on Kali/Debian. Windows is for editing and reading only; the tests,
   dashboard and scanners are not supported there.
3. Write a precise `.scope`. Start with the exact host, not `*`.
4. Keep `auto_try: false`. A suggestion is not permission to test.
5. Keep the mutation policy at `deny` (or `ask` with a human at the terminal)
   until you deliberately need an approved write.
6. Treat `partial`, `inconclusive`, `blocked` and `error` as unfinished work, not
   as a clean result.

## 3. Install

```bash
cd /path/to/Udjat
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt   # tests only
```

`requirements.txt` contains the runtime packages. `requirements.lock` is a
pinned environment recorded from the verified Kali setup. The latest P1–P12d
changes did **not** add a Python package. Install the browser only if you need
the browser layer:

```bash
python -m playwright install --with-deps chromium
```

External scanners (ProjectDiscovery tools, `nmap`, `ffuf`, `sqlmap`, `dalfox`,
`arjun`, etc.) are separate binaries. They are optional: a missing binary makes
its collector skip or report `partial`; it does not crash the application. See
`docs/KALI-SETUP.md` and the tool table in the root `README.md`.

Check what is actually installed:

```bash
python -m app.cli --doctor
python -m pip check
```

`--doctor` only inspects local help/contracts. It sends no target traffic and
does not prove live compatibility.

## 4. First run

Start the dashboard:

```bash
python -m app.web
```

Open `http://127.0.0.1:8000`. The default launcher binds loopback and validates
Host/Origin. For remote access, use an SSH tunnel or a reviewed HTTPS proxy; do
not put an access token in source control.

Create a project for the target. The project gets its own directory under
`projects/<name>/` with `project.db`, `.scope`, runs and fuzz output.

A CLI dry run is useful before sending any traffic:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler --dry-run
```

`--dry-run` prints the plan without scanning. Inspect the generated `.scope`
before a real run.

## 5. Run a scan

For the first authorized run, use read-only discovery and a low pacing profile:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler,crawl_modes,js_analysis \
  --perf-profile low
```

The dashboard provides the same plan through the project page. Independent
collectors run in dependency tiers; a collector that reads another collector's
persisted rows must wait for it. The plan is recorded with the scan so a resume
does not silently use a different configuration.

What to check after a scan:

- **status:** `done` is not the same as `partial`;
- **coverage:** which collectors were skipped and why;
- **scope:** no request should reach a host outside `.scope`;
- **budget:** no repeated request storm from a single check;
- **evidence:** raw artifacts and the run log are present for each finding.

If the scope changes, start a new scan. Do not resume an old scan under a new
scope.

## 6. Review findings and approve checks

Open the project's findings and suggestions. A suggestion contains the matched
playbook, reason and confidence; it is not an executed test.

To run a check:

1. confirm the target and scope in the UI;
2. provide the required inputs;
3. approve the specific match;
4. for a playbook marked `requires_second_confirmation`, provide the separate
   confirmation — the server validates it, not only the browser;
5. review the audit row and the evidence.

JWT, Shellshock, command-injection, SSTI, SQLi and HTTP-smuggling playbooks are
loud or critical. They require the second confirmation. Never approve one just
because it appears in the queue.

## 7. Fuzzing, reports and export

Fuzzing is rate-limited (default 20 requests/second) and shares the per-host
budget. It requires a project, a wordlist and an explicit start. Results are
stored as project findings when the job completes.

Reports, graph/JSON export and scan diffs read the stored target snapshot. They
do not re-scan the target. An evidence bundle is checksum-addressed and does not
modify the original project data.

## 8. AI/MCP (optional)

The AI chat and MCP server are optional read-only clients over `app/tools.py`:

```bash
python -m app.mcp_server
```

They can list projects, query findings, inspect the graph, search known exploits,
read the watchlist, list techniques and read fuzz jobs. They cannot launch a
scan or active check. Configure an OpenAI-compatible endpoint only if you want
the optional chat/ingestion features; recon does not require it.

## 9. Dependencies and tools

| Need | Provided by | If missing |
|---|---|---|
| dashboard/API | Python packages in `requirements.txt` | install them |
| DNS/subdomain discovery | `subfinder`, `alterx`, `dnsx` | collector skipped/partial |
| live hosts and `httpx -td` tech | ProjectDiscovery **`httpx` binary** | no live/httpx tech pass |
| second tech engine | `whatweb` | httpx/basic signatures remain |
| crawl | `katana`, `hakrawler` | bounded Python fallback |
| ports/services | `naabu`, `nmap` | no port/service coverage |
| fuzzing | `ffuf` + SecLists | fuzzing unavailable |
| checks | `sqlmap`, `dalfox`, `commix`, `smuggler` | check stops at suggestion |
| browser layer | Playwright + Chromium | browser checks unavailable |

The Python package `httpx` (used only by tests) is **not** the ProjectDiscovery
`httpx` binary. The collector looks for the binary on `PATH`; `--doctor` reports
which contract is actually accepted.

## 10. Troubleshooting

| Symptom | Check |
|---|---|
| `partial` scan | run log, missing binary, collector checkpoint |
| `blocked`/scope refusal | `.scope`, host, scheme, port/path expectations |
| scan says running forever | System page, run log, DB lock, restart refusal |
| check unavailable | missing tool, missing input, critical/dossier gate |
| stale docs | `python scripts/update_docs.py --check` |
| Windows test failure | move execution to Kali; Windows is edit-only |
| repeated tech request | inspect `live_hosts`/`tech_fingerprint` tiers and the run log |

## 11. Known limits (2026-12-06)

- **P10 cloud-storage provider bypass is deferred.** The collector remains
  fail-closed: candidates outside the explicit scope are skipped and counted.
  Do not read that skip as “no storage exposure”.
- **P12d live measurement is pending.** Dependency order and duplicate-`-td`
  suppression are covered by tests; the actual request count on a real
  authorized site still needs a measured run.
- **Takeover HTTP verification can be skipped** for provider CNAMEs; the skip is
  recorded and is not a confirmed takeover.
- External adapters are not certified by unit tests. Validate versions and
  behavior on a local or explicitly authorized lab first.
- Critical findings remain human-reviewed dossiers. Udjat does not exploit them.

## 12. Local-only material

`Agent Talk/`, `agent work/`, `Deep Training/`, `Deep Seek Test/`, `Lab Prep
Talk/`, `Play Book Talk/` and `framework training talk/` are local discussion,
evidence or training material. They are not program code, are not runtime
dependencies, and are excluded from Git. Do not present them as part of the
application.
