# Adapter contracts and drift detection

Every external executable Udjat shells out to is declared in `app/adapters.py` with one supported-contract record: the exact binary names tried on PATH, an explicit bounded probe argv, an identity regex, the flag tokens the adapter depends on, and a budget class (`gateway` tools require a declared loopback transport profile plus a per-request gateway; a missing profile is refused, not silently bypassed; `local` tools are the enumerated passive/local set). Help-probe fixtures live in `tests/lab_app/tool_outputs.py`; the registry-wide mapping between a collector, its executables, and a named CI test (or a declared parsing gap) is enforced by `tests/test_adapters.py`.

The probe is per tool, never a blanket `-h`. `hakoriginfinder`'s `-h` means a host value, so its probe is `-help`; version-only tools use their version verb. All probes are single-token introspection arguments: they are executed locally, send no target traffic, are exempt from the budget gate, and can never be disabled by the contract gate - a broken tool can still answer its help.

Before each scan, `scan._run_scan` runs a preflight (`adapters.ensure_collectors`) that probes every unique executable the selected collectors use, bounded in time (15s) and output (64 KiB). The probe result is compared with the approved snapshot stored in `data/adapter_snapshots.json` (tool, version, path, platform, SHA-256 digest of the normalized help text). Probes are cached in-process for ten minutes; the check runner and fuzzer never probe on their own - they only consult the disabled set so an operator run cannot spawn a tool the scan-time preflight disabled.

Verdicts: `ok` (digest matches the approved snapshot), `first-seen` (no snapshot yet; recorded as approved only when all required flag tokens are present), `drift-warn` (digest changed but every required token survived - the adapter runs with the pinned capabilities and the change waits for review), `drift-unsafe` (required token(s) gone, or a first probe already missing tokens - the adapter is disabled and coverage degrades explicitly), `missing` (not on PATH; the collector's declared fallback applies), `probe-failed` (non-zero exit or empty output - the help cannot be trusted), `timeout`, and `incompatible` (identity regex does not match - a foreign binary on PATH, e.g. the Python `httpx` CLI where ProjectDiscovery's toolkit is expected).

A scope, rate or safety flag is never dropped and silently retried. When an adapter is disabled, `app/collectors/_shell.py` refuses to spawn it (`ADAPTER CONTRACT`, exit 126) - including the disable gate in both `run` and `run_streaming` - and the collector's declared fallback path runs instead, with a `partial` runtime outcome recorded. `app/checks.py` refuses a tool-based check before running it, and the fuzzer refuses an ffuf job; both leave an explicit audit note. A warning-only drift is logged and surfaced in the dry-run panel's adapter table together with the approved version and path, so CLI changes are visible before a scan rather than mid-run.

The snapshot is never replaced automatically. Drift is stored as *observed* with `pending_review` set; `adapters.approve(name)` promotes it after operator review, and the review queue is visible via `adapters.report()` and the dry-run panel. Live acceptance (`live_verified`) is set only by `adapters.record_live_acceptance(name, evidence)` with a non-empty evidence note; nothing sets it automatically, and `adapters.live_claim()` reports "no adapter is live-verified" until then. Passing a local help probe is never evidence of live target testing.

CI runs the contract tests on every platform. External live probes are Linux-only and are reported as explicit skips elsewhere - a skip is never counted as a pass, per the decision. Local tests patch the `_shell` seam and use literal tool outputs as fixtures; no external connection is made in the test suite, and no upstream tool source was copied into this implementation.

Known limitations: the disabled set is in-process, so a fresh process (MCP server, standalone CLI check) starts clean and re-probes at the next scan; snapshots are per-installation and record the platform they were taken on; version strings are extracted heuristically (`version_probe` runs the tool's own version verb when its help output carries no banner — katana declares `-version`, because `-h` contains no banner and its first decimal was a flag default; otherwise the first version-like token in the help text is used); and the parser-coverage map in `tests/test_adapters.py` lists known parsing gaps explicitly rather than claiming coverage that does not exist yet.

## Pinned tool versions (decision, 2026-10-26)

Crawling behaviour is part of a measurement, so the version of the external
engine is pinned **in documentation** rather than enforced in code:

| tool | pinned | how to verify | binary sha256 |
|---|---|---|---|
| katana | **1.8.0** (`katana_1.8.0_windows_amd64.zip`) | `katana -version` → `[INF] Current version: v1.8.0`; the adapter reports `1.8.0` via `version_probe=('-version',)` | `e3be8ccbddb7c3b5afb63ef7e8b926c8ffa18b992babff9f9f3d45d74f510f89` (this Windows build) |
| hakrawler | not installable here | release 2.1 publishes **source only**; no Go toolchain on this host | — |

Why the document and not a hard gate: the approved snapshot already records
tool + version + path + platform + help digest and answers `drift-warn` when the
help changes, which is the runtime signal an operator needs before a scan. A
hard version equality check would refuse every OS/arch build of the same
release (the Windows and Linux binaries never share a hash) and would block
legitimate upgrades behind a code change. The pin therefore means: *quote the
version with any crawl number, and treat a different version as a different
engine*. Refresh `data/adapter_snapshots.json` with `adapters.approve('katana')`
after reviewing a new binary; `drift-warn` is the expected state until then.
