# توزيع الكود وأماكن التعديل

هذا الملف مولّد من الكود. لا تعدّل الأقسام المولّدة يدويًا.

| المهمة | نقطة البداية |
|---|---|
| Scope والـredirects | app/scope.py |
| تشغيل متوازٍ وخطة الفحص | app/scan.py، app/runtime.py |
| دمج النتائج وإزالة التكرار | app/normalize.py، app/db.py، app/collectors/crawler.py |
| الواجهة والـAPI | app/web.py، templates/ |
| تأكيد الاختبارات | app/checks.py |
| Playbooks | app/playbook_engine.py، playbooks/ |
| Fuzzer | app/fuzzer/runner.py، app/fuzzer/words.py |
| مقارنة الفحوصات | app/diff.py |
| CVEs والتنبيهات | app/watchlist/ |
| AI وMCP | app/chat.py، app/llm.py، app/tools.py، app/mcp_server.py |
| Encoder اليدوي والفك أثناء الفحص | app/encoder.py، templates/encoder.html |
| التوثيق والاختبارات | scripts/update_docs.py، tests/ |

## ملفات Python

- `app/__init__.py` — Udjat — recon-focused pentest automation framework (Phase 1: core, no web UI).
- `app/__main__.py` — Allows `python -m app` from the repo root.
- `app/_restart_worker.py` — One-shot restart worker: sleeps briefly, launches the new server, exits.
- `app/adapters.py` — Adapter contracts (Phase 17 decision 6): bounded probes, pinned snapshots,
- `app/advanced.py` — Reviewed advanced-check jobs, project-local audit and unique execution events.
- `app/ai_control.py` — Project-bound AI actions: validated tools, durable audit, asynchronous existing runners.
- `app/api_specs.py` — API schema import (decision 17.9): OpenAPI, GraphQL introspection, .well-known.
- `app/authcrawl.py` — Authenticated crawling and role-diff (decision 17.8).
- `app/authz.py` — Bounded, operator-described authorization matrix with canary evidence.
- `app/budget.py` — Cross-process host token buckets and auditable adaptive cooldowns.
- `app/budget_http.py` — Enforce the shared budget on every urllib HTTP exchange including redirects.
- `app/budget_io.py` — Conservative raw transport boundary until per-message adapters exist.
- `app/chat.py` — Dashboard assistant: read tools plus operator-enabled, project-bound audited actions.
- `app/checks.py` — Check engine (Phase 3): Approve == the tool verifies the issue itself.
- `app/cli.py` — CLI — Phase 2: run recon scans, playbook engine suggests tests. No web UI yet.
- `app/collectors/__init__.py` — Collector package. Each module exposes: run(project, workdir) -> list[Finding].
- `app/collectors/_jsparse.py` — Pure parsing helpers for JS/page relationship extraction (no I/O).
- `app/collectors/_shell.py` — The ONLY place subprocess.run may be called. Every collector uses this.
- `app/collectors/broken_links_check.py` — broken_links_check: dangling outbound references (cheap reuse, no crawl).
- `app/collectors/cdn_bypass.py` — cdn_bypass: guess the real origin IP behind a CDN-fronted host.
- `app/collectors/cdn_detect.py` — cdn_detect: identify CDN-fronting from headers + rDNS + public IP lists.
- `app/collectors/cloud_storage_recon.py` — cloud_storage_recon: probe predictable bucket URLs for target-derived names.
- `app/collectors/crawler.py` — Parallel hakrawler + katana discovery, bounded Python fallback, one merged endpoint stream.
- `app/collectors/dns_enum.py` — dns_enum: dnsx first, stdlib socket fallback. Passive — no scope check needed.
- `app/collectors/dns_recon.py` — dns_recon: DNS depth beyond A records (separate file from dns_enum ON PURPOSE).
- `app/collectors/favicon_cms.py` — favicon_cms: favicon hashing + CMS signatures (active -> scope-checked).
- `app/collectors/github_actions_audit.py` — github_actions_audit: GitHub Actions attack-surface audit (gato-equivalent).
- `app/collectors/github_recon.py` — github_recon: GitHub-surface recon for the target (API search + gitleaks).
- `app/collectors/graphql_detect.py` — graphql_detect: probe common paths, confirm via introspection query.
- `app/collectors/js_analysis.py` — js_analysis: fetch pages + same-domain JS, extract the attack-surface graph.
- `app/collectors/live_hosts.py` — live_hosts: httpx first, pure-Python HTTP fallback.
- `app/collectors/mail_hygiene.py` — mail_hygiene: SPF/DMARC/DKIM posture via pure DNS TXT on the root domain.
- `app/collectors/nuclei_scan.py` — nuclei_scan: nuclei + nuclei-templates as-is (separate collector, opt-in).
- `app/collectors/osint_dorks.py` — osint_dorks: operator-openable dork suggestions + GitHub filename dorks.
- `app/collectors/osint_emails.py` — osint_emails: registrant + homepage emails (free core) + theHarvester.
- `app/collectors/osint_metadata.py` — osint_metadata: document metadata from already-crawled endpoints.
- `app/collectors/param_discovery.py` — param_discovery: find hidden/unlinked params on discovered endpoints.
- `app/collectors/port_scan.py` — port_scan: naabu for fast discovery, then nmap -sV for service versions.
- `app/collectors/saas_tool_detect.py` — saas_tool_detect: reachable enterprise-tool fingerprinting (detection only).
- `app/collectors/screenshot.py` — screenshot: gowitness renders each live host (Active -> scope-checked).
- `app/collectors/subdomain_enum.py` — subdomain_enum: wildcard gate, subfinder first, crt.sh fallback, opt-in depth.
- `app/collectors/takeover_check.py` — takeover_check: subdomain-takeover detection via CNAME fingerprints.
- `app/collectors/tech_fingerprint.py` — tech_fingerprint: header + body signature matching (no LLM, no cost).
- `app/collectors/waf_detect.py` — waf_detect: wafw00f first, header/behavior heuristic fallback (passive).
- `app/collectors/wayback_urls.py` — wayback_urls: archived URLs per host (3-tier fallback, passive).
- `app/config.py` — Shared paths + constants. Single place for every filesystem location.
- `app/db.py` — SQLite helpers — one file per project. Explicit, boring, stdlib only.
- `app/desync.py` — Isolated framing-differential detection; timing alone never confirms.
- `app/detection_probes.py` — Bounded, authenticated web probes; no browser execution or exploit chains.
- `app/diff.py` — Scan diffing (Phase 9): NEW / CHANGED / GONE between two scans.
- `app/encoder.py` — Encoder/decoder toolbox: manual payload work plus decode layers reused by scans.
- `app/evidence.py` — Offline per-scan evidence bundles with coverage, provenance and integrity verification.
- `app/evidence_store.py` — Project-local, redacted-before-write immutable evidence and optional FTS5.
- `app/fuzzer/__init__.py` — Intruder-style fuzzing package (Phase 6): ffuf wrapper + wordlists.
- `app/fuzzer/runner.py` — Fuzz job runner (Phase 6): ffuf first, stdlib fallback when ffuf is missing.
- `app/fuzzer/words.py` — Wordlist manager: inventory by vuln class + merge/dedupe for jobs.
- `app/har_import.py` — Fully passive HAR import (decision 17.8).
- `app/http_signals.py` — Bounded HTTP response signals; a denial alone never proves throttling.
- `app/ingestion/__init__.py` — Write-up ingestion package (Phase 7).
- `app/ingestion/batch.py` — Operator-initiated batch ingestion (A8/A9): files in, draft playbooks out.
- `app/ingestion/extractor.py` — Write-up ingestion: raw write-up in, validated Playbook draft out.
- `app/ingestion/miners.py` — Free-corpora miners (16.4): deterministic parsers, never AI, never raw payloads.
- `app/ingestion/offline.py` — Offline assisted extractor (16.3): deterministic write-up parsing, no LLM.
- `app/ingestion/prompts.py` — Fixed prompts for LLM features. The extraction prompt below is verbatim
- `app/ingestion/propose.py` — Model-proposed drafts: schema-validated, denylisted, drafts-only (A10).
- `app/ingestion/provenance.py` — One canonical provenance block and the four machine source prefixes.
- `app/ingestion/safety.py` — Shared Hard Rule 7 safety: the weapon-content denylist and lane gates.
- `app/llm.py` — Shared LLM client (Phase 7 ingestion + Phase 8 chat). OPTIONAL by design.
- `app/mcp_server.py` — MCP server (Phase 8): exposes every tools.py function as an MCP tool.
- `app/models.py` — Pydantic schemas + the Project handle. Every schema goes through Pydantic.
- `app/normalize.py` — Conservative endpoint identities; preserve path case, query and trailing slash.
- `app/notify.py` — Notifications webhook (Phase 9): optional POST on key events, never blocking.
- `app/oast.py` — Opt-in interactsh control client and project-local, redacted correlation.
- `app/playbook_engine.py` — Playbook engine (Phase 2): fixed-schema YAML, hot-reload loader, keyword matcher.
- `app/policy_suite.py` — Independent policy checks on operator-owned disposable canary fixtures.
- `app/prioritization.py` — Explainable local SSVC decisions and bounded graph hypotheses; never executes.
- `app/race.py` — Opt-in single-use canary race harness; shared-budget reservations only.
- `app/raw_http.py` — One bounded HTTP/1 probe per connection, without environment proxies.
- `app/report.py` — Engagement report (Phase 9): one builder, two renderings.
- `app/restart.py` — Self-restart: reload edited code without an operator on the box.
- `app/retest.py` — Phase 17.10 (decision 10) — retest lifecycle for findings.
- `app/role_diff.py` — Role-diff candidates (decision 17.8): crawl A vs crawl B differences.
- `app/runtime.py` — Per-run context, collector outcomes, and shared project execution locks.
- `app/scan.py` — Scan orchestrator: project setup, parallel dependency tiers, DB persistence,
- `app/scheduler.py` — Scheduled re-scanning (Phase 8.5): plain thread + sleep.
- `app/scope.py` — Validated deny-first host/URL policy and redirect-safe target HTTP.
- `app/scope_import.py` — Offline, fail-closed program-scope import previews; never performs network IO.
- `app/security.py` — Local-only by default; opt-in remote access uses HTTP Basic and same-origin writes.
- `app/services.py` — Versioned service identities and conservative migration of historical endpoints.
- `app/sessions.py` — Operator session store (decision 17.8): cookies per role/service, host-locked.
- `app/tech_confidence.py` — Decision 7: confidence-scored technology observations and probe-family gating.
- `app/tools.py` — AI-visible data access (Phase 8): plain functions, clear docstrings.
- `app/watchlist/__init__.py` — Cross-project watchlist package (Phase 5).
- `app/watchlist/store.py` — Global watchlist store: one tiny SQLite file for ALL projects.
- `app/watchlist/sync.py` — Exploit-DB / NVD / CISA KEV / OSV.dev / EPSS sync (Phase 5 + 14.5).
- `app/web.py` — Dashboard core (Phase 3): FastAPI + Jinja2 (+ HTMX via CDN).
- `scripts/build_curriculum_index.py` — Generate curriculum/CURRICULUM_INDEX.md (A1 census + SKILL CARDs).
- `scripts/check.py` — One local verification command: documentation freshness, tests and template syntax.
- `scripts/update_docs.py` — Generate navigation documentation from the current source without importing the app.
- `tests/test_a16_a35_a36.py` — A-16 fail counter/comment, A-35 validation order, A-36 auto_try refusal.
- `tests/test_a19_fallbacks.py` — A-19: in-house SQLi/XSS fallback probes when the binaries are blocked.
- `tests/test_a20_open_redirect.py` — A-20: generic open-redirect probe + discovered-param bridge.
- `tests/test_a21_cors_hygiene.py` — A-21: live-target CORS companion + cookie/CSP/HSTS hygiene checks.
- `tests/test_a22_upload.py` — A-22: two-request file-upload probe (inert marker + fetch-back).
- `tests/test_a23_engine.py` — A-23 / A-24 / A-28 / A-29 engine batch.
- `tests/test_a25_wiring.py` — A-25: stranded playbooks wired + applies_to declarations.
- `tests/test_a27_prefill.py` — A-27: stored sessions prefill the approve path without rendering values.
- `tests/test_a30_markers.py` — A-30: verdict-marker contracts pinned with the adapter snapshot machinery.
- `tests/test_a37_business_logic.py` — A-37: bounded suggest-only price-reflect business-logic lane.
- `tests/test_a38_session_workflow.py` — A-38 / MiMo 2.1-2.3: URL-param fixation probe and invalidation replay.
- `tests/test_a39_a40_ws_token.py` — A-39/A-40: header-class WS token, mandatory WS Origin, opt-in HTTP Origin.
- `tests/test_a41_persistence.py` — A-41: actual cross-process persistence, corruption and recovery admission.
- `tests/test_a6_jwt_controls.py` — A-6 negative twins for generic Bearer middleware and baseline failures.
- `tests/test_a9_a10_a14.py` — A-9 (reproduction draft), A-10 (render/export redaction boundary),
- `tests/test_adapters.py` — Phase 17 decision 6 — adapter contracts: bounded local probes, pinned
- `tests/test_api_specs.py` — Phase 17 decision 9 — API schema import (OpenAPI / GraphQL / .well-known)
- `tests/test_auth_crawl_har.py` — Phase 17 decision 8 — authenticated crawling + role-diff + passive HAR import.
- `tests/test_authz.py` — Real loopback authorization matrix, denial controls and pre-send refusals.
- `tests/test_budget.py` — Real cross-process admission and deterministic cooldown state-machine tests.
- `tests/test_cache_poisoning_probe.py` — cache-poisoning-probe: critical live cache-key probe (operator directive 2026-10-20).
- `tests/test_checks_evidence.py` — A-7/A-8 honest-evidence tests: full tool-log artifacts + structured fields.
- `tests/test_curriculum_index.py` — Curriculum census/card regression tests (A1).
- `tests/test_desync.py` — Bounded framing checks: inert controls, admission, isolation and honest coverage.
- `tests/test_detection_probes.py` — Regression controls for the live-lab detection gaps; no external network.
- `tests/test_encoder.py` — Encoder toolbox tests: codec round-trips, scan reuse, web UI and CLI.
- `tests/test_evidence.py` — Evidence acceptance: secrets before disk, immutable hashes, retention and failure modes.
- `tests/test_framework_training.py` — Framework-training ingestion rollout.
- `tests/test_integration.py` — Local HTTP, persistence, evidence and lifecycle regression tests; no remote traffic.
- `tests/test_lab_training_ground_truth.py` — Decision 17.11 acceptance tests: the training-lab ground-truth stage.
- `tests/test_lfi_probe.py` — A-18: fuzz-hit class bridge + bounded lfi/path-traversal reflect probe.
- `tests/test_oast.py` — OAST protocol interoperability fixture, consent, privacy and correlation.
- `tests/test_phase14.py` — Phase 14 detection-depth tests: one class per sub-section, offline fixtures only.
- `tests/test_phase16.py` — Phase 16 skill-system tests (16.1: schema v2 + filters + dual-dir loader).
- `tests/test_phase17.py` — Phase 17 regressions: real loopback evidence plus explicit negative controls.
- `tests/test_policy_suite.py` — Policy suite branch controls, cleanup, redaction and bounded execution.
- `tests/test_prioritization.py` — Pinned SSVC, feed freshness and graph hypotheses never imply execution.
- `tests/test_race.py` — Race detection acceptance, real parallel sends and atomic budget admission.
- `tests/test_regressions.py` — Offline regressions. No remote target traffic and no writes to engagement databases.
- `tests/test_restart.py` — Self-restart (app/restart.py + app/_restart_worker.py): command
- `tests/test_retest_report.py` — Phase 17 decision 10 — retest lifecycle and report templates.
- `tests/test_scan_session.py` — Session-bound scan pipeline (operator directive: wire sessions into scans).
- `tests/test_scope_policy.py` — Deny-first URL/path policy and offline import acceptance.
- `tests/test_services.py` — Schema-v3 migration, rollback, service isolation and event accounting.
- `tests/test_signal_overrides.py` — Deterministic signal overrides (operator directive, 2026-10-21).
- `tests/test_ssrf_xxe.py` — A-17: SSRF/XXE OAST-assisted probes.
- `tests/test_step8_completion.py` — STEP8 negative controls: policy claims, authenticated replay and remote-mode edges.
- `tests/test_step8_operations.py` — Local diagnostics and operator tool-layout regression tests.
- `tests/test_tech_confidence.py` — Phase 17 decision 7 — confidence-scored tech observations and probe-family

## Routes

- `GET /` → `app/web.py:523` / `create_app.index`
- `GET /projects` → `app/web.py:529` / `create_app.projects`
- `POST /projects` → `app/web.py:534` / `create_app.create_project`
- `GET /projects/{name}` → `app/web.py:545` / `create_app.project_detail`
- `GET /projects/{name}/scope/import` → `app/web.py:563` / `create_app.scope_import_form`
- `POST /projects/{name}/scope/import` → `app/web.py:570` / `create_app.scope_import_submit`
- `POST /projects/{name}/schedule` → `app/web.py:601` / `create_app.set_project_schedule`
- `GET /start` → `app/web.py:614` / `create_app.start_form`
- `POST /start` → `app/web.py:621` / `create_app.start_parse`
- `GET /projects/{name}/scan` → `app/web.py:644` / `create_app.new_scan_form`
- `POST /projects/{name}/scan` → `app/web.py:691` / `create_app.start_scan_with_fuzz`
- `POST /projects/{name}/preview` → `app/web.py:768` / `create_app.scan_preview`
- `GET /projects/{name}/scans/{scan_id}/live` → `app/web.py:812` / `create_app.live_view`
- `GET /api/projects/{name}/scans/{scan_id}/status` → `app/web.py:823` / `create_app.scan_status`
- `GET /api/projects/{name}/scans/{scan_id}/findings` → `app/web.py:831` / `create_app.scan_findings`
- `WEBSOCKET /ws/projects/{name}/scans/{scan_id}` → `app/web.py:843` / `create_app.scan_ws`
- `GET /projects/{name}/screenshots` → `app/web.py:866` / `create_app.screenshots_page`
- `GET /projects/{name}/screenshots/{fname}` → `app/web.py:877` / `create_app.screenshot_file`
- `GET /projects/{name}/graph` → `app/web.py:897` / `create_app.graph_view`
- `GET /api/projects/{name}/graph` → `app/web.py:905` / `create_app.graph_data`
- `GET /projects/{name}/findings` → `app/web.py:922` / `create_app.findings`
- `GET /projects/{name}/findings/{finding_id}` → `app/web.py:985` / `create_app.finding_detail`
- `POST /projects/{name}/findings/{finding_id}/lifecycle` → `app/web.py:995` / `create_app.finding_lifecycle`
- `GET /projects/{name}/suggestions` → `app/web.py:1071` / `create_app.suggestions`
- `POST /projects/{name}/suggestions/{match_id}/exclude` → `app/web.py:1095` / `create_app.exclude_save`
- `POST /projects/{name}/suggestions/{match_id}/reject` → `app/web.py:1120` / `create_app.reject_match`
- `GET /projects/{name}/suggestions/{match_id}/approve` → `app/web.py:1141` / `create_app.approve_form`
- `POST /projects/{name}/suggestions/{match_id}/approve` → `app/web.py:1166` / `create_app.approve_run`
- `POST /projects/{name}/suggestions/{match_id}/manual` → `app/web.py:1253` / `create_app.manual_verdict`
- `GET /projects/{name}/oast` → `app/web.py:1280` / `create_app.oast_page`
- `POST /projects/{name}/oast` → `app/web.py:1295` / `create_app.oast_action`
- `GET /projects/{name}/sessions` → `app/web.py:1329` / `create_app.sessions_page`
- `POST /projects/{name}/sessions` → `app/web.py:1341` / `create_app.sessions_action`
- `GET /projects/{name}/api-specs` → `app/web.py:1420` / `create_app.api_specs_page`
- `POST /projects/{name}/api-specs` → `app/web.py:1429` / `create_app.api_specs_action`
- `GET /projects/{name}/advanced` → `app/web.py:1481` / `create_app.advanced_page`
- `POST /projects/{name}/advanced` → `app/web.py:1489` / `create_app.advanced_action`
- `GET /projects/{name}/evidence` → `app/web.py:1516` / `create_app.evidence_page`
- `GET /projects/{name}/evidence/{identifier}` → `app/web.py:1530` / `create_app.evidence_detail`
- `POST /projects/{name}/evidence` → `app/web.py:1542` / `create_app.evidence_action`
- `GET /projects/{name}/priorities` → `app/web.py:1563` / `create_app.priorities_page`
- `POST /projects/{name}/priorities` → `app/web.py:1571` / `create_app.priorities_action`
- `GET /watchlist` → `app/web.py:1588` / `create_app.watchlist_page`
- `POST /watchlist/sync` → `app/web.py:1607` / `create_app.watchlist_sync`
- `GET /api/watchlist/status` → `app/web.py:1647` / `create_app.watchlist_status`
- `POST /watchlist/alerts/{alert_id}/ack` → `app/web.py:1652` / `create_app.watchlist_ack`
- `GET /projects/{name}/fuzzer` → `app/web.py:1662` / `create_app.fuzzer_page`
- `POST /projects/{name}/fuzzer/presets` → `app/web.py:1676` / `create_app.preset_create`
- `POST /projects/{name}/fuzzer/presets/{preset_id}/delete` → `app/web.py:1731` / `create_app.preset_delete`
- `POST /projects/{name}/fuzzer` → `app/web.py:1738` / `create_app.fuzzer_start`
- `POST /projects/{name}/fuzzer/lfi-sweep` → `app/web.py:1822` / `create_app.fuzzer_lfi_sweep`
- `GET /projects/{name}/fuzzer/jobs/{job_id}` → `app/web.py:1845` / `create_app.fuzz_job_page`
- `GET /api/projects/{name}/fuzzer/jobs/{job_id}/status` → `app/web.py:1856` / `create_app.fuzz_job_status`
- `WEBSOCKET /ws/projects/{name}/fuzzer/jobs/{job_id}` → `app/web.py:1870` / `create_app.fuzz_job_ws`
- `GET /playbooks` → `app/web.py:1900` / `create_app.playbook_library`
- `GET /playbooks/import` → `app/web.py:1933` / `create_app.import_form`
- `POST /playbooks/import` → `app/web.py:1942` / `create_app.import_run`
- `POST /playbooks/import-offline` → `app/web.py:2008` / `create_app.import_offline_run`
- `POST /playbooks/save-raw` → `app/web.py:2063` / `create_app.save_raw`
- `POST /playbooks/save-form` → `app/web.py:2092` / `create_app.playbook_draft_save`
- `GET /playbooks/{playbook_id}` → `app/web.py:2121` / `create_app.playbook_view`
- `POST /playbooks/{playbook_id}/reject` → `app/web.py:2139` / `create_app.playbook_reject`
- `GET /playbooks/{playbook_id}/edit` → `app/web.py:2169` / `create_app.playbook_edit_form`
- `POST /playbooks/{playbook_id}/edit` → `app/web.py:2183` / `create_app.playbook_edit_save`
- `GET /projects/{name}/diff` → `app/web.py:2216` / `create_app.diff_view`
- `GET /projects/{name}/report` → `app/web.py:2239` / `create_app.report_view`
- `GET /projects/{name}/report.md` → `app/web.py:2249` / `create_app.report_markdown`
- `GET /projects/{name}/report.csv` → `app/web.py:2259` / `create_app.report_csv`
- `GET /projects/{name}/report-jira.csv` → `app/web.py:2271` / `create_app.report_jira_csv`
- `GET /chat` → `app/web.py:2287` / `create_app.chat_form`
- `GET /api/projects/{name}/ai/actions` → `app/web.py:2304` / `create_app.ai_actions`
- `POST /chat` → `app/web.py:2309` / `create_app.chat_run`
- `GET /tools/encoder` → `app/web.py:2366` / `create_app.encoder_form`
- `POST /tools/encoder` → `app/web.py:2374` / `create_app.encoder_run`
- `POST /api/encode` → `app/web.py:2392` / `create_app.encode_api`
- `GET /system/budgets` → `app/web.py:2415` / `create_app.system_budgets`
- `POST /system/budgets` → `app/web.py:2420` / `create_app.configure_budget`
- `GET /system` → `app/web.py:2431` / `create_app.system_page`
- `POST /system/restart` → `app/web.py:2440` / `create_app.system_restart`

## Collectors: dependencies and binaries

| Collector | Dependencies | Binaries / Python modules |
|---|---|---|
| `subdomain_enum` | — | subfinder (fallback: crt.sh), alterx (deep), gotator (deep), dnsx (resolve tier) |
| `github_recon` | — | git, gitleaks, noseyparker |
| `live_hosts` | subdomain_enum | httpx (fallback: python probe) |
| `dns_enum` | subdomain_enum | dnsx (fallback: socket) |
| `crawler` | subdomain_enum | hakrawler (parallel engine), katana (parallel engine; fallback: python crawler) |
| `tech_fingerprint` | subdomain_enum | httpx -td (optional tier) |
| `waf_detect` | subdomain_enum | wafw00f (fallback: header heuristic) |
| `cloud_storage_recon` | subdomain_enum | Python / API |
| `takeover_check` | subdomain_enum | py:dnspython (python package) |
| `graphql_detect` | subdomain_enum | Python / API |
| `cdn_detect` | live_hosts | Python / API |
| `js_analysis` | crawler | katana (JS-endpoint tier) |
| `param_discovery` | crawler | arjun (fallback: built-in miner) |
| `port_scan` | cdn_detect | naabu, nmap (fallback: stdlib connect scan) |

## Environment variables

- `GITHUB_TOKEN` → `app/collectors/github_actions_audit.py`
- `GITHUB_TOKEN` → `app/collectors/github_recon.py`
- `GITHUB_TOKEN` → `app/collectors/osint_dorks.py`
- `LLM_API_BASE` → `app/config.py`
- `LLM_API_KEY` → `app/config.py`
- `LLM_MODEL` → `app/config.py`
- `LOCALAPPDATA` → `app/collectors/nuclei_scan.py`
- `NOTIFY_ON` → `app/notify.py`
- `NOTIFY_WEBHOOK_URL` → `app/notify.py`
- `NVD_API_KEY` → `app/watchlist/sync.py`
- `PROGRAMFILES` → `app/collectors/nuclei_scan.py`
- `UDJAT_ACCESS_TOKEN` → `app/security.py`
- `UDJAT_DEEP_ENUM` → `app/collectors/subdomain_enum.py`
- `UDJAT_DISABLE_SCHEDULER` → `app/web.py`
- `UDJAT_HOST` → `app/web.py`
- `UDJAT_REQUIRE_ORIGIN` → `app/security.py`
- `UDJAT_TOOLS_ROOT` → `app/config.py`
- `UDYAT_FULL_PORTS` → `app/collectors/port_scan.py`
- `UDYAT_NMAP_VULN` → `app/collectors/port_scan.py`

## Database schema (base tables; later ALTER migrations are in app/db.py)

```sql
CREATE TABLE IF NOT EXISTS project_meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY,
  hostname TEXT NOT NULL UNIQUE,
  parent_domain TEXT NOT NULL,
  is_root BOOLEAN DEFAULT 0,
  status TEXT,
  first_seen_scan_id INTEGER REFERENCES scans(id),
  last_seen_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS endpoints (
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id),
  path TEXT NOT NULL,
  method TEXT,
  source TEXT,
  first_seen_scan_id INTEGER REFERENCES scans(id),
  last_seen_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS tech_stack (
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id),
  software_name TEXT NOT NULL,
  version TEXT,
  cpe TEXT,
  detection_source TEXT,
  detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  host_id INTEGER REFERENCES hosts(id),
  endpoint_id INTEGER REFERENCES endpoints(id),
  category TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  raw_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relationships (
  id INTEGER PRIMARY KEY,
  source_host_id INTEGER REFERENCES hosts(id),
  target_host_id INTEGER REFERENCES hosts(id),
  relation_kind TEXT NOT NULL,
  evidence TEXT,
  scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS playbook_matches (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER REFERENCES findings(id),
  playbook_id TEXT NOT NULL,
  status TEXT NOT NULL,
  approved_by TEXT,
  approved_at TEXT,
  result TEXT,
  tech_snapshot TEXT              -- 16.2: host tech signature at execution (dedup)
);

CREATE TABLE IF NOT EXISTS scan_diffs (
  id INTEGER PRIMARY KEY,
  finding_value TEXT NOT NULL,
  change_type TEXT NOT NULL,            -- new | changed | gone
  detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fuzz_jobs (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  mode TEXT NOT NULL,                   -- single | cluster
  keyword1 TEXT NOT NULL,               -- FUZZ
  keyword2 TEXT,                        -- FUZZ2 or NULL
  lists1 TEXT NOT NULL,                 -- JSON array of library names merged
  lists2 TEXT,                          -- JSON array or NULL
  rate INTEGER NOT NULL,
  engine TEXT,                          -- ffuf | python-fallback
  status TEXT NOT NULL,                 -- running | done | failed
  approved_by TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  hits INTEGER DEFAULT 0,
  suggestions INTEGER DEFAULT 0,
  recursion_depth INTEGER NOT NULL DEFAULT 2,
  content_check TEXT
);

CREATE TABLE IF NOT EXISTS scan_checkpoints (
  scan_id INTEGER NOT NULL REFERENCES scans(id),
  collector_name TEXT NOT NULL,
  status TEXT NOT NULL,                 -- done
  started_at TEXT,                      -- Phase 10: set at tier submit (nullable for old rows)
  finished_at TEXT NOT NULL,
  UNIQUE(scan_id, collector_name)
);

-- 16.2 skill feedback (per-project — never queried cross-project, same
-- reason the watchlist exists as a separate global index).
CREATE TABLE IF NOT EXISTS playbook_stats (
  playbook_id TEXT NOT NULL,
  tech_key TEXT NOT NULL DEFAULT 'overall',
  suggested INTEGER NOT NULL DEFAULT 0,
  executed INTEGER NOT NULL DEFAULT 0,
  confirmed INTEGER NOT NULL DEFAULT 0,
  rejected INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT,
  PRIMARY KEY (playbook_id, tech_key)
);

CREATE TABLE IF NOT EXISTS playbook_experience (
  id INTEGER PRIMARY KEY,
  playbook_id TEXT NOT NULL,
  tech TEXT,
  marker TEXT,                          -- from REDACTED evidence only, capped
  first_seen TEXT NOT NULL,
  times INTEGER NOT NULL DEFAULT 1
);
```

## templates

- `templates/advanced.html`
- `templates/api_specs.html`
- `templates/approve.html`
- `templates/base.html`
- `templates/chat.html`
- `templates/check_result.html`
- `templates/diff.html`
- `templates/encoder.html`
- `templates/evidence.html`
- `templates/finding_detail.html`
- `templates/findings.html`
- `templates/fuzz_job.html`
- `templates/fuzzer.html`
- `templates/graph.html`
- `templates/import.html`
- `templates/live.html`
- `templates/matrix_preview.html`
- `templates/new_scan.html`
- `templates/oast.html`
- `templates/playbook_form.html`
- `templates/playbook_view.html`
- `templates/playbooks.html`
- `templates/preview.html`
- `templates/priorities.html`
- `templates/project_detail.html`
- `templates/projects.html`
- `templates/report.html`
- `templates/scope_import.html`
- `templates/screenshots.html`
- `templates/sessions.html`
- `templates/start.html`
- `templates/suggestions.html`
- `templates/system.html`
- `templates/watchlist.html`

## playbooks

- `playbooks/authorization-matrix.yaml`
- `playbooks/cache-poisoning-probe.yaml`
- `playbooks/command-injection-probe.yaml`
- `playbooks/cors-live-probe.yaml`
- `playbooks/dalfox-xss-probe.yaml`
- `playbooks/encoding-oracle-probe.yaml`
- `playbooks/file-upload-probe.yaml`
- `playbooks/graphql-introspection-exposure.yaml`
- `playbooks/heartbleed-weak-ssl.yaml`
- `playbooks/http-methods-xst.yaml`
- `playbooks/http-smuggling-probe.yaml`
- `playbooks/iis-shortname-enum.yaml`
- `playbooks/jwt-alg-none-bypass.yaml`
- `playbooks/lfi-canary-probe.yaml`
- `playbooks/lfi-traversal-probe.yaml`
- `playbooks/login-throttle-probe.yaml`
- `playbooks/oauth-redirect-uri-check.yaml`
- `playbooks/open-redirect-probe.yaml`
- `playbooks/otp-rate-limit-check.yaml`
- `playbooks/password-spray-check.yaml`
- `playbooks/price-tamper-reflect.yaml`
- `playbooks/role-page-access-probe.yaml`
- `playbooks/session-fixation-check.yaml`
- `playbooks/session-invalidation-replay.yaml`
- `playbooks/shellshock-cgi-probe.yaml`
- `playbooks/sqlmap-injection-probe.yaml`
- `playbooks/ssrf-oob-probe.yaml`
- `playbooks/ssti-probe.yaml`
- `playbooks/stored-markup-probe.yaml`
- `playbooks/timing-attack-user-enum.yaml`
- `playbooks/transport-hygiene-check.yaml`
- `playbooks/weak-session-id-probe.yaml`
- `playbooks/xxe-oob-probe.yaml`

## wordlists

- `wordlists/backups/backups.txt`
- `wordlists/dirs/dirs.txt`
- `wordlists/lfi/lfi.txt`
- `wordlists/params/params.txt`
- `wordlists/sqli/sqli.txt`
- `wordlists/xss/xss.txt`
