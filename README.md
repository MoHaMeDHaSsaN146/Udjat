# Udjat

Local reconnaissance and pentest workspace: FastAPI dashboard, dependency-based parallel collectors, SQLite projects, playbook suggestions, fuzzing, diffs, reports and a CVE watchlist.

**Operator guide:** [English](docs/USAGE.md) · [العربية](docs/USAGE.ar.md)

## Start here

- `docs/PROJECT_PROFILE.md`: الصورة الكبيرة للبرنامج، حدوده، وتدفّق العمل.
- `docs/REQUIREMENTS.md`: المتطلبات الوظيفية وغير الوظيفية وقواعد الأمان.
- `docs/EDITING_GUIDE.md`: دليل التعديل والاختبار والـcommit.
- `docs/README.md`: index of the docs directory (current maps vs dated round reports).
- `docs/PROGRAM_MAP.md`: architecture, data flow, scope policy and AI maintenance instructions (Arabic).
- `docs/CODE_MAP.md`: generated file navigation, collector dependencies/tools, routes, environment variables and base DB schema.
- `docs/FUNCTION_INDEX.md`: generated function/method signatures and current line numbers.
- `AGENTS.md`: repository-specific implementation rules.

## Install and run

Use Python 3.11 or newer on Kali/Debian. **Windows is edit-only**; never run the application, tests, scans or a local preview there — use Kali as described in `AGENTS.md`.

```bash
cd /path/to/Udjat
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m app.web
```

Open `http://127.0.0.1:8000`. The direct launcher binds loopback and validates Host/Origin. The Kali wrapper `scripts/kali/run.sh` has its own host/token defaults; review it before using any non-loopback network. For authenticated remote use, set `UDJAT_ACCESS_TOKEN`, set `UDJAT_HOST` deliberately, and use HTTPS through your deployment proxy or an SSH tunnel. HTTP Basic username is `operator`; the password is the token. Do not put tokens in source control.

The **System** page (`/system`) restarts the server in place: it respawns with the exact command it was launched with and the fresh interpreter reloads edited Python sources, so code changes never need a manual kill/start on the box. The restart is refused while scans or fuzz jobs are running unless the operator ticks force. Both `python -m app.web` and uvicorn launches are handled.

`UDJAT_DISABLE_SCHEDULER=1` disables the background scheduler for testing. Optional integrations use `GITHUB_TOKEN`, `UDJAT_NVD_API_KEY` (legacy `NVD_API_KEY` is still read), `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL`, `NOTIFY_WEBHOOK_URL` and `NOTIFY_ON`; see the generated code map for consumers. NVD key handling, the 6-second/50-per-30-second limits, the two-hour floor and the required attribution are in `docs/NVD-FEED.md`. LLM settings are optional for recon.

```text
python -m app --list-collectors
python -m app --target example.test --collectors crawler --dry-run
python -m app --target example.test --collectors crawler --perf-profile balanced
python -m app --project example-test --resume 1
```

Use the actual project name shown by the CLI/dashboard when resuming. A new scan records its collector selection, scope, worker count and nuclei settings. Resume restores that configuration and skips successful checkpoints; a changed scope requires a new scan. Legacy scans without saved settings require an explicit collector list. Nuclei remains opt-in. `auto_try` is metadata only; suggestions do not automatically execute checks.

## Setup على Kali

تعليمات من الصفر لجهاز Kali جديد (بدون أي مسار أو IP خاص بجهاز المؤلف). النسخة
المفصّلة ببوابات القبول خطوة بخطوة في `docs/KALI-SETUP.md`.

**المتطلبات:** Kali 2023+ أو أي Debian حديث، Python 3.11+، git، و`pip`. لو هتشغّل
طبقة المتصفح: مساحة ~400MB لـChromium. لو هتقيس PracticeA: PracticeA + MariaDB شغالين محليًا
(أو أي نسخة PracticeA على الشبكة) — الافتراضي في الأوامر تحت `http://127.0.0.1:8081`.

```bash
git clone <repo-url> udjat && cd udjat
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements.txt
python -m pip install -r requirements.lock         # نسخة مثبّتة من بيئة Kali المُختبرة (بديل requirements.txt)
python -m pip install -r requirements-dev.txt      # للاختبارات فقط
python -m playwright install --with-deps chromium  # طبقة المتصفح فقط
```

### الأدوات الخارجية (binaries)

`pip install` لوحده مبيجيبش أدوات الفحص — دول برامج منفصلة بيشغّلها البرنامج
كـsubprocess. البرنامج **مش بيموت** لو واحدة ناقصة: الكوليكتر اللي محتاجها
بيتخطّى ويتسجل، لكن التغطية بتقل. للتأكد من اللي متسطّب فعلاً:

```bash
python -m app.cli --doctor        # يرجع exit code غير صفري لو في أداة ناقصة
```

**Go (ProjectDiscovery وغيرها)** — بعدها ضيف مسار الـbinaries:

```bash
export PATH="$PATH:$(go env GOPATH)/bin"
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/alterx/cmd/alterx@latest
go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest
go install github.com/hakluke/hakrawler@latest
go install github.com/hakluke/hakoriginfinder@latest
go install github.com/Josue87/gotator@latest
go install github.com/sensepost/gowitness@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/gitleaks/gitleaks/v8@latest
nuclei -ut                        # قوالب nuclei (مطلوبة قبل nuclei_scan)
```

**pip** (نفس الـvenv أو `pipx`):

```bash
pip install arjun waymore waybackurls wafw00f theHarvester gato smuggler
```

**apt (Kali/Debian):**

```bash
sudo apt install -y nmap sqlmap commix exploitdb seclists libimage-exiftool-perl
```

**noseyparker** (Rust، مش Go): نزّل الـrelease binary من
`github.com/praetorian-inc/noseyparker/releases` وخلّيه على الـPATH.

| المرحلة | الأداة | لو ناقصة |
|---|---|---|
| `subdomain_enum` | subfinder, alterx, gotator, dnsx | الاستب-دومين بيتخطّى جزئيًا |
| `live_hosts` / `tech_fingerprint` | httpx (ProjectDiscovery، مش مكتبة Python) | مفيش فحص حياة/بصمة |
| `dns_enum` / `dns_recon` | dnsx, asnmap | سجلات DNS/ASN أقل |
| `port_scan` | naabu, nmap | مفيش بورتات/خدمات |
| `crawler` / `js_analysis` | hakrawler, katana | زحف أضعف (فيه fallback بـhttpx) |
| `param_discovery` | arjun | مفيش اكتشاف باراميترات |
| `waf_detect` | wafw00f | مفيش بصمة WAF |
| `nuclei_scan` | nuclei + `nuclei -ut` | مفيش قوالب nuclei |
| `wayback_urls` | waymore أو waybackurls | مفيش روابط أرشيف |
| `screenshot` | gowitness | مفيش سكرين شوتس |
| `osint_emails` / `osint_metadata` | theHarvester, exiftool | OSINT أقل |
| `cdn_bypass` | hakoriginfinder | مفيش أصل خلف CDN |
| `github_recon` | git, gitleaks, noseyparker | فحص GitHub أضعف |
| `github_actions_audit` | gato | مفيش تدقيق Actions |
| الفزر | ffuf + `seclists` | مفيش fuzzing |
| checks: sqlmap/dalfox/commix/smuggler | sqlmap, dalfox, commix, `smuggler.py` | الـcheck بيوقف عند الاقتراح |
| `searchsploit` (watchlist) | exploitdb | مفيش مزامنة Exploit-DB |
| طبقة المتصفح | Chromium عبر Playwright | `browser_*` مش هيشتغل |


**التشغيل:**

```bash
python -m app.web                                  # داشبورد على http://127.0.0.1:8000
python -m app.cli --target example.test --collectors crawler --dry-run
python -m app.cli --target example.test --collectors crawler --perf-profile low
python -m app.browser --list-detectors
```

**الاختبارات (بدون أي هدف حي):**

```bash
PYTHONPATH="$PWD:$PWD/tests" python -m unittest discover -s tests
PYTHONPATH="$PWD:$PWD/tests" python -m unittest discover -s tests -p 'test_quote_*.py'
```

**تشغيل على هدف حي (PracticeC.shop أو غيره):** المسح العادي GET-only. أي
mutation لازم يتفعّل صراحةً:

```bash
# read-only
python -m app.cli --target PracticeC.shop --project gj-live     --collectors live_hosts,tech_fingerprint,crawler,crawl_modes,js_analysis     --perf-profile low

# mutation: لازم policy + scope + سطر تأكيد في الـstderr، وكل قرار في data/mutations.jsonl
UDJAT_MUTATION_POLICY=allow UDJAT_MUTATION_SCOPE=PracticeC.shop UDJAT_MUTATION_LOG=data/mutations.jsonl python <script>
```

`UDJAT_MUTATION_POLICY` الافتراضي `deny`. `ask` بيطبع الطلب وبينتظر `yes` على
الترمينال. الاستثناء الوحيد التلقائي هو loopback (fixtures/labs محلية)؛
`UDJAT_MUTATION_POLICY=deny` الصريح بيلغيه. **مفيش default مفتوح لأي هدف حي.**

**تحذيرات التشغيل الحي:** الـscope بيحدد الـhosts المسموحة بس، **مش البورت** —
الهدف على بورت غير 80/443 محتاج دورة `port-aware targets` (مسجّلة في
`REPORT-2026-10-29-round11.md §5`). خلّي pacing منخفض، راقب 429/403 ووقف فورًا،
وما تشغّلش أي playbook بيكتب على هدف مش بتاعك.

## Scope and concurrency

`.scope` supports `example.test` (root and subdomains), `=example.test` (exact host), `*.example.test` (subdomains only), IPs and CIDRs. `*` explicitly permits all hosts; the default is restricted to the target. CIDR matching is supported in scope rules, but subnet enumeration is not implemented: use individual host targets. URL input tracks the host; it is not a guarantee of service-specific port coverage.

Independent collectors run concurrently within dependency tiers: low=2, balanced=4, max=8 workers. Dependent tiers wait for persisted results. Scans/fuzz jobs on the same project serialize through a shared OS lock; different projects can overlap. Collector worker count is not a global HTTP request-rate limit.

The crawler runs hakrawler and katana concurrently per host, then merges their paths before emitting rows. Missing/incompatible tools use a bounded Python crawler when neither external engine succeeds. The Python fallback follows links and sitemap locations, capped at 40 pages per host, depth 2 and 30 hosts. This is not equivalent to browser-driven coverage.

Directory fuzz hits merge into the same endpoint records. Identity retains host, path case, query values/order, trailing slash and method; fragments and percent-encoded unreserved characters normalize. Sources and additional observations remain attached. HTTP/HTTPS and service ports are not separate endpoint identities in the current schema. Existing historical records are preserved.

Collectors that fail or report degraded coverage produce `partial`, with diagnostics, rather than a clean `done`. Review coverage and raw evidence before treating an empty result as meaningful. Cloud storage candidates outside explicit scope are skipped and counted.

## Evidence bundle (added for engagement handoff)

```text
python -m app.evidence --project PROJECT --scan 1 --output evidence-1.zip
python -m app.evidence --verify evidence-1.zip
```

The bundle contains the selected scan's findings, playbook check results, collector checkpoints, saved settings and execution-time Python/source fingerprints. It uses a consistent DB snapshot, refuses to overwrite archives, and provides SHA-256 verification. It does not execute probes. Raw findings can include sensitive engagement data; inspect before sharing. Hashes detect corruption, not authorship. Legacy scans lack execution-time provenance; fuzz-only scans may have no collector checkpoints. These absences are explicit.

## Encoder toolbox (manual + scan-time decoding)

```text
python -m app.encoder --list
python -m app.encoder --codec base64 --decode "RlVaWg=="
```

The dashboard page `/tools/encoder` (form) and `POST /api/encode` (JSON
`{codec, direction, text, key}`) expose the same pure-local codecs: URL,
form, double-URL, HTML entities, base64, base64url, hex, ROT13, unicode
escapes, UTF-16LE+base64 (PowerShell `-EncodedCommand` style), gzip+base64
and single-byte XOR (hex output, needs a key). JWT is decode/inspect-only;
nothing here mints tokens or strips signatures. Inputs over 200,000 chars
are refused. The same decoders run inside scans: the JS secret scan also
matches over bounded decode variants (whole-body layers plus individually
decoded base64/hex blobs), and the JWT check helpers share the
implementation — decoding is inspection, never execution.

## Free model options (optional, ingestion-first)

The two LLM features (write-up ingestion + AI chat) share one config and
work against any OpenAI-compatible endpoint — no code change needed:

```powershell
$env:LLM_API_BASE = "http://localhost:11434/v1"  # free local Ollama (private, recommended)
$env:LLM_MODEL = "llama3.1"
# or OpenRouter :free / Google AI Studio / Groq free plan — same vars, key required
$env:LLM_API_BASE = "https://openrouter.ai/api/v1"
$env:LLM_API_KEY = "<key>"
$env:LLM_MODEL = "<a :free model id>"
```

Terms confirmed 2026-10-16 (re-verify live — they change): OpenRouter
`:free` = 20 req/min + 50 req/day (1,000/day after $10 credits, key, no
card); Google AI Studio = real free tier, per-model limits shown live
in its console; Groq = free plan with per-model limits on its console
page. Cerebras deliberately omitted (trial credit only, per official
docs). Privacy rule: ingestion sends only your pasted public write-up
text, so external free tiers are fine for it; the Chat reads real
engagement data, so pointing Chat outward stays your explicit decision.
Chat also needs a function-calling-capable model; plain ingestion works
on any chat model.

## Target Map and safe active checks

Open a project and choose **Target Map** (`/projects/<name>/target-map`). The
page reads only what collectors already stored in that project's database; it
sends no target requests and does not guess endpoints or WebSocket events. The
root is the origin, child nodes are the discovered path hierarchy, and the
colored/marked nodes distinguish pages, APIs, GraphQL, WebSockets, static or
exposed files, findings, and authenticated-only observations.

Click a node for the side panel with its methods, findings/suggestions, forms,
parameters and stored evidence. Use the type checkboxes, **findings only**, and
search box to filter; **Fit** restores the view. A WebSocket node is shown only
when an endpoint was discovered, and event names appear only when evidence
stored them. The map can therefore legitimately show zero WebSocket nodes on a
target where no channel was captured.

**Active checks** (`/projects/<name>/active-web`) currently separates 12 safe
GET/read-only checks from 3 gated POST/session checks. The new safe check is a
GET-only GraphQL introspection probe; it records a type count and short preview,
never the schema body. The safe set runs in every default scan; the gated set
still requires mutation policy `allow` plus explicit scope. The page/API let you
enable or disable individual checks, run one manually, and read the per-scan
history. `active_web` as a whole remains opt-in for the complete capability set.
In the recorded PracticeC scan 4, the then-current 11-check safe set produced
**14 findings** without selecting any collector; that historical evidence is not
rewritten by the new check. See `PROGRESS.md` for the exact breakdown and
limitations.

## Maintain and verify

```text
python scripts/update_docs.py
python scripts/check.py
```

The check command rejects stale generated docs, runs the regression suite with local fixtures and compiles every Jinja template. Tests disable scheduling and use temporary project databases in `.test-work`; they do not scan remote targets. Every AI/code change must update the architecture guide if needed, update `PROGRESS.md`, regenerate indexes and run checks. Documentation updates are tied to code changes, not a background timer.

Adapters for external tools are not certified by mocked tests. Verify installed versions and behavior on a local or explicitly authorized lab before relying on a production engagement. The current verification did not run hakrawler, katana, ffuf, nuclei, gato or noseyparker binaries.


## Local tool diagnostics and STEP8 workflows

`python -m app.cli --doctor` probes installed tool help using each registered contract's exact arguments (including hakoriginfinder `-help`). It sends no target requests, records local help snapshots, and returns a nonzero exit status when tools are missing or incompatible. It does not certify live compatibility. Run it from your Udjat environment on Kali as well.

Set `UDJAT_TOOLS_ROOT="$HOME/Desktop/Tools"` before starting the application to change the smuggler fallback lookup and install hints. PATH takes priority; the default remains `~/tools`. This variable does not install tools or modify PATH. Adapter disable decisions persist in ignored `data/adapter_disabled.sqlite3`; a safe contract preflight clears that adapter, while corrupted state blocks registered adapters until repaired.

Remote browser WebSockets use an HttpOnly, SameSite=Strict WS-only credential derived from the access token; HTTPS responses add Secure. WebSocket handshakes always require a same-origin `Origin` header, including authenticated and loopback clients. `UDJAT_REQUIRE_ORIGIN=1` additionally rejects missing Origin on HTTP write requests; HTTP clients keep their existing default. Cross-origin requests are refused in both modes. Repeated bad authentication is limited per peer, in memory. Proxy deployments must preserve the intended scheme and client identity.

The session invalidation check needs distinct old/new cookies and an operator-created private `protected_marker`. It compares anonymous, fresh and old sessions (three GETs) after you perform the account change. HTTP 200 alone is not evidence of session validity. Price reflection stays an inconclusive candidate until independently verified; no checkout or account mutation is performed. For SPA authentication, use the passive HAR import on the sessions page.
