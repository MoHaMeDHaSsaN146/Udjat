# PROGRESS.md — Udjat build log

> اقرأ `AGENTS.md` أولًا (الخطة الثابتة)، ثم هذا الملف (الحالة الحالية)، قبل أي شغل في أي session.

## Phase 10 — Speed & parallel orchestration — DONE (2026-10-15)

**اتعمل (بالترتيب المطلوب):**
- 10.1: `await asyncio.sleep` في `scan_ws` + `fuzz_job_ws` + إزالة استدعاء
  `_scan_snapshot` المكرر. تدقيق AST كامل: لا يوجد `time.sleep` آخر داخل أي
  `async def` في المشروع (thread sleeps في checks/fuzzer/param/sync كما هي).
- 10.2: `COLLECTOR_DEPS` حرفيًا + Kahn tiers + ThreadPoolExecutor لكل tier +
  `as_completed`. نفس دوال COLLECTORS ونفس عقد on_item. إصلاح سباق
  hosts-UNIQUE (retry في upsert_host) + fallbacks الـ liveness أصبحت كل
  الـ hosts المعروفة (كانت root-only = تغطية غير حتمية تحت التزامن).
  Resumption كما هي (skip قبل submit الـ tier).
- 10.3: `PERF_PROFILES` حرفيًا + `--perf-profile` + select في الفورم (يُمرر
  للـ thread). الـ profile اختيار كل فحص، لا إعداد global.
- 10.4: `dry_run()` + `COLLECTOR_BINS` + `plan_tiers` closure + CLI `--dry-run`
  + زر Preview + صفحة preview (scope/tiers/binaries/ETA، صفر كتابة).
- 10.5: عمود `started_at` (CREATE + ALTER محمي) + `mark_checkpoint_started`
  (يُجدد عند إعادة التقديم) + `collector_duration_estimate` (آخر 5 لنفس
  المشروع) + seed table حرفيًا + ETA الكلي/المتبقي المعاد حسابه كل tick.
- 10.6: صفوف running متزامنة بزمن منقضٍ حي + تقدير كل صف + حدثت ETA.
- تصليب إضافي: sqlite3.Error في مسارات الـ crash (حذف مشروع أثناء فحصه لم
  يعد traceback) + CLI resume كان NameError حقيقي (collectors غير معرفة —
  الآن defaults أو --collectors صريح، موثق في الـ help).

**قرارات/انحرافات (مبررة):**
- DEFAULT_ORDER مشتق من الـ tiers (مصدر واحد للحقيقة) بدل حذف الاسم —
  كل المستهلكين (CLI/web) يعملون بلا تغيير.
- `finished_at` كـ placeholder == started_at للصفوف الجديدة (العمود NOT NULL
  من سكيما قديمة) — يُكتب فوقه عند الانتهاء، والتقدير يقرأ done فقط.
- فيixture محلي على 127.0.0.1:80 (الـ collectors لا تعرف ports) + latency
  1s/رد لمشاهدة التوازي — بدل example.com (ممنوع: لا إذن) وبدل port عشوائي
  (كان يختبر المنافذ الغلط).
- إثباتات localhost فقط (جهازي) + crt.sh/subfinder-fallback وgithub/cloud
  (read-only APIs عامة) ظهرت في deregulation runs — مذكور أين حدث.

**الإثباتات الملصوقة (نواتج حقيقية غير ملخصة):**

(2) Dry-run قبل الفحص الحقيقي:
```
[*] dry run — scope (IP address 127.0.0.1):
      127.0.0.1
[*] profile balanced (4 workers) — ETA ~200s
    tier 0 (~20s): subdomain_enum
    tier 1 (~60s): crawler, dns_enum, graphql_detect, live_hosts, takeover_check, tech_fingerprint, waf_detect
    tier 2 (~30s): cdn_detect, js_analysis
    tier 3 (~90s): port_scan
[*] missing binaries (fallbacks will be used):
      subdomain_enum: subfinder (fallback: crt.sh)
      crawler: hakrawler (fallback: python crawler)
      dns_enum: dnsx (fallback: socket)
      live_hosts: httpx (fallback: python probe)
      takeover_check: dnspython (python package)
      waf_detect: wafw00f (fallback: header heuristic)
      port_scan: naabu, nmap (fallback: stdlib connect scan)
[*] starts nothing, writes nothing
```

(1) نوافذ متداخلة من run.log (crawler × waf_detect + 20 زوجًا آخر):
```
  crawler              04:10:28,153 -> 04:10:34,369
  dns_enum             04:10:28,153 -> 04:10:28,194
  graphql_detect       04:10:28,154 -> 04:10:31,404
  live_hosts           04:10:28,156 -> 04:10:31,332
  takeover_check       04:10:28,157 -> 04:10:28,434
  tech_fingerprint     04:10:28,158 -> 04:10:31,514
  waf_detect           04:10:28,158 -> 04:10:34,356
```
Tier-1 الستة بدأوا خلال 5ms؛ Tier-2 بدأ :34.37x بعد انتهاء الأبطأ (:34.369) —
الـ barrier محترم. الجدار الكلي 23.7s لعشرة collectors.

(3) curl أثناء فحص نشط (الـ event loop حرة فعلًا):
```
curl #1: 200 0.051986s  (rc=0)
curl #2: 200 0.012131s  (rc=0)
```

(4) Dry-run بعد التاريخ — تعلم لا تخمين (seed ‏20s→**8.1s**، ‏60s→**6.2s**):
```
[*] profile balanced (4 workers) — ETA ~14s
    tier 0 (~8s): subdomain_enum
    tier 1 (~6s): crawler, dns_enum, live_hosts
```
وخلفه صفوف checkpoints حقيقية (scan 3):
```
   (3, 'crawler', 6.2)   (3, 'graphql_detect', 3.2)   (3, 'live_hosts', 3.2)
   (3, 'port_scan', 2.1) (3, 'subdomain_enum', 8.1)   (3, 'js_analysis', 14.3)
   (3, 'waf_detect', 6.2) (3, 'cdn_detect', 3.5) ...
```

(5) قتل حقيقي (taskkill /F) ثم resume — تخطى المنجز وأكمل الباقي (ناتج حرفي
من إعادة نظيفة بعد إصلاح NameError؛ القتل أصاب منتصف Tier-2):
```
killing pid 14548 ...
victim exit: 1 (killed, never finished)
interrupted scan id=1 status=running
checkpoints already done at kill time: ['cdn_detect', 'crawler', 'dns_enum', 'graphql_detect', 'live_hosts', 'subdomain_enum', 'takeover_check', 'tech_fingerprint', 'waf_detect']
...
resume line in run.log: resuming — skipping already-done collectors: ['cdn_detect', 'crawler', 'dns_enum', 'graphql_detect', 'live_hosts', 'subdomain_enum', 'takeover_check', 'tech_fingerprint', 'waf_detect']
all 9 checkpointed collectors skipped; rest completed
```
(الفحص البرمجي assert أن كل عنصر ظهر حرفيًا كـ `(skipped, checkpoint done)`
ثم انتهى done. ملاحظة: قتل أثناء Tier-0 يعطي صفر checkpoints — السكريبت
يرفضه كـ vacuous؛ وهذا كشف أن Tier-0 أحادي (subdomain_enum البطيء يبوّب
الكل) — سلوك صحيح لكن يستحق الذكر.)

**تحقق إضافي:** unit (23: tiers/closure/profiles/seeds/dry-purity/ALTER/
estimate/race-16-thread) + dashboard (preview/profile/ETA-snapshot/live rows)
+ regression (85part2/ui_polish/phase8) — كلها خضراء. كشف 4 bugs حقيقية
(started_at NULL بسبب NOT NULL mask، وNameError في resume، وfixture على
port خاطئ، وrace الـ hosts) — كلها اتصلحت واتعاد التحقق.
مشاريع الاختبار (p10live/p10dry/resumeprobe/wiz*) ممسوحة — مشروعان حقيقيان فقط.

## Phase 11 — Coverage parity (مجدولة — تنتظر prompt منفصل، لا تبدأ تلقائيًا)

## Phase 1 — core + collectors, CLI only — DONE (2026-10-13)

**اتعمل:**
- الهيكل: `app/config.py`, `app/models.py` (Pydantic `Finding` + `Project`), `app/db.py`
  (كل جداول الـ spec مرة واحدة عشان نتجنب migrations بعدين)، `app/scope.py`
  (`.scope` load/write/`is_in_scope`/`check_or_raise` + دعم `*` وCIDR)،
  `app/scan.py` (orchestrator + `_persist`)، `app/cli.py` + `app/__main__.py`.
- `app/collectors/_shell.py`: النقطة الوحيدة اللي فيها `subprocess.run`
  (timeout + missing-binary كنتيجة منظمة، مش exception).
- الـ6 collectors كل واحد `run(project, workdir) -> list[Finding]`:
  `subdomain_enum` (subfinder ثم crt.sh fallback)، `live_hosts` (httpx ثم
  Python urllib fallback)، `dns_enum` (dnsx ثم socket fallback)، `crawler`
  (hakrawler ثم نفس-الدومين Python fallback + robots.txt/sitemap)،
  `tech_fingerprint` (banner-grab + body signatures)، `waf_detect`
  (wafw00f ثم header-heuristic fallback).
- اللوج بيروح `projects/<name>/runs/<timestamp>/run.log` + الـ console.

**قرارات/انحرافات عن AGENTS.md (مبررة):**
- كل collector فيه **Python fallback خالص** (stdlib بس) لأن بيئة البناء
  الحالية Windows ومفيهاش Go toolchain ولا أي binary من الـ prerequisites.
  لما الـ binaries تتسطب (Kali)، الكوليكتورز هتستخدمها تلقائيًا — الأولوية
  للـ binary دايمًا. مفيش dependency جديدة (pydantic بس).
- `db.py` أنشأ **كل الجداول** (حتى `relationships`/`playbook_matches` بتوع
  مراحل جاية) من الأول — تجنبًا لـ migrations.
- الـ scan اللي فيه collector failures جزئية بيتعلم `done` والفشل متسجل
  في `run.log` — الـ crash الكامل بس هو اللي `failed`.

**تحقق حقيقي:** `python -m app --target example.com --project verify-example`
نتيجته `hosts=1 endpoints=0 tech=2 findings=6` — الـ DB اتفحصت يدويًا:
host حي [200]، DNS حقيقي (104.20.23.154...)، Server: cloudflare، WAF:
Cloudflare. الـ crawler رجع 0 endpoints وهو **صح** لأن example.com مفيهوش
لينكات same-domain (لينكه الوحيد خارجي لـ iana.org وHard Rule 6 بيمنع
تتبعه). الـ crt.sh رجع 502 وقت التجربة (مؤقت) والـ fallback كمل بالـ root.
- bug اتصلح: `_persist` كانت بتخزن `software_name='server-header: cloudflare'`
  (prefix مكنش بيتشال قبل الـ split) — اتصلح واتعاد الفحص نضيف.

**ناقص من البيئة (تتسطب على Kali لاحقًا):** go binaries كلها + wafw00f/nmap/
exploitdb/seclists. الكود بيطلع warning واضح `"install X"` لكل binary ناقص.

## Phase 2 — playbook engine, CLI — DONE (2026-10-13)

**اتعمل:**
- `app/playbook_engine.py`: سكيما Pydantic ثابتة (`Playbook`/`Trigger`/
  `Suggestion`، أسماء الحقول زي AGENTS.md بالحرف، `extra="forbid"`، id لازم
  kebab-case، category لازم WSTG، `auto_try` default `False`) + loader
  (hot-reload كل scan من `playbooks/*.yaml`، أي ملف بايظ بيتعمله skip +
  warning في اللوج من غير ما يوقع الـ scan، و`auto_try=true` بيتسجل في
  اللوج كـ operator override) + matcher (keywords من indicator بوزن 1 و
  context بوزن 0.5 بعد إسقاط glue words والـ tokens الأقصر من 3 حروف،
  threshold 0.35، والسبب بيتخزن في `result` لحد ما التنفيذ يبقى يoverwrite).
- الـ8 seed playbooks بالنص الحرفي من AGENTS.md في `playbooks/`.
- `app/collectors/nuclei_scan.py`: nuclei بالـ templates زي ما هي as-is
  (الأوبريتور بيحدّثها بـ `nuclei -ut`)، hits → findings (`kind=nuclei_hit`)،
  **opt-in فقط** (مش في DEFAULT_ORDER) + `scope.check_or_raise` لكل host
  (رفض مسجل لو خارج الـ scope — Hard Rule 1).
- `app/db.py`: `get_scan_findings` + `add_match` + `get_suggestions_for_scan`.
- `app/scan.py`: بعد الـ collectors بيشغّل `match_and_record` (فشله لا يوقع
  الـ scan)؛ `app/cli.py`: `--list-playbooks` + طباعة الـ suggestions
  (severity/playbook/finding/why/tool_hint) — ولسه **مفيش تنفيذ**، suggest بس.
- dependency جديدة واحدة: `pyyaml`.

**قرارات/انحرافات (مبررة):**
- الـ matcher keyword-based عام (مش rules مكتوبة لكل playbook) عشان يشتغل
  على playbooks المستقبل اللي هتيجي من الـ ingestion في Phase 7.
- nuclei hits بتتسجل `category=INFO` (raw scanner output محتاج triage، مش
  مصنف WSTG بعد) — التصنيف الحقيقي شغل الـ operator.
- معروف ومقبول: الـ matcher precision-first — finding مختصر جدًا ممكن
  يفوّت suggestion، والـ suggestions الزيادة (score حدّي) مسموحة لأنها
  suggest-only والـ operator هو اللي بيراجع.

**تحقق:**
- `python -m app --list-playbooks`: 8 valid، كلهم `auto_try=False`.
- self-test صناعي: 6 positive cases (كل seed اتطابقت مع finding مناسبة)،
  negative control (dns_record عادي → صفر suggestions)، 3 سكيما بايظة
  مرفوضة (bad id / bad category / bad confidence+extra field) — PASSED.
- فحص حقيقي ثاني على verify-example (scan 2): سجّل 2 suggestions في
  `playbook_matches` (heartbleed + xst على الـ live HTTPS host — الاتنين
  cheap checks مشروعة) واتطبعوا في التيرمنال، ولم يُنفَّذ شيء.
- `--collectors nuclei_scan` من غير الـ binary: warning واضح + scan نضيف.
- scope self-test: subdomain/URL:port في الـ scope مقبولين، `*` مقبول،
  `evil.com` و`example.com.evil.com` مرفوضين بـ PermissionError مسجلة — PASSED.

## NEXT — Phase 3 (تم الاتفاق: Approve = الأداة تفحص بنفسها وتقرر)

## Phase 3 — dashboard core + check engine — DONE (2026-10-13)

**اتعمل:**
- `app/checks.py` (محرك الفحص — قلب الـ Approve): لكل playbook من الـ8 دالة
  فحص بتنفذ منهجية الـ detection وترجع `confirmed`/`not_found`/`inconclusive`/
  `error`. تلقائي كامل (xst/heartbleed/shellshock) ومساعَد (jwt/otp/timing/
  oauth/session — الأوبريتور يدخل حاجة واحدة في الداشبورد والأداة تكمل الفحص).
  `run_check` المركزي: scope أولًا (الرفض صف error مسجل)، ثم approve، ثم تنفيذ،
  ثم audit (target/وقت/verdict/evidence/approved_by). أسرار الأوبريتور (tokens/
  passwords/cookies) بتتحجب من كل evidence متخزنة. OTP/timing/session محتاجين
  تأكيد ثاني منفصل + floors صارمة في الكود (OTP max 20 بـ delay ≥1s، timing
  max 30 بـ delay ≥0.5s). الـ shellshock probe بـ marker عشوائي harmless.
  oauth variants بتتبعت لـ example.org (reserved) مش دومينات حقيقية.
- `app/web.py` (FastAPI): Projects، New scan (بالـ scope flow الحرفي: Auto=`*`
  أو Custom box → `.scope` مباشرة)، Live view (WebSocket + status JSON
  fallback)، Findings (فلاتر category/kind/scan/search، تجميع host→endpoints)،
  Suggestions queue (Review&Approve مع فورم المدخلات + manual verdict fallback
  + Reject + منع approve مكرر). فحوصات الخلفية threads (واحد لكل project
  بالدور عشان run.log ميتعارضش) + `run_scan(..., scan_id=)` عشان مفيش صفوف
  يتيمة. أسماء المشاريع متفلترة ضد traversal.
- `templates/`: 9 قوالب Jinja2 + HTMX عبر CDN (للأزرار) + سطر JS واحد للـ WS.
- `app/db.py`: meta/scans/findings/matches/endpoints queries + approved/
  rejected/executed transitions. `app/scan.py`: `on_progress` hook.
- dependencies: fastapi/uvicorn/jinja2/websockets(pinned)/python-multipart.
  (httpx الـ PyPI اتسطب محليًا كأداة اختبار فقط — مش في requirements).

**قرارات/انحرافات (مبررة):**
- verdict رابع `inconclusive` إجباري — الأداة بتقول "مش قادرة تحسم وليه"
  بدل ما تخترع confirmed/not_found. ظهر فعلًا في التحقق (405 على example.com).
- الـ approve fallback لأي playbook مستقبل: manual verdict مسجل بدل ما الـ queue
  يقف (Phase 7 ingestion هتجيب playbooks من غير دوال فحص).
- nuclei findings (`nuclei_hit`) بتدخل الـ matcher زي أي finding.

**تحقق (3 جولات):**
- Round 1 (e2e over HTTP): إنشاء project + فحص auto-scope من الداشبورد →
  scan мكتمل (6 hosts حقيقية من crt.sh شغال المرة دي، 20 finding، 4 suggestions)
  → approve حقيقي لـ xst على www.example.com → **inconclusive صادق**
  (OPTIONS/TRACE → 405) → audit row executed+attributed → re-approve مرفوض (400)
  → reject شغال. كشف bug حقيقي (Starlette 1.6 غيّرت TemplateResponse signature)
  وbug ثاني (صف scan يتيم لكل فحص ويب) — الاتنين اتصلحوا واتعاد التحقق نضيف.
- Round 2: WS handshake + snapshot، WS لمشروع مجهول مرفوض، custom scope
  (example.com + تعليق + www) اتكتب `.scope` نضيف + فحص dns_enum فقط اكتمل،
  check مرفوض خارج scope من غير ما يبعت حاجة، JWT من غير token مرفوض بتوجيه،
  OTP من غير تأكيد ثاني محظور، مدخلات عدائية (attempts=1000000, delay=0)
  متكبّحة بالـ caps.
- Round 0 (سريع): syntax + list-playbooks سُلام بعد كل التعديلات.

**للتشغيل:** `python -m app.web` ثم http://127.0.0.1:8000/projects

## NEXT — Phase 4 (تمت الموافقة، بدأت 2026-10-13)

## Phase 4 — attack-surface graph — DONE (2026-10-13)

**اتعمل:**
- `app/collectors/_jsparse.py`: دوال pure (من غير I/O، قابلة للاختبار) —
  استخراج refs (a→links_to، script-src/form-action/fetch/axios/XHR/WebSocket/
  beacon/URLs مطلقة في JS→calls_api، مع دعم attributes غير المقتبسة) + أسرار
  (AWS/GitHub/Google/Slack/private-key/generic بفلتر placeholders) + inline scripts.
- `app/collectors/js_analysis.py`: يفحص الصفحات المعروفة + ملفات JS
  (same-root فقط، بحدود 40 صفحة/15 ملف/300KB)، يسجل `relationships`، ويفحص
  CORS (ACAO `*` → target NULL، origin محدد → edge)، وأي host خارجي يتسجل
  `unknown` + finding `external_ref` (Hard Rule 6: يتعلّم كأصل غير مؤكد،
  ولا يُجلَب محتواه أبدًا). متسجل في DEFAULT_ORDER بعد الـ crawler.
- `app/db.py`: current_scan_id/list_endpoints/upsert_unconfirmed_host/
  add_relationship (مع منع التكرار لنفس الـ scan)/list_relationships/
  host_finding_summary.
- صفحة الجراف: `/projects/{name}/graph` (vis-network عبر CDN بنفس الشروط:
  script tag واحد، لا build) + `/api/.../graph` (nodes ملونة بالحالة
  alive/dead/unknown + worst WSTG category في الـ tooltip، edges ملونة بالنوع
  + فلاتر إظهار/إخفاء). رابط الجراف في الـ nav.
- dependencies جديدة: صفر.

**قرارات/انحرافات (مبررة):**
- الـ nodes hosts فقط (الـ endpoints view الاختيارية مؤجلة — الجراف الحالي
  أوضح وأخف).
- الـ self-edges (host يشير لنفسه) متخطية عمدًا — ضوضاء مش إشارة.
- الـ CORS finding نوعها CONFIG (سياسة وصول خاطئة = misconfiguration).

**تحقق (3 جولات):**
- Unit (15 فحص): كل الأنماط + negatives (mailto/fragment/self/wss) +
  الأسرار + الـ placeholders — PASSED. كشف bug حقيقي (ريجيكس generic_secret
  مبيطابقش ستايل JSON `"key": "val"`) — اتصلح.
- Fixture (سيرفر محلي متحكم فيه، 20 فحص): الـ6 edges المتوقعة بالظبط
  (links/calls/cors-`*`/cors-origin)، 5 unconfirmed، secret، وصفحة الجراف —
  PASSED. كشف توقع غلط في الاختبار نفسه (نسيت الـ synthetic node) — الكود سليم.
- حقيقي: example.com غيّرت صفحتها (اللينك بقى في `/s.js`!) — الـ collector
  اكتشف الملف، حلله، وسجل edge حقيقي `example.com —calls_api→ iana.org`
  من غير ما يfetch الدومين الخارجي. كشف bug ثاني (attributes غير المقتبسة
  `src=/s.js` مبتتمسكش) — اتصلح واتعاد الفحص: 2 edges + unconfirmed حقيقي.
  Graph API: 7 nodes / 2 edges + 404 لمشروع مجهول — PASSED.

## NEXT — Phase 5 (تمت الموافقة، بدأت 2026-10-13)

## Phase 5 — cross-project watchlist — DONE (2026-10-13)

**اتعمل:**
- `app/watchlist/store.py`: `watchlist/watchlist.db` بنفس سكيما AGENTS.md +
  UNIQUE guards (tech لكل project/host/software، alert لكل tech/source/id) +
  upsert تلقائي من tech_stack بعد كل فحص (مربوط في `run_scan`، best-effort).
- `app/watchlist/sync.py`: searchsploit (`-u` مرة + `-j` لكل بصمة، وskip واضح
  لو الـ binary مش موجود) + NVD 2.0 (keyword داخل lastMod window + حد 20 +
  احترام rate limit بنوم 6s وretry واحدة بعد 35s على 429 + مفتاح اختياري
  NVD_API_KEY) + KEV (تتحمل مرة واحدة، `is_kev=1` للمتطابق).
- صفحة `/watchlist`: التنبيهات غير المؤكدة أولًا وKEV أولًا ومجمعة بالمشروع +
  Ack + زر Sync-now (خلفية، ورفض sync متوازي) + status JSON + عدد البصمات.
- dependencies جديدة: صفر (httpx الـ PyPI للاختبار فقط كالعادة).

**قرارات/انحرافات (مبررة ومهمة):**
- مطابقة NVD مبنية على CPE حصرًا (vendor/product tokens) — أول تشغيل حي أنتج
  36 تنبيه زائف من مجرد ذكر الكلمة في الوصف، فاتشال الـ description-fallback
  تمامًا: 36 → 0 على نفس الداتا، مع عدّاد `cpe_skipped` الشفاف.
- CVEs بلا CPE تُتخطى وتُحتسب، والـ poll فيه overlap 3 أيام عشان اللي ياخد
  CPEs متأخر يتمسك في المرة الجاية (من غير تغيير سكيما).
- التنبيهات الزائفة الـ36 + صف الـ probe الصناعي اتمسحوا — الـ watchlist
  الحقيقية نضيفة (3 بصمات حقيقية، 0 تنبيهات).

**تحقق:**
- Unit (13 فحص): upsert/dedupe/ack/counts/ترتيب KEV + matcher (hit/miss/
  version/وصف-فقط مرفوض/CPE-less مرفوض/severity) — PASSED. كشف bug (الجداول
  مبتتعملش قبل أول استخدام) — اتصلح بجعل get_conn يضمن السكيما.
- حقيقي: فحص CLI ملأ 6 بصمات (3 صفوف بعد الدمج) + KEV حي (1739 مدخل) +
  sync كامل بلا أخطاء + dedupe بين تمريرتين + الداشبورد (عرض/sync/رفض
  التزامن/ack/404) — PASSED. كشف bug (return ثنائي منسي في دالة ثلاثية) —
  اتصلح واتعاد التحقق نضيف.
- searchsploit غير موجود على Windows: skip مسجل ومتحقق منه (الكود جاهز لـ Kali).

## NEXT — Phase 6 (تمت الموافقة، بدأت 2026-10-13)

## Phase 6 — fuzzing module — DONE (2026-10-13)

**اتعمل:**
- `wordlists/`: مكتبة حقيقية (12,195 سطر) — dirs/params/lfi من SecLists
  (اتحملت من GitHub)، xss/sqli مجموعات starter curated بدقة (بعد ما ثبت أن
  مسارات الملفات المحفوظة غلط 404، وapi.github/jsDelivr مقفولين من هنا) +
  مجلد custom/ + تعليمات Kali للاستبدال في هيدر كل ملف.
- `app/fuzzer/words.py`: جرد حسب الفئة + دمج N قوائم مع dedupe + حماية
  traversal (أي اسم خارج المكتبة مرفوض).
- `app/fuzzer/runner.py`: ffuf أولًا (مع fallback لاختلاف الفلاجات بين
  نسخه)، وprober بايثون (stdlib, token-bucket شامل لكل الثريدز) لو ffuf
  غايب — single-position فقط، والـ cluster من غير ffuf مرفوض بصوت عالي.
  rate افتراضي 20 وأرضية 1 (Hard Rule 4)، scope-check قبل أول request،
  وكل job متأرشف (fuzz_jobs + fuzz.log + job id في كل finding).
- النتائج findings (`fuzz_hit`: vuln-classes→INPVAL) وتدخل الـ playbook engine
  تلقائيًا (مثبت: hit على cgi-bin → اقتراح shellshock).
- صفحة Fuzzer (اختيار N wordlists لكل position + single/cluster + rate) +
  صفحة job بـ WS حي + سجل jobs + nav.
- dependencies جديدة: صفر.

**قرارات/انحرافات (مبررة):**
- سطر `xp_cmdshell` اتشال من seed الـ sqli (تنفيذ أوامر OS مش detection).
- الاستبدال ffuf-like (الـ `/` سليمة) عشان كلمات multi-segment — اكتُشف لما
  `cgi-bin/test.cgi` اتشفرت وضاعت.
- findings الـ fuzz تتربط بآخر scan (أو scan جديد لو مفيش) — موثقة.

**تحقق:**
- Unit (22 فحص): الجرد/الدمج/traversal/كل رفض (scope/marker/cluster/mode/
  scheme)/floors — PASSED. كشف توقع غلط (4752 يشمل سطر تعليق) — الكود سليم.
- حقيقي (fixture): 3 hits من 4 كلمات + 3 أحداث حية + audit كامل + اقتراح
  shellshock من الـ fuzz + داشبورد (بدء/خلفية/WS/رفض خارج-scope بـ400) —
  PASSED. كشف bugين حقيقيين (أسماء براميترات، وتشفير `/`) — اتصلحوا.
- مخلفات الاختبار (مشاريع 127.0.0.1 + wordlist مؤقتة) اتمسحت.

## NEXT — Phase 7 (تمت الموافقة: تُبنى وتقف standby من غير LLM)

## Phase 7 — write-up ingestion + Playbook library — DONE (2026-10-13)

**اتعمل:**
- `app/llm.py`: عميل مشترك (للمرحلة دي + Chat في الثامنة) — stdlib فقط،
  OpenAI-compatible. من غير `LLM_API_BASE`+`LLM_MODEL` يرمي LLMNotConfigured
  مع تعليمات الإعداد (تشمل Ollama المحلي المجاني) — والمفتاح اختياري.
- `app/ingestion/`: البرومبت **الحرفي** في prompts.py + extractor (لصق/رفع
  txt-md-pdf-docx-رابط؛ الـ docx بـ stdlib zip+xml، والـ pdf بـ pypdf) +
  فصل الخام عن التحقق (extract_raw/parse_model_output) + حفظ آمن (id المحقق
  منه هو اسم الملف، overwrite بموافقة، ترتيب أخطاء واضح).
- `playbook_engine`: الـ loader اتفك لدالة per-file + `load_playbooks_with_errors`
  (المكتبة تعرض الملفات البايظة للتصليح بدل اللوج بس) — نفس سلوك الـ scan.
- صفحات `/playbooks` (بحث/فلترة/ملفات محتاجة تصليح) + عرض + تعديل (الـ id
  read-only عمدًا) + استيراد (standby واضح + خطأ مع الخام + حفظ يدوي) + nav.
- dependency جديدة: `pypdf` فقط.

**قرارات/انحرافات (مبررة):**
- id غير قابل للتعديل من الفورم (إعادة التسمية = ملف جديد) — يمنع كسر مراجع
  الملفات بصمت.
- سقف 60k حرف للـ write-up (رفض صريح بالتقسيم، مش قص صامت).

**تحقق:**
- Unit (26): البرومبت الحرفي + standby + كل المصادر (بينها PDF وdocx مصنوعان
  يدويًا) + caps + parse/save/overwrite/traversal + LLM مزيف (نجاح وفشل) —
  PASSED. كشف bug حقيقي (YAMLError غير ممسوك → كان هيعمل 500) — اتصلح.
- Dashboard (17): مكتبة/بحث/عرض/404/تعديل/standby/استيراد-واقف/شارة ملف
  بايظ/حفظ/overwrite/تعديل مطبق/YAML بايظ محفوظ+خطأ/traversal/نضافة —
  PASSED (واحد كان توقع غلط في نص الرسالة).
- LLM حقيقي غير متاح هنا (لا Ollama ولا مفتاح) — المسار المزيف + standby
  الحقيقي هما أقصى تحقق صادق؛ أول استخراج حقيقي يتعمل عندك.
- الـ loader بعد الهيكلة: 8/8 سُلام في مسار الفحص.

## NEXT — Phase 8 (تمت الموافقة، بدأت بعد السابعة)

## Phase 8 — AI access layer — DONE (2026-10-13)

**اتعمل:**
- `app/tools.py`: 7 دوال قراءة فقط (list_projects/get_project_summary/
  query_findings/query_playbooks/get_graph/search_exploits/get_watchlist_summary)
  + سجل TOOL_FUNCS — المصدر الوحيد المعتمد. search_exploits يستعلم فقط
  (أبدًا `-u`). كل المخرجات JSON-serializable.
- `app/mcp_server.py`: رسمي عبر `mcp` SDK v2 (MCPServer) + stdio عبر
  `python -m app.mcp_server` + `_call` wrapper يرجع الأخطاء كـ data نظيفة
  (أحسن لوكيل AI من protocol error + tracebacks في اللوج).
- `app/chat.py` + صفحة `/chat`: حلقة function-calling (5 جولات قصوى،
  system يقيّد بالقراءة فقط، trace معروض) + standby بنفس آلية الـ ingestion.
- `app/llm.py`: امتد بـ `chat_with_tools` (الـ chat القديم شغال فوقها).
- صفحة الجراف أُعيد توجيهها لـ `tools.get_graph` (مصدر واحد).
- dependencies: `mcp>=2.0` فقط.

**قرارات/انحرافات (مبررة):**
- SDK v2 غيّر الأسماء (FastMCP→MCPServer) وبروتوكول stdio سطور JSON لا
  Content-Length — الاتنين اتكشفوا بالتجربة واتوثقوا هنا للي يقرأ بعدين.
- أخطاء الأدوات كـ data لا exceptions — قرار تصميمي للـ UX.

**تحقق:**
- Tools unit (23): schemas تطابق السجل + بيانات حقيقية + traversal/مجهول/
  فارغ مرفوضة + JSON + **إثبات القراءة فقط** (عدّادات 3 DBs قبل/بعد متطابقة).
- MCP stdio حقيقي (7): initialize/tools-list/tools-call/reject + stderr نضيف.
- Chat (11): standby حقيقي + loop مزيف (استدعاء→تنفيذ حقيقي→إجابة) + أدوات
  تالفة محتملة + صفحة. كشف bug (مقارنة parent الغلط في _project_db) — اتصلح.
- Regression: جراف Phase 4 + وحدته سُلام بعد الـ refactor.

## NEXT — Phase 8.5 (مجدولة بعد الثامنة حسب تعليمات الـ operator)

## Phase 8.5 — gap-fill collectors + resumption + scheduling + spray — DONE

**السياق:** الـ operator أضاف بنودًا حرفية لـ AGENTS.md (قسم collectors جديد،
قسم resumption/scheduling، حقل requires_second_confirmation، 7 playbooks،
5 سطور prerequisites) بعد مقارنته بـ reconFTW/Axiom/Osmedeus — اتنفذت كما هي.

**اتعمل:**
- السكيما: `requires_second_confirmation: bool = False` + الـ 7 ملفات
  **byte-identical** مع AGENTS.md (متحقق برمجيًا سطرًا بسطر، بينها notes الـ spray).
- 4 collectors بنفس العقد (`port_scan` بـ scope-check داخلي + قراءة CDN قبل
  الفحص، `graphql_detect` detection فقط، `cdn_detect` headers+rDNS+قائمة CF الحية،
  `param_discovery` بـ arjun أولًا ثم miner داخلي) — كلهم في DEFAULT_ORDER.
- `scan_checkpoints` + استئناف (`--resume` للـ CLI، ورفض استئناف المنتهي) +
  `schedule` (off/daily/weekly) + scheduler thread مع الداشبورد.
- الـ Approve: العلم من الملف نفسه (legacy fallback للقديم) + خطوة تأكيد
  منفصلة ظاهرة + فحص spray كامل (قائمة المشغل فقط، حد 5×50، فاصل ≥5s،
  كلمات السر خارج الأدلة تمامًا).
- dependencies جديدة: صفر.

**قرارات/انحرافات (مبررة):**
- نطاقات CDN غير Cloudflare **غير** مُضمّنة statically (headers+rDNS أدق من
  قوائم تتعفن) — المقصد (كشف التغطية) متحقق.
- الـ `_http` لا يتبع redirects حيث الإشارة هي الـ redirect نفسه (login/
  oauth/session/spray) — كان يمحو 302+cookies.
- المرفوض قبل التنفيذ يبقى suggested مع ملاحظة BLOCKED (لا يُسجل executed كذبًا).
- حدود زمنية صارمة (port متوازي، graphql لكل-host، param شامل) بعد ما علّق
  فحص حقيقي.

**تحقق (~111 فحص أخضر):**
- Unit (22): العلم/byte-identical/التوجيه/rails. Part2 (17): checkpoints/
  resume/CLI/schedule/caps.
- حقيقي: cdn cloudflare + ports 80/443/8080/8443 مع تنبيه الـ edge + رفض
  خارج-scope حي + graphql سلبي بلا false positives على example.com.
- Fixture: introspection موجب + spray (confirmed/not_found/أسرار غائبة).
- Dashboard (22): خطوة spray المنفصلة + منع-بدون-تأكيد + schedule + regression
  لكل الصفحات + engine يقترح introspection.
- كشف 6 bugs حقيقية (parent غلط، unpack منسي، أسماء براميترات، redirect
  مبلوع، تشفير `/`، YAML مكسور) — كلها اتصلحت.
- Regression: Phase 8 tools + جراف Phase 4 سُلام.

## NEXT — Phase 9 (تمت الموافقة: "أبدأ فيه وبعدين هنجرب ونشوف")

## Phase 9 — remaining collectors + Diff + webhook + Report — DONE

**اتعمل (آخر مرحلة في الخطة — المشروع مكتمل):**
- 3 collectors بنفس العقد: `github_recon` (بحث repos بلا توكن + code search
  بتوكن، مع رسالة واضحة عند غيابه)، `cloud_storage_recon` (S3/GCS/Azure،
  تصنيف صريح exposed/private/absent، متوازي)، `takeover_check` (CNAME +
  بصمات + تحقق dangling، بـ dnspython) — كلهم في DEFAULT_ORDER.
- `app/diff.py`: NEW/CHANGED/GONE بين أي فحصين + تسجيل scan_diffs + صفحة.
- `app/notify.py`: webhook اختياري (env فقط، صامت بدونه، قصير المهلة، لا
  يُفشل شيئًا أبدًا) + ربطه بـ sync الـ watchlist وفحوصات الـ scheduler.
- `app/report.py` + صفحتين: HTML وMarkdown قابل للتحميل، مجمعة بـ WSTG.
- `tools.get_diff` + سيرفر MCP + شات (8 أدوات، بلا انحراف).
- dependency جديدة: `dnspython` فقط.

**قرارات/انحرافات (مبررة):**
- الـ 403 وحده لا يثبت الملكية: أسماء generic تُتجاهل (تُحتسب)، وأسماء
  المطابقة للتارجت تُعلّم "تحقق من الملكية" — بعد ما أول تشغيل أعطى 43
  (معظمها buckets غريبة).
- env الـ webhook تُقرأ لحظيًا (lazy) عشان الاختبار والإعداد المتأخر.
- مقارنة Diff بين فحص كامل وجزئي تُظهر GONE كثيرًا — صحيح حسابيًا (مقارنة
  فحوصات لا مشاريع)، والصفحة تتيح اختيار أي زوج.

**تحقق:**
- Unit (22): أسماء/أشكال/تصنيف/boundaries + بصمات + diff + report المتدهور.
- حقيقي: **باكتين S3 مفتوحتين فعلًا** (iana listing حقيقي + example-com
  GCS) + 8 closed بأسماء مطابقة + takeover سلبي + github graceful + NXDOMAIN
  موجب + webhook مُلتقط + فحص CLI كامل (checkpoints مكتوبة) — PASSED.
- Dashboard (13): diff بأرقام حقيقية (1/0/6) + report + أدوات + regression.
- كشف 4 bugs (أولوية labels، تقرير يcrash بلا جداول، private المُضلل، تعليق
  الـ cloud المتسلسل) — كلها اتصلحت.
- Regression: Phase 8 (8 أدوات) سليم.

## PROJECT COMPLETE — كل المراحل (1-9 + 8.5) منجزة ومتحققة

**للتشغيل:** `python -m app.web` → http://127.0.0.1:8000/projects
(أصبح 0.0.0.0 افتراضيًا — أي جهاز في الشبكة يفتح الداشبورد؛ UDJAT_HOST للتجاوز)
**للتجربة القادمة (مع الـ operator):** فحص كامل default (14 collector) على
تارجت حقيقي + استخراج write-up حقيقي بـ Ollama/API + أدوات Kali
(naabu/nmap/arjun/ffuf/nuclei/searchsploit) لتفعيل المسارات الكاملة.

## UI/OPS BUNDLE — دارك مود نضيف + fuzz أوتوماتيك + سرعة (طلب الـ operator)

**اتعمل:**
- لوجو Udjat في الـ nav + animation الرادار (self-contained، بلا deps) تشتغل
  أثناء الفحص فقط، وتحتها % الإنجاز — تُخفى عند الانتهاء. ملفات Logo/ تُخدم
  عبر /static.
- حذف بطاقة New project + تكرار New Scan + رابط اسم المشروع من الـ nav.
- Live view جديد: progress bar + جدول مراحل (الحالة/المدة/عدد النتائج/الخطأ) +
  عدّادات clickable لصفحاتها + أخطاء كل collector ظاهرة.
- سباكة progress غنية (findings/error per collector) + param miner متوازي
  (16 thread) + port stdlib متوازي + deadlines صارمة.
- Fuzz أوتوماتيك: Full (dirs لكل هوست بعد الاسكوب) + Custom presets مسماة
  (إنشاء/حذف/تشغيل متعدد من صفحة Fuzzer واختيارها في فورم الفحص).
- إصلاح ffuf: سبب الفشل الحقيقي يظهر (rc+stderr) بدل FileNotFoundError،
  وrc==0 بلا ملف = صفر hits بتحذير. + نسخة ffuf في الـ audit.
- ربط 0.0.0.0 (مع UDJAT_HOST override) — بلا auth: شبكات موثوقة فقط.
- dependencies جديدة: صفر.

**قرارات/انحرافات:**
- unique canary لكل param (المشترك لا ينسب الإصابة) بعد ما fixture كشفته.
- canary الاسم-في-الرد يبقى إشارة ثانوية (recall) — موثقة.
- Full fuzz بمعدل الـ preset (20 افتراضيًا) — بطيء لكن آمن؛ المشغل يرفع.

**تحقق (80 فحص أخضر):** ffuf branches + progress info + presets CRUD +
auto-fuzz حي + miner + static + live + scan-form + regression كامل —
كشف 4 bugs حقيقية (سبب ffuf الحقيقي مدفون، canary مشترك لا ينسب،
rstrip يشوه `http://`، جداول ناقصة في DBs قديمة → 500) — كلها اتصلحت.
مخلفات الاختبار ممسوحة (مشروعان حقيقيان فقط).

## UI POLISH — دارك مود + نقطة بداية (بناءً على طلب الـ operator + سكرينشوت)

**اتعمل:**
- دارك مود كامل (GitHub-dark palette بـ CSS variables في base.html — كل
  الصفحات ورثته بدون تغيير كودها) + خط أوضح + nav بعلامة Udjat. + رابط New scan.
  صفحة الجراف: خلفية داكنة + ألوان nodes/edges مقروءة + font فاتح.
- نقطة بداية واحدة: `/start` (hero bar أيضًا فوق Projects) — تلصق دومين/URL/
  IP/CIDR → الفهم عبر `parse_target_input` (kind/host/subdomain-heuristic
  موثقة) → wizard: ملخص الفهم + Full/Custom scope + **خيار "Search all
  subdomains" للدومينات** + modules → start. Single-host تلغي discovery
  collectors وتكتب scope الهوست فقط؛ غياب العلم يحافظ سلوك Auto القديم (`*`).
- dependencies جديدة: صفر.

**قرارات/انحرافات:**
- كشف subdomain بالـ labels heuristic (غلط لـ co.uk) — الـ wizard يعرض الفهم
  للمشغل قبل التنفيذ، فالغلط ضغطة واحدة من التصليح.
- `get_project_or_404` يعيد تهيئة السكيما (IF NOT EXISTS) عند كل قراءة —
  مشاريع قديمة (قبل fuzz_jobs/checkpoints) صفحاتها كانت 500.

**تحقق (50 فحص):** parse (9+6 garbage) + entry flow كامل (start/wizard/
single-host/custom-default) + dark markers + regression كل الصفحات بلا بقايا
فاتحة. كشف bugين (rstrip كان يشوه `http://`، وجداول ناقصة في DBs قديمة).

## REVIEW — باتش خارجي Udjat-patched-diff (رُوجِع 2026-10-15 ثم دُمج — انظر MERGE)

**السياق:** الـ operator رفع snapshot من المشروع (شغل الجلسة دي، Phases 1-9)
لنموذج آخر، فرجع بـ `Udjat-patched-diff.zip` (6 ملفات) + مجلد مفكوك مطابق
له byte-for-byte. راجعت كل سطر diff + شغلت إثباتين حقيقيين — لا كلام مرسل.

**الموجود فعلًا في الباتش (6 ملفات فقط، الباقي untouched):**
- `_shell.run_streaming()` — تنفيذ threaded حقيقي (pumps + timeout kill +
  full capture). **مُثبت**: سكريبت يطبع سطر/0.4s وصلت سطوره بفجوات 0.4s
  بالظبط، والناتج الكامل محفوظ — streaming حقيقي لا مسرحية.
- `subdomain_enum` + `crawler`: بث `on_item` (subdomain/path) بنفس فلاتر
  Hard Rule 6 — **مُثبت** end-to-end: 3 items وصلوا بترتيبهم قبل finished.
- `scan.py`: تمرير on_item عبر introspection — كل hunks تخص الميزة فقط،
  ومتوافق عكسيًا (collectors القديمة تُستدعى كما هي؛ قالب قديم يتجاهل items).
- `live.html`: صندوقا Subdomains وPaths/Dirs + raw log مخفي + XSS-safe.
- `js_analysis`: قائمة NOISE_DOMAINS (62 مدخل، تحققت من العدد) تُتجاهل قبل
  أي كتابة DB — facebook/pixel/embed لن تظهر findings بعد الآن.

**الفروق الحقيقية عن المطلوب (مؤكدة، واعترف بها صانع الباتش نفسه في نقطتين):**
1. الصناديق حسب **النوع** لا **الدومين** (3 دومينات = نفس الصندوقين، السطور
   موسومة بالدومين) — التقسيم لكل دومين لوحده لم يحدث.
2. العدّادات تفتح **صفحة منفصلة** لا تاب تحتها — لم تُلمس.
3. ملاحظاتي الإضافية (صغيرة): فرع robots.txt لا يبث live + CORS-origin ضجيجي
   غير مستثنى + سطر ميت `OnItem = "..."` + نمو events بلا حد + حالة kill
   متطرفة في run_streaming.

**التوصية:** آمن للدمج (انسخ الـ 6 ملفات بعد نسخة احتياطية، أعد التشغيل،
شاهد الصناديق في فحص حقيقي) — الجوهر (لايف حقيقي) مُثبت، والنواقص معلنة
وليست مخفية.

## MERGE — دمج الباتش + النواقص (2026-10-15، بناءً على أمر الـ operator)

**اتعمل (فوق ملفات الباتش الستة بعد نسخة `.backup-20261015`):**
- صناديق **لكل دومين** (بدل صندوقي النوع): تجميع حي بالـ host للـ subdomains
  والـ paths والـ fuzz hits — مُثبت تحت Node بـ DOM وهمي.
- تابات العدّادات: API جديد `scans/{id}/findings` + تابات Hosts/Endpoints/
  Tech/Findings تحت العدّادات في نفس الصفحة (تُجلب عند الضغط، وتتحدث بعد النهاية).
- إصلاحات: بث مسارات robots.txt + تجاهل CORS origins الضجيجية (بلا edge
  مُضلل) + حذف سطر ميت + حد 5000 لـ item events + حماية kill-wait.
- ffuf: سبب الفشل الحقيقي (rc+stderr) + rc==0 بلا ملف = صفر hits.
- ربط 0.0.0.0 (UDJAT_HOST override) + لوجو + رادار + fuzz أوتوماتيك
  (Full/Custom presets) — كلها كانت طلبات operator منفذة ومُتحقق منها (80 فحص).

**تحقق:** Node grouping + API + صفحات + regression كامل — مخلفات ممسوحة.

## REVIEW3 — مقارنة Axiom + Osmedeus (2026-10-15، قراءة فقط، بلا فحص)

**المنهج:** clone ضحل + قراءة المصدر (Axiom: ~85 module JSON + interact؛
Osmedeus: workflows YAML + README). بلا تنفيذ ولا استهداف.

**الخلاصة:** الثلاثة مختلفون جذريًا لا متماثلون — reconFTW منهجية فحص، Axiom
موزّع بنية (صيانة فقط، الخليفة Ax)، Osmedeus منصة workflows ثقيلة. التفصيل
الكامل في رد المشغل. المستعار المقترح: DAG المراحل + dry-run (Osmedeus)،
التوازي + ETA (الثلاثة)، wayback/screenshots/OSINT/favicon/CMS/CDN-bypass
(reconFTW). المرفوض عمدًا: fleets مدفوعة، bruteforce عضلات، AI يتصرّف.

## REVIEW2 — مراجعة الداشبورد الحي + مقارنة reconFTW (2026-10-15، قراءة فقط)

**المنهج:** GET لصفحات الداشبورد على 192.168.1.4:8000 (بلا أي فحص أو كتابة)
+ clone وقراءة six2dez/reconftw (313 علم إعداد + مخزون الأدوات). بلا سكرينشوت
(لا توجد أداة متصفح — المراجعة على HTML مباشرة).

**ملاحظات لايف:** مشروع staging-modeefe-com (113 finding في السكرينشوت)
غير موجود حاليًا — phase3test فقط (28 scan) + verify-example. تقرير HTML
بلا عنوان Summary (الماركداون فيه). خطأ ffuf المُبلغ = كود قديم على Kali
(الإصلاح في D:\Udjat — يلزم مزامنة).

**الخلاصة لاحقًا للمشغل (تقرير منفصل):** فجوات مرتبة: سرعة (parallel+ETA) →
تغطية (wayback/screenshots/OSINT/favicon/CMS/CDN-bypass/DNS) → عمق
(DAST/recursion/monitor/proxy) → مختلف بالتصميم (Axiom/bruteforce/AI-local).

## Phase 11 — Coverage parity with reconFTW (full spec) — DONE (2026-10-15)

**اتعمل بالترتيب المطلوب:**
- التحققان المسبقان: grep صفر لـ gowitness/gitleaks في app/ + tiers سليمة.
- 9 collectors بنفس العقد: wayback (3-tier + endpoints source=wayback) +
  screenshot (scope/host + gallery + بلا fallback عمدًا) + favicon_cms
  (hashes متحقق منها لايف فقط + CMS signatures بدل CMSeeK عمدًا) + dns_recon
  (ملف منفصل عمدًا: AXFR/ASN/PTR/SRV-MX-TXT-NS-CAA) + osint_dorks (اقتراحات
  Google بلا scraping عمدًا + GitHub dorks الحقيقية) + osint_emails
  (RDAP/homepage/theHarvester) + osint_metadata (exiftool/pypdf + GPS بارز) +
  cdn_bypass (crt.sh + similarity + edge للجراف) + broken_links (زاوية
  outbound vs takeover).
- Tiers مدموجة حرفيًا (T0:4 T1:9 T2:8 T3:2 = 23) + COLLECTOR_BINS + دعم py:.
- gitleaks: clone ضحل (≤5) + detect + redaction بنفس helper + حذف النسخ.
- Gallery + FileResponse بحراسة traversal + حواف possible_origin_of في الجراف.
- Prerequisites ملحقة حرفيًا + mmh3 في requirements (gowitness/gitleaks/
  dnspython معلنة من قبل — تُستخدم الآن لأول مرة).
- إضافات صغيرة لازمة: حقل Finding.endpoint_source + kind في whitelist العلاقات.

**قرارات/انحرافات (كلها من المواصفة نفسها أو مبررة):**
- بلا scraping لجوجل، بلا CMSeeK، بلا Chromium fallback، بلا Phase-12 —
  كلها "لا" صريحة في المواصفة، لا تقصير.
- الـ 403 وحده لا يثبت ملكية bucket (أسماء generic تُتجاهل وتُحتسب).
- Findings page تعرض kind خام (لا prettify أصلًا — لا تغيير لزم).

**الإثباتات الملصوقة:**
(3) قائمة الـ dorks العشرة + سطرا التخطي الحرفيان:
```
    site:127.0.0.1 filetype:env
    site:127.0.0.1 ext:sql | ext:db | ext:sqlite
    site:127.0.0.1 ext:log | ext:txt password
    site:127.0.0.1 intitle:"index of"
    site:127.0.0.1 inurl:admin | inurl:login | inurl:dashboard
    site:127.0.0.1 ext:bak | ext:old | ext:backup
    site:127.0.0.1 ext:xls | ext:xlsx | ext:csv
    site:127.0.0.1 ext:pdf confidential
    site:127.0.0.1 inurl:wp-content/uploads
    site:127.0.0.1 "BEGIN RSA PRIVATE KEY"
screenshot skipped: gowitness not on PATH (go install github.com/sensepost/gowitness@latest)
github_recon: gitleaks pass skipped — need `git` + `gitleaks` on PATH (API-search halves still ran)
```
(4) AXFR مرفوضة نظيفة: `dns_recon completes (0 findings: [])` — بلا استثناء.
(5) الرفض مسجل لا صامت (4 أسطر حرفية):
```
   LOG: screenshot refusing out-of-scope host: target 'evil.com' is NOT in scope (...). Refusing to run acti...
   LOG: favicon_cms refusing out-of-scope host: target 'evil.com' is NOT in scope (...). Refusing to run acti...
   LOG: dns_recon refusing out-of-scope root: target 'evil.com' is NOT in scope (...). Refusing to run activ...
   LOG: cdn_bypass refusing out-of-scope host: target 'evil.com' is NOT in scope (...). Refusing to run acti...
```
(6) ترتيب الطبقات من run.log (Tier-2 يبدأ بعد Tier-1 بـ 7ms؛ Tier-3 بعد
أبطأ Tier-2 بـ 10ms):
```
  broken_links_check     05:12:14,017 -> 05:12:14,330
  cdn_detect             05:12:14,030 -> 05:12:18,649
  crawler                05:11:56,833 -> 05:12:02,982
  dns_enum               05:11:56,843 -> 05:11:57,017
  dns_recon              05:12:14,039 -> 05:12:55,822
  favicon_cms            05:12:14,046 -> 05:12:18,163
  live_hosts             05:11:56,854 -> 05:12:01,010
  osint_dorks            05:11:52,453 -> 05:11:52,579
  osint_emails           05:11:52,459 -> 05:11:56,822
  screenshot             05:12:14,064 -> 05:12:18,152
  subdomain_enum         05:11:52,466 -> 05:11:55,962
  wayback_urls           05:11:56,861 -> 05:12:14,003
TIER-ORDER: PROVEN
```
(1) hits حقيقية: favicon Jenkins MATCH (بايتات حقيقية) + WordPress 6.4.1 +
tech + بريدان + مؤلف PDF + dangling_link بدليله + باكت S3 مكشوفة فعلًا
(`iana.s3` listing حقيقي أُعيد التحقق منه يدويًا) + gallery/404/traversal/
report.

**تحقق إضافي:** unit (41) + scope (5) + tiers + regression (phase10/ui) —
كلها خضراء. كشف 5 bugs (regex الـ png، ودليل الإحالة الناقص، و43 الخاصة،
وملف الـ fixture، وتوقعات unit) — كلها اتصلحت. مشاريع/watchlist الاختبار
ممسوحة.

**غير مُتحقق حيًا هنا (بأمانة، يحتاج Kali):** ملف screenshot يفتح كصورة،
clone+detect حقيقيان لـ gitleaks، AXFR ناجحة، cdn_bypass موجب، ثنائيات
waymore/arjun/theHarvester/exiftool، بحث GitHub بتوكن.

## Phase 12 — Detection depth — DONE (2026-10-15، استُكملت بعد crash)

**السياق (مهم للقارئ):** الجلسة السابقة ماتت بخطأ API-level ("invalid
parameters" — عطل نقل، لا bug) **قبل** خطوة "حدّث PROGRESS.md وبلّغ"، فلا
يوجد entry مكتوب منها ولا يمكن الوثوق بأي رقم شفهي منها (بينها "26
green"). هذه الجلسة أعادت التحقق من الصفر: ليست git repo (لا status/diff —
الفحص كان مباشرة على الملفات التي تمسها Phase 12)، ثم 68 فحصًا جديدًا
(positive + negative controls) + regression + فحص run_scan حقيقي. كل ما
يلي **مُتحقق fresh هنا**، لا منقول من لوج الجلسة الميتة.

**الحالة الحقيقية التي وُجدت (قبل أي إصلاح من هذه الجلسة):**
- 12.1 TRUE (كاملة): موجتا severity + persist فوري للموجة الأولى + DAST
  auto-detect + headless opt-in مع skip مسجل — الكود كان موجودًا وسليمًا.
- 12.2 TRUE (كاملة، لا نصف-تشطيب): recursion flags + clamp + LFI sweep
  (route + template + run_lfi_sweep يقرأ discovered_param بنفس شكل
  raw_json الذي يكتبه param_discovery) + playbook iis-shortname-enum
  يُقترح على IIS ولا يُقترح على DNS عادي — كل التوصيلات مثبتة بالتشغيل.
- 12.3 PARTIAL (ناقصة — وهذا بالضبط ما توقعه البلاغ): الـ kinds
  (confirmed/candidate) والـ hash-check والـ scope كلها موجودة، لكن وُجد
  **bug حقيقي**: `if not candidates: continue` قبل `_leak_hunt` — أي بلا
  crt.sh candidates تُدفن leads صفحات/هيدرات الأخطاء بصمت، والـ IPs
  المسرّبة لا تدخل الـ hash-check أبدًا (فلا تترقى لـ confirmed). مخالف
  لخطوات 2→3 في المواصفة. **اتصلح في هذه الجلسة** (نقل الـ leak block
  قبل البوابة + إدخال المسرّب في candidates + dedupe ضد صف مكرر).

**اتعمل في هذه الجلسة (فوق ما وُجد):**
- إصلاح الـ leak-gating أعلاه في `app/collectors/cdn_bypass.py` فقط —
  لا تغيير في 12.1/12.2 (كانتا سليمتين).
- 68 فحصًا fresh كلها خضراء: part1 nuclei (19: DASTطاء/parse/findings/
  persist/scope) + part2 fuzzer (24: recursion-cmd/clamp/LFI-filter ضد
  fixture حي/IIS-route/template/preset/matcher±) + part3 cdn (19:
  similarity×6/scope×2/confirmed-vs-candidate/graph-edge/leak-label +
  fixture حي بسوكتات حقيقية: Host-header routing + sim=1.0 موجب و0.0
  سالب) + part4 الإصلاح (6: استقلال الـ leaks/ترقية المسرّب/صف واحد
  فقط/تسوية leaked_host/صمت عند الفراغ).
- كشف التحقق تشخيصًا دقيقًا واحدًا (artifact في الاختبار نفسه لا الكود:
  mock متماثل أعطى sim=1.0 زائفًا — الكود سليم، والاختبار اتصلح)،
  وlimitation موثقة: الـ sweep والـ sweep/targets بلا ports (نفس قيد
  param_discovery/_auto_bases — يعمل على 80/443 فقط)، وتشابه صفحتي خطأ
  متطابقتين قد يرفع sim (heuristic بطبيعته — الـ evidence محفوظة في
  raw_json للمراجعة).
- Regression: 16 playbook سليمة (15+الجديدة) + tiers الـ23 سليمة
  (cdn_bypass Tier-3 بعد cdn_detect) + استيراد web (54 route) + فحص
  run_scan حقيقي (`--collectors cdn_bypass` على 127.0.0.1: 17.2s،
  checkpoints الأربعة done، صفر findings للـ cdn — صحيح: لا CDN tag على
  localhost، وهذا "ran clean, zero findings, here's why" لا صمت).

**الحكم الصادق على 12.3 (سؤال المواصفة حرفيًا):** الـ confirmed **ممكن
ومُثبت** — الآلية (direct-IP + Host-header + hash ≥0.6 → confirmed +
graph edge، وإلا candidate بـ confidence low) اشتغلت end-to-end على
سوكتات حقيقية وعلى منطق run() الكامل. لكن على إنترنت حقيقي لم تُرصد
confirmed بعد هنا (تحتاج CDN misconfig حقيقي + تاريخ crt.sh — نادر
بطبيعته). الغالب الواقعي: candidate leads. الـ watchlist نضيفة
(3 بصمات phase3test + بقية p10live القديمة — لم تُمس).
مخلفات هذه الجلسة (127.0.0.1 + p12dbg* الموروثة من الجلسة الميتة)
ممسوحة — مشروعان حقيقيان فقط.

**ملحق SNI (نفس الجلسة، بطلب الـ operator):** سؤال المراجعة "هل الـ SNI
مظبوط؟" كشف نقصًا حقيقيًا — الإثبات الحي (TLS fixture بـ sni_callback):
`SNI received by server: [None]` — الـ Host header فقط كان يصل، والـ
handshake بلا SNI (CPython يسقطه مع IP literals). الأثر: vhosts المعتمدة
على SNI ترد بالـ default site → mismatch زائف → confirmed حقيقي يُسجل
candidate (false negative صامت). **اتصلح**: `_SNIHTTPSConnection`
(stdlib فقط: TCP للـ IP + handshake بـ server_hostname=الدومين) +
`_SNIHTTPSHandler` + براميتر `sni_hostname` في `_snapshot` + تمريره من
`run()`. أثناء التحقق أمسك فخًا في الفيكس نفسه (الـ handler المخصص أسقط
`context=self._context` فأعاد تفعيل التحقق من الشهادات — اتصلح قبل
الاعتماد). 7 فحوص جديدة خضراء: SNI يصل/legacy بلا sni/http يتجاهل/
vhost routing end-to-end (sim=1.0 بالفيكس مقابل 0.0 بدونه)/تمرير run().
Regression كامل أُعيد: 19+24+19+6+7 = **75 فحصًا fresh** كلها خضراء +
16 playbook + استيراد web سليم.

## NEXT — Phase 13 (مجدولة — لا تبدأ إلا بأمر منفصل، بعد مراجعة Phase 12)
