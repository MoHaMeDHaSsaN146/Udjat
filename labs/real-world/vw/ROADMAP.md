# ROADMAP — العمل على أهداف vulnweb الحقيقية

**آخر تحديث:** 2026-10-31 (و) · المرجع: `testaspnet.vulnweb.com` (الوحيد اللي بيرد)
**آخر قياس حقيقي:** سكان 7 · `vw-aspnet-g14g18` · 8 اقتراحات · `partial` **بسبب غياب البايناريات على الجهاز** (`REPORT-ROUND-2026-10-31E.md`)

> الغرض: مكان واحد لحالة كل فجوة اتكشفت على أهداف حقيقية. قبل كده كانت  
> متبعترة بين `REPORT-FINAL-ASPNET.md §7` وتقارير الجولات.



---

## الفجوات (G-*)

| # | الفجوة | النوع | الحالة |
|---|---|---|---|
| G-12 | Microsoft banner collision (IIS → MVC/web.config/shortname) | FP | **جزئي** — MVC (`39739b1`) وweb.config (`0de985e`) مغلقين. `iis-shortname-enum` **مش فجوة دليل**: شرط `applies_to.tech=[iis]` متحقق، والتكرار فيه per-host |
| G-13 | `id` على endpoint فيه أكتر من input بيتم رميه | FN | ✅ مغلق (`a6dde04`) |
| G-14 | HTML entity double-decode (`&amp;`) → اقتراحات مكررة | noise | ✅ **مغلق** (`a088cfe`) — `scan.py::_input_candidates` بقى بيعدّي على `inputs.query_params` (مالك فك الـampersand) بدل `parse_qsl` خام. **الدليل الحقيقي:** 3 صفوف `endpoints` متخزنة بـ`?id=3&amp;NewsAd=…`؛ إعادة تشغيل الصف نفسه بالكود القديم بتطلع `['id', 'amp;NewsAd']`، وبالكود الجديد `['id', 'NewsAd']`. سكان 7: **صفر** صف فيه `amp`. 5 اختبارات في `tests/test_param_entity_decode.py` |
| G-15 | `param_discovery` deadline مش متطبق | بطء | ✅ مغلق (`f4699b4`) — القياس (م9): الـdeadline بقى بيضرب فعلًا (367s مقابل سقف 300)، والثمن `/about.aspx` ما اتمّش تعدينه: 25 بارامتر في المرجع → 0 |
| G-16 | `robots` playbook بيتطابق بوجود الملف مش بمحتواه | FP | ✅ مغلق (`9633ea6`) |
| G-17 | غياب XFO/CSP مش متسجل → clickjacking ما بيضربش | FN | ✅ مغلق (`c020a75`) |
| G-18 | `tech_fingerprint` مش بيسجّل `X-AspNet-Version` | evidence gap | ✅ مغلق (`4cbf1a9`) |
| G-19 | `Signup.aspx` اتصنّف login form | FP | ✅ مغلق (`3267113`) |
| G-20 | `hakrawler` بيتعطّل (`-h` = custom headers) → سكان `partial` | تغطية | ✅ مغلق (`f4ca3ef`) |
| G-21 | `cache-poisoning-probe` بيطابق على "الموقع حي" | FP | ✅ **مغلق** (`44f0a18`) — البوابة بقت تطلب دليل كاش **مشترك**؛ `Cache-Control: private` بقى لا يعدّ دليل. القياس (م4 → م5): **1 → 0**، ومفيش أي اقتراح تاني ضاع (18 → 17) |
| G-22 | `arjun` مش متثبّت على Kali → `partial` | بيئة | ✅ **مغلق** (`5d7c44e`) — السبب الحقيقي: `#!/usr/bin/python2` (pip بتاع py2). بعد `python -m pip install --upgrade arjun` جوّه الـvenv: `rc=0`، `--stable` ظاهر، وصف التعطيل اتمسح لوحده. **قرار:** arjun مالهوش proxy flag → `param_discovery` بيسأل البوابة مرة واحدة ويتخطاه للـminer برسالة واحدة (كانت 5 علامات كاذبة) |
| G-23 | الأداة بتشوف login كسطح throttle مش injection | FN | ✅ مغلق (`add6831`) |
| G-24 | `hakrawler` بيتفحص بـ`-h` في الـcollector (مش في الـadapter) | تغطية | ✅ مغلق (`5d7c44e`) — الـflag من `CONTRACTS[engine].probe`، و`ShellResult.introspection` بيمنع عدّ خروج probe كفقدان تغطية (الـtimeout لسه بيتحسب). القياس م9 → م4: رسالة `flag needs an argument: -h` اختفت |
| G-25 | الـadapter probe بيرمي الـstderr، فالسبب مش actionable | تشخيص | ✅ مغلق (`5d7c44e`) — `probe()` بيحفظ آخر سطر non-empty من الـstderr (سقف 240) |
| G-26 | https ميّت على الهدف مالوش توأم http → كل الـcaptures `URLError` | تغطية/تشخيص كاذب | ✅ مغلق (`5d7c44e`) — `crawl_modes._https_fallback` بيعيد المحاولة **مرة واحدة** على `http` بعد فحص النطاق؛ الـhttps_only sessions لسه ممنوعة تتدرّج |
| G-27 | رسالة فشل الـcapture بتسجّل اسم الاستثناء بس (`URLError`) | تشخيص | ✅ **مغلق** (`G-27`) — السبب بقى في `error_detail`، **وكان بيترمى**: مفيش حد بيقرأه. دلوقتي `summary()` بيجمّعه في `by_error` (مجمَّع بالسبب، مرتّب بالعدد) و`crawl-modes.json` بيحمل `errors` |
| G-28 | `reconcile_interrupted_scans()` بيوسم سكان **حيّ** `failed` بعد restart | تشغيلي | ✅ **مغلق** (`0866e44`) — `scans.owner_pid` + heartbeat كل 20s + `RECONCILE_STALE_SECONDS=120`؛ الصف بيتقفل بس لو المالك ميّت/مجهول **و**آخر نبضة قديمة. **القياس:** reconcile أثناء سكان شغّال أغلق **0** والصف فضل `running`؛ صف بمالك ميّت أغلق **1** → `failed`. 10 اختبارات |
| G-29 | `endpoint_captures` بيتحفظ **مرة واحدة** لكل endpoint (`INSERT OR IGNORE` + PK على endpoint_id) | سلامة دليل | ✅ **مغلق — TTL** (قرار المشغّل): صف أقدم من `CAPTURE_TTL_SECONDS` (7 أيام، `UDJAT_CAPTURE_TTL_SECONDS`) بيتاخد تاني — `status='pending'`، والصف بينتقل للسكان الحالي، والـobservation القديم بيتشال. صف `pending` ما بيتبعتش لعامل تاني أبدًا |
| G-30 | الـmigrations المتدرّجة بتشترك في cache واحد بمفتاح = مسار الـDB، فأول واحدة بتشغّل التانية بتقفلها | تشغيلي/bloker | ✅ **مغلق** (`9bd7fa2`) — كل migration بقى ليه tag (`checkpoints:`/`scanowner:`). **الأثر المقيس:** أي POST سكان على مشروع قديم كان بيرجع **500** (`table scans has no column named owner_pid`) بعد إضافة G-28؛ بقى **302** والسكان 7 اشتغل. اختبار بيبني DB قديم ويشغّل `init_project_db` ثم `create_scan` |
| G-31 | httpx/hakrawler كانوا مستحيل يعدّوا البوابة (argv ناقص `-http-proxy`/`-rl`، وhakrawler env) | تغطية | ✅ **مغلق للـcrawlers** (`d66edf5` + `1cb110b` + `23b9818`) — البروفايلات + قراءة الـenv من `d66edf5`؛ والقبول بالـtransport للـcrawlers بس (`transport_only`) من `1cb110b`/`23b9818`، بعد ما اتقاس إن الـدائرة كانت مغلقة: البوابة ما بتبدأش غير بملاحظة، والملاحظة مش بتتكسب غير بالبوابة. **httpx لسه محتاج ملاحظة** — بند G-39 |
| G-33 | مخزن الـsnapshot داخل الريبو ومشترك بين Kali والويندوز | سلامة أدلة | ✅ **مغلق** (`f9227e6`) — ملف لكل منصة `data/adapter_snapshots.<platform>.json`، والترحيل بينقل snapshots المنصة نفسها فقط وبيسيب الملف المشترك زي ما هو. أثره: `pending_review` الدايم على katana (`approved` لينكس + `observed` ويندوز) انتهى |
| G-34 | نسخة الأداة مقروءة من مثال بروكسي/قيمة flag في نص الـhelp (`127.0.0`, `0.85`) | تشخيص | ✅ **مغلق** (`014e275`) — `_version` بيتخطى أي رقم جوه IPv4، وhttpx بقى عنده `version_probe=('-version',)` |
| G-35 | مفيش طريق اعتماد بعد `drift-warn` غير تعديل JSON بإيد | تشغيلي | ✅ **مغلق** (`a419ff7`) — `--approve-drift TOOL[,TOOL]` بيرقّي الـobserved لـapproved، وأداة بدون observed بتتقال كخطأ مش بتتخمن |
| G-36 | `--doctor` بيبلّغ 7 أعطال بدل حقيقة واحدة: الليلة دي مش scan host | تشخيص | ✅ **مغلق** (`bb6f9db`) — سطر واحد `no scanning toolchain on this host` + نفس السبب في رسالة الـgate. **قرار متعمد:** `tools/bin` مش مصدر بحث للأدوات (مفيش toolchain تاني صامت) |
| G-37 | `searchsploit` usage بيخرج بـ2 → الأدوات بتتعطل وهي شغالة | تغطية | ✅ **مغلق** (`883c29e`) — `help_exit_ok=True`، والـidentity + `-j` لسه هما الحكم (نفس قاعدة G-20) |
| G-38 | ملاحظة دليل قالبية (`<host> <date>: N exchanges`) اتسجلت كأنها تشغيل حقيقي | سلامة أدلة | ✅ **مغلق** (`c85d3af`) — `record_live_acceptance` بيرفض القوالب، و`--revoke-live` بيسحب أي ملاحظة. الملاحظات الثلاثة المزوّفة اتشالت، واتأكدنا: `httpx=False`, `hakrawler=False`, `katana=True` |
| G-32 | الأدوات مش موجودة على جهاز Windows اللي بيشغّل الـdashboard (`go/httpx/hakrawler/katana/wafw00f` كلهم `MISSING`) | بيئة | **مفتوح** — `--doctor` بيقولها صريحة (`missing — not on PATH`)، والـ`partial` في سكان 7 سببه ده مش البوابة. التحقق الحقيقي لازم يتم على Kali |
| G-39 | httpx/nuclei مالهمش gateway في الـcollectors بتاعتهم (`live_hosts`/`tech_fingerprint`/`waf_detect`/`js_analysis`) |
| G-40 | تنازع كتابة على قاعدة المشروع: collector بيفشل بـ`database is locked` رغم `timeout=30` | تشغيلي | ✅ **مغلق — WAL** (قرار المشغّل): `journal_mode=WAL` على قاعدة المشروع ومخزن الـbudget. القياس على نفس السيناريو: `tech_fingerprint` كان بيفشل → بقى findings=1. وWAL كشف سباقًا عابرًا (`readonly`) اتعالج بـretry مع إعادة اتصال في `services.add_endpoint` و`Budget.transaction` |
| تشغيلي | **مفتوح — محتاج قرارك** (§G-40 تحت) |
| بيئة/تغطية | **مفتوح — مش أولوية** (§التقييم تحت) |
**ملاحظة على G-12:** تطبيق `required_headers` على الـdraft التاني  
(`x-aspnet-version`، وهو TP) **شال الـTP**: الهيدر على 17 endpoint وكلمة  
المنتج على tech finding تانية، فالـevidence لكل finding لوحدها. مسيَّب  
بدون بوابة بقصد، والسبب موثّق في الـYAML.

---

## A1 — Authenticated testing (feature جديد · **منفّذ** · مش متحقق على هدف حقيقي)

**التاريخ:** 2026-10-30 · **الحالة:** منفّذ في الجولة (ب) على 5 مراحل (`8be4b3f`…`a5789ac`، 16 اختبار) · **متحقق على هدف حقيقي؟ لأ** — مفيش حساب جاهز على testaspnet، ومفيش حساب هيُستخدم من غير ما تدّيه صراحة · **بند منفصل عن G-23**

**الفكرة:** المشغّل يدّي `username`/`password` جاهزين (CLI/config)، والأداة  
تعمل **POST واحد** على login endpoint وتحتفظ بالـsession، وتستخدمها في  
فحوصات محتاجة مستخدم مسجّل — بالذات **second-order injection**.

**التصميم الكامل:** `DESIGN-authenticated-testing.md`

**الملخص:**

- بيانات من المشغّل فقط — مفيش توليد، مفيش signup، مفيش brute force.
- تسجيل الدخول نفسه **مش** محتاج استئذان كل مرة (البيانات مدخلة صراحة).
- **أي POST تاني بعد الدخول → استئذان فوري** (زي باقي الـmutations).
- اقتراح جديد `second-order-injection-candidate` لما يتشاف  
  (login form + مكان تخزين + مكان عرض) — اقتراح مش تنفيذ.
- كلمة السر: ملف أو env، **مش argv**، ومش في الـDB ولا اللوج ولا التقرير.

**ليه منفصل عن G-23:** G-23 إصلاح صغير (اقتراح sqlmap على حقل اعتماد  
موجود أصلاً). A1 feature كامل (مصادقة + جلسة + فحص من الدرجة التانية).

---

## مرفوض / مؤجل

| البند                                           | القرار                                                                                   |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `testphp.vulnweb.com` / `testhtml5.vulnweb.com` | **مستبعدين من السكان** — مش بيردّوا (timeout على 80 و443 من 3 بيئات). الفحص الدوري مستمر |
| stored-XSS canary جديد على testaspnet           | **مرفوض** — الـsink مؤكد أصلاً، والـcanary هيكتب في لاب عام بدون دليل جديد               |
| Signup SQLi على testaspnet                      | **مش مؤكد** — الضابط والاقتباس متطابقين؛ مش هيتعدّى ثغرة                                 |

---

## G-22 — `arjun` (✅ مغلق: interpreter غلط، ثم قرار تخطٍّ صريح)

**مش قادر أنفّذها:** عندي HTTP API للأداة بس، مفيش shell على Kali. مفيش
endpoint بيشغّل أوامر (وده صح أمنيًا).

**قياس م9 (2026-10-30، بعد الـpip install):** arjun بقى **موجود على الـPATH**
(shof `/preview`: `param_discovery | arjun (fallback: built-in miner)`) لكن
`arjun -h` بيخرج **1**، فالـcontract عطّله وكتب:

```
data/adapter_disabled.sqlite3 → ('arjun', 'probe exited 1; help output is not trustworthy')
param_discovery partial: 4 × "ADAPTER CONTRACT: arjun disabled — its help probe
failed identity/required-flag checks; coverage degraded"
```

**يعني G-22 ما اتقفلش** — والرسالة القديمة `arjun is not on PATH` اختفت فعلًا،
بس مكانها رسالة تعطيل. للمقارنة: arjun 2.2.7 (PyPI) بيعمل `-h` بخروج **0**
و`--stable` موجود في الـhelp، فالمشكلة في الـتثبيت/الـinterpreter مش في العقد.

**التشخيص المطلوب (على Kali):**
```bash
source ~/udjat-venv/bin/activate
which arjun; head -1 "$(which arjun)"
arjun -h >/tmp/a.txt 2>/tmp/a.err; echo "rc=$?"; tail -5 /tmp/a.err
python -c "import requests, dicttoxml, ratelimit; print('deps ok')"
```
لو الـtraceback تبعية ناقصة: `pip install --force-reinstall requests dicttoxml ratelimit`.
بعد ما `arjun -h` يخرج 0، السكان الجاي هيمسح صف التعطيل لوحده
(`ensure()` → `_persist_disable(stem, False)`) — **مش محتاج تمسحه بإيدك**.

**الأثر:** `param_discovery` بيشتغل بالـminer المدمج بدل arjun، والسكان
بيخلص `partial`:
```
BUDGET BLOCKED: adapter has no enforceable shared per-request transport;
coverage incomplete (note: arjun is not on PATH either)
```

**الخطوة المطلوبة (على Kali):**
```bash
source ~/udjat-venv/bin/activate
pip install arjun
python -m app.adapters          # أو: من صفحة /system — لازم يبقى ok
```
بعدها `param_discovery` هيلاقي arjun، والسكان مش هيبقى `partial` بسببها.

**تحقق بعد التثبيت:** السكان الجاي لازم ما يعرضش `arjun is not on PATH`،
و`data/adapter_disabled.sqlite3` يفضل فاضي.

**إغلاق (م4، 2026-10-30):** الـ`arjun` اللي كان على الـPATH كان
`#!/usr/bin/python2` — نسخة 2.2.7 مكتوبة Python 3، فـ`-h` بيرمي `SyntaxError`
ويخرج 1. الفحص اللي كان ناقص هو `head -1 "$(which arjun)"` (G-25 بقى بيحفظ آخر
سطر stderr، فالمرة الجاية الرسالة نفسها هتقول السبب). بعد
`python -m pip install --upgrade arjun` جوّه `~/udjat-venv`: خرج 0، `--stable`
موجود، وصف التعطيل اتمسح من `data/adapter_disabled.sqlite3` **لوحده** (اتأكد:
`rows: []`).

**قرار بعد الإصلاح (مهم):** arjun مالهوش `--proxy` أصلًا، فمستحيل يمشي عبر
بوابة الميزانية الموحّدة. `param_discovery` بقى يسأل البوابة **مرة واحدة**،
يسجّل تحذير واحد، ويكمّل بالـminer المدمج (المسار المعلَن أصلًا كـfallback).
قبل كده كان بيسجّل 5 × `coverage incomplete` كل سكان على أداة مش قابلة
للقياس — ضوضاء بتخفي الـpartial الحقيقي (httpx/hakrawler). **بدون كسر السياسة:**
الأداة مش بتشتغل من غير بوابة، هي بس بتتخطى بصراحة.

---

## بند منفصل — تكرار `iis-shortname-enum` لكل tech finding

على testaspnet اتطلع **اقتراحين** لنفس الادعاء، واحد على
`server-header: Microsoft-IIS/8.5` وواحد على `Microsoft-IIS/8.5` — نفس
الـtech من مصدرين (banner-grab وhttpx-td).

ده **مش** مشكلة دليل: الشرط `applies_to.tech=[iis]` متحقق فعلًا (الهدف IIS)،
والاقتراح "جرّب shortname" صح على أي IIS. المشكلة إن الاقتراح بيتكرر لكل
finding بدل مرة لكل host.

**الإصلاح المقترح:** dedupe على مستوى (playbook, host) للـplaybooks اللي
`applies_to.tech` معرّف عليها ومفيش ليها شرط مسار. **مش منفّذ** — بيغيّر
سلوك كل الـplaybooks اللي من النوع ده، ومحتاج قياس على الكوربس كله.

---

## G-39 — httpx/nuclei بدون gateway: التقييم

**الواقع المقاس (2026-10-31):** أربعة collectors بيطلعوا
`BUDGET BLOCKED` — `live_hosts`, `tech_fingerprint`, `waf_detect`,
`js_analysis` — لأنهم بيستخدموا httpx/nuclei، والـgateway بيتعمل في
الـcrawler بس.

**هل ده نقص تغطية حقيقي؟** لأ، لكل واحد منهم **بديل بايثون شغال**:
- `tech_fingerprint`: 3 findings بالـprobe البديل (مطابق للكونترول).
- `live_hosts`: 2 · `waf_detect`: 1 · `js_analysis`: 5.

**التوصية: جولة منفصلة، أولوية منخفضة.** السبب مش الكسل:
1. مفيش تغطية ضايعة — البديل بيغطي.
2. كل collector محتاج **دورة حياة gateway** خاصة (بدء/إغلاق/حدود)، وده
   بيوسّع سطح الـtransport في أربع أماكن بدل واحد.
3. المكسب سرعة + دقة بصمة، مش اكتشاف جديد.

**لو اتعمل:** يبدأ بـ`tech_fingerprint` (أعلى قيمة، أقل مخاطرة)، ويقيس
الأثر على عدد الـtech findings قبل/بعد، وبعدها `live_hosts`.


---

## G-29 — الـcapture مرة واحدة: القرار المطلوب

**السلوك الحالي (مقصود ومُختبَر):** `endpoint_captures.endpoint_id` هو الـPK،
فأول اكتشاف بيحجز الـcapture، وأي إعادة اكتشاف بتكلف `INSERT OR IGNORE`
**بدون fetch**. مثبّت في `CaptureExactlyOnceTests`.

**الثمن:** السكان الجاي بيستخدم **دليل السكان الأول**. لو الموقع اتغيّر
(صفحة بقت login، هيدر ظهر/اختفى)، الدليل القديم بيفضل، والـmatcher
بيسكور عليه. `scan_id` على الصف بيفضل بتاع أول سكان.

### البدائل

| # | الحل | التكلفة | المكسب |
|---|---|---|---|
| **أ** | تحديث عند كل سكان (`ON CONFLICT DO UPDATE`) | طلب لكل endpoint كل سكان | دليل طازج دايمًا |
| **ب** | PK = (endpoint_id, scan_id) — صف لكل سكان | migration + تحديث كل القارئين + نمو تخزين | تاريخ كامل للدليل |
| **ج** | TTL (مثلاً 7 أيام) — إعادة fetch لو الصف أقدم | طلب لكل endpoint كل أسبوع | طازجية معقولة بتكلفة محدودة |

**القرار: (ج) — منفّذ.** `CAPTURE_TTL_SECONDS` (افتراضي 7 أيام،
`UDJAT_CAPTURE_TTL_SECONDS` للتحكم). الصف بيحتفظ بهويته (PK على
`endpoint_id`) لكن بيتاخد تاني لما يعدّي الـTTL: `status='pending'`،
`scan_id` بيتحدّث، والـobservation القديم (`anon_json`/`auth_json`/
`classification`) بيتشال — لأن حالة جديدة جنب دليل قديم أسوأ من مفيش دليل.
صف `pending` **ما بيتبعتش لعامل تاني** أبدًا (اختبار).

`ttl_seconds=0` بيعيد السلوك القديم (تحديث كل سكان) لو احتجناه.

---

## G-40 — تنازع الكتابة على قاعدة المشروع

**القياس (2026-11-01، demo.testfire.net — أول هدف كبير):**
- السكان الأول: `tech_fingerprint` فشل بعد 89 ثانية بـ`database is locked`.
- بعد إصلاح الـbudget retry: `crawl_modes` بقى بينجح، و`tech_fingerprint`
  **فشل تاني** بنفس الرسالة.

**اللي اتعمل:** `Budget.acquire` بقى بيعيد المحاولة على `OperationalError`
(كان بيرفع فورًا). ده صلّح مسار الـbudget، لكن العيب أعمق:
`get_conn` بيستخدم `timeout=30` (يعني busy_timeout 30 ثانية)، والقفل
اتمسك أطول من كده.

**السبب المرجّح:** مفيش `journal_mode=WAL` في المشروع كله (rollback
journal). في الوضع ده القارئ بيحجب الكاتب والعكس، و`_persist` بيكتب
283 finding + 286 endpoint في معاملة واحدة بينما collectors تانية بتكتب.

### البدائل

| # | الحل | التكلفة | الأثر |
|---|---|---|---|
| **أ** | `PRAGMA journal_mode=WAL` | سطر واحد، لكن بيغيّر سلوك التخزين لكل المشاريع (ملفات `-wal`/`-shm`) | القراء ما بيحجبوش الكُتّاب — الحل القياسي |
| **ب** | `_persist` يكتب على دفعات | متوسط | معاملة أقصر، لكن ممكن تسيب كتابة جزئية لو فشل |
| **ج** | قبول الفشل | صفر | collector بيسقط أحيانًا على الأهداف الكبيرة |

**القرار: (أ) — منفّذ.** `PRAGMA journal_mode=WAL` على `db.get_conn` وعلى
اتصال مخزن الـbudget.

**القياس على نفس السيناريو (demo.testfire.net، نفس الـ9 collectors):**
- قبل: `tech_fingerprint` فشل بـ`database is locked` بعد 89 ثانية.
- بعد: `tech_fingerprint` findings=1، مفيش فشل.

**اللي WAL كشفه:** سباق عابر على إنشاء فهرس الـWAL بيرفع
`attempt to write a readonly database`. مقاس معزولًا: **1 من 12** كاتب
متزامن بيفشل، و11 بينجحوا. اتعالج بـretry **مع إعادة اتصال** (نفس الاتصال
بيفضل فاشل) في مكانين: `services.add_endpoint` و`Budget.transaction`.
