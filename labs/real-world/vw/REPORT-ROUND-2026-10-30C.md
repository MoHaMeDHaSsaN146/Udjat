# تقرير الجولة — 2026-10-30 (ج) · محاولة 9 على testaspnet

**الهدف:** `testaspnet.vulnweb.com` · **الأداة:** Kali `192.168.1.15:8000`
**المشروع:** `vw-aspnet-g14g18` · scan 1 · **المدة:** 14:58:31 → 15:07:34 UTC (543s)
**الإعداد:** نفس إعداد السكان المرجعي بالحرف — 9 collectors، `perf_profile=low`،
scope `=testaspnet.vulnweb.com`، مفيش fuzzing، مفيش session
**صفر تغيير في كود الأداة في الجولة دي** — القياس والـdocs بس.

---

## 0. الـrestart — اتنفّذ ومُثبت

| | PID | بدأ |
|---|---|---|
| قبل | `246232` | 2026-10-30 14:17 UTC |
| بعد | `247164` | 2026-10-30 14:56 UTC |

الطلب: `POST /system/restart` (`confirm=on&force=on`) → 200، والسكان اتعمل
**بعد** الـrestart (14:58:31 UTC). يعني المحاولة 9 اتحققت على عملية جديدة فعلًا،
مش على ذاكرة العملية القديمة.

> ملاحظة أمينة: قبل الـrestart كان وقت تشغيل العملية القديمة (14:17 UTC) **بعد**
> آخر تعديل كود (13:56 UTC)، فالـfix بتاعة G-14/G-15/G-18/G-21 كانت **محمّلة
> بالفعل**. الـrestart ما غيّرش نتيجة؛ اللي كان ناقص هو **سكان حقيقي**، مش إعادة
> تحميل. (التقرير السابق قال "محتاجين restart" — ده كان تشخيص زيادة احتياطًا.)

---

## 1. النقاط الخمس المطلوبة — النتيجة واحدة واحدة

### 1.1 عدد الـfindings والاقتراحات، وهل رجع FP؟

| | المرجع (م8 · `vw-aspnet-g23`) | الجولة دي (م9 · `vw-aspnet-g14g18`) |
|---|---|---|
| endpoints | 44 | 44 |
| findings | 133 | 108 |
| **اقتراحات (matches)** | **20** | **19** |
| discovered_param | 82 | 56 |
| tech | 3 | **4** |
| حالة السكان | `partial` | `partial` |

**الفرق 20 → 19 = ثلاث حركات، مش رقم واحد:**

| الحركة | البند | التصنيف |
|---|---|---|
| **−1** | `robots-sensitive-path-disclosure-scan` اختفى | ✅ G-16 مثبت |
| **−1** | `dalfox` على `amp;amp;NewsAd` اختفى | ✅ جزئي من G-14 |
| **+1** | `opencode4-x-aspnet-version-disclosure` على finding جديدة `ASP.NET 2.0.50727` | ✅ G-18 (TP)، بس **تكرار** على نفس الـplaybook |
| 0 (ظهر بمسار تاني) | `cache-poisoning-probe` **لسه موجود** | ❌ G-21 لسه مفتوح في الـpipeline |
| 0 | `iis-shortname-enum` ×2 | مؤجل بقرارك |
| 0 | `dalfox` على `amp;NewsAd` | ❌ G-14 لسه مفتوح |

**FP اللي كانوا 1→0 أو 2→0:**

- **G-16 (robots):** مثبت. `/robots.txt` لسه بيتكتشف كـendpoint (صفين في
  الـinventory)، ومفيش **أي** اقتراح عليه. الماتشر بقى على المحتوى مش الوجود.
- **G-21 (cache poisoning):** **رجع تاني** — بس مش من نفس المسار. التفاصيل في §3.2.
- **G-12 (MVC / web.config):** مثبت. صفر finding فيها `mvc` أو `web.config`
  في المشروع الجديد. `opencode4-x-aspnetmvc-version-disclosure` مش موجود.

### 1.2 G-14 — الاقتراحات المكررة بسبب HTML entity

**❌ لسه موجودة.** الاقتراح المكرر اتنقص من اتنين لواحد، مش اتشال:

| المرجع | الجولة دي |
|---|---|
| `ReadNews.aspx ? NewsAd` | ✅ موجود |
| `ReadNews.aspx ? amp;NewsAd` | **لسه موجود** (finding 106) |
| `ReadNews.aspx ? amp;amp;NewsAd` | ✅ اختفى |

**السبب الجذري (مقاس، مش تخمين):** الـendpoint اللي بيولّد البارامتر جاي من
**`js_analysis`** مش من الـcrawler:

```
endpoints.id=40  path=/ReadNews.aspx  source=js_analysis
                 query=id=0&amp;NewsAd=ads%2fdef.html
findings.id=106  param=amp;NewsAd  source=endpoint_inventory
```

الـfix (52773c4) اتحطّ في مكانين: استخراج اللينكات في `crawler.py`
و`inputs.query_params()`. لكن `scan.py::_input_candidates()` بيقرأ
`row["query"]` بـ`urllib.parse.parse_qsl` **مباشرة** (سطر 940)، فعود
الـ`&amp;` الخام من مسار `js_analysis` مش بيعدي على التطبيع خالص.
**ده مسار تالت ما اتغطّاش** — عشان كده الاقتراح لسه بيطلع.

### 1.3 G-18 — `X-AspNet-Version` كـevidence رسمي

**✅ مثبت، بدليل كامل في ثلاث طبقات:**

```
findings.id=5      value=ASP.NET 2.0.50727   raw={"software":"ASP.NET 2.0.50727","source":"x-aspnet-version"}
tech_stack.id=4    software_name=ASP.NET  version=2.0.50727  detection_source=x-aspnet-version
match result       matched 4 keyword(s) [net [A], aspnet [A], version [A], x-aspnet-version (header) [B]]
```

الـtoken `x-aspnet-version (header) [Tier B]` جه من قاموس الهيدرز اللي السيرفر
بعتهم فعلًا — يعني الدليل من الرد نفسه، مش من نص الـplaybook. زمن الاكتشاف
14:59:06، في نفس ثانية الـtech_fingerprint.

**ملاحظة صريحة:** الـplaybook طلع **مرتين** — مرة على `ASP.NET` (بدون نسخة،
`fid=4`) ومرة على `ASP.NET 2.0.50727` (`fid=5`). الاتنين صح كادعاء، بس ده نفس
نمط التكرار اللي في `iis-shortname-enum` (اقتراح لكل finding مش لكل host).

### 1.4 السكان كامل ولا `partial`؟

**❌ لسه `partial` — والسبب اتغيّر للأسوأ.**

- الرسالة القديمة `BUDGET BLOCKED: ... (note: arjun is not on PATH either)`
  **مش موجودة خالص** ✅ (النقطة الرابعة حرفيًا اتحققت).
- بس اللي ظهر مكانها أسوأ:

```
collector param_discovery  partial
4 × "tool exited 126: ADAPTER CONTRACT: arjun disabled — its help probe
      failed identity/required-flag checks; coverage degraded"
```

والسجل المحفوظ بيدّي السبب الدقيق:

```sql
-- data/adapter_disabled.sqlite3
('arjun', 'probe exited 1; help output is not trustworthy', '2026-10-30T14:58:32.686262+00:00')
```

**arjun موجود على الـPATH** (شوف `/preview`: `param_discovery | arjun (fallback:
built-in miner)`)، لكن `arjun -h` خرج بكود **1**. الـcontract
(`Contract('arjun', ('-h',), r'(?i)\barjun\b', ('--stable',))`) بيرفض أي خروج
≠ 0 (مفيش `help_exit_ok`)، فالأداة **عطّلته** بدل ما تستخدمه.

**تشخيص مقارن:** arjun 2.2.7 (آخر نسخة على PyPI، اللي نزّلتها وقرأت
`arjun/__main__.py` منها) بيعمل `args = parser.parse_args()` و`-h` بيطلع help
بكود **0** مع `--stable` موجود في الـhelp. يعني الـbinary اللي على Kali
**مش تشغيل صح لـ2.2.7** — غالبًا استيراد فاشل (تبعية ناقصة) أو الـconsole
script بيشاور على interpreter تاني. الرسالة الحقيقية (traceback) **ما اتحفظتش**:
الـprobe بيرمي الـoutput ويسجّل "help output is not trustworthy" (شوف G-25).

**حالة `adapter_disabled.sqlite3`:** كان **فاضي (0 صف)** قبل السكان (اتأكدت
بالقراءة المباشرة)، والصف الوحيد اللي فيه دلوقتي هو صف arjun اللي اتكتب
14:58:32 أثناء سكان النهاردة. مفيش سجل تعطيل قديم. الصف ده **مش هيتشال يدويًا** —
لما arjun يبقى سليم، `ensure()` هيمسحه لوحده (`_persist_disable(stem, False)`).

### 1.5 الستة المؤكدة — لسه 6/6؟

**✅ نعم، مفيش regression.** كل واحدة ليها اقتراح في هذه الـscan:

| # | الثغرة المؤكدة | الاقتراح في السكان الجديد | finding |
|---|---|---|---|
| 1 | SQLi `/Comments.aspx?id` | `sqlmap-injection-probe` | 102 |
| 2 | SQLi `/ReadNews.aspx?id` | `sqlmap-injection-probe` | 104 |
| 3 | Reflected XSS `NewsAd` | `dalfox-xss-probe` | 105 |
| 4 | Stored XSS sink `tbComment` | `dalfox-xss-probe` | 103 |
| 5 | Clickjacking `/login.aspx` | `clickjacking-frame-protection-missing` (0.58) | 29 |
| 6 | SQLi `/login.aspx` (تجاوز مصادقة) | `login-throttle-probe` **+** `sqlmap-injection-probe` على `tbUsername` | 107 |

---

## 2. اللي اتغيّر في التغطية (مش FP — نقص)

`discovered_param` نزل 82 → 56. الفرق **26**، منهم **25** من مسار واحد:
`/about.aspx` (25 بارامتر في المرجع → **صفر** دلوقتي).

**السبب المرجّح — وبصراحة مش مثبت:** `param_discovery` قعد **367 ثانية**
والسقف المعلن `RUN_DEADLINE = 300`. الـfix بتاع G-15 بقى يفحص الـdeadline
**لكل path** (قبل كده كان لكل host، والهدف host واحد فالشرط ما كان بيضرب
أبدًا) — يعني المرجع كان بيعدّي الـ300s ويكمّل `/about.aspx`، والجولة دي
اتوقف. احتمال تاني: استهلاك `MAX_PROBES_PER_HOST = 600` قبل المسار التالت.

**مش قادر أفصل بين الاتنين** لأن الاتنين بيتسجّلوا على مستوى INFO والـrun.log
محفوظ على مستوى WARNING. الخطوة المطلوبة للفصل: سكان بـ`INFO` وقراءة
`param_discovery: run deadline hit` مقابل `per-host probe budget exhausted`.
**الثمن الحقيقي:** التغطية نزلت بمسار كامل عشان السكان يبقى محدود زمنيًا —
مقايضة مش FP، ولازم تتحسب.

---

## 3. الفجوات — التحديث

### 3.1 G-14 — **لسه مفتوح** (تنفيذ غير كامل، مش فكرة غلط)
- الـتطبيع موجود في `crawler.py` و`inputs.query_params()`، وناقص في
  `scan.py::_input_candidates()` (سطر 940) اللي بيقرأ `row["query"]` مباشرة.
- الأثر المقاس: `amp;NewsAd` لسه بياخد اقتراح dalfox مكرر في الـpipeline.
- الإصلاح المقترح: يمر على نفس التطبيع (`inputs.query_params(row["query"])`)
  بدل `parse_qsl` — تعديل سطر واحد، لكنه بيغيّر مدخلات الـbridges كلها،
  فمحتاج قياس قبل/بعد على testaspnet **و** ginandjuice. **مش منفّذ** الجولة دي.

### 3.2 G-21 — **لسه مفتوح في الـpipeline** (الـfix غطّى الـengine بس)
- الادّعاء القديم (`matched 6 keywords`) **اختفى** ✅ — يعني `3c05e35` شغال.
- لكن الاقتراح رجع من **الـcoverage bridge**:
  `[scan 1] coverage bridge: live host cache-key probe`
- الشرط في `scan.py::_bridge_cors_and_hygiene` → `live_hosts.has_cache_signal()`
  → `CACHE_SIGNAL_HEADERS` فيها **`cache-control`**، والهدف بيرجّع
  `Cache-Control: private`. و`private` صراحة **مش** shared cache.
- يعني: الـbridge بيسأل "فيه هيدر cache؟" والـengine بقى بيسأل "فيه دليل
  shared cache؟" — السؤالين مش نفس السؤال، والفرق بيطلّع نفس الاقتراح.
- **القياس الأمين لـG-21 في الـpipeline هو 1 → 1**، مش 1 → 0 زي ما اتسجل
  في تقرير الجولة السابقة (اللي كان قياس engine/replay).

### 3.3 G-22 — **لسه مفتوح، وبقى أوضح**
- `pip install arjun` وصل: arjun **موجود** على الـPATH.
- لكن العقد بيرفضه: `arjun -h` خرج 1.
- الأثر: `param_discovery` `partial` + `adapter_disabled` فيه صف arjun.
- اللي محتاج يتعمل **على Kali** (أنا ماعنديش shell هناك):
  ```bash
  source ~/udjat-venv/bin/activate
  which arjun; head -1 "$(which arjun)"     # الـshebang بيشاور على أنهي python؟
  arjun -h >/tmp/a.txt 2>/tmp/a.err; echo "rc=$?"
  tail -5 /tmp/a.err                        # traceback الاستيراد
  python -c "import requests, dicttoxml, ratelimit; print('deps ok')"
  ```
  لو الـtraceback تبعية ناقصة: `pip install --force-reinstall requests dicttoxml ratelimit`.

### 3.4 G-24 (جديد) — `hakrawler` بيتفحص بـ`-h` في الـcollector كمان
الـadapter contract اتصلّح (G-20) وبقى `-help`، لكن **مسار التشغيل** لسه
بيبعته `-h`:
`app/collectors/crawler.py:61` → `_shell.run([engine, '-h'])` قبل التشغيل.
بالنسبة لـhakrawler ده معناه "custom headers" → الخروج 2 + تحذير
`coverage incomplete` على كل سكان:

```
[scan 1] crawler partial: tool exited 2: flag needs an argument: -h
         Usage of hakrawler: -d int  -dr  -h string ...
```

الـhelp اللي رجع فيه `-dr` فالأداة كمّلت، لكن التغطية اتسجلت ناقصة والسبب
**probe غلط مش فشل أداة**. نفس عائلة G-20، في طبقة تانية.
**مش منفّذ** — محتاج قرار: `-help` لـhakrawler و`-h` لـkatana، على مستوى الـcollector.

### 3.5 G-25 (جديد) — الـprobe بيرمي الـoutput، فالسبب مش actionable
`adapters.probe()` بيرجّع `probe-failed` بكود الخروج بس، والـstderr/الـtraceback
بيترموا. النتيجة: المشغّل بيشوف "help output is not trustworthy" وما يقدرش
يعرف إن arjun عنده `ModuleNotFoundError`. حفظ آخر 400 بايت من الـstderr في
`detail` هيكفي. **مش منفّذ** (تغيير في طبقة الـadapters يحتاج اختبارات
للـcontracts التانية — مفيش سبب أعمله في جولة القياس).

---

## 4. حالة الـ17 خلية

**13/17 كما هي — لم تُعد القياس في الجولة دي.** مفيش تغيير كود النهاردة
(الجولة كلها docs + سكان)، ومفيش سكان على ginandjuice، فمفيش خلية ممكن تتحرك.
آخر قياس: `REPORT-2026-10-29-round18.md §6`.

---

## 5. الـsuite

**ما اشتغلتش — عن قصد.** صفر تغيير في كود الأداة في الجولة دي (الـcommit الوحيد
كود مش موجود، تقرير + ROADMAP). تشغيل 2575 اختبار لتوثيق مفيش حاجة تتغير فيه
مش تحقق، هو طقس.

---

## 6. خلاصة صادقة

| # | المطلوب | النتيجة |
|---|---|---|
| 1 | عدد الـfindings + رجوع FP | 20 → **19**؛ G-16 وG-12 مثبتين؛ **G-21 رجع من مسار تاني**؛ مفيش FP جديد |
| 2 | G-14 | **❌ لسه مفتوح** — `amp;NewsAd` باقي، مسار `js_analysis` مش مغطى |
| 3 | G-18 | **✅ مثبت** بدليل من الهيدر في findings + tech_stack + الـmatch |
| 4 | سكان كامل مش partial | **❌ لسه partial** — رسالة arjun القديمة اختفت، وظهرت رسالة "arjun disabled" |
| 5 | 6/6 ثغرات | **✅ 6/6**، مفيش regression |

**التقييم:** 2 من 4 نجحوا زي المتوقع (G-18، والـ6/6)، وواحد جزئي (G-14)،
وواحد فشل بصورتين (G-22/G-21). اللي اتحقق في الجولة دي **أكتر** من رقم:
ثلاث مسارات إصلاح اتأكد إنها مش شغالة أو ناقصة، وده بالظبط اللي كان مستحيل
يظهر بدون سكان حقيقي.

**المحاولات على testaspnet: 9/10.**
