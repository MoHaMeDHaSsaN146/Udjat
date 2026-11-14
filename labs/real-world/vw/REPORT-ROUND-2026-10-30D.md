# جولة 2026-10-30 (د+هـ) — الـprobe، الـstderr، الـhttps الميّت، والـcache الكاذب

**الهدف:** `testaspnet.vulnweb.com` (HTTP 200، HTTPS ميّت) · **المشروع:** `vw-aspnet-g14g18`
**السكانات:** م4 (18 اقتراح) و م5 (17 اقتراح) · **الاختبارات:** 2590 خضراء

---

## 1. المشاكل وأسبابها الحقيقية

### G-22 — `arjun` على Kali: الـinterpreter، مش العقد

`arjun -h` كان بيخرج 1. الـconsole قال `SyntaxError`، والـshebang حسم السبب:
`#!/usr/bin/python2` — الـpip اللي ثبّته كان بتاع Python 2، والكود (2.2.7) Python 3.
`python -m pip install --upgrade arjun` جوّه `~/udjat-venv` → `rc=0`، `--stable` ظاهر،
وصف التعطيل في `data/adapter_disabled.sqlite3` اتمسح لوحده (`rows: []`).

**قرار تالٍ:** arjun مالهوش `--proxy` أصلًا (الـhelp كامل: `-u -o -oT -oB -d -t -w -m -i
-T -c -q --rate-limit --headers --passive --stable --include --disable-redirects
--casing`). يعني مستحيل يمشي عبر بوابة الميزانية — وهي بترفضه بحق. قبل الإصلاح كان
بيسجّل **5 × `coverage incomplete`** كل سكان على أداة مش قابلة للقياس، وده بيخفي
الـpartial الحقيقي. دلوقتي بيسأل البوابة **مرة واحدة**، يسجّل تحذير واحد، ويكمّل
بالـminer (المسار المعلَن كـfallback). مفيش كسر سياسة: الأداة مش بتشتغل بلا بوابة،
هي بتتخطى بصراحة.

### G-24 — الـhelp flag كان ثابت في الـcollector

`crawler.py` كان بيبعت `-h` لكل محرّك. في hakrawler `-h` = custom headers → خروج 2.
والطبقة التانية: `ShellResult.__post_init__` كان بيعدّ **أي** خروج > 1 "تغطية ناقصة"،
فلو صلّحنا الـflag بس كان hakrawler هيرجع 2 (Go flag package) والرسالة تفضل.
الإصلاح: الـflag من `CONTRACTS[engine].probe` + حقل `introspection` بيمنع عدّ خروج
الـprobe كفقدان تغطية (الـtimeout لسه بيتحسب).

### G-25 — سبب التعطيل كان أعمى

`probe()` بيرجّع `probe-failed` بكود الخروج بس. بقى يحفظ آخر سطر non-empty من الـstderr
(سقف 240 حرف)، فلو G-22 حصل تاني الرسالة نفسها هتقول `SyntaxError`.

### G-26 — https ميّت على الهدف، ومالوش توأم

`:80` بيرد 200 و`:443` timeout. سكان 2: 26 من 34 التقاطات `URLError`، endpoints بهيدرز
**2**، فـclickjacking (اتنين) وlogin-form اختفوا — وده شكله انحدار كود. الإصلاح:
`crawl_modes.capture` يعيد المحاولة **مرة واحدة** على التوأم `http` بعد فحص النطاق؛
`jar_for` لسه بيرفض تنزيل جلسة https_only، و`http` مالوش توأم فمفيش loop.

### G-27 — رسالة الفشل كانت بتقول نوع الاستثناء بس

`{"error": "URLError"}` مش بيقول timeout ولا refused ولا DNS. بقى فيه
`error_detail` من `URLError.reason` (سقف 200) وبيتحفظ في الـevidence projection.
القياس المباشر: كل فشل بقى يقرأ `URLError: timed out`.

### G-21 — `Cache-Control: private` كان دليل "فيه كاش"

الـcoverage bridge بيسأل `live_hosts.has_cache_signal`، واللي كان بيقبل أي هيدر من
`CACHE_SIGNAL_HEADERS` بما فيهم `cache-control`. الهدف بيرجّع `private`، و`private`
وعد بأن **مفيش** كاش مشترك بيخزّن الرد — يعني كان بيقترح cache poisoning بدليل عكسي.
البوابة بقت تطلب دليل كاش مشترك: هيدر CDN (`age`, `x-cache`, `cf-cache-status` …) أو
`public`/`s-maxage`/`max-age`؛ و`private`/`no-store`/`no-cache` بتحسم ضد إلا لو
مصحوبة بـ`public`/`s-maxage`.

### G-28 / G-29 — حاجتين اتلقوا أثناء التشغيل

- **G-28:** after restart، `reconcile_interrupted_scans()` في العملية الجديدة بيعدّ أي
  صف `running` "من عملية سابقة" → سكان 3 اتوسم `failed` بعد 10 ثواني وهو شغّال.
  متعمّد عدم إصلاحه: الإصلاح الصح (owner pid/heartbeat) أكبر من الجولة، وأثر الإصلاح
  الخاطئ (صفوف phantom تمنع الـrestart) أسوأ. القاعدة المؤقتة: استنّى تغيّر الـPID،
  ومتعملش restart في نص سكان.
- **G-29:** `endpoint_captures` بيتحفظ **مرة واحدة لكل endpoint** (`INSERT OR IGNORE`
  + `UNIQUE(endpoint_id)`), فصحة الـcapture في أي سكان بعد الأول مش قابلة للتدقيق من
  الـDB. عشان كده الدليل تحت جاي من A/B مباشر، مش من الجدول.

---

## 2. قبل/بعد

| القياس | قبل | بعد | الدليل |
|---|---|---|---|
| `flag needs an argument: -h` في run.log | موجود (م2/م3) | **مش موجود** (م4/م5) | `runs/*/run.log` |
| صفوف `adapter_disabled` | 1 (`arjun`) | **0** | `data/adapter_disabled.sqlite3` |
| تحذيرات "coverage incomplete" لـarjun | 5 لكل سكان | **1 تحذير صريح** | run.log م5 |
| التقاطات https ناجحة (A/B، 8 endpoints) | 0/8 (`URLError: timed out` ×8) | **8/8 بهيدرز** | `capture-ab-2026-10-30.json` |
| `cache-poisoning-probe` | 1 (م1/م2/م4) | **0** (م5) | `results-...-roundE-scan5.json` |
| اقتراحات | 19 (م1) / 17 (م2) / 18 (م4) | **17** (م5) | نفس الملف |
| الثغرات المؤكدة المغطاة باقتراح | 4/6 (م2، بعد موت https) | **5/5 + 3/3 disclosures** (م5) | م5 matches |

**الفرق الوحيد 18 → 17 هو إزالة G-21.** مفيش اقتراح تاني ضاع: مفيش `new in 5`
ومفيش `gone` غير `cache-poisoning-probe`.

---

## 3. حالة الأهداف

| الهدف | الحالة الآن | ملاحظة |
|---|---|---|
| `testaspnet.vulnweb.com` | HTTP 200 · HTTPS **ميّت** | الهدف المرجعي؛ الإصلاحات كلها مقاسة عليه |
| `testphp.vulnweb.com` | **ميّت** (http/https = 000) | مش قابل للفحص الدوري حاليًا |
| `testhtml5.vulnweb.com` | **ميّت** (http/https = 000) | نفس السبب |
| `ginandjuice.shop` | HTTPS 200 (http → 302) | هدف المقارنة؛ متاح |

---

## 4. الثغرات النهائية على testaspnet (بدليل تنفيذ فعلي)

**5 ثغرات مؤكدة:** SQLi في `ReadNews.aspx?id` و`Comments.aspx?id` (boolean differential
3/3)، reflected XSS في `ReadNews.aspx?NewsAd`، stored-XSS sink في `Comments.aspx`
(`tbComment`)، وclickjacking في `login.aspx` (iframe عبر الأصل + غياب XFO/CSP).
**+ 3 disclosures:** `Server: Microsoft-IIS/8.5`، `X-AspNet-Version: 2.0.50727`،
`X-Powered-By: ASP.NET`.

**الأداة بتغطيها باقتراحات:** 5/5 ثغرات + 3/3 disclosures (م5). قبل الجولة كانت م2
بتغطي 4/6 بس بسبب موت https، وكانت بتضيف اقتراح cache كاذب.

---

## 5. الملفات

`results-kali-aspnet-roundD-scan4.json` · `results-kali-aspnet-roundE-scan5.json` ·
`capture-ab-2026-10-30.json` · `ROADMAP.md`

---

## 6. هدف المقارنة: `ginandjuice.shop` (سكان 2، 2026-10-30)

نفس الـ9 collectors، `perf_profile=low`، `fuzz_mode=off`. النتيجة: **partial · 9 اقتراحات**
(سكان 1 في 2026-10-26 كان 8). الـendpoints 176 → 185.

| | سكان 1 (2026-10-26) | سكان 2 (اليوم) |
|---|---|---|
| اقتراحات | 8 | 9 |
| `header-route-override` | — | **جديد** |
| `cache-poisoning-probe` | — | — (صح: الهدف مابيرجّعش أي هيدر كاش) |
| `dalfox` / `sqlmap` | 6 | 6 |
| `transport-hygiene-check` | 1 | 1 |

**مفيش اقتراح ضاع** بين السكانين؛ الإضافة الوحيدة هي `header-route-override`.

**التحقق اليدوي (read-only GET، من غير أي mutation):**

```
GET /udjat-sentinel-9f2a                      → 404  (7350 bytes)
GET /udjat-sentinel-9f2a  X-Original-URL: /   → 200  (10487 bytes)  ← صفحة الرئيسية
GET /udjat-sentinel-9f2a  X-Rewrite-URL:  /   → 404  (7350 bytes)
GET /this-path-does-not-exist-9f2a            → 404  (7350 bytes)
```

يعني الـorigin **بيحترم `X-Original-URL`** ويخدم مسار مختلف عن اللي اتطلب: مسار
مش موجود بيبقى 200 بمحتوى الصفحة الرئيسية. ده سلوك حقيقي متكرر (مش عشوائي)،
والـsentinel + الحالتين الضابطين بيثبتوا إنه related بالهيدر مش catch-all للـSPA.
**تصنيف مقترح:** authorization/routing bypass class — لازم تأكيد إضافي على مسار
محمي (مش الرئيسية) قبل أي تصنيف نهائي، وده محتاج جلسة/إذن.

**الفرق عن testaspnet:** هناك الاقتراح كان FP (الكاش) وهنا اكتشاف حقيقي — نفس
الكود، وده اللي بيوضح إن البوابة بقت تفرّق.
