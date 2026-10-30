# ROADMAP — العمل على أهداف vulnweb الحقيقية

**آخر تحديث:** 2026-10-30 (ج) · المرجع: `testaspnet.vulnweb.com` (الوحيد اللي بيرد)
**آخر قياس حقيقي:** محاولة 9 · `vw-aspnet-g14g18` · 19 اقتراح · `partial` (`REPORT-ROUND-2026-10-30C.md`)

> الغرض: مكان واحد لحالة كل فجوة اتكشفت على أهداف حقيقية. قبل كده كانت  
> متبعترة بين `REPORT-FINAL-ASPNET.md §7` وتقارير الجولات.



---

## الفجوات (G-*)

| # | الفجوة | النوع | الحالة |
|---|---|---|---|
| G-12 | Microsoft banner collision (IIS → MVC/web.config/shortname) | FP | **جزئي** — MVC (`39739b1`) وweb.config (`0de985e`) مغلقين. `iis-shortname-enum` **مش فجوة دليل**: شرط `applies_to.tech=[iis]` متحقق، والتكرار فيه per-host |
| G-13 | `id` على endpoint فيه أكتر من input بيتم رميه | FN | ✅ مغلق (`a6dde04`) |
| G-14 | HTML entity double-decode (`&amp;`) → اقتراحات مكررة | noise | **جزئي — مفتوح** (`52773c4` غطّى `crawler.py` و`inputs.query_params`). مسار `js_analysis` لسه بيعدّي `&amp;` خام: `scan.py::_input_candidates` سطر 940 بيستخدم `parse_qsl` على `row["query"]` مباشرة. القياس (م9): `amp;NewsAd` لسه بياخد dalfox، `amp;amp;NewsAd` اختفى |
| G-15 | `param_discovery` deadline مش متطبق | بطء | ✅ مغلق (`f4699b4`) — القياس (م9): الـdeadline بقى بيضرب فعلًا (367s مقابل سقف 300)، والثمن `/about.aspx` ما اتمّش تعدينه: 25 بارامتر في المرجع → 0 |
| G-16 | `robots` playbook بيتطابق بوجود الملف مش بمحتواه | FP | ✅ مغلق (`9633ea6`) |
| G-17 | غياب XFO/CSP مش متسجل → clickjacking ما بيضربش | FN | ✅ مغلق (`c020a75`) |
| G-18 | `tech_fingerprint` مش بيسجّل `X-AspNet-Version` | evidence gap | ✅ مغلق (`4cbf1a9`) |
| G-19 | `Signup.aspx` اتصنّف login form | FP | ✅ مغلق (`3267113`) |
| G-20 | `hakrawler` بيتعطّل (`-h` = custom headers) → سكان `partial` | تغطية | ✅ مغلق (`f4ca3ef`) |
| G-21 | `cache-poisoning-probe` بيطابق على "الموقع حي" | FP | **جزئي — مفتوح في الـpipeline** (`3c05e35` شال مسار الـkeywords). الـcoverage bridge لسه بيضيفه: `scan.py::_bridge_cors_and_hygiene` → `live_hosts.has_cache_signal` → `cache-control` من `CACHE_SIGNAL_HEADERS`، والهدف بيرجّع `Cache-Control: private`. القياس (م9): **1 → 1** مش 1 → 0 |
| G-22 | `arjun` مش متثبّت على Kali → `partial` | بيئة | **مفتوح (تشخيص أدق)** — `pip install arjun` وصل (arjun على الـPATH) لكن `arjun -h` بيخرج **1**، فالـcontract عطّله: `probe exited 1; help output is not trustworthy` (م9) |
| G-23 | الأداة بتشوف login كسطح throttle مش injection | FN | ✅ مغلق (`add6831`) |
| G-24 | `hakrawler` بيتفحص بـ`-h` في الـcollector (مش في الـadapter) | تغطية | **جديد (م9)** — `app/collectors/crawler.py:61` بينادي `[engine, '-h']` قبل التشغيل. في hakrawler `-h` = custom headers → خروج 2 → تحذير `coverage incomplete` على كل سكان. الـcontract اتصلّح في G-20، المسار ده لأ |
| G-25 | الـadapter probe بيرمي الـstderr، فالسبب مش actionable | تشخيص | **جديد (م9)** — `adapters.probe()` بيرجّع `probe-failed` بكود الخروج بس؛ traceback الاستيراد (اللي كان هيشرح G-22 في ثانية) بيترمى |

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

## G-22 — `arjun` مش متثبّت على Kali (محتاج خطوة يدوية منك)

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
