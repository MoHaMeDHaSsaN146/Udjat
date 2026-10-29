# إصلاحات جولة 8 — خمس دورات قياس/إصلاح (2026-10-28)

**الهدف:** `https://ginandjuice.shop` · **المرجع الثاني:** DVWA `http://192.168.1.15`
· **صفر mutation** (كل الطلبات GET) · **pacing** زي ما هو (2 req/s لكل host من `app/budget.py`)
· **مفيش push**.

> كل رقم تحت مقاس فعلًا في الجولة دي. اللي ماتقاسش مكتوب في «الحدود» في الآخر،
> مش متحسّن بكلام.

---

## 0. الخلاصة الرقمية

| | قبل الجولة | بعد الجولة |
|---|---|---|
| suggestions على ginandjuice | **7** (a3/a5) / 6 (a4) | **3** |
| فيها false positive | **5** | **1** |
| route-level hit (param غير مؤكد) | 1 | 1 |
| observation صحيحة خارج القائمة | 1 | 1 |
| js sinks في المخزون | 0 | **11** |
| مكتبة الـplaybooks | 416 | 416 (مفيش draft جديد) |

الـ3 الباقيين بعد الجولة: `dalfox-xss-probe` على `/catalog` (route-level)،
`sqlmap-injection-probe` على `/blog` (FP متبقّي ومُوثّق)، و`transport-hygiene-check`
(observation حقيقية خارج القائمة المعلَنة). التفصيل في §7.

---

## 1. R1 — `hdr:location`: من «دليل» إلى «تأكيد فقط»

**العيب المقاس (جولة 8 الأصلية):** نفس المسار `/my-account` طلّع توكن
`hdr:location` في run (Location مطلق) وما طلّعوش في run تاني (Location نسبي)،
والـsuggestion بتاع `opencode2-2fa-simple-bypass` ظهر واختفى معاه. والموقع
**مفيهوش 2FA خالص**.

**الإصلاح** (`app/playbook_engine.py`):
1. التوكن بيتولّد من الـLocation مطلق أو نسبي — نفس المسار = نفس الدليل.
2. `hdr:location` اتحط في `_NON_DECIDING_TOKENS`: يقدر يؤكد مع دليل بنيوي
   حقيقي، وما يقدرش يقرر لوحده (نفس سابقة `hdr:set-cookie`).

**التست:** `tests/test_location_evidence.py` — 7 حالات (نسبي، مطلق، عدم تسريب
هدف الـredirect، عدم كفاية status+location، والتأكيد مع دليل حقيقي).

**القياس (إعادة تشغيل الـmatcher على الـDBات المخزنة، مش على كلام التقرير):**

| مشروع | صفوف 2FA بالكود القديم | بالكود الحالي |
|---|---|---|
| `gj-r8-a3` | 3 | **0** |
| `gj-r8-a4` | 2 | **0** |
| `gj-r8-a5` | 3 | **0** |

مفيش playbook تاني اتغيّر في نفس التجربة (الفرق كله 2FA).
**الحد:** التوكن لسه بيأكد لو فيه دليل بنيوي حقيقي (مقصود).

---

## 2. R1b — قاعدة `status` كانت معطّلة (اتكشفت وأنا بقيس R1)

**العيب:** التوكنات مكتوبة `status:200` / `status:2xx`، لكن
`_NON_DECIDING_TOKENS` كان فيه النص الحرفي `"status"` — فما طابقش ولا مرة،
و`strong_b` كان بيعتبر **أي** status دليلًا كافيًا. يعني قاعدة «200 لوحده ما
يقررش» الموثقة من 2026-10-24 كانت **غير فعّالة**.

**الإصلاح** (`_tier_gate`): استثناء `cls == "status"` من `strong_b` — الـclass
هو الفاصل الموثوق، مش النص.

**التست:** `tests/test_host_title_gate.py` — 5 حالات، منها إن عنوان
`live host [200]` ما يقدرش يؤكد، وإن توكن بنيوي (hdr) لسه بيأكد.

**القياس A/B على كل الـDBات المخزنة** (`labs/real-world/ab_status_gate.py`،
نفس `match_all` الحقيقي، بوابتين: القديمة والجديدة):

```
108 مشروع متأثر · 159 suggestion اتشال · 0 suggestion اتضاف
http-methods-xst        86
cache-poisoning-probe   28
kubernetes-api-unauth    2   (على صف Portainer مش k8s — FP)
```

- **t815 (الأساس الحالي لـDVWA):** 5 مشاريع، **5 اتشالوا / 0 اتضافوا** — وكلهم
  `http-methods-xst` على صف الـlive_host، **مفيش ولا module اتأثر**.
- **عينة DVWA (dvwa4…dvwa12):** كل مشروع خسر `http-methods-xst` واحد بس.
- مثال الـFP اللي اتشال: `kubernetes-api-unauth` على finding
  «reachable Portainer on 192.168.1.2/» — النتيجة الجديدة **0.0**.

**ليه ده مش تلميع:** الـ159 دول كلهم اقتراحات «جرّب كذا» على صفوف host/tool
من غير أي observation (مفيش XST، مفيش cache HIT). مفيش suggestion حقيقي اتشال
في العينة كلها، والـDVWA modules ما اتأثرتش.

---

## 3. R2 — الفشل الصامت (L1)

**العيب المقاس:** الـbudget store المشترك كان تالف → كل طلب بيموت عند
`INSERT INTO permits` → الـcrawl رجع **0 endpoints** وكأن الهدف سليم؛
و`PermissionError` (رفض scope) كانت بتتبلع جوه `except OSError` في الـcrawler.

**الإصلاح:**
- `app/budget.py`: خطأ المتجر بيطلع برسالة فيها **مسار الملف** و**`UDJAT_BUDGET_DB`**
  كحل، مش رسالة sqlite خام.
- `app/collectors/crawler.py`: `PermissionError` بتترفع تاني (مش فشل URL واحد)؛
  فشل النقل العادي لسه per-URL.

**التست:** `tests/test_silent_failures.py` — 4 (تسمية الملف والحل، القفل
بيتساب لإعادة المحاولة، رفض scope ≠ crawl فاضي، فشل النقل لسه per-URL).

**الحد:** ده إصلاح سلوك عند الفشل، مش بيغيّر رقم suggestions — والقياس بتاعه
هو إن الحالة اللي كانت بتطلع «0 endpoints بصمت» بقت بتطلع exception بالسبب.

---

## 4. R3 — `/blog` و `/blog/`: نفس الـendpoint مرتين

**العيب المقاس (المحاولة 4):** الـcrawler سجّل `/blog` و `/blog/` كـendpointين،
والـform bridge عمل queue لنفس بروب sqlmap مرتين (finding 195 و196).

**الإصلاح:**
- `_suggestion_endpoint_key`: بيتشال الـtrailing slash من المسار (مع lowercase،
  من غير query) — المفتاح بيتوحّد، والعرض لسه بيوري المسار الحقيقي.
- `scan._bridge_form_inputs`: نفس الطية على `route_key` قبل الـqueue.

**التست:** `tests/test_suggestion_canonical.py` — 6 (slash، query variants،
case/host، params مختلفة تفضل مختلفة، الجذر، raw_json ناقص).

**القياس:**

| run | sqlmap rows |
|---|---|
| a4 (قبل) | 4: `/blog`، `/blog/`، `/blog/post`، `/catalog/product` |
| r3 (بعد R3) | 3: `/blog` مرة واحدة |
| final (بعد R4 كمان) | 1: `/blog` |

---

## 5. R4 — بوابة «القيمة المرفوضة» قبل اقتراح الحقن (L3)

**العيب المقاس:** `_input_playbook` بيوزّع البروبات حسب **نوع الحقل**، فكل
param نصي/رقمي بقى sqlmap. على ginandjuice: `/blog/post?postId=1'` →
**400 (20 بايت)** و`/catalog/product?productId=1'` → **400**، والاتنين
اتقترح عليهم sqlmap برضه.

**الإصلاح** (`app/scan.py::_quote_rejects_param`): طلب **GET واحد read-only**
بيضيف quote للـparam:
- 400/422 → التطبيق ق讀 القيمة ورفضها → **ما بيتعملش queue**؛
- 200/3xx/5xx أو فشل نقل → **fail-open** (السلوك القديم)، لأن الفشل مش دليل سلبي؛
- POST/body candidates ما بتتلمسش (الـcheck هو اللي بيعملها بإذنها)؛
- `UDJAT_BRIDGE_QUOTE_PROBE=0` لإيقافها.

**التست:** `tests/test_quote_reject_gate.py` — 10 (400، 422، 500، 403، رد
عادي، فشل نقل، POST، body، شكل الـURL، الـkill switch).

**القياس على ginandjuice:**

| | قبل R4 (r3) | بعد R4 (r4b) |
|---|---|---|
| suggestions | 7 | **5** |
| بروبات quote | — | **2** بالظبط |
| النتيجة | — | الاتنين 400: `postId` على `/blog/post`، `productId` على `/catalog/product` |
| sqlmap rows | 3 | **1** (`/blog`) |

**اكتشاف أثناء القياس واتصلح:** أول تنفيذ عمل **48 طلب** (24 لكل param) لأن
الـinventory بيكرر نفس الـroute لكل service، والـcontinue كان بيحصل قبل ما
المفتاح يتسجّل في `queued`. بعد الإصلاح: **2 طلبات** بس.

**تحقق DVWA (low، collector set مختصر):** الـsqlmap rows **اتفضلت** (finding
73 على `/vulnerabilities/sqli/`، 74 على `sqli_blind`) — **صفر suppression**
على DVWA، والبوابة ما اشتغلتش خالص هناك (مفيش سطر «answers a quote» في الـlog).

---

## 6. R5 — جرد الـDOM sinks (L5 — أكبر فجوة في التقرير)

**العيب المقاس:** `js_analysis` بيحمّل 15 ملف JS على ginandjuice وما بينظرش
جواهم خالص، و4 فئات معلَنة على `/blog` (DOM XSS، prototype pollution، CSTI،
DOM open redirect) مالهاش أي تمثيل في المكتبة (كلها server-side tokens).

**الإصلاح** (`app/collectors/js_analysis.py`):
- `sink_hits()`: `innerHTML/outerHTML` assignment، `document.write`، `eval`،
  `new Function`، `location=`/`location.href=`، `__proto__`،
  `addEventListener('message')` — مع تجاهل المقارنات (`===`).
- finding جديد `kind="js_sink"` (category INFO، واحد لكل URL+sink، سقف 200/host).
- **قاعدة صارمة** (`playbook_engine._INVENTORY_KINDS`): `js_sink` **ما بيتطابقش
  أبدًا** وما بيدخلش corpus الإحصاء — عشان مجرد وجود sink ما يزوّدش specificity
  tokens تانية ويحرّك suggestions بعيدًا.

**التست:** `tests/test_js_sink_inventory.py` — 12 (كل pattern، المقارنة ≠
assignment، نص عادي، إن الـkind جرد، صفر score، وإن الـsink ما بيحركش نتيجة
finding تاني).

**القياس (gj-r8-r5):**

```
js_analysis: 11 pages, 15 js files, 0 maps, 9 endpoints, 22 edges, 22 unconfirmed, 11 sinks
suggestions: 5 → 5  (نفس المجموعة بالاسم)
```

الـ11 sinks منهم: `location-assign` في inline script على **`/blog`** (نفس
الـsink المعلَن لـDOM open redirect)، و`proto-pollution` في React، و`innerHTML`
في Angular/React — **جرد مش ادعاء**، ومفيش suggestion جديد.

---

## 7. الحالة النهائية على الهدف (gj-r8-final)

```
status=partial in 190s · findings=208 · endpoints=168 · captures=168
forms=43 · params=48 · sinks=11 · quote probes=2
suggestions=3 · library=416
capture statuses: {200: 88, 302: 75, 405: 2, 404: 3}   ← صفر 429/403
```

| # | suggestion | الحكم | الدليل |
|---|---|---|---|
| 1 | `dalfox-xss-probe` → `/catalog?searchTerm` | **route-level، param غير مؤكد** | `/catalog` هو المسار المعلَن للـreflected XSS؛ quote متعمول عنه بـbackslash |
| 2 | `sqlmap-injection-probe` → `/blog?search` | **FP متبقّي** | 200، الانعكاس HTML-escaped، صفر SQL error، والموقع ما بيعلنش SQLi على `/blog` |
| 3 | `transport-hygiene-check` → الجذر | **observation صحيحة خارج القائمة** | HSTS غايب فعلًا من كل الردود |

**الدقة:** 0 true positive مؤكد · 1 route-level · 1 observation · **1 FP**
(كان 5). الـ11 sink جرد مش ادعاء.

---

## 8. الحدود — اللي ماتقاسش أو لسه ناقص

1. **DVWA 4 levels كاملة ماعادتش اتقاست في الجلسة دي.** محاولتين بالـcollector
   set الكامل اتقتلوا بعد `js_analysis` (الـscan ساب `running`، مفيش traceback)،
   والمكتملة الوحيدة كانت **low** بـcollectors مختصرة (132s). فيها: sqlmap
   محفوظ على `/sqli/` و`/sqli_blind/`، وصفر `http-methods-xst` (متوقع من R1b).
   **يعني جملة «180 OK» من الجولات السابقة مش مُعاد إثباتها هنا.**
2. **`/blog?search` لسه FP.** بوابة الـquote بتشوف 200، ومفيش طريقة read-only
   تثبت غياب SQLi من غير mutation أو timing مقصود.
3. **`js_sink` مالوش playbook** — مقصود: أي playbook على sink عام هيدّي FP على
   كل موقع فيه JS.
4. **R1b اتقاس على DBات مخزنة** (108 مشروع) + عينة DVWA؛ محتاج جولة إعادة قياس
   كاملة على الأربع levels لما البيئة تسمح.
5. **50% من قيمة التقرير الأصلي (11 فئة مش مغطّاة)** لسه واقفة: الـsink جرد
   أول خطوة بس، مش كاشف.

---

## 9. التحقق (tests)

البيئة بتقتل أي عملية Python واحدة بعد ~5 دقايق، فالتشغيل اتقسّم دفعات:

| دفعة | العدد | النتيجة |
|---|---|---|
| playbook/matcher/scan/js/crawl/budget (بما فيها الـ6 ملفات الجديدة) | **225** | OK |
| `a*` · capture · chain · csrf · detection · disambig · doc_copy_guard · evidence | **414** | OK (1 skipped) |
| `test_phase16` | **58** | OK |
| **الإجمالي** | **697** | **OK** |

الأمر (من `tests/` مع `PYTHONPATH=D:/Udjat`): `python -m unittest <files>`.

---

## 10. الملفات

| ملف | إيه فيه |
|---|---|
| `app/playbook_engine.py` | R1 (location)، R1b (status)، R5 (`_INVENTORY_KINDS`) |
| `app/scan.py` | R3 (route key)، R4 (`_quote_rejects_param` + البوابة) |
| `app/budget.py` · `app/collectors/crawler.py` | R2 |
| `app/collectors/js_analysis.py` | R5 (`sink_hits`، `js_sink`) |
| `tests/test_location_evidence.py` | 7 |
| `tests/test_host_title_gate.py` | 5 |
| `tests/test_silent_failures.py` | 4 |
| `tests/test_suggestion_canonical.py` | 6 |
| `tests/test_quote_reject_gate.py` | 10 |
| `tests/test_js_sink_inventory.py` | 12 |
| `labs/real-world/ab_status_gate.py` | A/B على كل الـDBات |
| `labs/real-world/log-gj-r4{,b}.log` · `log-gj-r5.log` · `log-gj-final.log` | الـruns |
| `projects/gj-r8-r4{,b}` · `gj-r8-r5` · `gj-r8-final` | الـDBات |
