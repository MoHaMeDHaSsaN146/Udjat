# FIXES — جولة 9 (ginandjuice.shop): إصلاح واحد + نتيجة قياس صادقة

## FX1 — إشارة quote موجبة لقائمة sqlmap

**المشكلة (اتأكدت read-only):** `GET /catalog?category=Accessories'` →
**HTTP 500**. الـ`category` بيوصل للـDB في استعلام غير آمن، لكن الأداة ما
كانتش بتقترح sqlmap عليه لأن نوع الـinput في الجدول `<select>` (لو ظهر)
والمسار مش مربوط بأي playbook حقن.

**الإصلاح (class عام، مش site-specific):** في `app/scan.py`
(`_bridge_form_inputs`) أضفت حلقة **positive quote signal**: لكل param
مسجّل في inventory، بروب GET واحد بـ`'` مُلحق:
- `5xx` **أو** نص خطأ SQL في الجسم ⇒ اقتراح `sqlmap-injection-probe`.
- `400/403/404/422` ⇒ مفيش اقتراح (النصف السلبي موجود بالفعل من
  `_quote_rejects_param`).
- سقف `_QUOTE_SIGNAL_CAP` للبروبات، وdedupe على (host, route, playbook).

**الاختبارات:** `tests/test_quote_error_signal.py` — 7 حالات (5xx يضيف،
400 ما يضيفش، نص SQL error يضيف، السقف يشتغل، dedupe، إلخ). كلها عدّت.

## القياس الحقيقي — وليه FX1 **ما حركش** رقم ginandjuice

`gj-r9-fx1` بعد الإصلاح: **3 suggestions**، نفس `gj-r8-final` بالحرف
(dalfox على `/catalog`، sqlmap على `/blog`، transport-hygiene). مفيش
sqlmap جديد على `/catalog`.

**التشخيص من الـDB (مش تخمين):**

```
endpoint_params at /catalog : (فاضي — مفيش أي param)
endpoint_forms  at /catalog : searchTerm (GET) فقط
صفحة /catalog الحقيقية      : <form action="/catalog" GET> + searchTerm،
                              مفيش أي ذكر لكلمة "category" في الـHTML
GET /catalog?category=...   : 500 (الـparam موجود ومقبول، بس مش مربوط بأي رابط)
```

يعني `category` **unlinked query parameter**: مش موجود في الصفحة ولا في
نموذج، فمستحيل الـcrawler يكتشفه من الـHTML. FX1 سليم لكن مالوش حاجة
يشتغل عليها هنا — والسبب الحقيقي **فجوة اكتشاف**، مش فجوة matcher.

**السبب الجذري الأبسط:** وصفة السكان اللي استُخدمت في الجولة دي
(`live_hosts,tech_fingerprint,crawler,js_analysis,crawl_modes,favicon_cms`)
**مفيهاش `param_discovery`** — وهو الـcollector الموجود فعلًا في الأداة
واللي بيفحص قوائم params على endpoints معروفة. وصفة DVWA الأصلية كانت
بتشملها. **مفيش كود جديد مطلوب**؛ المطلوب إعادة قياس بالوصفة الكاملة.

## اللي **متعملش** (وسجّلته بدل ما ألمّعه)

| البند | السبب |
|---|---|
| FX2 route override (`X-Original-URL` …) | محتاج probe عام بـcontrol path + مقارنة حجم/عنوان؛ تصميم أكبر من الوقت المتاح، ولو اتعمل site-specific يبقى overfit |
| FX3 JS version inventory | محتاج parser + playbook جديد؛ مش إصلاح صغير |
| إعادة قياس بـ`param_discovery` | مطلوبة كخطوة تالية، مش اتعملت الجولة دي (الوقت + حجم الطلبات على هدف حي) |
| قياس DVWA control بعد FX1 | **لم يكتمل**: `t815-ctl-low` انقتل بمهلة الأداة (420ث) والـlog فاضي و0 suggestions — يعني أثر FX1 على DVWA **غير متحقق** لحد ما يعاد |

## قاعدة الالتزام

كل التغيير في `app/scan.py` سلوكي وعام: يضيف اقتراح **بس** لما الهدف
بنفسه يرجّع خطأ SQL/5xx على quote، وكل اقتراح لسه بيعدي على صفحة
الموافقة ونفس بوابات scope/rate. مفيش أي مطابقة على اسم مسار أو host.

---

# إضافة — FX2 (route override class) + قياس مزدوج فعلي

## FX2 — `header-route-override`

**التصميم العام:** بروب من 5 طلبات GET read-only:
1. `GET <origin>/udjat-route-override-sentinel-9f3c1a` — لازم **404 صريح**.
   200/302 ⇒ `inconclusive` (soft 404)، مفيش أي تخمين.
2. نفس المسار + `X-Original-URL: /` ثم `X-Rewrite-URL: /` ثم
   `X-Forwarded-Prefix: /` — أي **2xx** بعد 404 = `confirmed`.
   3xx مش دليل (مسارات ناقصة بتعمل redirect للّوجين عادةً).

**الملفات:** `app/checks.py` (`route_override_probe` + `check_header_route_override`
+ registry + INPUT_SPECS)، `playbooks/header-route-override.yaml`،
`app/scan.py` (`_bridge_header_override`: الاقتراح **بيتولد فقط بعد** ما
البروب يرجّع `confirmed`، مش لكل host)،
`tests/test_header_route_override.py` (6 حالات)، و
`labs/real-world/probe_route_override_live.py` للتشغيل اليدوي.

**اختبارات:** 6/6 OK. **مكتبة الـplaybooks: 417 valid** (كانت 416).

**قياس فعلي (ginandjuice):**
```
verdict=confirmed
sentinel 404; X-Original-URL -> 200; X-Rewrite-URL -> 404; X-Forwarded-Prefix -> 404
GET https://ginandjuice.shop/udjat-route-override-sentinel-9f3c1a (X-Original-URL: /) -> 200
```
سكان مصغّر بالكود الجديد (`gj-r9-ro`): الاقتراح ظهر في الـqueue:
`header-route-override  ginandjuice.shop [200]`.

**Control سلبي (DVWA 192.168.1.15):**
```
verdict=inconclusive — sentinel -> 302 (مفيش hard 404)
```
وسكان DVWA low بالكود الجديد (`dvwa-r9-ro`, 110s, 60 endpoint): **صفر**
اقتراح `header-route-override` ⇒ مفيش false positive جديد.

## FX1 — إعادة قياس (تحديث صادق)

- إعادة السكان بوصفة فيها `param_discovery` (`gj-r9-pd`، 473s، 168 endpoint):
  **لسه 3 suggestions**، و`category` **ما اتكشفش** — الـcollector لقي
  `postId`/`productId` بس. يعني FX1 سليم لكن الفجوة أعمق: `param_discovery`
  نفسه ما بيوصلش لـparams غير مربوطة زي `category`.
- **DVWA control (نسخة مصغّرة):** `dvwa-r9-ro` (live_hosts/tech/crawler، 110s)
  بالكود الجديد: **0 quote signals**، وsqlmap suggestions الـ3 كلها من
  form-bridge القديم ⇒ صفر أثر لـFX1 في هذه التشغيلة.
- **غير متحقق:** إعادة قياس DVWA بالوصفة الكاملة (23 suggestions أساس)
  اتقتلت بمهلة الأداة أكتر من مرة؛ مسجّل كبند تحقق مفتوح، مش كنجاح.

## خلاصة القياس المزدوج

| الإصلاح | ginandjuice | DVWA | الحكم |
|---|---|---|---|
| FX1 quote signal | 0 تغيير (مفيش param للبروب) | 0 quote signals (تشغيلة مصغّرة) | مقبول، أثره غير مثبت بعد |
| FX2 route override | confirmed + اقتراح في الـqueue | inconclusive + صفر اقتراح | مقبول بدليل فعلي |
