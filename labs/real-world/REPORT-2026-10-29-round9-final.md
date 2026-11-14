# التقرير النهائي — جولة 9 (تكملة)، 2026-10-29

## التغطية: 2 من 17 خلية بدليل شغال

| # | الخلية | الحالة | الدليل |
|---|---|---|---|
| 1 | `/` request URL override | **مغطاة (FX2)** | confirmed: sentinel 404 → `X-Original-URL: /` = 200، والاقتراح ظهر في queue `gj-r9-ro` |
| 8 | `/catalog` reflected XSS | **مغطاة** | dalfox + تحقق: `\'` بيكسر الـstring |

## الـ15 الباقية — التصنيف النهائي

| التصنيف | العدد | الخلايا |
|---|---|---|
| محتاجة إذن mutation | 2 | XXE (محاولتان، غير حاسمتين)، header injection |
| محتاجة browser حقيقي (قرار معماري) | 8 | prototype pollution، CSTI ×2، DOM XSS، DOM redirect، DOM data manipulation ×2، link manipulation |
| فجوة اكتشاف | 1 | SQLi `category`: `param_discovery` بالوصفة الكاملة ما لقاهوش |
| غير منفّذة | 1 | FX3 جرد إصدارات JS + CVE |
| محتاجة mutation للتحقق | 1 | IDOR `/order/details` (بيحتاج `orderId` حقيقي) |
| مقفولة كغير مؤكدة | 1 | SQLi عبر cookie: `session` عادي و`session'` → نفس 200 ونفس الحجم، صفر error |
| مدخلات مجهولة | 1 | reflected XSS على `/login` |

## سجل الإصلاحات والقياسات

### FX1 — quote signal (مع إصلاح FP حقيقي)

1. البناء الأول: 7/7 اختبارات، لكن قياس DVWA الكامل كشف **false positive**:
   `quote signal: doc on /instructions.php -> HTTP None` — صفحة بتتكلم عن SQL،
   والـprobe كان بيرجع `None` كـstatus عند النجاح، فأي نص SQL في الصفحة
   كان بيعدّي كإشارة.
2. **الإصلاح:** `_quote_probe` بقى يستخدم `checks._http` ويرجّع الـstatus
   الحقيقي، وأي إشارة نصية بتحتاج **control**: نفس الصفحة بدون quote لازم
   تكون خالية من نفس الـmarker. اختبارات 7/7 بعد التعديل.
3. **قياس مزدوج كامل:**
   - ginandjuice (وصفة كاملة بـ`param_discovery`): 3 suggestions، صفر تغيير.
   - DVWA low (وصفة كاملة، 567s): **22 suggestions، صفر إضافة**. الفرق الوحيد
     عن الأساس (23) هو غياب `weak-session-id-probe` — وهو ظهر في التشغيلة
     السابقة بنفس منطق الكود، يعني **flaky** مش ناتج عن FX1. الـFP بتاع
     `/instructions.php` اختفى.
   - **الحكم:** مقبول، صفر regression، وأثره التشغيلي على ginandjuice لسه
     صفر لأن `category` مش مكتشف.

### FX2 — header-route-override (class عام)

- 5 GETs read-only؛ sentinel لازم 404 صريح؛ أي 2xx بعدها مع
  `X-Original-URL`/`X-Rewrite-URL`/`X-Forwarded-Prefix` = confirmed؛
  3xx و soft 404 = inconclusive.
- ginandjuice: `confirmed` + اقتراح في الـqueue.
- DVWA: `inconclusive` (sentinel → 302) وصفر اقتراح = **صفر FP**.
- اختبارات 6/6، مكتبة 417 playbook.

### XXE — مقفولة

محاولة أولى: 200/`129` (غير قاطع). محاولة ثانية (DOCTYPE يقرأ
`/etc/hostname` داخل `productId`): **400 `"Invalid product ID"`**.
مفيش محاولة ثالثة. **الحكم: غير حاسمة بدون OOB.**

### IDOR — مؤجل بإذن

`/order/details` بدون `orderId` → 400. التحقق محتاج `orderId` حقيقي،
وده معناه إنشاء order = mutation. مسجّل ضمن "محتاج إذن".

### SQLi عبر cookie — مقفولة

`Cookie: session=udjat-probe` و`session=udjat-probe'` → 200 بنفس الحجم
(10487 bytes) وصفر error markers. **غير مؤكدة**.

## قرارات محتاجة منك

1. **FX3** (جرد إصدارات JS + CVE): لم يُنفّذ — يحتاج collector + مصدر CVE،
   وتصميمه أكبر من نافذة الجولة. قرار: جولة كاملة أم تأجيل؟
2. **الـ8 DOM/browser**: خارج النطاق بقرارك — تحتاج Playwright/Chromium
   كاعتماد معماري منفصل.
3. **فجوة `category`**: الاكتشاف العام لـparams غير المربوطة محتاج تصميم
   (توسيع `param_discovery` أو استخراج params من JS). لم يُنفّذ.
4. **IDOR**: إذن لإنشاء order تجريبي (mutation) لو عايز التحقق.
5. **XXE**: مقفولة؛ لو عايز OOB مستقبلًا فهي بنية تحتية منفصلة.

## الملفات

`app/checks.py` (route override) · `app/scan.py` (FX1 + FX1-FP-fix + bridge) ·
`playbooks/header-route-override.yaml` · `tests/test_header_route_override.py` ·
`tests/test_quote_error_signal.py` · `labs/real-world/GAP-ANALYSIS.md` ·
`labs/real-world/FIXES-2026-10-28-round9.md` ·
`labs/real-world/probe_route_override_live.py`

لا push. التعديلات غير مُودَعة في commit منفصل بسبب تراكم تعديلات قديمة في
نفس الملفات.
