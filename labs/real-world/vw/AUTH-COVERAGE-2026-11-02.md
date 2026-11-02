# تغطية الثغرات الخمس المتبقية بعد تسجيل الدخول — 2026-11-02

الحساب: `jsmith` (Demo1234) على `https://demo.testfire.net`.
الجلسة محفوظة باسم `jsmith`، وتم التحقق من صلاحيتها مباشرة: `POST /doLogin`
ثم `GET /bank/main.jsp` يرجّع صفحة الحساب (200) بدون فورم الدخول.
داخل السكان: `capture_session = "jsmith|1"` (الـcapture حمل الجلسة فعلًا).

## القياس بعد الجلسة

| # | الثغرة | حالة الالتقاط | اقتراح/دليل | التغطية |
|---|---|---|---|---|
| 2 | XSS `/bank/queryxpath.jsp` | الصف الأصلي `pending`، والنسخ المشتقة `auth-gated` | لا inputs مسجّلة | **غير مغطاة** |
| 5 | SQLi `/bank/ccApply` | `captured` 14:56 — `auth-gated` (anon → login، auth 200) | لا form/params مسجّلة ⇒ لا suggestion | **جزئية (وصول فقط)** |
| 7 | SQLi `/bank/showTransactions` | المسار غير مكتشف أصلًا (911 endpoint، صفر تطابق) | لا شيء | **غير مغطاة** |
| 8 | Redirect `/bank/customize.jsp` | `captured` — `auth-gated`، والمعاملان `content`+`lang` معروفان | اقتراحات open-redirect موجودة عمومًا (56 في scan 25) لكن لا شيء يثبت تحكم `content` | **جزئية** |
| 9 | PII `/bank/main.jsp` | صف 467: anon `URLError`، auth موجود؛ النسخ 108/111 `auth-gated` | صفر findings من نوع PII | **غير مغطاة** |

الحصيلة: **0 من 5** أنتجت finding/suggestion جديدًا بعد الدخول؛ **2 من 5**
(ccApply، customize) عندها الآن دليل وصول مصادَق في `endpoint_captures`.

## أعطال الأداة التي مُنعت التغطية وأُصلحت

1. **إعادة استخدام دليل مجهول للأبد.** `queue_endpoint_capture` كان يحترم TTL
   (7 أيام) حتى لو الصف بلا `auth_json`، فكل سكان بجلسة يعيد استخدام مشاهدة
   مجهولة. أُضيف `force_unauth`.
2. **الـbackfill المصادَق مقصور على مسارات الأولوية** (`git/env/admin/...`)،
   فصفحات البنك لم تُعَد أبدًا. صار يغطي كل القائمة (cap 400).
3. **صف يحمل كائن خطأ كان يُعتبر «مقارَنًا».** صفوف `/bank/main.jsp` و`ccApply`
   و`queryxpath` محفوظة 2026-11-01 بـ`session-not-bound-to-host`؛ الآن الخطأ
   (في anon أو auth) = مشاهدة غير مكتملة تُعاد.
4. **عامل capture قديم بلا جلسة كان يُعاد استخدامه** عبر السكانات.
   أُضيف `CaptureRun.attach_session`.
5. **عمود «Auth mode»** كان يقرأ من `crawl_mode_diffs` فقط (≈40 مسارًا)، فأي
   capture صحيح يظهر «not compared». صار يفضّل تصنيف `endpoint_captures`.
6. **جلسة https_only + مسار مسجّل http** ⇒ `jar_for` يرفض، والـcapture يختم
   `session-not-bound-to-host` بلا محاولة TLS. أُضيف توأم https لمحاولة واحدة
   (في `crawl_modes.capture` و`crawler._fetch_text`).
7. **رصد**: `GET /api/projects/{name}/scans/{id}/config` (الإعدادات + جلسة
   الـcapture)، `GET /api/projects/{name}/captures?path=…`، ومفتاح
   `capture_session:<scan_id>`.

## أعطال مفتوحة

- `POST /projects/{name}/sessions` مع `action=login` يرجّع 500 (مسار حفظ
  الكوكيز `action=save` يعمل). لم يُحدَّد الاستثناء بعد.
- `POST /api/projects/{name}/captures/refresh` يرجّع 500 (اختيار الصفوف أُصلح
  لكن لم يُتحقق منه بعد النشر).
- `GET /bank/main.jsp` المجهول يفشل بـ`URLError` متكرر رغم نجاح الجانب المصادَق.
- `/bank/showTransactions` لا يُكتشف: `main.jsp` المصادَق لا يُسجّل form،
  والزاحف لا يصل للرابط. يمنع الصف 7.
- كاشف PII أنتج صفر findings حتى مع body مصادَق.

## Measured with fresh cookies (2026-11-02, after scan 25)

- /bank/main.jsp -> 200, forms: /search.jsp (GET), showAccount (GET). No transactions form.
- /bank/ccApply -> 405 on GET: the route is POST-only, so a GET-only capture can never enumerate it. Testing it needs an authorized POST (not granted).
- /bank/queryxpath.jsp?query=test -> 200 with a form posting to itself and a 'query' field: capturing the query variant registers the parameter.
- /bank/showTransactions?accountId=800000 -> 200 with a POST form (startDate/endDate). Nothing links to it, so discovery never seeds the route.
- /bank/customize.jsp?content=... -> 200 with a POST form; content/lang are the known parameters.
- main.jsp carries balances and links, not card-number-shaped PII: zero PII findings may be correct rather than a detector miss.
