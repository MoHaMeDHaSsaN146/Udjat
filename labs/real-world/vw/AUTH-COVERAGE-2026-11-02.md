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

## 2026-11-03 — operator seeds reach the engines; retest of the reported list

Two general defects kept `/bank/showTransactions` and `/bank/queryxpath.jsp`
out of every scan, not the target:

1. The settings API call from Git Bash lost its leading slash: MSYS rewrote
   `/bank/showTransactions` into a Windows path before the request left the
   host, so `post_allow` stored a path that could never match. Requests now run
   with `MSYS_NO_PATHCONV=1`, and the API echoes the stored lists back.
2. `scope.seed_urls` appended operator seeds *after* the default roots
   (`/`, `/robots.txt`, `/sitemap.xml` for each allowed scheme). The external
   engines accept only six roots, so on any target publishing robots.txt the
   operator seed was silently truncated. Commit `d51f341` returns operator
   seeds first.

Measured on scan 28 (session `jsmith`, crawler + form_probe + post_probe +
crawl_modes):

- endpoint 913 `/bank/showTransactions` — captured, `auth-gated`, anon+auth.
- suggestion 891 `sqlmap-injection-probe` critical, parameter `accountId`.
- suggestion 892 `dalfox-xss-probe` high, parameter `accountId`.
- endpoint 497 `/bank/queryxpath.jsp` — suggestions 889 (sqlmap) and 890
  (dalfox) on parameter `query`.

### Status of the ten items in the operator's list

| # | Item | Evidence | Status |
|---|------|----------|--------|
| 1 | SQL injection, login | 901/903 sqlmap on `/doLogin?uid` | covered |
| 2 | SQL injection, search | 884 sqlmap on `/search.jsp?query` | covered |
| 3 | Reflected XSS, search | 885 dalfox on `/search.jsp?query` | covered |
| 4 | Stored XSS, feedback | 896/897 dalfox on `/sendFeedback`; 907/908 second-order on `/feedback.jsp` | covered (suggestion) |
| 5 | IDOR | no detector; needs two accounts and an object-id comparison | not covered |
| 6 | CSRF | `opencode4-csrf-token-missing` exists but is `mode=post` with `requires_second_confirmation` and a hardcoded pilot path | not emitted by design |
| 7 | Information disclosure | 614 `opencode4-server-banner-disclosure` (Apache-Coyote/1.1) | covered |
| 8 | Weak password hashing | not observable over HTTP; no check in the catalog | not covered |
| 9 | Directory traversal | 887 `lfi-traversal-probe` on `/Privacypolicy.jsp?template` | covered (suggestion) |
| 10 | Insecure transport | 622 `transport-hygiene-check`; 609 HSTS check | covered |

Still open from the ZAP list: `/bank/ccApply` returns 405 to every GET, so the
form is invisible to a GET-only crawler and `post_probe` has no field names;
`/bank/main.jsp` returned zero PII findings with the authenticated session.
