# حصر شامل لثغرات demo.testfire.net (AltoroJ) + فجوة الأداة — 2026-11-01

## المصادر
- **ZAP**: قائمة وصفها الموقع بأنها "definitive list" ومبنية على تقرير HCL AppScan
  (https://www.zaproxy.org/docs/testapps/altoroj/).
- **HCL AppScan sample DAST report** (المرجع الأصلي للقائمة).
- **OWASP VWAD** (https://vwad.owasp.org/app/testfire-altoroj/) — تصنيف وتقنيات.
- **dkeeno/web-app-pentest-altoromutual** — writeup مُقاس بنفس المنهج (SQLi + XSS + headers).
- تقارير تدريبية إضافية (CliffsNotes/Studocu/Medium) — نفس النتائج، بدون ثغرات جديدة مؤكدة.
- **لا يوجد CVE مخصص لـAltoroJ**: التطبيق مقصود يكون ثغراته، ومفيش advisory برقم CVE ليه.

## الأدلة الحية (GET فقط، ما عدا /doLogin المصرّح)
| الدليل | الملف |
|---|---|
| فحوص المسارات والهيدرز والكوكيز | `evidence/get-probes-2026-11-01.json`, `get-probes2-2026-11-01.json` |
| HTTP/Mixed Content/SRI | `evidence/headers-mixed-2026-11-01.json` |
| تغطية الأداة على 9 مشاريع testfire | `evidence/testfire-coverage.json` |
| /doLogin | `evidence/dologin-2026-11-01.json` |

## الجدول الشامل
| # | الثغرة | النوع | auth؟ | موجودة فعلًا؟ | الأداة وصلت؟ | فحصت؟ | السبب الدقيق |
|---|---|---|---|---|---|---|---|
| 1 | `/search.jsp?query=` | XSS reflected | لا | **نعم** (200، الـpayload منعكس حرفيًا) | نعم في 3/9 مشاريع (87 endpoint)، لا في 6/9 (190+) | لا | مفيش أي فحص اتنفّذ (`execution_events=0`) |
| 2 | `/bank/customize.jsp` | XSS reflected | نعم | غير محسوم (302 → login) | **لا** (0/9) | لا | crawler بلا جلسة + مسار محمي |
| 3 | `/bank/queryxpath.jsp` | XSS reflected | نعم | غير محسوم (302 → login) | **لا** | لا | نفس السبب |
| 4 | `/sendFeedback` | XSS reflected | لا (POST) | غير محسوم (GET → 405) | نعم (r3/r4) | لا | POST-only + مفيش فحص اتشغّل |
| 5 | `/doLogin` | SQLi bypass | لا | **تغيّر الرد**: 302 → `/bank/main.jsp` بدل `login.jsp`، لكن الجلسة **مش authenticated** | نعم (9/9) | لا | مفيش فحص؛ والاكتشاف اليدوي أثبت تغيّر الرد بس |
| 6 | `/bank/ccApply` | SQLi | نعم | غير محسوم | **لا** | لا | مسار محمي، مش متزور |
| 7 | `/bank/showTransactions` | SQLi | نعم | غير محسوم | **لا** | لا | مسار محمي، مش متزور |
| 8 | `/bank/customize.jsp?content=` | External redirect | نعم | غير محسوم (302 → login) | **لا** | لا | مسار محمي |
| 9 | `/bank/main.jsp` | PII disclosure | نعم | غير محسوم (302 → login) | نعم (19 مشروع) | لا | متزور كـendpoint، بدون جلسة/فحص |
| 10 | كل الصفحات | CSP غايب | لا | **نعم** (`content-security-policy: MISSING`) | نعم (live_host) | لا | فحص الهيدرز مش بيتشغّل تلقائيًا |
| 11 | كل الصفحات | X-Frame-Options غايب | لا | **نعم** | نعم | لا | نفس السبب |
| 12 | كل الصفحات | HSTS غايب + HTTP شغال | لا | **نعم** (`http://demo.testfire.net/` → 200 بدون redirect) | نعم | لا | نفس السبب |
| 13 | `/login.jsp` | Anti-CSRF tokens غايبة | لا | **نعم** (الفورم: `uid`, `passw`, `btnSubmit` — مفيش token) | نعم | لا | نفس السبب |
| 14 | صفحات محمية | Relative path confusion | نعم | غير محسوم | لا | لا | يحتاج جلسة + متصفح |
| 15 | صفحات محمية | Mixed content | نعم | غير محسوم — `/login.jsp` و`/index.jsp` فيهم **0 scripts** و1 link نسبي | جزئيًا | لا | لا ينطبق على الصفحات المتاحة |
| 16 | صفحات محمية | SRI ناقص | نعم | غير محسوم — مفيش scripts خارجية في الصفحات المتاحة | جزئيًا | لا | لا ينطبق بدون scripts |
| 17 | كل الصفحات | Version disclosure | لا | **نعم** (`Server: Apache-Coyote/1.1`) | نعم | لا | نفس سبب الهيدرز |
| 18 | `/swagger/properties.json` | Info disclosure | لا | **نعم** (200، 9,448 بايت، spec كامل) | **لا** | لا | مش متزور ولا موجود في أي فحص |
| 19 | `/login.jsp` | كوكي بيانات حسابات بدون HttpOnly/Secure | لا | **نعم** (`AltoroAccounts` = base64 لأرقام/أرصدة، بدون flags) | لا | لا | مفيش فحص كوكيز |

> `execution_events = 0` في **كل** الـ9 مشاريع testfire (87–193 endpoint لكل واحد)،
> و`playbook_matches` 13–22 لكنها اقتراحات غير منفّذة. مفيش حالة "matcher رفض نتيجة صح"
> ببساطة لأن مفيش نتيجة اتولدت.

## ترتيب أولويات إصلاح فجوات التغطية (بدون تنفيذ)
1. **فحوص مجانية بلا auth ولا mutation**: الهيدرز (CSP/XFO/HSTS/XCTO/Referrer-Policy)،
   بانر السيرفر، اكتشاف `/swagger/*`، وflags الكوكيز → تغطي 6 ثغرات مؤكدة (#10,11,12,17,18,19)
   بأقل مجهود وأعلى عائد.
2. **Form-derived endpoints**: تحويل `<form method=get>` لمسارات بمعاملاتها + probe انعكاس
   بماركر غير ضار → يغطي #1 و#4 (GET) ويكشف `/search.jsp` اللي الأداة بتفوّته في معظم الجولات.
3. **جلسة مصادَقة موثّقة** (`jsmith/demo1234`): تفتح #2,3,6,7,8,9,14,15,16 — **تحتاج إذنك**
   لأنها تسجيل دخول فعلي.
4. **probes POST** (`/sendFeedback`, `/bank/ccApply`): تغطي #4 و#6 — **تحتاج إذن صريح لكل حالة**.
5. **فحوص الصفحات المرسومة** (mixed content/SRI/relative path): أقل قيمة، تحتاج متصفح وجلسة.

## ملاحظات صدق
- "موجودة فعلًا" لا تعني "قابلة للاستغلال": الحقن في `/doLogin` يغيّر الرد لكن لا يمنح جلسة.
- كل مسار تحت `/bank` رجّع 302 → `login.jsp`؛ ده **جدار مصادقة**، مش دليل نفي للثغرة.
- `lsattr`/FUSE وموضوع WAL مش جزء من التقرير ده (تقرير منفصل).

## تحديث 2026-11-01 (بعد موافقة المستخدم): تنفيذ الأولوية 1 + فتح الجلسة

### 1) `passive_http_checks` — فحص تلقائي بلا auth وبلا mutation
`app/collectors/passive_http_checks.py`، مسجّل في `COLLECTORS`/`COLLECTOR_DEPS`، اختباران
في `tests/test_passive_http_checks.py`. القياس الحقيقي: **5 findings في 2.5 ثانية**.

| kind | القيمة المرصودة |
|---|---|
| `tls_certificate_invalid` | `CERTIFICATE_VERIFY_FAILED: certificate has expired` |
| `cleartext_http` | الخدمة اتقدمت على `http` بعد فشل https |
| `security_headers` | الخمس هيدرز غايبين |
| `server_banner` | `Apache-Coyote/1.1` |
| `api_spec_exposed` | 9,448 بايت على `/swagger/properties.json` |

> **تصحيح مهم:** الفحوص اليدوية السابقة كانت بتستخدم SSL غير مُتحقَّق، فخبّت عني
> إن **شهادة الموقع منتهية**. الكوليكتور الجديد بيفحص الشهادة فعليًا وسجّلها.
> `cookie_flags` مطلعش نتيجة على الصفحات المجهولة لأن `JSESSIONID` سليم
> (`Secure; HttpOnly`) — كوكي `AltoroAccounts` بيظهر بعد الدخول فقط.

### 2) جلسة `jsmith/demo1234` (حساب موثّق رسميًا)
`POST /doLogin` → `302 /bank/main.jsp`، ثم `GET /bank/main.jsp` → **200 و6489 بايت**
وفيها `Hello` و`Sign Off` → **جلسة مصادَقة حقيقية** (مش زي محاولة الحقن).

| المسار (GET فقط) | النتيجة |
|---|---|
| `/bank/customize.jsp?content=https://example.com` | **302 → `https://example.com`** = Open Redirect مؤكد |
| `/bank/queryxpath.jsp?query=<script>alert(1)</script>` | 200، `<script>` خام جوه `value="..."` = **XSS مؤكد** |
| `/bank/customize.jsp?content=customize.jsp&lang=<script>alert(1)</script>` | 200، `<script>` خام في `Current Language:` = **XSS مؤكد** |
| `/bank/showTransactions?startDate=<marker>` | **500** + `SQLException` + `stack trace` في الرد = **تسريب أخطاء مؤكد**؛ الاستغلال غير محسوم |
| `/bank/ccApply` | 405 على GET (POST فقط) |
| `/bank/main.jsp` | 200 + بيانات حسابات (PII) وكوكي `AltoroAccounts` بدون flags |

### 3) تحديث حالة صفوف الجدول
- #1 `search.jsp`: كما هو (مؤكد، الأداة ما فحصتش).
- #2 `customize.jsp` XSS: **مؤكد الآن** (كان غير محسوم) عبر `lang`.
- #3 `queryxpath.jsp`: **مؤكد الآن**.
- #8 Open redirect: **مؤكد الآن**.
- #9 PII: **مؤكد الآن** (200 بعد الدخول).
- #10–13, #17, #18: اتغطّوا تلقائيًا بالكوليكتور الجديد.
- #5 `/doLogin`: كما هو — تغيّر رد بدون جلسة.
- #6 `ccApply`: لسه غير محسوم (POST).
- #14–16: لسه غير محسومة (تحتاج متصفح/جلسة أعمق).
