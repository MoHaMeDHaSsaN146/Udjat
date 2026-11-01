# تقرير: ليه الأداة مش بتلاقي الثغرات؟ (demo.testfire.net / AltoroJ)

## المنهج
- قائمة الثغرات من مصادر موثّقة: صفحة OWASP ZAP لـ[AltoroJ](https://www.zaproxy.org/docs/testapps/altoroj/)
  (اللي بتحيل لتقرير HCL `Sample_DAST_Report.pdf` كـ"قائمة نهائية")، وrepo
  [dkeeno/web-app-pentest-altoromutual](https://github.com/dkeeno/web-app-pentest-altoromutual)
  للـpayloads، و[HCL-TECH-SOFTWARE/AltoroJ](https://github.com/HCL-TECH-SOFTWARE/AltoroJ).
- التحقق الحيّ: GET فقط (بدون أي mutation)، من نفس الجهاز اللي شغّلت عليه السكان.
- بيانات الأداة: `projects/tf-r6/project.db` (آخر سكان كامل، 48 endpoint).

## هل الموقع لسه فيه الثغرات؟
إيه، **مش متصلّح**. دليل حيّ (2026-11-01):
```
GET https://demo.testfire.net/search.jsp?query=<script>alert(1)</script>
-> 200, 6887 bytes, payload منعكس حرفيًا (reflected=True)
```
وهيدرز الموقع: `content-security-policy: MISSING`, `x-frame-options: MISSING`,
`strict-transport-security: MISSING`, `x-content-type-options: MISSING`,
`referrer-policy: MISSING` (server: Apache-Coyote/1.1).

## الجدول
| الثغرة المعروفة | موجودة فعلًا؟ | الأداة لقتها؟ | السبب بالضبط |
|---|---|---|---|
| Reflected XSS `/search.jsp?query=` | **نعم — أثبتها بطلب GET** | لا | المسار **مش موجود خالص** في جدول `endpoints` (48 صف: `/index.jsp?content=…`, `/doLogin`, `/feedback.jsp`…) — الـcrawler مش بيدخل action الـform، والبحث form GET على كل صفحة |
| Reflected XSS `/bank/customize.jsp` | غير محسوم (302 بدون session) | لا | مش متزور؛ مسار جوه `/bank` محمي، والأداة مخزّنة `endpoint_forms` = 2 بس |
| Reflected XSS `/bank/queryxpath.jsp` | غير محسوم (302) | لا | مش متزور — نفس السبب |
| Reflected XSS `/sendFeedback` | غير محسوم | لا | مش متزور (الأداة شافت `/feedback.jsp` مش `/sendFeedback`) |
| SQLi `/doLogin` | **نعم — 302 إلى `/bank/main.jsp`** (الـredirect ماتبعش) | لا | المسار **متزور** (`endpoint 7`) بس `execution_events=0` و`playbook_matches=0`: **ولا فحص واحد اتشغّل** |
| SQLi `/bank/ccApply` | غير محسوم | لا | مش متزور |
| SQLi `/bank/showTransactions` (ZAP بيسجلها False Negative) | غير محسوم (auth) | لا | مش متزور |
| CSP / X-Frame-Options / HSTS غايبة | **نعم — مؤكد حيّ** | لا | `transport-hygiene-check` عمره ما اشتغل: findings كلها `INFO` (endpoint/github_hit/dork/tech) + `CONFIG/waf` واحد |

## التشخيص: سببين، مش واحد
**1) تغطية (crawler).** الـ48 endpoint كلها من روابط `<a href>`؛ مفيش أي GET form action
اتضاف كمسار. `/search.jsp` — أسهل ثغرة في الموقع وأشهرها — غير موجودة في الفهرس أصلًا،
فمستحيل أي matcher يلاقيها.

**2) تنفيذ (checks).** حتى المسارات المتزورة (`/doLogin`) مفيش عليها أي فحص:
`execution_events = 0`، `playbook_matches = 0`، وكل الـ81 finding من نوع معلومة
(47 endpoint + 20 github_hit + 10 dork + 2 tech + live_host) مش نتيجة فحص.
يعني المشكلة مش "matcher threshold" — مفيش أي طلب حقن اتبعت من الأساس.

## إصلاح مقترح (لكل فجوة)
1. **Form-derived endpoints:** أي `<form method="get">` يتضاف كمسار بمعاملاته
   (`search.jsp?query=`) — إصلاح عام، مش خاص بالهدف.
2. **تشغيل الفحوص اللي مش محتاجة تدخل مشغّل** تلقائيًا على `live_host`
   و`endpoint_params` (يبدأ بـ`transport-hygiene-check` لأنه قراءة هيدرز بحتة).
3. **probe الـXSS آمن بدون mutation:** GET بماركر باين + إعادة قراءة الرد
   (اللي عملته يدويًا هنا) — ده كافي لكشف `/search.jsp`.
4. **تغطية المسارات المحمية:** تسجيل دخول بـ`jsmith/demo1234` (موثّق في HCL/ZAP)
   يفتح `/bank/*.jsp` اللي فيها 3 من الثغرات.

## مفتوح
- `/bank/*` محتاج session؛ القياس الحي عليها لسه غير محسوم (الـ302 مش دليل نفي).
- `/doLogin` SQLi: اتأكدت على مستوى الاستجابة (تحت) — **الجلسة نفسها لم تُختبر** لأننا وقفنا عند الـredirect.

## إضافة 2026-11-01: اختبار `/doLogin` المصرّح (POST، كشف فقط)

إذن المستخدم: POST على `/doLogin` وحده، payload كشف، بدون متابعة أي redirect.
الأدلة الخام: `labs/real-world/vw/evidence/dologin-2026-11-01.json` + الردود `.html`.

| المحاولة | uid | passw | الاستجابة |
|---|---|---|---|
| خط أساس فاشل | `nosuchuser_udjat` | `badpass_udjat` | 302 → `login.jsp` |
| حقن في المستخدم | `' OR '1'='1` | `badpass_udjat` | 302 → `login.jsp` |
| **حقن في الباسورد** | `jsmith` | `' OR '1'='1` | **302 → `/bank/main.jsp`** |
| ماركر خطأ | `udjat'probe` | `udjat'probe` | 302 → `login.jsp` (مفيش 500/no leakage) |

**النتيجة:** استجابة تسجيل الدخول اتغيّرت من فشل إلى نجاح بحقن في `passw`، يعني التحقق
اتجاوز على مستوى الاستجابة. الحقن في `uid` لوحده مابيكفيش (الشرط بيقارن الباسورد كمان)،
ومفيش رسائل خطأ SQL ظاهرة. **لم نتبع الـ302 ولم نتحقق إن الجلسة بتفتح بيانات حساب فعلًا** —
الخطوة دي محتاجة إذن منفصل.

## فحوص GET إضافية (2026-11-01، بدون أي mutation)

| المسار | النتيجة | الحكم |
|---|---|---|
| `/swagger/properties.json` | 200، 9,448 بايت، spec كامل لمسارات `/api` | **تسريب معلومات مؤكد** |
| `/search.jsp?query=udjat_marker_9137` | 200، الماركر منعكس | انعكاس مؤكد (و`<script>` بينعكس زي ما اتقاس قبلها) |
| `/index.jsp?content=udjat_marker_7788` | 200، الماركر منعكس | انعكاس نصي فقط |
| `/index.jsp?content=<script>alert(1)</script>` | 200، الوسم مش موجود خام ولا مُرمّز | **مش XSS** — يبدو إن طبقة تحقّق شالته |
| `/api/login` بدون جلسة | 401 `loggedIn=false / Please log in first` | سليم |
| `/bank/customize.jsp?content=https://example.com` | 302 → `/login.jsp` | محتاج جلسة؛ **غير محسوم** |

**الكوكي اللي رجع من محاولة الحقن:** `AltoroAccounts` = base64 لبيانات حسابات
(أرقام وأنواع وأرصدة تجريبية) — **مش جلسة**. `GET /bank/main.jsp` بيها رجّع
`302 → /login.jsp`، يعني الجلسة مش authenticated والحقن غيّر رد تسجيل الدخول بس.
