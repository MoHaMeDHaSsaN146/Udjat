# GROUND TRUTH — ginandjuice.shop (جولة 9)

**تاريخ الجمع:** 2026-10-28 · **إيجنت واحد** · **صفر mutation** (كل الطلبات GET)

> **قاعدة المصدر:** صفحة الموقع `/vulnerabilities` هي **الحقيقة الأساسية** لأنه بيقول
> بنفسه إيه المزروع فيه (والـPortSwigger بيسميها الـanswer key). الـwriteups
> ب تضيف تفاصيل استغلال ومسارات، وبتتكلم في نقط بتختلف مع الصفحة — والاختلافات
> **مسجّلة هنا مش متجاهلة**.

---

## 0. المصادر

| # | المصدر | النوع | تاريخه | الاعتماد |
|---|---|---|---|---|
| **S1** | `https://ginandjuice.shop/vulnerabilities` | الجدول الرسمي (answer key) | مقروء 2026-10-28 | **أساسي** — 13 فئة على 6 مسارات + ملف JS |
| **S2** | `https://portswigger.net/blog/gin-and-juice-shop-put-your-scanner-to-the-test` | إعلان PortSwigger | 2022-05-16 | سياق: CSRF tokens أحادية الاستخدام، OAST مطلوب لبعض الفئات |
| **S3** | `https://www.zaproxy.org/docs/testapps/ginnjuiceshop/` | توثيق ZAP الرسمي | محدّث | قائمة الـalerts المتوقعة للفحص المصادَق + تأكيد إن بعض الفئات **OAST-only** + بيانات الدخول `carlos/hunter2` + بدء الزحف من `/login` |
| **S4** | `https://portswigger.net/burp/samplereport/burpscannersamplereport` | تقرير Burp Scanner رسمي كامل | 2022-10-13 | **أقوى تفاصيل استغلال** (3 SQLi، XXE، 4 reflected XSS، OAST عبر Referer…) — لكن **مساراته تغيّرت** (`/catalog/filter` دلوقتي 404) |
| **S5** | `https://escape.tech/blog/gin-juice-shop-benchmark-dast/` | benchmark لـ4 أدوات | 2025-09-22 | نتائج ZAP المتوقعة + **اعتراض مهم** على XSS في `/catalog/subscribe` |
| **S6** | `https://github.com/bhavsec/autopentest-ai/blob/main/engagements/pentest-2026-ginandjuice/report.md` | تقرير إيجنت AI | 2026-02-11 | 23 finding — **بـdisclaimer** ("force override، partial"). عدة ادعاءات **أكدتها read-only**، وواحد **ما تأكدش** |
| **S7** | سلسلة YouTube (Gin and Juice Shop) | فيديو | 2024 | العناوين بس: SQLi (UNION+Blind). **مش مصدر تفاصيل** |
| **S8** | `https://bugbounty.meta.com/.../muse-code-security-research/` | مقال Meta | 2026 | يأكد إن `/vulnerabilities` هي الـanswer key؛ مفيش finding محدد |

**مستبعد:** نتائج البحث اللي بتتكلم عن `@ginandjuice.shop` في لابات PortSwigger
الأكاديمية (email parsing / race conditions) — دي **مش** تطبيق ginandjuice.shop
نفسه، والخلط بينهم هيدخل ثغرات مش موجودة على الهدف.

---

## 1. الجدول الرسمي كما هو (S1) — 13 فئة

مستخرج من HTML بعد فك تشفير الـ`<span style=display:none>` بين الحروف
(`tmp-gj-table2.txt`):

| # | المسار | الفئة |
|---|---|---|
| 1 | `/` | **Request URL override** |
| 2 | `/blog` | Client-side prototype pollution |
| 3 | `/blog` | Client-side template injection |
| 4 | `/blog` | Cross-site scripting (DOM-based) |
| 5 | `/blog` | Open redirection (DOM-based) |
| 6 | `/catalog` | **Base64-encoded data in parameter** |
| 7 | `/catalog` | Client-side template injection |
| 8 | `/catalog` | Cross-site scripting (reflected) |
| 9 | `/catalog` | DOM data manipulation (reflected DOM-based) |
| 10 | `/catalog` | HTTP response header injection |
| 11 | `/catalog` | Link manipulation (reflected DOM-based) |
| 12 | `/catalog` | **SQL injection** |
| 13 | `/catalog/product/stock` | **XML external entity injection** |
| 14 | `/catalog/subscribe` | Cross-site scripting (reflected) |
| 15 | `/login` | Cross-site scripting (reflected) |
| 16 | `/login` | DOM data manipulation (reflected DOM-based) |
| 17 | `/resources/js/angular_1-7-7.js` | **Vulnerable JavaScript dependency** |

= **17 خلية (فئة × مسار)، 13 فئة مستقلة.** التوثيق الرسمي بيقول كمان إن
الـCSRF token أحادي الاستخدام **ميزة** مش ثغرة، وإن بعض الفئات
**متكتشفش غير بـOAST**.

---

## 2. الحقيقة الموسّعة (الرسمي + الـwriteups + التحقق)

**رموز الحالة:**
`V` = اتأكد read-only في الجولة دي · `O` = رسمي فقط ·
`W` = من writeup واحد ومتوافق مع الرسمي · `D` = **متنازع** ·
`U` = ادعاء writeup **ما اتأكدش** · `X` = **قديم/ميت**.

| # | الثغرة | المسار/الموضع | المصادر | الحالة | تفاصيل الاستغلال الموثقة |
|---|---|---|---|---|---|
| 1 | Request URL override (access-control bypass) | `/` عبر `X-Original-URL` | S1, S6 | **V** | `GET /` + هيدر `X-Original-URL: /admin` → **200، 7293 بايت**، `<h1>Users` وروابط `delete`؛ بينما `GET /admin` المباشر → **403 (15 بايت)**. الرقم 7293 مطابق حرفيًا لتقرير S6 |
| 2 | SQL injection (error-based) | `/catalog` → `category` | S1, S4, S6, S7 | **V** | `?category=Accessories'` → **500** (3761 بايت). S6 عمل UNION 8 أعمدة واستخرج بيانات؛ S4 أكدها على مسار `/catalog/filter` (ميت دلوقتي) بـpayload diff |
| 3 | Reflected XSS | `/catalog` → `searchTerm` | S1, S4, S6 | **V** | الانعكاس جوه `var searchText = '<input>';`. الحقن بـ`\` + `'` **بيكسر الـstring**: `searchTerm=test%5c%27%3balert(1)%2f%2f` → `var searchText = 'test\\';alert(1)//';`. **ده يخلي اقتراح dalfox في جولة 8 true positive على مستوى الـparam، مش route-level** |
| 4 | Client-side prototype pollution → DOM XSS | `/blog` → `__proto__[transport_url]` | S1, S4, S6 | **V (static)** | `deparam.js` بيعمل assignment متداخل على `__proto__`، و`searchLogger.js` فيه حرفيًا: `if(config.transport_url){ let script=document.createElement('script'); script.src=config.transport_url; ... }`. السلسلة كاملة في الكود المخدوم |
| 5 | Open redirection (DOM-based) | `/blog` | S1, S4 | **W** | Burp: `/catalog/product` كمان (2022). الآلية `location` من input — محتاجة browser للتأكيد النهائي |
| 6 | Client-side template injection | `/blog`, `/catalog` | S1, S4, S5 | **W** | AngularJS 1.7.7 محمّل؛ `{{ }}` evaluation. محتاجة browser (headless) للتأكيد |
| 7 | DOM data manipulation | `/catalog`, `/login` | S1 | **O** | فئة client-side؛ مفيش تفاصيل param منشورة |
| 8 | Link manipulation | `/catalog` | S1 | **O** | client-side |
| 9 | Base64-encoded data in parameter | `/catalog` | S1 | **O** | بارامتر بياخد base64 (تفاصيل غير منشورة) |
| 10 | HTTP response header injection | `/catalog` | S1, S3, S4 | **D** | S3 بيحطها High/Medium متوقعة. **بروب CRLF بسيط في `searchTerm` ما حقنش هيدر** (`X-Udjat-Probe` مش ظاهر). محتاجة param/encoding تاني |
| 11 | XML external entity (XXE) | `/catalog/product/stock` | S1, S4, S6 | **W** | POST XML، `storeId` entity. S6: قراءة `file:///etc/hostname` نجحت (طول رد 511) و`/etc/passwd` (83). S4: نفس الـendpoint + NULL-byte WAF bypass |
| 12 | Reflected XSS | `/catalog/subscribe` | S1 vs **S5** | **D** | S1 بيقول موجودة؛ S5 (Escape) بيقول **"safe sinks، مش قابلة للاستغلال"**. GET → **405** (POST-only)، والتأكيد محتاج POST = **ممنوع بدون إذن** |
| 13 | Reflected XSS + DOM data manipulation | `/login` | S1, S4 | **O** | GET `/login?error=udjatcanary9` **ما عكسش** الـcanary. البارامتر/الـsink غير معروفين من المصادر |
| 14 | Vulnerable JavaScript dependency | `/resources/js/angular_1-7-7.js` | S1, S3, S4, S5 | **V** | الإصدار 1.7.7 (EOL، معروف بـsandbox escapes/CSP bypass). مفيش playbook جرد إصدارات في الأداة |
| 15 | SQL injection عبر **session cookie** | `/catalog/product/stock` | S4 (Tentative) | **U** | Burp وحده، بثقة Tentative، وبيقول NULL-byte bypass. **مش في الجدول الرسمي** — ممكن FP للـscanner نفسه |
| 16 | IDOR / unauthenticated order details | `/order/details?orderId=` | S6 | **U** | `GET` بدون auth → **200 (2747 بايت)**. **المحتوى ما اتقرأش** (PII). مش في الجدول الرسمي، وممكن يكون feature تتبع طلب مش ثغرة — محتاج مراجعة authz |
| 17 | Missing security headers | كل الردود | S3, S4, S5, S6 | **V** | مفيش HSTS، CSP، X-Content-Type-Options، Referrer-Policy، Permissions-Policy. `X-Frame-Options: SAMEORIGIN` موجود. (observation خارج الـ13 فئة) |
| 18 | Absence of anti-CSRF tokens | login/change forms | S3 | **D** | ZAP بيطلعها كـMedium عام؛ S2/S1 بيقولوا التوكنات موجودة وأحادية الاستخدام. الأغلب إنها **generic alert على form مفيهوش توكن** مش ثغرة في التطبيق |
| 19 | Default credentials exposed | `/login` | S3, S6 | **U** | `carlos` موجود في صفحة الدخول، لكن `hunter2` **مش موجود** في HTML الحالي (خلافًا لـS6). البيانات منشورة **بشكل مقصود** في `/vulnerabilities` (answer key) |

---

## 3. التعارضات — مسجّلة صراحة

1. **`/catalog/subscribe` reflected XSS**: الرسمي يقول موجودة، Escape (2025) بيقول
   safe sinks بعد مراجعة يدوية. **مصدران بيثقوا في بعض** — الحقيقة غير محسومة،
   والتأكيد محتاج POST (ممنوع بدون إذن).
2. **مسارات Burp 2022 ميتة**: `/catalog/filter`، `/catalog/search/{n}`،
   `/catalog/product-search-results/{n}` كلها **404 (7368 بايت)** دلوقتي. الفئات
   نفسها لسه في الجدول، بس **الـpaths اللي في التقرير القديم مش موجودة**.
   أي خطة كشف مبنية على `/catalog/filter` هتكون بتطارد حاجة مش موجودة.
3. **SQLi على session cookie** (S4) مش في الجدول الرسمي وثقتها Tentative —
   **مش هتتحسب** في الحقيقة الأساسية؛ مسجّلة كادعاء مصدر واحد.
4. **`/order/details`**: متاح بدون auth (متأكد)، لكن **مش معلَن** إنه ثغرة.
   ممكن يكون تصميم مقصود لعرض الطلب برقمه. مسجّل كـ"يحتاج مراجعة authz" مش كـTP.
5. **`/logger`**: الجدول بيذكره كمسار بدون فئات، و`GET /logger` → **404**.
   `searchLogger.js` بيعمل `POST /logger` — يعني **POST-only**، ومش ثغرة بذاته.
6. **CSRF**: ZAP بيبلّغ عن غياب التوكن، والرسمي بيقول التوكنات موجودة. الخلاف
   محسوم لصالح الرسمي (S2 صريح: single-use CSRF tokens)، والـZAP alert غالبًا
   generic على فورم فرعي.

---

## 4. التحقق الحي (read-only) — سجل الطلبات

كل الطلبات GET، بفاصل 0.6 ثانية، بصفر 429/403 (ما عدا `/admin` المباشر 403).
الردود محفوظة في `labs/real-world/gj-verify9/`.

| الطلب | النتيجة |
|---|---|
| `GET /` | 200 · 10487 |
| `GET /` + `X-Original-URL: /admin` | **200 · 7293 · `<h1>Users` + delete links** |
| `GET /admin` | **403 · 15** |
| `GET /catalog?category=Accessories'` | **500 · 3761** |
| `GET /catalog?searchTerm=test\' ;alert(1)//` | 200 · 9522 · `var searchText = 'test\\';alert(1)//';` |
| `GET /catalog?searchTerm=udjat%0d%0aX-Udjat-Probe: 1` | 200 · 9517 · **مفيش هيدر محقون** |
| `GET /catalog/subscribe` | **405 · 20** |
| `GET /catalog/filter?category=Books` | **404 · 7368** |
| `GET /catalog/search/2?term=gin` | **404 · 7368** |
| `GET /catalog/product-search-results/1?term=gin` | **404 · 7368** |
| `GET /login` | 200 · 7493 · فيها `carlos`، **مفيش `hunter2`** |
| `GET /login?error=udjatcanary9` | 200 · 7493 · **صفر انعكاس** |
| `GET /order/details?orderId=0254809` | **200 · 2747** (المحتوى ما اتقرأش) |
| `GET /logger` | **404 · 7350** |
| `GET /robots.txt` | **404 · 7350** (مفيش ملف) |
| `GET /resources/js/deparam.js` | 200 · 2128 · parser بيسمح `__proto__` |
| `GET /resources/js/searchLogger.js` | 200 · 657 · `script.src = config.transport_url` |

---

## 5. خلاصة الحقيقة الأرضية

- **13 فئة رسمية** على **17 خلية (فئة × مسار)**، منهم **4 اتأكدوا read-only**
  في الجولة دي (Request URL override، SQLi على `category`، reflected XSS على
  `searchTerm`، vulnerable angular) + **سلسلة prototype pollution/DOM XSS
  متأكدة من الكود المخدوم**.
- **3 خلايا متنازع عليها** (subscribe XSS، header injection، CSRF) و**3 ادعاءات
  مصدر واحد غير مؤكدة** (SQLi عبر cookie، IDOR orders، hunter2 على /login).
- **كل مسارات Burp 2022 القديمة ميتة** — الاعتماد عليها هيولّد "miss" وهمي.
- فيه **فئة إضافية مؤكدة مش في الـ13**: access-control bypass عبر
  `X-Original-URL` (وهو نفسه request URL override، بس التأكيد خلاه finding
  حقيقي مش مجرد "technique").
- اللي **مش قابل للتحقق** في البيئة الحالية: أي حاجة محتاجة POST (XXE،
  subscribe XSS) أو browser/headless (CSTI، DOM XSS عمليًا، link/DOM manipulation)
  أو OAST (external service interaction).

---

## 6. الخطوة الجاية (لسه ما بدأتش)

مقارنة الـ17 خلية + الـ4 ادعاءات الإضافية بآخر قياس للأداة (3 اقتراحات)،
وتصنيف كل فجوة: (أ) قابلة للإصلاح read-only، (ب) محتاجة إذن mutation/POST،
(ج) محتاجة تقنية مش موجودة (browser/OAST)، (د) خرجت عن النطاق.

**ما فيش أي تعديل كود اتعمل في الجولة دي.**
