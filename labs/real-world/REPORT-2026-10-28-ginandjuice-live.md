# جولة 8 — Udjat على هدف حي خارج DVWA: `ginandjuice.shop`

**التاريخ:** 2026-10-28 · **إيجنت واحد** · **صفر تعديل كود** في `app/` أو `playbooks*/`

> **الخلاصة في سطر:** الأداة لقت **7 suggestions**: واحد منهم مؤشّر صحيح على مستوى المسار
> (reflected XSS على `/catalog`) لكنه مش متأكد على مستوى الـparameter، واحد observation
> حقيقي لكنه خارج قائمة الثغرات (HSTS ناقص)، **والباقي 5 false positives**. من **12 فئة**
> معلَنة رسميًا، **11 فئة مفيش لها كاشف خالص**. الرقم الصادق: **0 true positive مؤكد،
> 1 route-level hit، 5 FP، 11 فئة مش مغطّاة.**

---

## 0. التحقق من الهدف (قبل أي حاجة)

| الفحص | النتيجة |
|---|---|
| `GET /` | **200** · 10,487 بايت · 0.61s |
| `GET /login` | **200** · 7,493 بايت · 0.45s |
| `GET /vulnerabilities` (قائمة الثغرات الرسمية) | **200** · 123,373 بايت |
| `GET /robots.txt` | بيرجّع HTML الصفحة الرئيسية (مش robots — مفيش ملف) |
| `GET /logger` | **404** (مذكور في جدول بورتسويغر بس مش موجود فعلًا) |

الهيدرز: `AWSALB`/`AWSALBCORS` (ALB)، و`session` بـ`Secure; HttpOnly; SameSite=None`،
`X-Frame-Options: SAMEORIGIN`، و**مفيش `Strict-Transport-Security`**.

**الهدف حي ومُعلَن للفحص:** صفحته نفسها بتقول "This is a deliberately vulnerable web
application designed for testing web vulnerability scanners — Put your scanner to the test!"،
والـlead طلب الفحص صراحةً. الاعتبار: هدف مصرّح، ومعاملته معاملة الحقيقة الحية مش الـlab.

---

## 1. الالتزامات (pacing والممنوعات) — إزاي اتطبّقت فعليًا

| الالتزام | إزاي اتحقق | الدليل |
|---|---|---|
| **rate limiting** | الـbudget store بتاع الأداة نفسه (`app/budget.py`) بيفرض **2 request/s** لكل host، `burst=2`, `inflight=2` | `budgets.state` لكل مشروع: `rate: 2.0`. القياس الفعلي: **0.93–1.24 endpoint/s** على مدى 128–180 ثانية |
| **مفيش 429/403** | كل الردود محفوظة في `endpoint_captures` وعدّيتها | `{200: 79, 302: 75, 404: 3, 405: 2}` — **صفر 429، صفر 403** في كل المحاولات |
| **مفيش mutation** | كل الطلبات GET. الحاجة الوحيدة اللي فيها علامة كانت **quote واحد** في parameter (اختبار تهريب/تحقق)، وده مش تغيير بيانات | `/catalog?searchTerm=udjat%27q`، `/blog?search=udjat%27q`، `/catalog/product?productId=1%27` |
| **مفيش OAST** | ولا طلب واصل لـDNS/HTTP callback. `xxe-oob-probe` ما اتشغّلش أصلًا | — |
| **مفيش إصلاح كود** | صفر ملف في `app/` أو `playbooks/` اتعدّل | `find app playbooks_drafts -newermt` = 0 |

عدد الـrequests: الـbudget بيسجّل **signature** لكل طلب مختلف (host+path+query+auth) —
**201 signature** في المحاولة 5، **228** في المحاولة 4 (اللي فيها `js_analysis`+`crawl_modes`).

---

## 2. المحاولات الخمس — مسار التشخيص كامل

### المحاولة 1 — فشل كامل (0 endpoints)
```
collectors: live_hosts, tech_fingerprint, crawler   workers=1
status=partial in 8s · findings=1 {'subdomain': 1} · endpoints=0 · suggestions=0
```
اتخدت كـ"الموقع بيرفض السكان" — وده غلط. **السبب الحقيقي كان مستخبّي لأن السكربت مكنش
بيفعّل logging**، وكل تحذيرات الـcollectors كانت بتترمي.

### المحاولة 2 — نفس الفشل، بس بالسبب ظاهر
```
sqlite3.DatabaseError: database disk image is malformed     (app/budget.py:264, INSERT INTO permits)
failed/degraded collectors: ['subdomain_enum','crawler','live_hosts','tech_fingerprint']
```
**التشخيص:** الـbudget store المشترك `projects/.request-budget.sqlite3` **تالف**
(`pragma integrity_check` → `database disk image is malformed`). كل طلب HTTP بيموت عند
حجز التصريح، والـcrawler بيعتبره OSError ويبلعه → **صفر endpoints بصمت**.

ده **مش عيب في الأداة** — `app/budget.py` docstring بيوثّق نفس الحادثة حرفيًا:
*"four DVWA runs in a row corrupted the shared store three times, and every run after
the first failed to crawl at all"*. والحل الموثّق هو نفسه: `UDJAT_BUDGET_DB` per run.

> **مالمستش الملف التالف** (مشروع حد تاني) — سيبت إصلاحه لقرار منفصل.

### المحاولة 3 — نجحت (7 suggestions)
```
per-run budget DB · status=partial in 128s
findings=167 {'endpoint':159,'discovered_param':4,'tech':1,'subdomain':1,'live_host':1,'discovered_cookie':1}
endpoints=159 captures=159 forms=39 params=48
suggestions=7
```
159 endpoints — **مطابق رقميًا للقياس القديم الموثّق** في `labs/real-world/RESULTS.md`
(159 endpoint / 85 unique paths → 63 مسار فريد هنا).

### المحاولة 4 — إضافة `js_analysis`+`crawl_modes`+`favicon_cms` (6 suggestions)
```
status=partial in 180s · findings=200 · endpoints=168 · captures=168 · forms=43
js_analysis: 11 pages, 15 js files, 0 maps, 9 endpoints, 22 edges, 22 unconfirmed hosts
suggestions=6   ← الـ2FA اختفى، وظهر /blog و /blog/ كصفّين
```
**التشخيص:** الـfinding اللي كان بيدي `hdr:location` اتغيّر. نفس المسار، نفس الكود،
بعد 3 دقايق:

| مشروع | finding | status | `headers.location` | التوكن |
|---|---|---|---|---|
| a3 | #57 `/my-account` | 302 | `https://ginandjuice.shop:443/my-account` (مطلق) | **`hdr:location`** ✅ |
| a4 | #57 `/my-account` | 302 | `/login` (نسبي) | ❌ مفيش |

الـtokenizer بيطلّع `hdr:location` من **Location مطلق**؛ الـredirect النسبي بيتحوّل لـpath
token. يعني الـsuggestion بيتوقف على **أي hop من الـredirect** اتسجّل في صف الـendpoint.

### المحاولة 5 — تكرار مطابق للمحاولة 3 (7 suggestions، نفس المجموعة)
```
status=partial in 145s · findings=167 · endpoints=159 · captures=159 · forms=37
suggestions=7 — نفس الـ7 بالاسم على نفس المسارات
```
**النتيجة:** المحاولة 3 **قابلة للتكرار** بنفس إعداد الـcollectors (3 = 5)، لكن
**مش مستقرة عبر إعدادات collectors مختلفة** (3 ≠ 4). التفصيل في الدرس L4.

---

## 3. قائمة الثغرات المعلَنة (PortSwigger الرسمي) مقابل حالة الأداة

المصدر: `https://ginandjuice.shop/vulnerabilities` (الجدول نفسه مشفّر بـ`<span
style=display:none>?` بين الحروف — اتعمل له strip، والناتج في
`labs/real-world/tmp-gj-table2.txt`). **دي الحقيقة الأرضية للجولة**، لأنها صفحة
الموقع اللي بيقول بنفسه إيه اللي مزروع فيه.

| # | الفئة المعلَنة | المسار | الأداة | الحكم |
|---|---|---|---|---|
| 1 | **SQL injection** | `/catalog` | **مفيش** على `/catalog` — الـsqlmap طلع على `/blog` و`/blog/post` و`/catalog/product` | **miss + 3 FP** |
| 2 | **XSS (reflected)** | `/catalog` | `dalfox-xss-probe` على `/catalog?searchTerm` | **مؤشّر صحيح على مستوى المسار، غير مؤكد على مستوى الـparam** |
| 3 | **XSS (reflected)** | `/catalog/subscribe` | مفيش | **gap بنيوي**: GET → **405**، الفئة بتتطلب POST |
| 4 | **XSS (reflected)** | `/login` | مفيش (طلع بدله 2FA) | **miss** |
| 5 | **XSS (DOM-based)** | `/blog` | مفيش | **gap مكتبة** — مفيش playbook للـDOM XSS |
| 6 | **Client-side template injection** | `/blog` · `/catalog` | مفيش | **gap مكتبة** |
| 7 | **Client-side prototype pollution** | `/blog` | مفيش | **gap مكتبة** |
| 8 | **Open redirection (DOM-based)** | `/blog` | مفيش | **gap** — `open-redirect-probe` سيرفر-سايد |
| 9 | **DOM data / link manipulation** | `/catalog` · `/login` | مفيش | **gap مكتبة** |
| 10 | **HTTP response header injection** | `/catalog` | مفيش | **miss** — الـCRLF playbooks موجودة بس ما ضربتش |
| 11 | **XML external entity (XXE)** | `/catalog/product/stock` | مفيش | **gap بنيوي**: GET → **405 Allow: POST** (JSON/XML)، والـ`xxe-oob-probe` محتاج OAST (ممنوع) |
| 12 | **Vulnerable JavaScript dependency** | `/resources/js/angular_1-7-7.js` | مفيش | **gap مكتبة** — مفيش جرد إصدارات |
| 13 | **Request URL override** | `/` | مفيش (طلع `transport-hygiene`) | **gap** — playbooks الـoverride بتضرب على evidence سلطة، مش على وجود الآلية |

**التغطية:** **1 من 12 فئة** اتأشر عليها — وبشكل جزئي (route-level بس) = **~8%**.
صفر فئة اتأكدت على مستوى الـparameter.

> الفئات المعلَنة = 12 فئة مختلفة (الـreflected XSS متكررة على 3 مسارات، وDOM
> data/link manipulation فئتين منفصلتين في الجدول).

> **مهم:** الصفحة الرسمية **مش** بتذكر CSRF ولا access control ولا SSRF. وبتقول إن
> الـ`csrf` token (single-use) **ميزة في التطبيق** مش ثغرة. يعني أي csrf suggestion
> على الموقع ده يحتاج مبرر قوي جدًا قبل ما يتصدّق. (في الجولات دي: صفر csrf suggestions
> ظهر — الغياب ده صح.)

---

## 4. الـ7 suggestions — حكم واحد واحد بالدليل

### 4.1 `dalfox-xss-probe` → `/catalog?searchTerm` — **route-level hit، param-level غير مؤكد**
- **الدليل إنه على المسار الصح:** `/catalog` هي المسار الوحيد المعلَن فيه reflected XSS.
- **التحقق النشط (read-only):** بعت `searchTerm=udjatcanary123` → الانعكاس ظهر في مكانين:
  ```js
  var searchText = 'udjatcanary123';
  const categories = {"All":"/catalog", "Accessories":"/catalog?category=Accessories&searchTerm=udjatcanary123", ...}
  ```
- **اختبار التهريب:** `searchTerm=udjat'q` → `var searchText = 'udjat\'q'` (**quote متعمول
  عنه بـbackslash**)، و`searchTerm=udjat"q` → `'udjat&quot;q'` + `%22` في الـJSON.
  و`category=udjat"q` → **مفيش انعكاس خالص**.
- **الحكم:** المسار صح، الـ**parameter اللي الأداة اختارته مش قابل للكسر بالطرق المباشرة**.
  الأداة اختارت `searchTerm` لأنه أول form field، مش لأنه الـsink الفعلي.
  **مش TP، مش FP — inconclusive على مستوى الـparam.**

### 4.2 `sqlmap-injection-probe` → `/blog?search` و `/blog/` و `/blog/post?postId` — **3 FP**
- `/blog` معلَن فيه **client-side فقط** (prototype pollution، CSTI، DOM XSS، DOM open redirect)
  — **مفيش SQLi**.
- `/blog/post?postId=1'` → **400 `"Invalid blog post ID"`** (الـparam متحقَّق كـinteger).
- `/blog?search=udjat'q` → 200، الانعكاس `value="udjat&apos;q"` (**HTML-escaped**)،
  **صفر** علامة SQL error في الـbody.
- **الآلية:** `_bridge_form_inputs()` بيعمل queue لـprobe لكل input حسب **نوع الحقل**،
  مش حسب أي دليل. أي text/integer param = sqlmap. ده مصدر الـ3 FPs.

### 4.3 `sqlmap-injection-probe` → `/catalog/product?productId` — **FP**
- الصفحة الرسمية: `/catalog/product` **مفيش فيها أي ثغرة**.
- `productId=1'` → **400 (20 بايت)**، `productId=1` → 200 (11,425 بايت).
  يعني **الـparam متحقَّق كـinteger**.
- الـ`productId` الحقيقي موجود على `/catalog/product/stock` و`/catalog/cart`، والأداة
  ربطته بـ`/catalog/product`.

### 4.4 `opencode2-2fa-simple-bypass` → `/login` و `/my-account` — **2 FP**
- الموقع **مفيهوش 2FA خالص**. `/my-account` → 302 لـ`/login` (بوابة تسجيل دخول عادية).
  فورم `/login`: `csrf` + `username` بس.
- **الـscore ومصدره (من rescore مطابق للـengine):**

  | المسار | score | margin | reason |
  |---|---|---|---|
  | `/my-account` | **0.4985** | **+0.1485** | `matched 2 keyword(s) [my-account [Tier A], location (header) [Tier B]]` |
  | `/login` | **0.4338** | **+0.0838** | `matched 2 keyword(s) [login [Tier A], location (header) [Tier B]]` |

- **التشخيص:** الـ**path word** (`login`, `my-account`) بيتعامل كـTier-A evidence، و
  `hdr:location` (أي redirect) كـTier-B. يعني "المسار اسمه /login وبيرد 302" كفاية
  لاقتراح "2FA simple bypass" — **بهامش كبير** (+0.15)، مش هشّ. ده **أخطر نوع FP**:
  واثق من نفسه وغلط.
- **تعزيز:** الـsuggestion اختفى في المحاولة 4 لما الـ`hdr:location` المطلق اتحوّل لنسبي
  — يعني الحكم مش مبني على أي خاصية حقيقية على الهدف، بل على شكل هيدر redirect.

### 4.5 `transport-hygiene-check` → الجذر — **observation صحيح، خارج نطاق القائمة**
- `Strict-Transport-Security` **غايب فعلًا** من كل الردود (اتأكد في `gj-verify/home.hdr`).
- **ملاحظة حقيقية** على الهدف، بس مش واحدة من الثغرات المزروعة، ومش بتضيف رقم.
- نفس الحكم اللي أخده الفريق قبل كده على DVWA: "transport-hygiene مش finding".

### ملخّص الدقة

| التصنيف | العدد |
|---|---|
| **true positive مؤكد** | **0** |
| مؤشّر صحيح على مستوى المسار (param غير مؤكد) | 1 |
| observation صحيحة خارج القائمة | 1 |
| **false positive** | **5** |
| **precision** | **0/7 = 0%** (أو 1/7 = 14% لو اعتبرنا route-level hit) |

---

## 5. الدروس — إيه اللي لازم يتصلح عشان تعمم على أهداف حقيقية

### L1 — أول عائق على أي هدف جديد هو budget store تالف، مش الهدف
`projects/.request-budget.sqlite3` المشترك بيتلف (موثّق 3 مرات قبل كده). النتيجة:
**صفر endpoints بصمت**، والـcrawler بيبلع `DatabaseError` كأنه فشل شبكة.
- **الإصلاح المقترح:** `budget_http.do_open` لازم يفرّق بين `DatabaseError` (فشل بنية
  تحتية) و`TimeoutError` (ضغط budget)، و`crawler._python` لازم **ما تبلعش**
  `PermissionError`/`DatabaseError` جوه `except OSError` — لازم تسجّل وتفشل بصوت.
  **محتاج قرار قبل أي تعديل.**
- **البديل الفوري (اتّبع):** `UDJAT_BUDGET_DB` لكل run — زي ما `run_all_levels.sh` بيعمل.

### L2 — الـpath word بيتعامل كـTier-A evidence، وده بيولّد FP واثق
`/login` + أي redirect = "2FA simple bypass" بـ0.50. المسار اسمه `/login` مش دليل على
وجود 2FA. **الإصلاح المقترح:** أي playbook بيحمل خاصية (feature) في اسمه لازم يشترط
evidence **على الخاصية نفسها** (cookie/challenge/otp field)، مش كلمة في الـURL.
مؤشر محدد: `opencode2-2fa-simple-bypass` مالوش أي شرط على `otp|2fa|mfa|verification` في
الـresponse tokens.

### L3 — الـform/param bridge بيوزّع probes حسب **نوع الحقل**، مش حسب دليل
`_input_playbook(name, type)` بيربط أي text param بـsqlmap/dalfox. النتيجة على موقع
حقيقي: **3 FPs على `/blog`** + **1 FP على `/catalog/product`**، وصفر TP.
**الإصلاح المقترح:** شرط سلبي من نوع `rejects non-numeric` — لو الـparam رجّع 400 على
quote، **ما يتعملش queue** لـsqlmap. (زي ما اتعمل بالظبط مع csrf token: إشارة سالبة.)
محتاج قرار.

### L4 — مجموعة الـsuggestions مش مستقرة عبر إعدادات collectors
3 = 5 (نفس الإعداد)، لكن 3 ≠ 4 بعد إضافة `crawl_modes`. السبب **اتحدد بالاسم**:
`endpoint_evidence()` بيكتب بلوك الـresponse، والـtokenizer بيستخرج `hdr:location` من
Location **مطلق** بس. أي اختلاف في attribution الـredirect بيقلب الحكم.
**الإصلاح المقترح:** `hdr:location` يتولّد من الـredirect بغض النظر عن كونه مطلق/نسبي
(مع normalize)، أو — الأنضف — **ما يتعاملش كـTier-B لحاله** في playbooks بتتكلم عن
خاصية مش موجودة.

### L5 — الفئات الـclient-side مش مغطّاة خالص (11 من 12)
`/blog` لوحده فيه 4 فئات معلَنة (DOM XSS، prototype pollution، CSTI، DOM open redirect)
والأداة **ما عندها ولا playbook** ليها. الأداة كلها سيرفر-سايد tokens.
**مش عيب في التنفيذ، عيب في نموذج الكشف.** أدنى إضافة مفيدة: تحليل sinks في JS
(`innerHTML`, `eval`, `location=`, `__proto__`) من `js_analysis` اللي **بيجيب الملفات
أصلًا** (15 JS في المحاولة 4) — الناقص تحليلها كـsinks مش كـroutes.

### L6 — الفئات اللي بتتطلب POST-body غير مرئية بنيويًا
`/catalog/subscribe` (reflected XSS) و`/catalog/product/stock` (XXE) الاتنين **405 على
GET**. الأداة بتعمل GET discovery بس، فمستحيل تشوف الـsink.
**الإصلاح المقترح:** `crawl_modes`/`endpoint_capture` يسجّلوا `Allow:` + الـmethods
المدعومة كـtoken (`http:post-only`) ويقترحوا عليها — من غير تنفيذ.

### L7 — الـXXE يتحل بـin-band، مش OAST
الـplaybook الوحيد اللي بياخد XXE بجد (`xxe-oob-probe`) محتاج callback (ممنوع في
الجولة دي)، والـin-band (`opencode3-xxe-internal-entity`) ما ضربش لأن مفيش evidence
لـXML body. الهدف فيه XML endpoint **معلَن**. **الخطوة الطبيعية الجاية:** playbook
in-band يشتغل على `Allow: POST` + `application/xml` ويقترح — بدون إرسال entity خارجي.

### L8 — الـmatcher لوحده بيدّي **2** suggestions على الهدف ده، والـbridges بتدّي **5**
من 7. يعني القيمة كلها في الـbridges، وكلها كانت **موجّهة بالنوع مش بالدليل**.
مش عيب في الـmatcher — بس معناه إن أي تحسين دقة لازم يبدأ من الـbridge gates.

---

## 6. أي حاجة فشلت وما اتحلتش في الـ5 محاولات

1. **الـgeneric auth session** — الموقع بيوفر حساب (`carlos`/`hunter2` على صفحته
   الرسمية)، والـ`/my-account` وراه login. **ما عملتش login** لأن ده إنشاء session
   على هدف حي (تغيير حالة)، والجولة ممنوعة من أي mutation بدون إذن صريح.
   **محتاج قرار:** هل أضيف session للـcrawl؟ متوقع يفتح surfaces إضافية.
2. **الـPOST-body classes** (XXE، reflected XSS على `/catalog/subscribe`) —
   محتاجة POST بـpayload. مرفوض بدون إذن. محدَّد كـgap بنيوي في L6/L7.
3. **الـ11 فئة غير المغطّاة** (الـclient-side وDOM وheader injection وXXE وdependency
   وURL override) — مش قابلة للكشف بالنموذج الحالي. مش هتتحل في جولة
   قياس؛ محتاجة جولة تطوير ومراجعة مستقلة (Hard Rule 8).
4. **budget store التالف** (`projects/.request-budget.sqlite3`) — ما اتمسحش ولا اتعالج.
   كل الـruns دي اتجنبته بـ`UDJAT_BUDGET_DB`. **محتاج قرار** (إعادة تسمية/حذف/إصلاح
   ذاتي في الكود).

---

## 7. الملفات

| ملف | إيه فيه |
|---|---|
| `labs/real-world/run_gj_round8.py` | runner: run_scan بـworkers=1 + ملخص + scores |
| `labs/real-world/evidence_gj.py` | read-only evidence dump لكل suggestion (mirror لـ`match_and_record`) |
| `labs/real-world/log-gj-a{1..5}.log` | الـ5 محاولات كاملة |
| `labs/real-world/evidence-gj-a3.txt` / `-a4.txt` | دليل كل suggestion + الـscores |
| `labs/real-world/gj-verify/` | ردود التحقق النشط (26 ملف: canary، quote tests، headers) |
| `labs/real-world/tmp-gj-table2.txt` | جدول الثغرات الرسمي بعد فك التشفير |
| `projects/gj-r8-a{3,4,5}/` | الـproject DBs (مفيش أي تعديل كود) |
