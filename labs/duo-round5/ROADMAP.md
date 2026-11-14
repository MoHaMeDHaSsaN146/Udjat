# ROADMAP — أولويات وأفكار مرفوضة/مؤجلة

> الغرض من الملف: توثيق **القرارات السلبية** زي الإيجابية. الفكرة اللي
> اترفضت بتتكتب هنا بسببها، عشان محدش يقترحها تاني من غير ما يعرف إنها
> اترفضت ليه. المسح من غير سبب أسوأ من عدم التسجيل.

**آخر تحديث:** 2026-10-30 (جولة testaspnet — G-12..G-19)

---

## مرفوض (بقرار lead)

### R1 — snapshot تلقائي لحالة المكتبة مع كل سكان
**التاريخ:** 2026-10-28 · **المصدر:** R6 (C6) · **الحالة:** **مرفوض نهائيًا**

**الفكرة:** لما C6 كشف إن 50 playbook اتضافوا في نص الـbaseline، كان
الاقتراح إن كل سكان يسجّل نسخة من حالة المكتبة (عدد الـplaybooks +
الـhash) عشان أي رقم يتقال جنبه "المكتبة كانت كذا وقت القياس".

**ليه اترفض (سبب الـlead):**
1. **السيناريو مش هيتكرر.** تشغيل إيجنتس متوازية بتعدّل المكتبة في نص
   قياس هو وضع **مؤقت** من مرحلة التطوير. التشغيل الفعلي هيكون منظّم،
   ومحدش هيكتب في المكتبة وقت القياس.
2. **التكلفة مش مبرَّرة.** snapshot لكل سكان بياخد مساحة ذاكرة وتخزين
   من غير فايدة حقيقية على المدى الطويل — بندخل بيانات وصفية في كل صف
   عشان نغطي حالة مش هتحصل.

**البديل المعتمد (رخيص وكافي):** حجم المكتبة وعدد الـplaybooks يتكتبوا
**في تقرير الجولة** (زي ما اتعمل في جولة 6: "مكتبة 366")، مش في كل صف
سكان. لو حصل تغيير تاني في نص قياس، يتسجّل كتعارض (زي C6) ويتعاد القياس.

**ممنوع:** إعادة اقتراح البند ده من غير معطيات جديدة (مثلًا: تشغيل
متوازي مثبت إنه هيحصل في الإنتاج).

### R2 — write-path authz (`change_user_details.php`)
**التاريخ:** 2026-10-28 · **المصدر:** R7 · **الحالة:** **مرفوض نهائيًا**

**الفكرة:** عند `high`، الـendpoint بيرد `"Only POST requests are accepted"`
على الـGET من دور `user` بدل `"Access denied"` (بينما عند `impossible`
بيرد `"Access denied"`). ده بيشير لاحتمال تجاوز صلاحيات على مسار
**الكتابة** مش القراءة.

**ليه اترفض (سبب الـlead):** "مش مهم في البرنامج أصلًا" — الـclass ده
بره نطاق الأداة، ومش أولوية.

**البديل:** مفيش. البند مش هيتنفّذ.

**إيه اللي يرجّعه:** قرار lead جديد صريح إن تغطية write-path مطلوبة.
وغير كده، أي محاولة لإضافته مرفوضة — وأيضًا **مش هتغيّر الرقم** لأن
الـEXPECT بتاع `authbypass` عن القراءة مش الكتابة.

> **ملاحظة توثيق:** الرفض **قرار نطاق**، مش شك في الدليل. الفرق بين
> الردين اتقاس فعليًا ومسجّل في `phases/round-07-report.md §3.6`.

---

## مؤجل (بقرار lead)

### D1 — تجارب control على targets برّا DVWA
**التاريخ:** 2026-10-28 · **الحالة:** **مؤجل** لحد ما DVWA يخلص بالكامل

`real-ginandjuice` و`real-firingrange` وغيرهم. السبب: التركيز على إغلاق
DVWA الأول. **متحاولش تبدأها** قبل قرار صريح.

> ملاحظة: في جولة 6 استُخدمت captures **مخزّنة** من `real-ginandjuice`
> و`real-firingrange` كـcontrol للماتشر (بدون أي مسح جديد، وبدون أي
> اتصال شبكي). ده مش "تشغيل control" بالمعنى المؤجل — ده إعادة تشغيل
> الماتشر على بيانات موجودة. لو حتى ده مش مطلوب، يتوقف.

---

## أولويات مفتوحة (مش مرفوضة)

| # | البند | الحالة |
|---|---|---|
| P1 | `csp` UNSCORED — القرار الهندسي اتاخد، لكن الـplaybook البديل لسه مش موجود | مفتوح (مكتبة) |
| P2 | `javascript` / `cryptography` — عيب benchmark موثّق | مسجّل، مش هيتصلح من عندنا |
| P3 | الـ5 خلايا "الصمت الصحيح" | **مقفولة نهائيًا** — ممنوع تحريكها من غير دليل دفاع جديد |

> **P4 (write-path authz / `change_user_details.php`) — اتشال بقرار الـlead
> (2026-10-28):** "مش مهم في البرنامج أصلًا". البند ده **مش** أولوية ومش
> هيتبني. سبب الإسقاط **مش** تقني (مفيش شك في إن الفرق موجود) — السبب إن
> الـclass ده بره نطاق الأداة. مسجّل في `R2` تحت عشان محدش يرجّعه من
> غير قرار جديد.

---

## قاعدة إضافة بند هنا

أي فكرة مرفوضة لازم تتكتب بـ:
1. **إيه الفكرة** بالظبط.
2. **مين رفضها وليه** (سبب فني أو قرار مالك، مش "مش عايزين").
3. **البديل** اللي اتعمل بدلها (أو "مفيش بديل، مرفوضة خالص").
4. **إيه اللي يخليها ترجع** للتقييم (شرط واضح).

---

## بنود مفتوحة — طبقة المتصفح (2026-10-29)

| # | البند | الحالة |
|---|---|---|
| B1 | قياس الطبقة على Kali: م0 (47/52) → م1 (10/10) → م2 (7 detectors) → م3 (FX3) | مفتوح — أوامر في `labs/real-world/KALI-SETUP.md` |
| B2 | CSTI / DOM XSS / DOM redirect على ginandjuice: المدخلات والسلاسل لسه غير مغطاة بدليل canary | مفتوح |
| B3 | توسيع `app/browser/cve-db.yaml` (React dev build / EOL) | مفتوح — لازم reference لكل إدخال |
| B4 | session DVWA: العمر/التجديد (`--session`) وقرار POST login | مفتوح — قرار مشغّل على Kali |
| B5 | دمج الطبقة داخل `run_scan` كـpost-pass (مش مطلوب دلوقتي) | مرفوض لحد قرار جديد؛ الطبقة standalone عن قصد |

## بنود مفتوحة — جولة 11 (2026-10-29)

| # | البند | الحالة |
|---|---|---|
| R11-1 | `port-aware targets`: البورت بيتم رميه في `parse_target_input` فالجلسات مربوطة بـhost:port ما بتتطبقش، وأي قياس حي على 8081/8080 مستحيل | مفتوح (P0 للقياس الحي) |
| R11-2 | خلية base64 على `/catalog`: محتاجة writeup يحدد البارامتر | مفتوح |
| R11-3 | link manipulation: تحديد البارامتر اللي بيغذّي `href` (المتصفح بيسجل same-origin فقط) | مفتوح |
| R11-4 | XXE: OAST/out-of-band infrastructure | مفتوح — محاولتان غير حاسمتين |
| R11-5 | bridge suggestions لمسارات POST login (discovery للانعكاس بعد فشل الدخول) | مفتوح — الدليل موجود، الكشف لأ |

## بنود مفتوحة — جولة 12 (2026-10-29)

| # | البند | الحالة |
|---|---|---|
| R12-1 | `xml-entity-probe` كـcheck عام: internal-entity diagnostic + SYSTEM file، finding فقط لو المحتوى ظهر in-band | مقترح — التصميم في تقرير الجولة 12 |
| R12-2 | كشف `base64-carrier` في الـcapture (بارامتر/cookie) كـobservation | مقترح |
| R12-3 | static JS analysis لإسنادات `href`/`location` وربطها بالبارامترات | مقترح — يخدم #11 |
| R12-4 | XInclude test على stock check (محتاج قناة إثبات غير الأرقام العشوائية) | مفتوح |
| R12-5 | IDOR: إنشاء order تجريبي + قراءته anonymously | بانتظار موافقة صريحة |

## بنود مفتوحة — جولة 13 (2026-10-29)

| # | البند | الحالة |
|---|---|---|
| R12-1 | `xml-entity-probe` كـcheck عام | ✅ اتنفّذ كـ`opencode3-xxe-file-read` (differential، 12 اختبار) |
| R13-1 | وصل الـpilot check بـ`CHECK_FUNCS` + ملء `xml_template` من الـcapture | مفتوح (الـcapture لازم يسجّل جسم XML للـendpoint) |
| R13-2 | `opencode3-xxe-internal-entity` لسه بيستخدم `productId`/`storeId` hardcoded | مفتوح — overfit معروف، يتصلّح بنفس فكرة الـtemplate |
| R12-2 | كشف `base64-carrier` في الـcapture كـobservation | مفتوح |
| R12-3 | static JS analysis لإسنادات `href`/`location` وربطها بالبارامترات | مفتوح — يخدم #11 |
| R13-3 | param-map كقدرة في الأداة (vocabulary + reflection context) | مفتوح — أثبت قيمته يدويًا في الجولة دي |
| R12-5 | IDOR: إنشاء order تجريبي + قراءته anonymously | بانتظار موافقة صريحة |

### تحديث جولة 14

| # | البند | الحالة |
|---|---|---|
| R13-3 | param-map كقدرة في الأداة | ✅ `app/param_map.py` + 14 اختبار |
| R12-3 | static JS analysis لربط البارامترات بالـsinks | مفتوح — لسه أقوى مسار لـ#6/#11 |
| R12-5 | IDOR (إنشاء order + قراءة anonymous) | بانتظار موافقة صريحة |

### تحديث جولة 15

| # | البند | الحالة |
|---|---|---|
| R12-5 | IDOR (إنشاء order + قراءة anonymous) | ✅ مؤكد — الطلب عبر `/order/details` بدون جلسة (الحساب التجريبي معلَّم للحذف فمفيش order جديد) |
| R15-1 | وصل `opencode3-idor-anonymous-read` + `opencode3-xxe-file-read` بـ`CHECK_FUNCS` وتغذية `cookie`/`xml_template` من الـcapture | مفتوح |
| R15-2 | `projects/.request-budget.sqlite3` تالف → كل طلب بيتبلع قبل الإرسال | مفتوح — يحتاج إصلاح/تدوير تلقائي |

### تحديث جولة 16

| # | البند | الحالة |
|---|---|---|
| R15-2 | `projects/.request-budget.sqlite3` تالف | ✅ اتصلح + استشفاء ذاتي + `python -m app.budget --check/--fix` |
| R16-1 | تسجيل أحداث التدوير في تقرير المشروع بدل الـlog فقط | مفتوح |

### تحديث جولة 17

| # | البند | الحالة |
|---|---|---|
| R17-1 | `/login?redirect=` — تأكيد open redirect بـPOST واحد | بانتظار موافقة |
| R17-2 | SQLi عبر session cookie (POST واحد + مرجعي) | بانتظار موافقة |
| R17-3 | FX3 فعلي (runtime JS versions) | محجوب على Kali |
| R17-4 | #6: مسح أسماء أوسع من 70 أو سطح POST | مفتوح |

### تحديث جولة 18

| # | البند | الحالة |
|---|---|---|
| R17-1 | `/login?redirect=` open redirect | ⚠️ غير مؤكد — الـsink ما اتنفّذش: إكمال الدخول 500 (`carlos` معلَّم للحذف)، والـuser الجديد `Invalid username or password`. محتاج حساب شغال |
| R17-2 | SQLi عبر session cookie على `POST /catalog/product/stock` | ❌ صفر إشارة — 4 أذرع + تكرار؛ الاستجابة عشوائية (56/486/56 بدون كوكي) |
| R18-1 | endpoint بيرجع قيمة عشوائية → أي differential محتاج variance gate | مفتوح (مش مؤثر على الـquote checks الحالية لأنها بتقارن status/خطأ) |
| R17-3 | FX3 فعلي | محجوب — Kali غير متاح من جهاز التطوير (192.168.8.49:8000 مقفول)؛ الأمر جاهز في تقرير الجولة 18 §6 |
| R17-4 | #6 base64 | محجوبة بمعلومة — محتاج اسم البارامتر من مصدر خارجي |

### تحديث هدف AltoroMutual (demo.testfire.net:8080) — جولة 1

| # | البند | الحالة |
|---|---|---|
| TF-1 | `POST /doLogin` SQLi: payload `' OR '1'='1` = **نفس** رد الـcontrol (302 → login.jsp) | مفتوح — محتاج محاولة تالتة بصيغة تعليق (`' OR 1=1-- `) بإذن منفصل |
| TF-2 | اقتراحات الـqueue: dedupe كان بيكرر `search.jsp?query` 13 مرة ويخفي XSS | ✅ اتصلح (مفتاح الـprobe + فئتين لنفس الـparam) |
| TF-3 | `param_discovery` بيتجاوز `RUN_DEADLINE=300` جوه الـminer → ~10 دقائق عند 1 req/s | مفتوح — مش هنعملها دلوقتي |
| TF-4 | `live_hosts` لسه بيفلتر `is_in_scope(bare host)` → هتفشل على أي هدف ببورت | مفتوح — مش هنعملها دلوقتي |

### تحديث Altoro — المحاولة 5 (black-box)

| # | البند | الحالة |
|---|---|---|
| TF-5 | **Path traversal/file read** `index.jsp?content=../WEB-INF/web.xml` (CWE-22) | ✅ مؤكد بدليل — الأداة **ما لقتهوش** |
| TF-6 | **Reflected XSS** `util/serverStatusCheckService.jsp?HostName=` (text/html) | ✅ مؤكد — الـendpoint مش في الـcrawl |
| TF-7 | `index.jsp?content=` HTML injection (وسوم غير تنفيذية) | ⚠️ **مصحّح:** `<b>` خام لكن `<script>`/`<svg onload>` متفلترين → **مش XSS**؛ الأداة اقترحت dalfox (إشارة انعكاس صحيحة، تصنيف XSS غير مثبت) |
| TF-8 | Swagger spec مكشوف بدون مصادقة (`/swagger/properties.json`) | ✅ مؤكد — مفيش playbook |
| TF-9 | `_LFI_INPUTS` مش فيها `content`/`include`/`file` → LFI اسم-فقط | 🔁 مدمج في **G-1** — اتأكد بدليل فعلي (path traversal حقيقي) |
| TF-10 | كشف endpoint من inline JS (util/…) | 🔁 مدمج في **G-2** — اتأكد بدليل فعلي (endpoint مش في الـcrawl) |
| TF-11 | Clickjacking: XFO/CSP/frame-buster غائبين على login | دليل جزئي — محتاج متصفح للأثر (لسه، مش من الفجوات الثلاث المؤكدة) |

### تحديث 2026-10-29 — الفجوات الثلاث المؤكدة بدليل (أولوية أعلى من TF-9/10/11)

الفجوات دي **اتأكدت على هدف حي** (demo.testfire.net:8080) مش نظرية، فترتيبها فوق
TF-9/10/11 القديمة. كل واحدة فيها: المشكلة، الدليل، الإصلاح العام المقترح، ومعيار القبول.

#### G-1 — فحص LFI/traversal بالاسم بدل الدليل (P0)

- **المشكلة:** `checks._LFI_INPUTS` قائمة أسماء ثابتة (`page`, `file`, `template`, `path`…).
  أي بارامتر بيقرأ ملف لكن اسمه مش في القايمة (`content`, `include`, `view`, `doc`, `sec`)
  بيخرج من الفحص تمامًا. وباقي الفحص بيبعت `../../etc/passwd` جوّه قيمة الاسم، من غير
  baseline ولا marker، فمش بيفرّق بين 200 soft-404 وقراءة حقيقية.
- **الدليل:** `GET /index.jsp?content=../WEB-INF/web.xml` → **200 · 14471 بايت**، وفيه
  `<servlet-name>AltoroAPI</servlet-name>` و`org.glassfish.jersey.servlet.ServletContainer`.
  نفس المسار مباشرة (`/WEB-INF/web.xml`) → **404**. `../../etc/passwd` → 500 (القراءة
  محصورة تحت جذر الـwebapp). الأداة ما اقترحتش أي حاجة على `content` لأن الاسم مش في القايمة.
- **الإصلاح العام:** لكل بارامتر GET (أو لكل بارامتر قيمته شكل مسار/اسم قالب)، فحص من 3 خطوات:
  1. **baseline**: الطلب بالقيمة الأصلية → 2xx، والجسم **ما يحتويش** أي marker؛ لو soft-404
     أو 3xx/5xx يتخطى (مش inconclusive).
  2. **control**: قيمة عشوائية بنفس الطول → لازم ما ترجعش marker (يمنع صفحات "الملف غير موجود"
     اللي بتعرض اسم الملف).
  3. **probe**: `../WEB-INF/web.xml` (علامة Java: `<web-app` أو `<servlet-name>`) و
     `../../../../etc/passwd` (علامة Unix: `root:x:0:`) و`../../../../windows/win.ini`.
     التأكيد = 200 + marker + اختلاف عن الـcontrol، ويتكرر N مرات (نفس قاعدة الإثبات).
  مفيش قايمة أسماء، ومفيش fuzz عشوائي — 3 طلبات لكل بارامتر.
- **معيار القبول:** اختبار وحدة بصفحة محلية بترجع marker لما تستقبل `../` و200 soft-404
  لغيره؛ لازم confirmed للأولى ورفض للتانية. واختبار على هدف PHP (أسماء `page`) وJSP
  (`content`) بنفس الكود، صفر منطق خاص بهدف.
- **البديل المرفوض:** توسيع `_LFI_INPUTS` بأسماء أكتر — نفس العيب (اسمي) وهيزيد الاحتمالات
  بدون دليل.

#### G-2 — اكتشاف endpoints من inline JS (P0)

- **المشكلة:** `js_analysis` بيعتمد على `katana` (مش مثبت) وعلى ملفات JS خارجية. الأكواد
  اللي جوه `<script>` في الصفحات مش بتتفك، فأي endpoint مستخدم في `onclick`/`function`
  محلي مش بيتضاف للـqueue — وده معناه مساحة هجوم كاملة مفقودة.
- **الدليل:** `util/serverStatusCheckService.jsp` مش موجود في الـ87 endpoint ولا في أي رابط
  `<a href>`؛ ظهر فقط جوّه `checkSiteStatus()` في `/status_check.jsp`:
  `frmJsonSubmit.action = "util/serverStatusCheckService.jsp?HostName=" + ...`. وبعد ما
  فتحته بالتحليل اليدوي: `HostName=<script>…</script>` رجع خام في `text/html` → **XSS مؤكد**
  (TF-6).
- **الإصلاح العام:** استخراج من كل HTML (مش JS خارجي بس):
  1. قيم `action`/`src`/`href` اللي شكلها مسار.
  2. النصوص داخل inline `<script>` اللي تطابق `^[\w./-]+\.(jsp|php|asp|aspx|do|action|cgi)(\?|$)`
     وكمان نداءات `fetch(`/`open(`/`$.get(`/`XMLHttpRequest.open(` بأول argument نصي.
  3. resolve نسبةً لمسار الصفحة، فلترة same-scope (`host_is_candidate` + `is_in_scope` على
     الـURL الكامل)، dedupe، وإضافتها كـendpoint مصدرها `inline-js` (من غير أي طلب إضافي).
  مفيش JS engine ومفيش تنفيذ — استخراج نصي فقط، فمفيش مخاطرة.
- **معيار القبول:** fixture HTML فيه `<script>f.action="util/x.jsp?a="</script>` → لازم
  يظهر endpoint واحد `util/x.jsp` + بارامتر `a`، و`javascript:void(0)`/`mailto:` مرفوضين،
  والـscope بره النطاق مرفوض. صفر اعتماد على katana.

#### G-3 — كشف Swagger/OpenAPI spec (P1)

- **المشكلة:** مفيش أي playbook أو collector بيدوّر على وصف API مكشوف. `/swagger/index.html`
  اتسجّل كصفحة عادية (200) لكن الـspec اللي جواه — وكل الـendpoints اللي بيوصفها — ضاع.
- **الدليل:** `GET /swagger/properties.json` → **200 · OpenAPI 2.0** (`basePath: /api`،
  `/account/{accountNo}`, `/transfer`, `/admin/addUser`, `/admin/changePassword`,
  `/feedback/{feedbackId}` …). الـAPI نفسه محمي (كل `/api/*` → **401**)، يعني القيمة
  discovery/attack-surface مش تجاوز.
- **الإصلاح العام:** فحص مسارات spec الشائعة (`/swagger.json`, `/openapi.json`, `/v2/api-docs`,
  `/swagger/properties.json`, `/swagger-resources`, `/api-docs`) → التأكيد = 2xx + JSON فيه
  `swagger`/`openapi` + `paths` (مش صفحة HTML بتقول Swagger). بعدها: (أ) finding نوعه
  `api_spec_exposed` بالـbasePath وعدد الـpaths؛ (ب) إضافة مسارات GET من الـspec للـqueue
  **بعد** فلترة الـscope، وبدون أي mutation (POST/PUT/DELETE تتسجّل كسطح هجوم مش تتجرب).
- **معيار القبول:** fixture spec محلي → finding واحد + عدد paths صح؛ صفحة HTML فيها كلمة
  "swagger" → مرفوضة؛ spec فيه `/transfer` POST → يتسجّل كسطح مش كطلب.

**الترتيب:** G-1 ثم G-2 ثم G-3. الثلاثة عامة بالكامل (مفيش أي اسم أو مسار خاص بـtestfire
أو DVWA أو ginandjuice)، وكل واحدة ليها اختبار وحدة قبل أي قياس حي.

### تحديث 2026-10-29 — إعادة التشغيل على Kali (testfire-kali-r1 / scan 1)

| # | البند | الحالة |
|---|---|---|
| TF-12 | **Clickjacking** على `/login.jsp` | ✅ **مؤكد** بـPlaywright: اتحمّل كامل جوه iframe من أصل مختلف، `XFO`/`CSP` غائبين، صفر frame-buster. الدليل: `labs/real-world/tf-r1/CLICKJACKING-EVIDENCE.md` |
| G-3 | Swagger/API spec | 🔁 **اتصلح جزئيًا:** الـplaybook `opencode2-api-doc-exposure` موجود واشتغل على `/swagger/properties.json` بعد ما katana كشفه. الفجوة بقت في **الاكتشاف** (الـcrawler المدمج ما بيوصلش للspec)، مش في الكشف |
| G-4 | `tech_fingerprint` أعمى للبورت | ✅ **اتصلح** (`2de5a4f`) — `_probe` بياخد `base_url` أولًا. القياس r3: **`Apache-Coyote/1.1`** finding بدل 0 |
| G-5 | `js_analysis` أعمى للبورت + أمر katana | ✅ **اتصلح** (`2de5a4f` + `e60a424`) — `_base_for` من `base_url`، gateway + `-proxy`/`-dr`، و`-kf all` بدل `-kf -fx`. القياس r3: **9 findings · status=done** |
| G-6 | `httpx` محجوب بالـbudget gate | 🔁 **شق النقل اتصلح** (`2de5a4f`): profile bounded بـ`-http-proxy` loopback + gateway. **الـacceptance متشالش:** `live_verified('httpx')` فاضي، فالـ`-td` tier لسه skipped بالتصميم — والـbanner بيغطي |
| G-7 | `arjun` مش متثبت على Kali | بيئة — `param_discovery` بيستخدم الـminer المدمج (12 param). التحذير بيقولها صراحةً |
| G-8 | URLs مشوهة من JS | 🆕 مفتوح — مسارين طويلين من محتوى JS اتسجلوا endpoints في جولة Kali؛ محتاج فلتر شكل/طول |
| G-9 | **Banner collision في اقتراحات CVE** | ✅ **اتصلح** (`_tech_products` + `_tech_product_conflict`) — `Apache-Coyote/1.1` بقى يسمّي Tomcat فقط؛ الـ4 اقتراحات الغلط اختفت، والاقتراح العام `broad-server-banner-eol` فضل كـverification lead. r3: 20 → 16 suggestion، وصفر إضافات. الدليل: `labs/real-world/tf-r1/G9-BANNER-FP-FIX.md` |
| G-11 | **مطابقة إصدار الـCVE من البانر** | 🆕 مفتوح — بعد G-9 المنتج بقى صح، لكن بانر `Apache/2.4.50` لسه ممكن يطابق CVE الخاص بـ2.4.49. محتاج شرط إصدار صريح في الـdraft أو مقارنة في `_tech_product_conflict` — مش هنعمله في الدورة دي |
| G-10 | تكرار صفوف endpoints | 🆕 مفتوح — r2/r3: 193 صف مقابل 190 مسار مميز (js + crawler سجّلوا نفس الـURL). dedupe على مستوى (URL، المصدر) أو توحيد المصادر |

**فارق القياس:** ويندوز 87 endpoint / 13 اقتراح → Kali **190 endpoint / 15 اقتراح**
(88 مسار Swagger، منهم spec واحد). tech/js فضلوا 0 على البيئتين — للأسباب فوق،
مش لغياب الأدوات. بعد إصلاح G-9، قائمة r3 بقت **16 اقتراح** (−4 منتجات غلط،
صفر إضافات) — راجع `labs/real-world/tf-r1/G9-BANNER-FP-FIX.md`.

### تحديث 2026-10-30 — جولة testaspnet.vulnweb.com (G-12)

**الهدف:** `http://testaspnet.vulnweb.com` — IIS 8.5 / ASP.NET 2.0.50727.
**القياس:** Windows r1 (2 tech / 4 suggestions) → scan 2 (44 endpoint / 130 findings /
15 matches) → r3 (31 endpoint / 10 matches) → Kali r1 (**43 endpoint / 55 findings /
15 matches**). كلها `partial` بسبب `httpx` block و`endpoint_capture` 600s.

#### G-12 — Microsoft banner/product collision (P1، مفتوح)

- **المشكلة:** نفس عائلة **G-9** لكن عند Microsoft. الماتشر بيقرأ
  `Microsoft-IIS/8.5` أو `ASP.NET` كدليل على منتجات/ملفات تانية (IIS shortname،
  `web.config`، ASP.NET MVC) من غير دليل على الـartifact نفسه.
- **الأدلة (كلها read-only، على target حي):**
  1. **`iis-shortname-enum`** اتقترح مرتين من البانر لوحده. التنفيذ طلع
     `inconclusive` (baseline 404، `/a*~1*/.aspx` 404، `/zzz*~1*/.aspx` 400)،
     و8 مسارات يدوية (`readne~1.aspx` … `default~1.aspx`) كلها **404** زي
     missing baseline. **صفر دليل shortname.**
  2. **`broad-web-config-served`** اتقترح من `iis` فقط؛ `GET /web.config` =
     **404** (500-byte HTML error)، مش IIS configuration document.
  3. **`opencode4-x-aspnetmvc-version-disclosure`** اتقترح من `ASP.NET`؛
     `X-AspNetMvc-Version` **غائب** من `/`, `/login.aspx`, `/ReadNews.aspx`.
  4. **`opencode4-x-aspnet-version-disclosure`** صحيح موضوعيًا (`X-AspNet-Version:
     2.0.50727` موجود)، لكن `tech_fingerprint` ما سجّلش الـheader: بيسجّل
     `Server` + `X-Powered-By` بس. يعني الماتش جه من `ASP.NET`، مش من
     الـversion header نفسه.
- **الإصلاح العام المقترح:** توسيع `_tech_products` / `_tech_product_conflict`
  لعائلة Microsoft: `microsoft-iis`/`iis` → `iis`، `asp.net` → `aspnet`،
  `asp.net mvc` → `aspnetmvc`، مع شرط artifact صريح لكل draft منتج-محدد
  (`web.config` body فيه `<configuration>` + `<system.web>`، shortname
  differential، header موجود). الـbanner لوحده يفضل يولّد **generic lead**
  واحد فقط (“Microsoft server banner — verify version”)، مش 4 منتجات.
  وكمان تسجيل `X-AspNet-Version`/`X-AspNetMvc-Version` كـtech findings عشان
  الـevidence يبقى كامل.
- **معيار القبول:** بانر `Microsoft-IIS/8.5` لوحده → **صفر** `iis-shortname`،
  `broad-web-config-served`، `aspnetmvc`؛ `/web.config` 200 + `<configuration>`
  → `broad-web-config-served` فقط؛ `X-AspNet-Version` موجود →
  `opencode4-x-aspnet-version-disclosure` فقط؛ `X-AspNetMvc-Version` غائب →
  صفر MVC. اختبارات fixtures محلية، صفر أسماء targets في الكود.
- **القرار:** **مش هتتصلح في الجولة دي** (بقرار الـlead). تتنفّذ بعد ما يتقرر
  تعميم G-9 على Microsoft.

#### G-13 — `id` على endpoint فيه أكتر من input (P0، false negative)

- **المشكلة:** `id` داخل `_SQLI_INPUTS`، لكن `scan._input_candidates.add()`
  بيرفضه لأنه داخل `GENERIC_FORM_NAMES` وأكتر من input في الـendpoint
  (`lone_lookup=False`). النتيجة: `_input_playbook` ما بتوصلش لـ`id` أصلًا.
- **الدليل:** `GET /ReadNews.aspx?id=0&NewsAd=ads/def.html` — 3 دورات،
  `0 AND 2=2` = 22,848 بايت، `0 AND 2=3` = **13,444** بايت (المحتوى اختفى)؛
  ونفس الشيء على `/Comments.aspx?id=0` (16,843 → **13,310**). SQLi مؤكد،
  والأداة **صفر sqlmap** على `id` في المحاولات 2/3/4.
- **الإصلاح العام:** `id`/`*Id` يفضل candidate حتى لو الـendpoint فيه inputs
  تانية (record selector)، مع استثناء واضح للأسماء generic التانية
  (`name`, `message` …). اختبار: page فيها `id`+`NewsAd` → sqlmap واحد؛
  page فيها `name`+`message` → صفر.
- **الحل المنفذ (2026-10-30):** اتشال شرط `lone_lookup` من `_input_candidates`،
  واتضاف `_record_selector_name()`: `id`/`ids` و`*Id`/`*ID`/`*_id` بقوا
  candidates على أي endpoint، وكل input بيتقيّم لوحده. الأسماء generic التانية
  (`name`، `message`، `title` …) لسه مقفولة. الاختبارات: `id` لوحده،
  `id`+`q` على form، `id`+`NewsAd` على query، و3 أسماء generic عشوائية → صفر.
  **القياس (replay على نسخة من مشروع Kali r1، نفس 1 req/s):** 10 suggestions،
  منهم **2 sqlmap على `id`** — `/Comments.aspx ? id` و`/ReadNews.aspx ? id`،
  والـquote probe رجع HTTP 200 في الاتنين. الدليل:
  `labs/real-world/vw/g13-replay-result.json`. **صفر mutation، صفر 429/403.**
- **القرار:** ✅ **مغلق** — commit `a6dde04` (الكود والاختبارات) + `67e1582`
  (الـdocs المولّدة) في جولة 2026-10-30.

#### G-14 — HTML entity double-decode في الـcrawl (P1)

- **الدليل:** endpoints/`discovered_param` فيها `amp;NewsAd` و`amp;amp;NewsAd`،
  وsuggestions dalfox مكررة على نفس الـparam. السبب: `&amp;` في الـHTML
  بيتسجّل كـ`amp;` بدل ما يتحول لـ`&` مرة واحدة قبل `parse_qsl`.
- **الإصلاح:** `html.unescape` مرة واحدة قبل urljoin/parse + dedupe على
  (path، query). اختبار: `href="x?a=1&amp;b=2"` → endpoint واحد بـ`a`,`b`.

#### G-15 — `param_discovery` dictionary noise + deadline (P1)

- **الدليل:** 81 `discovered_param` على `/` فقط (`1`, `11`, `2`,
  `3DSecureStatus` …)؛ ~17 دقيقة؛ `RUN_DEADLINE=300` مش متطبق جوه الـminer؛
  مفيش probe على `ReadNews/Comments` رغم إنهم موجودين في الـcrawl.
- **الإصلاح:** deadline check داخل حلقة الـminer، واكتشاف على الـendpoints
  ذات الـparams المعروفة قبل dictionary root، وحد أقصى للـcandidates.

#### G-16 — `robots` suggestion content-blind (P1)

- **الدليل:** `robots.txt` = `User-agent: *` فقط (13 bytes)، مفيش Disallow،
  وبرضه `robots-sensitive-path-disclosure-scan` اتقترح بمجرد وجود الملف.
  الـplaybook نفسه بيشترط Disallow فيه sensitive token (admin/backup/…).
- **الإصلاح:** الماتشر يقرأ محتوى `robots.txt` ويتطلب تطابق الـverification،
  مش وجود الملف.

#### G-17 — غياب XFO/CSP مش finding (P1، false negative)

- **الدليل:** `login.aspx` بدون `X-Frame-Options` ولا `Content-Security-Policy`،
  والـiframe من `example.com` اتحمّل كامل (Playwright) → clickjacking مؤكد.
  الأداة ما اقترحتش `clickjacking-frame-protection-missing` لأن مفيش finding
  لتسجيل غياب الـheaders.
- **الإصلاح:** collector/header-check صغير يسجّل غياب XFO/CSP كـfinding
  (INFO/CONFIG) مع نفس قاعدة الـevidence، ويغذي الـplaybook.

#### G-18 — `tech_fingerprint` header whitelist (P2)

- **الدليل:** `X-AspNet-Version: 2.0.50727` موجود على كل الصفحات، لكن الـtech
  findings فيها `Server` و`X-Powered-By` فقط. الـversion disclosure اتقترح
  من `ASP.NET` العام، مش من الـheader.
- **الإصلاح:** إضافة `x-aspnet-version` و`x-aspnetmvc-version` (وأمثالها) إلى
  الـheader capture، مع dedupe.

#### G-19 — registration form اتصنّف login (P1)

- **الدليل:** `/Signup.aspx` فيه `tbUsername` + `tbPassword` + `btnSignup`،
  والـbridge اقترح `login-throttle-probe` عليه. ده **registration** مش login.
- **الإصلاح:** استثناء أسماء/buttons (`signup`, `register`, `create`) من
  `_login_forms`، أو شرط وجود `login` في الـaction/button.

**ترتيب الأولويات بعد G-13:** G-12 (Microsoft FPs) → G-17 (clickjacking miss)
→ G-14/G-16 (noise/FPs) → G-15/G-18/G-19. **كل دول في قائمة الانتظار،
مش هيتعملوا في جولة G-13** — القرار: جولة منفصلة لكل بند أو مجموعة مترابطة،
مع اختبار قبل أي قياس حي.
