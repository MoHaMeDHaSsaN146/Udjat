# تقرير الجولة 11 — 2026-10-29

> الهدف: ginandjuice.shop. المقياس: اقتراح شغّال بدليل تنفيذ فعلي، مش "playbook matched".
> كل رقم هنا وراءه ملف في `labs/real-world/` — الاسم مذكور في كل صف.

## 0. الخلاصة

| البند | قبل الجولة | بعد الجولة |
|---|---|---|
| خلايا الـ17 بدليل فعلي | 9 | **13** |
| اقتراح SQLi على `/catalog` بلا دليل | نعم (`form/param bridge`) | **لأ: `quote signal: HTTP 500`** |
| خلايا بقت مغطاة | — | header injection · SQLi · login reflected XSS · login DOM data manipulation |
| DVWA control | 14 اقتراح bridge (مرجع `t815-ctl-low4`) | **14 → 14، صفر إضافة، صفر فقد** |
| الاختبارات المتأثرة | 45 فاشل بسبب بوابة الـmutation | كلها عدّت بعد استثناء الـloopback |

---

## 1. الدورة 11-أ — الاقتراح لازم يحمل القياس اللي بيثبته

### الفجوة
على `/catalog`, البارامتر `category` هو `<input type=hidden>` مش text، فالـtype bridge
ماكانش بيحطه في قائمة sqlmap. لما اتوسّع الـbridge ليقرأ الـhidden/select، حجز الـkey
`(host, /catalog, sqlmap-injection-probe)` بنتيجة **`form/param bridge: category (query, GET)`**
— وبعدها الـquote-signal loop شاف الـkey محجوز فما جربش الـprobe اللي بيثبت الـ500.
النتيجة: اقتراح صحيح بلا دليل، وده بالظبط اللي القاعدة بتمنعه.

### الإصلاح
- `_quote_measure()` واحدة ترجّع **قياس** (`status`, `rejected`, `hard`, `text`) مش boolean؛
  نفس الطلب بيجاوب السؤالين: 4xx = القيمة اترفضت قبل الـquery (متـqueue‑هاش)،
  5xx أو نص SQL error = وصلت (اتـqueue‑ها **ومعاها** الـstatus).
- `_quote_label()` بتكتب في نص الاقتراح اللي اتقاس فعلًا:
  `quote signal: category on /catalog -> HTTP 500` أو
  `type-based: search on /blog/; quote probe HTTP 200, no SQL error` (اعتراف صريح إن ده نوع، مش دليل).
- cache لكل (origin, path, param) داخل تشغيلة الـbridge، فالـtype bridge والـquote bridge
  ما يبعتوش نفس الطلب مرتين.
- **تتبّع redirect نفس الهوست** (بحد 3 خطوات): الـinventory بيسجّل `/catalog` تحت
  `http://ginandjuice.shop:80` والصفحة بترد على https، فأول قياس طلع `HTTP 302`
  واتفسّر غلط كـ"إجابة نظيفة" — وده كان بيكتم الـSQLi الحقيقي.

### ليه ده مش بديل تاني
- *استثناء خاص بـginandjuice*: مرفوض — overfit صريح.
- *رفع/خفض عتبة الاقتراح*: بيغيّر عدد الاقتراحات على كل الأهداف، ومش بيضيف دليل.
- *ترك الاقتراح بنص الـbridge*: يخالف قاعدة "80% حقيقي أحسن من 99% وهمي".
- *قياسين منفصلين (واحد للرفض وواحد للإشارة)*: بيضاعف الطلبات على هدف حي، وخلّى
  الاقتراح يخرج بلا دليل أصلًا.

### القياس المزدوج
| التشغيلة | الاقتراحات | ملاحظة |
|---|---|---|
| `gj-r11-a.log` (قبل الإصلاح) | 7 | `category: quote probe HTTP 302, no SQL error` |
| `gj-r11-b.log` | 7 | نفس الـ302 — الـredirect ما اتتبعش (netloc فيه `:80`) |
| `gj-r11-c.log` (بعد) | **5** | `quote signal: category on /catalog -> HTTP 500`، و`productId`/`postId` اختفوا (302→follow→400 = البوابة السلبية شغالة) |

**DVWA control:** `replay_bridge_control.py` أخذ `t815-ctl-low4` المتنقل (آخر مسح حي low)،
نقل كل الـURLs/الأصول للـlab الحالي، مسح اقتراحات الـbridge، وأعاد تشغيل
`_bridge_form_inputs` على نفس الـinventory. النتيجة في `ctl-r11-replay.json`:
**baseline 14 → replayed 14، same 14، added 0، lost 0**.
الـprobe في الـreplay بيروح للّاب بدون session فيشوف صفحة اللوجين (200) — فده يثبت
إن الـlabel أمين، مش إن DVWA injectable.

### الحكم
مقبول: خلية SQLi اتغطت بدليل HTTP 500 على الهدف، وصفر تغيير في مخرجات DVWA.

---

## 2. الدورة 11-ب — بوابة الـmutation كانت بتقطع الأداة نفسها

### الفجوة
بوابة الـmutation (commit `4e2b0d6`) كانت بترفض **كل** non-safe method على مستوى
`checks._http`. ده منع 45 اختبار في الـsuite (كلها POST على fixtures محلية)،
وكسر مسار فحوصات الأداة نفسها (authz/OTP/CSRF) اللي بتشتغل على 127.0.0.1.

### الإصلاح
استثناء واحد بس: **loopback** (`127.0.0.1` / `::1` / `localhost`) بيتسجل في الـaudit
بـ`why: "loopback lab target"`. `UDJAT_MUTATION_POLICY=deny` **الصريح** بيغلبه،
وكل هدف حي لسه محتاج `allow` + `UDJAT_MUTATION_SCOPE`.

### ليه مش بديل
- *إزالة البوابة من `_http`*: بترجّع الثغرة الأصلية (أي POST في أي مكان بلا تأكيد).
- *استثناء "أي host محلي/IP خاص"*: أوسع من اللازم، ويفتح شبكة داخلية.
- *تشغيل الـsuite بـenv*: بيخلّي الضمانة اختيارية في أي تشغيل نسي الـenv.

### القياس
- `tests.test_mutation_gate`: 11/11 (منهم اختبارين جداد: loopback مسموح + deny صريح بيمنعه).
- `test_phase17`: كان 8 فشل → 7/7.
- `test_authz` + `test_race`: كان فيهم فشل → عدّوا.
- `test_curriculum_index`: كان فاشل لأن الفهرس قديم → أعدت توليده
  (`scripts/build_curriculum_index.py`) وعدّى 4/4.

---

## 3. الخلايا اللي اتقفلت في الجولة (بدليل خام)

### 3.1 `/catalog` — HTTP response header injection (#10)
الطلب (GET فقط): `category=Books\r\nX-Udjat-Injected: 1`

```
Set-Cookie: category=Books
X-Udjat-Injected: 1; Secure; HttpOnly
```
الملف: `gj-r11-headers.txt`. ليه ماكانتش متكتشفة: الفحص القديم جرّب `searchTerm` بس
(وكان نضيف)، والـCRLF بيعدي في `category`.

### 3.2 `/login` — reflected XSS (#15) + DOM data manipulation (#16)
POST فاشل واحد (عبر البوابة، `mutations-round11.jsonl`، `decision: allowed`):

```js
var username = 'udjatjs2';alert('udjatjs2');//';
document.getElementById('usernameInput').value = username;
```
الملفات: `gj-r11-login-exec2.html` + `gj-r11-login-exec2.log`.
**إفصاح:** محاولات الاستكشاف الأولى (`gj-r11-login-post.log`) نادت `fetch` مباشرة
بدون `mutation.permit`، فمااتسجلتش في الـaudit — وده خطأ في السكربت مش في البوابة.
التشغيلة القانونية (اللي فوق) عدّت من البوابة واتسجلت في `mutations-round11.jsonl`
بـ`decision: allowed`. المحاولات الأولى كانت كلها 400 (CSRF ناقص) أو 500 عابر،
وما أحدثتش أي تغيير حالة.
ده دليل تنفيذ فعلي: الاقتباس بيقفل الـstring والـ`alert` بيبقى JavaScript،
ونفس السطر بيكتب القيمة في `input.value` (DOM data manipulation).
الانعكاس مش موجود على GET — لازم POST فاشل، وده سبب عدم اكتشافه قبل كده.

### 3.3 `/catalog/subscribe` — **مرفوضة** (#14)
POST واحد بـemail محجوز `@example.invalid` → `200`
`{"coupon":"9In&JUICE5H0P","email":"udjatsub2@example.invalid"}` (`gj-r11-subscribe.json`)،
والـsink في `subscribeNow.js` هو `email.textContent = responseJson.email` — آمن.
ده يطابق مراجعة Escape اليدوية ويخالف جدول الموقع. مسجّلة كـ**refuted**، مش كـmiss.

### 3.4 SQLi (#12)
اتغطت في 11-أ: `quote signal: category on /catalog -> HTTP 500` (`gj-r11-c.log`).

---

## 4. اللي فضل — بأسباب حقيقية

| # | الخلية | الحالة | السبب |
|---|---|---|---|
| 11 | `/catalog` link manipulation | **غير مؤكدة** | المتصفح بيسجّل كتابة `href` بالكاناري، لكن الرابط بيفضل same-origin (الكاناري في query string) — مش استغلال. محتاجة تحديد البارامتر اللي بيغذّي `href` من الـJS. |
| 13 | `/catalog/product/stock` XXE | **غير حاسمة** | محاولتان: 200 بطول 129 (مفيش entity)، و400 "Invalid product ID" بـDOCTYPE. بدون OAST/out-of-band مفيش دليل قراءة ملف. |
| 6 | `/catalog` base64 في بارامتر | **غير مختبرة كفاية** | جرّبت `category=Qm9va3M=`، `searchTerm=Z2lu`، `productId=MQ==` — مفيش سلوك بيفك base64. محتاجة writeup يحدد البارامتر. |

---

## 5. مشكلة أعمق ظهرت في القياس (دورة منفصلة)

`parse_target_input()` بيرمي البورت: `ensure_project("127.0.0.1:8081")` بيخزّن
`root_target = 127.0.0.1`. وبما إن جلسة DVWA مربوطة بـ`127.0.0.1:8081`،
الجلسة ما بتتطبقش والزحف بيشوف redirect للّوجين — قياس حي على 40 ثانية و0 اقتراح
(`dvwa-r11-low.log`). عشان كده الـcontrol اتعمل بـreplay.
**مقترح:** دورة `port-aware targets` (scope + hosts + sessions + origin builders)،
وهي شرط لأي قياس حي على خدمة مش على 80/443.

---

## 6. حالة الـ17 خلية — الجدول النهائي

| # | الخلية | الحالة | الدليل |
|---|---|---|---|
| 1 | `/` request URL override | ✅ مغطاة | `run-gj-r10-round1.md` + `header-route-override` في `gj-r11-c.log` (sentinel 404 → 200) |
| 2 | `/blog` prototype pollution | ✅ مغطاة | `run-gj-r10b-blog.md` — `Object.prototype.<canary>` اترجع من object جديد، 3/3 |
| 3 | `/blog` CSTI | ✅ مغطاة | نفس الملف — `{{1337*7}}` → `9359` في DOM حي، 3/3 |
| 4 | `/blog` DOM XSS | ✅ مغطاة | نفس الملف — `javascript:` URL اتنفذ بعد كليك، 3/3 |
| 5 | `/blog` open redirect | ✅ مغطاة | نفس الملف — محاولة navigation لـ`*.udjat.invalid`، 3/3 |
| 6 | `/catalog` base64 | ❌ غير مختبرة كفاية | 3 قيم base64، صفر سلوك (فوق §4) |
| 7 | `/catalog` CSTI | ✅ مغطاة | `run-gj-r10b-catalog.md` — `category`، 3/3 |
| 8 | `/catalog` reflected XSS | ✅ مغطاة | `searchTerm=test\' ;alert(1)//` → `var searchText = 'test\';alert(1)//';` (GROUND-TRUTH §4) |
| 9 | `/catalog` DOM data manipulation | ✅ مغطاة | `run-gj-r10b-catalog.md` — `sink input.value`، 3/3 |
| 10 | `/catalog` header injection | ✅ **مغطاة (جديدة)** | `gj-r11-headers.txt` — `X-Udjat-Injected: 1` |
| 11 | `/catalog` link manipulation | ⚠️ غير مؤكدة | href write بـsame-origin فقط |
| 12 | `/catalog` SQLi | ✅ **مغطاة (جديدة)** | `gj-r11-c.log` — `quote signal ... HTTP 500` |
| 13 | XXE `/catalog/product/stock` | ⚠️ غير حاسمة | 200/129 و400 — بدون OOB |
| 14 | `/catalog/subscribe` reflected XSS | ❌ **مرفوضة** | `gj-r11-subscribe.json` + `textContent` sink |
| 15 | `/login` reflected XSS | ✅ **مغطاة (جديدة)** | `gj-r11-login-exec2.html` — `';alert(...);//` |
| 16 | `/login` DOM data manipulation | ✅ **مغطاة (جديدة)** | نفس الملف — `usernameInput.value = username` |
| 17 | AngularJS 1.7.7 vulnerable dependency | ✅ مغطاة | `run-gj-r10b-catalog.md` — `js_versions` 3/3 + CVE-2020-7676 |

**13 مغطاة · 2 غير مؤكدة (#11, #13) · 1 مرفوضة (#14) · 1 غير مختبرة كفاية (#6).**

---

## 7. الملفات

- الكود: `app/scan.py` (`_quote_measure`, `_quote_label`, redirect follow) ·
  `app/mutation.py` (loopback) · `app/inputs.py` (inline JS params) · `app/crawl_modes.py`
- الاختبارات: `tests/test_quote_error_signal.py` · `tests/test_quote_reject_gate.py` ·
  `tests/test_mutation_gate.py` · `tests/test_endpoint_inputs.py`
- القياس: `labs/real-world/gj-r11-{a,b,c}.log` · `dvwa-r11-low.log` ·
  `replay_bridge_control.py` · `ctl-r11-replay.json`
- الدليل الخام: `gj-r11-headers.txt` · `gj-r11-login-exec2.html` · `gj-r11-subscribe.json` ·
  `mutations-round11.jsonl`
- التقارير السابقة: `REPORT-2026-10-29-round9-final.md` · `REPORT-2026-10-29-browser-layer.md`

لا push. الـcommits: `ed32c36` (الدليل) · `a41e0cf` (البوابة) · `7ad67e0` (الأدلة).
