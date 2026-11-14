# جولة 2026-10-30 — تقرير شامل (الثلاثة مواقع)

**الإيجنت:** R8 · **الهدف المرجعي للأداة:** Kali `192.168.1.15:8000` (`operator:1111`)
**Repo:** `D:\Udjat` (مشترك مع Kali على `/mnt/hgfs/Udjat`)
**Commits:** `cdb0f70` · `c020a75` · `afd2068` — بدون push

---

## 0. حالة المواقع الثلاثة (التحقق أولًا)

| الموقع | DNS | TCP:80 | TCP:443 | الحالة |
|---|---|---|---|---|
| `testaspnet.vulnweb.com` | ✅ | **OPEN 0.23s** | — | شغال |
| `testphp.vulnweb.com` | ✅ `44.228.249.3` | **timeout** (3 محاولات × 12s + 8s + 6s) | **timeout** | **مش بيرد** |
| `testhtml5.vulnweb.com` | ✅ `44.228.249.3` | **timeout** (نفس العدد) | **timeout** | **مش بيرد** |

الموقعين على نفس الـIP (`44.228.249.3`) وDNS بيرجع صح، فالمشكلة مش resolution.
كل المحاولات من جهازي (Windows). الجولة السابقة سجّلت نفس النتيجة من
Windows **و** Kali. **صفر scan اتعمل عليهم** — مفيش بيانات مستخرجة منهم.

---

## 1. testaspnet.vulnweb.com — 5 ثغرات مؤكدة، والأداة بقت بتشاور عليهم كلهم

### 1.1 اللي كان قبل الجولة
الأداة أنتجت **صفر finding أمني مؤكد** على الهدف ده. الخمس ثغرات اتأكدت
بقياس يدوي read-only في الجولة السابقة (SQLi ×2، reflected XSS، stored XSS
sink، clickjacking).

### 1.2 اللي اتعمل في الجولة دي — G-17

**التشخيص:** `clickjacking-frame-protection-missing` بيدّعي إن XFO وCSP
**غايبين**، بس كل توكناته البنيوية كانت توكنات **وجود**. `_tier_gate` كان
بيتشبع بالهيدر اللي بيكذّب الادعاء، و`_contradicted_by_capture` بعدها بيقمع
الحالة دي. **مستحيل الإشباع في الاتجاهين** — عيب بنيوي، مش miss عادي.

**الحل (عام، مش خاص بالهدف):**
- `Playbook.absent_headers` — حقل تصريحي جديد: الـdraft بيعلن أنهي هيدرز
  بيدّعي غيابها (بدل استنتاج من نص حر).
- `hdr-absent:<name>` كـTier-B class جديد، بيتطلّع من قاموس الهيدرز اللي
  السيرفر بعته فعلًا.
- ثلاث شروط، كل واحدة اتقاست ضد FP: **2xx** + **text/html** + **فيه
  action للمستخدم** (مش فورم hidden-only).

### 1.3 الأخطاء اللي وقعت فيها واتصلحت بالقياس
النسخة الأولى طلّعت التوكن على أي 2xx HTML → **4 failures** في الـsuite:
صفحة دليل، صفحة guide، landing page بتـlink، وفورم ASP.NET postback
(`__VIEWSTATE` وبس). الدرس: **الـFP كان أعلى score من الكشف الحقيقي**
(0.80 مقابل 0.58) لأن الصفحة المصطنعة بتشيل توكنات منافسة أقل.

### 1.4 القياس — سكان حقيقي على Kali
`vw-aspnet-g17` · scan 1 · `perf_profile=low` · 9 collectors · **partial**
(السبب في §3) · 33 capture · 34 endpoint · **20 match**.

| # | الثغرة المؤكدة (يدوي) | الاقتراح اللي الأداة أنتجته | الحالة |
|---|---|---|---|
| 1 | SQLi `/Comments.aspx?id` | `sqlmap-injection-probe` | ✅ |
| 2 | SQLi `/ReadNews.aspx?id` | `sqlmap-injection-probe` | ✅ |
| 3 | Reflected XSS `ReadNews.aspx?NewsAd` | `dalfox-xss-probe` | ✅ |
| 4 | Stored XSS sink `Comments.aspx` (`tbComment`) | `dalfox-xss-probe` | ✅ |
| 5 | Clickjacking `login.aspx` | `clickjacking-frame-protection-missing` **0.580** | ✅ |
| **6** | **SQL injection `/login.aspx` (تجاوز مصادقة)** | `login-throttle-probe` (سطح صحيح) — **مفيش اقتراح injection** (G-23) | ⚠️ **مؤكدة يدويًا، الأداة مش بتقترحها** |

**6 ثغرات مؤكدة** (كانت 5). الأداة بتشاور على **5 من 6**؛ السادسة (login SQLi)
مؤكدة بيديوم (302 + `frmLogin` مقابل ضابطين 200) لكن الأداة مش بتقترح
injection على حقل اعتماد — مسجّلة **G-23**.

**5 من 5.** التوصيف الأمين: الأداة بقت **بتشاور على كل ثغرة مؤكدة**
باقتراح، مش إنها "أكّدت" الخمسة. الثغرات نفسها مؤكدة بالدليل اليدوي
(boolean differential 3/3، تنفيذ payload في متصفح، إطار cross-origin).

`Signup.aspx` اتكشف كمان (نفس البنية: `tbUsername`+`tbPassword`) — سطح
اعتماد حقيقي، فالادعاء صح.

**الهدف المرجعي مكسبش ضوضاء:** `real-ginandjuice-kali` و`-kali2` →
**صفر** اقتراحات clickjacking قبل وبعد.

### 1.5 الضوضاء الباقية على الهدف (موثّقة، مش مصلّحة)
| # | الملاحظة | الحالة |
|---|---|---|
| `opencode4-x-aspnetmvc-version-disclosure` | header مش موجود → FP | **G-12** (قرار lead معلّق) |
| `iis-shortname-enum` ×2 | 8 مسارات 404 → FP | **G-12** |
| `robots-sensitive-path-disclosure-scan` | `/robots.txt` فيه `User-agent: *` بس | **G-16** |
| `dalfox` على `amp;NewsAd` | HTML entity double-decode → اقتراح مكرر | **G-14** |
| `login-throttle-probe` على `Signup.aspx` | registration مش login | **G-19** (محتاج قرار) |
| `cache-poisoning-probe` على `[200] acublog news` | مش واضح | **جديد — محتاج فحص** |

---

## 2. الإصلاحات — وليه عامة

| الإصلاح | الملف | ليه عام |
|---|---|---|
| **G-17**: ادعاء الغياب | `app/playbook_engine.py` + playbook | أي draft بيعلن `absent_headers` بيستفيد — HSTS، nosniff، referrer-policy… مش clickjacking بس |
| **G-13** (سابق): `id` على multi-input | `app/scan.py` | `id`/`*Id`/`*_id` record selectors في أي تطبيق |
| **سكربت الـdocs** | `scripts/build_curriculum_index.py` | f-string بـPEP 701 كان بيمنع السكربت من الشغل على 3.11 → `test_index_is_current` فاشل من جولات |

**الـsuite:** 2512 اختبار — **OK (skipped=17)، صفر failures** (كان فشل واحد
مزمن في `test_index_is_current`)، exit code 0. متأكد بتشغيل كامل بعد كل
التعديلات، مش استنتاج.

---

## 3. فجوة جديدة اتكشفت — G-20 (تعطيل `hakrawler`)

السكان خلص **`partial`** مش `done`. السبب من الـevents:

```
tool exited 126: ADAPTER CONTRACT: hakrawler disabled — its help probe failed
identity/required-flag checks; coverage degraded
```

`hakrawler` عنده `-h` معناها **custom headers** (محتاجة قيمة)، مش help.
فحص الـadapter بيرسل `-h` ويتوقع banner → فشل → الأداة اتعطّلت، و
`crawl_modes` اشتغل ناقص.

**الأثر:** كل سكان على الجهاز ده بيفقد وضع crawl واحد. **مش** أثّر على
الكشف هنا (الخمسة اتكشفوا)، بس ده نقص تغطية دائم ومتكرر على أي هدف.
**مش مصلّح** — تعديل عقد الـadapter محتاج قرار (تغيير flags المطلوبة ممكن
يعطّل أدوات تانية).

---

## 4. القرارات المعلّقة (مجمّعة — محتاجة ردك)

| # | القرار | السياق |
|---|---|---|
| **D1** | **G-12** (Microsoft banner collision) نكمّل فيه ولا لأ؟ | FP واحد متكرر (MVC version + webroot + shortname) على أي هدف IIS. ~P1 |
| **D2** | **G-19** (`Signup.aspx` كـlogin form) | `Signup.aspx` و`login.aspx` **متطابقين بنيويًا** — الحل الوحيد إشارة اسم (register/signup). قرار: نقبلها قاعدة عامة؟ |
| **D3** | **G-20** (`hakrawler` disabled) | نصلّح عقد الـadapter (يخاطر بتعطيل أدوات) ولا نسيبه موثّق؟ |
| **D4** | **`cache-poisoning-probe`** على `[200] acublog news` (0.613) | مش متأكد إنه FP — محتاج فحص قبل أي إصلاح |
| **D5** | **mutations** لسه بدون إذن | login/Signup SQLi + stored-XSS canary. لو عايزها: استئذان فوري مطلوب |
| **D6** | **testphp / testhtml5** | مش بيردّوا. نستبعدهم من الجولة نهائي ولا نعيد المحاولة لاحقًا؟ |

---

## 5. عدد المحاولات

| الموقع | محاولات | ملاحظة |
|---|---|---|
| `testaspnet` | **8** (5 سابقة + 3: `vw-aspnet-g17`, `vw-aspnet-g12`, `vw-aspnet-g23`) | من أصل 10 مسموحة |
| `testphp` | **0 scan** (6 فحوصات اتصال) | مش بيرد |
| `testhtml5` | **0 scan** (6 فحوصات اتصال) | مش بيرد |

---

## 6. اللي مش متأكد منه

1. **`cache-poisoning-probe`**: 0.613 على صفحة blog. مش فحصتها — مش هصنّفها
   FP ولا TP من غير دليل.
2. **الأداة "بتشاور" مش "بتأكد"**: الاقتراحات الخمسة بتوجّه لتشغيل أداة
   (sqlmap/dalfox). التأكيد الفعلي لسه من القياس اليدوي.
3. **`partial` مش `done`**: نتيجة الجولة دي اتجمعت بتغطية crawl ناقصة
   (hakrawler معطّل). الأرقام صحيحة، بس التغطية أقل من الممكن.

---

# الجزء الثاني — قرارات الـlead (D1…D6) والتنفيذ

## D4 — `cache-poisoning-probe`: **FP مؤكد بدليل** (G-21)

الاقتراح كان على `[200] acublog news` (0.613). المطابقة كانت:
`live [Tier A]`, `host [Tier A]`, `cache-control (header) [Tier B]`,
`cache [Tier A]`, `headers [Tier A]`, `2xx (status) [Tier B]` — يعني
"الموقع حي، بيرجّع 200، وباعث Cache-Control". ده مش دليل cache poisoning.

**الاختبار الفعلي (read-only، بـcache-buster فريد عشان مغيّرش أي cache مشترك):**

| الاختبار | النتيجة |
|---|---|
| canary في الـquery بس | ✅ بينعكس (طبيعي — الصفحة بتطبع الـURL) |
| canary في `X-Forwarded-Host` بس | ❌ **مش بينعكس** |
| canary في `X-Forwarded-Scheme` + `X-Original-URL` | ❌ مش بينعكس |
| هيدرز الـcache | `Cache-Control: private` |
| علامات CDN (`Age`/`X-Cache`/`Via`/`CF-Cache-Status`) | **مفيش** |

**الحكم:** مفيش unkeyed header reflection، ومفيش shared cache أصلاً
(`private`)، فالثغرة **مش موجودة**. الاقتراح **FP** → مسجّل **G-21**،
ومش TP سادسة.

## D3 / G-20 — `hakrawler` اتحلّ ✅

السبب: `-h` في hakrawler معناها "custom headers" (محتاجة قيمة) → الـprobe
خارج بكود 2 → `probe-failed` → الأداة اتعطّلت. التعطيل كان **محفوظ في
`data/adapter_disabled.sqlite3`** فمكانش بيترفع بالـrestart.

**الإصلاح (عام):** `Contract.help_exit_ok` — اختياري لكل عقد. كود الخروج
مش هو الخاصية الأمنية؛ الـidentity regex وفحص الـflags المطلوبة هما،
والاتنين لسه بيشتغلوا. hakrawler بقى بيتفحص بـ`-help`.

**التحقق على الجهاز الحقيقي:** بعد الـrestart وتشغيل سكان،
`data/adapter_disabled.sqlite3` = **فاضي**. يعني hakrawler رجع،
و**مفيش أي أداة تانية اتأثرت** (شرط الـlead).

**اختبارات:** 4 حالات جديدة — يقبل usage بعد خروج ≠ 0، ولسه بيشترط
الـidentity، ولسه بيشترط كل flag، و`ffuf`/`katana` لسه بيرفضوا الخروج ≠ 0.

## D1 / G-12 — ادعاء هيدر معيّن محتاج الهيدر نفسه

`opencode4-x-aspnetmvc-version-disclosure` ضرب على finding نوعها `tech`
والدليل الوحيد `tech:asp.net`، بينما `X-AspNetMvc-Version` **غايب من كل
الردود**.

**الإصلاح:** `Playbook.required_headers` — بوابة صلبة: كل هيدر معلن لازم
يكون موجود في الـevidence، وإلا الـscore صفر.

**الاكتشاف المهم:** تطبيق البوابة على الـdraft التاني
(`x-aspnet-version`، وهو **TP حقيقي**) **شال الـTP كمان**. السبب:
الهيدر موجود على **17 endpoint**، وكلمة المنتج (`tech:asp.net`) موجودة على
**finding تانية**. الـevidence لكل finding لوحدها، فالادعاء اللي بيحتاج
إشارتين من findings مختلفة **مش قابل للبوابة على واحدة**.

**القرار:** البوابة على الـdraft الكاذب بس، والتاني مسيَّب بدون بوابة
(موثّق في الـYAML). القياس: **9 → 8 اقتراحات**، الـFP راح والـTP فضل.

## D2 / G-19 — صفحة تسجيل مش صفحة دخول

`Signup.aspx` و`login.aspx` **متطابقين بنيويًا**: `tbUsername` +
`tbPassword` (الـlogin بس بيزيد `cbPersistCookie`). أي قاعدة على شكل
الحقول هتحتفظ بالاتنين أو ترفض الاتنين.

**الإصلاح:** إشارة المسار/الـaction (`signup|register|registration|
create-account`) — قاعدة عامة، مطبقة على الـaction وعلى مسار الصفحة،
وفورم login على نفس الهوست لسه بيتحسب.

**القياس:** `_login_forms('/Signup.aspx')` = **0** (كان 1)،
`'/login.aspx'` = **1**.

## D5 — mutations: مسموح بها الآن (لم تُستخدم بعد)

الـlead وافق. لسه ما استخدمتهاش — هتتنفّذ بعد تثبيت نتيجة السكان الحالي
عشان ما يحصلش تداخل في الـpacing على نفس الهدف.

## D6 — testphp / testhtml5

مستبعدين من السكان، والفحص الدوري مستمر (DNS + TCP 80/443 + محاولات
متكررة). آخر فحص في الجولة دي: **الموقعين مش بيردّوا**.

---

# الجزء الثالث — D5: الـmutations (بإذن الـlead)

## ثغرة سادسة مؤكدة — SQL injection في `/login.aspx` (تجاوز مصادقة)

**الـpayloads (اثنين مستقلين، غير مدمّرين، صفر DDL/DML):**
- `tbUsername = admin'-- -`
- `tbUsername = admin' OR '1'='1'-- -`

**النتيجة (بدون تتبّع redirect، عشان الـSet-Cookie الوسيط يبان):**

| المحاولة | status | Location | cookies |
|---|---|---|---|
| control: `admin` / `wrongpass` | 200 | — | `ASP.NET_SessionId` |
| control: `adminx` / `x` | 200 | — | `ASP.NET_SessionId` |
| **payload: `admin'-- -`** | **302** | **`/Default.aspx`** | `ASP.NET_SessionId`, **`frmLogin`** |
| **payload: `admin' OR '1'='1'-- -`** | **302** | **`/Default.aspx`** | `ASP.NET_SessionId`, **`frmLogin`** |

الضوابط الاتنين بيرجّعوا 200 بدون Location؛ الـpayloads الاتنين بيرجّعوا **302
مع كوكي مصادقة**. ده **تجاوز مصادقة عبر SQL injection**، مؤكد بـ4 محاولات
(2 payload × ضابطين).

**ملاحظة على الأمان:** الـpayloads بتقفل شرط الباسورد بـcomment — مفيش
`DROP`/`INSERT`/`UPDATE`، ومفيش أي تعديل على قاعدة البيانات.

## Signup SQLi — **مش مؤكد** (مش هتتحسب)

`tbUsername = udjat'` مقابل ضابط عشوائي: الاتنين **200 بدون Location**،
والفرق 5 بايت (الاسم بينعكس في الصفحة). مفيش 302 ومفيش أي marker لخطأ SQL.
الاستنتاج الأمين: **مش مؤكد** — مش هعدّها ثغرة.

## Stored XSS canary — **ما اتعملش، عن قصد**

الـsink (`Comments.aspx` / `tbComment`) **مؤكد بالفعل** في الجولة السابقة
بـpayload موجود أصلاً ونُفّذ في متصفح. إضافة canary جديد مش هتضيف دليل،
وهتكتب محتوى في لاب عام. القرار: **مش مستحق** — والسبب مسجّل بدل ما يتنفّذ
بصمت.

---

# الجزء الرابع — الفجوات الجديدة من الجولة دي

## G-21 — `cache-poisoning-probe` بيطابق على "الموقع حي"
بيتطابق بـ`live` + `host` + `cache-control` + `2xx` — أي حاجة تقريبًا.
الشرط الحقيقي (unkeyed reflection في رد قابل للتخزين المشترك) مش متحقّق.
**FP مؤكد** على testaspnet (§D4).

## G-22 — `arjun` مش متثبّت على Kali → السكان `partial`
بعد إصلاح G-20، سبب `partial` بقى: `BUDGET BLOCKED: adapter has no
enforceable shared per-request transport; coverage incomplete (note: arjun
is not on PATH either)`. يعني `param_discovery` بيشتغل بالـminer المدمج
بدل arjun. **مش عيب كود** — بيئة ناقصة. محتاج `pip install arjun` على Kali.

## G-23 — الأداة بتشوف login form كسطح throttle، مش كسطح injection
الأداة اقترحت `login-throttle-probe` على `/login.aspx` — صح — لكن
**مقترحتش `sqlmap-injection-probe`** على نفس الحقل، مع إن الثغرة مؤكدة
(id/username بيوصل لاستعلام).

**السبب:** الـbridge بيستثني حقول الاعتماد من candidates الـinjection،
والـquote-signal path بيشتغل على query params بس (الـcrawler مش بيعمل POST).

**التوصية (محتاجة قرار):** إضافة الاقتراح **بدون probe تلقائي** — الـtool
يقترح sqlmap على حقل الاعتماد، والمشغّل يوافق. التكلفة: **كل فورم login
في أي هدف هياخد اقتراح sqlmap** — ضوضاء محتملة على كل هدف. عشان كده
مسجّلة كقرار مش كإصلاح.

---

# الجزء الخامس — G-23 (بموافقة الـlead) + A1

## G-23 — اقتراح injection على حقل اعتماد (مش "confirmed")

**القرار المطبَّق:** الاقتراح بيستخدم `sqlmap-injection-probe` نفسه، وهو
أصلاً `auto_try: false` + `requires_second_confirmation: true` — يعني
**نفس مستوى الثقة** اللي باقي الـplaybooks بتشتغل بيه: الأداة تقترح،
والمشغّل يأكد. مفيش "confirmed" مباشر.

**التنفيذ:** الـlogin bridge بقى بيضيف match تاني على **نفس الـfinding**
(حقل الاعتماد)، بنص صريح:
`login credential field (tbUsername) reaches a query on /login.aspx;
suggestion only — run sqlmap manually and confirm`.

**الـdedupe:** بمعرّف الفورم مش بالهوست — عشان لو sqlmap اتأكد على param
تاني على نفس الهوست، ما يخفيش اقتراح الـlogin.

**قياس الضوضاء على الهدف المرجعي (شرط الـlead):**

| المشروع | login-throttle | sqlmap (كلهم) | sqlmap من الـlogin bridge |
|---|---|---|---|
| `real-ginandjuice-kali` | 0 | 3 | **0** |
| `real-ginandjuice-kali2` | 0 | 3 | **0** |
| `real-ginandjuice-kali3` | 0 | 6 | **0** |
| `vw-aspnet-g12` | 1 | 3 | **1** |

**صفر ضوضاء على الهدف المرجعي** — لأن login بتاع ginandjuice API (Angular)
مش فورم HTML، فالـbridge مش بيلاقي حاجة. وواحد بالظبط على testaspnet، على
الفورم اللي هو ثغرة مؤكدة.

**الاختبارات (4 جديدة، 84 في الموديول):**
- إيجابي: login form → **اقتراح واحد** sqlmap، والنص فيه "suggestion only".
- سلبي: registration form → **صفر**.
- سلبي: search form عادي → **صفر من الـlogin bridge**.
  > **اكتشاف أثناء الاختبار:** فورم بحث عادي (`q`) بياخد اقتراح sqlmap
  > أصلاً من مسار `type-based` قديم (`quote probe unreachable`) — مش من
  > تعديلي. الاختبار اتظبط يتحقق من **غياب علامة الـlogin bridge** بدل
  > غياب الاقتراح كله، وده اللي بيفصل السببين.
- تكرار: تلات مسارات بنفس الفورم → **اقتراح واحد**.

## A1 — Authenticated testing: تصميم جاهز، **مش منفّذ**

سجّلته بند منفصل في `ROADMAP.md` (مش جزء من G-23) مع تصميم كامل في
`DESIGN-authenticated-testing.md`. ملخص:

- **مدخلات المشغّل فقط:** `username`/`password` من ملف أو env —
  **مش argv** (بيظهر في `ps` وhistory)، ومش في الـDB ولا اللوج ولا التقرير.
- **POST واحد** على login endpoint، بيستخرج hidden fields (زي
  `__VIEWSTATE` اللي testaspnet محتاجه)، وبيصنّف النتيجة
  (نجاح/فشل/غامض — والغامض بيتوقف مش بيخمّن).
- **الجلسة** بتتحفظ بـ`sessions.save_session` الموجود، فباقي الـpipeline
  بيشتغل زي ما هو.
- **second-order injection** كـ**اقتراح** (`second-order-injection-candidate`):
  بيتطلق لما يتشاف login form + مكان تخزين + مكان عرض. الحقن نفسه POST
  محتاج **استئذان فوري**، بـcanary فريد يتسجل في التقرير عشان ينضّف.
- **نموذج الموافقات:** الـlogin POST مسموح مسبقًا (البيانات من المشغّل)؛
  أي POST بعده → استئذان فوري.

## التحقق النهائي لـG-23 (محاولة 8، `vw-aspnet-g23`)

السكان الحقيقي أنتج على `/login.aspx ? tbUsername` **الاتنين**:

```
login-throttle-probe   | form/param bridge: login form (tbUsername+password, POST) on /login.aspx
sqlmap-injection-probe | form/param bridge: login credential field (tbUsername) reaches a query ...
```

**20 match** إجمالًا. يعني الاقتراح الجديد بيظهر في الـpipeline الحقيقي،
مش في الـreplay بس.

**المحاولات: 8/10.** وقفت هنا لأن مفيش فرضية جديدة متبقية: كل الثغرات
القابلة للتأكيد بأدوات متاحة اتأكدت (6)، والفجوات المتبقية إما محتاجة
قرار (G-12 الجزئي، G-16، G-21) أو بيئة (G-22: arjun)، أو feature جديد
(A1، بانتظار موافقة). أي mutation إضافية هتكون استكشاف عشوائي بدون سبب
واضح — والـlead طلب عكس ده.
