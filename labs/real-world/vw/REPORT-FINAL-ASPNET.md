# testaspnet.vulnweb.com — الجولة الكاملة (5 محاولات)

**التاريخ:** 2026-10-30 · **الهدف:** `http://testaspnet.vulnweb.com` (Acunetix ASP.NET test site)
**الوضع:** read-only — كل الطلبات اليدوية `GET` فقط · **صفر mutation · صفر OAST**
**Pacing:** `rate=1/s`، `burst=1`، `inflight=1` على Windows
(`UDJAT_BUDGET_DB=labs/real-world/vw/budget-aspnet.sqlite3`) وعلى Kali
(`POST /system/budgets`). **صفر 429/403 خلال الجولة.**

> `testphp.vulnweb.com` و`testhtml5.vulnweb.com` فضلوا **غير متاحين** في كل
> الفحوصات الخمسة (TCP timeout على 80/443، من Windows ومن Kali). مفيش scan
> اتبدأ عليهم، ومفيش أرقام منهم في التقرير. أرشيف `testphp` (23 أكتوبر) مرجع
> تاريخي فقط، مش قياس حي.

---

## 0. Reachability — 5 فحوصات موزّعة

| # | التوقيت النسبي | testphp | testhtml5 | testaspnet |
|---|---|---|---|---|
| 1 | قبل المحاولة 1 | timeout | timeout | **200** · IIS 8.5 |
| 2 | قبل المحاولة 2 (recheck) | timeout | timeout | 200 |
| 3 | قبل المحاولة 3 | timeout 12s | timeout 12s | 200 · 0.66s |
| 4 | قبل المحاولة 4 (recheck) | timeout | timeout | 200 |
| 5 | قبل المحاولة 5 | timeout 12s | timeout 12s | 200 |

الهدفان الفاشلان على نفس الـIP (`44.228.249.3`)؛ الفشل عند TCP مش redirect
أو 4xx. لا يوجد أي دليل إن المشكلة من الأداة أو من الـscope.

---

## 1. المحاولة 1 — tech fingerprint فقط

**المشروع:** `vw-aspnet-r1` · **Scan:** 1 · **الفترة:** 22:45:29–22:45:46 UTC (17s)

```bash
UDJAT_BUDGET_DB=labs/real-world/vw/budget-aspnet.sqlite3 \
python -m app.cli --target http://testaspnet.vulnweb.com/ \
  --project vw-aspnet-r1 --collectors tech_fingerprint --perf-profile low
```

| المقياس | القيمة |
|---|---|
| status | `partial` |
| tech findings | **2**: `Microsoft-IIS/8.5` · `ASP.NET` |
| endpoints | 0 (الـcollector مش مسؤول عن discovery) |
| suggestions | **4** |
| سبب partial | `httpx -td` اترفض بـ`BUDGET BLOCKED: adapter has no enforceable shared per-request transport` — الـbanner-grab المباشر اشتغل |

**الاقتراحات الأربعة:**

| Playbook | الدليل | الحكم اليدوي |
|---|---|---|
| `iis-shortname-enum` | `microsoft`, `iis`, `banner` (Tier A) | ❌ مش مدعوم — بانر لوحده |
| `broad-web-config-served` | `iis` (Tier A) | ❌ `/web.config` = 404 |
| `opencode4-x-aspnet-version-disclosure` | `net`, `banner` | ✅ الـheader موجود فعلًا (`2.0.50727`) لكن الـcollector ما سجّلوش |
| `opencode4-x-aspnetmvc-version-disclosure` | `net`, `banner` | ❌ `X-AspNetMvc-Version` غائب |

**الخلاصة:** الأداة وصلت الهدف وعرفت الـstack، لكن أول 4 اقتراحات كلها
banner-driven؛ واحد بس (ASP.NET version) صحيح موضوعيًا، وواحد (MVC) غلط
تمامًا.

---

## 2. المحاولة 2 — الخمسة collectors (بما فيهم param_discovery)

**المشروع:** `vw-aspnet-r1` · **Scan:** 2 · **الفترة:** 22:50:39–23:10:24 UTC
(~20 دقيقة)

```bash
python -m app.cli --target http://testaspnet.vulnweb.com/ \
  --project vw-aspnet-r1 \
  --collectors crawler,crawl_modes,tech_fingerprint,js_analysis,param_discovery \
  --perf-profile low
```

| المقياس | القيمة |
|---|---|
| status | `partial` |
| endpoints | **44** صف · **43** endpoint finding |
| findings | **130** (43 endpoint + 81 discovered_param + 2 tech + 1 cookie + 1 external) |
| suggestions | **15** |
| المدة | ~20 دقيقة؛ `param_discovery` وحدها ~17 دقيقة |

### اللي كشفته المحاولة

1. `param_discovery` ولّد **81 بارامتر وهمي على `/` فقط** (`1`, `11`, `2`,
   `3DSecureStatus`, `A`, `ABBR`, `ACCESSLEVEL` …). دي dictionary probes على
   الصفحة الرئيسية، مش بارامترات موجودة في التطبيق. مفيش أي probe على
   `ReadNews.aspx?id` أو `Comments.aspx?id` (اللي عليهم الثغرات الفعلية).
2. `js_analysis`/`crawler` سجّلوا **endpoints مكررة مشوّهة**:
   `/ReadNews.aspx?id=0&amp;NewsAd=...` و`...&amp;amp%3bNewsAd=...` —
   HTML entity double-decode، وده أنتج اقتراحات dalfox مكررة على
   `amp;NewsAd` و`amp;amp;NewsAd`.
3. **صفر اقتراح SQLi على `id`** رغم إن `id` في `_SQLI_INPUTS`. السبب في
   الكود: `_input_candidates.add()` بيرفض الأسماء الـgeneric (`id` داخل
   `GENERIC_FORM_NAMES`) على أي endpoint فيه أكتر من input، والاستثناء
   `lone_lookup` بيشتغل بس لما يكون فيه input واحد. صفحة `ReadNews.aspx`
   فيها `id` + `NewsAd` → `id` اترمى قبل ما `_input_playbook` تشوفه.
4. `iis-shortname-enum` اتنفّذ فعلًا (status=executed) وطلع
   `inconclusive`: baseline 404، `/a*~1*/.aspx` 404، `/zzz*~1*/.aspx`
   400. لا دليل shortname.
5. `endpoint_capture` ساب 18 endpoint بدون capture بعد 600s، فبعض
   الـsuggestions فضلت pending.

**الاقتراحات الـ15:** نفس الأربعة الأولى + `robots-sensitive-path-disclosure-scan`
+ `dalfox` على `tbComment`/`NewsAd`/`amp;NewsAd`/`amp;amp;NewsAd` +
`login-throttle` على `/login.aspx` و`/Signup.aspx`.

---

## 3. المحاولة 3 — scan نضيف بدون param_discovery

**المشروع:** `vw-aspnet-r3` · **Scan:** 1 · **الفترة:** 23:18:40–23:22:10 UTC
(~3.5 دقيقة)

```bash
python -m app.cli --target http://testaspnet.vulnweb.com/ \
  --project vw-aspnet-r3 \
  --collectors subdomain_enum,crawler,crawl_modes,tech_fingerprint,js_analysis \
  --perf-profile low
```

| المقياس | القيمة |
|---|---|
| status | `partial` |
| endpoints | **31** |
| findings | **42** (31 endpoint + 6 discovered_param + 2 tech + 1 cookie + 1 external + 1 subdomain) |
| suggestions | **10** |
| warnings | `katana`/`hakrawler` مش موجودين على Windows · `httpx` block · `endpoint_capture` 600s |

**النتيجة:** نفس الـ10 اقتراحات الجوهرية (بدون ضجيج الـ81 param)، لكن:

- `ReadNews.aspx?id` لسه **مش مقترح** كـSQLi.
- `NewsAd` عليه dalfox (صح — اتأكد بعد كده).
- `tbComment` عليه dalfox (صح كـsink — اتأكد بعد كده).
- `amp;NewsAd` و`amp;amp;NewsAd` مكررين.
- `/Signup.aspx` اتقرأ كـlogin form (غلط — ده registration form).
- `/web.config`, `MVC version`, `robots`, `IIS shortname` كلهم banner-driven.

**الخلاصة:** الـscan النضيف أثبت إن الضجيج مش ضروري للوصول لنفس
الاقتراحات، لكنه كشف إن **الـfalse negative الحقيقي هو `id`**، مش نقص
الأدوات.

---

## 4. المحاولة 4 — Kali (البيئة المرجعية)

**المشروع:** `vw-aspnet-kali-r1` · **Scan:** 1 · **الفترة:** 23:25:17–23:34:24
UTC (~9 دقائق) · **Kali:** `192.168.1.15:8000`

```bash
UDJAT_REMOTE=http://192.168.1.15:8000 python labs/kali/remote_scan.py scan \
  --target http://testaspnet.vulnweb.com/ --project vw-aspnet-kali-r1 \
  --collectors subdomain_enum live_hosts crawler crawl_modes tech_fingerprint js_analysis \
  --profile low --wait
```

| المقياس | Windows r3 | Kali r1 |
|---|---|---|
| endpoints | 31 | **43** |
| findings | 42 | **55** |
| suggestions | 10 | **15** |
| status | partial | partial |
| crawler | Python fallback | **katana** + Python |
| tech | banner-grab | banner-grab (httpx still blocked) |
| js_analysis | done (11 findings) | done (11 findings) |

**الفرق الحقيقي:** katana وسّع الـcrawl من 31 لـ43 endpoint. لكن
`live_hosts` و`tech_fingerprint` فضلوا `partial` بسبب
`httpx exit 126: BUDGET BLOCKED` (الـ`live_verified('httpx')` لسه فاضي — قرار
G-6 مقصود)، و`endpoint_capture` ضاع 600s تاني. يعني حتى على Kali الـtech
tier مش كامل.

**الاقتراحات الـ15 على Kali:** نفس الـ10 + `cache-poisoning-probe` +
`transport-hygiene-check` + `broad-server-banner-eol` +
`opencode4-server-banner-disclosure`. الأربعة الجدد كلهم banner/header-driven
ومحتاجين تحقق.

---

## 5. المحاولة 5 — التحقق اليدوي read-only (variance + browser)

### 5.1 SQLi — `ReadNews.aspx?id` و`Comments.aspx?id`

3 دورات كاملة، 1 req/s، نفس القيم. النتائج **ثابتة بالحرف** في كل دورة:

| القيمة | ReadNews len | Comments len | المعنى |
|---|---|---|---|
| `0` | 22,818 | 16,833 | baseline |
| `0 AND 1=1` | 22,848 | 16,843 | نفس المحتوى |
| `0 AND 1=2` | **13,444** | **13,310** | المحتوى اختفى |
| `0 AND 2=2` | 22,848 | 16,843 | نفس المحتوى |
| `0 AND 2=3` | **13,444** | **13,310** | المحتوى اختفى |

**ليه ده SQLi مش مجرد parsing:** لو التطبيق كان بيحوّل `id` لرقم ويتجاهل
الباقي، `0 AND 2=2` و`0 AND 2=3` الاتنين كانوا هيرجعوا baseline. لكن
`2=3` (شرط false) بيرجّع صفحة بدون الخبر/التعليقات، و`2=2` (شرط true)
بيرجّع المحتوى. الفرق ثابت 3/3 على endpointين مستقلين. ده **boolean-based
SQL injection** بدليل تنفيذ فعلي (server-side differential)، مش تطابق نص.

كمان:
- `id=abc` → 200 بجسم **0 بايت**
- `id=0'` → 200 بجسم **0 بايت**
- `id=0''` → 200 بجسم **0 بايت**
- `id=0 OR 1=1` → 200 بجسم 22,907/16,8xx (نفس المحتوى)

الـ0-byte response مؤشر إضافي على إن القيمة دخلت في SQL ورمت استثناء
مكتوم، لكن الدليل الأساسي هو الـboolean differential.

**الأداة:** ❌ **صفر اقتراح SQLi** على `id` في المحاولتين 2 و3 و4. السبب
موثّق في G-13.

### 5.2 Reflected XSS — `ReadNews.aspx?NewsAd=javascript:...`

الـ`NewsAd` بينعكس **خام** جوّه:

```html
<iframe id="adsFrame" src="javascript:alert(1)" ...>
```

اختبار Playwright (Chromium headless، read-only):

| الطلب | النتيجة |
|---|---|
| `NewsAd=ads/def.html` (control) | iframe يحمّل `/ads/def.html` · **صفر dialog** |
| `NewsAd=javascript:alert(1)` | **dialog `alert` بقيمة 1** |
| `NewsAd=javascript:alert(2)` | **dialog `alert` بقيمة 2** |
| `NewsAd=javascript:document.body.setAttribute('data-udjat-xss','1')` | الـiframe نفّذ السكربت: `data-udjat-xss="1"` على `document.body` |

**الحكم:** reflected XSS مؤكد (CWE-79) — مش HTML injection. الوسم
`<script>` مرفوض بـASP.NET Request Validation (500)، لكن `javascript:` في
`iframe src` مسار تنفيذ كامل، واتأكد بدليل متصفح فعلي.

**الأداة:** ✅ اقترحت `dalfox-xss-probe` على `NewsAd` (true positive)، لكن
الاقتراح **ما اتنفّذش**؛ مفيش finding مؤكد من الأداة نفسها.

### 5.3 Stored XSS — `Comments.aspx` (`tbComment`)

الصفحة كانت فيها تعليقات مخزّنة مسبقًا (مش من الجولة دي) فيها:

```html
<script>document.body.dataset.hx0f744055="1"</script>
<script>document.body.dataset.hxf9e38607="1"</script>
<script>document.body.dataset.hx6180e6a6="1"</script>
```

Playwright على `Comments.aspx?id=0` (read-only، صفر POST مننا) نفّذ
التلاتة وطلع:

```json
{"body_dataset":{"hx0f744055":"1","hxf9e38607":"1","hx6180e6a6":"1"},
 "comment_scripts":["document.body.dataset.hx0f744055=\"1\"", "..."]}
```

**الحكم:** الـsink بتاع `tbComment` **مؤكد** — المحتوى بيتخزن ويتعرض خام
ويتنفّذ. **التحفظ:** الحمولات الموجودة كانت مسبقًا، مش canary بتاعنا؛
إثبات "نحن نقدر نحقن" محتاج POST، وده mutation مش مصرّح به. الأداة اقترحت
dalfox على `tbComment` (true positive كـlead).

### 5.4 Clickjacking — `login.aspx`

Headers: `X-Frame-Options` **غائب** · `Content-Security-Policy` **غائب**.
اختبار Playwright: صفحة من `http://example.com/` فيها iframe لـ
`http://testaspnet.vulnweb.com/login.aspx` — الـiframe اتحمّل كامل
(`title=login`)، صفر رفض في الـconsole، صفر requestfailed.

**الحكم:** clickjacking مؤكد (CWE-1021). الأداة ما اقترحتش
`clickjacking-frame-protection-missing` لأنها مش بتسجّل غياب الـheaders
كـfinding؛ الـ`transport-hygiene-check` مش بديل.

### 5.5 Artifact checks — مرفوضة بدليل

| الفحص | النتيجة | الحكم |
|---|---|---|
| `GET /web.config` | **404** · 500-byte HTML error | ❌ مش مكشوف؛ اقتراح `broad-web-config-served` FP |
| `GET /robots.txt` | **200** · 13 bytes: `User-agent: *` فقط | ❌ مفيش Disallow؛ اقتراح robots FP |
| `X-AspNetMvc-Version` | **غائب** من `/`, `/login.aspx`, `/ReadNews.aspx` | ❌ اقتراح MVC FP |
| `X-AspNet-Version` | **`2.0.50727`** على كل الصفحات | ✅ header disclosure حقيقي |
| `Server` | **`Microsoft-IIS/8.5`** | ✅ banner disclosure حقيقي |
| `X-Powered-By` | **`ASP.NET`** | ✅ banner disclosure حقيقي |
| IIS 8.3 shortname | 8 tilde paths (`readne~1.aspx` … `default~1.aspx`) كلها **404** زي missing baseline | ❌ مش مؤكد؛ اقتراح shortname FP |
| Cache poisoning | `Cache-Control: private`، مفيش shared cache ولا `Age`/`X-Cache` | ⚠️ غير مدعوم؛ الاقتراح مبني على header مش دليل |
| `POST /login.aspx` SQLi | **لم يُختبر** — محتاج mutation | ⏳ مفتوح بانتظار إذن |
| `POST /Signup.aspx` SQLi | **لم يُختبر** — محتاج mutation | ⏳ مفتوح بانتظار إذن |
| `POST /Comments.aspx` canary XSS | **لم يُختبر** — محتاج mutation | ⏳ مفتوح بانتظار إذن |

---

## 6. جدول الثغرات/الملاحظات مقابل حكم الأداة

| # | الثغرة/الملاحظة | الدليل | حكم الأداة |
|---|---|---|---|
| 1 | **SQLi** `ReadNews.aspx?id` | boolean differential 3/3 | ❌ **false negative** (G-13) |
| 2 | **SQLi** `Comments.aspx?id` | boolean differential 3/3 | ❌ **false negative** (G-13) |
| 3 | **Reflected XSS** `ReadNews.aspx?NewsAd=` | `javascript:` → alert + DOM mutation | ✅ dalfox suggestion (not executed) |
| 4 | **Stored XSS sink** `Comments.aspx` (`tbComment`) | pre-existing payload executed in browser | ✅ dalfox suggestion (not executed) |
| 5 | **Clickjacking** `login.aspx` | cross-origin iframe loaded, XFO/CSP absent | ✅ **اتكشفت بعد G-17** (`c020a75`) — `login.aspx` و`Signup.aspx` عند 0.580 |
| 6 | IIS version disclosure | `Server: Microsoft-IIS/8.5` | ✅ suggestion (true) |
| 7 | ASP.NET version disclosure | `X-AspNet-Version: 2.0.50727` | ✅ suggestion (true, but matched on `ASP.NET`, not the header) |
| 8 | ASP.NET MVC version disclosure | header absent | ❌ **FP** (G-12) |
| 9 | `web.config` exposure | 404 | ❌ **FP** (G-12) |
| 10 | `robots.txt` sensitive paths | only `User-agent: *` | ❌ **FP** (G-16) |
| 11 | IIS shortname enum | 8 paths 404, tool `inconclusive` | ❌ غير مؤكد / FP (G-12) |
| 12 | Cache poisoning | `Cache-Control: private`, no cache | ⚠️ غير مدعوم |
| 13 | Login brute-force | `/login.aspx` form | ⏳ لم يُختبر (POST) |
| 14 | Signup brute-force | `/Signup.aspx` = registration | ❌ **FP** (G-19) |
| 15 | POST SQLi login/signup | — | ⏳ مفتوح بانتظار إذن mutation |

**الرقم النهائي بصدق:** **5 ثغرات مؤكدة بدليل تنفيذ فعلي** (SQLi ×2،
reflected XSS، stored XSS sink، clickjacking) + **3 disclosures مؤكدة**
(IIS/ASP.NET/Server) — لكن **الأداة نفسها** أنتجت **صفر finding أمني مؤكد**
على هذا الهدف؛ كل الـfindings عندها INFO، وكل الثغرات اتأكدت بقياسي
اليدوي read-only. ده **مش** نجاح كامل للأداة، وده بالظبط اللي التقرير
لازم يقوله.

---

## 7. الفجوات اللي الجولة كشفتها (موثّقة في ROADMAP)

| # | الفجوة | النوع | الأولوية |
|---|---|---|---|
| **G-12** | Microsoft banner/product collision (IIS → shortname/web.config/MVC) | FP | P1 |
| **G-13** | `id` على endpoint فيه أكتر من input بيتم رميه قبل SQLi mapping | **false negative** | P0 |
| **G-14** | HTML entity double-decode (`&amp;`) → endpoints/اقتراحات مكررة | noise/FP | P1 |
| **G-15** | `param_discovery` dictionary noise + deadline مش متطبق | noise/بطء | P1 |
| **G-16** | `robots` playbook بيتطابق بمجرد وجود الملف، مش بمحتواه | FP | P1 |
| **G-17** | غياب XFO/CSP مش متسجل كfinding → clickjacking playbook ما بيشتغلش | false negative | ✅ **مغلق** (`c020a75`) — `absent_headers` + `hdr-absent:` |
| **G-18** | `tech_fingerprint` بيسجّل `Server`/`X-Powered-By` بس، مش `X-AspNet-Version` | evidence gap | P2 |
| **G-19** | `Signup.aspx` (registration) اتصنّف كـlogin form | FP | P1 |

**ملاحظة:** G-13 هو أهم فجوة في الجولة. لو اتصلحت لوحدها، الأداة كانت
هتقترح sqlmap على الـendpointين اللي فيهم SQLi مؤكد — بدون أي overfit
لأن `id` هو record selector في أي تطبيق.

---

## 8. الدروس العامة

1. **الـbanner مش دليل منتج.** G-9 عالج Apache؛ Microsoft عندها نفس
   المشكلة (IIS ≠ ASP.NET ≠ MVC). أي playbook منتج-محدد لازم يتطلب
   artifact دليل (header/body/differential)، مش keyword من البانر.
2. **`id` مش "generic" في سياق الـquery.** صفحة فيها `id` + `NewsAd` هي
   بالضبط الحالة اللي الـgeneric gate بيرمي فيها `id`، وده false negative
   حقيقي على SQLi. الاستثناء `lone_lookup` ضيّق جدًا.
3. **الـcrawler لازم يعمل `html.unescape` مرة واحدة قبل parse.** `&amp;`
   أنتج endpoints وsuggestions مكررة على targetين (Windows وKali).
4. **`param_discovery` مش بديل عن الـknown endpoints.** 81 param على `/`
   مش بس ضجيج — ده استهلك 17 دقيقة ومنع الجولة من إنها تكون أسرع، وفي
   نفس الوقت ما اختبرش `id` الموجود أصلًا.
5. **البيئة بتغيّر الأرقام، مش الحكم.** Windows 31 endpoint، Kali 43
   (katana)؛ لكن الاتنين partial، والاتنين ما لقوش SQLi. أي رقم لازم
   يتقال جنبه البيئة والـcollectors.
6. **الاقتراح مش finding.** dalfox على `NewsAd` و`tbComment` كان صح،
   لكنه ما اتنفّذش. الأداة suggestion-first؛ التقرير لازم يفرق بين
   "اقترحت" و"أثبتت".
7. **الـtimeouts بتخفي الـsuggestions.** `endpoint_capture` 600s ساب
   endpoints بدون capture في كل scan؛ أي قياس suggestions ناقص لازم
   يتقال صراحةً.

---

## 9. الحالة والملفات

- **صفر mutation** على testaspnet (كل الطلبات اليدوية GET).
- **صفر OAST**.
- **صفر تعديل كود** في `app/` أو `playbooks/` في هذه الجولة.
- **صفر push**.
- الاقتراحات كلها `suggested` ما عدا `iis-shortname-enum` اللي اتنفّذ
  وطلع `inconclusive`.

**الأدلة الخام:**

| الملف | المحتوى |
|---|---|
| `labs/real-world/vw/aspnet-sqli-variance.json` | 3 دورات × 2 endpoints × 5 قيم |
| `labs/real-world/vw/aspnet-xss-browser.json` | أول اختبار `javascript:` + control |
| `labs/real-world/vw/aspnet-xss-browser2.json` | alert + DOM mutation + control |
| `labs/real-world/vw/aspnet-stored-xss-browser.json` | تنفيذ الـpayload المخزّن |
| `labs/real-world/vw/aspnet-clickjacking-browser.json` | iframe من أصل مختلف |
| `labs/real-world/vw/aspnet-probe-r1.json` / `r1b` / `reflection` | SQLi/reflection الأولي |
| `labs/real-world/vw/results-kali-aspnet-r1.json` | نتيجة Kali الكاملة |
| `labs/real-world/vw/attempt3-scan.log` | لوج المحاولة 3 |
| `labs/real-world/vw/REACHABILITY-2026-10-30.md` | فحوصات الـ3 أهداف |

**الخلاصة في سطر:** الأداة وصلت الهدف ووسّعت الـcrawl على Kali (43 endpoint)،
لكنها **ما أثبتتش ولا ثغرة** على ASP.NET؛ الـ5 المؤكدة كلها من القياس
اليدوي read-only. الفجوة الأهم `G-13` (SQLi `id` false negative)، وتليها
`G-12` (Microsoft banner FPs).
