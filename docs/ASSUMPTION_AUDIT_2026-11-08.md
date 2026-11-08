# Architectural Assumption Audit — Udjat

**التاريخ:** 2026-11-08 · **النوع:** تشخيص فقط — **صفر تعديلات كود في هذه الجولة**
**النطاق المقروء:** `app/` (79 module) · `templates/` (42) · `playbooks/` (37) · `tests/` (375 ملف)
**الطريقة:** قراءة مباشرة للكود + سجل القياسات الحيّة من جولات 2026-11-01 → 11-07

> **قاعدة القراءة:** كل بند مكتوب بصيغة: الموقع الدقيق → الافتراض → سبب وجوده →
> ما ينكسر لو الهدف خالفه → نوع القائمة → الشدة → الثقة.
> «الثقة: مقروء» = رأيت السطر بنفسي. «الثقة: مرشّح» = استنتاج من سلوك أو من
> تعريف دالة، ويحتاج تأكيدًا بقراءة السطر (مذكور في سجل التغطية آخر الملف).

---

## 0. سجل التغطية (اقرأه أولًا)

| الوحدة | الحالة | ملاحظة |
|---|---|---|
| `scope.py`, `normalize.py`, `services.py` | ✅ مقروء | جوهر هوية الهدف |
| `sessions.py`, `browser/session.py`, `authlogin.py` | ✅ مقروء | هوية الجلسة |
| `budget.py` (أوله + `transaction`) | ✅ مقروء | التزامن |
| `crawl_modes.py` (التعريف + التصنيف) | ✅ مقروء | تصنيف anon/auth |
| `active_web.py` (الثوابت + السجل + فحوصات) | ✅ مقروء | 15 فحص |
| `collectors/_shell.py` | ✅ مقروء | بوابة النقل |
| `playbook_engine.py` (بوابة الـdraft + المطابقة) | ✅ مقروء | أُضيفت اليوم |
| `scan.py` (الترتيب، الحالة، الجسور) | ✅ مقروء | — |
| `checks.py` (4,479 سطر) | ⚠️ جزئي | قرأت SQLi والثوابت؛ **بقية الفحوصات لم تُقرأ سطرًا بسطر** |
| `db.py` (2,696 سطر) | ⚠️ جزئي | قرأت `add_endpoint`/WAL؛ حدود الاستعلامات تحتاج مسحًا |
| `crawler.py`, `js_analysis.py`, `form_probe.py`, `post_probe.py` | ⚠️ جزئي | عبر التقارير والأحداث لا بالكود كاملًا |
| `browser/guard.py`, `manager.py`, `runner.py` | ❌ لم تُقرأ | تحتاج مسحًا مستقلًا |
| `fuzzer/words.py`, `watchlist/`, `ingestion/` | ❌ لم تُقرأ | خارج مسار السكان الأساسي |

**قيد الجلسة (اترفع):** المسح النصّي الكامل نُفِّذ لاحقًا على كالي عبر SSH
(2026-11-08) — النتائج في §10. الجزء المتبقي هو القراءة الدلالية لـ`checks.py`
و`browser/`، وليس الجرد.

---

## 1. القيم الثابتة والافتراضات الافتراضية (Hardcoded Defaults)

| # | الموقع | القيمة | سبب ظاهري | لو الهدف خالفها |
|---|---|---|---|---|
| 1.1 | `budget.py:21` | `rate 2.0, burst 2, inflight 2` | حماية الهدف من Flood | هدف عالي التحمل يُمسح ببطء شديد؛ وهدف حسّاس قد يرفض 429 من أول ثانية |
| 1.2 | `active_web.py:35-37` | `MAX_REQUESTS=180`, `MAX_BODY=200_000`, `TIMEOUT=10` | سقف فحص محدود | فحص يقطع الـbody عند 200KB → دليل في آخر الصفحة يُفقد؛ وهدف أبطأ من 10s يُصنّف غير متاح |
| 1.3 | `authlogin.py:40-41` | `MAX_BODY=512KB`, `DEFAULT_TIMEOUT=20` | صفحة دخول معقولة | صفحة دخول SPA كبيرة أو خلف CDN بطيء → `LoginError` يبدو كأن الموقع لا يملك فورم |
| 1.4 | `sessions.py:19-22` | `MAX_COOKIES=50`, `MAX_COOKIE_HEADER=4096`, `MAX_COOKIE_VALUE=2000`, `MAX_BEARER=4096` | منع إساءة الاستخدام | تطبيق يحفظ حالة في كوكيز كثيرة (>50) → الجلسة تُرفض ولا يمكن اختبار authz أصلًا |
| 1.5 | `collectors/_shell.py` (`_clamp_timeout`) | افتراضي 180s، سقف 3600s | لا shell-out أبدي | أداة تحتاج >ساعة (مسح منافذ واسع) تُقتل عند 3600 بلا إشعار واضح |
| 1.6 | `fuzzer/runner.py:409` | `timeout=3600` لـffuf | fuzz طويل شرعي | هدف بطيء + wordlist كبيرة → job يُقتل بعد ساعة ويُسجّل failed |
| 1.7 | `scan.py:184` | `PERF_PROFILES = {low:2, balanced:4, max:8}` | توازي collectors | على جهاز 2 vCPU، `max` يخلق تنافسًا على I/O ويُبطئ كل شيء |
| 1.8 | `scan.py` (`DEFAULT_ORDER`) | 28 collector | خطة معقولة | هدف صغير (صفحة واحدة) يستهلك نفس ميزانية 28 collector |
| 1.9 | `budget.py:59` | بورت افتراضي `443/80` عند غياب `parts.port` | RFC | بروكسي عكسي على 8443 يظهر كـ`https://host:443` في هوية الميزانية → bucket خطأ |
| 1.10 | `scope.py:46` | 4 دورات فك ترميز | كفاية ضد الترميز المزدوج | `%2525252e%2525252e` (5 دورات) يمر كمسار مختلف → تجاوز سياسة المسار |
| 1.11 | `checks.py` (SQLi) | `SQLI_WORDLIST_LIMIT=14`, `SQLI_TIME_DELAY=3.5`, `SQLI_IN_HOUSE_BUDGET=26` | ميزانية فحص | هدف زمن ردّه متقلب >3.5s → إيجابية كاذبة زمنية؛ وهدف بطيء يجعل كل حمولة تبدو مؤخِّرة |
| 1.12 | `active_web.py:38-39` | `ORIGIN="https://udjat.example"`, `CANARY_HOST="example.org"` | أصل خارجي محايد | هدف يفلتر النطاقات الوهمية (`.example`, `.org`) → CORS/redirect يبدوان نظيفين |
| 1.13 | `authlogin.py:41` | `DEFAULT_TIMEOUT=20` | — | نفس 1.3 |
| 1.14 | `sessions.py:83-86,206,226` | `canonical_host` يشيل `:443`/`:80` **على الطرفين** | توحيد الشكل | ✅ ليس خطرًا: `host` و`host:443` يتطابقان. الخطر المتبقي: بورت غير افتراضي يجب أن يتطابق حرفيًا، فأي بروكسي يعيد كتابة البورت يفصل الجلسة |
| 1.15 | `tech_fingerprint.py:32-52` | 21 بصمة body فقط | تغطية شائعة | أي stack غير موجود في الـ21 = `tech=0` (حدث فعلًا مع Express) |

### 1.1 أخطر بند في هذه المرحلة
**1.2 + 1.11 معًا**: `TIMEOUT=10` و`SQLI_TIME_DELAY=3.5` يعنيان أن أي هدف زمن استجابته
>6.5s سيُنتج إما timeouts أو إيجابيات زمنية كاذبة، بلا أي تعديل تلقائي. الـbaseline
يُقاس لكل طلب (`elapsed_base`) لكن **العتبة ثابتة** لا تتناسب مع بطء الهدف.

---

## 2. الـAllowlists / Blocklists الضمنية

| # | الموقع | القائمة | نوعها | الخطر |
|---|---|---|---|---|
| 2.1 | `authlogin.py:46-48` `_IDENTITY_RE` | `username, login, email, account, uid, user_id, uname, tbusername, useremail, loginfmt` | **تدّعي الشمول** | `j_username` (Tomcat)، `user_login` (WordPress)، `session[username_or_email]`، `UserName` (بشكل مختلف) → لا تُعرَف كحقل هوية، فالدخول يفشل ويُقال «مفيش فورم» |
| 2.2 | `authlogin.py:54` `_CHANGE_PW_RE` | `new|conf|confirm|repeat|again|reset|retype` | **تدّعي الشمول** | فورم دخول فيه حقل `renew` أو `confirm_device` → يُصنّف «تغيير كلمة سر» ويُرفض |
| 2.3 | `authlogin.py:56-57` `_STATE_NAME_RE` | يبدأ بـ`_` أو `csrf/xsrf/token/authenticity/viewstate…` | استثنائية | حقل هوية اسمه `_user` أو `token_id` (بعض أنظمة SSO) يُعتبر حالة → لا يُرسل |
| 2.4 | `scan.py` `INJECTION_PARAM_FAMILIES` | 26 اسمًا (`id, q, query, search, sort, order, filter, cat, category, product, item, page, offset, limit…`) | **تدّعي الشمول** | `sku`, `code`, `ref`, `slug`, `name`, `term`, `kw`, `searchTerm` → معامل قابل للحقن لا يصل أبدًا لبلاي بوك الحقن (نفس عيب `q` قبل إصلاحه) |
| 2.5 | `active_web.py` `EXPOSED_PATHS` | 17 مسارًا (`/metrics`, `/.git/config`, `/.env`, `/ftp/`, `/backup.zip`, `/db.sqlite` …) | **تدّعي الشمول** | أي مسار خارج الـ17 (مثل `/actuator/env`, `/server-status`, `/phpinfo.php`) غير مرئي — رغم أن nuclei/ffuf قد يجدانه |
| 2.6 | `active_web.py` `REDIRECT_PATHS` | 4 (`/redirect?to=`, `/redirect?url=`, `/login?next=`, `/out?url=`) | استثنائية | `/auth?return=`, `/sso?continue=`, `?goto=` → لا فحص تحويل |
| 2.7 | `active_web.py` `REDIRECT_PAYLOADS` | 4 حمولات | استثنائية | لا `//evil`, لا `\/\/`, لا `%2f%2f`, لا `https:evil` |
| 2.8 | `active_web.py` `ERROR_PATHS` | 4 (`/rest/products/1'`, `/api/Products/1'` …) | استثنائية | مسار خطأ غير موجود في الـ4 → لا كشف تسريب أخطاء |
| 2.9 | `active_web.py` `STORED_MARKUP_PATHS` | 2 (`/rest/products/search?q=apple|test`) | استثنائية | أي API آخر لا يُفحص لعلامات نشطة |
| 2.10 | `active_web.py` `GRAPHQL_PATHS` | 3 (`/graphql`, `/api/graphql`, `/v1/graphql`) | استثنائية | `/gql`, `/query`, `/graphql/v1` → introspection لا تُجرَّب |
| 2.11 | `active_web.py` `ERROR_RE` | `stack trace|traceback|sequelize|sqlite_error|sqlstate|ora-\d{4,}|…` | **تدّعي الشمول** | أخطاء Django (`DisallowedHost`)، Rails (`ActiveRecord`)، Laravel (`Whoops`)، .NET (`Server Error in '/'`) → لا تُطابق |
| 2.12 | `active_web.py` `MARKUP_RE` | `<iframe javascript:>` أو `<script>alert(` | استثنائية | `<svg onload=>`, `<img onerror=>`, `<script>fetch(` → لا تُعتبر stored markup |
| 2.13 | `playbook_engine.py` `_DRAFT_GENERIC` | 110 كلمة عامة | استثنائية (جديدة) | قرار صائد ضوضاء؛ أي كلمة عامة غير مدرجة تعيد الضوضاء |
| 2.14 | `sessions.py:23` `_BEARER_RE` | `[A-Za-z0-9._~+/=-]+` | **تدّعي الشمول** | توكنات بصيغة `Bearer abc:def` أو `eyJ...` مع `:` أو مسافة → ترفض |
| 2.15 | `sessions.py:25` `_COOKIE_NAME_RE` | RFC6265 token | شبه كاملة | أسماء كوكيز غير قياسية (بعض أطر العمل) تُرفض |
| 2.16 | `scan.py` `UNMETERED_OPT_IN` | 3 collectors | استثنائية | قرار صريح؛ لكن أي collector جديد غير قابل للقياس سيعود للخطة الافتراضية ويُفسد `done` |
| 2.17 | `active_web.py` `SAFE_CHECK_IDS` | 12 من 15 | استثنائية | قرار أمان؛ أي فحص جديد يُضاف كـsafe بالخطأ يكسر العقد |
| 2.18 | `checks.py` `STATIC_ASSET_SUFFIXES` | امتدادات ثابتة | **تدّعي الشمول** | `.avif`, `.wasm`, `.map`, `.webmanifest` غير مغطاة → أصل ثابت يُعامل كـendpoint |

---

## 3. الـParsing المعتمد على «الشكل المتوقع»

| # | الموقع | الشكل المفترض | ما ينكسر |
|---|---|---|---|
| 3.1 | `normalize.py:6-13` `endpoint_path` | `%XX` يُفك فقط لو `isalnum` أو `-._~`، والباقي يُكتب بحروف كبيرة | `+` في query لا يُوحَّد مع `%20` → نفس الطلب بهويتين؛ و`%2F` يبقى `%2F` بينما `//` مسار آخر |
| 3.2 | `normalize.py:15-21` `software_version` | `name/version` أو `name version` | `Apache/2.4.49 (Ubuntu)` → الإصدار `2.4.49` صحيح؛ لكن `nginx` وحدها → `("nginx", None)`؛ و`Server: envoy` → بلا إصدار. أي بانر بترتيب مختلف يُقرأ خطأ |
| 3.3 | `active_web.py:776-792` `_open_redirect` | 3xx + `Location` host == `example.org` بالضبط | تحويل إلى `https://example.org.evil.com` → `hostname` مختلف فيُرفض (جيد)؛ لكن تحويل إلى مسار نسبي `//example.org` يُقبل كـhost؛ وتحويل داخل النطاق أو عبر `<meta refresh>` لا يُرى |
| 3.4 | `sessions.py:89-111` `parse_cookies` | `a=1; b=2` بفاصل `;` | كوكي قيمته تحتوي `;` مشفّرة `%3B` تعمل؛ لكن كوكي `a="x;y"` (اقتباس) يُقسَّم خطأ |
| 3.5 | `authlogin.py` `_FormParser` | صفحة HTML فيها `<form>` | SPA تعرض الدخول عبر JS بلا `<form>` → `LoginError` (حدث فعلًا مع Juice Shop API) |
| 3.6 | `services.py:222-260` `_declared_url` | `base_url` في `project_meta` + تطابق hostname | مشروع قديم بلا `base_url` → لا إعادة كتابة، فتُبنى URLs بمنفذ خطأ؛ وهدف يُزار بالـIP بينما `root_target` اسم → لا تطابق |
| 3.7 | `services.py:248-255` | تعليق مكرّر مرتين | ليس خطرًا سلوكيًا، لكنه علامة نسخ/لصق — يستحق تنظيفًا |
| 3.8 | `sessions.py:60-73` `normalize_host` | `host` أو `host:port`، **ليس IPv6** (`count(":")>1` → رفض) | **هدف IPv6 لا يمكن ربط جلسة به إطلاقًا** → لا اختبار مصادق عليه |
| 3.9 | `scope.py:14-38` `target_host` | IDNA + 253 حرف + label regex | دومين بـemoji أو underscore داخلي (`_dmarc`) → `ValueError`؛ وIPv6 بين قوسين مدعوم |
| 3.10 | `scope.py:41-57` `normalized_path` | فك حتى 4 دورات ثم رفض `%`, `\`, control | مسار مشروع يحتوي `%` حرفيًا (نادر لكن قانوني) يُرفض → مورد لا يمكن فحصه |

---

## 4. التوقيت والتزامن

| # | الموقع | الافتراض | الأثر |
|---|---|---|---|
| 4.1 | `budget.py` `transaction` | إعادة المحاولة 5 مرات بفاصل 0.05–0.25s مع **إعادة اتصال** تكفي لسباق WAL | حمل أعلى (8 workers × عمليات) قد يفشل بعد 5 محاولات → `readonly` يظهر كخطأ فحص |
| 4.2 | `budget.py` مخزن SQLite واحد لكل الجهاز | كل العمليات تشترك بأمان | `store_path()` يعالج الـshare؛ لكن أي كاتب خارج `Budget.transaction` (مثل قرارات محوّل الأدوات) يحتاج تأكيدًا أنه يمر بالمعاملة نفسها — **مرشّح** لا مؤكد |
| 4.3 | `sessions.py:51-57` `_save` | كتابة كاملة `write_text` | عمليتان تحفظان جلسة في نفس اللحظة → إحداهما تُفقد بصمت (لا قفل، لا tmp+rename) |
| 4.4 | `collectors/_shell.py` `run` | كل باينري يحترم `timeout` | عملية تتجاهل SIGTERM (نادرة) تبقى؛ `subprocess.run` يقتل الأب فقط |
| 4.5 | `fuzzer/runner.py:409` | 3600s كافية | job على هدف بطيء + wordlist كبيرة = فشل بعد ساعة بلا حفظ جزئي واضح |
| 4.6 | `active_web.py` `MAX_REQUESTS=180` | 180 طلبًا تكفي لكل الفحوصات | إضافة فحص جديد تستهلك من نفس السقف → فحوصات لاحقة تُقطع بصمت (تُسجّل skipped؟) |
| 4.7 | `crawl_modes` | 302 إلى `/login` = بوابة دخول | موقع يعيد 200 مع فورم دخول → يُصنّف `same` لا `auth-gated` |
| 4.8 | `scan.py` حالة الكوليكتور | أي `partial` = تغطية ناقصة | `mark_recovered` يشيل **كل** سطر يبدأ بـ`tool exited 126` — لو رفضت أداتان في نفس الكوليكتور، تُشال إحداهما خطأً |
| 4.9 | `services.add_endpoint` | إعادة المحاولة على `readonly`/`locked` كافية | `database is locked` بسبب قارئ طويل (تقرير كبير) قد يتجاوز 5 محاولات |
| 4.10 | `budget.py:635` (دكتور المخزن) | `sqlite3.connect(path)` بلا timeout ثم `PRAGMA quick_check` | مخزن مقفول أو على share معلّق → أداة الإصلاح تنتظر بلا حد، وهي الأداة التي يلجأ إليها المشغّل **عند** العطل |
| 4.11 | `restart.py:140`, `_restart_worker.py:40` | `Popen` لا ينتظر فلا يحتاج timeout | صحيح، لكنهما خارج `_shell` تمامًا: لا يمرّان بالـclamp ولا ببوابة الميزانية، فأي إضافة مستقبلية فيهما تُفلت من القاعدة العامة |

---

## 5. الهوية والحالة

| # | الموقع | كيف تُعرَّف الهوية | الافتراض الخفي |
|---|---|---|---|
| 5.1 | `models.Project` | بالاسم + `root_target` + `project_dir` | اسم المشروع فريد؛ مشروعان بنفس الاسم في نسختين = نفس الهوية |
| 5.2 | `services.py` (v3) | service = scheme+host+port | endpoint = service+path+query+method. **لا تفرقة بين HTTP/2 و1.1** ولا بين `Host` header مختلف على نفس الـIP |
| 5.3 | `sessions.py:206,226` | `host:port` ثم `canonical_host` | ✅ البورتات الافتراضية تُوحَّد. الخطر الحقيقي: `127.0.0.1` ≠ `localhost` ≠ `[::1]` — ثلاث هويات لهدف واحد، والجلسة تُرفض بصمت |
| 5.4 | `browser/session.py:27-34` | hostname + port من الـURL | هدف يُزار بـ`127.0.0.1` بينما الجلسة على `localhost` → لا تطابق (مقصود أمنيًا، لكنه يفشل بصمت للمشغّل) |
| 5.5 | `sessions.py:193-210` + `crawl_modes` | `jar_for` يرجّع **Cookie header فقط**؛ `headers_for` (213-237) هو الوحيد الذي يضيف `Authorization: Bearer` | `crawl_modes` يستخدم `jar_for`، فهدف JWT-only يُصنّف `uncompared` رغم وجود توكن صالح — **مؤكد بالقراءة** |
| 5.6 | `authlogin.login` | كوكي من `Set-Cookie` بعد POST | هدف يرجّع التوكن في **body JSON** فقط (بلا كوكي) → الجلسة تُعتبر فاشلة |
| 5.7 | `sessions.json` | مفتاح = اسم الجلسة | جلستان لنفس المضيف بأسماء مختلفة: `jar_for` يختار واحدة (الأولى؟ الأخيرة؟) — سلوك غير معلن للمشغّل |
| 5.8 | `budget.identity` | sha256(service+path+query+auth+cookie+ua) | تغيير `User-Agent` يخلق bucket جديدًا → نفس الهدف يُحسب مرتين |

---

## 6. بيئة التشغيل

| # | الموقع | الافتراض | الأثر |
|---|---|---|---|
| 6.1 | `budget.process_alive` | `os.name == 'nt'` فرع خاص | أي منطق مختلف على Windows لا يُختبر على Kali (والعكس) — مصدر فروق صامتة |
| 6.2 | `budget.store_path` → `db.on_shared_mount` | SQLite على share غير آمن | القرار صحيح، لكنه يعني أن مسار الحالة **يختلف** بين تشغيل محلي وتشغيل على share → مشروعان يريان ميزانيتين |
| 6.3 | `scan._error_site` | `rsplit(chr(92))` ثم `rsplit('/')` | يعمل على الاثنين؛ لكن مسارًا يحتوي `\` على Linux (اسم ملف قانوني) يُقصّ خطأً |
| 6.4 | `scripts/kali/run.sh` | bash + `tee` process substitution + `UDJAT_ACCESS_TOKEN` افتراضي `1111` | توكن افتراضي في السكربت = خطر نشر إن نُسخ حرفيًا |
| 6.5 | `README` / `run.sh` | `UDJAT_HOST=0.0.0.0` | يفتح الداشبورد على الشبكة؛ الحماية تعتمد على Basic فقط بلا TLS |
| 6.6 | الكود | Python ≥3.11 (`removeprefix`, `X | None`, `Literal`) | تشغيل على 3.9/3.10 يفشل في الاستيراد لا في وقت التشغيل |
| 6.7 | `browser/` | Playwright + Chromium مثبّتان | غيابهما يجعل طبقة المتصفح صامتة (تُتخطى؟) — يحتاج تأكيدًا |
| 6.8 | `active_web`/`checks` | DNS + HTTP مباشر | هدف خلف بروكسي إجباري (PAC/Transparent) لا يوجد مسار احترام `HTTP_PROXY` في كل الفحوصات |

---

## 7. أحجام البيانات (Scale)

| # | الموقع | الحد | الأثر عند التجاوز |
|---|---|---|---|
| 7.1 | `active_web.py:35` | `MAX_REQUESTS=180` | فحوصات لاحقة لا تُنفّذ |
| 7.2 | `active_web.py:36` | `MAX_BODY=200_000` | دليل بعد 200KB (تقرير HTML كبير) يُفقد |
| 7.3 | `tech_fingerprint.py` | `MAX_HTTPX_HOSTS=50` | هدف بـ200 مضيف: 150 بلا بصمة |
| 7.4 | `scan.py` جسور | `query_findings(..., limit=500)` | >500 finding: باراميترات لا تصل للجسور **بصمت** |
| 7.5 | `dns_recon.py` | `MAX_HOSTS` (مقطوع) | نطاق كبير: أجهزة بلا ASN |
| 7.6 | `crawl_modes` | سقف مسارات | يحتاج تأكيد الرقم (§10) |
| 7.7 | `param_discovery` | 383s مقاسة على هدف واحد | هدف أكبر → الـdeadline يقطع قبل نهاية القائمة |
| 7.8 | `db`/`web` | قوائم findings في الصفحات | مشروع بـ10k finding: صفحة تُبطئ/تُقطع (لا pagination معلن في الكود الذي قرأته) |

---

## 8. «الاستجابة الطبيعية»

| # | الافتراض | الموقع | الخطر |
|---|---|---|---|
| 8.1 | `200` = نجاح | `_cors`, `_public_feedback`, `_stored_markup`, `_admin_config` | تطبيق يرجّع 200 + صفحة خطأ → إيجابية كاذبة أو «نظيف» كاذب |
| 8.2 | `401/403` = مرفوض | `crawl_modes` | نظام يرجّع 200 مع فورم دخول → `same` بدل `auth-gated` |
| 8.3 | `3xx` = تحويل | `_open_redirect` | تحويل JS/meta غير مرئي |
| 8.4 | الحجم/الزمن ثابتان | `_sqli_in_house_probe` baseline | صفحة عشوائية (nonce) تُنتج فروقًا تُقرأ كدليل |
| 8.5 | `404` = غير موجود | `broken_links_check`, `ffuf -ac` | SPA ترجّع 200 لكل مسار → كل شيء «موجود» (حدث فعلًا: 30/30 hit كانت fallback) |
| 8.6 | `Content-Type` صحيح | `_get` في `param_discovery` يرفض غير html/text/json | API يرجّع `application/xml` أو `application/octet-stream` → لا يُقرأ body |
| 8.7 | جسم الاستجابة UTF-8 | كل `decode("utf-8","replace")` | صفحة Shift_JIS/GBK: نص مشوّه، وبصمات لا تُطابق |

---

## 9. الثقة بين الأجزاء

| # | الاعتماد | الموقع | الخطر |
|---|---|---|---|
| 9.1 | `crawl_modes` يقرأ endpoints من DB ويفترضها كاملة | `crawl_modes.run` | crawler ناقص → مقارنة anon/auth على سطح ناقص بلا تحذير |
| 9.2 | `tech_fingerprint` يثق في `live_hosts` | `_via_httpx_td` | مضيف لم يُكتشف = بلا بصمة = بلا CVE |
| 9.3 | الجسور تثق في `discovered_param` (limit 500) | `scan.py` | انظر 7.4 |
| 9.4 | `_declared_url` يثق في `project_meta.base_url` | `services.py` | `base_url` خطأ → كل الـURLs تُعاد كتابتها لهدف غير صحيح |
| 9.5 | `playbook_engine` يثق في `kind/value` | `match_all` | أُغلق جزئيًا اليوم ببوابة الهوية؛ لكن أي finding بنص مضلِّل يوجّه الاقتراح |
| 9.6 | `mark_recovered` يشيل أي `126` | `runtime.py` | انظر 4.8 — إخفاء رفض حقيقي لأداة ثانية |
| 9.7 | `checks.run_check` يفحص scope بنفسه | `checks.py` | ✅ جيد: لا يفترض فحصًا سابقًا |
| 9.8 | `auto_checks` ينفّذ بلا مراجعة بشرية | `auto_checks.py` | القائمة allowlist صريحة (جيد)، لكن أي إضافة خاطئة تُنفّذ تلقائيًا في كل سكان |

---

## 10. المسح النصّي الكامل — نُفِّذ على كالي (2026-11-08)

```text
1) ثوابت رقمية ≥ خانتين   588
2) timeouts               85
3) allowlists            144
4) .split(               183
5) decode(               143
6) subprocess.run/Popen    6
7) sqlite3.connect        14
8) read_text/.read()      53
```

### 10.1 سطح `subprocess` — 6 مواقع فقط، كلها محدودة

| الموقع | محدود؟ |
|---|---|
| `_shell.py:498` `subprocess.run(..., timeout=clamped)` | ✅ |
| `_shell.py:569` `Popen` + `proc.wait(timeout=timeout)` (604) + grace 5s (609) | ✅ |
| `restart.py:140` `Popen` | ✅ لا ينتظر (`Popen` غير حاجز) — لكنه **خارج** `_shell`، فلا يمر بالـclamp |
| `_restart_worker.py:40` `Popen` | ✅ نفس الحالة |
| تعليقان في `_shell.py:1,437` | — |

**النتيجة:** لا يوجد استدعاء `subprocess` واحد غير محدود في `app/`. القاعدة التي
أُضيفت في `36a0dfd` تحمي التستات؛ هذا المسح يؤكد أن مسار الإنتاج كان محدودًا
أصلًا بعد الـclamp.

### 10.2 `sqlite3.connect` — 14 موقعًا، موقع واحد بلا timeout

| الموقع | timeout | ملاحظة |
|---|---|---|
| `db.py:459` `get_conn` | 30 | المسار الرئيسي |
| `db.py:82,84` ترحيل | 30 | قراءة فقط |
| `budget.py:256` | 10 | داخل `Budget.connect` |
| `budget.py:635` | **بلا timeout** | **دكتور المخزن** (`--check`/`--fix`): `sqlite3.connect(path)` ثم `PRAGMA quick_check`. مخزن مقفول → الأداة تنتظر بلا حد. ليست في مسار السكان، لكنها أداة تشغيلية يواجهها المشغّل عند العطل بالضبط |
| `adapters.py:754,782` | 5 / 15 | snapshot |
| `evidence_store.py:49` | 15 | — |

### 10.3 ما يعنيه الرقم 144 (allowlists)
144 تعريف قائمة/`frozenset` في `app/`. الجرد اليدوي غطّى 18 منها (كل ما يقرر
قبول/رفض على مسار الفحص). الباقي أغلبُه تصنيفات WSTG ومجموعات أدوات، ويحتاج
مراجعةً واحدةً لتصنيف كل قائمة إلى «استثنائية» أو «تدّعي الشمول» — وهي أهم
مخرَج تالٍ لهذا الجرد.

### 10.4 ما يعنيه الرقم 588 (ثوابت رقمية)
الغالبية أطوال/أوزان داخل `checks.py`. لم تُراجع كلها؛ المراجعة اليدوية غطّت
الثوابت التي تغيّر **قرارًا** (timeouts, caps, rates, thresholds). الباقي
يحتاج تصفية آلية: أي ثابت يظهر في شرط `if` هو مرشّح.

### 10.5 القيد الأخير
`browser/` و`checks.py` (4,479 سطرًا) لم يُقرآ سطرًا بسطر. كل ما ورد عنهما هنا
مبني على التوقيعات والتوثيق، ومعلَّم كـ«مرشّح» لا «مؤكد».

---

## 11. ترتيب الخطر (رأيي)

| المرتبة | الافتراض | لماذا |
|---|---|---|
| 1 | **2.1 `_IDENTITY_RE`** | يمنع أي دخول على أنظمة غير شائعة، ويُبلَّغ عنه كـ«مفيش فورم» — نفس فئة عيب login button |
| 2 | **3.8 IPv6 في `normalize_host`** | هدف IPv6 لا يمكن اختباره مصادقًا عليه إطلاقًا، بلا رسالة واضحة |
| 3 | **8.5 `404`/`200` في SPA** | يُفسد كل تصنيف: كل مسار «موجود»، وكل صفحة «ناجحة» |
| 4 | **5.5 Bearer غائب عن `crawl_modes`** | هدف JWT-only يبقى `uncompared` رغم توكن صالح |
| 5 | **2.4 `INJECTION_PARAM_FAMILIES`** | نفس عيب `q` يتكرر بأسماء أخرى |
| 6 | **4.2/4.3 كتابة بلا قفل** | فقدان صامت لجلسات/قرارات محرّك عند التوازي |
| 7 | **1.11 عتبة الزمن الثابتة** | إيجابيات كاذبة على أهداف بطيئة |
| 8 | **9.6 `mark_recovered`** | يخفي رفضًا حقيقيًا عند تعدد الأدوات |
| 9 | **2.11 `ERROR_RE`** | يفوّت تسريب أخطاء لأطر عمل كاملة |
| 10 | **7.4 حد 500 في الجسور** | مشروع كبير يفقد اقتراحات الحقن بصمت |

---

## 12. ملاحظة منهجية

كل عيب بنيوي ظهر حتى الآن ينتمي لواحد من ثلاث فئات:

1. **قائمة تدّعي الشمول** (2.1, 2.4, 2.11) — أخطرها، لأنها تفشل **بصمت** وتُنتج «نظيف».
2. **افتراض شكل** (3.1, 3.5, 8.5) — يفشل عند أول هدف يختلف شكله.
3. **افتراض مقياس/زمن** (1.2, 7.4, 4.1) — يظهر فقط عند الحجم أو التزامن.

الاقتراح الهيكلي (وليس إصلاحًا في هذه الجولة): كل قائمة من الفئة (1) يجب أن تُعلن
في مكان واحد مع **دليل** على أنها استثنائية لا شاملة، وأن يُسجَّل كل «لم يُطابق»
كـ`uncovered` بدل أن يُسجَّل `clean`.
