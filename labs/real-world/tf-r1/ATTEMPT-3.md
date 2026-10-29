# demo.testfire.net — المحاولة 3 من 5 (أول وصول حقيقي للهدف)

**التاريخ:** 2026-10-29 · **الوضع:** read-only · **pacing:** `rate=1/s`،
`burst=1`، `inflight=1` · **صفر mutation · صفر OAST · صفر 429/403.**

## 1. إصلاح المرحلة 2

| # | التغيير | الملف |
|---|---|---|
| 1 | فلترة الـhosts بـ`host_is_candidate` (اكتشاف) بدل `is_in_scope` | `app/collectors/crawler.py` · `app/crawl_modes.py` |
| 2 | تخزين `base_url` من `scope_url` + `project_base_url()` | `app/scan.py` |
| 3 | `param_discovery` يستخدم الـorigin المسجّل بدل تخمين https/http:80 | `app/collectors/param_discovery.py` |
| 4 | بديل `check_or_raise(host)` العاري في `param_discovery` → فلتر اكتشاف | نفس الملف |

**الحماية من التوسيع:** التفويض على الـURL الكامل ما اتغيرش — اختبار
`test_the_default_port_url_is_still_refused` بيثبت إن `http://host/` (بورت 80)
لسه **مرفوض** بعد الإصلاح.

### الاختبارات

| المجموعة | النتيجة |
|---|---|
| `tests/test_port_target_scope.py` (جديد) | **16/16** |
| Full suite — chunk 1 (1198) | **OK** (1 skipped) |
| Full suite — chunk 2 (215) | **OK** |
| Full suite — chunk 3 (445) | **OK** |
| Full suite — chunk 4 (607) | **OK** |
| **الإجمالي** | **2465 اختبار · صفر فشل** |

محاولة تشغيل الـsuite كأمر واحد (discover) اتخطت الـ540 ثانية (exit 124)،
فالتقسيم لأربع مجموعات alphabetical هو اللي غطّى كل الملفات.

## 2. المحاولة 3 — النتيجة

```
[+] scan 1 partial — hosts=1 endpoints=87 tech=0 findings=111
[+] suggestions: 22
```

| المقياس | القيمة |
|---|---|
| endpoints | **87** صف · **48** مسار مميّز |
| captures | **87** |
| findings | 111 (كلها INFO: endpoints، discovered_params، host، cookie) |
| tech fingerprint | **0** — `httpx` غير مثبت (tier اتخطى) |
| js_analysis | 0 — `katana` غير مثبت |
| مدة الـcollectors | ~10 دقائق (param_discovery هو الأطول) |

كل الـendpoints على `http://demo.testfire.net:8080/...` — البورت اتحفظ في
الـcaptures والـURLs.

## 3. الـ22 suggestion (كلها اقتراحات، ولا واحد اتنفّذ)

| playbook | العدد | الأهداف |
|---|---|---|
| `sqlmap-injection-probe` | **13** | كلها **نفس** `search.jsp?query` (تكرار) |
| `dalfox-xss-probe` | 6 | `Privacypolicy.jsp?sec`, `default.jsp?content`, `doSubscribe?txtEmail`, `index.jsp?content`, `sendFeedback?email_addr`, `survey_questions.jsp?step` |
| `open-redirect-probe` | 1 | `disclaimer.htm?url` |
| `login-throttle-probe` | 1 | `doLogin?uid` |
| `lfi-traversal-probe` | 1 | `Privacypolicy.jsp?template` |

## 4. المقارنة مع الثغرات المعروفة في AltoroMutual (قياس read-only)

| الثغرة المعروفة | حكم الأداة | قياسي المستقل |
|---|---|---|
| **Reflected XSS في `search.jsp?query`** | ❌ لا dalfox على `query` — الأداة ربطت الـparam بـsqlmap فقط | ✅ **مؤكد**: `udjat"<udjatcanary>` رجع **خام** في `<p>No results…` (raw_reflection=True) |
| **SQLi في `login.jsp` (POST `uid`/`passw`)** | ⚠️ اقترحت `login-throttle` على `doLogin?uid`، وsqlmap على `search.jsp` | ⚠️ GET quote `doLogin?uid=udjat'` = **302 → index.jsp**، مطابق للـcontrol بالحرف → **لا إشارة** (الشكل الصح POST، مش متاح بدون إذن) |
| **Open redirect في `disclaimer.htm?url`** | ✅ اقترحت `open-redirect-probe` | ❌ `GET ?url=https://udjat.invalid/x` = **200 بدون Location** → الاقتراح مش مدعوم (الرابط client-side) |
| **Directory listing / ملفات إدارية** | — | `/admin/` و`/admin/clients.xls` = **302 → login.jsp** (محمي، مفيش listing) |
| **Cookie hygiene** | finding واحد `discovered_cookie` | `JSESSIONID=…; Path=/; HttpOnly` — مفيش `Secure` (الموقع HTTP أصلًا) |
| **Security headers** | مش playbook | `X-Frame-Options` / CSP / XCTO / HSTS كلهم **غائبين** (observation) |

## 5. فجوات الأداة اللي المحاولة كشفتها (محتاجة قرار قبل الإصلاح)

1. **تكرار الاقتراح:** 12 صف `discovered_param` لنفس `search.jsp?query`
   (واحد لكل endpoint row) → 13 sqlmap match متطابقين. الـbridge بيعمل dedupe
   على (host, playbook) لكن الـfinding متكرر أصلًا، فالمفتاح مختلف. ده بيغرق
   قائمة المراجعة.
2. **تعيين playbook واحد لكل param:** `query` انعكس خام (XSS مؤكد) لكن
   الـsuggestion الوحيد عليه sqlmap. يعني الـbridge بيفاضل بين الفئات بدل ما
   يقترح الاتنين، والـXSS على أشهر param في Altoro ضاع.
3. **`param_discovery` بيتجاوز الـdeadline:** `RUN_DEADLINE=300` بيتفحص بين
   المسارات فقط، والـminer جواه بيكمّل لحد 600 probe → الجولة قعدت ~10 دقائق
   عند 1 req/s. مش خطر، لكنه بيمنع الدورات السريعة.
4. **`live_hosts` لسه بيفلتر بـ`is_in_scope(host)` العاري** — نفس علة
   المرحلة 2، ما ظهرتش هنا لأن الـcollector مش مفعّل، لكنها هتضرب أي مسح
   default على هدف ببورت.

## 6. اللي لسه محتاج إذن/قدرة

- **SQLi على POST `/doLogin`**: محتاج mutation (uid/passw) — مش هيتعمل بدون
  موافقة صريحة.
- **OAST:** مفيش فئة محتاجة OAST اتحددت على Altoro لحد الآن؛ لو ظهر XXE أو
  blind SQLi هيتسجل بند مفتوح في ROADMAP.
- **tech fingerprint:** محتاج `httpx` على Kali (أو الأدوات على PATH) — على
  Windows صفر بصمة، فمفيش ربط بين Tomcat/Java والإصدارات.

## 7. الحالة

المحاولة 3 **نجحت في الوصول للهدف** (87 endpoint) لكن مفيش finding أمني مؤكد
من الأداة نفسها: كل مخرجاتها INFO + 22 اقتراح، واحد منهم على الأقل
(open-redirect على disclaimer) قابل يكون FP، وواحد مؤكد يدويًا (XSS search)
**مش مقترح** كـXSS. مفيش كود جديد اتعدّل بعد المرحلة 2.
