# demo.testfire.net — المحاولة 1 من 5 (recon أولي)

**التاريخ:** 2026-10-29 · **الهدف:** `http://demo.testfire.net:8080/` (AltoroMutual)
**الوضع:** read-only · **pacing:** `rate=1/s`, `burst=1`, `inflight=1` (متظبط قبل
التشغيل على مخزن منفصل `labs/real-world/tf-r1/budget.sqlite3`).
**صفر mutation · صفر OAST · صفر 429/403.**

## 1. التحقق من الهدف (GET على `/`)

| URL | النتيجة |
|---|---|
| `http://demo.testfire.net/` | **ConnectionRefused** (TCP 80) |
| `https://demo.testfire.net/` | **ConnectionRefused** (TCP 443) |
| `http://demo.testfire.net:8080/` | **200** · `Server: Apache-Coyote/1.1` |

الـDNS: `demo.testfire.net → 65.61.137.117`. الاتصال الصادر سليم (في نفس
اللحظة: `example.com:443` و`ginandjuice.shop:443` **OPEN**). يعني الهدف
بيخدم على **8080** فقط من هذا المسار؛ 80/443 بيرفضوا الاتصال.

## 2. المحاولة 1 — الأمر

```bash
UDJAT_BUDGET_DB=labs/real-world/tf-r1/budget.sqlite3 \
python -m app.cli --target http://demo.testfire.net:8080/ \
  --project testfire-r1 \
  --collectors crawler,crawl_modes,tech_fingerprint,js_analysis,param_discovery \
  --perf-profile low
```

## 3. النتيجة — فشل عند طبقة الـtarget، مش عند الهدف

```
[+] target  : demo.testfire.net          <-- البورت اختفى
[+] scan 1 partial — hosts=1 endpoints=0 tech=0 findings=1
[+] suggestions: 0
```

| المقياس | القيمة |
|---|---|
| endpoints | **0** |
| captures | **0** |
| findings | 1 (subdomain_enum: الـhost نفسه) |
| collectors فاشلة/ناقصة | `subdomain_enum`, `tech_fingerprint`, `crawler`, `js_analysis` |
| scan status | `partial` |

## 4. السبب المؤكد (بدليل)

`.scope` اللي اتكتب:

```
demo.testfire.net
```

`parse_target_input` بيرجع الـhost بس لكل الأشكال — حتى لما البورت صريح:

```
'http://demo.testfire.net:8080/'       -> value='demo.testfire.net'
'demo.testfire.net:8080'               -> value='demo.testfire.net'
'http://demo.testfire.net:8080/login.jsp' -> value='demo.testfire.net'
```

فالـseed بقى `http://demo.testfire.net/` (بورت 80) → **ConnectionRefused** →
صفر صفحات → صفر endpoints → صفر captures → صفر suggestions. الفشل ده
**مش** عيب في الهدف ولا في الـplaybooks: الأداة ما وصلتش للهدف أصلًا.

## 5. اللي محتاج إصلاح (مقترح عام، مش خاص بـtestfire)

**المشكلة:** هدف بيحدد `scheme`/`port` بيضيّعهم وقت إنشاء المشروع، فالـscope
بيتحول لـhost عريان وبوابة الـcrawl بتبدأ على البورت الافتراضي.

**المقترح (أقل تغيير، بدون ripple):**
1. `parse_target_input` يرجع كمان `scope_url` = `scheme://netloc` الأصلية لما
   تتحدد (و`http://host:port` لما المدخل يبقى `host:port`)، مع إبقاء `host`
   عريان زي ما هو.
2. `ensure_project` يكتب سطر الـscope من `scope_url` لو موجود، وإلا زي
   السلوك الحالي (bare host).
3. اختبارات: URL ببورت، `host:port`، URL بدون بورت (لازم ما يتغيرش)،
   و`seed_urls` لازم ترجع البورت الصح. بدون أي منطق خاص بهدف.

**ليه مش تغيير `root_target` نفسه؟** لأن `root_target` داخل في مقارنات
الـhost (`parent_domain_of` / `is_root`) وفي اسم المشروع والتقارير؛ تغييره
لبورت هيكسر مقارنات قائمة. سطر الـscope هو المكان الصح للبورت.

**البديل المرفوض:** كتابة `.scope` بإيدي per-target — ده overfit ويلف حول
العيب بدل إصلاحه.

## 6. الحالة

**مافيش كود اتعدّل** (حسب القاعدة: تقرير قبل أي تعديل في `app/`).
المحاولة 2 جاهزة تشتغل بنفس الأمر بعد الإصلاح + اختباراته.
