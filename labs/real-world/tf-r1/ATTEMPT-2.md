# demo.testfire.net — المحاولة 2 من 5 (بعد إصلاح الـscope)

**التاريخ:** 2026-10-29 · **الوضع:** read-only · **pacing:** `rate=1/s`،
`burst=1`، `inflight=1` · **صفر mutation · صفر OAST · صفر 429.**

## 1. الإصلاح الأول (اتنفّذ واتختبر)

- `parse_target_input` بقى يرجع `scope_url` لما البورت صريح.
- `ensure_project` بيكتب سطر الـscope منه، و`root_target` فضل host عريان.
- **9/9** اختبارات جديدة (`tests/test_port_target_scope.py`)
  + `test_integration` **18/18** + `test_regressions` **37/37**.

سطر الـscope بقى صح:

```
http://demo.testfire.net:8080
```

## 2. المحاولة 2 — نفس الأمر على مشروع جديد

```
[+] scan 1 partial — hosts=1 endpoints=0 tech=0 findings=1
crawler      : 0 unique endpoints
crawl-modes  : 0 routes observed
param_discovery: out-of-scope target skipped: target 'demo.testfire.net' IS NOT in scope
```

| المقياس | القيمة |
|---|---|
| endpoints / captures | **0 / 0** |
| findings | 1 (host discovery فقط) |

## 3. السبب — طبقة تانية من نفس الفكرة (بدليل)

الـseeds بقت صح، والتفويض على الـURL الكامل صح:

```
seeds           : ['http://demo.testfire.net:8080/', .../robots.txt, .../sitemap.xml]
is_in_scope(full URL)   : True
is_in_scope(port 80 URL): False      <-- التفويض لسه صارم (صح)
is_in_scope(bare host)  : False      <-- هنا المشكلة
host_is_candidate(bare host): True
```

`crawler.run` و`crawl_modes` بيفلتروا الـhosts بـ`is_in_scope(host)` **قبل**
ما يبنوا أي URL. مع قاعدة فيها port، الـhost العريان مش مطابق → قائمة الـhosts
فاضية → صفر crawl، والأداة بتقول "0 endpoints" كأن الهدف فاضي. و
`param_discovery` بيستدعي `check_or_raise(host)` على نفس الشكل فيرفض.

**الفكرة العامة:** التفويض (هل يجوز إرسال هذا الطلب؟) لازم يفضل على الـURL
الكامل. أما **فلترة الاكتشاف** (هل نضيّع وقت على هذا الـhost؟) فسؤال مختلف،
وأداتها الموجودة أصلًا هي `host_is_candidate` (discovery filter صريح، مش
تفويض).

## 4. الإصلاح المقترح (المرحلة 2 — عام كذلك)

1. `crawler.run` و`crawl_modes`: فلترة الـhosts بـ`scope.host_is_candidate`
   بدل `is_in_scope` — الـfetch نفسه يفضل عبر `scope.urlopen/check_or_raise`
   على الـURL الكامل، فبورت 80 يفضل مرفوض (مثبت فوق).
2. عند إنشاء المشروع: خزّن `base_url` في meta من `scope_url` (لو موجود).
3. `param_discovery`: يستخدم `base_url` بتاع المشروع بدل تخمين
   `https://host/` ثم `http://host/` (وده اللي كان هيضرب بورت 80)، ويفلتر
   بـ`host_is_candidate`.
4. اختبارات: قاعدة ببورت → discovery=True وauthorization على بورت 80=False؛
   `base_url` meta؛ اختيار base في param_discovery. بدون أي منطق خاص بهدف.

## 5. الحالة

**مافيش كود جديد اتعدّل في المحاولة دي** (الإصلاح الأول بس). بانتظار
الموافقة على المرحلة 2 قبل المحاولة 3.
