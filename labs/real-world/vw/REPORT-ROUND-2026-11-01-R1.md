# جولة 1 — 2026-11-01

## نتايج السكان

- الهدف: `demo.testfire.net` (هدف حقيقي بيرد، مش lab)، مشروع `tf-r1`، scan 1.
- البدء 12:10:26 UTC، endpoints=517، findings=533، hosts=1، tech_stack=2.
- توزيع الـfindings: `endpoint` 516، `dork_suggestion` 10، `mail_hygiene` 3،
  `tech` 2، `waf` 1، `live_host` 1. كلها INFO/CONFIG؛ مفيش HIGH/CRITICAL.

## الثغرات/الـfindings

مفيش finding أمني مؤكد في الدورة دي. اللي اتلاقى فعليًا هو سطح هجوم:
516 endpoint (منها 1121 من hakrawler و1091 من katana قبل الدمج)، waf واحد،
وأدلة على تقنيات. أي finding أعلى من INFO كان هيحتاج أداة detection تشتغل،
وهي اللي اتقفلت (تحت).

## المشاكل اللي ظهرت

**1. صفحة `/projects` بطيئة بشكل غير مقبول.** 27.6 ثانية لـ237 مشروع
(`projects_long=200 27.607634s`)، والـcontrol (نداء API لمشروع واحد) 1.19s.
السبب: كل صف بيفتح 5 اتصالات (`list_scans` مرتين، `get_meta`، `count_table`,
`list_matches`) فوق VMware share، وكل اتصال بيعيد `PRAGMA journal_mode=WAL`
وهو **كتابة** بتاخد قفل.

**2. السكان اتجمّد: heartbeat واقف + كتابة مقفولة.** بعد 12:12:59 الـheartbeat
مااتحركش (162 ثانية وهو المفروض كل 20)، و`github_recon` فشل بـ
`database is locked`، و`osint_emails` و`wayback_urls` لسه `running` بعد
4 دقايق (timeouts 900s و600s). السكان ما خلصش؛ الـrestart القسري اللي عملته
لقياس الإصلاح هو اللي أنهى الصف.

**3. خمس collectors قافلة بالتصميم مش بعطل.** `live_hosts`, `tech_fingerprint`,
`waf_detect`, `dns_recon` (7 مرات): `tool exited 126: BUDGET BLOCKED: adapter
has no enforceable shared per-request transport`. دي **سياسة مش باج**:
الأدوات دي بتطلب `live_verified`، والملاحظات المزوّفة اتشالت في الجولة السابقة،
فمفيش قبول حي = مفيش تشغيل. البوابة بتقول الحقيقة.

**4. ضوضاء في `cloud_storage_recon`:** `440 storage candidates outside explicit
scope were not probed` — سلوك سليم (respect scope) لكن الرسالة بتتحسب partial.

## الحل المقترح + القياس

`db.project_index_row()` = صف واحد باتصال واحد، و`PRAGMA journal_mode=WAL`
مرة واحدة لكل ملف لكل process (الوضع محفوظ في الملف نفسه). القياس على نفس
الجهاز ونفس الـ237 مشروع:

| القياس | قبل | بعد |
|---|---|---|
| `/projects` | 27.61s | 5.61 / 5.42 / 5.44s |
| control (نداء مشروع واحد) | 1.19s | 0.55s |

**تحفّظ لازم يتقال:** الـcontrol اتحسن كمان لأن السكان المتجمّد اتقتل وقت الـrestart،
فالتحسّن الكامل مش attributable للإصلاح لوحده؛ الـ27.6→5.4 هو الرقم اللي يخص الصفحة.

## الحل المنفذ

`018d4a6` — `project_index_row` + WAL مرة لكل ملف + `tests/test_project_index_row.py`
(7 اختبارات: الصف يساوي الاستعلامات المفردة، محاولة WAL واحدة، فشل الـpragma
بيتعاد، مشروع تالف بيتخطى).

## مفتوح/مؤجل

- **جذر التجمد** (قفل كتابة طويل + heartbeat بيموت بصمت عند `log.debug`):
  دورة 2. محتاج أداة تشخيص قبل أي إصلاح.
- **timeouts المزوّدين 900/600 ثانية**: بتخلّي السكان يقعد ربع ساعة على مزوّد ميت.
- **البوابة**: مفيش قبول حي لأي أداة detection — قرار تشغيلي، مش كود.
