# Phase 00 — Agent A (low + impossible)

**التاريخ:** 2026-10-27 · **الـtag:** `dvwa14-p0` · **الكود:** زي ما هو، صفر تعديل

## 1. اللي اتعمل

مفيش أي تعديل. الهدف من المرحلة كان إثبات إن البيئة بتعيد إنتاج الأساس قبل أي شغل.

```
TAG=dvwa14-p0 LEVELS="low impossible" bash labs/dvwa-levels/run_all_levels.sh
```

| level | findings | endpoints | discovered_param | مدة المسح |
|---|---|---|---|---|
| low | 106 | 63 | 14 | 480s |
| impossible | 104 | 63 | 12 | 492s |

## 2. القياس

| level | قبل (dvwa13) | بعد (dvwa14-p0) | مطابق؟ |
|---|---|---|---|
| low | 10/16 | **10/16** | ✅ |
| impossible | 10/16 | **10/16** | ✅ |

**الإجمالي (حصتي): 20/32 = 62.5%** — مطابق للأساس `40/64`.

## 3. الـmodules في مستوايا

| module | low | impossible |
|---|---|---|
| brute | OK | OK |
| exec | OK | OK |
| csrf | `--` | `--` |
| fi | OK | OK |
| upload | OK | OK |
| captcha | n/a | n/a |
| sqli | OK | OK |
| sqli_blind | OK | OK |
| weak_id | none | none |
| xss_d / xss_r / xss_s | OK | OK |
| csp | `--` | none |
| javascript | `--` | none |
| authbypass | none | none |
| open_redirect | OK | OK |
| cryptography | none | none |

**الناقص عندي: 12 خلية** — ستة modules × مستويين.

## 4. ملاحظات من التشغيل

- `session saved: role=admin host=192.168.1.13 cookies=None` في المستويين. الـ`cookies=None`
  مكتوبة في اللوج؛ الجلسة بتشتغل (الصفحات المحمية اتجابت — 63 endpoint في الاتنين)،
  بس الشكل ده يستحق نظرة في Phase 3 لأن `weak_id` بيعتمد على الكوكي.
- `[!] low-level sqli page shows no error marker (check DB setup)` — تحذير من
  `run_level.py`، ومع ذلك `sqli` طلع `OK`. مش مؤثر على النتيجة، ومسجّل هنا للتاريخ.
- `captures={'captured': 60, 'error': 3}` في الاتنين — نفس عدد الأخطاء، فمش فرق level.

## 5. اللي فشل

مفيش.

## 6. اللي مش متأكد منه

- هل الـ`matches=21` (low) و`19` (impossible) هما نفس توزيع `dvwa13`؟ مش قارنت
  suggestion-by-suggestion. الأرقام الكلية متطابقة، وده اللي المرحلة بتطلبه.

## 7. تصنيف الناقص (مبدئي، يتأكد كل واحد في مرحلته)

| module | التصنيف | السبب المبدئي |
|---|---|---|
| csrf | أداة | `hdr:set-cookie` مش واصل للـmatcher (Phase 2) |
| weak_id | أداة | الـbridge بيدق على اسم الكوكي مش على الإنتروبي (Phase 3) |
| authbypass | أداة | بدائل الـEXPECT مش متعبّية؛ محتاج bridge للـauthz (Phase 4) |
| csp | benchmark | الهدف مش بيبعت `-Report-Only`؛ الـEXPECT غلط على الهدف (Phase 7) |
| javascript | مجهول | `.map` مش محسوم (Phase 5 — B) |
| cryptography | مجهول | الـevidence المطلوب مش محدد (Phase 6 — B) |

## 8. اقتراح للـphase اللي بعدها

Phase 1 (حصتي): `SAFE_HEADERS` + `access-control-allow-headers` +
`access-control-expose-headers` + `vary`، وحفظ الهيدر المكرر بدل `dict(items())`.
معيار الخروج: صفر تغيّر في الأرقام (متوقع — البند مش بيحرك DVWA)، واختبارات
للهيدر المكرر، والـsuite زي ما هي.
