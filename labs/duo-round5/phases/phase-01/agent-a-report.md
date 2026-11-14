# Phase 01 — Agent A (low + impossible)

**التاريخ:** 2026-10-27 · **الـtag:** `dvwa14-p1` · **الملفات:** `app/crawl_modes.py`,
`tests/test_crawl_modes.py`, `app/web.py` (حراسة، قرار lead)

## 1. اللي اتعمل

### 1.1 هيدرز CORS ناقصة في `SAFE_HEADERS`
`app/crawl_modes.py:98` — الـregex مكانش فيه `access-control-allow-headers`،
`access-control-expose-headers`، ولا `vary`. يعني الـcapture كان بيرميهم بصمت
قبل ما الـmatcher يشوفهم. اتضافوا.

### 1.2 انهيار الهيدر المكرر
`app/crawl_modes.py` — كان `response_headers = dict(response.headers.items())`
وبعده `kept` مبني من الـdict، فأي هيدر متكرر بيحتفظ بآخر نسخة بس.
- اتضاف `_header_items(headers)` بيرجّع كل الأزواج **بما فيها المتكرر**.
- `kept` بقى مبني من الـlist، والمتكرر بيتجمع بـ`, ` (RFC 7230 §3.2.2 —
  كل الهيدرز ما عدا `Set-Cookie`، واللي بيتعامل معاه `cookie_facts` من الـlist الخام).
- المتكرر محدود بـ600 حرف، والهيدر الحساس (`x-api-key`) بيفضل `[redacted]`
  ومش بيتجمع — عشان ما يتسرّبش.

### 1.3 حراسة `reconcile_interrupted_scans` (قرار lead D2)
حادثة حقيقية: تشغيل الـtests بتاعي الساعة 17:17:40 علّم `dvwa14-high#1` (شغل B،
كان شغال) إنه `failed`. عملية B كمّلت وحدّثت السطر لـ`partial` الساعة 17:18:54،
فالبيانات سليمة (108 findings) — بس الخطر حقيقي.
اتضاف `UDJAT_DISABLE_RECONCILE=1` كحراسة (افتراضيًا السلوك زي ما هو)، والعلم
اتحط في `tests/test_crawl_modes.py`. باقي ملفات الاختبار لسه مكشوفة → REQUEST-001.

## 2. القياس — قبل/بعد

| level | p0 | p1 | الـmatches | الـmodules |
|---|---|---|---|---|
| low | 10/16 | **10/16** | 21 → 21 | +0 / −0 |
| impossible | 10/16 | **10/16** | 19 → 19 | +0 / −0 |

**الإجمالي: 20/32 → 20/32. صفر تغيّر. وده متوقع ومقبول** — DVWA مش بيبعت
`Vary` ولا أي `Access-Control-*` أصلًا، فالتغيير مش بيلمس مسار فيه.

## 3. الـcontrol — هل التغيير شغال فعلًا؟

DVWA **مش بيستخدم** الهيدرز دي، فغياب الأثر على DVWA مش دليل إن الكود شغال.
التحقق اتعمل على PilotLab (`127.0.0.1:8081`)، واللي بيبعت `Vary: User-Agent`:

```
status: 200
vary kept: 'User-Agent'
kept headers: ['cache-control', 'content-length', 'content-type', 'server', 'vary', 'x-cache']
```

قبل التعديل `vary` مكانش بيتحفظ خالص (مش في الـregex). **ده قبل/بعد حقيقي على
target مش DVWA.**

## 4. الـregression

مفيش. 21 → 21 و19 → 19، ونفس الـmodules في الاتنين.

## 5. الاختبارات

`tests/test_crawl_modes.py` — 5 اختبارات جديدة (`HeaderCaptureTests`):
- `test_repeated_header_keeps_every_copy`
- `test_cors_headers_are_captured`
- `test_repeated_redacted_header_never_leaks`
- `test_repeated_set_cookie_keeps_both_facts`
- `test_repeated_header_stays_bounded`

الملف كله: **39 اختبار OK**.

## 6. اللي فشل

- أول محاولة control طلعت `DatabaseError: database disk image is malformed` —
  الـbudget DB الافتراضي تالف (الفخ المعروف). اتصلح بـ`UDJAT_BUDGET_DB` خاص.
- أول محاولة قراءة الجلسة: `jar_for` بيرجّع **string** (`security=low; PHPSESSID=…`)
  مش dict — فتحت `AttributeError` بعدين `ValueError`. اتصلح باستخدامه كـ`Cookie` header.

### 6.1 انحدار أدخلته أنا، والـsuite لقطته

أول نسخة من حراسة D2 حطّت الشرط **جوّه** `reconcile_interrupted_scans()`.
والـsuite الكاملة (1658 اختبار) طلّعت فشلين:

```
FAIL: test_index_is_current                    ← معروف مسبقًا (PEP 701 / Python 3.11.9)
FAIL: test_running_rows_are_closed_at_startup   ← انحدار مني
      AssertionError: 0 != 2
```

السبب: `tests/test_crawl_modes.py` بيحط `UDJAT_DISABLE_RECONCILE=1` على مستوى
الـmodule، فالـflag بيسرّب لكل الاختبارات، والاختبار ده بينادي الدالة **مباشرة**
وكان بيتوقع 2 فلقى 0.

**الإصلاح:** الحراسة اتنقلت من جوّه الدالة لحافة النداء التلقائي في `create_app()`.
كده النداء التلقائي محمي، والنداء الصريح (الاختبار، أمر المشغّل) محافظ على
سلوكه الموثّق. تأكيد: `test_web_startup` + `test_crawl_modes` = **42 اختبار OK**.

**الدرس:** الحراسة العامة على مستوى الـmodule في الاختبارات بتمسّ اختبارات
مش بتاعتي. كانت هتتسجّل كـ"الـsuite فيها فشلين" بدل ما تتصلح.

**حالة الـsuite دلوقتي:** 1658 اختبار، فشل واحد (`test_index_is_current`، معروف
مسبقًا)، 1 skipped. الفشل التاني اتصلح.

## 7. اللي مش متأكد منه

- التغيير **متأكد** على PilotLab، و**غير مثبت** على DVWA (الهدف مش بيستخدمه).
  ده حد طبيعي، بس لازم يتقال بدل ما يتقدّم كـ"اتحقق".
- `access-control-expose-headers` و`access-control-allow-headers` لسه مش متأكدين
  على target حي — PilotLab مش بيبعتهم. الـunit test بيغطيهم بس.

## 8. تصنيف اللي لسه ناقص (مستوايا)

| module | التصنيف | ملاحظة |
|---|---|---|
| csrf | أداة | محتاج نصف B (`structural_tokens`) + نصفي (`endpoint_evidence`) |
| weak_id | **هدف + سياسة** | الكشف حقيقي عند low (`1..6`)، و`impossible` عشوائي → مسجّل في `phase-03/weak-id-finding.md` |
| csp | benchmark | `EXPECT` عايز `-Report-Only` والهدف مش بيبعته |
| javascript | مجهول | B |
| authbypass | أداة | bridge للـauthz — لسه |
| cryptography | مجهول | B |

## 9. اقتراح للـphase اللي بعدها

Phase 2 (نصفي): إضافة `cookies` و`signals` لـ`endpoint_evidence()` في
`app/crawl_modes.py`. **بمفرده مش هيحرك رقم** لأن `_response_tokens` مش بيقرأهم —
النصف اللي بيحرك الرقم في `app/playbook_engine.py` (ملك B) → CHANGE REQUEST.
معيار الخروج: الـprojection بيحمل المفتاحين (يتحقق من الـDB)، وصفر تغيّر في الأرقام.
