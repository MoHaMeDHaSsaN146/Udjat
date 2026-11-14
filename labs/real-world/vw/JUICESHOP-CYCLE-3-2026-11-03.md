# Juice Shop — الدورة 3 (2026-11-03)

تكملة لـ`JUICESHOP-CYCLE-1` و`-2` (الوكيل السابق).

## 0. حالة البيئة

| العنصر | الحالة |
|---|---|
| أداة Udjat | **شغالة** على `192.168.8.57:8000` — كانت شغالة قبل ما أبدأ |
| Juice Shop | **شغالة** على `http://192.168.8.51:3000` |
| قاعدة الفايروول `Udjat JuiceShop 3000` | موجودة ومفعّلة (مش أنا أضفتها) |

**اللي كان واقف هو Juice Shop مش الأداة.** الأداة كانت مستجيبة طول الوقت.

## 1. إعادة تشغيل Juice Shop

البناء كان ممسوح (`build/` و`frontend/dist`). أعدت `npm run build:server`.

**الواجهة (Angular) مش مبنية** — ملفات غلاف أدنى عشان السيرفر يقبل يشتغل:

```
frontend/dist/frontend/{index.html,styles.css,main.js,polyfills.js}
frontend/dist/frontend/assets/private/threejs-demo.html
frontend/dist/frontend/assets/public/images/{JuicyBot,JuicyChatBot,chatbotAvatar,hackingInstructor}.png
frontend/dist/frontend/assets/public/videos/owasp_promo.vtt
```

**ده harness مش بناء حقيقي** — الـAPI كامل، الواجهة مش موجودة. أي قياس على
الواجهة نفسها غير صالح.

### أخطاء التشغيل بالترتيب
1. `Required file index.html is missing` → المسار الصح `frontend/dist/frontend/`
   مش `frontend/dist/`.
2. `Exiting due to unsatisfied precondition` → نفس السبب.
3. `Error: No persisted product found!` → قاعدة نصف مزرعة، بسبب قتلي نسخ
   متعددة أثناء الزرع. الحل: حذف القاعدة وتشغيل **نسخة واحدة** بدون قطع.
4. `ENOENT threejs-demo.html` ثم `JuicyChatBot.png` → أصول ناقصة.
5. `Server listening on port 3000` ✅

**تصحيح ذاتي:** أول انطباع إن السيرفر "بيعلّق" كان غلط — `datacreator` بياخد
وقت، وكنت بقتل العملية قبل ما تخلص فبقت القاعدة نصف مزرعة.

## 2. المهمة #1 — `_SplitResultBase` (مُصلَح ومقاس)

### التشخيص
الرسالة لوحدها بلا فايدة، والـtraceback في run log على جهاز تاني. أضفت
للـwrapper إنه يبلّغ **ملف:سطر** آخر إطار في حدث السكان:

```
_SplitResultBase.__new__() missing 4 required positional arguments:
'netloc', 'path', 'query', and 'fragment' (at services.py:248)
```

### السبب
`app/services.py::_declared_url` — أُضيفت في إصلاح البورت بالدورة 1:
```python
return urlsplit(url).__class__(
    (base_parts.scheme, authority, parts.path, parts.query,
     parts.fragment)).geturl()      # ← 5 حقول كـtuple واحد
```
`SplitResult` بياخد **5 وسائط موضعية**. كل نداء بيرمي.

`crawl_modes` بينادي الدالة لكل endpoint على الـroot host → كل سكان على بورت
غير افتراضي كان بيموت، والمقارنة anon/auth عمرها ما اشتغلت. **ده اللي كان
بيمنع المهمة #3 من الأساس.**

### قبل/بعد (نفس الهدف، نفس الـcollectors)

| | `crawl_modes` | السكان |
|---|---|---|
| قبل | **error** `_SplitResultBase…` | `partial` |
| بعد | findings=0 · **done** | **`done`** |

`crawl_modes` بيرجّع 0 findings بالتصميم — الدليل بيتعلّق على الـendpoints.

### الاختبارات
`DeclaredUrlTests`: البورت بيفضل بعد إعادة الكتابة · هوست تاني ما بيتلمسش.
**مثبت**: بترجيع السطر القديم التست بيفشل (1 error).

**Commit:** `376b0ec`

## 3. ملاحظة على قيد mutation

الدورة 1 كتبت "POST/mutation work is authorized for this environment".
**مش معتمد في تعليمات المشغّل الحالية**: القاعدة عنده "ممنوع أي mutation على
أي هدف حي من غير إذن صريح لكل حالة". هكمل GET-only.

## 4. مفتوح (بالترتيب)

| # | البند | الحالة |
|---|---|---|
| 2 | XSS — الدورة 2 أثبتت إن الثلاثة FP (مفيش انعكاس) | محتاج بحث عن مرشح حقيقي |
| 3 | authz آلي (دليل فرق رد فعلي) | **مفتوح الآن** — crawl_modes بيشتغل |
| 4 | SQLi context — `q` مؤكد يدويًا بس مفيش match | quote-probe واحد حاليًا |
| — | `js_analysis` BUDGET BLOCKED (SPA) | محجوب |
| — | `/redirect?to=` و`/api-docs/` مش بيتسجلوا | مفتوح |
| — | الواجهة مش مبنية (harness) | قيد بيئي |
