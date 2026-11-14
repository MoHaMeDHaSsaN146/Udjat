# تصميم: gateway للـcollectors (G-39)

**الحالة:** معتمد كجولة منفصلة، أولوية منخفضة. **مش منفّذ.**
**السبب إنه منخفض الأولوية:** مفيش تغطية ضايعة دلوقتي — كل collector من
الأربعة له بديل بايثون شغال ومقاس.

---

## 1. المشكلة

أربعة collectors بيستخدموا httpx/nuclei، وكلهم بيطلعوا:

```
tool exited 126: BUDGET BLOCKED: adapter has no enforceable shared per-request transport
```

| Collector | الأداة | البديل الحالي | findings مقاسة |
|---|---|---|---|
| `tech_fingerprint` | httpx `-td` | `_probe` (urllib) | 3 |
| `live_hosts` | httpx | probe بايثون | 2 |
| `waf_detect` | wafw00f + httpx | probe بايثون | 1 |
| `js_analysis` | httpx + nuclei | استخراج بايثون | 5 |

الـgateway بيتبني جوّه `crawler.run` بس، فمفيش transport متّر للباقي.

---

## 2. البدائل

### أ) gateway لكل collector
كل collector يبدأ/يقفل الـgateway بتاعه.
- **ضد:** أربع دورات حياة، أربع نقاط فشل، وأربع مرات نفس منطق الحدود
  (exchanges/bytes/deadline). وسطح الـtransport بيتوسّع في أربع أماكن.

### ب) gateway واحد لكل سكان (موصى به)
`run_scan` يبدأ gateway واحد، يحطه في الـcontext (`gateway_proxy`)، ويقفله
في `finally`. الـcollectors بتقرأه من الـcontext.
- **مع:** دورة حياة واحدة، حدود واحدة، ونفس الـ`_declared_gateway()` اللي
  اتبنت في `1cb110b` بتشتغل زي ما هي.
- **ضد:** الـgateway هيبقى شغال طول السكان (مش طول الـcrawl بس) — لسه
  مقفول على 127.0.0.1 ومحدود بـexchanges/bytes/deadline، فمش سطح جديد
  مفتوح.

### ج) نسيبها زي ما هي
- **مع:** صفر مخاطرة، والبدائل شغالة.
- **ضد:** httpx/nuclei أسرع وأدق في البصمة، وnuclei بيعمل حاجات مفيش
  بديل ليها (templates).

**التوصية: (ب)** لو الجولة اتعملت.

---

## 3. لو اتعملت، بالترتيب

1. **`tech_fingerprint` أولًا** — أعلى قيمة، أقل مخاطرة (بيقرأ هيدرز بس).
2. قياس: عدد tech findings قبل/بعد، وزمن السكان، وعدد الـpermits.
3. **`live_hosts`** بعدها.
4. **`js_analysis`/`waf_detect`** أخيرًا (nuclei أثقل، ومحتاج مراجعة
   الـtemplates المسموحة).

---

## 4. المخاطر اللي لازم تتحقق قبل التنفيذ

| # | الخطر | التحقق |
|---|---|---|
| 1 | الـgateway يعيش أطول من السكان (listener مفتوح) | `finally` في `run_scan` + اختبار إنه بيتقفل |
| 2 | `gateway_proxy` في الـcontext يخلّي crawler يقبل gateway مش بتاعه | نفس `_points_at_gateway` — مطابقة تامة |
| 3 | httpx profile لسه بيطلب `live_verified` | قرار: httpx detection ولا transport؟ **لازم يتحدد قبل الكود** |
| 4 | استهلاك الـbudget يزيد فيأثر على collectors تانية | قياس permits قبل/بعد |

**النقطة (3) هي القرار الحقيقي:** httpx بيطلع بصمة (verdict خفيف)، فهل
يتعامل كـdetection (محتاج ملاحظة) ولا كـtransport (مفيش ملاحظة)؟
التعليق الحالي في الكود بيقول إنه محتاج ملاحظة — وده يتعارض مع فكرة
"gateway للـcollectors" لأن الـcollector مش هيقدر يسجّل ملاحظة حية لكل سكان.

**مش هنحل ده بالتخمين.** لما الجولة تبدأ، ده أول سؤال يتقرر.
