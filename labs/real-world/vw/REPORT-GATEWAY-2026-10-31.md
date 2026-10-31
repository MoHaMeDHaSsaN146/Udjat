# تقرير — دائرة الـgateway / live_verified

**التاريخ:** 2026-10-31 · **Commits:** `1cb110b` · `fa99f04` · `2173f45`
**القرار الكامل:** `docs/GATEWAY-ADMISSION.md`

---

## الحالة

| # | المعيار | الحالة |
|---|---|---|
| 1 | الـgateway بيبدأ (`metered gateway on ...`) | ✅ **محليًا** · ⛔ على Kali |
| 2 | `gateway stats` بـ`exchanges > 0` | ✅ **محليًا** (3) · ⛔ على Kali |
| 3 | مفيش `BUDGET BLOCKED` | ✅ **محليًا** · ⛔ على Kali |
| 4 | `crawler-gateway.jsonl` فيه سطور | ✅ **محليًا** (3 سطور `ok`) · ⛔ على Kali |

**الكالي مش قابلة للوصول** — مش الأداة واقفة بس:

```
ping 192.168.1.15  →  Reply from 10.99.6.14: Destination net unreachable
ports 22/80/443/8000/8080  →  ConnectionRefused
katana/hakrawler/httpx على جهاز Windows  →  NOT FOUND
```

يعني مفيش مكان أشغّل فيه سكان حقيقي دلوقتي. **مش هخترع أرقام.**

---

## اللي اتحقق بتشغيل فعلي (loopback، مش محاكاة)

```
gateway: http://127.0.0.1:50218
exchanges=3 bytes=57 refused_scope=0 refused_budget=0 limited=0 errors=0
permits 3/3 | audit lines 3
no declaration      -> blocked: True
this gateway        -> blocked: False
another loopback    -> blocked: True
```

3 طلبات HTTP حقيقية عبر الـgateway، كلها رجعت الجسم المتوقع، كل واحدة
أخدت permit وقفلته، وكل واحدة كتبت سطر audit بـ`outcome=ok`. وأمر katana
بنفس شكل الـcrawler **اتقبل من غير أي ملاحظة قبول حي**.

---

## إصلاحان، والتاني طلع من القياس

**1) `1cb110b` — كسر الدائرة:** `budget_blocked` كان بيشترط
`live_verified` على كل أداة. للـcrawler الملاحظة كانت بتتكسب بس بتشغيل
عبر gateway، والـgateway ما كانش بيبدأ غير بملاحظة. دلوقتي:
- **detection tool** (sqlmap/dalfox/commix/smuggler) → محتاج الملاحظة (زي ما هو).
- **crawler** (katana/hakrawler) → الـtransport المتحقق هو الدليل.

**2) `fa99f04` — التشديد:** أول نسخة قبلت أي loopback لو مفيش gateway
معلن. القياس كشفها فورًا (`http://127.0.0.1:1` عدّى). بقى: **مفيش إعلان
⇒ مفيش قبول**، والـcrawl ما بيبدأش الـgateway إلا جوه run context (نفس شرط
الإعلان).

---

## أثر على أرقام الجولات السابقة

- أي `partial` سببه `BUDGET BLOCKED` **هيختفي** لما Kali ترجع.
- أرقام التغطية هتزيد، ولازم **تتقاس من جديد** — مش تتقارن بجولات الـfallback.
- `--accept-live` للـdetection tools **مفيش تغيير**، و`--dump-all` لسه مرفوض حتى معاها.
- ملاحظة `120/120 exchanges relayed` القديمة لسه صحيحة، بس **بقت غير لازمة**.

---

## اللي محتاج منك

1. **وصول لـKali** (الشبكة الحالية `10.99.6.x` مش شايفة `192.168.1.15`).
2. لما ترجع: restart + سكان، وأنا أتحقق من المعايير الأربعة على الهدف
   وأسجّل الأرقام الجديدة.

## ملاحظات أمانة

- **`GateDiagnosticTest`**: اختبارين بيفشلوا على جهاز Windows ده بسبب
  `platform.machine()` مع `subprocess` متحاكي — **موجودين قبل تعديلي**
  (اتأكدت بـ`git stash`: 13 اختبار، 2 errors).
- **زمن الـsuite**: 215 اختبار في 647 ثانية مقابل 192 في 92 ثانية قبلها.
  مش مقيس السبب؛ الأرجح probe حقيقي بtimeouts في `test_adapters`. مسجّل
  كملاحظة مش كاستنتاج.
- **`iis-shortname-enum`** (من جولة سابقة) لسه بيطلع اقتراحين لنفس الادعاء.
