# تقرير الجولة 15 — 2026-10-29 (IDOR: الخطوتين المسموح بيهم فقط)

> القرار: موافقة على (1) إنشاء order واحد بإيميل canary و(2) قراءة id بتاعه
> anonymously. **بدون** (3) — الحساب التاني للمقارنة. الجولة دي وقفت عند
> الحدود دي بالظبط، والنتيجة إن (1) **مش قابلة للتنفيذ** من غير جلسة
> مصادَق عليها — والسبب مقاس مش مفترض.

## 0. التأكد من حالة الريبو قبل البدء

`git log` (بدون push) + شجرة نظيفة:

```
fd999e7 docs(kali): document the parameter map and the new XXE check
8197ac1 feat(recon): map which query parameters an endpoint reads
a66f907 labs(real-world): round 13 — parameter map and the last XXE mechanism
c961c90 feat(checks): prove XML file read by differential, not by echo
6137849 labs(real-world): round 12 — diagnose the four remaining cells
```

`git status --porcelain` فاضي. الملفات الأربعة الأساسية موجودة على القرص
(`app/param_map.py`, `app/checks_pilot_batch3/Opencode3_xxe_file_read.py`,
`tests/test_param_map.py`, `tests/test_xxe_file_read.py`).

## 1. الاستطلاع (read-only) — التدفق الحقيقي

| الصفحة | النتيجة | اللي فيها |
|---|---|---|
| `/catalog/product?productId=1` | 200 · 11424 | `form#addToCartForm action=/catalog/cart method=POST` — `productId=1`, `redir=PRODUCT`, `quantity=1` |
| `/catalog/cart` (فاضية) | 200 · 5144 | صفر forms — "Your cart is currently empty" |
| `/catalog/checkout` | **404** · 7367 | المسار مش موجود؛ الـcheckout على `/catalog/cart/checkout` |
| `/order/details?orderId=0254809` | 200 · 2747 | (الـid ده من writeup منشور، **مش بتاعنا** — ماقرأناش محتواه) |

الصفحة بعد إضافة صنف كشفت فورم الطلب:

```html
<form class=login-form action=/catalog/cart/checkout method=POST>
  <input required type="hidden" name="csrf" value="HRa5…">
  <button class=button type=submit>Place order</button>
</form>
```

**ملاحظة مهمة:** الفورم **مفيهوش حقل إيميل**. يعني "إنشاء order بإيميل canary"
مش حاجة الفورم بيطلبها — الطلب بياخد بيانات الحساب اللي عامل login.

## 2. الخطوة (1) — اللي حصل بالظبط

| # | الطلب | البوابة | النتيجة |
|---|---|---|---|
| 1 | `POST /catalog/cart` · `productId=1&quantity=1&redir=PRODUCT` | طبع الطلب والسبب ووافق | **200** · السلة بقت 9193 بايت · صنف واحد · كوكيز: `session`, `AWSALB` |
| 2 | `GET /catalog/cart` | GET | 200 · توكن csrf جديد |
| 3 | `POST /catalog/cart/checkout` · `csrf=<الجديد>` | طبع الطلب والسبب ووافق | **200** لكن `final_url=https://ginandjuice.shop/login?redirect=cart` · 1683 بايت · نص الصفحة "Login … Username carlos … Log in" |

الخلاصة المقاسة: **الـguest checkout ممنوع**. الطلب الوحيد اللي اتعمل في الجولة
(إضافة صنف للسلة) مش order، والـcheckout اترفض بتحويل لصفحة الدخول.

كل طلب mutation اتطبع له تأكيد (method + URL + السبب + حجم الجسم) قبل الإرسال،
والاتنين مسجلين في `mutations-round15.jsonl` (2 سجلات، decision=allowed).

## 3. ليه (1)+(2) مش كفاية لإكمال الإثبات

1. الـcheckout محتاج جلسة مصادَق عليها. من غيرها مفيش order، ومن غير order
   مفيش `orderId` بتاعنا → الخطوة (2) مالهاش هدف.
2. الفورم مابياخدش إيميل، فالطلب بياخد هوية الحساب اللي داخل. يعني "إيميل
   canary" مش ممكن يتحقق إلا بواحدة من اتنين:
   - **تسجيل حساب جديد** بالإيميل الـcanary (POST /register أو ما يعادله) —
     mutation مش داخلة في الموافقة، أو
   - **تعديل إيميل حساب موجود** — mutation على بيانات حساب، وده أبعد عن الموافقة.
3. لو استخدمنا حساب الـlab المنشور (`carlos` / `hunter2` — من توثيق ZAP
   الرسمي) فالطلب هيتسجل على حساب `carlos`، والدليل هيبقى "قراءة order
   بتاع carlos anonymously". ده إثبات IDOR صحيح، لكنه **مش** نفس الـcanary
   المتفق عليه، ومحتاج موافقة على **login** كطلب state-changing.

## 4. اللي محتاج قرارك فيه (اختيار واحد)

| الخيار | الطلبات المطلوبة | الدليل الناتج |
|---|---|---|
| **A** (login بحساب الـlab المنشور) | `POST /login` مرة (`carlos`/`hunter2`) → `POST /catalog/cart` → `POST /catalog/cart/checkout` → `GET /order/details?orderId=<id>` بدون كوكيز | وصول anonymous لبيانات order مش بتاعنا |
| **B** (حساب canary) | `POST` تسجيل حساب `udjat-canary@example.invalid` → نفس التسلسل | نفس الدليل + الـcanary إيميل فعلي في الرد |
| **C** (إغلاق الخلية) | صفر طلبات زيادة | IDOR تفضل "محجوبة بالمصادقة" في التقرير |

**مش هعمل أي واحدة منهم قبل ردك.** مفيش أي حاجة تانية في الجولة دي اتنفذت.

## 5. القياس المزدوج

- **ginandjuice:** طلبان mutation (سلة + checkout)، صفر requests على أي endpoint
  تاني. مفيش تغيير في عدد الخلايا: **13/17**.
- **DVWA control:** لا قياس — صفر كود اتغيّر في الجولة دي.
  آخر رقم موثّق: **bridge replay 14 → 14 — غير مؤكد بمسح حي**.

## 6. الملفات

- `probe_cart_flow_round15.py` (4 GET) → `gj-r15/cart-flow.json` + صفحات HTML
- `probe_idor_step1_round15.py` (POST سلة + GET) → `step1-*.html`
- `probe_idor_step2_round15.py` (GET csrf + POST checkout + لا شيء بعدها)
- `gj-r15/step2-checkout.json` — التحويل لصفحة الدخول هو الدليل
- `mutations-round15.jsonl` — سجلا البوابة

لا push.
