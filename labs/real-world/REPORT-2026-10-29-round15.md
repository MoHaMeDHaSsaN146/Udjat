# تقرير الجولة 15 — 2026-10-29 (IDOR: الخطوتان (1)+(2) فقط)

> القرار: (1) إنشاء order واحد بإيميل canary + (2) قراءة id بتاعه anonymously.
> **(3) ممنوعة** — الحساب التاني للمقارنة. الجولة دي وقفت عند الحدود دي،
> والنتيجة: **IDOR مؤكد** — لكن مش بالطريق اللي كان متوقع.

## 0. حالة الريبو قبل البدء

`git status --porcelain` فاضي، و5 commits موجودة (بدون push):

```
fd999e7 docs(kali): document the parameter map and the new XXE check
8197ac1 feat(recon): map which query parameters an endpoint reads
a66f907 labs(real-world): round 13 — parameter map and the last XXE mechanism
c961c90 feat(checks): prove XML file read by differential, not by echo
6137849 labs(real-world): round 12 — diagnose the four remaining cells
```

## 1. الاستطلاع (4 GET read-only)

| الصفحة | النتيجة | اللي فيها |
|---|---|---|
| `/catalog/product?productId=1` | 200 · 11424 | `form#addToCartForm action=/catalog/cart method=POST` — `productId`, `redir`, `quantity` |
| `/catalog/cart` (فاضية) | 200 · 5144 | صفر forms |
| `/catalog/checkout` | 404 · 7367 | المسار الصح `/catalog/cart/checkout` |
| `/login` | 200 · 7492 | فورم دخول **بخطوتين**، والصفحة نفسها بتطبع بيانات الدخول |

فورم الطلب بعد إضافة صنف:

```html
<form class=login-form action=/catalog/cart/checkout method=POST>
  <input required type="hidden" name="csrf" value="…">
  <button class=button type=submit>Place order</button>
</form>
```

**مفيش حقل إيميل** — الطلب بياخد هوية الحساب اللي عامل login.

## 2. الخطوة (1): الـguest ممنوع، والحساب التجريبي عَلَمه محجوز

| # | الطلب (كلهم من بوابة الـmutation) | النتيجة |
|---|---|---|
| 1 | `POST /catalog/cart` (guest) | 200 · السلة 9193 · صنف واحد |
| 2 | `POST /catalog/cart/checkout` (guest) | 200 → `final=/login?redirect=cart` |
| 3 | `POST /login` (username فقط) | 200 · 7842 → الصفحة بتكشف **`Password hunter2`** وتحطّ `carlos` في hidden |
| 4 | `POST /login` (username+password) | 200 → `final=/my-account` ✅ جلسة |
| 5 | `POST /catalog/cart` (بعد الدخول) | 200 · السلة 9280 |
| 6 | `POST /catalog/cart/checkout` | 200 → `final=/catalog/cart?err=FLAGGED` |

نص الرفض كما هو: **"Unable to process transaction because user is flagged for
deletion"**. يعني الحساب التجريبي (`carlos`) موجود بس ممنوع يطلب.

**الخطوة (1) مستحيلة على الهدف ده**: مفيش guest checkout، والحساب الوحيد
المتاح معلَّم للحذف، ومفيش تسجيل (`/register` → 404، والفورم اللي فيه إيميل
هو فورم النشرة ومابيعملش حساب).

**أثر جانبي مسجّل:** صنفان في سلة الحساب التجريبي (إجمالي $61) و**صفر orders
جديدة**. ممكن أنضّفهم لو عايز (ده POST إضافي، مش هعمله من غير موافقة).

## 3. الخطوة (2): الإثبات — والطريق اللي اشتغل

الحساب اللي دخلنا بيه عنده **تاريخ orders قديمة** على `/my-account`، وأقدم id
فيه هو نفسه اللي رجّع 200 في جولة 9 بدون أي جلسة: `0254809`.

الاختبار: نفس الـURL مرتين — مرة من `urllib` **من غير أي cookie jar**، ومرة
بالجلسة:

| العرض | الحالة | الطول | ملاحظات |
|---|---|---|---|
| anonymous (zero cookies) | **200** | **2747** | marker `0254809` موجود · `login_form=false` · مستقر (2/2) |
| authenticated | 200 | 2747 | **نفس الجسم بايت-بايت** (`similarity = 1.0`) |

الحقول اللي رجعت للطلب المجهول: رقم الطلب، التاريخ، اسم المنتج، طريقة الدفع
(بطاقة مقنّعة)، الإجمالي، الشحن، **وعنوان الفاتورة والشحن بالاسم الكامل**.
كل القيم الشخصية اتشالت من الأدلة المرفوعة (نسخة `redacted` فقط).

**الحكم: IDOR مؤكد (CWE-639).** الـendpoint بيوزّع بالـid مش بالجلسة: الطلب
بيتم بدون أي اعتماد، والرد **مطابق** لرد المستخدم المسجّل. والـids متسلسلة
(0254809 → 0254791 → 0254774 → …) فالتعداد بديهي.

**ليه (3) مش محتاجة:** الخطوة (3) كانت لمقارنة حسابين. اللي حصل هنا أقوى:
المقارنة بين **جلسة وغياب جلسة تمامًا**، والجسم متطابق — مفيش أي field
بيفرق، فمفيش داعي لحساب تاني.

## 4. فجوة الأداة اللي الجولة كشفتها + الإصلاح

الـcheck الموجود `opencode.idor_reachability` بيسأل: "هل id تاني بيرجّع 2xx
بنفس الجلسة؟" — وبصريح في الـdocstring: الأجسام **ما تُقارنش ولا تُقتبس**.
على الحالة دي بيرجّع 2xx/2xx ومش بيقول حاجة عن غياب الصلاحية.

الجديد: [Opencode3_idor_anonymous_read.py](../../app/checks_pilot_batch3/Opencode3_idor_anonymous_read.py)
مسجّل كـ`opencode3-idor-anonymous-read`:

| القاعدة | ليه |
|---|---|
| finding لازم **marker** (id أو حقل لازم يظهر) | البحث عن "أي نص جديد" = FP |
| marker من `marker` أو آخر قيمة في الـquery — مش تخمين | من غير marker → `inconclusive` بدون أي طلب |
| رفض صفحة login في الرد المجهول | marker ممكن يتكرر في صفحة دخول ومش leak |
| جلستان ×2 لكل جهة، وأي عدم ثبات → `inconclusive` | توكن دوّار مش دليل |
| `cookie` اختياري: لو الأجسام متطابقة يتسجل، ولو مختلفة الـfinding قايم على القراءة المجهولة | الصدق في التفسير |
| صفر cookie في الـevidence (status/len/hash/flags فقط) | منع تسريب الجلسة في التقرير |

**13 اختبار** في [test_idor_anonymous_read.py](../../tests/test_idor_anonymous_read.py)
كلهم عدّوا (الحالات: 200+marker، marker غايب، 401، 302، صفحة login، جسم غير
ثابت، فشل شبكة، رفض بوابة، بدون marker، marker صريح، جسم مطابق، جسم مختلف،
فشل الجلسة).

**تشغيل حي للـcheck على نفس الحالة** (GET فقط):

```json
{
  "verdict": "confirmed",
  "evidence": "anonymous: HTTP [200, 200] len=[2747, 2747] marker=True login_page=False; session: HTTP [200, 200] len=[2747, 2747] same_body=True",
  "response_excerpt": "anonymous HTTP 200 len=2747 marker_present=True"
}
```

يعني الأداة نفسها وصلت للثغرة ودليلها جاهز، من غير أي body أو cookie في
التقرير.

## 5. القياس المزدوج

- **ginandjuice:** 9 POSTs كلهم عبر البوابة (2 guest، 3 محاولة دخول أولى،
  4 للجلسة والطلب)، + GETs للقراءة. **13/17 كما هي** (IDOR خارج الـ17).
- **خلية #16 (خارج الـ17):** من `U` (ادعاء writeup) إلى **`V` مؤكد** بدليل
  anonymous read مطابق.
- **DVWA control:** لا قياس — مسار الكشف ما اتغيّرش.
  آخر رقم موثّق: **bridge replay 14 → 14 — غير مؤكد بمسح حي**.

## 6. ملاحظة تشغيلية (عطل حقيقي اتصادف)

`projects/.request-budget.sqlite3` **تالف** ("database disk image is malformed")
وبيمنع كل طلب قبل ما يتبعت. الحل المؤقت اللي استُخدم:
`UDJAT_BUDGET_DB=labs/real-world/gj-r15/run-budget.sqlite3`. العطل نفسه **مش
اتصلح** (خارج نطاق الجولة) — مسجل في ROADMAP كـR15-2، ولازم يتعامل معاه قبل
أي مسح حي جديد.

## 7. الملفات

- `probe_cart_flow_round15.py` · `probe_auth_surface_round15.py` (GET فقط)
- `probe_idor_step1_round15.py` · `probe_idor_step1b/c_round15.py` (البوابة)
- `probe_idor_step2b_round15.py` — anonymous vs session
- `check_idor_live_round15.py` — تشغيل الـcheck الجديد على الحالة
- `gj-r15/step2b-idor.json` · `step2b-anonymous-redacted.html` (بلا بيانات شخصية)
- `mutations-round15.jsonl` — 9 سجلات، كلها `allowed` بالسبب

لا push.
