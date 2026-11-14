# تقرير الجولة 18 — 2026-10-29 (الطلبان المعتمدان + الحالة النهائية للـ17)

> طلبك: (1) `POST /login` بـ`redirect=https://udjat.invalid/x`، و(2)
> `POST /catalog/product/stock` بكوكي فيه `'` + مرجعي. كل طلب عبر بوابة
> الـmutation، وبعدهم تقرير شامل للحالة النهائية.
>
> **النتيجة بصراحة:** (1) **غير مؤكد** — الـsink ما اتنفّذش لأن إكمال الدخول
> نفسه مكسور حاليًا (500)، مش لأن الـredirect آمن. (2) **صفر إشارة** —
> والأهم: اكتشفت إن استجابة الـstock **عشوائية**، فأي "فرق" من قياس واحد
> كان هيكون FP.

---

## 1. الـopen redirect على `/login` — غير مؤكد (والسبب مش "آمن")

### 1.1 اللي اتعمل بالترتيب

| # | المحاولة | النتيجة | الحكم |
|---|---|---|---|
| 1 | GET + POST بدون cookie jar | `400 Invalid CSRF token` — **حتى للـcontrol`/admin`** | العيب في الـharness، مش في القيمة |
| 2 | GET + POST مع cookie jar | step1 **200** للـ`/admin` والـabsolute | التوكن مربوط بكوكي `session` |
| 3 | step2 بـ`carlos`/`hunter2` (مرتين) | **500 Internal Server Error** (21 بايت) | الحساب التجريبي مش قابل للدخول |
| 4 | step2 بـuser جديد + `hunter2` | **200** + `Invalid username or password.` | مفيش إنشاء حساب من خطوة الاسم |
| 5 | step2 تاني بـuser جديد | **200** + صفحة الدخول **والـredirect محفوظ في hidden** | مفيش `Location` خالص |

### 1.2 الدليل الخام

- قيمة `redirect` بتوصل GET → hidden input في الخطوتين (round 17: mutation
  مفيش، HTML-escaped للرموز). المطلق و`//host` **بيتقبلوا كقيمة**.
- **ولا مرة** ظهر `Location` في أي رد. كل الردود 200 (صفحة/خطأ فورم) أو 500.
- step2 بيدي `Invalid username or password` — يعني المسار نفسه شغال،
  الاعتماد مش موجود.

### 1.3 ليه الاعتماد مش موجود (سياق مهم)

في **جولة 15** نفس الدخول `carlos`/`hunter2` نجح ورجع `/my-account`، لكن
الـcheckout وقتها اترفض بـ**"user is flagged for deletion"**. يعني الحساب
التجريبي كان معلَّم للحذف، والنهارده الدخول بيه بيرجع 500 — الحساب غالبًا
اتشال/اتقفل. **ده تغيّر في حالة الهدف، مش استنتاج.**

### 1.4 الحكم والخطوة المقترحة

**open redirect: غير مؤكد.** الـsink (الـ`Location` بعد login) ما اتنفّذش
ولا مرة، فمفيش دليل إثبات ولا نفي. **مش هسجّلها finding ولا هقول إنها
"مقفولة"** — مسجّلة كـ"محجوبة باعتماد صالح".

لو عايز حسمها، محتاج **حساب شغال** (تسجيل من `/register` لو متاح، أو حساب
من عندك). عندها: GET `/login?redirect=https://udjat.invalid/x` → POST
الخطوتين → قراءة `Location`. سطر واحد في التقرير يكفي.

---

## 2. SQLi عبر session cookie على `POST /catalog/product/stock` — صفر إشارة

### 2.1 الأذرع (نفس الجسم `69` بايت، `Content-Type: application/xml`)

| الذراع | الكوكي | الحالة | الجسم |
|---|---|---|---|
| control | بدون | 200 | `421` |
| clean | `session=<32>` | 200 | `421` |
| quote | `session=<32>'` | 200 | `134` |
| null+quote | `session=<32>%00'` | 200 | `189` |

الوهلة الأولى: `quote` و`null+quote` **مختلفين** عن الـcontrol → يبان إشارة.
**ده اللي كان هيكون FP.**

### 2.2 قياس التكرار (الخطوة اللي أنقذت الحكم)

نفس الطلب 3 مرات لكل ذراع:

| الذراع | النتائج |
|---|---|
| بدون كوكي | `56` · `486` · `56` |
| clean | `189` · `246` · `189` |
| quote | `773` · `56` · `773` |

**الاستجابة عشوائية** (أرقام مخزون مختلفة عبر الـbackends)، فمفيش فرق ذو
معنى. صفر `SQLSTATE`/`syntax error`، صفر 5xx، صفر تغيّر في الشكل.

**الحكم: صفر إشارة** — الادعاء (Burp Tentative) **مش مدعوم** على هذا
المسار. الفرق اللي ظهر في §2.1 كان ضوضاء، ولولا قياس التكرار كان اتسجّل
finding كاذب.

### 2.3 درس قياس عام (اتسجّل، مش اتصلّح في الأداة)

`/catalog/product/stock` بيرجع **رقم مخزون غير حتمي**. أي check مستقبلي
بيعمل differential على endpoint زي ده لازم **baseline متكرر** الأول؛ وإلا
الفرق الطبيعي هيتقرأ كإشارة. الـquote checks الحالية بتقارن status/خطأ SQL
(مش أرقام)، فمش متأثرة — بس ده بند لـROADMAP: "differential needs a
variance gate".

---

## 3. سجل الـmutation (30 طلب، كلهم مسموحون ومسجّلون)

| المسار | العدد | الغرض |
|---|---|---|
| `POST /login` | 17 | محاولات إكمال الدخول (CSRF/جلسة/اعتماد) |
| `POST /catalog/product/stock` | 13 | 4 أذرع + 9 تكرار للتحقق من التباين |

كل سطر فيه: الوقت، الميثود، الـURL، السبب، حجم/هاش الجسم، القرار
(`allowed`) وليه. الملف: [`mutations-round18.jsonl`](mutations-round18.jsonl).
مفيش أي طلب على هدف تاني، ومفيش أي طلب mutation خارج البوابة.

**أثر جانبي:** محاولات الدخول أنشأت/لمست جلسات demo فقط؛ مفيش order ولا
حساب جديد اتأكد إنه اتعمل (كل المحاولات رجعت invalid/500).

---

## 4. الحالة النهائية للـ17 خلية (+الخلايا الجديدة)

| # | الخلية | الحالة | الدليل / السبب |
|---|---|---|---|
| 1 | `/` request URL override | ✅ مغطاة | `X-Original-URL` → 200 مع `<h1>Users` (round 11) |
| 2 | `/blog` prototype pollution | ✅ مغطاة | `Object.prototype.<canary>` من object جديد، 3/3 |
| 3 | `/blog` CSTI | ✅ مغطاة | `{{1337*7}}` → `9359` في DOM حي، 3/3 |
| 4 | `/blog` DOM XSS | ✅ مغطاة | `javascript:` URL اتنفذ بعد كليك، 3/3 |
| 5 | `/blog` DOM open redirect | ✅ مغطاة | navigation لـ`*.udjat.invalid`، 3/3 |
| 6 | `/catalog` base64 | ❌ محجوبة بمعلومة | 70 اسم × وضعين على `/catalog`، صفر فك base64؛ صفر `atob/btoa` في كل JS |
| 7 | `/catalog` CSTI | ✅ مغطاة | `category`، 3/3 |
| 8 | `/catalog` reflected XSS | ✅ مغطاة | `searchTerm=test\' ;alert(1)//` كسر الـstring |
| 9 | `/catalog` DOM data manipulation | ✅ مغطاة | sink `input.value`، 3/3 |
| 10 | `/catalog` header injection | ✅ مغطاة | `X-Udjat-Injected: 1` في الرد |
| 11 | `/catalog` link manipulation | ⚠️ غير قابلة للإثبات | كل مسارات `href` بترمّز/تهرّب؛ مفيش cross-origin (round 12) |
| 12 | `/catalog` SQLi | ✅ مغطاة | `category'` → 500، true/false differential 6/6 |
| 13 | XXE `/catalog/product/stock` | ⚠️ مقفولة بدليل | الكيانات الداخلية بتتوسّع، الخارجية لفراغ؛ الحسم النهائي محتاج **OAST** |
| 14 | `/catalog/subscribe` XSS | ❌ مرفوضة بدليل | JSON + `textContent`؛ الرد ما بيرجعش HTML |
| 15 | `/login` reflected XSS | ✅ مغطاة | `username=';alert(...)//'` → تنفيذ فعلي (round 11) |
| 16 | `/login` DOM data manipulation | ✅ مغطاة | `usernameInput.value = username` بنفس الحمولة |
| 17 | AngularJS 1.7.7 vulnerable dep | ✅ مغطاة | `js_versions` 3/3 + CVE-2020-7676 (runtime، على Kali) |

**13 مغطاة · 2 غير مؤكدة/مقفولة بدليل (#11، #13) · 1 مرفوضة (#14) · 1 محجوبة بمعلومة (#6).**

### خلايا خارج الـ17

| الخلية | الحالة | ملاحظة |
|---|---|---|
| IDOR `/order/details?orderId=` | ✅ **مؤكدة** | قراءة anonymous مطابقة للجلسة (round 15) + check جديد `opencode3-idor-anonymous-read` |
| Open redirect عبر `/login?redirect=` | ⚠️ **غير مؤكدة** | sink ما اتنفّذش: إكمال الدخول 500/اعتماد غلط (هذه الجولة) |
| SQLi عبر session cookie | ❌ **صفر إشارة** | 4 أذرع + تكرار؛ الاستجابة عشوائية أصلًا (هذه الجولة) |
| Missing headers (CSP/XCTO/Referrer) | observation | مش findings |

---

## 5. القياس المزدوج

- **ginandjuice:** لا تغيير في كود الكشف هذه الجولة — **13/17 كما هي**،
  وكل الأدلة الجديدة سلبية (وهذا هو المطلوب تسجيله، مش إخفاؤه).
- **DVWA control:** **bridge replay 14 → 14 — غير مؤكد بمسح حي**. مفيش
  تشغيل حي في هذه الجولة (الجولة دي POSTs على ginandjuice فقط).

---

## 6. FX3 "الفعلي" على Kali — **لم يُشغَّل من هنا**

حاولت التحقق من الوصول: `192.168.8.49:8000` **مقفول** من هذا الجهاز الآن،
والـdashboard مالوش endpoint لتنفيذ أوامر (تحقق `app/web.py`). يعني تشغيل
`python -m app.browser` لازم يكون **على Kali نفسه** — مش هدّعي إني شغّلته.

**الأمر (KALI-SETUP §4.3-ج) — ينفَّذ من جذر الريبو على Kali بعد
`pip install playwright` و`playwright install chromium`:**

```bash
$PY -m app.browser --url https://ginandjuice.shop/catalog \
  --allow-host ginandjuice.shop \
  --set detectors.dom_xss=false --set detectors.csti=false \
  --set detectors.prototype_pollution=false --set detectors.dom_redirect=false \
  --set detectors.dom_manipulation=false --set detectors.dom_data_manipulation=false \
  --set detectors.link_manipulation=false --set detectors.js_versions=true \
  --set runs.confirmations=3 --set pacing.delay_ms=1000 --set pacing.max_rps=1 \
  --set pacing.max_pages=4 --set timeouts.settle_ms=2500 \
  --json labs/real-world/browser/kali-gj-fx3.json \
  --md labs/real-world/browser/kali-gj-fx3.md
```

**المتوقع:** `findings=1` — AngularJS **1.7.7** مقروء من الـruntime، مربوط
بـ`CVE-2020-7676` (affects `<1.8.0`)، و`3/3` ثبات.

**إزاي أعرف إنه نجح:** الـstdout فيه سطر finding واحد بـ`source: runtime`
واسم الإصدار `1.7.7`، والـJSON فيه `"confirmations": 3`. لو ظهر finding
للـReact 18.2.0 يبقى الـCVE DB اتعدّلت بالغلط. لو صفر findings: ابعتلي
الـJSON والـlog وأنا أقولك هل ده detector bug ولا الصفحة مش بتحمّل
Angular في الوقت المتاح.

---

## 7. الملفات

- `probe_open_redirect_login_round18.py` · `probe_redirect_variants_round18.py`
  · `probe_redirect_finish_round18.py` · `probe_redirect_session_round18.py`
- `probe_cookie_sqli_post_round18.py`
- `gj-r18/open-redirect-session.json` · `cookie-sqli-post.json`
  · `redirect-variants.json` · صفحات HTML الخام للفورم
- `mutations-round18.jsonl` (30 سجل)

**ملاحظة أمانة:** `probe_redirect_finish_round18.py` و`probe_redirect_variants`
كانوا محاولات فاشلة بسبب regex/كوكي — محفوظين زي ما هم عشان المسار يبقى
قابل للمراجعة، مش عشان يتنسخوا.

---

## 8. اللي لسه محتاج قرارك

1. **open redirect:** حساب شغال واحد (أو تسجيل) لو عايز نحسمها — مش هخمّن.
2. **#13 XXE:** محتاج **OAST** (Burp Collaborator أو interaktor) لتأكيد قراءة
   ملف/OOB. قدرة الأداة مش موجودة، والحل المقترح: responder محلي + URL
   خارجي مسجّل، وده محتاج دومين/سيرفر تحت إيدك.
3. **#6 base64:** لو عندك writeup بيسمّي البارامتر، ابعت الاسم وأنا أثبته.
   غيره محجوبة بمعلومة.
4. **#11 link manipulation:** التعريف الرسمي أوسع من cross-origin؟ لو
   PortSwigger بيعدّ حقن query في رابط same-origin كفئة، ده تغيير في تعريف
   الـdetector — قرارك.

لا push.
