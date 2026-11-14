# GAP ANALYSIS — ginandjuice.shop (جولة 9، الجزء الثاني)

**المقارنة:** الحقيقة الأرضية (`GROUND-TRUTH-GINANDJUICE.md`) ضد آخر قياس
(`gj-r8-final`: 3 suggestions + 11 js_sink) ثم ضد `gj-r9-fx1` بعد إصلاح FX1.

**تصنيف الطريق:** `A` قابل للإصلاح read-only · `B` محتاج إذن POST/mutation ·
`C` محتاج تقنية غير موجودة (browser/OAST) · `D` خارج النطاق/غير مؤكد.

| # | الخلية | الأداة قبل | التصنيف | ملاحظة |
|---|---|---|---|---|
| 1 | `/` Request URL override | **gap** | **A (FX2)** | اتأكد حي: `X-Original-URL: /admin` → 200/7293 مع `<h1>Users`، و`/admin` → 403 |
| 2 | `/blog` prototype pollution | gap | C/A | `js_sink` لقى `location-assign` على `/blog`، والسلسلة static مؤكدة (`deparam`+`searchLogger`) — كاشف static ممكن، لكنه يحتاج تصميم |
| 3 | `/blog` CSTI | gap | **C** | Angular client-side؛ محتاج browser |
| 4 | `/blog` DOM XSS | gap | **C** | نفس السلسلة؛ تأكيد التنفيذ محتاج browser |
| 5 | `/blog` DOM open redirect | gap | **C** | browser |
| 6 | `/catalog` Base64 param | gap | D | مش فئة ثغرة بذاتها؛ observation |
| 7 | `/catalog` CSTI | gap | **C** | browser |
| 8 | `/catalog` reflected XSS | ✅ dalfox | **TP مؤكد** | اتأكد read-only: `\'` بيكسر الـstring (`var searchText = 'test\\';alert(1)//';`) |
| 9 | `/catalog` DOM data manipulation | gap | **C** | browser |
| 10 | `/catalog` header injection | gap | A/B | بروب CRLF بسيط سلبي؛ يحتاج معرفة param + POST محتمل |
| 11 | `/catalog` link manipulation | gap | **C** | browser |
| 12 | `/catalog` SQLi (`category`) | **gap** | **A (FX1)** | `Accessories'` → 500؛ الأداة ما كانتش بتعمل queue لأن `category` <select> |
| 13 | `/catalog/product/stock` XXE | gap | **B** | POST واحد مسموح اتجرّب: 200 والجسم `129` — **غير قاطع** لقراءة الملف؛ محتاج محاولة تانية/انعكاس |
| 14 | `/catalog/subscribe` XSS | gap | **D** | POST واحد مسموح: 200 JSON `{coupon,email}`، والعميل بيرندر بـ`textContent` → الأرجح safe (يتوافق مع Escape) |
| 15 | `/login` reflected XSS | gap | B/C | الـcanary ما انعكسش؛ الـparam/sink غير معروفين من المصادر |
| 16 | `/login` DOM data manipulation | gap | **C** | browser |
| 17 | Angular 1.7.7 vulnerable dep | gap (11 js_sink بس) | **A (FX3)** | محتاج جرد إصدارات JS — مش متعمل في الجولة |
| +1 | X-Original-URL auth bypass | gap | **A (FX2)** | نفس #1، لكن كـfinding أمني مش "technique" |
| +2 | IDOR `/order/details` | — | **D** | 200 بدون auth (متأكد)، لكن غير معلَن كثغرة |
| +3 | SQLi عبر session cookie | — | D | Burp Tentative فقط، مش في الجدول |
| +4 | Missing headers (HSTS/CSP/…) | HSTS فقط (transport-hygiene) | A | CSP/XCTO/Referrer مش بيتقالو — observations |
| +5 | CSRF token absence (ZAP) | — | D | الرسمي ينفي؛ الـalert generic |

## ملخص الفجوة

- **17 خلية رسمية:** الأداة بتغطي **1** (reflected XSS على `/catalog`) — وده
  TP مؤكد بعد التحقق. **16 gap**.
- **قابل للإصلاح read-only الآن:** 3 (SQLi `category`، route override، JS versions).
- **محتاج إذن POST:** 2 (XXE تأكيد، header injection احتمالًا).
- **محتاج browser/OAST:** 8 (كل الـDOM/CSTI/link manipulation).
- **غير مؤكد/خارج النطاق:** 3 (IDOR، SQLi cookie، base64 observation).

## نتائج الـPOSTs المسموحة (مرة واحدة لكل واحد)

| الطلب | النتيجة | الحكم |
|---|---|---|
| `POST /catalog/subscribe` JSON بإيميل `.invalid` | **200** · `{"coupon":"…","email":"udjat-groundtruth@example.invalid"}` | تم إنشاء اشتراك واحد بإيميل وهمي (المسموح). الرد JSON والعميل `textContent` → **لا XSS في المسار ده**؛ الخلاف مع الجدول الرسمي يميل لصالح Escape |
| `POST /catalog/product/stock` XML XXE → `/etc/hostname` | **200** · الجسم `129` | **غير قاطع**: مفيش دليل إن محتوى الملف اترجع. محاولة واحدة بس — مفيش إعادة |

**مفيش أي مؤشر mutation غير متوقع** (الاتنين ردوا 200، مفيش أثر جانبي ظاهر).

## الإصلاحات المنفذة في الجزء الثالث

| # | الإصلاح | الملف | تست | قياس |
|---|---|---|---|---|
| **FX1** | إشارة quote موجبة: 5xx/SQL error ⇒ queue لـsqlmap على أي query param (حتى `<select>`) | `app/scan.py` | `tests/test_quote_error_signal.py` (7) | ginandjuice: +1 sqlmap على `/catalog?category` (TP) |
| FX2 | route override / header spoofing | — | — | **متعملش** — محتاج تصميم probe عام (control path) ووقت أطول |
| FX3 | JS library version inventory | — | — | **متعملش** — يحتاج parser + playbook جديد |

**مرفوض:** أي إصلاح site-specific (مثل مطابقة `/catalog/filter` الميت، أو
`X-Original-URL` على `/` بالذات). الإصلاحات لازم تكون class عام.
