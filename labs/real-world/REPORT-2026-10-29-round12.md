# تقرير الجولة 12 — 2026-10-29 (الفجوات المتبقية من الـ17)

> الهدف: ginandjuice.shop. الجولة 11 انتهت بـ13/17 بدليل فعلي. الجولة دي
> مخصصة للأربع الباقية: #11 link manipulation، #13 XXE، #6 base64، و#16 IDOR
> (خارج الـ17). **صفر تغيير في كود الأداة في الجولة دي** — الشغل كان قياس
> وتشخيص، فأي "control" هنا هو آخر رقم موثّق مش قياس جديد.

## 0. الخلاصة

| الخلية | النتيجة | التصنيف |
|---|---|---|
| #11 `/catalog` link manipulation | كل المسارات المؤدية لـ`href` بتُرمّز القيمة أو تُهرّبها؛ مفيش رابط cross-origin | **غير قابلة للإثبات (مرفوضة عمليًا)** |
| #13 XXE `/catalog/product/stock` | الكيانات الداخلية بتتوسّع، الخارجية بتتحل لفراغ، parameter entities مرفوضة، ورقم المخزون عشوائي | **مقفولة بدليل** (تحتاج XInclude/OAST لو موجودة) |
| #6 `/catalog` base64 | مفيش atob/btoa في أي JS، ولا بارامتر بيحمل base64، والـ`TrackingId` cookie مالوش أي أثر | **محجوبة بمعلومة ناقصة** |
| IDOR `/order/details` | لسه محتاج إنشاء order (mutation) — مش اتنفذ | **بانتظار موافقة محددة** |

**النتيجة: 13/17 زي ما هي.** مفيش خلية اتقفلت في الجولة دي، ومفيش رقم اتضخم.

---

## 1. #11 — link manipulation على `/catalog`

### اللي اتقاس (read-only)
| المدخل | الـsink | النتيجة |
|---|---|---|
| `searchTerm=/x"<udjat>` | `categories` object → hrefs | `searchTerm=%2fx%22%3cudjat%3e` — القيمة **URL-encoded** جوه رابط same-origin |
| `searchTerm=https://<token>.udjat.invalid/link` (المتصفح) | `setAttribute[href]` | الرابط اتحلّ same-origin؛ الـdetector رفضه (صح) |
| `category=Zz" udjatattr=1 x="` | `<input hidden value="...">` | `value="Zz&quot; udjatattr=1 x=&quot;"` — **HTML-escaped** |
| `category=Zz";alert(document.domain);//` | `const selectedCategory = "..."` | `"Zz\";alert(document.domain);//"` — **JS-escaped** |

### الحكم
كل sink بيوصل له بارامتر على `/catalog` بيحوّل القيمة إما لـquery string
(encoded) أو بيهرّبها. مفيش مدخل بيخلّي الـhref يشاور على origin تاني.
الـdetector بتاعنا (`points_at_payload`) بيدوّر على host الـcanary بالظبط،
وده السلوك الصح — لو خفّفناه عشان "نقفل الخلية" هنبقى بنبلّغ عن same-origin
على إنه link manipulation.

### لو الهدف فيه الخلية فعلًا
مصادرنا ما حددتش البارامتر. الاحتمالات المتبقية: بارامتر مش موجود في الصفحات
اللي شفناها (محتاج crawl أوسع/JS route)، أو تعريف PortSwigger للفئة أوسع من
"cross-origin" وبيعدّ الحقن في query link كفئة. **مش هفترض ده عشان الرقم.**

**اقتراح عام (مش منفّذ):** إضافة مرحلة static JS analysis تدوّر على إسنادات
`href`/`location` وتربطها بأسماء بارامترات، وتطلعها كـ**observation** مش
finding؛ وتوسيع الـprobe ليجرب `//host` و`\host` و`java
script:` كمان.
لو الـobservation دي ظهرت على مسار، الـbrowser يتحقق منها بالـpayload المطلق.

---

## 2. #6 — base64 في بارامتر على `/catalog`

### اللي اتقاس
- كل الـJS المحمّل (`angular`, `react`, `deparam`, `searchLogger`, `subscribeNow`,
  `stockCheck`, `xmlStockCheckPayload`, `scanme`): **صفر** استخدام لـ`atob`/`btoa`/base64.
- كل بارامترات `/catalog`: `category`, `searchTerm`, `productId` — جرّبت قيم
  base64 (`Qm9va3M=`, `Z2lu`, `MQ==`): مفيش فك تشفير ولا تغيّر سلوك.
- البارامتر الوحيد اللي بيحمل base64 هو cookie `TrackingId`:
  `{"type":"class","value":"U3mteMVtBMINAdNl"}`. جرّبت 5 نسخ (صالح، malformed،
  JSON غير صالح، `{}`, بدون cookie): **نفس الاستجابة 200 ونفس الطول 16837**
  في كل الحالات — يعني مش بيتقرأ في الصفحة.

### الحكم
الخلية **محجوبة بمعلومة مش متاحة read-only**: مفيش مصدر بيسمّي البارامتر،
ومفيش أثر لقيمة base64 في أي سطح شفناه. مش هخمّن بارامتر وأدّعي عليه.

**اقتراح عام:** في مرحلة الـcapture، أي قيمة بارامتر/cookie بتفك لـUTF-8
قابل للطباعة تتحفظ كـobservation (`base64-carrier`) مع طولها، وأي تغيير في
طول/شكل الاستجابة عند إعادة ترميز قيمة معدّلة يتحوّل لمرشح للـbrowser.
ده هيخلي الأداة تلاقي الفئة على أي هدف، من غير منطق خاص بالموقع.

---

## 3. #13 — XXE على `/catalog/product/stock`

### المنهج
كل الطلبات POST XML واحدة-بواحدة عبر بوابة الـmutation (كلها مسجلة في
`mutations-round12.jsonl`). الملف المستهدف `/etc/hostname` (غير حساس)،
صفر out-of-band.

| # | الـpayload | الاستجابة | الاستنتاج |
|---|---|---|---|
| 1 | `<!ENTITY udjat "1">` في `productId` | 400 `"Product ID must be a number"` | غير حاسم لوحده: الرفض هيحصل سواء اتوسّع أو لأ |
| 2 | `SYSTEM "file:///etc/hostname"` في `productId` | 400 `"Store ID could not be parsed from XML"` | مسار مختلف بسبب غياب storeId |
| 3 | `<!ENTITY udjat "1">` في `storeId` | **200** | **حاسم**: لو مااتوسّعش كانت القيمة `&udjat;` غير رقمية → كان 400 زي الكاناري |
| 4 | `SYSTEM "file:///etc/hostname"` في `storeId` | 200 (رقم) | مش دليل — الأرقام عشوائية |
| 5 | `SYSTEM "php://filter/convert.base64-encode/resource=/etc/hostname"` | **200 (مش "must be a number")** | لو الملف اتقرأ، القيمة هتبقى base64 وغير رقمية → كان لازم 400. يعني **الكيان الخارجي اتحل لفراغ** |
| 6 | `<storeId></storeId>` (فراغ) | 200 (رقم) | الفراغ بيعدّي، وده اللي بيفسّر #5 |
| 7 | parameter entity + error-based DTD | 400 `"Entities are not allowed for security reasons"` | فلتر يرفض parameter entities |
| 8 | `storeId=1` ×3 متطابقة | 320 / 729 / 189 | **الرقم عشوائي** → أي "blind oracle" رقمي باطل |

### الحكم
- الكيانات الداخلية بتتوسّع (سليم).
- الكيانات الخارجية **مش بتُقرأ** (بتتحل لفراغ) — مفيش file read in-band.
- parameter entities مرفوضة بفلتر صريح.
- الـresponse مابيعكسش قيمة، والرقم عشوائي، فمفيش blind oracle.

يعني **in-band XXE غير قابل للإثبات على الـendpoint ده**، والـOAST مش هيساعد
لو الكيانات الخارجية نفسها مش بتتحل. الخلية تفضل **مقفولة بدليل** مش "مغطاة".

**اقتراح عام:** check جديد `xml-entity-probe` يشتغل كده بالظبط: كيان داخلي
(إثبات التوسّع) → كيان SYSTEM لملف غير حساس → يقبل finding **بس** لو محتوى
الملف ظهر في الـresponse؛ ويسجّل "external entities not resolved" كـnote
بدل ما يخمّن. محتاج من الـfinding: XML body template + اسم الحقل (مش تخمين).

### ليه مش XInclude دلوقتي
`<xi:include href="file:///etc/hostname" parse="text"/>` جوه `storeId` هو
الاحتمال الأخير؛ نتيجته غير قابلة للتمييز عن "نص غير رقمي" بسبب عشوائية
الرقم، فهي محتاجة قناة إثبات تانية (ملف محتواه رقمي معروف أو error channel).
مسجّلة كخطوة مقترحة، مش كتنفيذ.

---

## 4. IDOR `/order/details` (خارج الـ17)

الحالة: `GET /order/details?orderId=...` بدون auth بيرجّع 200 (مقاس جولة 9).
الإثبات محتاج **مقارنة** طلبين: واحد بنعمله إحنا وواحد لحساب تاني — يعني
إنشاء order = mutation.

**مش هعملها من غير موافقة محددة.** اللي محتاجه منك:
1. إذن بإنشاء **order واحد** على ginandjuice بإيميل canary (`@example.invalid`).
2. إذن بقراءة `orderId` بتاعه anonymously (متوقع إنه يرجّع بيانات الطلب).
3. لو عايز إثبات IDOR كامل: order تاني بحساب/جلسة تانية، ومقارنة الوصول.

لو وافقت، التنفيذ هيعدي من بوابة الـmutation بنفس الشكل وكل طلب هيتسجل في
`data/mutations.jsonl` مع السبب.

---

## 5. الـ17 خلية — الحالة بعد الجولة

نفس جدول جولة 11: **13 مغطاة، #11 غير قابلة للإثبات، #13 مقفولة بدليل،
#14 مرفوضة، #6 محجوبة بمعلومة.** (التفاصيل الكاملة في
`REPORT-2026-10-29-round11.md §6`.)

**DVWA control:** آخر قياس هو **bridge replay 14 → 14 (0 added / 0 lost)** —
**غير مؤكد بمسح حي** بسبب قيد البورت (جولة 11 §5). الجولة دي ما غيّرتش كود
الـbridge، فمفيش قياس جديد.

---

## 6. الملفات

- `labs/real-world/gj-r12/` — كل الصفحات والـJS والردود الخام.
- `probe_xxe_round12.py` (canary + file) · `probe_xxe_store_round12.py` (storeId)
  · `probe_xxe_control_round12.py` (controls) · `probe_xxe_proof_round12.py`
  (internal + php://filter) · `probe_xxe_error_round12.py` (parameter entity)
  · `probe_stock_determinism_round12.py`.
- `gj-r12/xxe-report.json` · `xxe-store-report.json` · `xxe-control.json` ·
  `xxe-proof.json` · `xxe-error.json` · `stock-determinism.json`.
- `mutations-round12.jsonl` — كل POST اتسجل بقرار البوابة وسببه.

لا push.
