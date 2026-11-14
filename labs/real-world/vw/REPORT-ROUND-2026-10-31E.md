# تقرير الجولة هـ — 2026-10-31

**الهدف:** `testaspnet.vulnweb.com` · المشروع `vw-aspnet-g14g18`
**آخر سكان:** 7 (`partial`) · 8 اقتراحات · `confirmed_vuln` = 1 (سكان 5)

---

## 1. ليه الثغرات المؤكدة كانت بتطلع INFO — السبب الجذري

مش مشكلة تصنيف. `category` في جدول `findings` هي **تصنيف WSTG** مش severity،
و"INFO" كانت القيمة الوحيدة المتاحة لأن **مفيش finding كان بيتولد من نتيجة
`confirmed` أصلًا**: الـcheck كان بيرجع `confirmed`، والنتيجة بتتكتب في
`playbook_matches.result` + عدّادات التعلّم، وبس. يعني الأداة كانت بتأكد
وترمي التأكيد، والدليل الوحيد كان JSON جوه صف match.

**الإصلاح (عام):** `checks.promote_confirmed()` — أي نتيجة `confirmed` بتتحول
لـfinding نوعه `confirmed_vuln`، بـcategory وseverity من الـplaybook نفسه،
وبالأدلة والـexchange بعد الـredaction، وبنفس `host_id/endpoint_id/service_id`
بتاع الصف المصدر. التكرار بيدوب على نفس الـsubject، وفشل الكتابة بيتسجل.

**القياس:** `confirmed_vuln` **0 → 1** على testaspnet بعد
`transport-hygiene-check` (GET فقط، بدون أي mutation): `CONFIG / low`.

---

## 2. الجدول قبل/بعد

| القياس | قبل | بعد |
|---|---|---|
| `confirmed_vuln` على testaspnet | 0 | **1** |
| reconcile أثناء سكان حيّ | الصف بيتقفل `failed` | **0 صف مقفول**، الحالة `running` |
| reconcile لصف مالكه ميّت | — | **1 صف** → `failed` |
| POST سكان على مشروع قديم | **500** (`no column owner_pid`) | **302** → السكان 7 |
| بارامتر من `?id=3&amp;NewsAd=…` | `['id','amp;NewsAd']` | `['id','NewsAd']` |
| سكان 7: صفوف فيها `amp` | 4 (سكان 5) | **0** |

---

## 3. الفجوات اللي اتقفلت في الجولة

- **G-28** (`0866e44`): `owner_pid` + heartbeat كل 20s + نافذة 120s، والقرار
  بيحتاج **الاتنين** (مالك ميّت/مجهول **و**نبضة قديمة). 10 اختبارات.
- **G-31** (`d66edf5`): بروفايل httpx بالشكل المتعاقد عليه (`-http-proxy`,
  `-rl`, `-td`) + بروفايل hakrawler بيقرأ `HTTP(S)_PROXY` + `--accept-live`.
  الـgate بقى بيفرّق بين "binary مش موجود" و"رفض سياسة" في الرسالة.
- **G-30** (جديد، `9bd7fa2`): كل الـmigrations كانت بتشترك في `_ALTERED`
  بمفتاح = مسار الـDB، فأول واحدة تشتغل بتقفل الباقي. النتيجة: كل POST سكان
  على مشروع قديم = **500** بعد إضافة G-28. بقى لكل migration tag.
- **G-14** (`a088cfe`): `scan.py::_input_candidates` بيستخدم
  `inputs.query_params` (مالك فك `&amp;`) بدل `parse_qsl` خام. 5 اختبارات.

---

## 4. مراجعة عقد httpx v1.12.0

الاتنين اتقارنوا بقائمة الـflags الرسمية (docs.projectdiscovery.io/opensource/httpx/usage)
وإصدار v1.12.0 موجود فعلًا (8 Sep 2026):

`-l` ✅ · `-silent` ✅ · `-json` ✅ · `-status-code` ✅ · `-title` ✅ ·
`-td` ✅ · `-http-proxy` ✅ · `-rl` ✅

والـparser بيقرأ `host` أو `input` (المفتاح اللي httpx بيبعته) و`tech`
للـtechnologies. **العقد متوافق — مفيش flag وهمي.**

**katana:** متعرَّف عليه في `crawler._external` (بروفايل `-dr`, `-cs`, `-rl`
+ `-proxy` للبوابة + `-ndef`, `-jc`, `-c`) وفي `js_analysis._katana_supported()`
اللي بيسأل `katana -h` فعلًا قبل استخدام أي flag. الـadapter عنده
`version_probe=('-version',)`.

---

## 5. ليه سكان 7 لسه `partial` — ومش البوابة

على جهاز Windows اللي بيشغّل الـdashboard:

```
go MISSING · httpx MISSING · hakrawler MISSING · katana MISSING · wafw00f MISSING
```

`python -m app.cli --doctor` بيقولها صريحة:
`httpx: missing — httpx not on PATH` … إلخ. يعني الـ`partial` سببه **غياب
البايناريات على الليلة دي** (G-32)، مش رفض من الـgate. أي إثبات لتشغيل
httpx/katana الحقيقي لازم يتم على Kali اللي فيه الأدوات؛ تسجيل
`record_live_acceptance` من غير تشغيل حقيقي = evidence مزوّر، وده مرفوض.

---

## 6. المفتوح

| # | الحالة |
|---|---|
| G-32 | الأدوات مش على جهاز Windows — السكانات هتفضل `partial` لحد ما تتشغّل على Kali |
| G-31 | نصف مقفول: محتاج `--accept-live` حقيقي بعد تشغيل فعلي |
| X-Original-URL | مؤكد يدويًا على ginandjuice (404 → 200)، التصنيف النهائي محتاج مسار محمي + جلسة — **بانتظار قرار** |
| G-29 | `endpoint_captures` لسه `UNIQUE(endpoint_id)` |
| G-27 | رسالة فشل الـcapture لسه بتسجّل نوع الاستثناء بس |
| sqlmap/dalfox | التنفيذ المؤكد محتاج استئذان (mutation) — عشان كده الثغرات الخمس المؤكدة على testaspnet لسه مش findings من الأداة |
