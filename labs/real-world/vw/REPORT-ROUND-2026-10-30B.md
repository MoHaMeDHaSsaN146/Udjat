# تقرير الجولة — 2026-10-30 (ب) · A1 + الفجوات المتبقية

**المرجع:** `testaspnet.vulnweb.com` · **الأداة:** Kali `192.168.1.15:8000`
**Commits:** 12 في الجولة دي · **بدون push**

---

## 1. A1 — Authenticated testing: **منفّذ بالكامل (5/5 مراحل)**

| مرحلة | الحالة | Commit |
|---|---|---|
| 1. `app/authlogin.py` + tests | ✅ | `8be4b3f` |
| 2. CLI + env + dashboard | ✅ | `e50137d` |
| 3. تسليم الجلسة للسكان | ✅ | `a5789ac` |
| 4. second-order كاقتراح + بوابة الموافقة | ✅ | `a5789ac` |
| 5. التوثيق (`docs/SESSIONS_HAR.md`) | ✅ | `a5789ac` |

### القيود الحرجة — منفّذة حرفيًا

| الشرط | التنفيذ | الاختبار |
|---|---|---|
| بيانات من المستخدم بس | `login()` بياخدها كـarguments، مفيش مصدر تاني في الموديول | — |
| مفيش signup / brute force | الموديول فيه **POST واحد** بس | — |
| كلمة السر مش في argv | مفيش `--login-pass` أصلاً؛ argparse بيرفض البادئة كـambiguous | `test_a_password_on_the_command_line_is_not_a_supported_input` |
| كلمة السر مش في DB/log/report | `_scrub` على كل رسالة، و`save()` بيحفظ cookies بس | `test_the_password_never_appears_in_the_result` + `..._never_reaches_the_session_store` |
| POST الدخول من غير استئذان | مسموح (بيانات المشغّل) | `test_a_successful_login_hands_the_scan_a_session_name` |
| أي POST بعده باستئذان فوري | `second-order-injection-candidate`: `auto_try=false` + `requires_second_confirmation=true`، ونص الاقتراح نفسه بيقول "only with explicit approval" | `test_the_suggestion_is_never_a_claim` |
| second-order اقتراح مش ادّعاء | الـdraft مالوش أي توكن Tier-B → الماتشر **مستحيل** ينتجه لوحده | نفس الاختبار |
| فشل الدخول مايكسرش السكان | بيرجع `None` → السكان يكمل anonymous | `test_a_failed_login_leaves_the_scan_anonymous` |

**16 اختبار** على سيرفر وهمي: نجاح، فاشل، غامض، انعكاس `__VIEWSTATE`،
غياب كلمة السر من النتيجة ومن الـstore، وفورم تغيير باسورد مش login.

**ملاحظة على الـconfig:** التصميم اقترح YAML، لكن الريبو مفيهوش loader
إعدادات (مجلد `config/` فيه `browser-verify.yaml` بس). استخدمت env
(`UDJAT_LOGIN_URL/_USER/_PASS`) للـautomation، وده موثّق. إضافة loader
YAML قرار منفصل، مش هدخّله بالباب الخلفي.

**متحقق على هدف حقيقي؟** لأ — زي ما اتفقنا. مفيش حساب جاهز على testaspnet،
والتنفيذ كله متحقق باختبارات ضد سيرفر محلي.

---

## 2. الفجوات — 6 مغلقة في الجولة دي

| # | الفجوة | Commit | القياس (قبل → بعد) |
|---|---|---|---|
| **G-16** | robots بمحتواه مش بوجوده | `9633ea6` | testaspnet **2 → 0** · ginandjuice ×3 **0 → 0** |
| **G-14** | decode واحد لـ`&amp;` | `52773c4` | اختبارات فقط (محتاج crawl جديد) |
| **G-21** | cache poisoning محتاج cache | `3c05e35` | testaspnet **1 → 0** · ginandjuice **0 → 0** |
| **G-18** | تسجيل `X-AspNet-Version` | `4cbf1a9` | اختبارات (محتاج سكان جديد) |
| **G-15** | deadline مفعّل على host واحد | `f4699b4` | اختبار + control |
| **G-12 باقي** | web.config محتاج المحتوى | `0de985e` | testaspnet **1 → 0** · ginandjuice **0 → 0** |

**G-22 (arjun)** — مفتوح، محتاج خطوتك على Kali (§ROADMAP).
**G-12 (iis-shortname)** — **مش فجوة دليل**: شرط `applies_to.tech=[iis]`
متحقق. التكرار فيه per-host، مسجّل كبند منفصل.

### طريقة الحل — كلها عامة، مفيش ترقيعة

- **G-16:** الـcapture بقى يسجّل `Disallow/Allow`، والماتشر بيطلّع
  `robots-sensitive:<path>` من **قاموس مغلق**، والـdraft بيشترط البادئة.
  الـengine فضل **offline** (مفيش bridge بيعمل network).
- **G-21:** `cache:hit` بيتطلّع بس لما هيدر cache-status يقول HIT أو فيه
  Varnish/CDN identifier — **نفس منطق الـdraft نفسه** ("Age أو public
  لوحدهم مش كافيين").
- **G-12:** `body_formats_required` (موجود أصلاً) بدل تخمين المسار.
- **G-15:** فحص لكل path + سقف زمني للـarjun من الوقت المتبقي.

### فجوة اتكشفت أثناء اختبار G-23 (وسجّلتها)
فورم بحث عادي (`q`) بياخد اقتراح sqlmap **أصلاً** من مسار `type-based`
قديم — مش من تعديلي. الاختبار السلبي بقى يتحقق من غياب **علامة الـlogin**
مش غياب الاقتراح كله، عشان ما يخلطش السببين.

---

## 3. الـsuite

**2575 اختبار · 17 skip · فشل واحد**: `test_framework_training.test_weapon_document_is_refused_and_batch_continues`.

- بيفشل **متقطعًا** بسبب مضاد فيروسات بيحجر الـfixture (الاختبار نفسه بيوثّق
  الحالة دي ويعمل skip لو الملف اختفى، بس لو اتحجر بعد القراءة بيسيب
  `refused_items=0`).
- **نجح معزولًا (49 OK)** ومع الموديولات المجاورة.
- **مش من تعديلاتي**: المسار (framework training) مالوش علاقة بأي حاجة
  لمستها، وفشل مرتين في تشغيلين كاملين ونجح في التاني.

---

## 4. testphp / testhtml5 — لسه مش بيردّوا

فحص دوري في الجولة دي: **timeout** على 80 و443 للاتنين.
مستبعدين من السكان، والفحص مستمر. لو فضلوا كده **أسبوع** من المحاولات
(آخر محاولة ناجحة: مفيش)، هنقرر إيقاف نهائي.

---

## 5. اللي **مش** متحقق منه (بصراحة)

1. **G-14 وG-18** متحققين باختبارات بس. محتاجين سكان جديد على الهدف
   عشان يبانوا في الـpipeline (تعديل الـcrawl والـtech ما بيظهرش في replay
   على captures قديمة).
2. **محاولة 9** ما اتعملتش: طلب restart الأداة **اتبلوك** (موافقة حساسة
   انتهت مهلتها) — ومش هعيد المحاولة. يعني السكان الجاي (لما توافق) هو
   اللي هيأكد G-14 وG-18 وG-15 مع بعض.
3. **A1** ما اتجربش على هدف حقيقي — زي ما اتفقنا.
4. **`iis-shortname-enum`** لسه بيطلع اقتراحين على testaspnet (تكرار per-host).

---

## 6. اللي محتاج منك

| # | الطلب |
|---|---|
| 1 | الموافقة على restart الأداة (الطلب اتلغي) — عشان محاولة 9 تأكد G-14/G-18/G-15 |
| 2 | `pip install arjun` على Kali (G-22) — الخطوات في ROADMAP |
| 3 | قرار: نعمل dedupe على مستوى (playbook, host) للـshortname؟ |
