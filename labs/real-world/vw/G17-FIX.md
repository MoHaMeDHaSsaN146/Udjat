# G-17 — ادعاء "الحماية غايبة" مكانش ليه توكن يمثّله

**التاريخ:** 2026-10-30 · **الهدف المرجعي:** `testaspnet.vulnweb.com`
**الحالة:** ✅ مغلق · **نوع التغيير:** إصلاح عام في `app/playbook_engine.py`، مش خاص بالهدف.
**Commits:** `c020a75` (engine + playbook + tests + docs) · `cdb0f70` (إصلاح سكربت الـdocs).

## المشكلة

`clickjacking-frame-protection-missing` بيقول حرفيًا في الـtrigger:
"X-Frame-Options and CSP frame-ancestors are both absent". الادعاء **غياب**.
بس الـmatcher مكانش عنده أي توكن معناه "غايب":

- `structural_tokens()` بتطلّع `hdr:x-frame-options` من ذكر الاسم في النص —
  وده توكن **وجود**.
- `_tier_gate` محتاج توكن Tier-B واحد → الادعاء كان بيتحقق **بالحاجة اللي
  بتكذّبه** (الهيدر موجود).
- `_contradicted_by_capture` بيقمع الـdraft لما الهيدر يكون موجود
  (`_ABSENCE_RE` + اسم الهيدر).

النتيجة: الزوج **مستحيل الإشباع في الاتجاهين**. على `login.aspx` الصفحة
كانت 2xx HTML بدون XFO وبدون CSP، وإطار cross-origin اترسم فعلًا
(دليل متصفح من الجولة السابقة) — والأداة ماكانتش تقدر تقولها.

## التغيير

1. **`Playbook.absent_headers: list[str]`** — حقل تصريحي جديد (kebab-case،
   بحد أقصى 8). الادعاء بيتكتب صريح، مش مستنتج من نص حر.
2. **`_playbook_evidence()`** بتحوّل كل اسم لـ`hdr-absent:<name>` بوزن 1.0
   وclass اسمه `hdr-absent`، والمضاف لـ`TIER_B_CLASSES`.
3. **`_response_tokens()`** بتطلّع التوكن من قاموس الهيدرز اللي السيرفر
   بعته فعلًا (مش استنتاج)، بثلاث شروط كل واحدة اتقاست ضد FP:
   - **2xx** — حماية مش منطبقة على صفحة خطأ مش "غايبة" منها؛
   - **text/html** — نفس السبب لرد JSON أو صورة؛
   - **فيه action للمستخدم** (`_has_user_action`) — clickjacking بخطف
     **فعل**. صفحة مفيهاش حاجة تتقدّم frameable بس مفيش ضحية.

## الأخطاء اللي الإصلاح الأول وقع فيها (واتصلحت)

النسخة الأولى كانت بتطلّع التوكن على أي 2xx HTML. النتيجة **4 failures**
في الـsuite، وكلها FPs حقيقية:

| الحالة | الادعاء | ليه غلط |
|---|---|---|
| `/guide/tomcat` | 0.7975 | صفحة دليل — frameable بس مفيهاش فعل |
| `/docs/reset-form-guide` | 0.7975 | نفس السبب |
| صفحة بتـlink الـmanager بس | 0.7975 | landing page، مفيهاش form |
| `/about.aspx`, `/default.aspx` | 0.437 | فورم ASP.NET postback فيه `__VIEWSTATE` وبس — **صفر حقل للمستخدم** |

الملاحظة المهمة: **الـFP كان أعلى score من الكشف الحقيقي** (0.80 مقابل
0.58) لأن الصفحة المصطنعة بتشيل توكنات منافسة أقل. أي إصلاح بيوسّع
الـevidence لازم يتقاس على صفحات التوثيق والـlanding، مش على الهدف بس.

## الاختبارات

`tests/test_absence_evidence.py` — **10 اختبارات**:
- التوكن بيتطلّع لما الاتنين غايبين، وبيتسمّى class صح؛
- هيدر موجود → مش "غايب" + `hdr:` الوجود بيتطلّع؛
- رد مش HTML → صفر ادعاء غياب؛
- صفحة 404 → صفر؛
- صفحة بدون form → صفر؛
- فورم hidden-only (postback) → صفر؛
- الصفحة القابلة للتأطير بتتقترح، والمحمية بـXFO لأ؛
- `frame-ancestors 'none'` بتلغي الادعاء، وCSP بدون `frame-ancestors` لأ
  (الصفحة لسه قابلة للتأطير — عكسها كان هيخفي clickjacking حقيقي)؛
- الـdraft بيعلن الادعاء صح.

**الـsuite الكامل:** 2512 اختبار — فشل واحد (`test_index_is_current`،
اتصلح في `cdb0f70`) و17 skip.

## إعادة القياس (replay على captures مخزّنة)

على `projects/vw-aspnet-kali-r1`:

| قبل | بعد |
|---|---|
| صفر اقتراحات clickjacking | **2**: `login.aspx` و`Signup.aspx` عند **0.580** |

`Signup.aspx` و`login.aspx` ليهم **نفس البنية** (`tbUsername` + `tbPassword`)
— الاتنين أسطح اعتماد حقيقية، فادعاؤهم صح.

**التحقق على الهدف المرجعي:** `real-ginandjuice-kali` و`-kali2` → **صفر**
اقتراحات قبل وبعد. الهدف المرجعي مكسبش ضوضاء.

## اللي لسه مفتوح

- **التكلفة الموثّقة:** صفحة قابلة للتأطير وفعلها الوحيد لينك/زرار بدون
  form مش هتتادّعى. وكمان endpoint بيرجّع JSON. **miss متحفظ** مقابل 3 FPs.
- **CSP بدون `frame-ancestors`:** الادعاء بيتم، وده صح (الصفحة قابلة
  للتأطير). بس مفيش توكن على مستوى الـdirective، فصفحة عندها
  `frame-ancestors` **ومعاها** `hdr-absent:x-frame-options` بتتقمع عن طريق
  `_contradicted_by_capture` (شغال، بس مش صريح في الـinventory).
- **G-19 (`Signup.aspx` كـlogin form)** — لسه مفتوح. `Signup.aspx` و
  `login.aspx` **متطابقين بنيويًا** (نفس الحقول)، فالحل البنيوي مش ممكن؛
  محتاج إشارة اسم (register/signup) وده قرار lead.
