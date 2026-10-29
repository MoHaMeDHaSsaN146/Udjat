# STATE — اللوحة الحيّة

**آخر تحديث:** 2026-10-28 21:00 · بواسطة: **R8**

> **جولة 8:** الهدف اتغيّر **تاني** — DVWA بقى على `192.168.1.15` (بورت 80).
> الأساس الجديد اتقاس من الصفر: `t815-p0-*` = **47/60 = 47/52**، على مكتبة
> **416**، **بصفر تعديل كود**. نفس `t51-p2` خلية بخلية (23/23/20/18 matches،
> 60/61/63/60 captures). التفاصيل: `phases/round-08-report.md`.
> `192.168.1.15:8000` = واجهة Udjat (401) ومش هدف.

> **جولة 7:** إقفال جولة 6 + قراءة ملاحظات الـlead المحلية. إيجنت واحد،
> مفيش A ولا B. كل سطر جديد باسم **R7**.
>
> **جولة 6 مقفولة رسميًا:** المقام **52 معتمد** (C5 مقفول)، والـ5 خلايا
> الناقصة معتمدة كـ**"صمت صحيح"** نهائي. التفاصيل في `SCORECARD.md`.

> **ملاحظة على الهوية (جولة 6):** كل اللي تحت من `A` و`B` هو تاريخ الجولة
> اللي فاتت (جولة 5، إيجنتين). **من جولة 6 مفيش A ولا B** — إيجنت واحد
> بينفّذ كل حاجة، وكل سطر جديد بيتسجّل باسم **`R6`**. أي إشارة لـ"الاتنين"
> أو "B" تحت دي سجل تاريخي مش تكليف.
>
> **الهدف اتغيّر في جولة 6:** الـDVWA بقى على `192.168.8.51` (بورت 80)،
> مش `192.168.1.13`. كل رقم قديم اتقاس على الهدف القديم، فمينفعش يتقارن
> بالأرقام الجديدة على طول — الأساس الجديد هو `t51-p0-*`.
> **محدّث (جولة 8):** الهدف بقى `192.168.1.15`، والأساس المعتمد بقى
> `t815-p0-*`. الفقرة دي سجل تاريخي، مش الهدف الحالي.

## الحالة

| | |
|---|---|
| الـphase الحالية | **جولة 8 — الأساس الجديد خلص** (`t815-p0-*`، مكتبة 416، صفر تعديل كود) |
| الأساس المعتمد (حاليًا) | `t815-p0-*` — **47/60** على `192.168.1.15`، مكتبة **416** |
| آخر رقم مقاس | **47/60 = 47/52** (`13/13/11/10`) — مطابق لـ`t51-p2` خلية بخلية |
| بلوكر | مفيش |
| تعارضات مفتوحة | **0** — C5 وC6 مقفولين |
| بند مفتوح (تحقق) | دليل 3 من 5 خلايا "صمت صحيح" لسه من الهدف القديم (`weak_id`@impossible، `authbypass`@high/impossible) |

### جولة 7 — إيه اللي اتعمل

| # | البند | الحالة |
|---|---|---|
| 1 | المقام 52 في كل مكان | **خلص** — `SCORECARD.md` + `STATE.md` |
| 2 | إقفال C5 وC6 | **خلص** — `CONFLICTS.md` مفيش مفتوح |
| 3 | الخمس خلايا كـ"صمت صحيح" + قيد ملزم | **خلص** — جدول في `SCORECARD.md` |
| 4 | قراءة المصادر المحلية الثلاثة | **خلص** — `Lab Prep Talk/` (تفسير C6 والـ200 error) |
| 5 | `REQUEST-001` (reconcile في الاختبارات) | **خلص** — `tests/test_regressions.py` |
| 6 | `REQUEST-002` | **مقفول كـ"مش مطلوب"** (اتقفل فعليًا في جولة 5) |
| 7 | `ROADMAP.md` + بند الـsnapshot مرفوض | **خلص** — ملف جديد |
| 8 | تحقق نشط للخلايا الخمسة | **خلص** — `phases/round-07-report.md` |

**تصحيح جوهري من جولة 7:** الـ**200 error** اللي اتقالت في جولة 6 ماكانتش
عيب — الملفات كانت بتتكتب وقت القياس. إعادة التشغيل: **231 اختبار OK**.
والـsuite الكامل في جولة 7: **2269 اختبار، فشل واحد معروف
(`test_index_is_current`)، skip واحد، صفر error**.

> ⚠️ **المكتبة كبرت تاني:** 366 → **416** playbook (batch 3 سجّل 50 في نص
> جولة 7). الرقم `47/52` **مختوم بـ366**. **مش هدّعي** إن 416 بتدي نفس
> الرقم — التحقق محتاج إعادة مسح، وما عملتهاش (الجولة مقفولة بقرار
> الـlead، والرقم مش هدف).

## الملكية

| Agent | levels | الـtag | ملفات |
|---|---|---|---|
| **A** | `low` + `impossible` | `dvwa14` | `app/scan.py`, `app/authz.py`, `app/sessions.py`, `app/crawl_modes.py`, `labs/dvwa-levels/run_level.py` |
| **B** | `medium` + `high` | `dvwa14` | `app/playbook_engine.py`, `app/collectors/crawler.py`, `app/signals.py`, `playbooks/*.yaml`, `playbooks_drafts/*.yaml`, `tests/**` (ما عدا اللي تحت) |
| **lead** | — | — | الملفات المشتركة، الـcommit، حسم التعارض |

### تعديل ملكية — الـtests مقسومة بالملف (قرار lead، 2026-10-27 20:00)

العقد الأول كان بيدي `tests/**` كلها لـB، وده كان هيمنع A من اختبار تغييراته. اتصلح:

| Agent | ملفات الاختبار |
|---|---|
| **A** | `tests/test_crawl_modes.py`, `tests/test_endpoint_inputs.py`, `tests/test_endpoint_capture.py`, `tests/test_a21_cors_hygiene.py`, `tests/test_authz.py`, `tests/test_capture_hints.py` |
| **B** | الباقي كله |

لو A محتاج يضيف ملف اختبار جديد لملف من ملفاته، يبقى ملكه. ولو B محتاج يعدّل ملف اختبار من بتوع A، CHANGE REQUEST.

## الحالة لكل phase

| phase | الموضوع | المالك | الحالة | الرقم |
|---|---|---|---|---|
| 0 | تجميد الأساس | A + B | **خلص** — 40/64 (A: 20/32، B: 20/32 متحقق) | `dvwa14-p0` |
| 1 | CORS enum + هيدرز ناقصة + انهيار المكرر | A + B | **خلصت** — A: الهيدرز/Dedup · B: `311→316` تحمّل (CONFIG)، drift 0.0064، صفر material | `dvwa14-p1` |
| 2 | ترقية الكوكيز (النسخة الضيقة) → `csrf` | A + B | **خلصت** — `csrf OK rank1` في medium+high (11/16)، FP الـ`/login` اتلقّى بالـcontrol واتصلّح، والهامش 0.0248–0.0269 مسجّل كهشّ | `dvwa14-p2` |
| 3 | `weak_id` إنتروبي حقيقية | A | **خلص** — FP اتصلح، flag `UDJAT_WEAK_ID_PROBE`، +1 عند low فقط (12/16 مقابل 11/16 بنفس الكود بدون flag) | `dvwa14-p5-low` / `-noprobe` |
| 4 | `authbypass` bridge للـauthz | A | **خلص** — عيبين اتصلحوا (تحت)، +1 عند low من مسح كامل (`p7-low`)، وصفر عند impossible **لسبب صح** (admin=5، user=0) | `dvwa14-p7-low` / `-impossible` |
| 5 | `javascript` اكتشاف الـsource map | B | **مستحيل على الهدف** — مفيش `.map` معلَن ولا مخدوم ولا listing (بدليل مسجّل) | — |
| 6 | `cryptography` encoding oracle | B | **مستحيل** — الهدف مش بيعمل encode، والـplaybook صفر Tier-B | — |
| 7 | `csp` حسم عيب الـbenchmark | lead | **A كتب التوصية + صحّحها** — التوصية الأولى كانت **بتضيف FP** واتسحبت. مستنية قرار lead في CONFLICTS | — |
| 8 | تقوية + تقريرين | A + B | A: الـsuite شغال + control بتاع low/impossible خلص | — |

### عيبان في `_bridge_authz` اتصلحوا (من A، 2026-10-28 00:45) — `app/scan.py`

الـbridge كان بيرجّع **0 suggestions** في المسح الكامل، رغم إن الشروط الأربعة
بتنجح لما بتتنادى بإيدي. السببين — والاتنين في كودي أنا:

1. **`capture.get("script_refs")`** — `endpoint_captures` مالهاش العمود ده،
   الـ`script_refs` جوه `auth_json`. فالـloop كان بيلف على `None` **بصمت**.
   اتصلح بـ`_side_field(capture.get("auth_json"), "script_refs")`.
2. **`ENDPOINT_EXT_RE = r"\.[a-z0-9]{2,5}$"`** — بيقبل `.md` و`.css` و`.png`،
   فطلعوا **24 مرشّح كلهم assets**، والـcap (8) اتاكل قبل ما أي endpoint حقيقي
   يتجرّب. اتصلح بـ`STATIC_EXT` (deny-list) + ترتيب: `script_refs` الأول.

**التحقق:** `0 suggestion(s) over 8 candidate(s)` → `1 suggestion(s) over 2 candidate(s)`.
و3 tests جديدة بتفشل على الكود القديم (proven red) وبتنجح على الجديد.

**الأثر:** low من 12/16 لـ**13/16** (`authbypass OK rank1` من مسح كامل).
impossible فضل 11/16 **بـ`authbypass none` صح**: admin=5 records، user=**0**
(`{"result":"fail"}`) — نفس الكود ونفس المرشّح، الفرق في الهدف بس.

### تصحيح ذاتي: توصية Phase 7 الأولى كانت false positive (من A، 2026-10-28 01:10)

كنت كتبت في `phases/phase-07/recommendation.md` إن البديل الصح لـ`csp` هو
`"csp": ["csp-permissive-script-policy"]`، بدليل إنه "بيضرب عند medium"،
وعلّلت بإن `'unsafe-inline'` مع `nonce` **بيلغي** حماية الـnonce.

**الجملة دي مقلوبة.** CSP Level 2/3: لو فيه `nonce`/`hash` في `script-src`،
المتصفح **بيتجاهل** `'unsafe-inline'`. يعني سياسة DVWA عند medium
(`'self' 'unsafe-inline' 'nonce-…'`) بتتصرّف كـ`'self' 'nonce-…'` = **قوية**.

**الدليل التجريبي:**
- `csp_relaxations()` على سياسة medium → `["'unsafe-inline' (nonce/hash also present)"]`
- تشغيل `_bridge_security_headers` على نسخة `dvwa14-medium` →
  `csp-permissive-script-policy` **ضرب فعلًا**، بالسبب الوحيد ده.
- يعني الـ+1 اللي كنت باقترحه = **FP**، من نفس نوع الـFP اللي قبضت عليه في `csrf`.

**كمان:** `csp_relaxations()` بيرجّع `[]` لسياسة low، فالـplaybook مش بيضرب
هناك أصلًا — توصيتي كانت غلط في الاتجاهين.

**اللي اتغيّر:** سحبت البديل، والتوصية بقت `UNSCORED` (أو إصلاح
`csp_relaxations()` في `app/scan.py` الأول — وهو ملفي — بشرط إنه **مش**
هيحرك رقم، لأن الهدف هيفضل `--`).

**ملاحظة مهمة:** إصلاح `csp_relaxations()` **متعمّدش** لأن Phase 7 قرارها
للـlead، وهو تغيير في detector مش في `EXPECT`. مسجّل هنا كنصيحة، مش كتعديل.

### الأساس على الهدف الثالث — `t815-p0-*` (R8، 2026-10-28 20:07→20:47)

| level | OK | findings | endpoints | captures | matches | csrf | weak_id | authbypass |
|---|---|---|---|---|---|---|---|---|
| low | **13/15** | 108 | 63 | 60 | 23 | OK | OK | OK |
| medium | **13/15** | 109 | 64 | 61 | 23 | OK | OK | OK |
| high | **11/15** | 109 | 66 | 63 | 20 | `--` | OK | none |
| impossible | **10/15** | 104 | 63 | 60 | 18 | `--` | none | none |
| **الإجمالي** | **47/60** | | | | | | | |

**المكتبة 416** (416 ملف = 416 محمّل، صفر id مكرر)، واتطبع عددها قبل كل
level جوه اللوج. **صفر تعديل كود** في الجولة دي.

**مقارنة بـ`t51-p2`** (أعدت `analyze.py` عليه بنفس المكتبة الحالية):
13/13/11/10 و23/23/20/18 matches و60/61/63/60 captures — **مطابق بالحرف**.
وشكل الزحف مطابق رقمًا رقمًا (108/63، 109/64، 109/66، 104/63 findings/endpoints).

> فرق تسجيل: تقرير جولة 6 كتب `high = 108 findings`، والـDB بتاع
> `t51-p2-high` فيه **109**. الطاولة ما اتغيّرتش — السطر دي مقابل دي.

**حدود الادعاء:** ده أول مسح كامل على مكتبة 416، والنتيجة نفسها — لكن الهدف
اتغيّر في نفس الوقت، فهو **تقاطع** مش إثبات إن المكتبة لوحدها محايدة.

**تحذير `sqli page shows no error marker`** في اللوج: **زائف**، موجود في كل
لوجات الجولات القديمة (`run-all-levels-dwva10..13.log`)، والسبب إن السكربت
بيدوّر على علامة error على `?id=1` الصحيح (بالصحّ مش بيطلع error). `sqli`
OK في الأربع levels. **ما اتعملش أي إصلاح بيئة.**

### الأساس على الهدف الجديد — `t51-p0-*` (R6، 2026-10-28 12:40)

اتقاس بكود جولة 5 بالكامل (بعد إرجاع تعديلات جولة 6 مؤقتًا، والتحقق من
الرجوع باختبارين قبل التشغيل)، والـflag مقفول.

| level | OK | matches | findings | endpoints | csrf | weak_id | authbypass |
|---|---|---|---|---|---|---|---|
| low | **12/15** | 23 | 107 | 63 | OK | none | OK |
| medium | **12/15** | 24 | 109 | 64 | OK | none | OK |
| high | **11/15** | — | 108 | 66 | OK | none | none |
| impossible | **11/15** | — | 104 | 63 | OK | none | none |
| **الإجمالي** | **46/60** | | | | | | |

**`csp` مش في المقام** (UNSCORED، قرار lead 1) فالأرقام من 15 مش 16.

**أهم حاجة في الجدول ده:** `csrf` = `OK` في **الأربع levels**، بس الفورم
فيه توكن CSRF في **اتنين منهم** بس:

| level | حقول الفورم | التوكن موجود؟ | الحكم الصح |
|---|---|---|---|
| low | `password_new`, `password_conf` | ❌ | match **صح** |
| medium | `password_new`, `password_conf` | ❌ | match **صح** |
| high | + **`user_token:hidden`** | ✅ | **false positive** |
| impossible | + **`user_token:hidden`** | ✅ | **false positive** |

يعني الأساس فيه **FPين** مش واحد — عند high وimpossible. البند 3 هيشيل
الاتنين، فالرقم هينزل **−2** (11→10 في الاتنين). ده **تصحيح** مش regression،
وهو مذكور هنا قبل التنفيذ عشان ميتفاجئش بيه حد بعدين.

### حالة بنود جولة 6 (R6) — **كلها خلصت**

| # | البند | الحالة | الملفات | الأثر المقاس |
|---|---|---|---|---|
| 1 | `csp` UNSCORED + إصلاح `csp_relaxations()` | **خلص** | `labs/dvwa-levels/analyze.py`, `app/scan.py`, `tests/test_endpoint_inputs.py` | صفر على الرقم؛ الـFP بتاع `csp-permissive-script-policy` اختفى من medium (كان 1، بقى 0) |
| 2 | `javascript`/`cryptography` مستحيل + إصلاح `encoding-oracle-probe` | **خلص** | `app/playbook_engine.py`, `tests/test_encoding_oracle.py` | صفر على DVWA — الـplaybook بقى عنده Tier-B token بدل صفر |
| 3 | شرط سالب عام للـcsrf | **خلص** | `app/playbook_engine.py`, `tests/test_csrf_token_suppression.py` | **−1 high، −1 impossible** (اتنين FP اتشالوا) |
| 4 | كاشف timestamp + hash-sequence | **خلص** | `app/detection_probes.py`, `app/scan.py`, `tests/test_detection_probes.py` | **+1 low، +1 medium، +1 high**، impossible فضل none |
| 5 | سكان رسمي medium+high | **خلص** | — | `authbypass` = OK عند medium، `none` عند high/impossible |
| 6 | تكرار مزدوج للهامش | **خلص** | — | **p1 = p2** في الأربع levels بالحرف |

### المصفوفة النهائية — التفكيك الكامل

كل الأرقام على **نفس المكتبة (366)** و**نفس الـflag**، فالفروق من الكود بس.

| مرحلة | low | medium | high | impossible | الإجمالي |
|---|---|---|---|---|---|
| `p0c` كود جولة 5 | 13 | 12 | 11 | 11 | **47/60** |
| `p0b` + بند 4 (`weak_id`) | 13 | 13 | 12 | 11 | **49/60** |
| `p1` + بنود 1+2+3 | 13 | 13 | 11 | 10 | **47/60** |
| `p2` تكرار | 13 | 13 | 11 | 10 | **47/60** |

**الصافي = صفر.** بند 4 ضاف **+2** (medium وhigh)، والبنود 1+2+3 شالت
**−2** (high وimpossible، FPين حقيقيين). الجولة **مرفعتش الرقم** —
استبدلت كشفين وهميين بكشفين حقيقيين.

**`high` أوضح مثال:** 11 قبل و11 بعد، بس قبل كان فيه `csrf` وهمي وناقصه
`weak_id` حقيقي، وبعد بالعكس.

> `t51-p0` (46/60) **ملغي**: اتقاس على مكتبة بتتغيّر في نصه (316→366).
> الأساس المعتمد `p0c`. تفاصيل C6 في `CONFLICTS.md`.

**اختبارات:** 1203 اختبار (بدون `test_pilot_*`) — فشل واحد معروف
(`test_index_is_current`) وصفر error. الـ200 error اللي ظهرت في التشغيل
الكامل **كانت عَرَضية** واتصلحت من صاحبها (تحت).

### الـsuite — نتيجة الجولة 6 (R6) + تصحيح جولة 7

**التشغيل الكامل وقتها (`discover -p "test_*.py"`): 2267 اختبار، فشلين، 200 error.**

| # | النتيجة | السبب | بتاعي؟ |
|---|---|---|---|
| 1 | FAIL `test_index_is_current` | `SyntaxError` في `scripts/build_curriculum_index.py:163` — f-string بـPEP 701 (Python 3.12+) والـvenv 3.11.9. الملف **مش متعدّل** (`git status` نضيف) | ❌ معروف مسبقًا |
| 2 | FAIL `test_cookie_evidence.CsrfReachabilityTest.test_csrf_route_is_suggested` | **regression من البند 3**: الاختبار كان بيبني finding على مسار `csrf` من غير فورم، والبند 3 بقى يشترط input. **اتصلح** بتحديث الاختبار للعقد الجديد + 2 اختبارات تثبّت الشرطين | ✅ **اتصلح** |
| 3 | 200 error | من **250 ملف `tests/test_pilot_opencode3_*.py`** (غير متعقّبين، لإيجنت تاني)، كانوا بينادوا `check_check_<name>` | ❌ مش بتاعي — **واتصلح من صاحبه** |

> **تصحيح (R7، 2026-10-28 17:20):** الـ200 error **مش عيب دائم**. أعدت
> تشغيل نفس الأمر بالظبط:
> `discover -p "test_pilot_opencode3_*.py"` → **231 اختبار، OK**.
> السبب: الملفات كانت **بتتكتب** وقت تشغيلي (الـ`mtime` بتاعها 11:57،
> والـsuite خلص 11:53 — يعني كانت بتتغيّر تحت إيدي). الإيجنت التاني
> صلّح الاسم من `check_check_x` لـ`check_x` بعد كده.
>
> ده بالظبط سيناريو C6 اللي الـlead وثّقه: `app/checks_pilot/` هو
> **shared staging directory** لإيجنتس متوازية (موثّق في
> `Lab Prep Talk/Opencode_module.md` §Incidents). **مش عيب في الأداة.**

**التحقق من النقطة 3:** `python -m unittest discover -s tests -p "test_pilot_opencode3_*.py"`
→ `Ran 231 tests ... FAILED (errors=200)`. يعني الـ200 كلها محسوبة على الملفات
المولّدة دي، ومفيش أي error من ملف تاني.

**التشغيل النضيف** (71 موديول، بدون `test_pilot_*`): جاري — النتيجة تحت.

## CHANGE REQUESTS

> ملفات مشتركة: `app/db.py`, `app/cli.py`, `app/web.py`, `app/checks.py`.
> الشكل: `REQUEST: <ملف> — <سطور> — <التغيير> — <السبب> — <الأثر>`

### REQUEST-001 — `tests/test_regressions.py` — لازم يتعمل قبل أي مسح حي
**من:** A · **التاريخ:** 2026-10-27 20:26 · **الحالة:** **خلص في جولة 7**

```
REQUEST: tests/test_regressions.py — أعلى الملف — أضف قبل أي import للتطبيق:
         os.environ.setdefault("UDJAT_DISABLE_RECONCILE", "1")
         السبب: ProjectCase بيبني التطبيق، و create_app() بينادي
         reconcile_interrupted_scans() اللي بيعلّم أي scan "running" في
         PROJECTS_DIR كلها إنه failed — بما فيها scan شغال فعلاً في عملية تانية.
         الأثر: بدون كده، أي تشغيل للـsuite أثناء مسح حي بيبوّظ سطر المسح.
```

**الخلفية (حادثة حقيقية، مش نظرية):** تشغيل `tests.test_crawl_modes` بتاعي
الساعة 17:17:40 علّم `dvwa14-high#1` (شغل B، كان شغال) إنه `failed`. عملية B
كمّلت بعدها وحدّثت السطر لـ`partial` الساعة 17:18:54، فالبيانات ما ضاعتش
(108 findings، 66 endpoints). بس الخطر حقيقي.

**اللي عملته:** حرست `reconcile_interrupted_scans()` بـ`UDJAT_DISABLE_RECONCILE`
في `app/web.py` (قرار lead، تعديل 6 سطور، افتراضيًا السلوك زي ما هو)، وحطيت
العلم في `tests/test_crawl_modes.py` بتاعي. **باقي ملفات الاختبار لسه مكشوفة**
— وده الـREQUEST فوق.

> **إغلاق (R7، 2026-10-28 17:35):** اتعمل. `os.environ.setdefault(
> "UDJAT_DISABLE_RECONCILE", "1")` اتضاف في `tests/test_regressions.py`
> **قبل** أي import للتطبيق، جنب `UDJAT_DISABLE_SCHEDULER`. كل ملفات
> الاختبار اللي بتورّث `ProjectCase` بقت محمية من غير ما كل ملف يحط العلم
> بنفسه. التحقق: `tests.test_regressions` → **36 اختبار OK**، والعلم
> بيتقرأ = 1.
>
> ملاحظة: `setdefault` مش `[...] = "1"` عن قصد — لو حد عايز يشغّل
> الـreconcile عمدًا في اختبار معيّن، يقدر يظبطه قبل الاستيراد.

### REQUEST-002 — `app/playbook_engine.py` (B) — نصف Phase 2 اللي بيحرك الرقم
**من:** A · **التاريخ:** 2026-10-27 20:45 · **الحالة:** **مقفول — "مش مطلوب"** (مش "خلص")

```
REQUEST: app/playbook_engine.py — structural_tokens() + _response_tokens()
السبب: ترقية الكوكيز محتاجة class للـcookie attributes. A بيعمل نصيبه في
       app/crawl_modes.py (endpoint_evidence بيحمل cookies و signals)، بس
       _response_tokens مش بيقرأهم، و structural_tokens مفيهوش class للكوكي.
المطلوب من B:
  1. structural_tokens: class جديد "cookie" لتوكنز بالشكل cookie:<attr>.
  2. _response_tokens: من entry["cookies"]، لو أي كوكي فيه samesite فاضي
     أو secure=false، طلّع cookie:no-samesite / cookie:no-secure
     (نفس القيم اللي app/signals.py بيحسبها بالفعل).
  3. متطلّعش hdr:set-cookie العريض — ده Tier-B مجاني على أي login response.
الأثر: القياس اللي اتعمل في الجولة 4 (measure_cookie_projection.py) بيقول
       +2 suggestions / +4 modules على csrf لو الترقية اتعملت. الهامش 0.025
       بس (0.3748–0.3769 على عتبة 0.35)، فلازم control على target مش DVWA.
```

**ملاحظة:** نصيبي أنا (إضافة المفتاحين للـprojection) هيتعمل في Phase 2 ومش
هيحرك أي رقم بمفرده — ومش هقدّم رقم منسوب ليه.

#### تصحيح (من A، 2026-10-27 22:05) — **فرضية الـREQUEST كانت غلط**

قرأت `app/playbook_engine.py` بنفسي بدل ما أفترض. الحقيقة:

- `_cookie_attribute_tokens` **موجودة بالفعل** في `playbook_engine.py:1736`.
- بتطلّع `cookie:no-samesite` / `no-httponly` / `no-secure` /
  `samesite-none-insecure`، بوزن 1.25، وclass اسمها `"cookie"` وهو **Tier B**
  (`hdr`/`cve`/`tmpl`/`param`/`file`/`status`/`tech`/`body`/`form`)، يعني
  بتقبل لوحدها من غير شرط الـ"توكنين في حقلي بيانات مختلفين".

يعني **B مش محتاج يضيف أي حاجة**. اللي كان ناقص هو حاجة واحدة بس: إن
`endpoint_evidence()` (ملفي) كان بيرمي `cookies` و`signals` من الـ15 مفتاح،
فالتوكنز كانت بتتحسب وتتقطّع قبل ما توصل للـmatcher. بعد ما ضفت المفتاحين،
`csrf` بقى `OK rank1` **من غير أي تعديل في ملف B**.

**الأثر على التقييم:** الطلب اتقفل كـ"مش مطلوب" مش كـ"خلص". صفر سطور اتغيرت
في `playbook_engine.py` بسبب REQUEST-002. الرقم اللي اتحرك في Phase 5 منسوب
للتعديل بتاعي في `crawl_modes.py` — وده اللي لازم يتقال، مش العكس.

### REQUEST-003 — `app/playbook_engine.py` (B) — إشارة سالبة: توكن موجود ⇒ مفيش "token missing"
**من:** A · **التاريخ:** 2026-10-28 00:20 · **الحالة:** **خلص في جولة 6** · **النوع:** إصلاح دقة (بيرجّع رقم لتحت، مش لفوق)

> **إغلاق (R6، 2026-10-28):** اتعمل فعليًا في `app/playbook_engine.py`
> كشرط سالب عام مش كتعديل في الـplaybook: `_csrf_contradicted()` +
> `_csrf_token_fields()` + `_has_input_evidence()`، ومربوط في `_score_with`
> جنب `_contradicted_by_capture`. النتيجة: `csrf` بقى `--` عند high
> وimpossible، وفضل `OK` عند low وmedium. الاختبارات في
> `tests/test_csrf_token_suppression.py` (11 اختبار).

```
REQUEST: app/playbook_engine.py — _score_with() / _suppressed_tok()
السبب: الماتشر بيقدر يشوف إن التوكن غايب، بس مش بيقدر يشوف إنه موجود.
       playbook الـcsrf اسمه "state-changing endpoint with NO anti-CSRF token"،
       ومع ذلك بيرشّح صفحة فيها <input type="hidden" name="user_token">.
الأثر: عند impossible فيه match للـcsrf على /vulnerabilities/csrf/ — وده
       **false positive**، لأن الـform فيه user_token:hidden صريح.
```

**الدليل (مقروء من الـDB، مش مُستنتَج):** `evidence_report.py` على نفس المسار
`/vulnerabilities/csrf/`:

| level | form fields | الحكم |
|---|---|---|
| low | `password_new`, `password_conf` — **مفيش توكن** | match صحيح |
| impossible | `password_current`, `password_new`, `password_conf`, **`user_token:hidden`** | match **غلط** |

**اللي بيخلّي ده قاطع:** الـplaybook نفسه، في `verification.false_positive`
بتاعه، بيقول حرفيًا: *"The endpoint rejects a token-less request (403/419), or
**requires a per-session token**, or the session cookie is SameSite=Strict…"* —
يعني الـplaybook بيعتبر حالة impossible false positive بنص كلامه، بس الماتشر
مالوش طريقة يعبّر عن الشرط ده. آلية `exclude:` الموجودة بتاخد **مسارات بس**
(`exclude: [/login]`)، مش توكنز.

**المطلوب (أقل تغيير ممكن):** توسيع `exclude` يقبل نمط توكن، مثال
`exclude_tokens: ["form-param:user_token"]`، ويترشّح في `_suppressed_tok`
زي `exclude` بالظبط. أو أي شكل تختاره — الشرط الوحيد إنه يكون **إشارة سالبة
حقيقية**، مش رفع للعتبة.

**ليه مش عملته أنا:** `playbook_engine.py` ملف B. ومش هعدّل عتبة ولا أشيل
التوكن من الـprojection — ده هيخرّب الـtrue positive عند low كمان.

**الأثر على الأرقام:** impossible بينزل من 11/16 لـ**10/16**. أنا **مش** بحسب
الـ+1 ده في أي رقم هقدّمه. ده إصلاح دقة، والرقم اللي هيطلع بعده هو الصح.

### REQUEST-004 — `app/detection_probes.py` (مش ملفي) — `check_weak_session` بيقرا عدّاد عشري بس
**من:** A · **التاريخ:** 2026-10-28 00:30 · **الحالة:** **خلص في جولة 6** · **النوع:** توسيع قدرة (مش إصلاح عيب)

> **إغلاق (R6، 2026-10-28):** اتعمل الحل الكامل مش نسخة مصغّرة.
> `identifier_verdict()` في `app/detection_probes.py` بيعرف تلات مخططات:
> عدّاد حسابي، **ساعة السيرفر** (ثواني أو مللي)، و**hash لعدّاد صغير**
> (md5/sha1/sha256، متحقَّق بإعادة الحساب). اختبار القبول الإلزامي
> (impossible = 40-hex عشوائي → `inconclusive`) موجود كاختبار وحدة
> **واتأكد حيًّا على الهدف**. الأثر: +1 low، +1 medium، +1 high.

```
REQUEST: app/detection_probes.py — check_weak_session()، سطر 196–197
الحالي: if value is None or not value.isascii() or not value.isdecimal() ...
        → ValueError('no plain numeric identifier sample; bounded arithmetic
          detector does not cover this scheme')
```

**ده مش bug — الكود بيرفض بأمانة.** ده اللي خلاني أوثّق الـ4 levels بدل ما
أقول "الأداة فشلت": الأداة **بتقول** إنها مش بتغطي المخطط، ومش بتخمّن.

**القياس الفعلي (6 POSTs لكل level بجلسة حقيقية):**

| level | القيم المرصودة | الحكم الحقيقي | الأداة |
|---|---|---|---|
| low | `1,2,3,4,5,6` (delta=1) | ضعيف | ✅ `confirmed` |
| medium | `1793132768` × 6 (`time()`) | **ضعيف فعليًا** | ❌ `inconclusive` |
| high | `md5("1")`, `md5("2")`, … (متحقَّق) | **ضعيف فعليًا** | ❌ `inconclusive` |
| impossible | 40-hex عشوائي | قوي | `inconclusive` (صح) |

`1793132768` = `2026-10-27 20:26:08` UTC — متحقَّق. و`md5("1")` متطابق حرفيًا
مع أول قيمة مرصودة. يعني medium/high **مش false negatives بسبب عيب**، لكن
الأداة مش قادرة تعبّر عنهم.

**المطلوب لو الـlead قرر إنه يستحق:** كاشف تاني بجانب العدّاد الحسابي —
(أ) طابع زمني بـثانية/مللي ثانية، (ب) hash لمدخل تسلسلي. **بشرط:** أي كاشف
جديد لازم يفضل `inconclusive` عند impossible (40-hex عشوائي) — وإلا هيبقى
بيولّد FP مقابل +1. ده اختبار قبول إلزامي، مش اختياري.

**الأثر المتوقع لو اتعمل:** +1 عند medium و+1 عند high (B's levels).
**مش بحسبه في أي رقم دلوقتي** لأنه مش موجود.

## بلوكرات
_(فاضي)_

## حسم نقطتي B (من A، 2026-10-27 23:45)

### P1 — تطابق Phase 0 للطرفين: **مؤكَّد**

B سجّل رقمه في `NOTES.md` وطلب تأكيد إن نصيبه متطابق. **أعدت تشغيل
`analyze.py` بنفسي على مشاريع B** — مش أخدت الرقم من دفتره:

| level | OK | المالك | المشروع | مطابق لـ`dvwa13`؟ |
|---|---|---|---|---|
| low | **10/16** | A | `dvwa14-p0-low` | ✅ |
| impossible | **10/16** | A | `dvwa14-p0-impossible` | ✅ |
| medium | **10/16** | B | `dvwa14-medium` | ✅ (تحقق مستقل) |
| high | **10/16** | B | `dvwa14-high` | ✅ (تحقق مستقل) |

**المجموع: 40/64 = 62.5%** — مطابق للأساس بالظبط. الأربع مستويات مقاسة
بنفس الكود ونفس الأدوات، ومفيش أي انحراف.

**فحص إضافي على بيانات B** (لأن `cookies=None` في الـlog كان مقلقًا):
كل الجلسات الأربع `role=admin`, `cookie_count=2`, ومثبتة على مستواها
الصحيح (`security=low/medium/high/impossible`). والـ`cookies=None` هو
مجرد رسالة الـCLI وقت الحفظ، مش جلسة فاضية. والدليل إن الـauth side
مختلف فعليًا عن الـanon: 32/63 (medium) و33/65 (high).

### P2 — ملكية الـ5 ملفات CORS: **B**

```
playbooks_drafts/opencode4-cors-expose-headers-wildcard.yaml
playbooks_drafts/opencode4-cors-http-origin.yaml
playbooks_drafts/opencode4-cors-methods-wildcard.yaml
playbooks_drafts/opencode4-cors-null-origin.yaml
playbooks_drafts/opencode4-cors-wildcard-credentials.yaml
```

الخمسة كلهم في `playbooks_drafts/`، و`§4.2` بيدي `playbooks_drafts/*.yaml`
لـB. **فالملكية B، ومش محتاج يستنى حد.** (`playbooks/cors-live-probe.yaml`
ملف تاني شغال، مش من الخمسة الميتين.)

## قرارات الـlead

| # | التاريخ | القرار | السبب |
|---|---|---|---|
| D1 | 2026-10-27 20:00 | الـtests مقسومة بالملف بين A و B بدل `tests/**` لـB | العقد الأول كان هيمنع A من اختبار تغييراته |
| D2 | 2026-10-27 20:26 | `UDJAT_DISABLE_RECONCILE=1` يحمي `reconcile_interrupted_scans()` | العملية الواحدة مش صحيحة في إعداد الـduo: مسح حي في عملية تانية بيبان ميت. حادثة موثقة أعلاه |
| D3 | 2026-10-27 20:05 | `192.168.1.13:8000` هو واجهة Udjat (uvicorn، 401) مش target | متتحسبش كهدف في أي قياس |

## R9-BROWSER — طبقة المتصفح (2026-10-29)

- **مبنية ومختبرة محليًا، مش مقاسة على target.** Playwright/Chromium اتضافوا
  كطبقة **verifier**، مش crawler: candidate من الـrecon → observation معزولة →
  finding فقط لو الـcanary ظهر عند sink في **N تشغيلات متتالية** (default 3).
- كل السلوك من `config/browser-verify.yaml`: allowlist إلزامي (فاضي افتراضيًا)،
  methods (GET/HEAD + `--allow-method`)، pacing، timeouts، confirmations،
  detectors، sinks، UA/headers، logging.
- 9 detectors: DOM XSS, CSTI, prototype pollution, DOM redirect, link execution,
  DOM data manipulation, link manipulation, JS versions. FX3 بيقرأ النسخ من
  الـruntime ويقارنها بـ`app/browser/cve-db.yaml` المحلية.
- **الاختبارات:** 26/26 unit بدون متصفح، 11/11 live على صفحات `127.0.0.1`
  فقط (اتعملت على جهاز التأليف قبل التسليم)، و10/10 تشغيلات ثابتة.
  التفاصيل: `labs/real-world/REPORT-2026-10-29-browser-layer.md`.
- **DVWA 47/52 لم يتغيّر**: الطبقة منفصلة تمامًا عن `app/scan.py`؛ لا يوجد
  أي استدعاء من مسار المسح. إعادة القياس على Kali في `KALI-SETUP.md`.
- **التجربة (DVWA DOM XSS + ginandjuice) لم تُنفّذ في التسليم** — أوامرها
  وبواباتها في `labs/real-world/KALI-SETUP.md`.

## R11 — جولة الدليل على ginandjuice (2026-10-29)

- **13/17 خلية بدليل تنفيذ فعلي** (كانت 9): اتضافت header injection (#10، CRLF في
  `category`)، SQLi (#12، `quote signal: HTTP 500`)، login reflected XSS (#15)
  وlogin DOM data manipulation (#16، POST فاشل بيرجّع `';alert(...);//` جوه
  inline script). التفاصيل: `labs/real-world/REPORT-2026-10-29-round11.md`.
- **الاقتراح بقى يحمل قياسه**: `_quote_measure` واحدة للاتجاهين، و`_quote_label`
  بيكتب الـstatus اللي اتشاف؛ الـprobe بيتابع redirect نفس الهوست (http:80 → https).
- **DVWA control**: الـlive scan على 8081 لسه مش ممكن (البورت بيتم رميه في
  `parse_target_input`)، فالقياس اتعمل بـreplay: **14 → 14، 0 added، 0 lost**.
- **بوابة الـmutation**: استثناء loopback واحد (صراحةً: `deny` صريح بيغلبه)،
  لأن المنع الشامل كسر 45 اختبار. `test_mutation_gate` 11/11.
- لسه مفتوح: #6 base64 (غير مختبرة كفاية)، #11 link manipulation (same-origin)،
  #13 XXE (بدون OAST)، ودورة `port-aware targets`.

## R12 — الفجوات المتبقية (2026-10-29)

- **صفر تغيير في الكود.** الجولة قياس وتشخيص للأربع الباقية.
- **#11 link manipulation**: كل sink على /catalog إما URL-encoded (href) أو
  HTML/JS-escaped (attribute/string) → مفيش cross-origin ممكن. مرفوضة عمليًا.
- **#13 XXE**: كيانات داخلية تتوسّع (200 مع `&udjat;` = "1")، كيانات SYSTEM
  تتحل لفراغ (`php://filter` رجّع 200 بدل رفض "must be a number")، parameter
  entities مرفوضة صراحة، ورقم المخزون عشوائي (320/729/189 لنفس الطلب) →
  مفيش in-band proof ولا blind oracle. مقفولة بدليل.
- **#6 base64**: صفر atob/btoa، ولا بارامتر بيحمل base64، وTrackingId cookie
  مالوش أثر (5 نسخ → نفس 200/16837). محجوبة بمعلومة ناقصة.
- **IDOR**: بانتظار موافقة محددة (إنشاء order + قراءته anonymously).
- التفاصيل: `labs/real-world/REPORT-2026-10-29-round12.md`.

## R13 — خريطة البارامترات وآخر آلية XXE (2026-10-29)

- `/catalog` بيقرأ **بارامترين بس** من 32 اسم اتجرّبوا (64 GET): `category`
  و`searchTerm`. الباقي بيرجّع الصفحة نفسها بايت-بايت (16837).
- **#11 link manipulation**: الـhref الوحيد بيتغذّى من JSON بيترمّز server-side
  (`%2f`) → مفيش cross-origin. مرفوضة بدليل.
- **#6 base64**: صفر فك base64 على البارامترين. الحجب باقي على اسم البارامتر.
- **#13 XXE**: XInclude مرفوض لأن الفلتر بيرفض `xmlns` نفسه (bare 200 مقابل
  400 مع xmlns، بدون أي include). الآلية مش موجودة.
- **الإصلاح العام**: `opencode3-xxe-file-read` — إثبات قراءة ملف بـdifferential
  بين مسار موجود ومسار مستحيل، مع شرط ثبات كل ذراع (12 اختبار).
- التفاصيل: `labs/real-world/REPORT-2026-10-29-round13.md`.

## R14 — سد فجوة الاكتشاف (2026-10-29)

- `app/param_map.py`: خريطة بارامترات read-only (GET) بـbaseline مزدوج، canary
  فريد، تمريرة base64 اختيارية، وتصنيف context (attribute/script/text).
  `--scope` إجباري، مفيش POST، مفيش verdict.
- 14 اختبار (منهم سيرفر loopback حقيقي).
- صفر تغيير على الهدف: الجولة قياس-صفر، والفجوة اللي سدّتها كانت **اكتشاف**
  مش كشف.
- التفاصيل: `labs/real-world/REPORT-2026-10-29-round14.md`.

## R15 — IDOR: الخطوتان المسموح بيهم (2026-10-29)

- استطلاع read-only: `/catalog/cart/checkout` هو مسار الطلب، والفورم فيه
  `csrf` بس — **مفيش حقل إيميل**، والطلب بياخد هوية الحساب.
- `POST /catalog/cart` نجح (صنف واحد في سلة guest)، و`POST /catalog/cart/checkout`
  اتحوّل لـ`/login?redirect=cart` → **الـguest checkout ممنوع**.
- يعني (1)+(2) مش كافيين: مفيش order من غير جلسة، ومفيش canary إيميل من غير
  تسجيل/تعديل حساب — الاتنين خارج الموافقة.
- محتاج قرار: A) login بحساب الـlab المنشور، B) حساب canary جديد، C) إغلاق
  الخلية. التفاصيل: `labs/real-world/REPORT-2026-10-29-round15.md`.
