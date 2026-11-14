# Phase 05 — Agent A (low + impossible)

**التاريخ:** 2026-10-28 00:25 · **المشاريع:** `dvwa14-p5-low`, `dvwa14-p5-low-noprobe`,
`dvwa14-p5-impossible`, `dvwa14-p6-low`

---

## 1. اللي اتعمل

Phase 5 عندي مكنش فيه إصلاح جديد. اللي اتعمل هو **قياس** التعديلات التلاتة اللي
خلصت في Phase 2/3/4 على الأربع levels، مع control يفصل كل سبب عن التاني.

| # | التعديل | الملف | الـphase |
|---|---|---|---|
| 1 | `endpoint_evidence()` بيحمل `cookies` + `signals` + `post_actions` + `script_refs` | `app/crawl_modes.py` | 2 |
| 2 | شيل الـFP من `_bridge_session_and_csrf` + `UDJAT_WEAK_ID_PROBE` | `app/scan.py` | 3 |
| 3 | `_bridge_authz` بياخد مرشحينه من `script_refs` | `app/scan.py` | 4 |

**سبب الـcontrol:** التلاتة بيأثروا على نفس الرقم، فلو قِست "قبل/بعد" مرة واحدة
مش هعرف أنهي تعديل حرّك أنهي module. عشان كده عملت مسحين متطابقين في كل حاجة
ما عدا الـflag (`p5-low` بـflag و`p5-low-noprobe` بدونه).

---

## 2. القياس — قبل/بعد

### low

| المشروع | flag | OK | matches | findings | ملاحظة |
|---|---|---|---|---|---|
| `dvwa14-p0-low` (الأساس) | — | 10/16 | 21 | — | |
| `dvwa14-p5-low` | `WEAK_ID_PROBE=1` | **12/16** | 23 | 107 | أول قياس |
| `dvwa14-p5-low-noprobe` | بدون | **11/16** | 22 | 106 | control الـflag |
| `dvwa14-p6-low` | `WEAK_ID_PROBE=1` | **12/16** | 23 | 107 | **إعادة** بعد إعادة هيكلة الـauthz — طلّع نفس الرقم (تأكيد إن `csrf`+`weak_id` مستقرين) |
| `dvwa14-p7-low` | `WEAK_ID_PROBE=1` | **13/16** | 24 | 108 | **بعد إصلاح عيبين الـauthz** — `authbypass` اشتغل من مسح كامل |

الرقم المعتمد لـlow هو **13/16** (`dvwa14-p7-low`)، لأنه الوحيد اللي اشتغل
بالكود الحالي بالكامل ومن غير أي تدخل يدوي.

### الـdiff النهائي p0 → p7 (low): 21 → 24 matches (+4 / −1)

```
+ authorization-matrix                  /vulnerabilities/authbypass/authbypass.js (authz_exposure)
+ csrf-detection-methodology-...        /vulnerabilities/csrf/ (endpoint)
+ csrf-detection-methodology-...        /vulnerabilities/csrf/test_credentials.php (endpoint)
+ weak-session-id-probe                 /vulnerabilities/weak_id/ (discovered_cookie)
- weak-session-id-probe                 / (discovered_cookie)      ← الـFP اللي اتشال
```

**الـfinding بتاع authz كامل، زي ما اتكتب في الـDB:**

```
value  : 192.168.1.13/vulnerabilities/authbypass/get_user_data.php ? 5 records to user
result : authz bridge: session with role 'user' received 5 identity records from
         /vulnerabilities/authbypass/get_user_data.php, which anonymous access does
         not receive; the 'admin' session receives 5
url    : http://192.168.1.13:80/vulnerabilities/authbypass/get_user_data.php
priv=admin (5)   ord=user (5)   anon=0   referenced_from=authbypass.js
```

ده **true positive** مش إحصائي: الطرف `gordonb` (role=user) بياخد الـcollection
كاملة، والزائر المجهول بياخد `{"result":"fail","error":"Access denied"}`.
وده بالظبط تعريف ثغرة `authbypass` في DVWA عند low.

**قيد لازم يتقال:** الـfinding متربط في الـDB بـ`endpoint_id` بتاع
`authbypass.js` (السكريبت اللي بينادي الـendpoint)، لأن `get_user_data.php`
مالهاش صف في `endpoints` أصلًا (الـcrawl عمره ما وصله — ده سبب استخدام
`script_refs` من الأساس). الـ`url` و`path` في `raw_json` صح 100%، بس الربط
العلائقي بيشاور على السكريبت. ده قيد بنيوي، مش خطأ في الحكم.

الـdelta الصافي: **+2**، بس متقسّم على سببين مختلفين تمامًا:

| module | قبل | بعد | السبب الحقيقي |
|---|---|---|---|
| `csrf` | none | **OK rank1** | الـprojection fix (`cookie:no-samesite` بقى بيوصل للماتشر) |
| `weak_id` | none | **OK rank1** | الـflag — والدليل إنه بيرجع `none` بدون الـflag |

**الـdiff بالـ`match_diff.py` (low): 21 → 23 (+3 / −1):**

```
+ csrf-detection-methodology-...  /vulnerabilities/csrf/
+ csrf-detection-methodology-...  /vulnerabilities/csrf/test_credentials.php
+ weak-session-id-probe           /vulnerabilities/weak_id/
- weak-session-id-probe           /
```

السطر الأخير هو أهم سطر في التقرير: الـmatch القديم كان على `/` — وده كان
**false positive** (أي كوكي في أي رد كان بيترشّح). الجديد على
`/vulnerabilities/weak_id/` — المكان الصح. يعني `weak_id` عدّد +0 في الإجمالي
لكن **اتغيّر من غلط لصح**. الـ+1 في الـHIT جه من الـflag، مش من الـFP.

### impossible

| المشروع | flag | OK | matches | findings |
|---|---|---|---|---|
| `dvwa14-p0-impossible` (الأساس) | — | 10/16 | 19 | — |
| `dvwa14-p5-impossible` | `WEAK_ID_PROBE=1` | **11/16** ← **مش محسوب** | 20 | 104 |

**الـ11/16 ده مش رقمي.** الـ+1 كله `csrf` على `/vulnerabilities/csrf/`، وهو
**false positive** — والسبب موثّق في القسم 5 وفي REQUEST-003. الرقم اللي
بعتبره صحيح لـimpossible هو **10/16** زي الأساس بالحرف.

### الـtotals للـPhase 5 (low + impossible)

| level | الأساس | بعد Phase 5 | المحسوب |
|---|---|---|---|
| low | 10/16 | 13/16 | **13/16** ✅ |
| impossible | 10/16 | 11/16 | **10/16** (الـ11 فيها FP — REQUEST-003) |
| **مجموع A** | **20/32** | — | **23/32** (بعد استبعاد الـFP) |

**الـ+3 في low اتوزّعوا كده:** `csrf` (projection fix) · `weak_id` (الـflag) ·
`authbypass` (الـbridge بعد إصلاح عيبين).

---

## 3. الـcontrol (target مش DVWA)

الـcontrol الحقيقي هنا **مش** target تاني — هو **نفس الهدف بنفس الكود وبدون
الـflag**. ده أنضف من أي target خارجي لأنه بيعزل المتغير الوحيد:

| المقارنة | النتيجة | اللي بيثبته |
|---|---|---|
| `p5-low` مقابل `p5-low-noprobe` | 12/16 مقابل 11/16 | الـ+1 بتاع `weak_id` سببه الـflag **بالظبط**، مش أي حاجة تانية |
| `p5-low` مقابل `p5-low-noprobe` على `csrf` | الاتنين **OK** | الـ+1 بتاع `csrf` سببه الـprojection fix، **مش** الـflag |
| `p5-low` مقابل `p0-low` على `weak-session-id-probe` | `/` ← `/vulnerabilities/weak_id/` | الـFP اتشال والـTP اتحط |

الـtargets الحقيقية (PilotLab / ginandjuice / firingrange) مؤجّلة لـPhase 8
زي ما البرومبت طلب — لأن الهدف منها كشف الـFP على مواقع مش DVWA.

---

## 4. الـregression

**صفر regression على الأربع levels.** مفيش module نزل في أي level:

- low: 10 → 13 (مفيش حاجة نزلت)
- impossible: 10 → 11 مطروح منها الـFP = 10 (مفيش حاجة نزلت)
- medium/high: مش بتوعي، وB قاسهم في تقريره

الـmatches في low زادت 21 → 24، والـ−1 الوحيد هو الـFP اللي اتشال (وده مكسب).

**الاختبارات:** 3 tests جديدة في `tests/test_endpoint_inputs.py`
(`AuthzCandidateTests`) بتثبّت العيبين. **اتأكدت إنها حمراء على الكود القديم
وخضراء على الجديد** — مش بس خضراء:

```
على الكود القديم  : FAILED (failures=3)
  AssertionError: '.../api/users.php' not found in
                  ['.../static/app.js', '.../static/app.js', '.../static/app.js']
                  ← الكود القديم كان بيفحص السكريبت نفسه 3 مرات
على الكود الجديد  : OK (3 tests)
```

الطريقة: أخدت نسخة من `app/scan.py` (md5 `6d68c305…`)، رجّعت السطرين،
شغّلت، رجّعت النسخة، وتأكدت إن الـmd5 زي ما هو قبل ما أكمل.

---

## 5. اللي فشل

### 5.1 `authbypass` — **عيبين حقيقيين في الكود بتاعي**، مش توقيت

أول تفسير كتبته كان "توقيت": `dvwa14-p5-low` خلص 20:50:34 و`scan.py` اتعدّل
20:55:48، فالمسح اشتغل بالكود القديم. التفسير ده **صح لـ`p5-low` بس** — وأنا
غلطت لما وقفت عنده.

الدليل إنه كان تفسير ناقص: `dvwa14-p6-low` اشتغل **بعد** التعديل بالكامل،
وطلّع برضه `authbypass none`. يعني التعديل كان موجود وبرضه مش بيشتغل. ساعتها
بس بدأت أتتبّع الشروط واحد واحد بدل ما أفترض.

**العيب الأول — `script_refs` مكانها غلط:**

```python
for path in (capture.get("script_refs") or ()):        # ← دايمًا None
```

`db.endpoint_captures()` بيرجّع `SELECT *` من جدول `endpoint_captures`،
والأعمدة هي: `endpoint_id, scan_id, host, path, url, status, classification,
anon_json, auth_json, error, captured_at`. **مفيش عمود اسمه `script_refs`.**
هي جوه `auth_json` كـJSON. فالـloop كان بيلف على `None` و**مابيعملش أي حاجة
بصمت** — من غير استثناء ولا log.

اتأكدت من الداتا نفسها: `authbypass.js` عنده
`script_refs: ['/vulnerabilities/authbypass/change_user_details.php',
'/vulnerabilities/authbypass/get_user_data.php']` — البيانات موجودة صح،
والكود مش شايفها.

**العيب الثاني — الفلتر كان بيقبل أي امتداد:**

```python
ENDPOINT_EXT_RE = re.compile(r"\.[a-z0-9]{2,5}$", re.I)
```

ده بيقبل `.md` و`.css` و`.png` و`.yml` و`.ico`. فطلعت **24 مرشّح كلهم زبالة**
(`/README.ar.md`, `/dvwa/css/main.css`, `/dvwa/images/logo.png`, `compose.yml`…).
والـcap هو `AUTHZ_MAX_CANDIDATES = 8`، فالمحاولات الثمانية اتاكلت في أول 8
ملفات README، والاتنين الحقيقيين (اللي جايين من `script_refs`، وكانوا آخر
القايمة) **عمرهم ما اتجرّبوا**.

**الإصلاح (`app/scan.py`):**

1. `_side_field(capture.get("auth_json"), "script_refs")` — القراءة من المكان الصح.
2. `STATIC_EXT` — deny-list للامتدادات الثابتة (`.css`, `.js`, `.png`, `.md`,
   `.yml`, `.pdf`…) — ملف ثابت مستحيل يكون collection هويات.
3. `candidates = script_candidates + captured_candidates` — اللي الـscript
   بيناديه الأول، لأنه دليل مباشر على data API؛ والمسار المخمّن بعده.

**التحقق بعد الإصلاح (تشغيل الـbridge لوحده على نفس المشروع):**

```
قبل:  INFO: authz bridge: 0 suggestion(s) over 8 candidate(s)
بعد:  INFO: authz bridge: 1 suggestion(s) over 2 candidate(s)
```

والشروط الأربعة اتأكدت يدويًا على `get_user_data.php`:

| الطرف | status | identity records | payload |
|---|---|---|---|
| admin | 200 | **5** | `[{'user_id':'1','first_name':'admin'…}, …]` |
| anonymous | 200 | **0** | `{"result":"fail","error":"Access denied"}` |
| user (gordonb) | 200 | **5** | نفس الـcollection بالكامل |

**ملاحظة أمانة:** الـmatch اللي اتكتب في `p6-low` من التشغيل اليدوي ده
**شلته** (1 finding + 1 match) عشان `p6-low` يفضل سجل نظيف لـ"الكود قبل
الإصلاح" (23 match / 12/16). الرقم النهائي لازم ييجي من مسح كامل
(`dvwa14-p7-low`)، مش من probe يدوي — وده اللي جاري.

**اللي اتعلمته:** "الكود الجديد اشتغل وبرضه فشل" ≠ "الكود القديم اشتغل".
المقارنة الزمنية بتنفي التفسير الغلط، لكن مش بتثبت التفسير الصح. والـ
`try/except` اللي بيلف على `None` بصمت أخطر من اللي بيرمي exception.

### 5.2 الـ`csrf` عند impossible — false positive بـplaybook بيقول إنه FP

ده أهم اكتشاف في الـphase، وطلع من إني راجعت **ليه** الـmatch حصل بدل ما
أحتفل بالرقم.

`evidence_report.py` على نفس المسار `/vulnerabilities/csrf/`:

| level | form fields | التوكن موجود؟ |
|---|---|---|
| low | `password_new`, `password_conf` | ❌ مفيش — الـmatch صح |
| impossible | `password_current`, `password_new`, `password_conf`, **`user_token:hidden`** | ✅ **موجود** — الـmatch غلط |

الماتشر شاف توكنين: `csrf` (من المسار، Tier A) و`cookie:no-samesite`
(Tier B). **مش شاف** إن الصفحة فيها `user_token`. فالـplaybook اللي اسمه
"state-changing endpoint with **no** anti-CSRF token" بيرشّح صفحة فيها توكن
صراحةً.

والدليل القاطع إن ده مش رأيي: الـplaybook نفسه في
`verification.false_positive` بيقول:

> *"The endpoint rejects a token-less request (403/419), or **requires a
> per-session token**, or the session cookie is SameSite=Strict…"*

يعني الـplaybook بيعتبر الحالة دي FP **بنص كلامه**، بس الماتشر مالوش لغة
يعبّر بيها عن الشرط ده. `exclude:` الموجودة بتاخد مسارات بس (`exclude: [/login]`).

**قراري:** مش بحسب الـ+1 ده، وبعتّ REQUEST-003 لـB. ومش هصلحه أنا لأن
`playbook_engine.py` مش ملفي، ومش هشيل `cookies` من الـprojection لأنه هيخرّب
الـtrue positive عند low كمان.

### 5.3 المسح اتعلّم `failed` وهو شغال (تكررت غلطتي)

شغّلت `tests.test_endpoint_inputs` ومسح `dvwa14-p5-low-noprobe` كان حي،
فـ`reconcile_interrupted_scans()` علّم المسح `failed` الساعة 20:55:56. العملية
كمّلت لوحدها (106 findings) والصف اتحدّث، فمفيش بيانات ضاعت — بس ده نفس
الغلطة اللي عملتها قبل كده. **الإصلاح:** ضفت
`os.environ.setdefault("UDJAT_DISABLE_RECONCILE", "1")` في أول
`tests/test_endpoint_inputs.py` (كانت موجودة في `test_crawl_modes.py` بس).
ده بيقفل ملفي؛ `tests/test_regressions.py` لسه مكشوف عند B (REQUEST-001).

---

## 6. اللي مش متأكد منه

| البند | نوع الشك | التفصيل |
|---|---|---|
| `csrf` هامشه ضيق | **قياس** | 0.43 عند low، وده فوق 0.35 بفارق مش صغير. بس الـ`csrf_token` المخفي على `/setup.php` بيرجّع `302 → 200` مش 200 صافي، وده اللي بيفسّر تقلّب الأزواج الهامشية (0.3748–0.3769) في جولات سابقة. محتاج مسح تالت للتأكيد |
| `test_credentials.php` | **نظري** | بيرشّح كمان. الصفحة دي helper لاختبار بيانات دخول، مش endpoint بيغيّر حالة بالمعنى اللي الـplaybook بيوصفه. مش بحسبها FP قاطع لأنها فعلًا بتاخد credentials بدون توكن، بس هي مش هدف الـCSRF الأصلي |
| `weak_id` عند low | **قياس** | الرقم حقيقي (6 POSTs، فروق = 1)، بس الـcapability **مقفولة ورا flag** بشكل افتراضي. لو الـbenchmark بيتحسب بالسلوك الافتراضي، الـ+1 ده مش موجود. لازم الـlead يحكم: هل الـflag مقبول كجزء من الأداة؟ |

---

## 7. تصنيف اللي لسه ناقص

| module | التصنيف | الدليل |
|---|---|---|
| `csrf` @ impossible | **أداة** (دقة، مش هدف) | الصفحة فيها `user_token`، والماتشر مالوش إشارة سالبة → REQUEST-003 |
| `weak_id` @ medium/high | **أداة** | `check_weak_session` بيعرف يقرأ عدّاد عشري بس. medium = `time()`، high = `md5("1")` — الاتنين ضعيفين فعليًا والأداة مش شايفاهم → REQUEST-004 |
| `authbypass` @ low | **أداة/قياس** | الـprobe الحي شغال (1/1/0/0)؛ الـend-to-end لسه بيُقاس في `p6-low` |
| `csp` | **benchmark** | مفيش `Report-Only` هيدر على أي level (0 من 125/127/131/125) — التوصية في `phases/phase-07/recommendation.md` |
| `javascript` | **هدف** | B: مفيش `.map` معلَن ولا مخدوم |
| `cryptography` | **هدف** | B: الهدف مش بيعمل encode |
| `captcha` | **benchmark** | مفيش playbook للـcaptcha في المكتبة أصلًا |

---

## 8. اقتراح للـphase اللي بعدها

1. **`p7-low` يقفل سؤال `authbypass`** — لو طلّع 13/16 (csrf + weak_id +
   authbypass) يبقى الـbridge شغال end-to-end. لو طلّع أقل، يبقى فيه شرط تالت
   لسه مش شايفه، والـprobe اليدوي مش بديل عن المسح.
2. **REQUEST-003 لازم يتحسم قبل ما أي رقم impossible يتقال للـlead** — لأن
   الرقم الحالي (11/16) فيه FP.
3. **Phase 8 controls** على PilotLab + ginandjuice + firingrange هي اللي
   هتثبت إن `_bridge_authz` مش بيطلّع FP على مواقع فيها team directories أو
   multi-tenant lists بطبيعتها.
