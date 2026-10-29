# تشخيص `TP 0 · TN 0 · FP 0 · FN 3 · UNTESTED 3`

تاريخ: 2026-10-20 · **لا تعديل في `app/checks.py` ولا `app/playbook_engine.py`** · `git status` يظهر تعديلًا واحدًا في كود المنتج: `templates/approve.html` (UI، ليس المحرك)

أدوات التشخيص: [`diagnose.py`](diagnose.py) → [`diagnose.json`](diagnose.json) · إعادة القياس: [`run_matrix.py`](run_matrix.py) → [`results.json`](results.json)

---

## 1. «leaks 2» — إيه بالظبط، وأثر الـ scope على مصداقية TP=0

### 1.1 التعريف الفعلي

`leaks` **مش تسريب بيانات ولا تسريب سكوب ولا canary**. هو عدّاد precision:

```python
summary["leaked_suggestions"] = sum(len(r["leaked_suggestions"]) for r in rows)
# r["leaked_suggestions"] = set(suggested_ids) & set(fixture["forbidden_suggestions"])
```

القيمة 2 = **صفّان**، وليس تسريبان مختلفان:

| الصف | الـ playbook المقترح خطأً | forbidden_suggestions في المصفوفة |
|---|---|---|
| `cache-poisoning-vulnerable` | `host-header-password-reset-poisoning` | ممنوع |
| `cache-poisoning-patched` | نفسه | ممنوع |

السبب حسابي بحت: الـ indicator كان `password reset host header` = 5 كلمات (`password, reset, host, header` + keyword `forgot`)، والـ finding الخاص بالـ cache يحتوي `host` و`header` فقط → **2/5 = 0.40 ≥ 0.35** فمرّ. الـ matcher لا يعرف أن «host header» في سياق cache ليس password reset.

**ما لم يحدث (تحقّق لا استنتاج):**
- **لا تسريب بيانات/أسرار:** `leaked_suggestions` تُحسب من `suggested_ids` وحدها؛ لا علاقة لها بـ evidence أو sessions.
- **لا canary:** `canary hits = 0` (assertion داخل `run_matrix.py` يوقف التشغيل لو غير ذلك). تنبيه دقيق: ظهور قيمة الـ canary في body/mailbox **مقصود** — هو إشارة الكشف نفسها. `hits = 0` تعني أن أحدًا لم يطلب `127.0.0.1:5399`، لا أن القيمة لم تُكتب.
- **لا سكوب أوسع من اللازم في التشغيل نفسه:** عدّاد الطلبات الذي أضفته للابات (`servers.COUNTS`) سُجّل **`{}` (صفر طلب)** على كل منافذ اللابات خلال كل استدعاءات `run_check`. كل الاستدعاءات توقفت قبل أي HTTP: `run_check` يفحص scope ثم `_validate_inputs` ثم `CHECK_FUNCS.get()` ويعود (checks.py:3508-3532).

### 1.2 أثر الـ scope على مصداقية `TP=0` — الحكم: صفر

نعم، القياس الرئيسي جرى بـ `127.0.0.1` + `!canary` بدل القواعد المثبتة بالبورت، وهذا **قصور منهجي أعترف به**. لكنه لا يصنع `TP=0`:

| الشكل | ماذا يحدث | verdict |
|---|---|---|
| scope مثبت بالبورت (المطلوب حرفيًا) | `scope refusal — target '127.0.0.1' is NOT in scope` | `error` |
| scope أوسع (`127.0.0.1`) | يمرّ الفحص، ثم `no automated check for this playbook yet` | `error` |

المسارَان ينتهيان `error`، وكلاهما يُصنَّف `FN(error)` في المصفوفة. والأهم: الأوسع **لم يُولّد أي طلب فعلي** (العدّاد `{}`). أي أن `TP=0` ليس أثرًا للسكوب — سببه أن `CHECK_FUNCS` لا يحتوي هذه الـ ids. `diagnose.json` يسجّل العمودين `run_permissive` و`run_strict` لكل صف حتى ترى الاثنين.

**الاعتراف الكامل:** التسمية «قياس المحرك» في التقرير السابق كانت مضللة قليلًا لأن الـ scope مختلف عن المطلوب. العمودان الآن منفصلان ومسمّيان.

---

## 2. تشخيص FN=3 — field-by-field لكل draft

### 2.1 الملفات على القرص (إثبات أن تعديلات المرحلة السابقة محفوظة)

| draft | sha256 (أول 16) | category | tier | trigger.indicator كما هو على القرص |
|---|---|---|---|---|
| `lab-web-cache-poisoning-with-an-unkeyed-header` | `080fcd355136e60f` | `CLIENT` | draft | `unkeyed header cache poisoning reflection` |
| `csrf-detection-methodology-state-changing-endpoint-with-no-a` | `e74fa013f20560e0` | `AUTHZ` | draft | `csrf token missing state change` |
| `host-header-password-reset-poisoning` | `5b84a30bcb534fc1` | `AUTHN` | draft | `password reset email link host header` (بعد إصلاح اليوم — انظر §4) |

الـ loader يقرأ هذه الملفات فعلًا: `load_playbooks_with_errors()` → **35 صالح / 0 خاطئ**، و`diagnose.py` يطبع `sha256` من نفس الملف الذي حلّله الـ matcher (وليس من ذاكرة).

### 2.2 الـ finding المُغذّى («أفضل حالة») كما وصل للمحرك

| draft | hostname | category | kind | value | endpoint_path | raw_json | tech_stack |
|---|---|---|---|---|---|---|---|
| cache | `127.0.0.1` | `CLIENT` | `cache_poisoning_candidate` | `X-Forwarded-Host reflected into an absolute script import URL; cached response served without the header` | `/` | `{}` | **غير موجود** |
| csrf | `127.0.0.1` | `AUTHZ` | `csrf_state_change` | `POST /account/email commits without an anti-CSRF token; session cookie has no SameSite attribute` | `/account/email` | `{}` | **غير موجود** |
| reset | `127.0.0.1` | `AUTHN` | `host_header_password_reset` | `password reset link built from the request Host header` | `/forgot-password` | `{}` | **غير موجود** |

### 2.3 الجدول الحاسم: أين تفشل المطابقة فعلًا؟

| draft | المرحلة/الحقل | المتوقع | الفعلي | السبب الدقيق |
|---|---|---|---|---|
| **cache** | `trigger.indicator` → tokens | كلمات تُطابق الـ finding | `[unkeyed, header, cache, poisoning, reflection]`، طابق منها `header, cache, poisoning` | لا فشل — **الـ finding مطابق** |
| | `score` مقابل `SUGGEST_THRESHOLD=0.35` | ≥ 0.35 | **0.6429** = 4.5/7 (3 indicator + 3 context×0.5؛ المقام 5 + 0.5×4) | يمر |
| | `exclude` | لا استبعاد | `[]` → لا استبعاد | لا فشل |
| | `applies_to` | غير مقيّد | `None` → لا fail-closed | لا فشل |
| | الاقتراح في المسار الإنتاجي | `suggested` | `True` | لا فشل |
| | `INPUT_SPECS` / `is_automated` | حقول + دالة | **`[]` / `False`** | **نقطة الفشل** |
| | `run_check` (permissive) | verdict | `error: no automated check for this playbook yet` | `CHECK_FUNCS.get(id) is None` |
| **csrf** | `score` | ≥ 0.35 | **0.6875** = 5.5/8 (طابق `csrf, token, state, change, samesite` + `commits` كـ context) | يمر |
| | `exclude` / `applies_to` | لا استبعاد | `[]` / `None` | لا فشل |
| | `is_automated` | دالة | **`False`** | **نقطة الفشل** |
| | `requires_second_confirmation` | true | `true` | بوابة تعمل — لكن بلا سطح في الـ UI قبل إصلاح §3 |
| | `run_check` (بدون confirm) | رفض التأكيد | `error: this check needs its explicit second confirmation` | متوقع |
| | `run_check` (مع confirm) | verdict | `error: no automated check for this playbook yet` | **نقطة الفشل** |
| **reset** | `score` | ≥ 0.35 | **0.8571** (طابق 6 من 7) | يمر |
| | `exclude` / `applies_to` | لا استبعاد | `[]` / `None` | لا فشل |
| | `is_automated` | دالة | **`False`** | **نقطة الفشل** |
| | `run_check` (بدون/مع confirm) | رفض ثم verdict | `second confirmation` ثم `no automated check` | **نقطة الفشل** |

### 2.4 الفرضيات الأربع — حكم مُقاس، لا تخمين

| الفرضية | الحكم | الدليل |
|---|---|---|
| الـ indicator مختلف عن صياغة الـ finding | **مرفوضة** | الثلاثة فوق العتبة: 0.6429 / 0.6875 / 0.8571 |
| `exclude` يستبعد بالغلط | **مرفوضة** | `exclude: []` في الثلاثة؛ `_excluded()` أعاد `None` |
| `applies_to` fail-closed يرفض لأن `tech_stack` فاضي | **مرفوضة هنا** | `applies_to: None` في الثلاثة (القاعدة موجودة وتعمل: `_applies()` يعيد `False` لو `tech` مطلوب والـ finding بلا tech — لكنها غير مُفعَّلة في هذه الـ drafts) |
| `category` يُستخدم كفلتر قبل الـ matcher | **مرفوضة** | `category` لا تُستهلك كفلتر في المطابقة: تدخل فقط كتوكن داخل `_main_tokens` (playbook_engine.py:251-260). لا يوجد مسار فلترة بالـ category قبل `match_all`؛ و`scan.match_and_record` يمرّر كل الـ findings كما هي |

**الخلاصة:** المطابقة **لم تفشل في أي draft**. كل الـ FNs في المرحلة S4: لا تنفيذ. وترتيب المراحل المُقاس في `diagnose.py`:

```
cache-poisoning-vulnerable      S4 engine gap
csrf-vulnerable                 S3 consent -> S4 engine gap
host-header-reset-vulnerable    S3 consent -> S4 engine gap
```

---

## 3. «باج اللاب» في CSRF — تصحيح الموضع + الإصلاح

**الباج ليس في اللاب.** `labs/drafts/servers.py` يقدّم JSON/HTML لـ `/login` و`/account` و`/account/email` فقط — لا templates ولا checkboxes فيه. الصفحة التي تظهر فيها الـ checkbox هي صفحة المنتج، مرسومة من `templates/approve.html` ببيانات من `app/web.py:1136`.

**الإصلاح (UI فقط):** في [approve.html:60-63](../../templates/approve.html#L60-L63) كان الـ template يطبع جملة «the checkbox above…» بينما الحقل يُرسم فقط من `INPUT_SPECS`، والـ drafts لا تملك `INPUT_SPECS` → صفر checkbox = بوابة لا يمكن عبورها. أضفت فرعًا: إذا كان `second_confirm` صحيحًا ولا يوجد حقل `confirm` مُعرَّف، يُرسم checkbox باسم `confirm` (وهو مفتاح يقبله `_validate_inputs` أصلًا ضمن `{"confirm","preview_digest","approved_by"}`).

**قبل / بعد (نفس الصفحة، نفس المشروع):**

| | قبل | بعد |
|---|---|---|
| عدد الـ checkboxes | **0** | **1** (`name=confirm`) |
| نص الصفحة | «the checkbox above…» بلا checkbox | «tick this box to authorize the loud action» |
| POST بدون تأكيد | `error: this check needs its explicit second confirmation` | نفسه |
| POST مع التأكيد | غير ممكن من المتصفح | `Verdict: error — no automated check for this playbook yet` |

![صفحة الـ CSRF بعد الإصلاح](ui_consent_fixed2.png)

**ما لم يتغيّر ولا يجوز أن يتغيّر:** الإصلاح **لا** يجعل الـ draft ينجح. الـ verdict بعد التأكيد ما زال `error`، وهذا بالضبط ما يكشف السبب الحقيقي. لم ألمس `app/checks.py` ولا `app/playbook_engine.py`؛ التعديل محصور في template، وقد تحققت من أنه يُترجم (`jinja2` compile) ومن أن `test_a38_session_workflow` (7 اختبارات) يمرّ.

**ما زال ناقصًا في الـ UI (لم أغيّره، يحتاج قرارًا):** الـ drafts الثلاثة `severity: null` فتظهر «None · AUTHZ». إضافة `severity` تغيّر ترتيب الأولوية في `tools.py` — قرار لك، لا أخذته من تلقاء نفسي.

---

## 4. القياس بعد تعديل الـ YAML فقط — قبل/بعد

التعديل الوحيد على الـ YAML: توسيع indicator الـ reset من `password reset host header` (5 كلمات) إلى `password reset email link host header` (6 + `forgot`) — إصلاح التسريب الذي كشفه التشخيص، **لا** محاولة «تخليها تنجح». لا شيء غيره اتغيّر في الـ YAML.

| مقياس | قبل | بعد |
|---|---|---|
| `leaked_suggestions` | **2** | **0** |
| score الـ reset على findings الـ reset | 1.00 | 0.8571 (ما زال مقترحًا) |
| score الـ reset على findings الـ cache | 0.40 (مقترح — تسريب) | **0.2857 < 0.35 (ممنوع)** |
| `engine` TP/TN/FP/FN | 0 / 0 / 0 / **3** + 3 UNTESTED | 0 / 0 / 0 / **3** + 3 UNTESTED |
| `oracle` (منطق الـ draft نفسه) | 6/6 | 6/6 |
| canary hits | 0 | 0 |
| عدد matches في مشروع الـ UI | 16 (منها 2 تسريب) | 14 (بلا تسريب) |

`run_matrix.py` → **exit 0**. أي أن إصلاح الدقة لم يُحرّك التغطية بحرف — كما هو متوقع، لأن الـ FN ليس مشكلة مطابقة.

---

## 5. سبب الـ FN الجذري — دليل كود، بلا تعديل

| # | الموضع | ماذا يفعل | الأثر |
|---|---|---|---|
| E1 | `app/checks.py:3524-3532` | `func = CHECK_FUNCS.get(playbook_id)`؛ لو `None` → `CheckResult("error", "no automated check for this playbook yet — record a manual verdict")` | **السبب المباشر** للثلاثة: لا يوجد تنفيذ لأي من الـ ids الثلاثة |
| E2 | `app/checks.py:3410-3411` + `3406-3407` | `is_automated` = عضوية في `CHECK_FUNCS`؛ `needs_input` = `INPUT_SPECS.get(id, [])` | الـ drafts ليست automated ولا تملك حقول إدخال |
| E3 | `app/checks.py:3462-3478` | whitelist: أي مفتاح غير معروف وله قيمة يُرفض | الـ draft لا يمكن أن يستقبل `url`، ففحص الـ scope يسقط على `finding.hostname` |
| E4 | `app/scope.py:97-102` | قاعدة فيها scheme/port تتطلب `parts.scheme in ('http','https')` | target بلا scheme (hostname عاري) يُرفض دائمًا → قاعدة scope مثبتة بالبورت لا تُجيز check بلا حقل `url` |
| E5 | `app/checks.py:87-99` | `needs_second_confirmation` يقرأ `requires_second_confirmation` من الـ YAML | بوابة تعمل، لكن سطحها في الـ UI كان غائبًا (أُصلح في §3) |

**قرار مطلوب منك (لم أتخذه):** إمّا كتابة تنفيذ bounded لأحد الـ checks الثلاثة (يبدأ بـ cache لأن oracle-ه أبسط: cache-buster، replay بلا هيدر، refetch)، أو إبقاء الـ drafts methodology-only وقبول `FN(error)` كحالة صحيحة معلنة. الكود لم يتغيّر في الحالتين.

---

## 6. ما شُغِّل، وما فشل، وما لم يُشغَّل

| الأمر | النتيجة |
|---|---|
| `python labs/drafts/diagnose.py` | exit 0 · `diagnose.json` · lab requests during run_check = `{}` |
| `python labs/drafts/run_matrix.py` | exit 0 · leaks 2→0 · engine unchanged |
| `jinja2` compile لـ `approve.html` | OK |
| `unittest … test_a38_session_workflow` | 7 اختبارات OK |
| `unittest … test_a38` + `test_phase16` | `test_phase16`: **failure واحد سابق لعملي** (`test_corpus_keeps_behavior_fields` يمرّر `load_playbooks()` بالديفولت ويطلب كل الـ corpus `tier=tested`؛ أي draft يكسرها) |
| `scripts/check.py` الكامل | **لم يُشغَّل** |
| `test_a25_wiring` / `test_curriculum_index` | OK (من الجولة السابقة، لم تتغيّر ملفاتها) |

**قصور منهجي اعترف به:** أول قياس استخدم `match_all` + `add_match` يدويًا بدل `playbook_engine.match_and_record` (المسار الإنتاجي الذي يضيف tech_map وpriors وdedup). `diagnose.py` يستخدم المسار الإنتاجي، وأعطى **نفس** النتيجة (suggested=True للثلاثة) — أي أن القصور لم يغيّر الحكم، لكنه صُحّح.

**الملفات المعدّلة في هذه المرحلة:** `playbooks_drafts/*.yaml` (YAML فقط) · `templates/approve.html` (UI) · `labs/drafts/{diagnose.py,servers.py,REPORT.md,KALI.md,*.png}` جديد. **صفر تعديل في `app/`**.
