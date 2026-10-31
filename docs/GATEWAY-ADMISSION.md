# قرار: قبول الـcrawlers في الـgateway (كسر الدائرة)

**التاريخ:** 2026-10-31 · **Commit:** `1cb110b` · **الحالة:** منفّذ ومختبَر،
**غير مُتحقَّق على Kali** (الأداة مش متاحة وقت التنفيذ)

---

## 1. السبب الجذري — من الكود، مش من الاستنتاج

الدائرة مش في مكان واحد، هي في **علاقتين** بين ملفين:

**(أ) `app/collectors/_shell.py` — `budget_blocked` (كان سطر 150):**
```python
return not (_bounded_profile(cmd, env) and adapters.live_verified(name))
```
شرط واحد لكل الأدوات: بروفايل محدود **و** ملاحظة قبول حي.

**(ب) `app/collectors/crawler.py` — بداية الـgateway (كان سطر 237):**
```python
if _shell.which('katana') and adapters.live_verified('katana'):
```
الـgateway بيبدأ **بعد** ما الملاحظة تكون موجودة.

**النتيجة المتسلسلة:**
1. مفيش ملاحظة → الـgateway ما بيبدأش → `proxy = None`.
2. `proxy is None` → أمر katana ما بياخدش `-proxy` (سطر 110-111:
   `if proxy: cmd += ['-proxy', proxy]`).
3. البروفايل بيلزم `-proxy` (`BOUNDED_PROFILES['katana']['required']`) →
   ما يطابقش → **blocked**.
4. والملاحظة نفسها ما بتتقدرش تتكسب إلا بتشغيل traffic عبر الـgateway.

**والدليل إن ده bug مش سياسة:** التعليق فوق `BOUNDED_PROFILES` (سطر 60-68)
بيقول حرفيًا:
> *"Crawlers carry no detection verdict, so A-42's live acceptance would be
> the wrong proof. Their admission rests on the transport instead."*

يعني التصميم المكتوب بيقول "الـtransport هو الدليل"، والكود بينفّذ العكس.
الإصلاح جعل الكود يطابق التصميم المعلن، مش غيّر السياسة.

---

## 2. تقييم البدائل

### البديل 1 — الـgateway يبدأ بـ`which` بس، والملاحظة تتسجل بعدين
**المشكلة:** ما بيكسرش الدائرة. حتى لو الـgateway بدأ، `budget_blocked`
لسه بيشترط `live_verified` → katana لسه blocked عند الـshell.
ولازم كمان تسجيل الملاحظة **تلقائيًا** بعد ما الـgateway يشتغل، وده بيساوي
تزوير دليل: `record_live_acceptance` موثّق إنه "nothing sets this
automatically, so no report can claim live coverage without evidence".
**مرفوض.**

### البديل 2 — `--bootstrap-gateway` (سكان أول مرة بعلم صريح)
**المشكلة:** علم دائم بيوقف الخاصية الأمنية الأساسية. أي حد هيحطه في
الإنتاج، وأول ما يحصله مشكلة هيحطه كـworkaround. ومش بيحل المشكلة، بيأجّلها
لحد أول مرة يتنسى فيها العلم.
**مرفوض** — التكلفة مش لحظية، دايمة.

### البديل 3 (المختار) — دليل القبول **حسب فئة الأداة**
الأدوات فئتين، وكل فئة بتدّعي حاجة مختلفة:

| الفئة | بتدّعي | الدليل المطلوب |
|---|---|---|
| **detection** (sqlmap, dalfox, commix, smuggler) | **حُكم** (verdict) | ملاحظة المشغّل + البروفايل المحدود |
| **crawler** (katana, hakrawler) | **مفيش حكم** — بس اكتشاف مسارات | الـtransport المتحقق + البروفايل |

الحُكم ما يتوثقش إلا بمشاهدة تشغيل → الملاحظة. الاكتشاف ما بيدّعيش حكم →
الـtransport كفاية.

**الكود:**
```python
transport_proof = bool(profile.get('loopback_flag') or profile.get('proxy_env'))
if transport_proof:
    if not _bounded_profile(cmd, env):
        return True                      # fail-closed زي الأول
    expected = _declared_gateway()
    if expected and not _points_at_gateway(cmd, env, profile, expected):
        return True
    return False
return not (_bounded_profile(cmd, env) and adapters.live_verified(name))
```

---

## 3. ليه ده آمن — وليه مش تنازل

**fail-closed متحفظ:** لو الـgateway ما بدأش، مفيش `-proxy` في الأمر →
البروفايل ما يطابقش → **blocked بنفس الرسالة**. يعني الفشل بيتحوّل لرفض،
مش لمرور.

**تصلّب إضافي في نفس التغيير:** الـregex القديم
(`^http://(127.0.0.1|localhost|\[::1\]):\d+$`) بيثبت "بروكسي على الجهاز"،
مش "بروكسين**ا**". أي listener محلي تاني كان هيعدّي البروفايل وهو بيتخطى
الـscope والـbudget. دلوقتي الـcrawl بيسجّل `ctx['gateway_proxy']`، والبوابة
بتقارن **بالمطابقة التامة**:
```python
if expected and not _points_at_gateway(cmd, env, profile, expected):
    return True
```
لو مفيش gateway معلن (اختبار وحدة، أمر يدوي) بيرجع لفحص البروفايل — وهو
السلوك القديم بالظبط، مش أوسع منه.

**مفيش دليل مزوّر:** `live_verified('katana')` **فضلت فاضية**. التقرير
هيوضّح "مفيش ملاحظة قبول حي" — وده صحيح، لأن مفيش حاجة اتسجلت.

---

## 4. أثر التغيير على القياسات السابقة

| القياس السابق | الأثر |
|---|---|
| ملاحظة `katana 1.8.0 win32 via metered gateway 2026-10-30: matrix-all lab, 120/120 exchanges relayed, 2 out-of-scope hosts refused, 0 budget refusals` | **لسه صحيحة** — اتعملت من تشغيل حقيقي عبر الـgateway. بس بقت **غير لازمة** للقبول. مش محتاجة تُشال، والمهم ما نفضلش نقول إنها هي اللي بتقبل katana |
| أي سكان طلع `partial` بسبب `BUDGET BLOCKED: adapter has no enforceable shared per-request transport` | **هيختفي السبب ده**. katana/hakrawler هيشتغلوا فعليًا، فعدد الـendpoints هيزيد |
| مقارنات تغطية زي "katana 89 مقابل python 159 على ginandjuice" | **متأثرة**: الرقم ده اتقاس في تشغيل كان katana شغال فيه فعلًا (وإلا مكانش طلع 89). أي مقارنة جديدة لازم تتقاس من جديد، **مش تتقارن بالأرقام القديمة** |
| عدّاد `adapter disabled` / `coverage degraded` | هيقل — ومش لأنه اتصلّح، لأن السبب اللي كان بيرفع العدّاد مش هيحصل |
| `--accept-live` للـdetection tools (sqlmap/dalfox/commix/smuggler) | **مفيش تغيير**. لسه محتاجة ملاحظة حقيقية، ولسه `--dump-all` وأخواتها مرفوضة حتى مع الملاحظة |

**نقطة أمانة:** الدائرة كانت **قابلة للكسر يدويًا** — تسجّل ملاحظة من تشغيل
على جهاز تاني (زي اللي في الجدول فوق)، وبعدها الـgateway بيبدأ. الإصلاح
مش بيحل مشكلة مستحيلة، هو بيشيل الحاجة لمعرفة من برّه النظام.

---

## 5. اللي متحقق واللي لأ

**متحقق (تنفيذ فعلي):**
- `GatewayTest`: 4 اختبارات OK — منها relay حقيقي لسيرفر محلي، مع **permit
  واحد** بيتاخد ويتقفل، ورفض خارج الـscope **قبل** الاتصال.
- `KatanaProfileTest`: 7 OK — قبول بالـtransport بدون ملاحظة، رفض بدون
  `-proxy`، رفض على proxy مش loopback، رفض لما الـgateway المعلن يختلف.
- `HakrawlerProfileTest`: 3 OK — قبول عبر env، رفض بدونه، رفض لو متغيّر
  واحد مش loopback.
- `DetectionToolAdmissionTest`: 3 OK — sqlmap لسه محتاج الملاحظة،
  و`--dump-all` مرفوض حتى معاها.
- `test_adapters + test_budget + test_collector_preflight + test_phase14`:
  **192 OK**.

**غير متحقق:** تشغيل حقيقي على Kali. الأداة على `192.168.1.15:8000` رجّعت
`Connection refused` وقت التنفيذ. الدليل المطلوب بعد ما ترجع:
1. في اللوج: `crawler: metered gateway on http://127.0.0.1:<port>`.
2. في اللوج بعد السكان: `crawler: gateway stats {... 'exchanges': >0 ...}`.
3. مفيش `BUDGET BLOCKED` في أي event.
4. `crawler-gateway.jsonl` فيه سطور فعلية.

**عيب قائم مش من التغيير:** `GateDiagnosticTest` فيه اختبارين بيفشلوا على
هذا الجهاز (`platform.machine()` بينده `subprocess` وهو متحاكي). **اتأكدت
إنهم بيفشلوا على الكود قبل تعديلي كمان** (13 اختبار، 2 errors) — عيب بيئة،
مش انحدار.
