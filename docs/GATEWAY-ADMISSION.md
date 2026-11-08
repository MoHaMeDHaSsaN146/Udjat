# قرار: قبول الـcrawlers في الـgateway (كسر الدائرة)

**التاريخ:** 2026-10-31 · **Commit:** `1cb110b` · **الحالة:** منفّذ ومختبَر،
**غير مُتحقَّق على Kali** (الأداة مش متاحة وقت التنفيذ)

> **تحديث 2026-11-08 — dalfox:** dalfox أداة حكم **و** نقل مقنن في نفس الوقت.
> بروفايلها بقى يعلن `--proxy` من غير `transport_only`، فداخل run محتاجة
> ملاحظة القبول الحي **و** نفس الـgateway اللي الـrun أعلنه. الكود الحالي في
> `_shell.budget_blocked` بيطبّق مطابقة الـgateway على أدوات الحكم اللي عندها
> transport كمان. البلوك البرمجي تحت هو سجل قرار 2026-10-31، مش وصفًا حرفيًا
> للكود الحالي.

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
بتقارن **بالمطابقة التامة**.

**والتشديد اللي طلع من القياس نفسه:** أول نسخة من الإصلاح كانت بتقبل أي
loopback **لو مفيش gateway معلن**. القياس أظهرها فورًا:
`budget_blocked(katana -> http://127.0.0.1:1) = False` من غير أي إعلان.
فبقى القبول مشروط بالإعلان: مفيش إعلان ⇒ مفيش قبول. والـcrawl ما بيبدأش
الـgateway إلا جوه run context — وهو نفس الشرط اللازم عشان يعلنه — فالشرطين
متلازمين بالتصميم مش بالاتفاق.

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

**متحقق بتنفيذ فعلي (traffic حقيقي على loopback، 2026-10-31):**

```
gateway: http://127.0.0.1:50218
exchanges=3 bytes=57 refused_scope=0 refused_budget=0 limited=0 errors=0
permits 3/3 | audit lines 3
no declaration      -> blocked: True
this gateway        -> blocked: False
another loopback    -> blocked: True
```

يعني الأربعة معايير اتحققوا على مستوى الـtransport: الـgateway بدأ، نقل
3 requests فعلية، حسبها، كتب 3 سطور audit كلها `ok`، وقبل أمر katana **من
غير أي ملاحظة قبول** — ورفض أي gateway تاني.

**اختبارات:**
- `GatewayTest` 5 OK — منها اختبار جديد يقفل الدائرة end-to-end.
- `KatanaProfileTest` 8 · `HakrawlerProfileTest` 3 · `DetectionToolAdmissionTest` 3.
- `test_adapters + test_budget + test_collector_preflight + test_phase14 +
  test_crawler_gateway`: **215 OK** (skipped=1).

**غير متحقق — ولا يمكن حاليًا:** تشغيل على Kali.
- `ping 192.168.1.15` → `Destination net unreachable` من `10.99.6.14`
  (الشبكة الحالية مش على نفس الـLAN).
- كل البورتات (22/80/443/8000/8080) → `ConnectionRefused`.
- مفيش katana/hakrawler/httpx على جهاز Windows ده (`command -v` → NOT FOUND).

فالدليل الحقيقي على الهدف لسه مطلوب لما Kali ترجع:
1. `crawler: metered gateway on http://127.0.0.1:<port>` في اللوج.
2. `crawler: gateway stats {... 'exchanges': >0 ...}` بعد السكان.
3. مفيش `BUDGET BLOCKED` في أي event.
4. `crawler-gateway.jsonl` فيه سطور فعلية.
5. أرقام التغطية تتقاس من جديد (مش تتقارن بجولات الـfallback).

**عيب قائم مش من التغيير:** `GateDiagnosticTest` فيه اختبارين بيفشلوا على
هذا الجهاز (`platform.machine()` بينده `subprocess` وهو متحاكي). **اتأكدت
إنهم بيفشلوا على الكود قبل تعديلي كمان** (13 اختبار، 2 errors) — عيب بيئة،
مش انحدار.

**ملاحظة على زمن الـsuite:** الجولة دي 215 اختبار في 647 ثانية، مقابل 192
في 92 ثانية قبلها. مش مقيس سببه بدقة؛ الأرجح إن `test_adapters` بيعمل
probe حقيقي لأدوات بtimEOUTs، ومفيش فشل. مسجّل كملاحظة، مش كاستنتاج.
