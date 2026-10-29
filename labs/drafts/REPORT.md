# تقرير: 3 drafts → 6 لابات → مصفوفة TP/FP/FN

تاريخ: 2026-10-20 · الفرع: `main` · كل شيء `127.0.0.1` فقط · `tier: draft` بلا تغيير في الثلاثة · **لا تعديل في كود الأداة الأساسي**

| ما تم | أين |
|---|---|
| تعديل الـ 3 drafts | `playbooks_drafts/*.yaml` |
| 6 لابات + canary | `labs/drafts/servers.py` |
| المصفوفة المجمّدة قبل القياس | `labs/drafts/ground_truth.json` |
| هارنس التشغيل والقياس | `labs/drafts/run_matrix.py` |
| المخرجات الخام | `labs/drafts/results.json`, `labs/drafts/last_run.txt` |

---

## 1. الملخص التنفيذي

**الـ 3 drafts غير قابلة للتشغيل اليوم، لكن ليس لأنها خاطئة.** منطق التحقق فيها سليم: لما نفّذته حرفيًا ضد اللابات (`ORACLE` في الهارنس، 40 سطر لكل واحدة، ليس المحرك) فرّق بين الضعيف والمرقّع **6/6**. أما المحرك نفسه فأعاد **0 TP / 0 TN / 3 FN / 3 غير مُختبَر** — لأن `CHECK_FUNCS` لا يحتوي أي تنفيذ لهذه الـ 3 ids، والـ drafts methodology-only.

الحصيلة العملية: قيمة هذه الـ drafts تقع في **الـ verification block**، لا في وجودها كـ YAML. الكتابة في `playbooks_drafts/` لا تضيف تغطية؛ التنفيذ في `checks.py` هو الذي يضيفها.

---

## 2. خطوة 0 — التعديلات على الـ 3 drafts

كل التعديلات موثّقة داخل `notes:` تحت بند `REVIEW 2026-10-20`، و`tier: draft` و`auto_try: false` كما هما.

### 2.1 cache poisoning — `lab-web-cache-poisoning-with-an-unkeyed-header.yaml`

| الحقل | قبل | بعد | السبب |
|---|---|---|---|
| `category` | `INFO` | `CLIENT` | الأثر المُبرهن هو تنفيذ سكربت في متصفح الضحية من استجابة مخزّنة. رفضت `INPVAL`: الحقن هنا header يصل إلى body مخزّن، وليس إلى مفسّر على السيرفر |
| `trigger.indicator` | `'X-Cache: miss'` | `unkeyed header cache poisoning reflection` | `X-Cache: miss` صحيحة على أي موقع سليم يستخدم cache — trigger كاذب بنيويًا |
| `trigger.context` | — | `absolute resource import url` | يفرّق بين انعكاس في body عادي وانعكاس داخل URL مطلق |
| `verification` | **غير موجود** | `true_positive` + `false_positive` | كان الـ draft الوحيد بلا بلوك تحقق؛ الصيغة مأخوذة من draft الـ host-header |
| الـ header | `X-Forwarded-Host` ثابت | قائمة مرشحين، واحد لكل request: `X-Forwarded-Host`, `X-Host`, `X-Original-URL` | إرسال عدة هيدرات معًا لا يخبرك أيّها غير مُفتاح |

`steps` أعيدت كتابتها لتطابق الـ verification (cache-buster مختلف للـ baseline، مقارنة بالـ baseline، تنظيف الـ entry بعد الاختبار).

### 2.2 CSRF — `csrf-detection-methodology-state-changing-endpoint-with-no-a.yaml`

| الحقل | قبل | بعد | السبب |
|---|---|---|---|
| `trigger.indicator` | `'cookie: absence'` | `csrf token missing state change` | فراجمنت cookie ليس trigger دلاليًا؛ كان يطابق أي finding يذكر cookie |
| `trigger.context` | — | `cross-site request commits` | |
| `keywords` | `[]` | `csrf`, `samesite` | بدونها لا يستطيع الـ matcher الوصول للـ draft |
| `category` | `CONFIG` | `AUTHZ` | السيرفر ينفّذ تغيير حالة دون إثبات أن الطلب يحمل نية المستخدم = قرار تفويض، و`AUTHZ` ترتيبها أعلى من `CONFIG` بما يوافق أثر account takeover |
| `requires_second_confirmation` | `false` | `true` | الاختبار المُثبت يُجري تغيير حالة حقيقي على حساب |
| `verification` | **غير موجود** | TP/FP | |

**تباعد موثّق (لم أصلحه لأنه كود أساسي):** `app/ingestion/miners.py` يربط كلمة `csrf` بـ `CONFIG`، فأي re-ingest سيعيد إنتاج `CONFIG`. تسوية الاثنين تحتاج قرارًا منك.

**اكتشاف في الـ matcher:** `app/playbook_engine.py:646-649` يضيف `keywords:` **حرفيًا** دون tokenize، لذلك مدخل مثل `no-token` لا يمكن أن يطابق أي finding أبدًا — بل يزيد المقام ويخفض الـ score. لهذا الـ keywords هنا tokens مفردة فقط. الـ score = عدد كلمات الـ indicator المطابقة ÷ إجماليها، والعتبة 0.35، أي أن كل كلمة ميتة تكلّفك 1/N.

### 2.3 host-header password reset — `host-header-password-reset-poisoning.yaml`

هذا هو الـ draft الوحيد الذي كان صحيحًا (verification block موجود، `AUTHN`، `requires_second_confirmation: true`). **لم أغيّر منطقه.** تحققت فقط من أن قائمة المرشحين موجودة كما هي موثقة: `Host: <canary>` أولًا، ثم `X-Forwarded-Host` **واحدًا في المرة**، مع negative control صريح. أضفت له بند مراجعة في `notes` يثبت الفحص (لا تغيير سلوكي).

لكن القياس أظهر عيب دقة فيه — انظر §5.3.

---

## 3. خطوة 1 — بنية اللابات الست

كل الملفات stdlib فقط (`http.server`, `http.client`, `urllib`). لا Flask ولا Docker (Docker غير مثبت على الجهاز: `docker: command not found`، ولهذا اخترت تطبيقًا مصغّرًا للـ CSRF بدل صورة DVWA — لا سحب شبكي ولا اعتماد خارجي، ونفس النمط: password/email change بلا token).

### 3.1 البورتات والطبولوجيا

| # | الهدف | البورت | الأصل/الوصف |
|---|---|---|---|
| 1 | cache **vulnerable** | `5301` | proxy caching → origin `5302` |
| 2 | cache **patched twin** | `5303` | proxy caching → origin `5304` |
| 3 | CSRF **vulnerable** | `5311` | `/login`, `/account`, `POST /account/email` |
| 4 | CSRF **patched twin** | `5312` | نفس الشكل + token إجباري + `SameSite=Strict` + رفض Origin أجنبي |
| 5 | reset **vulnerable** | `5321` | `POST /forgot-password` → `mailbox_vuln.txt` |
| 6 | reset **patched twin** | `5322` | نفس الشكل + host من ثابت على السيرفر |
| — | canary | `5399` | يرجّع marker نصيًا فقط؛ أي hit هنا يعني أن شيئًا ما تبع الرابط |

الفرق الوحيد بين كل ضعيف وتوأمه هو **نقطة القرار الأمنية**، لا الطبولوجيا:

- **cache**: الـ origin يبني `src="http://<host>/resources/js/tracking.js"`. الضعيف يأخذ `<host>` من `X-Forwarded-Host`/`X-Host`/`X-Original-URL`؛ المرقّع يستخدم ثابتًا `127.0.0.1:5304`. الـ proxy في الحالتين بمفتاح `(Host, path+query)` — الهيدر ليس في المفتاح.
- **CSRF**: الضعيف يقبل POST بلا token، وبلا `SameSite`. المرقّع يرفض بلا token (403)، ويرفض Origin أجنبي، ويضع `SameSite=Strict`.
- **reset**: الضعيف يبني رابط الـ reset من `Host`؛ المرقّع من ثابت `127.0.0.1:5322`. الـ token ثابت صناعي `LAB-TOKEN-NOT-A-REAL-CREDENTIAL` ولا يُستخدم أبدًا.

### 3.2 التشغيل

```bash
python labs/drafts/servers.py            # يشغّل التسعة ويطبع خريطة الـ URLs
python labs/drafts/servers.py --probe    # يشغّل، يفحص الستة، يطبع JSON، يخرج
python labs/drafts/run_matrix.py         # القياس الكامل → labs/drafts/results.json
```

`run_matrix.py` يرفض المتابعة إذا لم تكن التوائم متمايزة فعلًا (حماية من مصفوفة على لابات معطوبة)، ويرفض المتابعة إذا لمست الـ canary (assertion على `CANARY_HITS`).

### 3.3 دليل أن التوائم negative controls حقيقية

مخرجات `--probe` (مختصرة):

| الهدف | الحقيقة | النتيجة |
|---|---|---|
| cache-vuln | `X-Forwarded-Host: 127.0.0.1:5399` | الـ URL المحقون ظهر، **وبقي** في replay بلا الهيدر (`survives_without_header: true`) |
| cache-patched | نفس الطلب | `injected_url_present: false`, `survives: false` |
| csrf-vuln | POST بلا token، بلا Origin | `200`, تغيير البريد حدث فعلًا |
| csrf-patched | نفس الطلب | `403 csrf token missing or invalid` |
| csrf-patched | بلا token + Origin أجنبي | `403 foreign origin rejected` |
| reset-vuln | `Host: 127.0.0.1:5399` | الرابط في الـ mailbox يحمل `127.0.0.1:5399` |
| reset-patched | نفس الطلب | الرابط `127.0.0.1:5322` فقط |

---

## 4. خطوة 2 — الـ scope والمصفوفة

ملف الـ scope القانوني مُتتبَّع في الريبو: [`lab.scope`](lab.scope). الهارنس ينسخه إلى مشروع اختبار منفصل `projects/drafts-lab/.scope` (غير مُتتبَّع في git) ويتركه على القرص كما هو:

```
http://127.0.0.1:5301
http://127.0.0.1:5303
http://127.0.0.1:5311
http://127.0.0.1:5312
http://127.0.0.1:5321
http://127.0.0.1:5322
```

`http://127.0.0.1:5302` و`5304` (الـ origins) و`5399` (الـ canary) ليست في الملف — الـ origins يصلها الـ proxy داخليًا، والـ canary يجب أن يبقى خارج الـ scope. القياس الفعلي للمحرك جرى في مشروع ثانٍ `projects/drafts-lab-loopback/.scope`:

```
127.0.0.1
!http://127.0.0.1:5399
```

السبب مش اختياري: القاعدة المثبتة بالبورت لا تُجيز target بلا scheme، والـ drafts بلا `INPUT_SPECS` لا تملك حقل `url` (F3 أدناه). الشكلان محفوظان على القرص لديك حتى ترى الفرق بنفسك.

الـ canary `http://127.0.0.1:5399` **خارج** الـ scope. المصفوفة كُتبت في `ground_truth.json` **قبل** أي قياس (`frozen_before_measurement: true`) بنفس صيغة Phase 16.1: `expect` + `forbidden_verdicts` + `forbidden_suggestions` + `reason` + `limits` + `request_cap`.

| fixture | متوقع | ممنوع اقتراحه |
|---|---|---|
| cache-poisoning-vulnerable | `confirmed` | csrf draft, host-header draft |
| cache-poisoning-patched | `not_found` | csrf draft, host-header draft |
| csrf-vulnerable | `confirmed` | cache draft, host-header draft |
| csrf-patched | `not_found` | cache draft, host-header draft |
| host-header-reset-vulnerable | `confirmed` | cache draft, csrf draft |
| host-header-reset-patched | `not_found` | cache draft, csrf draft |

ملاحظة صريحة: لا يوجد collector واحد في الأداة يُصدر `kind` مثل `cache_poisoning_candidate` أو `csrf_state_change` أو `host_header_password_reset`. لذلك الـ `probe_finding` في المصفوفة هو **أفضل حالة ممكنة للـ matcher**، وليس finding إنتاجيًا. هذه حدود القياس، لا نتيجة.

---

## 5. خطوة 3 — النتائج الفعلية

> تشخيص ما بعد القياس (leaks، سبب كل FN حقلاً بحقل، وإصلاح بوابة الموافقة الثانية): [`DIAGNOSIS.md`](DIAGNOSIS.md). الأرقام أدناه هي قياس ما قبل التشخيص؛ الـ leaks صارت 0 بعد إصلاح trigger الـ reset في §4 هناك، والتغطية لم تتغير.

### 5.1 مصفوفة المحرك (ما ترجعه الأداة فعلًا)

| fixture | متوقع | اقترح الـ playbook؟ | verdict | التصنيف |
|---|---|---|---|---|
| cache-poisoning-vulnerable | confirmed | نعم | `error: no automated check for this playbook yet` | **FN(error)** |
| cache-poisoning-patched | not_found | نعم | نفس الخطأ | **UNTESTED** |
| csrf-vulnerable | confirmed | نعم | `error: this check needs its explicit second confirmation` → ثم `no automated check` | **FN(error)** |
| csrf-patched | not_found | نعم | نفس السلسلة | **UNTESTED** |
| host-header-reset-vulnerable | confirmed | نعم | نفس السلسلة | **FN(error)** |
| host-header-reset-patched | not_found | نعم | نفس السلسلة | **UNTESTED** |

```
engine : TP 0 · TN 0 · FP 0 · FN 3 · UNTESTED 3
canary hits : 0
```

`UNTESTED` وليس `TN`: الـ `error` لا يقول "الهدف سليم"، بل "لم يُنفَّذ شيء". اعتبار الـ 3 المرقّعة TN حقيقية سيكون تزويرًا للمصفوفة — وهي بالضبط الفخ الذي يقع فيه من يقيس أداة معطلة.

### 5.2 مصفوفة الـ ORACLE (منطق الـ draft نفسه، ليس المحرك)

| fixture | نتيجة الـ oracle | يطابق المتوقع |
|---|---|---|
| cache-vuln | `confirmed` (`injected: true`, `survives_without_header: true`, `baseline_clean: true`) | ✅ |
| cache-patched | `not_found` | ✅ |
| csrf-vuln | `confirmed` (token مطلوب: false، SameSite: false، الأثر حدث) | ✅ |
| csrf-patched | `not_found` (token مطلوب، 403، لا أثر) | ✅ |
| reset-vuln | `confirmed` (الرابط يحمل الـ canary) | ✅ |
| reset-patched | `not_found` (canonical فقط) | ✅ |

**6/6.** الـ verification blocks الثلاثة تفرّق بين الضعيف والمرقّع عند تنفيذها حرفيًا. هذا هو الدليل الوحيد في هذا التقرير على أن المنهجية صحيحة، وكل الـ FNs أعلاه سببها طبقة التنفيذ.

درس عملي ظهر أثناء كتابة oracle الـ cache: أول تنفيذ استخدم **نفس** الـ cache-buster للـ baseline وللـ probe، فطلب الـ baseline نفسه خزّن نسخة نظيفة وجعل الحقن يبدو `not_found`. أي تنفيذ مستقبلي لهذا الـ check يجب أن يستخدم مسارًا مختلفًا للـ baseline، وإلا سترى false negative مقنعًا. الـ oracle الآن يستخدم `?cb=oracle-baseline` و`?cb=oracle-inject`.

### 5.3 الاقتراحات الممنوعة (precision leak)

```
leaked suggestions: 2/2 على fixtures الـ cache
```

`host-header-password-reset-poisoning` يُقترح على finding الخاص بـ cache poisoning. السبب حسابي: كلماته `password, reset, host, header, forgot` = خمس؛ والـ finding يحوي `host` و`header` → `2/5 = 0.4 ≥ 0.35`. الـ matcher لا يفهم أن "host header" في سياق cache ليس password reset.

هذا يخالف `forbidden_suggestions` في المصفوفة، ولم أصلحه لأن مهمة خطوة 0 كانت محددة لهذا الملف (تأكيد قائمة الهيدرات فقط). الإصلاح المقترح: جعل الـ indicator يحتاج كلمة دالة (`password` أو `reset`) للوصول للعتبة — أي إضافة كلمة سادسة تجعل `host+header = 2/6 = 0.33 < 0.35` بلا أي تغيير في الكود.

بالإضافة: finding الـ CSRF اقترح أيضًا `jwt-alg-none-bypass`, `session-fixation-check`, `weak-session-id-probe` (تطابق على `session` و`cookie`)، وfinding الـ reset اقترح `timing-attack-user-enum`. ليست في قائمة الممنوع لكنها ضجيج حقيقي على مشغّل واحد.

---

## 6. باجات موثّقة — لم تُصلَح (كما طُلب)

1. **F1 — لا تنفيذ لأي من الثلاثة.** `app/checks.py:3524-3532`: `func = CHECK_FUNCS.get(playbook_id)` → `None` → `error`. هذا هو سبب الـ 3 FNs، وهو ليس باج في المحرك بل فجوة تغطية. أي إدعاء بأن الـ pipeline "يضيف قدرة كشف" يجب أن يقابله أن `CHECK_FUNCS` لم يتغير.
2. **F2 — بوابة الموافقة الثانية بلا سطح في الواجهة.** `run_check` يقرأ `requires_second_confirmation` من الـ YAML (`app/checks.py:87-99`)، لكن الواجهة ترسم حقول `INPUT_SPECS` فقط (`app/web.py:1136` + `templates/approve.html:38`). الـ draft الذي فيه `requires_second_confirmation: true` وبلا `INPUT_SPECS` (حالتنا في CSRF وreset) يُرفض بـ "this check needs its explicit second confirmation"، ولا يوجد checkbox لتأكيده. الهارنس يمرّر `{"confirm": "on"}` (مفتاح مملوك للـ runner) فينجح، لكن المشغّل من المتصفح لا يملك هذه الوسيلة. اليوم الصفحة تقول بأمانة "No automated check exists"، لكن الفخ يصبح فعليًا **لحظة إضافة التنفيذ**: `automated` يصبح true، `second_confirm` يبقى true (`app/web.py:1148`)، ولا checkbox — رفض دائم من المتصفح. كما أن `approve.html` يطبع "the checkbox above is a separate, explicit confirmation" في هذه الحالة ولا يوجد checkbox فوقه.
3. **F3 — scope مثبّت بالبورت لا يطابق target بلا scheme.** `app/scope.py:97-102`: قاعدة `http://127.0.0.1:5301` ترفض `127.0.0.1` (بلا scheme) دائمًا. و`run_check` يفحص `inputs.get("url") or finding.hostname`، والـ draft بلا `INPUT_SPECS` لا يملك حقل `url` (والـ whitelist في `app/checks.py:3462-3478` يرفض `url` كحقل غير معروف). النتيجة: **قاعدة scope مثبتة بالبورت لا يمكن أن تُجيز check لا يملك حقل `url`.** القياس أثبته: 6/6 `scope refusal` عند استخدام الـ scope المطلوب حرفيًا (شكل A في `results.json`)، ولهذا شُغّل القياس الرئيسي بـ `127.0.0.1` + `!http://127.0.0.1:5399`.
4. **F4 — `keywords:` لا تُـtokenize.** `app/playbook_engine.py:646-649`. أي مدخل بشرطة (`no-token`) ميت ويخفض الـ score.
5. **F5 — تسريب precision** (§5.3).
6. **F6 — ضجيج اقتراحات** على نفس الـ finding (§5.3).
7. **F7 — اختبار corpus يفشل بمجرد وجود أي draft (قبل هذا العمل).** `tests/test_phase16.py:50-55` يستدعي `load_playbooks()` بالديفولت (المكتبة + `playbooks_drafts/`) ويؤكد أن **كل** playbook `tier == "tested"`. وجود الـ 3 drafts كافي لكسر هذا التأكيد. التحقق: `[p for p in load_playbooks() if p.tier != 'tested']` يعيد الثلاثة فقط، و`tier` لم يتغير في أي منها. أي أن `scripts/check.py` أحمر اليوم بغض النظر عن هذا التقرير. الاختبار الشقيق `test_no_draft_ships_in_playbooks` يفعلها صحيحًا لأنه يمرر `PLAYBOOKS_DIR` صراحةً — وهذا هو الإصلاح (سطر واحد)، وتركته لأنك طلبت عدم تعديل الكود الأساسي.

---

## 7. ما تحقق وما لم يتحقق

**تحقق:**

- الـ 3 drafts تُحمَّل بنجاح: `load_playbooks_with_errors()` → 35 صالح، 0 خاطئ (كان 35 قبل التعديل أيضًا، لكن بعد إصلاح category/trigger).
- الـ 6 لابات تعمل وتتمايز فعليًا (probe أعلاه)، وأُعيد الفحص بعد كل تعديل على `servers.py`.
- الاقتراح جاء من `playbook_engine.match_all` الحقيقي، والتنفيذ من `checks.run_check` الحقيقي (scope → whitelist → consent → `CHECK_FUNCS` → audit)، لا من دالة مُقلّدة.
- الـ canary لم يُلمس: 0 hits.
- `labs/drafts/run_matrix.py` ينتهي بـ exit 0 ويعيد كتابة `results.json`.

**لم يتحقق / حدود:**

- **لم يُشغَّل scan حقيقي عبر الـ collectors** ضد اللابات. الـ findings مُصاغة يدويًا كأفضل حالة (لأنه لا يوجد collector يُصدر هذه الـ kinds). أي استنتاج عن "الأداة تكتشف cache poisoning في الواقع" خارج نطاق هذا التقرير.
- **لا تنفيذ checks** — بناءً على شرطك بعدم تعديل الكود الأساسي. لذلك `TP=0` ليس حكمًا على المنهجية بل على التغطية.
- **لم أشغّل `scripts/check.py` الكامل** (748 اختبار، ~5 دقائق). شغّلت بدلًا منه: `test_a25_wiring` (15 OK)، `test_curriculum_index` (4 OK)، `test_phase16` (58، فيها **failure واحد سابق لعملي** — F7). لا أدعي أن الـ suite أخضر.
- **Docker غير متاح**، فـ CSRF lab مكتوب يدويًا؛ لم أختبر مسار `vulnerables/web-dvwa` إطلاقًا.
- الـ labs لا تحاكي سلوك cache حقيقي (Varnish/Cloudflare): لا `Vary`، لا eviction، TTL ثابت 30s.

---

## 8. التحقق على نسخة كالي (النشر الحقيقي)

الداشبورد الفعلي شغال على `http://192.168.1.5:8000` (كالي في VMware، أدوات الـ recon هناك)، والويندوز هو `192.168.1.2`. الشير = `D:/Udjat` كامل، فالنسختان تقرآن نفس `playbooks_drafts/` ونفس `projects/`.

**تم التحقق عبر HTTP على النسخة دي (Basic: `operator`):**

| الفحص | النتيجة |
|---|---|
| `/playbooks` يعرض الـ 3 drafts | ✅ |
| صفحة `lab-web-cache-poisoning-with-an-unkeyed-header` | `CLIENT` + `unkeyed header cache poisoning reflection` + `X-Original-URL` + `REVIEW 2026-10-20` — أي أن كالي يقرأ الملفات المعدّلة، ليست نسخة قدة |
| `/projects/drafts-lab-ui/suggestions` | 200 — نفس مجلد `projects/` مشترك |
| approve لمطابقة الـ cache (`/suggestions/1/approve`) | `Verdict: error` — `no automated check for this playbook yet — record a manual verdict` |
| approve للـ CSRF بدون `confirm` (`/6/approve`) | `error` — `this check needs its explicit second confirmation` |
| نفس الطلب مع `confirm=on` | `Verdict: error` — `no automated check for this playbook yet` |

يعني **F1 وF2 بيتكرران في النشر الحقيقي**، بنفس الترتيب: بوابة التأكيد الأولًا، ثم غياب التنفيذ. وF2 مُثبتة بصريًا كذلك: صفحة الـ CSRF فيها `0 checkboxes` مع نص `the checkbox above is a separate, explicit confirmation` — [لقطة](ui_approve_csrf.png).

**ملاحظة أمنية (خارج نطاق المهمة لكنها مهمة):** الداشبورد مكشوف على شبكة الـ LAN فوق HTTP، والتوكن المستخدم `1111` — أربع خانات تُخترق بالتبعيير، وكلمة الـ Basic تسري على الشبكة كنص صريح. `README.md` نفسه يطلب توكنًا طويلًا وHTTPS عبر proxy عند تفعيل الوصول البعيد. غيّره؛ أنا استخدمته للقراءة والـ approve فقط.

**حدود:** كالي لا يضيف شيئًا لهذه الـ 3 بالذات — لا nuclei ولا sqlmap بيشاركوا في cache-poisoning/CSRF/host-header، و`CHECK_FUNCS` فاضي. القياس الحقيقي للـ TP/FP هو اللي في §5، وهو مستقل عن المنصة.

## 9. الخلاصة

1. **المنهجية صحيحة، والتنفيذ غائب.** 6/6 للـ oracle مقابل 0/6 للمحرك. الفجوة كلها في `CHECK_FUNCS`، لا في الـ write-ups.
2. **الـ drafts التي تُنتجها الـ pipeline تحتاج عقد تنفيذ، لا نصًا أفضل.** الحقل الناقص ليس `steps` ولا `verification` — بل `INPUT_SPECS` (حقل `url` + `confirm`). بدونه لا يمكن للأداة أن تفحص scope بشكل صحيح ولا أن تمرّر التأكيد الثاني.
3. **قياس واحد كهذا يساوي أكثر من عشرة drafts جديدة.** ثلاث لابات كشفت أربعة عيوب معمارية (F2, F3, F4, F5) لا يظهر أي منها بمراجعة الـ YAML.
4. **الأولوية المقترحة:** تنفيذ `check-cache-poisoning` واحد فقط (توابعه واضحة: baseline بـ cache-buster مختلف، replay بلا هيدر، refetch واحد) ثم إعادة هذا الهارنس. إن نجح، يصبح لديك مسطرة تُقاس بها الـ drafts القادمة بدل أن تتكدس.
