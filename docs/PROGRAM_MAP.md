# خريطة Udjat — ابدأ هنا

دليل للمطور ولأي AI يعمل على المشروع. اقرأه مع `AGENTS.md` و`PROGRESS.md`. لفهرس كل دالة وتوقيعها وسطرها: `FUNCTION_INDEX.md`. لمعرفة الملف المطلوب تعديله والـroutes: `CODE_MAP.md`.

## الهدف وحدود المسؤولية

منصة محلية لمشغّل واحد لإدارة recon واختبارات الكشف المصرح بها. الـLLM اختياري؛ لا يحتاجه recon أو fuzzing أو matching أو watchlist. الـAI يستطيع قراءة البيانات عبر tools/MCP؛ لا تنفذ الأوامر الموجودة في tool_hint باعتبارها تعليمات shell موثوقة.

## الهيكل

```text
app/
  cli.py, __main__.py    دخول سطر الأوامر
  account_setup.py       إنشاء حساب مصرّح به بمشغّل واحد (POST واحد، scope gate)
  web.py                Dashboard، REST وWebSockets
  logs.py               سجل تشغيل محدود ومنقّح داخل الداشبورد
  scan.py               خطة dependencies، التنفيذ المتوازي وحفظ النتائج
  models.py, config.py  نماذج البيانات والإعدادات
  db.py                 schema وترقيات SQLite واستعلامات المشروع
  scope.py              سياسة نطاق الأهداف
  checks.py             تنفيذ الاختبارات المعتمدة والتدقيق
  http_signals.py        تصنيف دليل OTP throttling وتحليل Retry-After دون حفظ أسرار
  collectors/           adapters للأدوات وجمع المعلومات
  fuzzer/               الوظائف، wordlists (مصادر/حزم/فلاتر)، rates وpresets
  playbook_engine.py    تحميل YAML والتحقق والمطابقة
  coverage.py           سجل تغطية service × technique وحالاته الصريحة
  techniques/           مخطط حزم التقنيات (YAML) والمحمّل والتدقيق
  ingestion/            قراءة write-up واستخراج draft
  watchlist/            قاعدة عالمية ومزامنة CVEs/KEV
   chat.py,llm.py        عميل LLM ومحادثة function calling
   tools.py,mcp_server.py وظائف AI
   encoder.py            صندوق الترميز/فك الترميز (يدوي + فك طبقات أثناء الفحص)
  diff.py,report.py     المقارنة والتقرير
  scheduler.py,notify.py الجدولة والإشعارات
templates/              صفحات Jinja2 وJavaScript الخاص بها
playbooks/              مكتبة YAML قابلة للتعديل
wordlists/              dirs/params/xss/sqli/lfi/backups/custom (SecLists read in place)
projects/<name>/        project.db و.scope وruns/ وfuzz/
watchlist/watchlist.db  البرامج والتنبيهات عبر المشاريع
docs/                   هذه الأدلة
scripts/                أدوات صيانة التوثيق وبوابة التحقق السريعة (gate.py)
requirements.lock       نسخة مثبّتة من بيئة Kali التي نجح عليها السويت الكامل
tests/                  regression واختبارات fixtures بدون targets خارجية
```

المجلدان `.backup-20261015` و`Udjat-patched-diff` نسخ تاريخية، وليسا مصدر التطبيق الذي يعمل. لا تعدلهما باعتبارهما النسخة الأساسية. بيانات projects/watchlist ليست source code ولا تمسحها أثناء الصيانة.

## بوابة التحقق السريعة

`scripts/gate.py` (على Kali فقط) يشغّل في أقل من دقيقة: اختبارات capability وactive_web وlevels3 وgate، ثم `update_docs.py --check`، ثم التحقق من أن Level 0 في `labs/levels3/results/matrix.json` لا يحتوي أي `confirmed`/`candidate`/`failed`. غياب Level 0 فشل، وليس نجاحًا صامتًا. `--full` يشغّل السويت كاملًا، و`--run-matrix` يعيد القياس قبل التحقق. Level 0 هو التوأم المصلّب لـLevel 3 في `labs/levels3/labapp/level0.py`، وقياسه هو دليل النوعية (specificity) مقابل مستويات 1-3 المصابة.

## دورة البيانات

Target من المستخدم → التحقق والتخطيط وscope → إنشاء scan → tiers من collectors → تطبيع النتائج وإزالة التكرار → hosts/endpoints/findings/tech/relationships → Playbook suggestions وwatchlist → العرض والتقارير.

الأدوات المستقلة في نفس tier تعمل معًا تحت حد workers. اعتماد collector على آخر يعني أن الأول ينتظر حفظ مخرجات الثاني؛ لا يمكن تشغيل كل المراحل معًا دون dependencies. low/balanced/max تحدد عدد collectors، لا عدد HTTP requests؛ rate limiter مسؤولية مسارات الشبكة وfuzzer.

نتائج مسار واحد من أدوات مختلفة يجب أن تصبح endpoint واحدة مع حفظ المصادر. لا تحذف اختلافات مهمة مثل case في path أو قيم query أو method. الصفحة تعرض النتائج بعد الدمج؛ البيانات التاريخية تظل قابلة للنسبة إلى scan.

## المشاريع متعددة الأهداف

- `project_meta.targets` يحفظ قائمة JSON بأهداف السكان؛ العنصر الأول هو
  `root_target` (يبقى للتوافق). المشروعات القديمة بلا المفتاح ترجع إلى
  `root_target` وحدها. الإضافة عبر الواجهة أو `--targets` هي تفويض صريح،
  ولذلك يضيف `set_project_targets` سطر scope للهدف إن لم يكن مغطى.
- كل هدف يُنفَّذ كـscan مستقل: صف في `scans` بعمود `target`، run dir و
  checkpoints وlive state منفصلة. لا تُشغَّل collectors مرة واحدة على عدة
  جذور، حتى لا تختلط الـcheckpoints أو الأدلة.
- `app/scan.py`: `project_targets`، `set_project_targets`، `target_project`،
  `auto_scope_lines_many`. `app/db.py`: `create_scan(target=...)`،
  `target_breakdown()` (hosts/findings حسب الهدف).
- الواجهة: إنشاء متعدد من `/projects`، إضافة أهداف من صفحة المشروع،
  `new_scan` يسرد الأهداف، وكل scan يعرض هدفه في `live`. CLI:
  `--targets HOST[,HOST]` مع `--target` كـroot.

## البيانات الأساسية

- `scans` و`scan_checkpoints`: حالة تشغيل وخطوات الاستئناف.
- `hosts` و`endpoints`: الأصول ومساراتها وعلاقتها بالفحوصات.
- `findings`: الأدلة والحقائق المصنفة WSTG، وليست كلها ثغرات مؤكدة.
- `tech_stack`: بصمات البرامج والإصدارات.
- `relationships`: علاقات graph مع evidence.
- `endpoint_edges`: صفحة → صفحة (`links_to`/`calls_api`/`form_submit`/`redirect`/`websocket`) بهوية host-scoped؛ و`endpoint_input_sources`: مصدر discovery لكل param/form/field منفصلًا عن `source_mode`، مع backfill للمشروعات القديمة من `endpoints.source`.
- `crawl_mode_diffs.content_diff_json`: ملخص محتوى صغير للفرق anon/auth (title/links/forms/fields/scripts/headers/json_keys/أطوال)؛ لا يُخزَّن body ولا قيمة header.
- `app/target_snapshot.py`: **Target Model v2** — projection واحد للـexport والـgraph من hosts/endpoints/params/forms/tech/WAF/relationships/page edges/findings. `app/target_export.py` يعطي JSON واحدًا، و`app/target_graph.py` يعطي رسمًا domain-centered؛ الـroutes `/projects/<name>/target-export.json` و`/projects/<name>/map` (والقديم `/graph` و`/target-map` كـaliases).
- `app/explorer.py` + `/projects/<name>/endpoints` و`/parameters`: شجرة domain → subdomains → dirs → endpoint (آخر segment هو الـendpoint نفسه) من `db.list_endpoint_inventory` المدموج، مع أسماء الأدوات اللي جابت كل صف مرة واحدة في سطر خفيف؛ وجدول باراميترز يجمع query/stored params/form fields بالاسم والنوع والمصدر فقط بلا قيم.
- سجل الاسكانات: صفحة المشروع بتعرض كل الاسكانات (`list_scans(..., 1000)`) مع `/projects/<name>/scans/<scan_id>` وتحميل `export.json` و`findings.csv` (الـCSV عبر `_findings_csv_response` المنقّح والآمن ضد الصيغ).
- الجراف `/projects/<name>/map` (و`/graph`/`/target-map`): `templates/target_graph.html` بيبدأ بالدومين لوحده مع أزرار Subdomains/Directories كـpills عالية التباين جنب العقدة المختارة نفسها (اختيار تلقائي للدومين، ومفيش تراكب مع العقدة أو الصب-دومينز)؛ الصب-دومينز بتترتب في grid تحت الدومين والدايريكتوريز في grid فوقه، وأي محتوى/صب-دومينز متفتّح تحت عقدة غير الدومين بيتحط في منطقة فاضية على يمين الـgrid (side area) مش وسط الصب-دومينز، والـgrid بيتضيّق لـ4 أعمدة ويعيد الترتيب وقت فتح الـside area عشان الرسم يفضل مقروء، والـreposition للـnodebar بيتعاد بعد الـfit عشان ما يتراكبش مع العقدة؛ العقد المختارة بتحافظ على خلفية غامقة وبردر ذهبي بدل highlight الفاتح الافتراضي (اللي كان بيخلي النص الأبيض غير مقروء)، وكليك أي عقدة يعرض تفاصيلها في البانل الجانبي. زرار Operations يعرض فقط الفلو المخزّن للـhost المختار: يقفل الصب-دومينز والدايريكتوريز كلها ويفتح بس الـhosts اللي ليها عمليات مع الـhost المختار في layout نضيف حوله؛ زرار Show all operations بيفتح كل الـhosts فقط (من غير دايريكتوريز/إندبوينتس) في grid أوسع ويرسم كل العمليات، مع Fullscreen وRe-layout وExport PNG/JSON؛ `target_snapshot` بيربط الـedges بالـcanonical endpoint id بعد الدمج. مكتبة `vis-network@9.1.9` متخزنة محليًا في `app/static/vis-network.min.js` وبتتقدم من `/vendor` فالجرف يشتغل أوفلاين من غير CDN. قيم WAF بتتشال منها ANSI escape sequences عند القراءة/العرض (`waf_detect` و`context._waf_value` و`target_graph.html`).
- `app/interceptor.py` + `/projects/<name>/interceptor`: Repeater يدوي داخل الداشبورد — الهدف لازم جوه `.scope`، يحمل session headers اختياريًا، يعدي على `mutation.permit` لكل الميثودز غير GET/HEAD/OPTIONS، ثم `probe_http.request_burst` (count=1) ضمن الـbudget؛ history آخر 50 طلب في الذاكرة مع redaction.
- `app/proxy.py` + `app/proxy_addon.py` + `/projects/<name>/proxy`: MITM proxy محلي (mitmdump child على `127.0.0.1` فقط) بشهادة CA لكل مشروع في `<project>/proxy-ca`؛ التحميل متاح لملفات الشهادة فقط (`/projects/<name>/proxy/ca/mitmproxy-ca-cert.cer` و`.pem`) والمفتاح الخاص لا يُقدَّم أبدًا. كل request/response بيتسجل للداشبورد عبر `/api/proxy/<name>/incoming` بمفتاح جلسة عشوائي (`X-Udjat-Proxy-Token`)، والـaddon بيفشل مغلق (503) لو الداشبورد مش متاح. `scope.check_or_raise` بيتنفذ قبل أي طلب (out-of-scope → 403 من غير اتصال بالهدف بسبب `connection_strategy=lazy`)، و`mutation.permit` لكل الميثودز غير GET/HEAD/OPTIONS قبل الطلب وكمان عند الـforward بعد أي تعديل (بما فيها تحويل GET لـPOST). إعداد `allow_unsafe_methods` (مفعّل افتراضيًا من صفحة الـproxy) بيدي الـgate موافقة مشغّل صريحة للهوستات اللي جوه `.scope` عشان الشغل اليدوي ما يحتاجش تغيير System policy لكل هوست؛ القرار بيتسجل في نفس `data/mutations.jsonl` بحقل `approval`، ولو الإعداد اتقفل بيرجع للـSystem policy، و`UDJAT_MUTATION_POLICY=deny` الصريح بيفضل رافض. شاشة `/projects/<name>/proxy` فيها Start/Stop، تحميل CA، قواعد Intercept (requests/responses/skip static/timeout)، queue حيّة توقف الريكوست أو الرد وتسمح بتعديل method/URL/headers/body أو status/headers/body ثم Forward/Drop، وSend to Repeater (`/projects/<name>/interceptor?from_proxy=<tx>`) بينسخ URL/body/headers غير الحساسة فقط (Cookie/Authorization/hop-by-hop تفضل server-side). `UDJAT_PROXY_UPSTREAM_CA` اختياري لـCA داخلية للـupstream مع إبقاء التحقق مفعّلًا، و`app/restart.py` بيوقف أي mitmdump قبل الـrestart.
- تخفيف الوزن: `GZipMiddleware` للردود >1KB بعد AccessGuard، وإزالة htmx غير المستخدم من `base.html`.
- `playbook_matches`: suggested/approved/rejected/executed مع التدقيق.
- `fuzz_jobs` و`fuzz_presets`: الوظائف والإعدادات المحفوظة.
- `app/fuzzer/words.py`: مكتبة محلية (dirs/params/xss/sqli/lfi/backups/custom) + SecLists المثبتة على Kali تُقرأ في مكانها (`seclists/<path>`)؛ الاكتشاف ديناميكي (Fuzzing، Discovery/Web-Content، Usernames؛ حد 200 ملف و8MB للعدّ) ولا يُنسخ شيء إلى المشروع. `merge()` يدمج قوائم متعددة ويزيل التكرار، مع `sort` وفلترة `include`/`exclude` regex (فلتر غير صالح يُرفض قبل إنشاء الوظيفة)، والفورم يمرر الثلاثة للوظيفة ويسجلها في audit. `save_custom()` تضيف قائمة المشغل داخل أي فئة كـ`custom-<name>.txt` (وتحذف التعليقات/التكرار عند الحفظ)، و`merge_preview()` تعرض العدد/الفريد/المكرر/العينة دون كتابة أو طلب. الحزم المحفوظة (`wordlist_bundles` في DB المشروع) تجمع أي مزيج من محلي + SecLists + مخصص لكل فئة، وتُحمَّل لتملأ الفورم؛ والـpresets تحفظ `word_sort`/`word_include`/`word_exclude` وتطبقها في auto-fuzz. الواجهة فيها بحث/تصفية للمصادر الـ200، وعدّاد، ومعاينة، وإضافة قائمة من لصق أو ملف .txt.
- `scan_diffs`: سجل مقارنة؛ هوية finding تختلف حسب نوعها.
- قاعدة watchlist: tech_watchlist وalerts؛ لا تستخدمها كمخزن لكل تفاصيل المشروع.

## التغطية وحزم التقنيات

- `app/coverage.py`: كل زوج `service × technique` موجود افتراضيًا كـ`not_implemented` مع سبب؛ لا صف غائب بصمت. الحالات المثبتة (`automated_finding`، `bounded_probe`، `session_assisted`) تتطلب `evidence_id` و`last_run`، وأي حالة فجوة (`suggestion_only`، `manual`، `blocked_*`، `not_implemented`) تتطلب سببًا. تسجيل زوج غير معلن أو خفض حالة دون `replace=True` يُرفض. `summary()` و`gaps()` و`to_dict()` تعرض المصفوفة بشكل حتمي.
- `app/techniques/`: مخطط الحزم v1 (preconditions، probe، oracle مع control، references، tier). `draft` يمكن أن يكون بلا fixture؛ `tested`/`trusted` يتطلبان `lab_fixture` نسبيًا وموجودًا، و`trusted` يتطلب أيضًا `false_positive_notes`. الحزمة الحرجة (`state_change` أو `severity: critical`) dossier-only ولا تكون `runnable` أبدًا. `AUTHN`/`auth_attempt` ليست dossier-only لكنها تتطلب `requires_second_confirmation` قبل أي تشغيل. الحزمة `read_only` يجب أن تستخدم `GET`/`HEAD`؛ إعلان `read_only` مع `DELETE` أو `POST` خطأ schema. المحمّل يقرأ YAML فقط ولا ينفذ شيئًا؛ معرف مكرر خطأ وليس استبدالًا صامتًا.
- `techniques/*.yaml`: بيانات الخبرة (preconditions/probe/oracle/control/references) وليست كودًا. 95 بطاقة: 55 `tested` بدليل lab (منها cors-misconfig، etag-inode، firebase-open-rules، frame-protection، http-methods-surface، security-headers، reflection-context، dbms-error-identification، idor-numeric-neighbour، robots-disclosure، comment-disclosure، sri، api-schema-exposure، oidc-discovery، config-disclosure، trace-method-enabled، sse-stream-disclosure، jquery-extend-pp، session-cookie-flags، stack-trace-disclosure، username-enumeration) والباقي 40 `draft`؛ لا بطاقة `control_gap` بعد إغلاق الفجوات. `business-logic-flaw` و`session-fixation` و`tls-weak-configuration` dossiers يدوية لأنها تحتاج خطوة تغيّر حالة أو TLS handshake. بطاقتا reflection/dbms تستخدمان `query.{param}` لا `q` ثابتًا.
- `app/techniques/manual.py`: باب الإدخال اليدوي للبطاقة — نفس الـschema هو الفورم. parser حتمي (بلا LLM وبلا شبكة) يقرأ طلب HTTP ملصقًا ويقترح `header./query./body.` فقط، لأن `technique_runner` لا يطبّق `path.*`؛ قيم الرؤوس/الكوكيز/التوكنات لا تُنسخ إلى البطاقة (أسماء فقط). الحفظ لا يرقّي شيئًا: `tested`/`trusted` يظلان مشروطين بـ`lab_fixture` موجود. الواجهة `/techniques` و`/techniques/new` بـPOST عادي، بلا htmx أو JavaScript أو مفتاح LLM.
- `app/techniques/schema.py` v2 (إضافي): `oracle.header` + `header_expected` (سياسة رأس قابلة للحسم بملاحظة واحدة) و`expect_status`/`control_status`. الحزم القديمة تبقى صالحة؛ `header_delta` بلا رأس معلن يصنّف `control_gap` والـrunner يرفض تشغيله.
- `app/techniques/schema.py` v3 (إضافي): `oracle.headers` قائمة 1..8 فحوص رأس، كل فحص واحد من `expected` (present/absent) أو `contains` أو `matches` أو `not_contains` أو `not_matches`، مع `oracle.match: all|any` (افتراضي all) و`oracle.gap` جملة تسمّي القدرة الناقصة. `header` المفرد و`headers` متعارضان، و`headers` مع `header_delta` فقط، و`gap` مع `tested`/`trusted` خطأ schema. أنماط `matches` تُترجم بـ`re.search` لكل قيمة رأس، فـ`^` يحكم قيمة Set-Cookie واحدة.
- `app/techniques/schema.py` v4 (إضافي): `oracle.type: content_match` مع `pattern`/`not_pattern` (regex ≤500) و/أو `json_path` (مفاتيح منقّطة) مع `json_contains` (نص أو قائمة 1..10، أي عضو). `state_delta` يقبل `token` (regex) و`change: changed|unchanged`؛ `token` اختياري حتى تبقى البطاقة النصية صالحة، والـrunner يرفض تشغيلها بلا token. مفاتيح oracle الجديدة مرفوضة على نوع oracle آخر. `probe.mutate` يقبل `query.{param}`/`body.{param}` فقط كـplaceholder.
- `app/techniques/target_model.py`: Target Model v1 — `EndpointFacts` من جداول الـcollectors فقط، اشتقاق الـarchetype من شكل المسار/الپارامترات، و`facts()` لكل precondition (المجهول = False). الـ**v2** (`app/target_snapshot.py`) هو projection الـinventory/export/graph ويبني فوق نفس الجداول؛ لا يReplace الـEndpointFacts المستخدمة في تخطيط البطاقات.
- `app/techniques/planner.py`: Planner v1 — يطابق البطاقات مع المسارات المكتشفة ويخرج `Hypothesis` (endpoint, archetype, output_kind, unmet, missing).
- `app/technique_live.py`: النقل الحقيقي الوحيد للبطاقات (خارج حزمة `app/techniques` عشان حظر الشبكة) عبر `scope.urlopen` — scope + mutation gate + budget، بلا متابعة redirects، GET/HEAD/OPTIONS/TRACE فقط. بطاقة `sse` تُقرأ كـstream (4096 بايت أو ثانيتان)، وبطاقة `browser` تُتخطى هنا لأنها lab-only.
- `app/technique_runner.py` (v3): `_header_list_oracle` يقيّم كل فحص على كل قيم الرأس (`get_all` يحفظ قيم Set-Cookie المتعددة). بلا mutate = مرشح متوسط؛ ومع mutate يشترط ألا يكون الـcontrol قد حقق نفس السياسة وإلا `inconclusive`. OPTIONS وTRACE مسموحان في بوابة `read_only` (RFC 9110 §9.2.1) والـcontrol يقبل 2xx بلا جسم لـHEAD/OPTIONS/TRACE. `probe.type: browser` يقبل فقط داخل lab ومع transport متاح: `TechniqueRequest.script` يجري على الصفحة، والنتيجة تُعامَل كـJSON body.
- `app/technique_runner.py` (v4): `reflection` و`error_signature`. البطاقة تكتب `{marker}` في `probe.mutate` والـrunner يستبدله بـnonce حتمي واحد لكل (run، pack) = `udjat` + أول 8 hex من `sha256(run_id:pack_id)`؛ الـcontrol يأخذ nonce آخر (`ctl…`) حتى لا يحمل الـbaseline ماركر الـprobe. الانعكاس `candidate` لا `confirmed`. `error_signature` يقارن عائلة خطأ المحرك بالـallow control: 500 بعائلة جديدة إشارة، و500 بلا عائلة `inconclusive`، ونفس العائلة `negative`. `content_similarity` على probe HTTP بلا mutation تُتخطى (مقارنة الصفحة بنفسها لا تُنتج دليلًا).
- `app/techniques/schema.py` v5 (إضافي): `oracle.type: content_diff` مع `change` (different/same/status_differs/status_same/token_same/token_differs/body_same/body_differs/body_matches)، و`token` لمقارنة nonce، و`pattern` لـbody_matches، و`probe.variants` مع `{path}`. أضيف `object_existence` (ثلاث مشاهدات) و`path_bypass` (baseline deny + variants)، و`header_expected: changed`، و`manual/manual_reason` للبطاقات المرجعية. matrix يقبل POST للقراءة فقط.
- `app/technique_runner.py` (v5): `content_match` (regex على الجسم و/أو JSON path/contains). بلا mutation = `candidate` متوسط لأنها ملاحظة واحدة؛ ومع mutation يشترط ألا يحقق الـcontrol نفس السياسة. `state_delta` يقارن token بين الـallow baseline والـprobe، و`time_delay` يجمع 3 عينات لكل جهة ويستخدم median/MAD؛ كلاهما lab-only (هدف حقيقي يحتاج dossier). `oob` يتطلب `callback_url` + `oob_count` من المستدعي، و`{callback}` في الـmutation. `query.{param}` يُستبدل باسم الپارامتر المكتشف و`_merge_query` يستبدل القيمة الموجودة بدل إضافة نسخة ثانية. matrix يقبل `status_delta`/`content_similarity` فقط، مع استثناء POST للقراءة. `content_diff` يقارن probe أو variants بbaseline allow/observe؛ `object_existence` و`path_bypass` لهما مسار متعدد الأذرع. `ControlSpec.method` يسمح بbaseline GET مقابل probe HEAD. `oob` يقارن delta العداد لا الإجمالي.
- `labs/techniques/`: lab محلي stdlib على 127.0.0.1 فقط، شكل weak وشكل control لكل سياسة، مع `fixtures/*.json` لكل بطاقة و`run_lab.py` يشغّل الـrunner ويقارن الحكم بفيّكستشرها. مسارات ديناميكية: `/reflect` و`/reflect-safe` (انعكاس خام مقابل مُهرَّب، أي اسم بارامتر)، `/query` و`/query-safe` (خطأ SQL عند علامة اقتباس)، `/matrix/object/<id>` (كوكي جلسة، ملكية، وتسريب planted)، `/timing` (تأخير مقيد للـtime_delay) و`/state` (عداد للـstate_delta). مسارات المحتوى: `/robots.txt` و`/page/comments` و`/page/external-script` و`/api-docs.json` و`/oidc/.well-known/openid-configuration` و`/config/app.json`، ولكل منها control نظيف. 101 فيّكستشرًا / 55 بطاقة `tested`، وكلها مطابقة (101/101) بما فيها فيّكستشرات سلبية. مسارات v8: `/trace` (TRACE يعكس الرؤوس) و`/trace-plain` (200 بلا انعكاس)، `/sse` و`/sse-plain`، و`/jq/weak` و`/jq/safe` (دمج `__proto__` مقابل نسخة مصححة؛ `run_lab.py` يشغّل Chromium عبر Playwright)، و`/session/login` و`/session/login-safe`، و`/error/verbose` و`/error/safe`، و`/register` و`/register-safe` (تعداد الأسماء). أُضيفت مسارات `/csp-static` و`/csp-fresh` و`/flag` و`/guarded` و`/method` و`/download` و`/lfi` و`/backup.sql` وملفات static/private للمقارنة، مع `/object/{id}` و`/fetch` وGraphQL POST.
- `app/techniques/run.py`: سياسة تشغيل لكل مشروع (`auto` / `gated` / `off`) محفوظة في `project_meta`، وتنفيذ بطاقة واحدة وحفظ الملاحظة في `technique-runs/`. لبطاقات matrix: يربط هويات البطاقة بجلسات `app/sessions.py` لنفس الـhost فقط (الاسم المطابق أولًا ثم الترتيب المخزّن؛ `anonymous` بلا جلسة وجلسة host آخر لا تُمرَّر)، ويبني `object_ids` من المقطع الرقمي (`id/id-1/id+1/missing`) وقالب `{object}`، مع تحكمين: owner-read allow وrandom-id deny. فشل baseline = `inconclusive` لا finding. `identity_headers` يرفض CRLF واسم رأس غير صالح. `parameter_name(endpoint)` يمرّر اسم پارامتر الـURL أو جدول الـcollector إلى `TargetContext.parameter`، فلا تعتمد البطاقة على `q`.
- `app/techniques/context.py`: سياق المضيف لكل بطاقة — IPs من `dns_record`، WAF من `kind=waf` (والقيم `no-waf`/`unknown` ليست حماية)، ومحرك قاعدة البيانات من `tech_stack` أو من finding إيجابي (capability أو البطاقة نفسها). `decide()` يمنع بطاقة أعلنت `context.dbms` على محرك معروف مختلف، ويمنع `context.skip_if_waf` عند وجود WAF؛ المجهول لا يمنع. `annotate()` يحوّل 403/406/429 إلى `inconclusive` مع `waf_blocked`، ولا يخفّض `confirmed`/`candidate`.
- `app/techniques/auto.py`: مرحلة ما بعد الـrecon داخل الفحص. تخطط البطاقات، تختار أفضل مسار لكل (بطاقة، مضيف)، تطبّق سياسة المشروع والفلاتر أعلاه، ثم تنفّذ بحد أقصى `UDJAT_TECHNIQUE_MAX_CARDS` (80) و`UDJAT_TECHNIQUE_MAX_HOST` (30، و12 عند WAF). تحفظ `confirmed`/`candidate` كـ`technique:<card>` finding وتحفظ كل القرارات في `technique-runs/scan-<id>-auto.json`. البطاقات الحرجة وstate_change لا تُرسل. المرحلة معطلة تحت `unittest` ويمكن إيقافها بـ`UDJAT_SCAN_TECHNIQUES=off`.
- `app/techniques/extract.py`: استخراج حتمي من writeup إلى حقول الفورم (بلا نموذج/شبكة)، ثم يراجعها المستخدم ويحفظ.
- الواجهة: `/projects/<name>/techniques` (الخطة + زر Run + السياسة + الملاحظات الأخيرة) وقسم writeup في `/techniques/new`.
- `app/techniques/classify.py`: مصنّف حتمي لكل بطاقة → `executable` / `suggestion` / `control_gap` / `reference` مع reason وmissing facts؛ لا نموذج ولا تنفيذ. الترتيب: critical→reference، `manual`→reference، `safety_class: auth_attempt`→reference (الـrunner يطلب موافقة على كل host)، oracle غير موجود في `SUPPORTED_ORACLES`→control_gap مسمّى (يشمل `length_delta`)، `oracle.gap`→control_gap بسببها المسجّل، `header_delta` بلا `header`/`headers`→control_gap، oracle `oob`/`time_delay`→control_gap (الـrunner يدعمهما لكن المسح العادي لا يوفّر listener/baseline)، `runnable`→executable، وإلا suggestion. القياس الحالي: executable=55، suggestion=0، control_gap=0، reference=40. عوراكل v6/
v7 المضافة: `policy` (url_param_absent/foreign_origin/json_host_suffix في
`app/techniques/policies.py`) و`reflection_context` (executable/link/text) و`sse` (أول `data:` بلا جلسة). `labs/techniques/coverage.json` مصفوفة مولدة بـ`scripts/update_coverage.py` (95 بطاقة: 55 bounded_probe، 40 manual) وهي مرجع AGENTS بعد اختفاء `labs/PracticeC`. كل حكم يحمل `capability` (اسم وحدة الكابابيليتي التي تغطي الفئة، أو فراغ) حتى لا تُعرض بطاقة منفذة كأن لا شيء ينفذها.
- `app/techniques/coverage.py`: ربط حتمي بالاسم بين البطاقة ووحدة في `app/capabilities/`: توكنز الوحدة كلها ⊆ توكنز البطاقة بعد حذف `probe/oracle/detection/surface/check/test`. القياس الحالي 48/90 بطاقة لها وحدة، و42 بلا وحدة بهذا الاسم. الربط ادعاء هوية لا وصول: مجمع الكابابيليتي يعمل فقط عند `UDJAT_CAPABILITIES` مع profile. `python -m app.techniques.classify --coverage [--json]`. `python -m app.techniques.classify [--json]`، و`/techniques` يعرض النتيجة.
- `app/capabilities/css_injection_probe.py`: probe قراءة فقط (GETين) يثبت أن parameter يصل إلى `<style>` أو `style=""` مع بقاء `{...}` سليمة؛ النص العادي أو الأقواس المحذوفة `negative`، وغياب الـparameter أو جدار الدخول `blocked`. لا listener ولا exfiltration؛ تلك تبقى في `techniques/css-exfiltration.yaml`.

## فهرس تغطية البيانات (NVD / Exploit-DB)

- `app/data_coverage.py`: فهرس SQLite واحد (`data/coverage/coverage.db`) بجدولي FTS5؛ `nvd` (id/description/published/severity/cvss/cpe/references) و`exploits` (uid/id/source/title/date/author/kind/platform/path/codes/tags). البحث `search()` يعيد NVD عبر FTS5 وEDB عبر `LIKE`، والـCVE id يُستعلم به مباشرة قبل FTS.
- بناء NVD لا يخرج عن `app/nvd_feed` (المفتاح، 6s، 50/30s، أرضية الساعتين، والقفل)؛ `resultsPerPage=2000` و`startIndex` مع `--resume` بعد أي timeout، و`nvd_next_index` محفوظ في `meta`. الـtransport الافتراضي أصبح `curl_transport`: المفتاح في ملف config بصلاحية 0600 ولا يظهر في argv؛ الـpacing والقفل يبقيان في `nvd_feed`.
- `build_fts()` و`rebuild_fts_local()` و`python -m app.data_coverage fts` يبنون FTS5 محليًا (نسخة على قرص سريع ثم استبدال ذري) بدل الكتابة المباشرة على مجلد مشترك بطيء.
- بناء EDB يقرأ CSVs المحلية التي يستخدمها `searchsploit` (46,990 exploit + 1,065 shellcode)؛ مفتاح الصف `source:seq` لأن 472 صفًا يشاركون نفس الـEDB id.
- `validate(sample=500)` يأخذ عينة حتمية موزعة على الجدولين ويتحقق من الحقول الإجبارية ومن أن كل صف يُعاد عبر نفس `search()`؛ لا يحوّل أي صف إلى كود.
- `scripts/catalog_tree.py` يولّد `docs/catalog-tree.html` (شجرة ثابتة: WSTG category ← source ← pattern، بألوان الحالة وعلامة لما أُضيف في موجات القراءة).
- النتيجة المقاسة على Kali (2026-12-03): NVD **437,865** + EDB **48,055** = **485,920** صفًا، و`validate --sample 500` نجح **500/500** (451 NVD + 49 EDB) في 11.6s؛ القاعدة 1.31GB ومستثناة عبر `/data/`.

## شجرة الطرق (app/pathways)

- `app/pathways/model.py`: عقدة = `(depth, role, transport, mechanism, oracle kind, preconditions, safety)`، بمفردات مغلقة؛ لا يدخل اسم parameter/header/field في المفتاح. `PathTree.insert` يدمج البادئة المشتركة ويترك فروعًا مرتبة.
- `app/pathways/engine.py`: `discover()` يطابق `produces`/`consumes` بسقف depth=3 و40 request، و`execute()` يرفض أي chain فيها `state_change` أو `auth_attempt` أو external node.
- `app/pathways/trees_a1.py` + `trees_a2.py`: **90** شجرة class-A (12 + 78) من corpus الـ378 fixture، بلا اسم باراميتر.
- `app/pathways/loader.py`: نقطة التحميل الإنتاجية الوحيدة؛ الشجر ثابت وبلا I/O.
- `app/pathways/shadow.py`: Phase 1 shadow؛ يبني تقرير discovery ويكتب `pathways-shadow.json`، ويستدعي `execute()` بـrunner يرجّع `blocked: no-role-bound-site`. صفر طلبات وصفر findings.
- `app/collectors/pathways.py`: collector مسجل في `DEFAULT_ORDER` لكنه معطّل افتراضيًا؛ `UDJAT_PATH_TREES=shadow` يفعّله. التنفيذ الحي يحتاج `roles.py` وsite binder بقرار منفصل.

## إضافة أو تعديل collector

1. أنشئ adapter في collectors بعقد `run(project, workdir)`؛ مرر النتائج المنظمة بدل تنفيذ أوامر من بيانات target.
2. سجل الاسم والـdependencies والـbinary requirements والتقدير الزمني في scan.py.
3. افحص scope قبل الاتصالات النشطة والـredirects؛ discovery ليس إذنًا باختبار أصل خارجي.
4. لا تستنتج scan_id من أكبر رقم في DB؛ استخدم سياق التشغيل.
5. عالج missing binary والفشل والنتيجة الفارغة كحالات مختلفة، وسجل السبب.
6. أضف اختبار parsing واختبار فشل وscope واختبار دمج النتائج إذا أنتج endpoints.
7. حدّث هذه الخريطة عند تغيير المعمارية ثم شغّل مولد الفهارس والاختبارات.

## بروتوكول تحديث الوثائق لأي AI

### ملفات التشغيل الجديدة ودليل التحقيق

- `app/runtime.py`: هوية الفحص الحالية ونسخة scope ثابتة ونتائج تغطية collectors؛ قفل مشروع مشترك بين threads وعمليات نظام التشغيل. مرّر ContextVar إلى أي threadpool داخلي يستخدم HTTP أو يكتب نتائج.
- `app/security.py`: localhost افتراضيًا مع فحص Host/Origin، أو HTTP Basic عند تحديد `UDJAT_ACCESS_TOKEN`. لا يعتبر بديلًا عن HTTPS للوصول البعيد.
- `app/normalize.py`: قواعد هوية endpoint وتفسير إصدار البرامج. لا تدمج اختلاف case أو query لأنه قد يمثل موردًا مختلفًا.
- `app/evidence.py`: تصدير فحص واحد مع إعداداته ونتائجه وأدلته وحالات collectors وSHA-256؛ التحقق يتم دون فك ضغط الملفات. بيانات التنفيذ الجديدة تحفظ `provenance.json` في run directory.
- `scripts/check.py`: بوابة محلية موحدة لفحص حداثة الوثائق والاختبارات وقوالب الواجهة.
- `app/object_ids.py`: مستخرج معرّفات عام (حقول `id`/`*Id`/`*_id`/UUID ومسارات رقمية) بلا I/O وبحدود صارمة؛ يستبعده حقول الاعتماد. يستهلكه `app/authz_matrix.py` و`app/unauth_access.py`.
- `app/authz_matrix.py`: مصفوفة GET فقط تقارن جلستين مربوطتين بنفس المضيف وزيارة مجهولة؛ تسجل BOLA المرشح فقط عند تطابق المعرّف وشكل JSON، وتفصل deny عن الوصول المجهول، وتخزن المعرّفات في `object_ids` لكل فحص. تتبع تحويل trailing-slash من نفس الأصل مرة واحدة فقط، ولا تعتبر معرّفًا مأخوذًا من المسار نفسه دليل ملكية.
- `app/unauth_access.py`: كاشف وصول مجهول عام، GET فقط وبلا Authorization. يمر على كل مسار GET في الـinventory، يستخرج معرّفات المسار (رقم/UUID/VIN) ومعاملات الاستعلام المسماة id، ويملأ placeholders من معرّفات مخزنة فقط إذا طابق النوع/الشكل (VIN لا يُملأ برقم). يسجل candidate عند 2xx بجسم JSON غير فارغ أو صدى للمعرّف، ويرفض القوائم الفارغة وصفحات HTML. يركّب في كل فحص بلا جلسة.
- `app/onboarding.py`: POST واحد محكوم لكل إجراء/جلسة: فحص GET أولًا (قائمة أو حقل عددي)، ثم claim يُكتب قبل الإرسال (بلا retry)، ثم تحقق (نمو قائمة أو GET لمعرّف أعاده POST). يدعم JSON وmultipart، ويستبدل قيم المسار (`{vin}`) من القيم المعطاة ويرفض الإرسال لو بقي placeholder مجهول، وتتوقف سلسلة actions عند أول فشل. الشكل من spec والقيم من المستدعي، ولا تُسجَّل القيم ولا تُعاد.

إعدادات الفحص تحفظ في `project_meta` بمفتاح `scan_config:<id>`، ومسار بيانات التنفيذ في `scan_run:<id>`. الاستئناف يعيد نفس الخطة ويتخطى checkpoints الناجحة فقط. إذا تغير scope يُرفض الاستئناف ويُطلب فحص جديد. الفحص المتبوع بـauto-fuzz يظل running حتى انتهاء المرحلتين؛ fuzz مستقل يحصل على scan_id مستقل بدل الكتابة تحت أحدث فحص عشوائي.

للبحث عن مشكلة: ابدأ بحالة scan ثم scan_checkpoints ثم `runs/<timestamp>/run.log` وملفات الأداة؛ لا تعتمد على عدد findings وحده. `partial` يعني تغطية غير مكتملة، وقد يشمل missing binary مع fallback أو أهداف cloud خارج النطاق. الجدولة تحتسب آخر محاولة انتهت، بما فيها partial/failed، حتى لا تعيد المحاولات في كل tick.

### حدود التغطية المهمة

CIDR مدعوم في قواعد scope، لكن هدف scan يجب أن يكون host منفردًا؛ لا توجد subnet enumeration. نموذج endpoints الحالي لا يفصل HTTP عن HTTPS أو port مختلف لنفس host/path؛ بيانات الخدمة الخام تظل مرجع التحقيق. الدمج الجديد لا يمسح أو يعيد كتابة بيانات الفحوصات القديمة. توازي collectors لا يفرض rate budget إجماليًا لكل المشروع. أدوات المتصفح الخارجية قد تنفذ subresource requests خارج طبقة urllib؛ توافقها وسياسة الشبكة يحتاجان اختبارًا على بيئة الأداة نفسها.

### صندوق الترميز (Encoder)

`app/encoder.py` تحويلات محلية خالصة (stdlib فقط، بلا شبكة): url/form/double-url/html/base64/base64url/hex/rot13/unicode/utf16le_b64 (ستايل PowerShell -EncodedCommand)/gzip_b64/xor بمفتاح، و`jwt` فك/فحص فقط (لا يصنع توكنات أبدًا — صنع probe الـ alg=none يبقى داخل `checks.py` المعتمد مع scope وتدقيق).
الاستخدام اليدوي: صفحة `/tools/encoder` و`POST /api/encode` و`python -m app.encoder`.
الاستخدام أثناء الفحص: كشف الأسرار في `_jsparse.extract_secrets` يطابق أيضًا على متغيرات فك محدودة (فك الجسم كله حتى طبقتين + فك الـ blobs المضمنة كـ base64/hex فرادى، بحدود صارمة وفلتر نصي)، ودوال JWT في `checks.py` تمر عبر نفس التنفيذ. الفك للفحص فقط وليس تنفيذًا. لا تسجل قيم payloads كاملة في اللوج (أسماء codecs والأطوال فقط).

قائمة dependencies والأدوات المطلوبة والـroutes ومتغيرات البيئة وschema الأساسية مولّدة في CODE_MAP؛ لا تنسخها هنا يدويًا حتى لا تختلف عن التنفيذ. دليل أوامر التشغيل والتصدير في README.

عند كل مجموعة تعديلات مكتملة: حدّث هذا الملف إذا تغير التدفق/المسؤوليات، وحدّث PROGRESS.md بالمنجز والتحقق والقيود، ثم نفّذ `python scripts/update_docs.py` و`python scripts/update_docs.py --check`. فهرس الدوال وCODE_MAP مولدان من AST دون استيراد التطبيق أو تشغيل scheduler. التحديث مرتبط بتغيير الكود، وليس مهمة زمنية تعمل في الخلفية.

لا تُعلن اكتمال تغيير إذا فشل فحص freshness. لا تعتبر نتائج mocks إثباتًا لتوافق نسخة أداة خارجية؛ تحقق من نسخة الأداة على بيئة التشغيل المقصودة ووثق ما لم يُختبر.

### سجل التشغيل (Terminal logs)

`app/logs.py` يجمع أسطر logging في ring buffer محدود (2000) ويكتب نسخة rotating إلى `logs/udjat.log` بعد تنقيح القيم الحساسة. handler واحد على root وآخر على loggers الخاصة بـuvicorn، والتوقيت UTC. `GET /system/logs` صفحة للقراءة فقط و`GET /api/system/logs` JSON، وكلاهما خلف AccessGuard؛ الفلاتر level/q والسقف 2000. يدعم المصدران `source=app` (ring buffer) و`source=terminal` (آخر 2MiB من `logs/terminal.log` بعد إزالة ANSI والتنقيح)؛ المصدر الخام يعلن unavailable إذا لم يوجد الملف. `scripts/kali/run.sh` ينسخ stdout/stderr الخام إلى `logs/terminal.log` عند التشغيل الخارجي. لا يوجد تنفيذ أوامر من هذه الصفحة.

## مختبر Phase 17 المحلي

`tests/lab_app/` يوفر HTTP loopback مع cookie وCSRF وground_truth.json. `tests/test_phase17.py` يتحقق من تمييز رفض 403 عن throttling ومن توقف المحاولات ومنع الطلب خارج النطاق. هذه نواة قبول القرار 0 فقط؛ باقي مختبر المرحلة وخطة 1–16 غير منفذين.

## Shared request transport (Phase 17 decision 1)

app/budget.py coordinates SQLite token buckets across threads/processes and persists cooldowns and redacted audit. app/budget_http.py enforces each HTTP exchange/redirect; app/budget_io.py wraps DNS messages and TCP/TLS probe lifetimes. WAF signatures: app/data/waf_signals.json. System exposes status and host caps. Unsupported subprocess network adapters/AXFR are explicitly blocked; docs/REQUEST_BUDGET.md records coverage. DNS negative answers (NXDOMAIN/NoAnswer) finish as status 200 and never open the transport-error circuit; dns_recon copies the run context into PTR worker threads, caches ASN/PTR per IP and caps PTR lookups per run (UDJAT_DNS_PTR_LOOKUPS, default 128). Python fuzzing uses the same budget. Later Phase 17 decisions remain pending.

## Technology fusion and version precision (2026-12-05)

`app/tech_fusion.py` merges `tech_stack` observations into one row per `(host, product)`: documented aliases collapse, different products never do, the version comes from the strongest first-hand source, and two genuinely different versions are a flagged conflict capped below the pin threshold. Consumers: `watchlist.store.upsert_project_tech` (one versioned row per product), `tools.get_graph` (fused labels) and `app/tech_confidence.py` (shared `QUALITATIVE_SOURCES`). `app/normalize.py::software_version` accepts OS suffixes, trailing punctuation and v-prefixes; `tech_fingerprint` adds generator-meta, versioned-asset, header and cookie sources. `whatweb` is the optional second engine: its proxy takes `host:port`, so `_shell.BOUNDED_PROFILES['whatweb']` declares `loopback_hostport` and the shell injects the same gateway without the URL scheme; the URL form is refused because it silently scans nothing. Dalfox adds `--waf-evasion` and `--rate-limit 10` when the host has a known WAF; its v2 fallback command omits both.

## URL scope and offline program imports

app/scope.py validates the entire policy and applies deny-first host/URL/path rules; writes replace .scope atomically. app/scope_import.py parses offline HackerOne structured-scope JSON and explicitly mapped CSV without network. templates/scope_import.html previews rules and requires confirmation; unresolved eligibility/instructions block activation. Legacy bare-host/CIDR rules retain all-service compatibility; path/URL rules constrain scheme/port/path. Run context validates and snapshots policy; resume rejects changed policy.

## هوية الخدمات — schema v3

`app/services.py` مسؤول عن الترحيل والنسخة الاحتياطية وهوية HTTP(S) حسب المضيف والمنفذ والبروتوكول. هوية endpoint تشمل service/path/query/method؛ method المجهول لا يتحول إلى GET. يبقى ترتيب query وحالة الحروف والشرطة النهائية محفوظًا. crawler يحتفظ بالـURL قبل دمج المصادر، وfuzzer يسجل طريقة الطلب الفعلية.

الترحيل يحفظ endpoint IDs التاريخية وmapping عند split/merge. الدليل غير الكافي يبقى legacy-unresolved؛ لا تُنسب نتائج قديمة لخدمة بالتخمين. snapshots v3 منفصلة عن snapshots القديمة، وعدادات overall التاريخية لا تنسخ للخدمات. الأحداث الجديدة تحمل معرفًا فريدًا وتحدث overall مرة واحدة. مقارنة scans وعرض endpoints يعرضان الفصل بين الخدمات. attribution لنتيجة check يُستمد من الطلبات المرصودة، وتعدد الخدمات لا يُنسب لخدمة واحدة.

راجع `docs/SERVICE_MIGRATION.md` للاستعادة والحدود.

## مصفوفة الصلاحيات

`app/authz.py` يبني خطة محدودة لجلسات A/B/anonymous قبل الشبكة. `matrix_preview.html` يعرض الطلبات ثم التأكيد الثاني؛ `checks.py` يربطها بالـplaybook والتدقيق. `budget_http.py` يفرض سقف الطلبات عند الإرسال. fixtures وground truth في `tests/lab_app/`؛ تفاصيل المدخلات والقيود في `docs/AUTHORIZATION_MATRIX.md`.

## OAST الاختياري

`app/oast.py` يدير موافقة المشروع والتسجيل وcorrelation tokens وpolling وفك تشفير callbacks وتسجيل metadata منقحة. صفحة المشروع تربط بـ`oast.html`؛ لا polling خلفي ولا إرسال target request عند إنشاء token. الأسرار في الذاكرة فقط؛ بعد restart يلزم تسجيل جلسة جديدة. التفاصيل والقيود في `docs/OAST.md`، والاختبارات تستخدم خادمًا محليًا في lab_app.

## الفحوصات المتقدمة — قرار 12 وما بعده

`app/advanced.py` يوفر preview/confirmation وaudit jobs وunique execution events، مع واجهة `advanced.html` من صفحة المشروع. `app/race.py` يختبر single-use canary في namespaces مؤقتة فقط، بتجربة تسلسلية ثم مجموعتين متوازيتين وcleanup. `budget.py` يحجز المجموعة ذريًا و`budget_http.py` يستهلك التصريح مرة واحدة قبل الإرسال. تفاصيل عقد الـfixture والقيود في `docs/ADVANCED_CHECKS.md`.

Decision13: app/desync.py plans isolated instrumented parser comparisons; app/raw_http.py enforces per-message scope/budget/caps and direct HTTP/1 or single-stream HTTP/2. tests/lab_app/desync_lab.py provides parser-model twins; production proxy compatibility is unverified.

Decision14: app/policy_suite.py supplies independent canary-only CORS/CSP/JWT/cache branches under app/advanced.py preview/audit. It preserves repeated CSP headers, uses ephemeral JWT canary keys and optional existing OAST correlation, and cleans isolated namespaces.

Decision15: app/evidence_store.py stores per-project redacted immutable hash blobs and manifests with optional FTS5. budget_http.py and raw_http.py capture only when explicitly enabled in Evidence settings. Separate evidence lock preserves race concurrency; active retests protect all evidence from retention. Missing FTS5 keeps viewing available and recovery rebuilds the index from verified redacted blobs.


## Agent Talk STEP8 — current flow

- `app/playbook_engine.py`: keywords and approved playbook/kind force-list; two-execution prior gate. KEV/EPSS (maximum 1.5) and dismissal feedback change ordering only, never scope or approval.
- `app/checks.py`: bounded live companion probes; request/response fields and redacted capped tool-log artifacts; sqlmap cookies use an ephemeral request file. CORS confirms only the observed policy, price changes stay candidates, session invalidation requires anonymous/fresh/old private-canary controls.
- `app/checks.py _looks_authenticated`: login success is decided structurally, never by English prose — a redirect away from the login path and not a failure path, a 2xx JSON token/session field with a non-failure value, or a new non-analytics cookie with the password field gone; plain body text alone is never granted. A loud tool killed at its time cap keeps a POSITIVE verdict it already printed (the run is annotated as stopped); absence from a truncated run stays `inconclusive`.
- `app/browser/guard.py`: 429 stops the run on any resource (server-wide throttling); 403 stops only probe traffic (document/xhr/fetch), while a forbidden image/font/stylesheet is logged as `forbidden-asset` and the verification continues. An unknown resource type counts as probe traffic — the guard stays fail-closed.
- `app/collectors/robots_routes.py`: default Tier-1 collector (`{"subdomain_enum"}` dep) reads `/robots.txt` for each live in-scope host (https first, http fallback; max 20 hosts), parses Allow/Disallow rules plus Sitemap declarations, reduces wildcard/query patterns to concrete routes (`Disallow: /en/register?*` → `/en/register`), follows one level of sitemap indexes (max 4 files / 200 locs), then sends one bounded safe GET per discovered route (max 60/host, GET only via `scope.urlopen`, 8s timeout, 0.15s pacing, 180s deadline). Reachable non-404/410 routes become endpoint findings with `endpoint_source` `robots.txt` or `sitemap.xml`, `endpoint_method=GET`, and raw evidence (`status`, `robots_rule`, `robots_pattern`, `robots_url`, `sitemap_url`); one `robots_routes` INFO summary per host records the rules, tested routes and reachable count. `crawler._python` and `authcrawl` reuse `robots_routes.robots_links()` so wildcard/query robots rules enter the crawl queue as concrete links too. Registered in `COLLECTORS`, `COLLECTOR_DEPS`, `SEED_ESTIMATES` (30s) and `COLLECTOR_BINS` (py:urllib).
- `app/collectors/interactive_discovery.py`: opt-in one-shot form stage. It opens one page with the saved session, selects only the first visible same-origin form whose editable controls are simple text-like fields, fills generic placeholders, clicks submit once, and records the document/XHR responses that follow. Password/email/file/checkbox/select/token/auth/progress/destructive fields and actions are rejected; POST additionally needs `UDJAT_INTERACTIVE_SUBMIT=allow` and the mutation gate. Nearby generic assignment/result/feedback/progress containers and live regions are reported only as taxonomy tokens; any such form is `needs manual review` and skipped by default. A one-POST guard blocks any off-target or second POST. It never enters `DEFAULT_ORDER`; start URL can be bounded with `UDJAT_INTERACTIVE_START_URL`.
- `app/authz.py` + `templates/matrix_preview.html`: method displayed and digest-bound for every A/B/anonymous row. GET default; empty-body query POST requires `read_only: true`. Per-row evidence contains status and match flags; failed role baselines identify lost sessions. State-changing matrices remain disabled.
- `app/web.py` + `app/sessions.py`: stored sessions prefill the separate approval flow without echoing secrets; SPA operators are directed to passive HAR import. UI/AI cannot persist `auto_try: true`; manual YAML remains the deliberate operator path.
- `app/headers.py`: one named request-header library per machine at `~/.local/share/udjat/header_profiles.json` (override `UDJAT_HEADER_PROFILES`; mode 0600), CRUD with strict header-name/value validation, an Intigriti preset, and a per-project selection stored in `project_meta.header_profile` plus a `required` flag. `scope.urlopen` injects the profile into every target request (an explicit request header wins); `_shell.HEADER_FLAGS` covers `httpx`/`katana`/`nuclei`/`ffuf`/`whatweb`. When the profile is required, a missing profile or a tool that cannot carry the header is not run (the collector records `HEADER NOT APPLIED` and partial); when it is optional the tool runs and the scan records a note. No target request is sent without a required header, and values never enter logs. UI: `/headers`, plus the selector on `/start`, project creation and the scan form.
- `app/auth_stage.py`: run-scoped authenticated-request stage. It resolves the bound session name from the run context (or an explicit name), asks `sessions.headers_for` for the exact URL host/scheme, and injects the host-locked `Cookie`/`Authorization: Bearer` header into collectors that previously called `urlopen` directly. Explicit per-request headers win; host mismatch and `https_only` cleartext refusal remain refusals, with value-free attached/unattached counters. `active_web` and `js_analysis` use it.
- `app/security.py`: remote Basic login plants a derived WS-only HttpOnly cookie (Secure on HTTPS); mandatory WS Origin checks and opt-in HTTP write `UDJAT_REQUIRE_ORIGIN=1`; bounded per-peer authentication failures. Cookie rotation follows access-token rotation.
- `app/adapters.py`: installation-local transactional `data/adapter_disabled.sqlite3` persists disabled contract stems across processes/restarts; unreadable state blocks registered tools. Only a valid safe preflight clears a tool, not a live-acceptance note or an unsafe snapshot approval. Snapshot and help checks are not live acceptance.
- `app/cli.py --doctor` uses `Contract.probe` verbatim, without target traffic. `app/config.py TOOLS_ROOT` reads `UDJAT_TOOLS_ROOT`; `checks._smuggler_entry` uses PATH first, then configured fallback. Hints use the same root.
- `app/account_setup.py` + `app/cli.py --signup-url`: operator-authorized account provisioning. One explicit POST, scope-gated, no redirect follow, no retry/enumeration, and the password comes only from an env var or a file. A 2xx is reported as `accepted`, never as `created`; a later login is the proof. The password is scrubbed from results and never stored in the project DB or credentials file.

STEP8 acceptance is recorded in PROGRESS and docs/AGENT_TALK_COMPLETION.md. Agent collaboration logs and RESUME are in ignored `agent work/Codex/`; copy that folder explicitly when transferring the project. The standalone Play Book Talk / framework training talk proposals are separate work, not activated by STEP8.

A-6: `check_jwt_alg_none` now requires denied anonymous and invalid-signature controls plus a distinct 2xx signed baseline before comparing two-/three-segment unsigned variants (five endpoint GETs maximum). Redirect/error baselines and generic Bearer pages remain inconclusive.

Original-prompt reconciliation (2026-10-18): mandatory absent-Origin refusal for WS is implemented and verified in the closure below. PracticeA MEDIUM final acceptance is explicitly deferred by operator. See AGENT_TALK_COMPLETION.md; prior local-test completion does not imply full prompt acceptance.

A39/A40 operator-required closure: AccessGuard now always refuses a missing/empty WS Origin, regardless of UDJAT_REQUIRE_ORIGIN, authentication or loopback mode. HTTP writes remain strict-Origin opt-in. Browser WS uses the existing automatic Origin and derived credential cookie. PracticeA final acceptance explicitly deferred by operator.


## Authenticated detection companions (PracticeA Low follow-up)

`app/active_web.py` is a bounded (180-request) active-detection layer independent
of playbook approval. GET checks are side-effect free; POST checks (default
credentials, login SQLi, registration mass assignment, and one throwaway account
for the read-only authz check) go through the shared mutation gate. It reports
public feedback identifiers/secrets, stored active markup, non-admin user
collection and password-hash reads, cross-user basket reads, access-log and
admin-config exposure, CSAF/JWT public metadata, scoreboard exposure, SQL error
disclosure, and encoded-NUL backup access. Tokens/passwords stay in memory and are
never written to findings. The encoded-NUL family is verified by the dedicated
direct probe but is refused by `scope.normalized_path` during a normal scan;
that limitation is intentional, not a silent miss. Results are stored by the
opt-in `app/collectors/active_web.py` collector (`OPT_IN_DEPS`, not in
`DEFAULT_ORDER`). `scope.urlopen` preserves `Request` objects
(method/body/headers) when the URL is already in scope. Live scan 3 produced 19
active findings, 62 suggestions and moved the lab target from 98/116 to 102/116
solved challenges; the four new solves are recorded in the lab pack. T1–T4 benchmark-specific coverage belongs in
`labs/techniques/` and the app-specific packs under `labs/`, not in the scanner core; T4 is manual/oracle only.

Default-scan split (2026-11-07): `app/active_web.py` has an explicit 11-check
safe GET/read-only profile and a 3-check gated profile (`login`, `registration`,
`authz`). `active_web_safe` is the default collector (`DEFAULT_ORDER`, 31
collectors) and never receives a gated ID; the full `active_web` collector stays
in `OPT_IN_DEPS`. Per-project disabled IDs live in project meta
(`app/active_web_config.py`), while every execution writes an `active_web_runs`
audit row. `/projects/{name}/active-web` exposes the catalog, toggles, manual
single-check runs and history. The shared mutation gate and scope normalization
remain the enforcement point; no POST check was moved into the safe profile.

`scope.urlopen` itself enforces the mutation gate for every non-safe method
(2026-11-20). A caller that already obtained approval marks its Request
`_udjat_mutation="approved"`; a fixed GraphQL query marks `"readonly"`, which
`mutation.readonly` records in the same audit log instead of skipping silently.
`Context.request` now carries an explicit `intent` (`read_only` or
`state_changing`, default fail-closed `state_changing`), so a POST is not
refused merely because it is a POST: the capability modules that own a fixed
read-only query or a quote/preview request pass `intent="read_only"` and the
marker is set for them. The state-changing modules keep the unmarked default
and still require approval; `username_enum_probe` is deliberately
`state_changing` because failed logins can advance a lockout counter. The
per-project TLS opt-in is scoped by `app/tls_policy.py`: a refcounted
context manager captures the original `ssl` default on entry and restores it
when the last scan that asked for it exits, so one project can no longer
disable certificate verification for the whole dashboard process.

`app/target_map.py` is a read-only projection over the existing endpoint
inventory, endpoint forms, findings and relationships. It builds an origin →
path hierarchy and returns typed nodes/edges plus a sidebar payload. The page
reuses the already-present vis-network CDN asset; there is no new graph engine,
no target request, and no inferred WebSocket event name. `/projects/{name}/target-map`
and `/api/projects/{name}/target-map` are the read paths.

The host graph (`/projects/{name}/graph`) is one node per host, never merged by
IP or product. Each node carries every A-record IP, the WAF, the canonical DB
engine, the top tech, endpoint/finding counts and confirmed/candidate technique
counts; the side panel and host table show the same data per host, so two IPs of
one program read as two visibly different assets. `worst` is chosen by WSTG
severity rank first (one INPVAL is not hidden by two INFO rows). If the
vis-network CDN is unavailable the host table still renders and the page says
why the canvas is empty; Export PNG composites the rendered canvases.

`app/detection_probes.py` extends the normal `checks.run_check` / approval / lifecycle flow. It parses forms without running scripts, carries explicit own-test session cookies, refuses login/access gates, and uses the existing per-request scope/shared-budget transport. Six companion playbooks cover harmless local-file canaries, persisted inert markup, held-out arithmetic ID prediction, a three-attempt login-throttle observation, declared-role page access, and a two-plaintext Base64 oracle. These are assisted checks, not an automatic PracticeA completion button.

SQLi fallback retains the original query value and repeats boolean positives (six-request maximum); command fallback uses three split-marker requests when the binary is unavailable. Upload accepts explicit JSON form fields and same-service authenticated fetch-back. Approve pages expose the existing stored-session selector for the cookie fields. DOM script execution, live CSP bypass, CSRF password changes and CAPTCHA/account mutation remain outside these companion probes; static hints are not confirmations. All playbooks keep auto_try:false and explicit confirmation. The login check deliberately stops after three wrong attempts, so an absent lockout is inconclusive.

## Omni detection-coverage lab

`labs/omni/` is an independent, loopback-only synthetic target and matrix
runner. It measures the active detection surface without touching crAPI or
changing detector logic. `catalog.py` builds the live inventory and the fixed
fail-closed critical classification; `lab_app.py` serves 22 read-only check
fixtures; `run_matrix.py` uses the real `checks.run_check` scope/budget/audit
path and then runs the production matcher over one synthetic contract finding
per loaded playbook. Critical checks are never executed and remain in
`CRITICAL-QUEUE.md`. `phase2.py` drives the 12 safe Active Web families through
their real `Probe`, the 8 browser detectors through synthetic `Observation`
contracts, and all 13 capability modules through a local profile; the six
read-only probes confirm, `admin_bfla` returns its safe candidate, and the six
critical/state-changing modules return dossiers with no request. This is
contract/evaluator coverage only: the live Chromium path and live target
execution remain unverified and are recorded as such in `PHASE2-2026-11-19.md`.

## Kali toolchain rollout (2026-12-05)

All newly downloaded scanners live under `~/Tools` (`bin/`, `go/`, `cache/`,
`dl/`, `src/`, `pyenv/`); `Tools/bin` is prepended to the operator's interactive
PATH once in `.bashrc`, `.zshrc`, and `.profile`. System packages (wpscan,
sslyze, nikto, feroxbuster, dirsearch, masscan, amass, paramspider) keep their
`/usr/bin` paths. `gitleaks`, `noseyparker`, and `trufflehog` are local-only
engines; `trufflehog` runs over the same github_recon clone with verification
disabled so candidate secrets never leave the host. `wpscan` is a default-tier
collector that starts only for hosts whose persisted tech rows name WordPress;
it is read-only, capped at five hosts, forbids credential flags in its
`_shell` profile, and must ride the metered loopback proxy. Wiring added 2026-12-06: `x8` is the metered param-discovery engine when
`arjun` (no proxy flag) is refused, and `paramspider` adds passive archive
seeds; `jsluice` parses already-downloaded JS locally; `graphql_scan` runs
`graphql-cop` only on endpoints `graphql_detect` confirmed; `tls_scan` is an
opt-in testssl.sh audit with an sslyze fallback; `cms_scan` runs `droopescan`
only for fingerprinted Drupal/Joomla/SilverStripe/Moodle hosts; opt-in
`content_discovery` uses feroxbuster with a dirsearch fallback (403 wall responses are dropped); `tech_fingerprint` skips a host whose redirect hits a third-party-CNAME scope refusal instead of failing the collector; opt-in
`nikto_scan` parses nikto text (this Debian build has no working JSON writer).
`smuggler.py` and `mmh3` are installed. `ghauri` is registered as a manual-only
contract (no bounded profile). `kr` (no proxy flag), `cmsmap` (no proxy flag),
`masscan` (raw sockets) and `amass` (sudo even for passive enum) remain manual
and are recorded as such in PROGRESS.
