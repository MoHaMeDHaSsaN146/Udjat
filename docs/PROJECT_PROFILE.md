# Udjat — Project Profile

آخر تحديث: 2026-12-06

هذا هو الوصف المختصر للبرنامج: هويته، حدوده، تدفّق العمل، وأين يبدأ من يريد
تعديله. التفاصيل التنفيذية الكاملة تبقى في `PROGRAM_MAP.md` و`CODE_MAP.md`
و`FUNCTION_INDEX.md`؛ هذا الملف يشرح الصورة الكبيرة قبل الدخول فيها.

## 1. الهوية

Udjat مساحة عمل محلية لمشغّل واحد لإدارة **recon** و**اختبارات الكشف المصرّح
بها** على أهداف يملكها أو لديه تصريح صريح باختبارها. البرنامج يجمع المعلومات،
يحفظ الأدلة، ويقترح خطوات اختبار قابلة للمراجعة؛ لا يحوّل finding إلى استغلال
تلقائي، ولا ينفّذ سلسلة هجومية كاملة.

- **المستخدم:** مشغّل واحد (مش متعدد المستخدمين).
- **الموديل:** محلي أولًا؛ كل مشروع قاعدة SQLite مستقلة.
- **الهدف:** تقليل العمل اليدوي في الجمع والترتيب والتوثيق، مع إبقاء القرار
  النهائي والموافقة على الاختبارات النشطة للمشغّل.
- **الذكاء الاصطناعي:** اختياري. لا يحتاجه recon أو fuzzing أو المطابقة أو
  الـwatchlist. عند تفعيله يقرأ البيانات عبر `tools.py`/MCP، ولا ينفّذ أوامر
  الـtooltips كأنها shell موثوقة.

## 2. ما يدخل وما لا يدخل

يدخل في نطاق البرنامج:

- اكتشاف النطاق والأصول والمسارات والبصمات التقنية.
- عرض الأدلة والعلاقات في خرائط ورسوم وتقارير.
- مطابقة النتائج مع playbooks ثم اقتراح الاختبار المناسب.
- تشغيل اختبارات كشف محدودة بعد موافقة المشغّل، مع scope وbudget وaudit.
- fuzzing محدود المعدل، ومقارنة الفحص الحالي بالسابق.
- watchlist عالمية تربط بصمات المشاريع الجديدة بـCVE/Exploit-DB/KEV.
- استيراد write-up إلى draft playbook، ثم مراجعة بشرية قبل الحفظ.

لا يدخل في نطاقه:

- استغلال تلقائي أو سلاسل RCE/DoS أو نشر persistence.
- multi-tenant SaaS أو إدارة فريق أو صلاحيات مؤسسية.
- ضمان تغطية كل تقنية أو كل إصدار أداة خارجية.
- تشغيل Udjat على Windows؛ Windows للتحرير والقراءة فقط.

## 3. التقنيات

| الطبقة | الاختيار | السبب |
|---|---|---|
| الخدمة | Python 3.11+ وFastAPI | async، WebSocket، تجربة تشغيل بسيطة |
| الواجهة | Jinja2 + HTMX | صفحات server-rendered، تقليل أدوات البناء |
| الرسم | vis-network | رسم العلاقات فقط، مع fallback نصي عند تعذر CDN |
| التخزين | SQLite لكل مشروع + watchlist عالمية | عزل المشروع، نسخ/حذف مستقل، zero-ops |
| الأدوات | subprocess عبر `app/collectors/_shell.py` | عدم إعادة اختراع أدوات Go، مع timeout وgateway |
| AI | OpenAI-compatible اختياري | local model أو API، لا تكلفة إجبارية |

## 4. الخريطة المختصرة

```text
app/
  web.py                 Dashboard وREST وWebSocket
  scan.py                خطة الـtiers، التنفيذ، الحفظ، الاستئناف
  checks.py              تنفيذ الاختبارات المعتمدة + audit
  playbook_engine.py     تحميل YAML والمطابقة والاقتراحات
  scope.py               قواعد .scope والتحقق من الروابط
  mutation.py            بوابة الطلبات غير الآمنة وaudit
  security.py            loopback/Basic auth وOrigin/WS
  db.py                  schema، migrations، queries
  collectors/            adapters للأدوات والاكتشاف
  fuzzer/                wordlists، rates، jobs
  techniques/            بطاقات التقنيات وplanner/runner
  capabilities/          probe modules المحمية بـUDJAT_CAPABILITIES
  ingestion/             write-up → draft
  watchlist/             CVE/Exploit-DB/KEV
  sessions.py            جلسات المشغّل host-bound
  target_snapshot.py     Target Model v2 (مصدر export/graph)
templates/               صفحات Jinja2
playbooks/               مكتبة YAML الأساسية
playbooks_drafts/        drafts بانتظار المراجعة
projects/<name>/         project.db و.scope وruns/ وfuzz/
tests/                   اختبارات regressions وfixtures
docs/                    الخرائط والأدلة والتقارير
scripts/                 صيانة الوثائق وبوابة التحقق
```

المجلدات `Deep Training/` و`.lab-runtime/` و`.bench/` و`agent work/` محلية
وليست source code. لا ترفعها ولا تضعها في حزمة تسليم.

## 5. دورة التشغيل

```text
target واحد
  → parse/validate
  → project + .scope
  → scan + checkpoints
  → collectors حسب dependencies وtiers
  → تطبيع النتائج وحفظها
  → findings + tech + endpoints + relationships
  → playbook matching (suggestions)
  → موافقة المشغّل → check أو manual verdict
  → auto-fuzz اختياري
  → تقرير/فرق/watchlist
```

نقاط مهمة:

- collector لا يعتمد على collector آخر إلا إذا كان ذلك مسجلًا في
  `COLLECTOR_DEPS`؛ نفس الـtier يعمل بالتوازي تحت حد workers.
- `partial` تعني تغطية غير مكتملة، وليست نجاحًا. راجع `run.log` وcheckpoints
  قبل اعتبار النتيجة النهائية.
- `scan_config:<id>` تحفظ خطة الفحص، و`scan_checkpoints` تسمح بالاستئناف.
- تغيير `.scope` يمنع استئناف فحص قديم؛ ابدأ فحصًا جديدًا بدلًا من إعادة
  تفسير نطاق مختلف.

## 6. ثوابت الأمان

هذه ليست خيارات تجميلية؛ هي شروط تشغيل:

1. **Scope أولًا:** كل اتصال نشط أو redirect يمر على `scope.check_or_raise`.
2. **auto_try غير مفعّل:** الاقتراح لا ينفّذ نفسه؛ التنفيذ يحتاج موافقة
   المشغّل أو allowlist صريحة في `auto_checks`.
3. **الطلبات غير الآمنة deny-by-default:** `mutation.permit` يمنع POST/PUT/
   DELETE/… إلا بسياسة صريحة. الاستثناء الوحيد المسجل هو loopback في غياب
   سياسة صريحة.
4. **تأكيد ثانٍ:** playbooks التي تحتاج `requires_second_confirmation` لا
   تعمل إلا بعد `confirm` يتحقق منه السيرفر، لا الواجهة فقط.
5. **Rate limit:** fuzzing يبدأ بـ20 طلب/ثانية، ولكل هدف budget مشترك.
6. **Audit:** كل اختبار/قرار mutation يُسجّل بهوية المشغّل والنتيجة.
7. **لا استغلال:** `technique`/`notes`/`tool_hint` تصف الكشف، لا سلسلة هجوم.
8. **critical = dossier:** ما لا يمكن تصنيفه بوضوح يُعامل critical ولا
   يُنفّذ تلقائيًا؛ يُكتب له dossier للمراجعة اليدوية.

## 7. البيانات والعزل

كل مشروع مستقل:

```text
projects/<name>/
  project.db
  .scope
  runs/<timestamp>/
  fuzz/job-<id>/
```

- قاعدة المشروع تحمل host/endpoint/finding/tech/relationships/playbook_matches
  وscan_checkpoints وغيرها.
- `watchlist/watchlist.db` عالمية صغيرة، تحمل بصمات التقنية والتنبيهات فقط.
- `sessions.json` داخل المشروع ويحمل cookies؛ يُقيّد بـ0600 على Linux، لكنه
  يظل بيانات حساسة. لا تشارك `projects/` أو نسخها الاحتياطية دون مراجعة.
- التصدير للـgraph/JSON يمر عبر `target_snapshot.py`، وليس استعلامات ad-hoc من
  كل صفحة.

## 8. الواجهات

| الواجهة | الاستخدام |
|---|---|
| Dashboard (`python -m app.web`) | تشغيل scan، مراجعة findings/suggestions، fuzzing، graph، reports |
| CLI (`python -m app.cli`) | dry-run وفحص من الترمينال |
| REST/JSON | حالة الفحص، export، active checks، watchlist |
| WebSocket | تقدّم الفحص وfuzz الحي |
| MCP (`app/mcp_server.py`) | وصول AI للقراءة عبر `tools.py` |
| Playbooks YAML | إضافة تقنية كشف قابلة للمطابقة |

## 9. أين أضيف شيئًا؟

| أريد إضافة | ابدأ من | اختبر |
|---|---|---|
| collector جديد | `app/collectors/<name>.py` + `scan.py` | scope + parsing + missing binary + merge |
| check جديد | `app/checks.py` + `playbook` + classification | scope/confirm/audit + fixture |
| playbook | `playbooks/*.yaml` أو draft | schema + matcher + duplicate rules |
| capability probe | `app/capabilities/` | gate env + no network outside scope |
| technique card | `techniques/*.yaml` + `app/techniques/` | schema + planner + lab fixture |
| route | `app/web.py` | auth middleware + scope/CSRF + no-store |
| migration | `app/db.py` | old DB + new DB + rollback/backfill |

قبل أي تعديل: اقرأ `PROGRAM_MAP.md` و`CODE_MAP.md` و`FUNCTION_INDEX.md`،
وسجّل نيتك في `agent work/<agent>/work-log.txt`. لا تعدّل ملفًا عليه تغييرات
uncommitted من agent آخر. `app/playbook_engine.py` له مالك محدد في `AGENTS.md`.

## 10. تشغيل واختبار

بيئة التشغيل المعتمدة هي Kali/Debian. Windows للتحرير فقط.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
python -m app.web
```

بوابة سريعة:

```bash
python scripts/check.py
python scripts/update_docs.py --check
```

الاختبارات من الـshared folder:

```bash
PYTHONPATH="$PWD:$PWD/tests" python -m unittest discover -s tests -p 'test_*.py'
```

## 11. القيود المعروفة

- لا subnet enumeration؛ CIDR مسموح في `.scope` فقط، والفحص يحتاج host منفردًا.
- هوية endpoint الحالية قد تدمج HTTP/HTTPS أو ports مختلفة لنفس host/path؛
  بيانات الخدمة الخام تبقى مرجع التحقيق.
- المتصفح قد ينفّذ subresource requests خارج طبقة urllib؛ browser discovery
  وscreenshot اختياريان ولهما حدود مختلفة عن shared budget.
- graph له سقف 20k endpoint و50k edge؛ لا يوجد virtualisation للرسم.
- الاعتماد على CDN في بعض الصفحات يعني أن الرسم قد لا يظهر offline.
- مجموعة checks/playbooks كبيرة؛ أي تعديل واسع يجب أن يبدأ من classification
  وregression صغير، لا من إعادة كتابة ملف ضخم دفعة واحدة.
- `scripts/kali/run.sh` غلاف تشغيل محلي؛ راجع host/token وسياسة الشبكة قبل
  استخدامه على أي شبكة غير موثوقة.

## 12. المصادر المرجعية

- `README.md` — التشغيل السريع.
- `docs/PROGRAM_MAP.md` — التدفق والمسؤوليات.
- `docs/CODE_MAP.md` — الملفات والـroutes والمتغيرات.
- `docs/FUNCTION_INDEX.md` — الدوال وتوقيعاتها.
- `docs/REQUIREMENTS.md` — المتطلبات الوظيفية وغير الوظيفية.
- `docs/EDITING_GUIDE.md` — خطوات التعديل والاختبار والـcommit.
- `AGENTS.md` — القواعد الملزمة.
