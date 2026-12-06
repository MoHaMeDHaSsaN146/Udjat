# Udjat — دليل الاستخدام

**اللغة:** [English](USAGE.md) | العربية

آخر تحديث: 2026-12-06

ده الدليل العملي لتشغيل Udjat. الخرائط المعمارية والملفات في
`PROJECT_PROFILE.md` و`PROGRAM_MAP.md` و`CODE_MAP.md`. الصفحة دي للاستخدام
اليومي من غير ما تتجاوز بوابات الأمان.

## 1. البرنامج بيعمل إيه؟

Udjat مساحة عمل محلية لمشغّل واحد لـ:

- اكتشاف المضيفين والمسارات والتقنيات والعلاقات.
- حفظ كل هدف في مشروع SQLite مستقل.
- مطابقة النتائج مع playbooks وإنتاج اقتراحات.
- تشغيل فحص نشط محدود بعد موافقة صريحة من المشغّل.
- تسجيل scope وbudget وقرارات mutation والنتائج بشكل قابل للمراجعة.
- تصدير الأدلة والتقارير والفروقات وخريطة الهدف.

البرنامج **مش** إطار استغلال تلقائي. مش بينفّذ سلسلة استغلال، ولا persistence،
ولا يحوّل اقتراحًا إلى فعل من نفسه.

## 2. حدود الأمان

قبل أول فحص:

1. استخدم هدفًا تملكه أو لديك تصريح صريح باختباره.
2. شغّل Udjat على Kali/Debian. Windows للتحرير والقراءة فقط. الاختبارات
   والداشبورد والماسحات غير مدعومة عليه.
3. اكتب `.scope` دقيقًا. ابدأ بالمضيف المحدد، مش `*`.
4. سيب `auto_try: false`. الاقتراح ليس تصريحًا بالفحص.
5. سيب سياسة mutation على `deny` (أو `ask` مع إنسان على الترمينال) لحد ما
   تحتاج كتابة معتمدة فعلًا.
6. اعتبر `partial` و`inconclusive` و`blocked` و`error` شغلًا ناقصًا، مش نتيجة
   نظيفة.

## 3. التثبيت

```bash
cd /path/to/Udjat
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt   # للاختبارات فقط
```

`requirements.txt` فيه حزم التشغيل. `requirements.lock` نسخة مثبّتة من بيئة
Kali التي تم التحقق عليها. تعديلات P1–P12d الأخيرة **لم تُضف حزمة Python
جديدة**. ثبّت المتصفح فقط لو محتاج طبقة المتصفح:

```bash
python -m playwright install --with-deps chromium
```

الماسحات الخارجية (أدوات ProjectDiscovery و`nmap` و`ffuf` و`sqlmap` و`dalfox`
و`arjun` وغيرها) برامج منفصلة. كلها اختيارية: الأداة الناقصة تخلي الـcollector
يتخطى أو يسجل `partial`، والبرنامج مش بيموت. القائمة الكاملة في
`docs/KALI-SETUP.md` وجدول الأدوات في `README.md`.

اتأكد من المثبت فعلًا:

```bash
python -m app.cli --doctor
python -m pip check
```

`--doctor` بيفحص الـhelp/contracts المحلية فقط. مش بيرسل أي طلب لهدف، ومش
بيثبت توافقًا حيًا.

## 4. أول تشغيل

شغّل الداشبورد:

```bash
python -m app.web
```

افتح `http://127.0.0.1:8000`. المشغّل الافتراضي بيسمع على loopback ويتحقق من
Host/Origin. للوصول عن بُعد استخدم SSH tunnel أو HTTPS proxy مراجَع. متحطش
access token في الـsource control.

اعمل مشروعًا للهدف. المشروع بياخد مجلدًا مستقلًا تحت `projects/<name>/` فيه
`project.db` و`.scope` والـruns والـfuzz.

قبل أي ترافيك، جرّب dry run من الـCLI:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler --dry-run
```

`--dry-run` بيطبع الخطة من غير فحص. راجع `.scope` الناتج قبل التشغيل الحقيقي.

## 5. تشغيل فحص

أول تشغيل مصرّح به يكون اكتشافًا read-only وبمعدل منخفض:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler,crawl_modes,js_analysis \
  --perf-profile low
```

نفس الخطة متاحة من صفحة المشروع في الداشبورد. الـcollectors المستقلة بتشتغل في
tiers حسب الاعتماديات. أي collector بيقرأ صفوفًا محفوظة من collector آخر لازم
يستناه. الخطة بتتحفظ مع الـscan، فالاستئناف مش بيغيّر الإعدادات بصمت.

بعد الفحص راجع:

- **الحالة:** `done` مش معناها `partial`.
- **التغطية:** مين اتخطى وليه.
- **scope:** مفيش طلب يوصل لمضيف خارج `.scope`.
- **budget:** مفيش عاصفة طلبات متكررة من فحص واحد.
- **الأدلة:** الـartifacts والـrun log موجودين لكل finding.

لو الـscope اتغيّر، ابدأ scan جديد. متستأنفش scan قديم تحت scope مختلف.

## 6. مراجعة النتائج والموافقة على الفحوص

افتح findings وsuggestions بتاعة المشروع. الـsuggestion فيها الـplaybook
المطابق والسبب والثقة. مش فحصًا منفّذًا.

لتشغيل فحص:

1. أكّد الهدف والـscope في الواجهة.
2. أدخل المدخلات المطلوبة.
3. وافق على المطابقة المحددة.
4. لو الـplaybook عليه `requires_second_confirmation`، قدّم التأكيد المنفصل —
   السيرفر هو اللي بيتحقق، مش الـcheckbox بس.
5. راجع سطر الـaudit والدليل.

فحوص JWT وShellshock وcommand-injection وSSTI وSQLi وHTTP-smuggling صاخبة أو
حرجة، وكلها تحتاج التأكيد الثاني. متوافقش على واحدة لمجرد ظهورها في القائمة.

## 7. الفزر والتقارير والتصدير

الفزر محدود المعدل (افتراضيًا 20 طلب/ثانية) وبيشارك budget المضيف. يحتاج
مشروعًا وwordlist وبداية صريحة. النتائج بتتحفظ كـfindings عند اكتمال المهمة.

التقارير وتصدير graph/JSON وفروقات الـscans بتقرأ الـtarget snapshot المحفوظ،
ومش بتعيد الفحص. حزمة الأدلة checksum-addressed ومش بتعدّل بيانات المشروع
الأصلية.

## 8. AI/MCP (اختياري)

دردشة AI وMCP اختياريان، قراءة فقط عبر `app/tools.py`:

```bash
python -m app.mcp_server
```

بيقدروا يسردوا المشاريع، يستعلموا عن findings، يقرأوا الـgraph، يبحثوا في
الـexploits المعروفة، يقرأوا الـwatchlist، يسردوا التقنيات ويقرأوا مهام الفزر.
مش بيقدروا يبدأوا scan أو فحصًا نشطًا. إعداد OpenAI-compatible مطلوب فقط لو
عايز الدردشة/الاستيراد الاختياري. الـrecon مش محتاجه.

## 9. المتطلبات والأدوات

| الاحتياج | بيوفره | لو ناقص |
|---|---|---|
| الداشبورد/API | حزم Python في `requirements.txt` | ثبّتها |
| DNS/استبدال النطاقات | `subfinder`, `alterx`, `dnsx` | collector يتخطى/partial |
| live hosts و`httpx -td` | **binary `httpx`** من ProjectDiscovery | مفيش فحص حياة/tech من httpx |
| محرك tech ثانٍ | `whatweb` | بصمات httpx/Basic تفضل |
| الزحف | `katana`, `hakrawler` | fallback Python محدود |
| البورتات/الخدمات | `naabu`, `nmap` | مفيش تغطية بورتات |
| الفزر | `ffuf` + SecLists | الفزر غير متاح |
| الفحوص | `sqlmap`, `dalfox`, `commix`, `smuggler` | الفحص يوقف عند الاقتراح |
| طبقة المتصفح | Playwright + Chromium | فحوص المتصفح غير متاحة |

حزمة Python اسمها `httpx` (مستخدمة في الاختبارات فقط) **مش** هي binary
ProjectDiscovery `httpx`. الـcollector بيدور على الـbinary في `PATH`.
`--doctor` بيقولك أي contract اتقبل فعلًا.

## 10. حل المشاكل

| العرض | راجع |
|---|---|
| scan `partial` | run log، binary ناقص، checkpoint |
| `blocked`/رفض scope | `.scope`، المضيف، scheme، port/path |
| scan عالق “running” | صفحة System، run log، DB lock، رفض restart |
| فحص غير متاح | أداة ناقصة، input ناقص، بوابة critical/dossier |
| docs قديمة | `python scripts/update_docs.py --check` |
| فشل على Windows | انقل التشغيل لـKali. Windows للتحرير فقط |
| طلب tech متكرر | راجع tiers الـ`live_hosts`/`tech_fingerprint` والـrun log |

## 11. حدود معروفة (2026-12-06)

- **P10 لتجاوز provider في التخزين السحابي مؤجل.** الـcollector باقي
  fail-closed: المرشحون خارج الـscope الصريح بيتخطوا ويتعدوا. متقراهاش
  “مفيش تعرض تخزين”.
- **قياس P12d الحي مؤجل.** ترتيب الاعتماديات ومنع تكرار `-td` مغطيان
  باختبارات. عدد الطلبات الفعلي على موقع حقيقي مصرّح به لسه محتاج قياسًا.
- **التحقق HTTP للـtakeover ممكن يتخطى** لمزودي CNAME. التخطي بيتسجل ومش
  takeover مؤكد.
- الـadapters الخارجية مش معتمدة بمجرد اختبارات unit. تحقق من الإصدارات
  والسلوك على lab محلي أو هدف مصرّح به أولًا.
- النتائج الحرجة تفضل dossiers لمراجعة بشرية. Udjat مش بيستغلها.

## 12. مواد محلية فقط

`Agent Talk/` و`agent work/` و`Deep Training/` و`Deep Seek Test/` و`Lab Prep
Talk/` و`Play Book Talk/` و`framework training talk/` مواد نقاش أو أدلة أو
تدريب محلية. مش كود البرنامج، ومش اعتماديات تشغيل، ومستبعدة من Git. متقدّمهاش
كجزء من التطبيق.
