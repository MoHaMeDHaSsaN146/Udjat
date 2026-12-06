# Udjat — Requirements

آخر تحديث: 2026-12-06

هذا الملف يحدد **ما يجب أن يفعله البرنامج** و**ما يجب ألا يفعله**، بغض النظر عن
طريقة التنفيذ الحالية. عند تعارض الكود مع هذا الملف، صحّح الكود أو وثّق القرار
في `PROGRESS.md` ولا تغيّر المتطلب بصمت.

## 1. المتطلبات الوظيفية

| ID | المتطلب | معيار القبول |
|---|---|---|
| FR-01 | إنشاء مشروع من domain أو URL أو IP مع `.scope` | يُرفض الهدف الفارغ/غير الصالح، ويُمنع تعديل مشروع بهدف مختلف |
| FR-02 | فحص recon متعدد المراحل مع dependencies وtiers | خطة `plan_tiers` قابلة للتكرار، وكل collector يحفظ checkpoint عند الانتهاء |
| FR-03 | حفظ hosts/endpoints/findings/tech/relationships | لا يُفقد finding صالح عند انقطاع collector آخر، والاستئناف لا يعيد ما اكتمل |
| FR-04 | مطابقة findings مع playbooks وإنتاج suggestions | `auto_try` لا ينفّذ، والاقتراح يظهر مع سبب المطابقة |
| FR-05 | تشغيل check بعد موافقة صريحة | scope قبل أي طلب، ثاني تأكيد عند الحاجة، audit كامل، و`error` لا يُقدَّم كـfinding |
| FR-06 | fuzzing بوظائف وwordlists وrate cap | scope + budget + audit، ونتائج live تُحفظ كـfindings عند الاكتمال |
| FR-07 | graph/export من مصدر واحد | `target_snapshot` هو المصدر، والـcaps معلنة في الاستجابة |
| FR-08 | reports وdiff وevidence bundle | التقرير يعكس البيانات المحفوظة، والـbundle فيه checksum ولا يعدّل الأصل |
| FR-09 | watchlist عالمية | تُحدّث بصمات التقنية فقط، دون نسخ تفاصيل المشروع كلها |
| FR-10 | write-up ingestion اختياري | الناتج draft فقط، بلا حفظ تلقائي ولا استدعاء LLM إجباري |
| FR-11 | جلسات مشغّل host-bound | لا تُرسل cookie إلى host آخر، وHTTPS-only لا يُرسل على HTTP |
| FR-12 | بطاقات تقنيات وplanner/runner | conservative by default، critical dossier-only، والنتيجة لا تُرفع بلا evidence |
| FR-13 | scope import/offline review | preview + digest + تأكيد قبل الاستبدال، ولا شبكة أثناء الاستيراد |
| FR-14 | استئناف scan بعد الانقطاع | checkpoints وheartbeat وreconcile يميزون الميت من العامل |
| FR-15 | AI/MCP اختياري | قراءة فقط عبر `tools.py`؛ لا تنفيذ اختبار من المحادثة |
| FR-16 | ترتيب اعتماديات collectors يحمي القراءات المشتركة | أي collector يقرأ صفوفًا محفوظة من collector آخر يعلن dependency صريحة، ولا يعمل في نفس tier؛ اختبار يثبت الترتيب والتخطي عند وجود/غياب البيانات |

## 2. المتطلبات غير الوظيفية

| ID | المتطلب | معيار القبول |
|---|---|---|
| NFR-01 | عزل المشاريع | كل مشروع DB/scope/runs مستقلة، وحذف مشروع لا يمس غيره |
| NFR-02 | قابلية التتبع | كل تنفيذ له scan_id وmatch_id/check_id ووقت وهوية مشغّل |
| NFR-03 | تقييد الشبكة | rate budget + `_shell` gateway + scope على redirects |
| NFR-04 | حماية الأسرار | redaction في logs/evidence، وعدم كتابة tokens/cookies في Git |
| NFR-05 | عزل الواجهة | loopback افتراضيًا عند `python -m app.web`، وOrigin/WS gate عند الكتابة |
| NFR-06 | استقرار البيانات | WAL/transactions/backfill مع مشاريع قديمة، ولا migrations هدامة بلا نسخة |
| NFR-07 | قابلية الاختبار | fixture محلية فقط، لا هدف خارجي مطلوب للسويت |
| NFR-08 | قابلية التعديل | docs/profile/CODE_MAP محدثة، وكل تغيير كود له اختبار مركز |
| NFR-09 | تشغيل على Kali | لا تنفيذ على Windows؛ Windows للقراءة/التحرير فقط |
| NFR-10 | حدود واضحة | `partial` و`inconclusive` و`error` حالات صريحة، لا تُعرض كنجاح |

## 3. متطلبات الأمان الإلزامية

هذه متطلبات **فشل-مغلق**؛ لا تُخفف لتسهيل اختبار:

1. **Scope:** لا طلب نشط أو redirect خارج `.scope`. الاكتشاف ليس تصريحًا.
2. **Mutation:** non-safe methods مرفوضة افتراضيًا، والاستثناء loopback
   المسجل فقط، وكل قرار في audit.
3. **auto_try:** `false` افتراضيًا في كل playbook؛ واجهة الحفظ لا تسمح
   بتفعيله، والتنفيذ التلقائي يحتاج allowlist مشروع صريحة.
4. **تأكيد ثانٍ:** credential-adjacent/AUTHN/SESS حسب القواعد الحالية؛
   التحقق على السيرفر (`checks._validate_inputs`) وليس checkbox فقط.
5. **Rate:** fuzzing لا يبدأ “as fast as possible”؛ الافتراضي 20 req/s ويُقيّد
   بـbudget الهدف.
6. **Audit:** كل check/mutation له سجل قابل للمراجعة؛ فشل الكتابة لا يتحول
   إلى موافقة.
7. **لا weaponisation:** لا reverse shell، لا persistence، لا استغلال RCE
   كامل. critical checks تبقى dossier حتى مع وجود أداة.
8. **لا target names أو credentials في المصدر:** الاستخدام الشخصي والتجارب
   تبقى في `labs/`/`Deep Training/`/`.bench` المحلية، وليست في playbooks أو
   الكود أو الوثائق المتتبعة.

## 4. خارج النطاق

- multi-user/role-based dashboard.
- استضافة SaaS أو فحص أهداف ليست مملوكة/مصرحًا بها.
- subnet enumeration أو mass scanning.
- ضمان أن كل أداة خارجية مثبتة أو أن كل إصدار مدعوم.
- استبدال الحكم البشري في findings الحرجة.
- إخفاء الأسماء من Git history تلقائيًا؛ هذا قرار operator منفصل.

## 5. بوابة القبول

على Kali فقط:

```bash
python3 -m compileall -q app scripts tests
python scripts/update_docs.py
python scripts/update_docs.py --check
PYTHONPATH="$PWD:$PWD/tests" python -m unittest discover -s tests -p 'test_*.py'
```

البوابة الكاملة تحتاج أن تنتهي بـ`OK` مع ذكر أي skips. لا تُعلن تغييرًا
مكتملًا إذا كانت الوثائق stale أو السويت فاشل. عند تعديل scope/security/
checks يجب إضافة regression test يثبت السلوك الجديد قبل الـcommit.

## 6. العلاقة بالملفات الأخرى

- `PROJECT_PROFILE.md` — الصورة المعمارية.
- `EDITING_GUIDE.md` — كيف تعدل وتختبر.
- `PROGRAM_MAP.md` — التفاصيل التنفيذية.
- `AGENTS.md` — القواعد الملزمة وسجل المالكين.
