# Udjat — Editing Guide

آخر تحديث: 2026-12-06

دليل عملي لمن سيعدّل الكود بيده. اقرأ `AGENTS.md` أولًا؛ هذا الملف يشرح
الترتيب والملفات، ولا يستبدل القواعد الملزمة.

## 1. قبل أول سطر

1. اقرأ `docs/PROJECT_PROFILE.md` ثم `docs/PROGRAM_MAP.md`.
2. ابحث عن الملف/الدالة في `docs/CODE_MAP.md` و`docs/FUNCTION_INDEX.md`.
3. اقرأ `PROGRESS.md` وآخر `agent work/<agent>/work-log.txt`.
4. `git status` — لا تعدّل ملفًا عليه تغييرات uncommitted من agent آخر.
5. سجّل نيتك في `agent work/<your-agent>/work-log.txt`: الملفات، السبب،
   الاختبار المطلوب. `app/playbook_engine.py` له مالك محدد في `AGENTS.md`.

Windows للتحرير/القراءة فقط. أي تشغيل أو اختبار أو server أو screenshot يكون
على Kali.

## 2. أين تعدّل؟

| المهمة | الملف/المجلد | لا تنسَ |
|---|---|---|
| collector | `app/collectors/<name>.py` ثم `app/scan.py` | scope + parsing + missing binary + merge + test |
| check | `app/checks.py` + playbook | classification + confirm + audit + fixture |
| playbook | `playbooks/*.yaml` أو `playbooks_drafts/` | schema + matcher + duplicates |
| capability | `app/capabilities/` | `UDJAT_CAPABILITIES` gate + scope + no body leaks |
| technique card | `techniques/*.yaml` + `app/techniques/` | schema + planner/runner + lab fixture |
| route | `app/web.py` | AccessGuard + scope/CSRF + Cache-Control |
| migration | `app/db.py` | old DB + new DB + backfill + rollback |
| report/export | `app/report.py` / `target_export.py` | redaction + caps + stable shape |

`app/checks.py` و`app/web.py` و`app/scan.py` و`app/db.py` ملفات كبيرة. لا تعمل
“big-bang split” بلا اختبارات. استخرج دالة صغيرة مستقلة أولًا، أضف لها اختبارًا،
ثم استخدمها من الملف الكبير. هذا هو التقسيم الآمن.

## 3. قواعد الكود

- استخدم `scope.check_or_raise` قبل أي طلب نشط؛ الـredirects أيضًا.
- استخدم `mutation.permit` لأي non-safe method؛ لا `requests`/`urllib` خارج
  البوابات.
- استخدم `app/collectors/_shell.py` للأدوات الخارجية؛ لا `shell=True`.
- لا تكتب cookie/token/header value في logs أو findings أو docs.
- أي نتيجة يجب أن تحمل سببًا: `confirmed` / `not_found` / `inconclusive` /
  `error`، ولا تحوّل `inconclusive` إلى `confirmed` في التقرير.
- لا تضف `auto_try: true` أو تنفيذًا تلقائيًا لـcritical check.
- حافظ على توافق المشاريع القديمة: `CREATE IF NOT EXISTS` + backfill + test.

## 4. الاختبار

من الـshared folder على Kali:

```bash
cd /mnt/hgfs/Udjat
PYTHONPATH="$PWD:$PWD/tests" python -m unittest tests.test_xxx -v
```

قبل الـcommit:

```bash
python3 -m compileall -q app scripts tests
python scripts/update_docs.py
python scripts/update_docs.py --check
PYTHONPATH="$PWD:$PWD/tests" python -m unittest discover -s tests -p 'test_*.py'
```

اختبارات الـfixtures يجب ألا تعتمد على target خارجي أو على وجود أداة غير مثبتة.
إذا كان الاختبار يحتاج ffuf/playwright، ثبّت المحرك صراحةً داخل الاختبار.

## 5. الوثائق

- `docs/CODE_MAP.md` و`docs/FUNCTION_INDEX.md` **مولّدان**؛ لا تعدّلهما يدويًا.
- بعد تغيير معماري: حدّث `docs/PROGRAM_MAP.md`.
- بعد تغيير السلوك: حدّث `PROGRESS.md` بالمنجز/الاختبار/القيود.
- الملفات المؤرخة (`FIX-REPORT-*`, `SOURCES-*`) أرشيف، وليست الحقيقة الحالية.
- `docs/README.md` هو فهرس الدخول.

## 6. Commit وpush

- لا تعمل commit لملفات `projects/` أو `sessions.json` أو `logs/` أو
  `Deep Training/` أو `.bench/` أو `.lab-runtime/`.
- لا تضع تقارير engagement أو zip أو أسماء أهداف حقيقية في commit.
- افحص `git diff --cached --check` و`git status` قبل الـcommit.
- `push` و`git filter-repo` وforce-push قرارات منفصلة تحتاج طلبًا صريحًا.
- إذا كان الهدف إخفاء أسماء من history، تذكّر أن commit جديد لا يمحو القديم.

## 7. قائمة مراجعة سريعة

- [ ] scope قبل الشبكة، وmutation gate للـPOST.
- [ ] `inconclusive`/`partial` لا تُعرض كنجاح.
- [ ] لا أسرار في الكود/الاختبار/الـlogs.
- [ ] اختبار مركّز جديد يثبت السلوك.
- [ ] docs/update_docs current.
- [ ] `git diff --check` نظيف.
- [ ] لا commit/push لملفات محلية أو تاريخية.
