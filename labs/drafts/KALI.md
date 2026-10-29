# تشغيل لابات الـ drafts على كالي (الجهاز اللي فيه الأدوات)

الداشبورد شغال على `http://192.168.1.5:8000` وكالي هو اللي عنده nuclei/sqlmap/ffuf… لكن **الـ 3 drafts في هذا التقرير لا تحتاج أي أداة خارجية** — لا تنفيذ آلي لها في `CHECK_FUNCS` أصلًا. تشغيلها على كالي يفيد في شيء واحد: إثبات أن الملفات المعدّلة والـ approve flow بيشتغلوا في النشر الحقيقي بتاعك (مش نسخة ويندوز محلية).

**تم هذا بالفعل** (انظر §8 في `REPORT.md`): الشير = `D:/Udjat` كامل، والنسختان تقرآن نفس الملفات والمشاريع. الباقي هنا لمن يريد إعادة القياس على كالي بنفسه.

## الشرط الأساسي: الشير لازم يكون نفس الشيك أوت

لازم المسار على كالي يكون **نفس** الشيك أوت اللي الداشبورد بيقرأ منه `playbooks/` و`playbooks_drafts/` و`projects/`. لو الشير نسخة منفصلة، الداشبورد مش هيشوف الـ 3 drafts المعدّلة ولا المشروع اللي هنقيس عليه.

تحقق على كالي:

```bash
ls -l /mnt/hgfs/*/playbooks_drafts/ 2>/dev/null
python3 -c "from app import config; print(config.PLAYBOOKS_DRAFTS_DIR)"
```

لو المسارين مختلفين، انسخ الثلاثة ملفات من الشير إلى `$PLAYBOOKS_DRAFTS_DIR` ثم أعد تشغيل الداشبورد (System → restart) — الـ loader hot-reload لكن صفحة الـ library تُقرأ عند الطلب.

## 1) قياس المصفوفة كاملة (بدون داشبورد)

```bash
cd <الشيك-أوت-على-كالي>
python3 labs/drafts/run_matrix.py
```

المتوقع (نفس نتيجة ويندوز):

```
canary hits (must be 0): 0
engine summary : {'TP': 0, 'TN': 0, 'FP': 0, 'FN': 3, 'UNTESTED': 3}
oracle summary : {'matches_expected': 6, 'total': 6}
leaked suggestions: 2
```

لو ظهر اختلاف، ابعته كما هو — الفرق نفسه هو المعلومة.

## 2) فحص الـ UI الحقيقي

```bash
python3 labs/drafts/seed_ui_project.py
```

بعدها افتح (بعد تسجيل الدخول بـ Basic: المستخدم `operator` وكلمة السر هي `UDJAT_ACCESS_TOKEN`):

- `http://192.168.1.5:8000/projects/drafts-lab-ui/suggestions`
- `http://192.168.1.5:8000/projects/drafts-lab-ui/suggestions/1/approve` (الـ cache draft)
- `http://192.168.1.5:8000/projects/drafts-lab-ui/suggestions/6/approve` (الـ CSRF draft)

المهم في صفحة الـ CSRF: مفيش checkbox، لكن الصفحة بتقول "the checkbox above is a separate, explicit confirmation". دي فجوة F2 في التقرير، وهي الفخ اللي بيقع فيه أي حد يضيف تنفيذ check بدون حقل `confirm` في `INPUT_SPECS`.

## 3) لو عايز الـ check يشتغل فعلًا على كالي

لازم `check-cache-poisoning` (أو الثلاثة) يتكتبوا في `app/checks.py` + `INPUT_SPECS` + fixture في ground truth. بعد كده الداشبورد على كالي هيقدر ينفّذهم ضد لابات بتشتغل على كالي نفسه (`127.0.0.1:5301…`). اللابات على ويندوز **لا تُرى** من كالي لأنها مربوطة على `127.0.0.1` — لو عايز تخليها مشتركة، شغّلها على كالي بمشروع scope فيه `127.0.0.1`.
