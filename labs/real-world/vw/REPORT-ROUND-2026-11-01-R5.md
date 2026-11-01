# جولة 5 — 2026-11-01

## نتايج السكان
- سكان حيّ جديد `tf-r6#1` على نفس الهدف. وصل 43 endpoint في ~30 ثانية،
  وبعدها خليت `projects/tf-r6/project.db` `-r--r--r--` وسط السكان.

## الإثبات الحيّ اللي كان ناقص في الجولة 3
قبل الإصلاح (سكان 1 و2 على Kali): 248/95 سطر `attempt to write a readonly database`
وكل مرة WARNING، والسكان بيكمل `running` للأبد على أدلة فاضية.

بعد الإصلاح (`0b9b7c5`) — نفس التجربة، دليل من `run.log`:
```
15:08:55 WARNING capture failed for endpoint 5: attempt to write a readonly database
15:08:55 ERROR   capture worker stopped: project DB writes are failing
                (attempt to write a readonly database); 41 queued endpoint(s) have no evidence
15:09:10 ERROR   scan crashed: attempt to write a readonly database
```
يعني: أول فشل مسجل، توقّف العامل بعد 3 إخفاقات، وذكر صريح إن 41 endpoint
اتسحبوا من غير دليل — بدل ما يتقيّموا كأنهم نضاف. ده الفرق اللي الجولة 3 كان
مطلوب تثبته.

## العيب الجديد اللي الدورة دي كشفته
السطر اللي بعده:
```
15:09:10 ERROR app.scan: could not mark scan failed: attempt to write a readonly database
```
الفشل نفسه مش قادر يتكتب في نفس الـDB المقفولة، فالصف فضل `running` رغم إن السكان
مات (`scan crashed`) — المشغّل بيشوف `running` + نص خطأ، وده نفس لبس الجولة 2
بس في الحالة الأقسى.

## القياس
- الصف فضل `running` وقت الـDB مقفولة (متوقع: مفيش مكان يكتب فيه).
- بعد `chmod 644` على الـDB: اتقفل تلقائيًا في **80 ثانية** بحالة `running`
  (شغّل الـreconcile loop من الجولة 4 — ده أول إثبات إن الإصلاحين بيشتغلوا مع بعض
  على فشل حقيقي مش صف محقون).

## الحل المقترح (مؤجل — محتاج دورة)
لما `finish_scan` يفشل، اكتب ماركر خارج الـDB (`<project>/scan-<id>.failed.json`)
والـstatus API يقرأه ويورّي `failed` فورًا بدل `running`. الماركر مالوش علاقة
بـWAL فبينجح حتى لو الـDB مقفولة.

## مفتوح/مؤجل
- الماركر نفسه (أعلاه).
- السبب الجذري لتحوّل الملفات لـreadonly على مشاركة hgfs.
