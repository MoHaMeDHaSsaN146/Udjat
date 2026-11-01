# WAL على hgfs: تحليل تشخيص الكالي (2026-11-01)

## اللي اتقاس على الكالي
- الـmount: `vmhgfs-fuse` بـ`user_id=0,group_id=0,allow_other`؛ العملية `kali` uid=1000.
- `project.db`: `mode=777 owner=kali:root` — صلاحيات مفتوحة، مش restrictive.
- `project.db-wal` و`project.db-shm`: غير موجودين.
- `PRAGMA journal_mode=WAL` رجّع `('wal',)`، وبعدها `stat` على `-wal` → `FileNotFoundError`.
- `lsattr` غير مدعوم على FUSE، والـACL نظيف.

## تصحيح الاستنتاج الأولي
غياب `-wal` **بعد إغلاق الاتصال** سلوك طبيعي في SQLite (checkpoint ثم حذف الملف)،
فمش دليل على إن hgfs مش بيعمل الملف. قياس ضابط على NTFS محلي، نفس السكربت:

```
A. أول اتصال مفتوح:      t.db, t.db-shm, t.db-wal
B. اتصال تاني كتب وقفل:  t.db, t.db-shm, t.db-wal   (لسه موجودين)
C. آخر اتصال اتقفل:      t.db                        (-wal و-shm اتحذفوا)
```

يعني الاختبار اللي اتعمل على hgfs **لا يحسم** هل الملف اتعمل ولا لأ؛ لازم يتقاس
والاتصال مفتوح.

## الميكانيزم اللي بيفسّر رسالة readonly (مؤكد محليًا)
```
D. -wal موجود، mode=666
E. بعد chmod 444 على -wal ومحاولة كتابة من اتصال تاني:
   sqlite3.OperationalError: attempt to write a readonly database
```
ده بالظبط العَرَض اللي شفناه قبل كده: SQLite بتوقف الكتابة لما `-wal` (أو `-shm`)
مش قابل للكتابة، **حتى لو project.db نفسه 777**.

## هل ده يفسر ظاهرة hgfs؟
آه كتفسير محتمل قوي، **لكن مش مُثبت على hgfs**. مع `user_id=0,group_id=0` كل ملف
يتولد عبر الـmount بيظهر ملك root جوه الكالي، والـmode بييجي من ناحية الهوست/umask.
لو `-wal` اتولد `0644` ملك root، العملية uid=1000 تقراه ومش تقدر تكتب فيه → نفس الرسالة.
القياس الناقص الوحيد هو mode/owner الـ`-wal` **وهو مفتوح**.

### الأمر الناقص (على الكالي)
```bash
cd /path/to/Udjat/projects/<project>
python3 - <<'PY' &
import sqlite3, time
c = sqlite3.connect("project.db")
c.execute("PRAGMA journal_mode=WAL")
c.execute("CREATE TABLE IF NOT EXISTS _probe(x)")
c.execute("INSERT INTO _probe VALUES(1)"); c.commit()
print("holding 20s"); time.sleep(20)
PY
sleep 3
ls -l project.db*
stat -c '%n mode=%a uid=%u gid=%g' project.db-wal project.db-shm
python3 -c "import os;print('wal writable:', os.access('project.db-wal', os.W_OK))"
```
- `uid=0` + `mode=644` → السبب مؤكد: الـFUSE بيربط الملفات بـroot.
- `uid=1000` + writable → المشكلة مش صلاحيات؛ نروح لـmmap/checkpoint على FUSE.

## الحل العام المقترح
1. **الـDB الحيّة على filesystem محلي** للجهاز اللي بيشغّل الخدمة. المشاركة للتصدير
   والمزامنة بس (نسخ `project.db` أو تقرير JSON) — مش مكان تشغيل WAL.
2. لو لازم تفضل على المشاركة: mount بـ`uid=1000,gid=1000,umask=002` بدل `user_id=0`،
   أو تشغيل الخدمة بنفس الـuid اللي الـmount بيربطه.
3. **`probe_write` يتغير**: التحقق من "وجود `-wal`" فكرة ضعيفة (الملف بيغيب وهو ساكن).
   البديل: اتصال مفتوح + كتابة فعلية + `os.access(-wal, W_OK)` **والاتصال مفتوح**
   + اتصال تاني يكتب concurrently؛ ولو فشل، يطبع mode/owner ونوع الـmount ويرفض WAL
   (fallback لـDELETE أو خطأ واضح) بدل ما يكمّل ويقع في نص السكان.
