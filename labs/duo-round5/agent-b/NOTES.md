# Agent B — دفتر الشغل

**الـlevels:** `medium` + `high` · **الـtag:** `dvwa14`
**الملفات:** `app/playbook_engine.py`, `app/collectors/crawler.py`, `app/signals.py`, `playbooks/*.yaml`, `playbooks_drafts/*.yaml`, `tests/**`

## Phase 0 — تجميد الأساس

**الرقم: `20/32`** · **مطابق للأساس (`40/64`)؟ نعم، لنصيبي.**

| level | OK | الإجمالي | مصدر القياس | مدة السكان |
|---|---|---|---|---|
| medium | **10** | /16 | `dvwa14-medium` scan 1 | 572s |
| high | **10** | /16 | `dvwa14-high` scan 1 | 588s |

الرقم الكلي `40/64` لا يُغلق من عندي: نصيبي `20/32`، ونصف Agent A (`low` + `impossible`) هو الباقي. مفيش تناقض مع `dvwa13` — كل صف اتطابق.

### المصفوفة التفصيلية (مقاسة اليوم، `dvwa14`)

| module | medium | high | الأساس `dvwa13` | ملاحظة |
|---|---|---|---|---|
| brute | OK rank1 `login-throttle-probe` | OK rank1 | مطابق | |
| exec | OK rank1 `command-injection-probe` | OK rank1 | مطابق | |
| **csrf** | `--` (`login-throttle-probe`) | `--` (`login-throttle-probe`) | مطابق | الاقتراح الموجود مش الـEXPECT |
| fi | OK rank1 `lfi-traversal-probe` | OK rank1 | مطابق | |
| upload | OK rank1 `file-upload-probe` | OK rank1 | مطابق | |
| captcha | n/a | n/a | مطابق | `EXPECT=[]`، خارج المقام |
| sqli | OK rank1 `sqlmap-injection-probe` | OK rank1 | مطابق | |
| sqli_blind | OK rank1 `sqlmap-injection-probe` | OK rank1 | مطابق | |
| **weak_id** | none | none | مطابق | مفيش أي suggestion |
| xss_d | OK rank1 `dalfox-xss-probe` | OK rank1 | مطابق | |
| xss_r | OK rank1 `dalfox-xss-probe` | OK rank1 | مطابق | |
| xss_s | OK rank1 `dalfox-xss-probe` | OK rank1 | مطابق | |
| **csp** | `--` (`lfi-traversal-probe`, `csp-permissive-script-policy`) | none | مطابق | الـEXPECT عايز `Report-Only` |
| **javascript** | `--` (`dalfox-xss-probe`) | `--` (`dalfox-xss-probe`) | مطابق | الـEXPECT عايز `.map` |
| **authbypass** | none | none | مطابق | بدائل الـEXPECT مش متعبّية |
| open_redirect | OK rank1 `open-redirect-probe` | OK rank1 | مطابق | |
| **cryptography** | none | none | مطابق | مجهول |

`HIT: 10/16` في الـlevelين · `HIT (all 17 modules, unscored counted as a miss): 10/17` — نفس الرقمين المطبوعين على `dvwa13`.

### الأدلة الخام (من الـDB، مش من الذاكرة)

| | medium | high | `dvwa13-medium` | `dvwa13-high` |
|---|---|---|---|---|
| captures | 61 captured / 3 error | 63 captured / 3 error | 61 / 3 | 63 / 3 |
| forms | 18 | 16 | 18 | 16 |
| params | 10 | 10 | 10 | 10 |
| `playbook_matches` | 22 | 20 | 22 | 20 |
| findings | 108 | 108 | — | — |
| endpoints | 64 | 66 | 61 | 63 |

عدد الـendpoints أعلى بـ3 في الـlevelين (64 vs 61، 66 vs 63) و**الأرقام لم تتغير** — زيادة مسارات مش مرتبطة بأي module، وده متوقع ومقبول لأن الـcrawl مش reproducible.

### إعادة إنتاج رقم الأساس من الـDBات المخزّنة (تحقق مستقل قبل السكان)

شغّلت `analyze.py` على `dvwa13-medium` و`dvwa13-high` قبل أي سكان جديد: **10/16 و10/16**، صف بصف مطابق لـ`SCORECARD.md`. يعني الحالة الحالية للكود بتنتج الأساس فعلًا، مش الرقم مأخوذ من تقرير قديم.

### الـcollectors اللي خرجت `partial` (بيئي، نفسه في الأساس)

- `subdomain_enum` / `live_hosts` / `tech_fingerprint` / `waf_detect`: `BUDGET BLOCKED … no enforceable shared per-request transport` للأدوات `subfinder`/`httpx`/`wafw00f` (مش على PATH أصلًا).
- `crawler`: `missing tool: katana`, `missing tool: hakrawler` — fallback بايثون هو اللي اشتغل.
- `js_analysis`: `katana not on PATH — js katana tier skipped`.
- `param_discovery`: `arjun` مش على PATH (5 محاولات، exit 126).

دي نفس تحذيرات `dvwa13` بالحرف، فمش فرق بيئي جديد بين القياسين. الأثر: مفيش أداة خارجية ساهمت في الرقم في أي من الجولتين، فالتباعد مقبول كأساس للمقارنة.

### حاجات **مش** متحققة في المرحلة دي (مكتوبة صريح)

- **الـsuite الكامل ما اتشغّلش.** معيار خروج Phase 0 في §6 هو تطابق الرقم + الجدول، مش الـsuite (ده بند Phase 8). مش هدّعي إنه عدّى.
- **الـcontrol على target مش DVWA ما اتعملش** لـPhase 0، لأن مفيش تغيير كود يتبرر — هي مرحلة تجميد.
- **مفيش تعديل كود في المرحلة دي.** `git status` هيفضل بنفس الملفات القديمة غير الملتزمة.

---

## المحاولات

> سجّل كل محاولة فشلت وليه. المحاولة الفاشلة الموثّقة أنفع من اللي اتنسيت.

| التاريخ | المحاولة | النتيجة | ليه فشلت |
|---|---|---|---|
| 2026-10-27 | تشغيل `run_all_levels.sh` من جوه أمر `SYNC` مع `nohup … &` | الـshell قطع بعد 60s | الأداة افتكرت الأمر هنج؛ العملية نفسها كمّلت (PID 91) والـlog اتكتب — اتعاملت معاها كـbackground حقيقي واتابعت بالـpoll بدل إعادة التشغيل |
| 2026-10-27 | `write_file` على `agent-b/NOTES.md` | رجّع `Created file successfully` | الملف ما اتغيّرش على القرص (نفس عطل أداة الكتابة اللي اتشاف قبل كده)؛ اتحوّلت لـheredoc واستُخدم `wc -l` للتحقق |

## أسئلة للـlead

1. `STATE.md` و`SCORECARD.md` ملفات مشتركة بيني وبين A — ملكهم، ومحدش فينا يكتب فيهم قبل ما A يبعت رقمه، وإلا هيحصل تصادم كتابة. أنا سجّلت رقمي في `NOTES.md` وبس. لو عايزني أكتب صف Phase 0 في `SCORECARD.md` بعد ما A يخلص، قول.
2. الـ`TAG` في `run_all_levels.sh` مشترك: تشغيل A وB في نفس اللحظة بـ`TAG=dvwa14` على levels مختلفة آمن (كل level له project وbudget DB لوحده)، لكن لو حد شغّل نفس الـlevel مرتين بالتوازي هيحصل تصادم على `projects/dvwa14-<level>`. محتاج تأكيد إن مفيش تشغيل متوازي لنفس الـlevel.

## ملاحظات

- `projects/dvwa14-p0-low` كان موجود على القرص قبل ما أبدأ — يعني A بدأ نصيبه فعلًا. الـlevelين بتوعي (`dvwa14-medium`, `dvwa14-high`) ما كانوش موجودين.
- كل الأرقام فوق من `projects/dvwa14-medium/project.db` و`projects/dvwa14-high/project.db`، ومعاها `phase0-medium.json` و`phase0-high.json` في نفس المجلد.
- الـlog الكامل: `phase0-run.log`.

---

# الجولات 1 / 2 / 5 / 6 — 2026-10-27 (بعد حل نقطتي التوقف)

## Phase 1 — الـ5 ملفات CORS

`311 -> 316` ملف بيتحمّل، `0` مرفوض. الفئة `CONFIG` (نفس `opencode3-cors-credentials`)،
والبديل `CLIENT` (WSTG-CLNT-11) اتفحص واترفض بسبب: الاتساق مع الملف الشقيق،
والـcategory مش مدخل في الـmatcher (مُبرهن باختبار)، و`CONFIG` مش في
`SECOND_CONFIRM_CATEGORIES`.

**مهم:** التوقع "صفر تغيير في الأرقام" صح على مستوى الـmaterial بس، مش على مستوى
الـscore. `N` بيتحرك 311→316 و`_specificity` كوربوس-نسبي، فالدرجات بتتحرك:
4 أزواج، أقصى انزياح `0.0064`، صفر عبور للعتبة، وأصغر هامش `0.2219` (35× الانزياح).
القياس على findings مجمّدة عبر `measure_corpus_add.py`.

## Phase 2 — الكوكيز → csrf

**الرقم اللي في REQUEST-002 كان مقاس بميكانيزم ممنوع.** `measure_cookie_projection.py`
بيحقن `hdr:set-cookie`، وده (أ) التوكن اللي الـlead رفضه، (ب) مستحيل ييجي من بيانات
حقيقية لأن الكابتشر بيعمل redact للهيدر. فمش استخدمت الرقم ده كدليل.

اللي اتعمل: namespace جديد `cookie:<attr>` (4 قيم مقفولة)، `_cookie_attribute_tokens`
من `entry["cookies"]`، و`set-cookie` **بيتخطّى صريح** في لوب الهيدرز (اختبار فشل أول
مرة وفرض التخطي — قبل كده كان الاعتماد على redaction بالصدفة).

**قرار انحراف:** `cookie:no-secure` بيطلع بس على `https` (وعلى scheme مجهول يفشل
مقفول). على http غياب Secure صح مش غلط.

**قياس:** dvwa13 الأربع levels: `5 -> 7` suggestions، `+2` على `/vulnerabilities/csrf/`
و`/vulnerabilities/csrf/test_credentials.php`، درجات `0.3748-0.3769`، **صفر** تغيير
بره الـmodule. الهامش `+0.0248..+0.0269` → **هشّ حسب القاعدة** (تحت 0.05).
الـp2 الحي: medium وhigh `11/16` و`csrf OK rank1`، صفر regression، والدليل من
`playbook_matches.result`: `no-samesite (cookie) [Tier B]` — يعني من الـmatcher مش
من bridge بتاع A.

**الـcontrol لقى FP حقيقي:** PilotLab، `csrf` على `/login/` بتوكن الكوكي لوحده
(`score 0.55`) — لأن `_tier_gate` بيقبل Tier-B واحد. اتعالج بـ`exclude: [/login]`
(اللي النص نفسه بيقوله)، وبعد الإصلاح: `0` من 33 suggestion. المخاطرة الباقية
موثّقة: التوكن لسه single-anchor admission على أي endpoint بيحط كوكي بدون SameSite.

**تصحيح إسناد:** `weak-session-id-probe` اختفى من p2 — ده شغل A في Phase 3
(`_bridge_session_and_csrf` في `app/scan.py`)، مش نتيجتي ومش regression مني.

## Phase 5 — javascript

`.map` مش موجود ومش معلَن: `medium.js` (258B) و`high.js` (10,418B) بدون
`sourceMappingURL`، و`*.js.map` → 404 بجلسة مسجّلة، و`/source/` → 404 (مفيش listing).
**فخ:** `/sourcemaps/` بيرجع 200 لكنه نفس صفحة الـmodule (4,396B) — fallback الراوتر
مش directory listing. الحكم: **مستحيل على الهدف** بدليل مسجّل، عيب benchmark.

## Phase 6 — cryptography

موديول الـcryptography هو تمرين ECB tokens: فورم واحد (`ecb`) بمدخل واحد `token`،
وPOST بـtoken غير صالح → "Decryption failed". مفيش plaintext→Base64 oracle.
**مستحيل على الهدف** — وكمان الـplaybook نفسه **صفر Tier-B tokens** (7 كلمات prose)،
فمستحيل يتقترح على أي هدف. عيب مكتبة منفصل عن عيب الـbenchmark.

## المحاولات الجديدة

| التاريخ | المحاولة | النتيجة | ليه فشلت |
|---|---|---|---|
| 2026-10-27 | control scan على PilotLab بscope = `127.0.0.1` | 0 endpoints | الـseed بيمشي على :80؛ الـport لازم يبقى في سطر scope |
| 2026-10-27 | scope = `http://127.0.0.1:8081` بس | 0 endpoints | الـcollectors بيستخدموا `check_or_raise` بالـhost المجرّد، فالrule بالport مش بيطابقه |
| 2026-10-27 | scope = السطرين مع بعض + `scope_lines=` في `run_scan` | 0 endpoints | `scope_lines` بيستبدل ملف الـscope، فالسطر المجرّد اتحذف |
| 2026-10-27 | scope = السطرين من الملف بس (بدون `scope_lines`) | 41 capture، 34 suggestion | نجحت — الشكل الصح لهدف على بورت غير افتراضي |

## ملاحظة أداة

`run_terminal_command` بيرفض الأوامر الطويلة (heredoc أكبر من ~150 سطر) — بيقطع
المحتوى عند حد معيّن من غير خطأ واضح. الحل: الكتابة على أجزاء + `wc -l` بعد كل جزء.

## الـsuite (مش الكامل — ده Phase 8)

`206` اختبار على الملفات المتأثرة (cookie/category/matcher/doc-guard/phase16/
cache-poisoning/lfi/a21/a20/a22/curriculum): `205` عدّى و`1` فشل — وهو
`test_index_is_current` المعروف مسبقًا (PEP 701 في f-string على Python 3.11.9)،
مش من شغلي ومش اتلمس. باقي الـ1653 لسه Phase 8.
