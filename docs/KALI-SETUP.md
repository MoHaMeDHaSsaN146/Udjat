# Kali setup + gates — طبقة المتصفح (Playwright)

> اقرأ ده بالترتيب. كل أمر مكتوب من **جذر الريبو** (`cd /path/to/Udjat`).
> مفيش أمر هنا بيفترض إنك root، ومفيش مسار Windows مكتوب في الكود أو في الأوامر.
> التجربة الحيّة (PracticeA / PracticeC) **ما اتنفّذتش** من جهة التأليف — الأوامر
> تحت هي اللي تشغّلها إنت على Kali.

---

## 0. قبل أي حاجة

```bash
cd /path/to/Udjat
python3 --version          # 3.11+ (الكود شغال على 3.14 كذلك)
export REPO="$PWD"
```

الملفات اللي اتضافت:

```
app/browser/                    # الطبقة نفسها
config/browser-verify.yaml      # كل السلوك من هنا (allowlist فاضي افتراضيًا)
app/browser/cve-db.yaml         # قاعدة CVE محلية (تتعدل بإيدك)
labs/browser-lab/server.py      # صفحات sink محلية للاختبار فقط
labs/browser-lab/               # مفيش اتصال بأي هدف حقيقي
tests/test_browser_layer.py     # 26 اختبار بدون متصفح
tests/test_browser_live.py      # 11 اختبار على الصفحات المحلية
docs/BROWSER-VERIFIER.md        # شرح المعمارية وإضافة detector
```

---

## 1. التثبيت

```bash
python3 -m venv .venv
. .venv/bin/activate
export PY="$REPO/.venv/bin/python"

$PY -m pip install --upgrade pip
$PY -m pip install -r requirements.txt
$PY -m pip install "playwright>=1.48"

$PY -m playwright install chromium
```

### dependencies النظام (خطوة الـroot الوحيدة)

لو Chromium مش بيقوم:

```bash
sudo "$REPO/.venv/bin/playwright" install-deps chromium
```

**ممنوع تشغيل الأداة نفسها بـ root.** لو مفيش sudo/root متاح، ثبّت
الحزم المكافئة من distro (عادةً: `libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0
libcups2 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2
libgbm1 libasound2`) أو اطلب من مسؤول الجهاز. سجّل الطريقة اللي استخدمتها في
تقرير التشغيل.

### تحقق من المتصفح

```bash
$PY - <<'PY'
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    print("chromium ok", b.version)
    b.close()
PY
```

**النجاح:** سطر `chromium ok ...` و exit 0.
**الفشل المتوقع لو الـdeps ناقصة:** رسالة `Host system is missing dependencies`
— ارجع لخطوة `install-deps`.

---

## 2. اختبارات الوحدة (بدون أي هدف)

```bash
# بدون تشغيل متصفح — 26 اختبار
UDJAT_NO_BROWSER=1 $PY -m unittest tests.test_browser_layer -v

# على صفحات محلية فقط (127.0.0.1) — 11 اختبار
$PY -m unittest tests.test_browser_live -v
```

**المتوقع:**

- الأولى: `Ran 26 tests ... OK`
- الثانية: `Ran 11 tests ... OK`

`tests.test_browser_live` بيشغّل Chromium محليًا، وبيفتح سيرفر على
`127.0.0.1` ببورت عشوائي. **مفيش أي request خارج الجهاز.** لو المتصفح مش
مثبت، الاختبارات دي بتتخطى (skip) مش بتفشل.

---

## 3. البوابات بالترتيب

### م0 — البنية والأمان

**م0/أ — allowlist إلزامي (قبل تشغيل Chromium):**

```bash
$PY -m app.browser --url http://127.0.0.1:8765/clean
echo "exit=$?"
```

**المتوقع:** `config error: allowlist is empty...` و `exit=2`. مفيش متصفح
اتشغّل. لو الـconfig عندك فيه allowlist، استخدم config فاضي مؤقتًا للاختبار ده.

**م0/ب — المتصفح بيقوم وبيسجّل صفر findings لما كل الـdetectors مقفولة:**

```bash
$PY labs/browser-lab/server.py --port 8765 &
LAB_PID=$!
sleep 1

ALL=(dom_xss csti prototype_pollution dom_redirect dom_manipulation \
     dom_data_manipulation link_manipulation js_versions)
OFF=()
for d in "${ALL[@]}"; do OFF+=(--set "detectors.$d=false"); done

$PY -m app.browser --url http://127.0.0.1:8765/clean \
  --allow-host 127.0.0.1 "${OFF[@]}" \
  --set runs.confirmations=1 --set pacing.delay_ms=0 --set pacing.max_rps=20
```

**المتوقع:** `pages=0 probes=0 findings=0 unconfirmed=0 notes=0` و exit 0.
(صفر probes لأن كل الـdetectors مقفولة؛ لكن Chromium بيقوم ويتقفل.)

**م0/ج — PracticeA control = 47/52:**

لو معاك مشاريع `t815-p0-*` (الـDBات متسجلة):

```bash
for lvl in low medium high impossible; do
  echo "== $lvl"
  $PY labs/PracticeA-levels/analyze.py --project "t815-p0-$lvl" | tail -2
done
```

**المتوقع:** `13/15`, `13/15`, `11/15`, `10/15` → المجموع **47/60 = 47/52**.

لو الـDBات مش متنقولة مع الريبو (مشاريع `projects/` مش بتتدفع في git)،
شغّل الأربع levels بالأمر ده أولًا (كل level بياخد ~10 دقائق):

```bash
COLLECTORS="live_hosts,tech_fingerprint,waf_detect,crawler,param_discovery,js_analysis,broken_links_check,crawl_modes,favicon_cms"
for lvl in low medium high impossible; do
  proj="t815-kali-$lvl"
  export UDJAT_BUDGET_DB="$PWD/projects/.budget/$proj.sqlite3"
  export UDJAT_WEAK_ID_PROBE=1
  UDJAT_DISABLE_RECONCILE=1 "$PY" labs/PracticeA-levels/run_level.py \
    --base http://192.168.1.15 --host 192.168.1.15 \
    --level "$lvl" --project "$proj" --collectors "$COLLECTORS" --fresh
done
for lvl in low medium high impossible; do
  $PY labs/PracticeA-levels/analyze.py --project "t815-kali-$lvl" | tail -2
done
```

> `run_level.py` بيعمل login POST على PracticeA الخاص بك (admin/password) عشان
> يجيب session. ده mutation مش على بيانات، لكنه POST — قرارك أنت على Kali.
> لو الـPracticeA على بورت/آيبي تاني، غيّر `--base` و `--host` بس.

**البوابة ناجحة لو:** الأربع أرقام 13/13/11/10 والمجموع 47/52، و`m0/ب`
طلع صفر findings.

---

### م1 — Instrumentation + canary

```bash
# 10 تشغيلات متتالية على نفس الـsink — لازم 10/10
$PY -m unittest \
  tests.test_browser_live.LiveSinkTests.test_ten_consecutive_runs_are_stable -v

# كل اختبارات الـsink المحلية
$PY -m unittest tests.test_browser_live -v
```

**المتوقع:** الاختبار الأول `ok` (10 hits من 10)، والثاني `Ran 11 tests ... OK`.
أي فشل هنا معناه hook أو timing — متروحش لمرحلة الـdetectors قبله.

---

### م2 — Detectors واحد واحد

سيب سيرفر الـlab شغال من م0/ب (`http://127.0.0.1:8765`). لو قفلته:

```bash
$PY labs/browser-lab/server.py --port 8765 &
LAB_PID=$!
sleep 1
```

```bash
BASE=http://127.0.0.1:8765
ALL=(dom_xss csti prototype_pollution dom_redirect dom_manipulation \
     dom_data_manipulation link_manipulation js_versions)
mkdir -p data/browser-gates

run_detector () {
  local name="$1" path="$2" expected="$3"
  local sets=()
  for d in "${ALL[@]}"; do
    if [ "$d" = "$name" ]; then sets+=(--set "detectors.$d=true")
    else sets+=(--set "detectors.$d=false"); fi
  done
  $PY -m app.browser --url "$BASE$path" --param q --allow-host 127.0.0.1 \
    "${sets[@]}" --set runs.confirmations=3 --set pacing.delay_ms=0 \
    --set pacing.max_rps=20 --set report.dir=data/browser-gates \
    --json "data/browser-gates/$name.json" --md "data/browser-gates/$name.md"
  $PY - "$name" "$expected" <<'PY'
import json, sys
name, expected = sys.argv[1], int(sys.argv[2])
r = json.load(open(f"data/browser-gates/{name}.json", encoding="utf-8"))
n = r["stats"]["findings"]
print(f"{name}: findings={n} expected={expected}", "PASS" if n == expected else "FAIL")
raise SystemExit(0 if n == expected else 1)
PY
}

run_detector dom_xss                 /dom_xss     1
run_detector csti                    /csti        1
run_detector prototype_pollution     /proto       1
run_detector dom_redirect            /redirect    1
run_detector dom_manipulation        /links       1
run_detector dom_data_manipulation   /data_manip  1
run_detector link_manipulation       /link_manip  1
```

**المتوقع لكل سطر:** `findings=1 expected=1 PASS`.
كل finding في الـJSON لازم يحمل evidence فيه الـcanary وsink، و`runs_ok=3`.

**اختبار الصمت (false-positive control):**

```bash
$PY -m app.browser --url "$BASE/clean" --param q --allow-host 127.0.0.1 \
  --set detectors.csti=false --set detectors.prototype_pollution=false \
  --set detectors.dom_redirect=false --set detectors.dom_manipulation=false \
  --set detectors.dom_data_manipulation=false --set detectors.link_manipulation=false \
  --set detectors.js_versions=false --set runs.confirmations=1 \
  --set pacing.delay_ms=0 --set pacing.max_rps=20
```

**المتوقع:** `findings=0` — الصفحة بتعمل `textContent` فقط، فالـDOM XSS
لازم يسكت.

---

### م3 — FX3 (جرد إصدارات JS + CVE)

```bash
run_detector js_versions /libs 1
```

**المتوقع:** `js_versions: findings=1 expected=1 PASS`، والـevidence فيه:

- `jQuery 1.12.4 detected from runtime (version object exposed on window)`
- `CVE-2019-11358` (وأيضًا `CVE-2020-11022` / `CVE-2020-11023`)
- `confirmed: 3/3`

**Control سلبي:**

```bash
$PY -m app.browser --url "$BASE/clean" --allow-host 127.0.0.1 \
  --set detectors.dom_xss=false --set detectors.csti=false \
  --set detectors.prototype_pollution=false --set detectors.dom_redirect=false \
  --set detectors.dom_manipulation=false --set detectors.dom_data_manipulation=false \
  --set detectors.link_manipulation=false --set detectors.js_versions=true \
  --set runs.confirmations=1 --set pacing.delay_ms=0 --set pacing.max_rps=20
```

**المتوقع:** `findings=0 notes=1` — note بتقول مفيش runtime version ولا
script versioned. لو طلع finding هنا، الـCVE range غلط.

---

## 4. التجربة (إنت اللي بتشغّلها)

### 4.1 PracticeA control الأول (إلزامي قبل PracticeC)

اتأكد إن البوابة م0/ج لسه 47/52 على نفس الـDBات. لو شغّلت المسح الحي في
م0/ج، مفيش حاجة إضافية. **أي regression = رفض كامل**، وارجعلي بالفرق
(`analyze.py` بيطبع الخلية والـplaybook).

### 4.2 PracticeA DOM XSS module (تحسن حقيقي + FP control)

```bash
# session جديد (login POST — قرارك)
$PY labs/PracticeA-levels/run_level.py \
  --base http://192.168.1.15 --host 192.168.1.15 \
  --level low --project t815-kali-low --no-scan

# DOM XSS فقط على low
$PY -m app.browser \
  --url http://192.168.1.15/vulnerabilities/xss_d/ --param default \
  --allow-host 192.168.1.15 --session PracticeA --session-project t815-kali-low \
  --set detectors.csti=false --set detectors.prototype_pollution=false \
  --set detectors.dom_redirect=false --set detectors.dom_manipulation=false \
  --set detectors.dom_data_manipulation=false --set detectors.link_manipulation=false \
  --set detectors.js_versions=false \
  --set runs.confirmations=3 --set pacing.delay_ms=750 --set pacing.max_rps=1 \
  --set pacing.max_pages=8 --set timeouts.settle_ms=1500 \
  --log-level DEBUG \
  --json labs/real-world/browser/kali-PracticeA-xssd-low.json \
  --md labs/real-world/browser/kali-PracticeA-xssd-low.md
```

**المتوقع على low:** `findings=1`، evidence "canary executed" و`3/3`.

**FP control:** كرّر نفس الأمر على `--level impossible` (بعد
`run_level.py --level impossible --no-scan`). المتوقع `findings=0` — لو ظهر
finding على impossible، ده **FP** والمرحلة مرفوضة.

**لو النتيجة صفر findings وzero notes:** اقرأ `--log-level DEBUG`؛ لو
`final=https://.../login.php` فالـsession منتهي — جدده بالأمر الأول. لو
الـsession شغال والـsink ساكت، سجّلها كـ"غير مؤكدة" مش كنجاح.

### 4.3 PracticeC.shop — read-only فقط

**قبل أي أمر:** ضيف الـhost للـallowlist (أو استخدم `--allow-host`)،
والتزم بـ`pacing.delay_ms >= 900` و`max_rps=1`. أي 429/403 = توقف فوري
(الـCLI بيرجع 3 ويكتب `stopped` في التقرير) — ابعتلي التقرير وما تعيدش.

**أ) prototype pollution على `/blog/` (متوقع finding واحد):**

```bash
$PY -m app.browser --url https://PracticeC.shop/blog/ --param search \
  --allow-host PracticeC.shop \
  --set detectors.dom_xss=false --set detectors.csti=false \
  --set detectors.prototype_pollution=true --set detectors.dom_redirect=false \
  --set detectors.dom_manipulation=false --set detectors.dom_data_manipulation=false \
  --set detectors.link_manipulation=false --set detectors.js_versions=false \
  --set runs.confirmations=3 --set pacing.delay_ms=1000 --set pacing.max_rps=1 \
  --set pacing.max_pages=8 --set timeouts.settle_ms=2500 \
  --json labs/real-world/browser/kali-gj-blog-proto.json \
  --md labs/real-world/browser/kali-gj-blog-proto.md
```

**المتوقع:** `findings=1`، evidence: "fresh object read back property
udjat_pp_... = udjat_polluted_..." و`3/3`.

**ب) DOM data + link manipulation على `/catalog` (متوقع findingين):**

```bash
$PY -m app.browser --url https://PracticeC.shop/catalog --param searchTerm \
  --allow-host PracticeC.shop \
  --set detectors.dom_xss=false --set detectors.csti=false \
  --set detectors.prototype_pollution=false --set detectors.dom_redirect=false \
  --set detectors.dom_manipulation=false --set detectors.dom_data_manipulation=true \
  --set detectors.link_manipulation=true --set detectors.js_versions=false \
  --set runs.confirmations=3 --set pacing.delay_ms=1000 --set pacing.max_rps=1 \
  --set pacing.max_pages=8 --set timeouts.settle_ms=2500 \
  --json labs/real-world/browser/kali-gj-catalog-dom.json \
  --md labs/real-world/browser/kali-gj-catalog-dom.md
```

**المتوقع:** `findings=2`:
`dom_data_manipulation` (sink `input.value`) و`link_manipulation`
(sink `setAttribute[href]`)، والاتنين `3/3`.

**ج) FX3 على AngularJS (متوقع finding واحد):**

```bash
$PY -m app.browser --url https://PracticeC.shop/catalog \
  --allow-host PracticeC.shop \
  --set detectors.dom_xss=false --set detectors.csti=false \
  --set detectors.prototype_pollution=false --set detectors.dom_redirect=false \
  --set detectors.dom_manipulation=false --set detectors.dom_data_manipulation=false \
  --set detectors.link_manipulation=false --set detectors.js_versions=true \
  --set runs.confirmations=3 --set pacing.delay_ms=1000 --set pacing.max_rps=1 \
  --set pacing.max_pages=4 --set timeouts.settle_ms=2500 \
  --json labs/real-world/browser/kali-gj-fx3.json \
  --md labs/real-world/browser/kali-gj-fx3.md
```

**المتوقع:** `findings=1` — الـAngularJS 1.7.7 من الـruntime، والـCVE DB
فيها entry واحد ليه (`CVE-2020-7676`, affects `<1.8.0`). لو ظهر finding
للـReact 18.2.0، يبقى الـCVE DB اتعدلت بالغلط أو الـrange غلط.

> **حدود التغطية:** الـ8 خلايا DOM في جدول الموقع الرسمي هي: prototype
> pollution، CSTI ×2، DOM XSS، DOM redirect، DOM data manipulation ×2،
> link manipulation. الطبقة دي بتغطي بدليل فعلي: prototype pollution،
> data manipulation، link manipulation (وFX3). CSTI/DOM XSS/DOM redirect
> لسه محتاجين مدخلات/سلاسل محددة — سجّلهم كـ"غير مغطاة" مش كـ"نجحت".

---

## 5. قرارات محتاجة Kali (مش هفترضها)

1. **system deps:** هل `playwright install-deps` متاح بـroot؟ لو لأ،
   الحزم البديلة إيه على distro عندك؟
2. **PracticeA:** الـhost/port (`192.168.1.15:80`؟)، وهل الـlogin POST مسموح
   لتجديد الـsession؟
3. **47/52:** هتستخدم DBات `t815-p0-*` المتنقولة، ولا تعيد المسح الحي؟
   (المسح الحي أصدق لكنه ~40 دقيقة.)
4. **PracticeC:** تأكيد إن النطاق مسموح، والـpacing النهائي (المقترح
   1000ms / 1 rps).
5. **CVE DB:** هل نضيف إدخالات إضافية (React dev build / EOL)؟ أي إدخال
   جديد لازم reference في `app/browser/cve-db.yaml`، وممنوع تخمين range.
6. **commit التقارير:** تقارير `labs/real-world/browser/*.json|md` هتتضاف
   للريبو ولا تفضل untracked؟

---

## 6. إزاي أعرف إن كل حاجة نجحت — ملخص

| المرحلة | الأمر | علامة النجاح |
|---|---|---|
| تثبيت | `playwright install chromium` + smoke test | `chromium ok` |
| وحدة | `UDJAT_NO_BROWSER=1 ... test_browser_layer` | `Ran 26 tests ... OK` |
| م0 | config بدون allowlist | exit 2 + `allowlist is empty` |
| م0 | detectors مقفولة على `/clean` | `findings=0` و`pages=0` |
| م0 | `analyze.py` × 4 | 13/13/11/10 = 47/52 |
| م1 | 10-run test | `ok` (10/10) |
| م1 | `test_browser_live` | `Ran 11 tests ... OK` |
| م2 | 7 × `run_detector` | كلهم `PASS` بـ`findings=1` |
| م2 | `/clean` control | `findings=0` |
| م3 | `run_detector js_versions /libs` | `findings=1` + CVE-2019-11358 |
| م3 | `/clean` FX3 control | `findings=0 notes=1` |
| تجربة | PracticeA low DOM XSS | `findings=1` (`3/3`) |
| تجربة | PracticeA impossible | `findings=0` |
| تجربة | gj `/blog` proto | `findings=1` |
| تجربة | gj `/catalog` data+link | `findings=2` |
| تجربة | gj FX3 | `findings=1` (AngularJS CVE-2020-7676) |

أي سطر `FAIL` أو `findings` مختلف: ابعتلي الـJSON + `data/browser-verify/guard-*.jsonl`
قبل أي تعديل كود.

---

## 7. أدوات جولات 13–14 (read-only، مفيش متصفح مطلوب)

### 7.1 خريطة بارامترات لأي endpoint

```bash
python -m app.param_map https://target.example/catalog \
    --scope target.example --base64 --json out/params.json
```

- GET فقط، و`--scope` إجباري (مفيش default مفتوح).
- `--pause` افتراضي 0.6 ثانية؛ `--max-names` يحد عدد الأسماء.
- علامة النجاح: جدول فيه عمود `read` وقائمة `read: ...` في الآخر، ومفيش أي
  طلب خارج الـscope.

### 7.2 اختبارات الجولتين

```bash
PYTHONPATH="$PWD" python tests/test_param_map.py     # 14 اختبار
PYTHONPATH="$PWD" python tests/test_xxe_file_read.py # 12 اختبار
```

علامة النجاح: `Ran 14 tests ... OK` و`Ran 12 tests ... OK` (مفيش شبكة خارجية؛
اختبار `param_map` فيه سيرفر loopback واحد).

### 7.3 check الـXXE الجديد (pilot، غير موصول بالـpipeline)

`opencode3-xxe-file-read` بيطلب مسار موجود ومسار مستحيل ويقارن، ومش بيثبت
finding غير لو كل ذراع ثابت والذراعين مختلفين. محتاج:

- `xml_template` فيه `{entity}` (اللي بيحدده الـcapture، مش تخمين)،
- `path`، و`url`،
- تفعيل mutation صريح: `UDJAT_MUTATION_POLICY=allow` + `UDJAT_MUTATION_SCOPE=<host>`.

من غير الـtemplate بيرجع `inconclusive` — وده السلوك الصح مش خطأ.
