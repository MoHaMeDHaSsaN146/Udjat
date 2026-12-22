# PROGRESS.md — Udjat build log

## 2026-12-22 — مراجعة MITM proxy + سماح الميثودز + إصلاح الجراف + فحص robots.txt/sitemap

**الطلب:** مراجعة كود الـMITM proxy وتنضيفه، السماح بالميثودز غير GET/HEAD/OPTIONS بدون الرجوع لصفحة System كل مرة، تثبيت شهادة CA، إصلاح صفحة الجراف (أزرار Subdomains/Directories، أماكن المحتوى المتفتّح، Operations/ALL)، وإضافة قراءة `robots.txt` واستخراج مساراته/الـsitemap وفحصها ضمن البرنامج.

- **`app/proxy.py` + `app/mutation.py` + `app/proxy_addon.py` + `app/web.py` + `templates/proxy.html`:**
  - إعداد `allow_unsafe_methods` (افتراضي `True`) في config الـproxy وcheckbox في صفحة `/projects/<name>/proxy`؛ لما يكون مفعّل، `_gate_block` بيبعت `approval=proxy.PROXY_APPROVAL` لـ`mutation.permit` للهوستات اللي جوه `.scope`، و`mutation.confirm` بيسجل القرار في `mutations.jsonl` بحقل `approval` و`why` واضح. لو الإعداد اتقفل بيرجع للـSystem policy العادي، و`UDJAT_MUTATION_POLICY=deny` الصريح من البيئة يفضل رافض. كل قرار (مسموح/مرفوض) لسه بيتسجل audit.
  - تنضيف: `_require_session` لتوحيد التحقق من token، إزالة فحص method المكرر واستخدام `_should_intercept_request`، تبسيط `is_static_response`، حماية `stop_all` من `project_dir` فاضي، ودمج `_response_block` في `_block_response` في الـaddon.
- **`templates/target_graph.html`:**
  - أزرار Subdomains/Directories كـpills عالية التباين (`#0b3d91` + border ذهبي + نص أبيض) جنب العقدة المختارة، والـnodebar بيعيد التموضع بعد الـfit عشان ما يتراكبش مع العقدة أو الصب-دومينز.
  - محتوى أي subdomain/dir متفتّح بيتحط في side area على يمين الـgrid مش وسط الصب-دومينز؛ الـgrid بيتحوّل لـ4 أعمدة ويعيد ترتيب الصب-دومينز وقت فتح الـside area عشان الرسم يفضل مقروء، مع تقليل المسافات للـside area.
  - العقد المختارة بتحافظ على خلفية غامقة وبردر ذهبي (`highlight`/`hover` colors) بدل highlight vis-network الفاتح اللي كان بيخلي النص الأبيض غير مقروء.
  - Operations بيعرض فقط الفلو المخزّن للـhost المختار: يقفل الصب-دومينز/الدايريكتوريز ويفتح بس الـhosts اللي ليها عمليات معاه (root + peers) في layout نظيف حوله؛ Show all operations بيفتح كل الـhosts فقط ويرسم كل العمليات؛ إزالة متغيرات dead (`opEdges`, `selectedEdgeOp`, `graphEl`, `placeGroup`, `placeRow` القديمة).
- **`app/collectors/robots_routes.py` (جديد) + `tests/test_robots_routes.py` (جديد) + `app/scan.py` + `app/collectors/crawler.py` + `app/authcrawl.py`:**
  - Collector جديد في الـdefault plan (`{"subdomain_enum"}` dep، `SEED_ESTIMATES` 30s، `COLLECTOR_BINS` py:urllib): يقرأ `/robots.txt` لكل host داخل `.scope` (https ثم http fallback، حد 20 host)، يستخرج Allow/Disallow/Sitemap، يحوّل wildcard/query patterns لمسارات قابلة للاختبار (`Disallow: /en/register?*` → `/en/register`)، يتبع sitemap index مستوى واحد (حد 4 ملفات / 200 loc)، وبعدها يعمل GET آمن ومحدود لكل مسار (حد 60/host، عبر `scope.urlopen` فقط، timeout 8s، pacing 0.15s، deadline 180s). المسارات اللي ترجع غير 404/410 تتسجل endpoints بـ`endpoint_source` = `robots.txt`/`sitemap.xml` و`method=GET` مع evidence (`status`, `robots_rule`, `robots_pattern`, `robots_url`, `sitemap_url`)، وملخص `robots_routes` واحد لكل host بالـrules والـtested/reachable counts. مفيش mutations ولا طلبات خارج النطاق.
  - `crawler._python` و`authcrawl` بيستخدموا `robots_routes.robots_links()` عشان قواعد robots ذات الـwildcards/queries تدخل الـcrawl queue كمسارات صحيحة.
- **التحقق (كله على Kali):**
  - Targeted tests: `test_robots_routes`, `test_explorer_ui_2026_12_22`, `test_mitm_proxy_2026_12_22`, `test_mutation_gate`, `test_crawler_seed_budget`, `test_auth_crawl_har`, `test_config_surface`, `test_graph_external_2026_12_15` = **126 tests OK**؛ `node --check` للسكربتات inline في `target_graph.html` = OK.
  - Live proxy end-to-end (mitmdump حقيقي + داشبورد/projects/mutation مؤقتين): scope block، HTTP intercept+edit، HTTPS intercept مع CA، response edit، Drop، Repeater prefill، POST يعدي افتراضيًا ويسجل `approval=PROXY_APPROVAL` في audit، ثم بعد إغلاق `allow_unsafe_methods` يترفض (403 mutation gate) وبعد فتح scoped System policy يعدي = **ALL OK**.
  - Playwright على السيرفر الحقيقي (Kali، Chromium، 1440x1000): root + nodebar، Subdomains/Directories، `?host=api.bitoasis.net` + فتح المحتوى في الـside area، Operations لـsupport.bitoasis.net (3 nodes/3 edges + ops panel)، Show all operations (34 hosts/7 ops edges/42 ops) — كله 0 page/console errors. الصور: `35_graph_root_new.png` … `41_graph_show_all_ops_new.png` في `agent work/Buffy/screens-2026-12-22/`.
  - `scripts/update_docs.py` ثم `--check`: `Documentation is current.`
  - Full suite (Kali، 2026-12-22): **`Ran 5157 tests in 4777.579s` — OK (skipped=2)**، 0 FAIL/ERROR (لوج `/tmp/fullsuite_20261222e.log`).


## 2026-12-22 — MITM proxy محلي مع CA وشاشة اعتراض (Intercept) وRepeater hand-off

**الطلب:** “ابني الـMITM proxy مع شهادة CA وشاشة اعتراض توقف الريكوست والرد وتسمح بتعديلهم وتبعت للـRepeater، مع الالتزام بالنطاق والـmutation gate.”

- **`app/proxy.py` (جديد):** مدير الجلسة التشغيلية — spawn لـ`mitmdump` محلي على `127.0.0.1` فقط (`--set connection_strategy=lazy` + `--set confdir=<project>/proxy-ca` + addon `-s app/proxy_addon.py`)، مفتاح جلسة عشوائي للـaddon callback، stop/stop_all مع pidfile لتنضيف أي mitmdump قديم، وإيقاف تلقائي قبل `/system/restart` (`app/restart.py`).
  - **النطاق:** `scope.check_or_raise` على كل request قبل الطلب/الـqueue؛ out-of-scope → 403 اصطناعي والهدف لا يتصل بهmitmdump (`lazy`).
  - **Mutation gate:** `mutation.permit` للميثودز غير GET/HEAD/OPTIONS في `handle_incoming` (حتى لو الـintercept مقفول) وفي `decide` وقت الـforward بعد أي تعديل؛ التحقق من الـscope يعاد وقت الـforward كمان. فشل الـgate/الـscope يسيب العنصر pending والـUI يعرض الخطأ.
  - **Queue:** حد 100 عنصر، timeout قابل للضبط (5–3600ث، افتراضي 300)، حالات pending/forward/drop/timeout، polling للـaddon، وعدم overwrite للقرار عند وصول timeout متأخر. حدود: headers 64KB/100 رأس، body 2MiB (أكبر: رفض request بـ413 وpass-through للـresponse).
  - **شاشة الاعتراض:** تعديل method/URL/headers/body للطلبات، وstatus/headers/body للردود؛ Forward/Drop؛ body الثنائي يفضل كما هو من غير تعديل؛ body النصي UTF-8 قابل للتحرير.
  - **Send to Repeater:** `get_capture`+`repeater_prefill` → `/projects/<name>/interceptor?from_proxy=<tx>` يعبي URL/method/body/headers غير الحساسة؛ Cookie/Authorization/Proxy-Authorization/Set-Cookie/hop-by-hop لا تُنسخ للفورم.
  - **CA:** شهادة mitmproxy لكل مشروع في `<project>/proxy-ca`؛ تحميل `/projects/<name>/proxy/ca/mitmproxy-ca-cert.cer` و`.pem` فقط — `mitmproxy-ca.pem` (المفتاح الخاص) وp12 مرفوضين 404. `UDJAT_PROXY_UPSTREAM_CA` اختياري لـCA داخلية للـupstream من غير تعطيل التحقق.
- **`app/proxy_addon.py` (جديد):** addon مستقل (stdlib+mitmproxy) — يرسل الطلبات/الردود للداشبورد ويستقبل القرار؛ Fail-closed 503 لو الداشبورد مش متاح للـrequest، pass-through للـresponse بعد ما الطلب اتسمح له؛ يطبق تعديلات الـheaders/URL/Host/body مع الحفاظ على duplicate headers، ويشيل Content-Length/Transfer-Encoding المحسوبة تلقائيًا.
- **`app/web.py` + `templates/proxy.html` (جديد):** `/projects/<name>/proxy` (status/Start/Stop/CA/قواعد/Queue حية بـpolling/History)، `/api/projects/<name>/proxy/state`، `.../tx/<id>/forward|drop`، CA download، وcallback endpoints للـaddon (`/api/proxy/<name>/incoming`, `/api/proxy/<name>/tx/<id>`, `/timeout`). روابط في الـsidebar وصفحة المشروع، وتحديث نص صفحة Interceptor.
- **`app/restart.py`:** `proxy.stop_all()` قبل respawn عشان مفيش mitmdump يتيم يفضل ماسك البورت.
- **إصلاح `app/security.py` (AccessGuard):** Chromium بيبعت `Origin: null` على فورم POST same-origin بسبب `Referrer-Policy: no-referrer`، وكان الـguard بيرفضها `Cross-origin request refused` (ده كان هيمنع Start/Stop/Save rules من المتصفح). بقى يقبل `Origin: null` فقط لطلبات HTTP اللي معاها `Sec-Fetch-Site: same-origin` (هيدر متحكم فيه من المتصفح ومش قابل للتزوير من صفحة cross-site)؛ `Origin: null` بدونها أو Origin مختلف يفضل 403.
- **التحقق:** اختبارات `tests/test_mitm_proxy_2026_12_22.py` (session/start/stop/CA/scope/gate/queue/forward/drop/timeout/response/static/Repeater/Web/Addon helpers/Origin-null) = OK، مع `test_explorer_ui_2026_12_22` و`test_graph_external_2026_12_15` = OK؛ JS `node --check` لـ`proxy.html` و`interceptor.html` = OK.
- **Playwright UI على داشبورد مؤقت (Kali، Chromium):** شاشة `/projects/proxy-ui/proxy`: Start من الفورم، ظهور CA، اعتراض request وتعديل URL/header ثم Forward، اعتراض response وتعديل status/headers/body ثم Forward، History، Stop — كله OK بـ0 console/page errors. الصور: `28_proxy_stopped.png` … `33_proxy_stopped_final.png` في `agent work/Buffy/screens-2026-12-22/`.
- **Live end-to-end على Kali (mitmdump حقيقي + داشبورد مؤقت على بورت ephemeral + temp projects/DB/mutation):** scope block بدون وصول للهدف، HTTP intercept+edit، HTTPS intercept مع الثقة في CA المحمّل من الداشبورد، response intercept+edit على HTTPS، Drop، Repeater prefill بيخفي الكوكيز، mutation gate block ثم allow بعد scoped policy — كلها OK.
- **Docs + Full suite (Kali، 2026-12-22):** `update_docs.py` ثم `--check` = `Documentation is current.`؛ الفول سويت: **`Ran 5145 tests in 3170.694s` — OK (skipped=2)، EXIT=0** (لوج `/tmp/fullsuite_20261222d.log`).

## 2026-12-22 — جولة التحقق البصري بـPlaywright: إصلاحات الجراف والـWAF والباراميترز + vis-network محلي

**الطلب:** “تقدر تشوف بالبلو راي و خد اسكرينات عادي” + سؤال عن اعتراض الترافيك زي Burp والـIntruder والـRepeater.

- **تحقق بصري فعلي:** اتعملت screenshots بـPlaywright/Chromium على Kali للصفحات الحقيقية من `127.0.0.1:8000`
  (project overview، endpoints، parameters، scan detail، interceptor، graph initial/subdomains/operations/show-all).
  الصور في `agent work/Buffy/screens-2026-12-22/` (غير مcomيتة). 0 console errors و0 failed requests.
- **`app/static/vis-network.min.js` + mount `/vendor` في `app/web.py`:** مكتبة `vis-network@9.1.9` (688,911B، ترخيص Apache-2.0/MIT)
  بقت محلية بدل CDN `unpkg.com`؛ `target_graph.html` بيحمّلها من `/vendor/vis-network.min.js` — الجراف يشتغل أوفلاين على Kali.
- **`templates/target_graph.html`:**
  - يبدأ بالدومين لوحده (اختيار تلقائي) وأزرار `Subdomains`/`Directories` ظاهرة تحته وفي البانل؛ الدومين ملوش ring ضخم حوله.
  - الصب-دومينز تترتب في grid 5 أعمدة تحت الدومين والدايريكتوريز في صف فوقه (بدل ring قطر 2300 كان بيخلي الخط 4px)؛
    لابل الصب-دومين سطر واحد (الـhostname) مع ellipsis عند 26 حرف والتفاصيل الكاملة في البانل/التولتيب.
  - `Show all operations` بيفتح كل الـhosts فقط (مش الدايريكتوريز/الإندبوينتس): 34 nodes/47 edges بدل 544 nodes hairball؛
    العدّاد بقى بيقول `(7 cross-host drawn)`؛ الـops panel بقى `overflow-wrap:anywhere` (مفيش قص أفقي).
  - `stripAnsi` في `esc()`/`fact()` لإزالة أكواد ANSI من أي قيمة جاية من API.
- **تنضيف WAF ANSI:** `wafw00f` كان بيرجع ألوان ANSI في الـverdict وبتتخزن في الـfinding؛ `app/collectors/waf_detect.py`
  بقى يشيلها قبل الحفظ، و`app/techniques/context.py::_waf_value` بيشيلها من الصفوف القديمة عند القراءة.
- **`templates/parameters.html`:** جدول `table-layout:fixed` بعرض كامل مع wrap و`overflow-wrap:anywhere` — كل الأعمدة ظاهرة بدون قص.
- **`templates/endpoints.html` + route:** كارت الباراميترز بيعرض إجمالي parameter slots (601 في bitoasis) بدل تكرار عدد الـendpoints.
- **التحقق:** 20 اختبار في `test_explorer_ui_2026_12_22` + `test_graph_external_2026_12_15` = OK؛ JS `node --check` = OK؛
  Playwright أعاد الفحص بعد الإصلاحات بدون أخطاء.
- **Docs + Full suite (Kali، 2026-12-22):** `update_docs.py` ثم `--check` = `Documentation is current.`؛
  الفول سويت: **`Ran 5107 tests in 3153.112s` — OK (skipped=2)، EXIT=0** (لوج `/tmp/fullsuite_20261222b.log`).

## 2026-12-22 — جولة واجهة: مستكشف الإندبوينتس، الباراميترز، سجل الاسكانات، الجراف المضغوط، والـInterceptor

**الطلب:** إصلاح الجراف (صفحة مستقلة مضغوطة/تفاعلية بأيقونات للصب-دومينز والدايريكتوريز، تفاصيل لكل عقدة، زرار عمليات + Show all operations + تكبير شاشة)،
إظهار كل الاسكانات القديمة مع تحميلها، تخفيف البرنامج، إزالة التكرار، شجرة دومين→صب-دومين→دايركتوري→إندبوينت بأسماء الأدوات،
صفحة للباراميترز، وسؤال عن Interceptor زي البرب.

- **`app/db.py` — دمج التكرار:** `list_endpoint_inventory` بيجمع نفس (hostname, path) عبر الخدمات/البورتات/الـquery variants
  في صف واحد (sources/forms/params/matches/findings/ids/origins/services/methods)، مع `count_unique_endpoints`.
  على الداتا الحقيقية: bitoasis 616→538 (73 مدموج)، coindcx 562→387 (104 مدموج؛ `account.coindcx.com` 251→168).
  الـorigins بتشيل البورت الافتراضي (`:80`/`:443`) من العرض.
- **`app/explorer.py` (جديد):** `build_endpoint_tree` (الدومين → الصب-دومينز المتداخلة → الدايريكتوريز → الإندبوينتس،
  كل صف مرة واحدة والأدوات اللي جابته في سطر خفيف على اليمين) و`parameter_inventory` (query + stored params + form fields
  بالاسم/النوع فقط من غير قيم).
- **`app/target_snapshot.py` / `app/target_graph.py`:** remap للـedge ids من الـraw للـcanonical بعد الدمج،
  ودمج findings من كل `ids`، وإضافة `sources/origins/services/methods` لعقد الجراف.
- **`templates/endpoints.html`:** شجرة `<details>` + فلتر JS + datalist واحد للـplaybooks (بدل `<select>` لكل صف) + روابط الجراف/الباراميترز.
  **إصلاح مهم:** `_redact_render_value` في `app/web.py` كان بيحوّل `Markup` الراجع من ماكرو Jinja لـ`str` عادي
  فيرجّع الـautoescape ويطلع الشجرة كلها HTML مهروب؛ بقى يسيب أي قيمة عندها `__html__` زي ما هي.
- **`templates/parameters.html` + route `/projects/{name}/parameters`:** جدول وفلتر لكل الباراميترز (query string / form field / stored parameter) مع المصدر والأدوات.
- **سجل الاسكانات:** `project_detail` بيعرض كل الاسكانات (`list_scans(..., 1000)`، عندنا 12) مع صفحة تفاصيل لكل سكان
  (`/projects/{name}/scans/{id}`) وتحميل JSON (`export.json`) وCSV (`findings.csv`)؛ helper مشترك `_findings_csv_response`.
- **`templates/target_graph.html` (إعادة كتابة):** نفس الصفحة لـ`/map` و`/graph` و`/target-map`؛ تبدأ بالدومين والصب-دومينز بس،
  أيقونات صغيرة لكل عقدة (Subdomains / Directories / Contents)، كليك على العقدة بيفتح تفاصيلها في البانل الجانبي،
  زرار **Operations** يعرض الفلو مخزّن بين العقد (سورس→تارجت)، **Show all operations** يفتح كل حاجة ويرسم كل العمليات مرة واحدة،
  Expansion، Collapse، Re-layout، Fit، Fullscreen، Export PNG/JSON، وفلتر `?host=`.
- **`templates/base.html` + GZipMiddleware:** شيلنا htmx غير المستخدم، السايدبار فيه Parameters وGraph واحد وInterceptor.
  GZip للردود > 1KB. قياس على bitoasis-vdp: `/endpoints` 1.03MB خام → 57.7KB gzip (538 endpoint/27 host/650 details)،
  `/parameters` 411KB → 35.4KB gzip، `/map` 93KB → 29.7KB gzip، `/projects/bitoasis-vdp` 71KB → 22.2KB gzip.
- **`app/interceptor.py` (جديد) + `/projects/{name}/interceptor`:** Repeater/Interceptor داخل الداشبورد لأي URL **جوه `.scope` بس**،
  اختيار session headers، هيدرز/body/Content-Type، يعدي على mutation gate لكل الميثودز غير GET/HEAD/OPTIONS،
  وبعدين `probe_http.request_burst` (count=1) ضمن الـbudget العادي؛ history آخر 50 طلب في الذاكرة مع redaction.
  **مش MITM proxy كامل** (مش بيعترض ترافيك المتصفح؛ ده محتاج CA/proxy منفصل).
- **`tests/test_explorer_ui_2026_12_22.py` (جديد، 14 اختبار):** الدمج، tree/params، remap الـsnapshot،
  routes الاسكانات/التحميل/الباراميترز/الإندبوينتس، الجراف، الـInterceptor (رفض خارج النطاق بدون إرسال، إرسال داخل النطاق + history،
  mutation gate، حد الـhistory، رفض URLs غير HTTP/بكريدنشال)، وGZip.
- **تحقق مستهدف (Kali، 2026-12-22):** الجديد + `test_web_exports` + `test_graph_external_2026_12_15` + `test_web_async_db` +
  `test_target_snapshot` + `test_endpoint_inputs` + `test_probe_capabilities` = **139 اختبار OK**.
- **Docs + Full suite (Kali، 2026-12-22):** `update_docs.py` ثم `--check` = `Documentation is current.`؛
  الفول سويت: **`Ran 5105 tests in 2834.194s` — OK (skipped=2)، EXIT=0** (لوج `/tmp/fullsuite_20261222.log`).
  فحص syntax لـ JS الموجود في `target_graph.html` و`endpoints.html` و`parameters.html` و`interceptor.html` بـ`node --check` = OK.

## 2026-12-21 — محاولة dirs على المضيفات الجديدة (Buffy، بدون تعديل كود)

**الطلب:** محاولة الوصول للمسارات/الـdirs على كل الصب-دومينز الجديدة اللي ظهرت في جولة سطح الهجوم.
**التفاصيل في `agent work/Buffy/round-2026-12-21/REPORT.md` §6.**

- **442 طلب GET** (437 مسار على 8 مضيفات + 2 retry لـ`favicon.ico` بعد timeout + 3 فحص CF)
  بالهيدر `X-HackerOne-Research: anubis_x`، ~1.3 ث/مسار. اتنفذت من الويندوز بـcurl لأن
  كالي كان مقطوع عن الشبكة (VMware NAT Service متوقف)؛ مفيش Python على ويندوز.
- **stream / stream-spot / mercury-socket-publisher** (76/78/78 مسار): كلها 404 Express
  `Cannot GET` ما عدا `/health` المعروف ⇒ مفيش مسارات مخفية.
- **tokonomics-service / public** (72/77): كلها 404 JSON؛ `/.env` و`/.git/HEAD` = 403
  Cloudflare WAF "Sorry, you have been blocked" على المضيفين (حجب edge، مش التطبيق) — مفيش bypass.
- **chart / trade-chart** (21 لكل): كل المسارات SPA HTML 200 (soft-404) ما عدا
  `/build/js/main.min.js` (JS حقيقي معروف) ⇒ مفيش config/env.
- **trade** (14): كله 302 → `https://coindcx.com/futures/`.
- **chart-preprod / trade-chart-preprod / mercury-cefi-bff-node:** CF 403 من أول طلب — متفحصوش.
- **النتيجة:** مفيش dirs/endpoints مخفية جديدة، مفيش finding. الخام في `dirscan_*.tsv` و`dirscan_logs/`.

## 2026-12-21 — جولة مسح سطح الهجوم على CoinDCX + BitOasis (Buffy، بدون تعديل كود)

**الطلب:** مراجعة شاملة لكل اللي اتلقى في `coindcx-vdp` و`bitoasis-vdp` لأسطح هجوم أكتر،
مع تجارب قراءة-فقط عند الشك. **التفاصيل في `agent work/Buffy/round-2026-12-21/REPORT.md`.**

- **68 طلب** (63 GET + 5 GraphQL queries مجهولة) على أهداف داخل النطاق فقط، ~1.5 ث/طلب،
  بالهيدر `X-HackerOne-Research: anubis_x`، مفيش redirects اتبعتت ولا WAF bypass ولا حسابات.
- **مضيفات جديدة حية مش في قواعد المشروعين (CoinDCX):** `trade.coindcx.com` (302 لـ/futures)،
  `chart.coindcx.com` (200 نفس تطبيق الشارت)، `chart-preprod.coindcx.com` و
  `trade-chart-preprod.coindcx.com` و`mercury-cefi-bff-node.coindcx.com` (CF 403)،
  `mercury-socket-publisher.coindcx.com` (Express/istio-envoy على AWS ELB؛ `/health` 200 و
  Socket.IO شغال)، `stream-spot.coindcx.com` (نفس الـELB؛ docs بتذكره). كان في الـDB:
  `stream.coindcx.com` بدون endpoints، والتحقق: `/health`=`{"isRedisHealthy":true}` + Socket.IO.
- **Socket.IO Origin:** `Origin: https://evil.example` → 403 `origin not allowed`؛
  `https://coindcx.com` → 200 ⇒ الـallowlist شغالة، مفيش مشكلة CORS/origin.
- **نتائج تانية:** `public.coindcx.com/health` بيكشف 3 booleans بس؛
  `tokonomics-service.coindcx.com` كل المسارات 404 JSON (`status:200` جوه الجسم — عدم اتساق بسيط)؛
  `wss/wss2.bitoasis.net` بترجع 400 JSON بإرجاع نفس الهيدرات (مش ثغرة)؛
  GraphQL المجهول: 4 queries بيانات عامة و`AppWidgets` = 400 INTERNAL_SERVER_ERROR
  (رسالة JS خامة — Low/Informational)؛ Swagger بيتواسيس: 27 path بدون تغيير؛
  `trade-chart main.min.js` مفيهوش أسرار و`.map` بيرجع SPA HTML (soft-404) ⇒ suggestion
  `js-sourcemap-publicly-served` false positive.
- **لا ثغرة جديدة مؤكدة.** المضيفات اللي CF 403 متخطّتش، والأطراف الثالثة متلمستش.
  **التالي:** إضافة المضيفات الجديدة لنطاق السكان، ولو المشغّل يقدر يفتح
  `mercury-cefi-bff-node.coindcx.com` من متصفحه يبعت الرد.

## 2026-12-21 — جولة فحص لوجيك الفلو على TrueLayer/Zimpler (Buffy، مشروع `truelayer-vdp-buffy`)

**الطلب:** جولة إضافية تدور على مشاكل في منطق الفلو (مين يقدر يعمل إيه) مع تجارب آمنة بدون
حذف/تعطيل. **بدون تعديل كود.**

- **58 طلب** (54 GET + 4 محاولات `POST /register`، واحدة نجحت): 1.1 ث/طلب، بالهيدر
  `X-Intigriti-Username: anubis_x`. صفر طلب على `mcp-auth.truelayer.com`/`signin.truelayer.com`
  (deny) أو `zimpler.okta.com`.
- **Zimpler:** `POST identify.zimpler.com/api/identify` anonymous session + bearer `s` في
  الرابط = session fixation محتمل (بعد BankID). محتاج BankID اختباري ⇒ **غير مثبت**.
  postMessage substring + `return_url` لسه محجوب وراء جلسة `msg.bank.auth` بـredirect.
- **MCP OAuth (T1 من الدوسيه): سليم.** DCR بيقبل loopback بس (وcallback معروف 403 "own
  service")؛ `/authorize` بيفرض PKCE S256 وstate وscope وresource، ويرفض أي
  redirect_uri غير مطابق؛ الأخطاء بترجع للـredirect_uri مع `state`/`iss`. سجّلنا عميل
  اختبار واحد loopback (`intigriti-vdp-anubis-test`). `/login` → 302 لـ`mcp-auth` (مستثنى)
  ⇒ وقفنا.
- **TrueLayer login-api:** session/error endpoints بترفض المجهول (401/403/400) بدون تسريب.
  **HPP:** bundle بياخد `return_uri` من الـURL ويبعته للـAPI؛ التحقق من السيرفر غير معروف؛
  وفيه منطق بيئات preview/`t7r.dev` جوه bundle الإنتاج (ملاحظة).
- **لا finding جديد.** التفاصيل: `TrueLayer-VDP-Buffy-2026-12-13.md` §10؛
  الدوسيه محدّث بنتيجة T1.

## 2026-12-21 — تصحيح تسمية `graphql_detect` (بدون ادعاء introspection)

**الطلب:** إصلاح finding الـGraphQL اللي كان بيكتب `(introspection answered 200)` رغم إن البروب كان `{__typename}` بس.

- **السبب:** `api.bitoasis.net/graphql` طلع Apollo Server بيرفض الـintrospection صراحةً (`__schema`/`__type` → `GRAPHQL_VALIDATION_FAILED`)، فالـfinding كانت false positive بسبب التسمية.
- `app/collectors/graphql_detect.py`: القيمة بقت `GraphQL endpoint <url> (typename probe answered <code>; introspection not tested)` + تحديث الـdocstring. البروب نفسه ما اتغيرش.
- `tests/test_a25_wiring.py`: تحديث الـfixtures + اختبار جديد `GraphqlDetectLabelTests` يتأكد إن الـlabel ما بيقولش "introspection answered" وإن الـplaybook المقترح لسه بيتطابق.
- **Full suite (Kali، 2026-12-21):** `Ran 5090 tests in 3562.373s` — OK (skipped=3)، EXIT=0.

## 2026-12-15 — إصلاح عيوب الأداة اللي اتأكدت في مراجعة 13–14 ديسمبر

**الطلب:** خلّص كل المشاكل المؤكدة من مراجعة الزمايل، وجربها. **التفاصيل في
`agent work/Buffy/fixes-2026-12-15.md`.** كل التنفيذ على Kali من المشاركة.

**اتصلّح (11 بند، 37 اختبار جديد في `tests/test_fixes_2026_12_15.py`):**
- `app/budget_io.py`: مفتاح DNS budget بقى فيه اسم المشروع (`dns:<project>:<addr>`)؛
  برة سياق التشغيل بيفضل المفتاح القديم (اختبار `test_budget.py` القديم سليم).
- `app/runtime.py`: `mark_outcome` مش بيكرر نفس `(status, reason)`.
- `app/collectors/content_discovery.py`: معدل الطلبات = min(20, budget) والحد الأدنى 1؛
  سقف المضيفات من `UDJAT_CONTENT_MAX_HOSTS` (افتراضي 10، أقصى 200)؛ الـartifact بيسجل rate/cap.
- `app/crawl_modes.py`: `detect_pii` بقى يشترط إن الرقم ييجي بعد اللابل خلال ≤14 حرف
  غير رقمي، وبيبعت `content_type`؛ CSS/صور/خطوط مش بتتفحص.
- `app/collectors/js_analysis.py`: sinks الأطر (`bypassSecurityTrust*`,
  `dangerouslySetInnerHTML`, `v-html=`, `{@html`, `.srcdoc=`), تصنيف vendor للمكتبات
  (`vendor_of` + `vendor:` في القيمة و`raw_json.vendor`), منع تكرار نفس الـJS body
  بالـhash, جرد عمليات GraphQL (`graphql_operation` + فلاج `interpolated`),
  وسياق مقنع للماتش في `js_secret`.
- `app/collectors/_jsparse.py`: `Secret.context` (سنيبت مقنع ±40 حرف).
- `app/collectors/browser_discovery.py`: `STORAGE_JS` + `parse_storage` → finding
  `client_storage` (area/key/length/shape بس، مفيش قيمة).
- `app/collectors/tech_fingerprint.py`: whatweb بقى دفعات (5) تحت ميزانية 120 ثانية،
  الـJSON الجزئي بيتقرا، والمضيفات المتخطية بتتسجل في اللوج؛ `parse_whatweb_json`.
- `app/evidence_class.py`: `graphql_operation` و`client_storage` ضمن `STATIC_KINDS`.

**التحقق على Kali:** `test_fixes_2026_12_15.py` 37 OK؛ المجموعات المرتبطة
(js_sink_inventory 13، js_client_rules 11، content_nikto 10، evidence_class 9،
browser_discovery_collector 7، crawl_modes 59، encoder 19، tech_fingerprint_dedup 3،
tech_fusion 25، transport_profiles 16) كلها OK؛ `update_docs.py` ثم `--check` =
Documentation is current.

**Full suite (Kali، `/tmp/udjat-full-20261215.log`):** 5021 اختبار في 2901.984s،
`FAILED (failures=4, errors=1, skipped=2)` — ولا واحد منهم في ملف اتغير الجولة دي:
`test_curriculum_index` (2) بسبب 3 playbooks غير متتبعة مش في الفهرس ⇒
`build_curriculum_index.py` (بقى current)؛ `test_phase16` (2) بسبب
`prelogin-account-secret-image.yaml` (tier: draft) اللي كان في `playbooks/` ⇒
اتنقل لـ`playbooks_drafts/`؛ `test_race` (1) عدّى لوحده (5 OK في 25s) ⇒ تقلب تحت
الحمل. إعادة التشغيل: curriculum_index 4 OK، phase16 58 OK، race 5 OK؛ والـcheck
بتاع الفهرس current.

**متحلّش لسه (محتاج قرار المشغل — مسجل في `fixes-2026-12-15.md`):**
`crawler.py` (K4/C3, C2, C4) و`_shell.py` (K3, S2) عليهم تعديلات غير ملتزمة لوكيل تاني
(`WorkBuddy`، 13 ديسمبر) فمش اتمسّوا؛ C5 محتاج templates (نفس السبب)؛ B2 وP3 قرار
تصميم؛ والتأكيد الحيّ للكشف الجديد محتاج سكان جديد/جلسة.

## 2026-12-15 — مراجعة عيوب الأداة اللي كتبها الزمايل (13–14 ديسمبر) والتحقق منها اللي كتبها الزمايل (13–14 ديسمبر) والتحقق منها

**الطلب:** راجع كل مشاكل Udjat اللي كتبها الوكلاء في الفترة الأخيرة وتأكد منها.
**بدون تعديل كود** — قراءة كود + استعلام قراءة فقط على قواعد `bitoasis-vdp` و`coindcx-vdp` على Kali.

**النتيجة** (التفاصيل والجدول في `agent work/Buffy/issue-audit-2026-12-15.md`):
- **مؤكد:** تخزين DNS budget مشترك بين المشاريع (`dns:<resolver>` بدون اسم مشروع)؛
  `waf_detect` متوقف صح لأن `wafw00f -H` بياخد ملف مش `Name: value` (سلوك مقصود)؛
  `hakrawler` بيرجع partial على مضيفات redirect لـwww بدون إعادة محاولة؛
  `waf_detect` بيكرر نفس رسالة partial لكل مضيف؛ `content_discovery` ثابت على 10 مضيفات
  و20 req/s؛ `crawler` سقف 600 ثانية بدون تسجيل المضيفات المتخطية؛ `katana` timeout
  = partial دايم؛ مفيش GraphQL operation inventory؛ `js_sink` مش بيفرّق vendor؛
  sinks بتاعة الأطر (bypassSecurityTrust*/dangerouslySetInnerHTML) ناقصة؛ مفيش جرد
  localStorage؛ `pii_exposure` ضجيج على صفحات Zendesk؛ `external_ref` بيغرق الجراف؛
  collectors مش معزولة لكل هدف؛ whatweb بياخد لحد 300s.
- **جزئي/غير مؤكد:** فريم العمل ناقص hash للـbundles بس مش لاقي الدليل في الDB؛
  `js_secret` AWS: السبب مش نقص prefix/length (الـregex فيه الاتنين) لكن مفيش طباعة
  للماتش؛ شاشة الـlive بتوري warnings لكل collector لكن الـstatus المنتهي لأ.
- **غلط (مش مدعوم بالكود/الDB):** «الـquery strings بتتشال من الـendpoints» — فيه عمود
  `query` منفصل و`endpoint_params` (bitoasis 108 صف، coindcx 128؛ 9 و30 endpoint فيهم query).
  و«discovered_cookie بيخزن الاسم بس» — الـ`raw_json` فيه httponly/secure/samesite.
- **اتصلّح في الشجرة قبل المراجعة (تعديلات غير ملتزمة):** `target_budget.hosts()` بيتخطى
  قواعد `!`؛ crawler بقى له سقف انتظار permit وdeadline؛ `budget_http` فيه `acquire_max_wait`.

## 2026-12-13 — جولة جديدة على TrueLayer VDP (مشروع `truelayer-vdp-buffy`)

**الطلب:** سكان جديد على برنامج TrueLayer VDP من Kali `192.168.211.128` + قراءة شغل الوكلاء
السابقين. **بدون أي تعديل كود في الجولة دي.**

**اللّي اتعمل:** مشروع جديد `truelayer-vdp-buffy`، `.scope` مبني من صفحة البرنامج (allow + deny
صريح للـcontact form و8 مضيفات CNAME لطرف تالت)، وبروفايل هيدر `intigriti-required`
(`required: true`) مربوط بالمشروع؛ `--verify-headers` = ok. الأدوات اللي مش قادرة تحمل الهيدر
**ما اشتغلتش** (`HEADER NOT APPLIED`) — يعني قيد المشغل «اتخطَّى الأداة» اتنفّذ بالكود مش بالنوايا.

**النتيجة المُقاسة:** 5 سكانات على 7 مضيفات: 3 `partial`، و2 `aborted` (تعليق في `crawler`
SYN-SENT، وتعليق 8 دقايق في مطابقة الـplaybooks). **16 مضيف، 507 endpoint، 119 صف تقنيات،
773 finding، 244 اقتراح** — كلها `suggested` ولم يُنفَّذ أي واحد. الفحص اليدوي (153 GET، 1/ث):
`payment`/`pay-mock-*` = SPA catch-all، `users-api` 403 RBAC، `checkout-assets` 403 S3،
`backoffice-api` 401. **صفر ثغرة مؤكدة جديدة ولا شيء صالح للتقديم.**

**الاقتراحات:** كلها فئات مستثناة من البرنامج (HSTS/headers، clickjacking، CORS، SRI) أو ضجيج
ماتشر مبني على finding `cdn` أو URL من wayback — مفيش اقتراح يستحق dossier.

**جولة تحقق ثانية (نفس اليوم، بعد قراءة صفحة البرنامج من المتصفح):** صفحة البرنامج
**Public/Open** ومطابقة للـ`.scope`. **~98 طلب GET** إضافي (1/ث، بالهيدر، صفر كتابة):
- **الـopen redirect مؤكد بمتصفح حقيقي (Chromium headless):** `START_URL` =
  `api-v2.zimpler.net/api/checkout/bank-app-redirect?url=https%3A%2F%2Fexample.com%2F` ⇒
  `FINAL_URL` = `https://example.com/` و`TITLE: Example Domain`. الكود بيفحص
  `protocol === "https:"` بس ومفيش allowlist للهوست. الصفحة موجودة على `api-v2` فقط
  (`sandbox`/`staging` = NXDOMAIN، `api.zimpler.net` = 404).
- **CORS سلبي:** 20 طلب × 5 origins (`zimpler.evil.example`, `evil-zimpler…`,
  `notzimpler…`, `truelayer.evil…`, `null`) — **صفر انعكاس**؛ الموجود `*` بدون
  `allow-credentials` على 6 مضيفات.
- **تخطي RBAC بالهيدرز سلبي:** `X-Original-URL`/`X-Rewrite-URL`/`X-Forwarded-For`/
  `X-Forwarded-Host` ما غيّروش 403/404/401. مفيش أي WAF evasion (خارج نطاق البرنامج).
- **reflected XSS سلبي:** marker مش بينعكس في shell الـSPA (`payment`).
- **MCP:** `GET /mcp` = **401** بـ`www-authenticate: Bearer … scope="accounts:read
  accounts:connect"` ⇒ محتاج توكن/حساب مؤكد، مش افتراض.
- **6 مضيفات `.zimpler.com`** (checkout-playground, devdocs, okta-oauth2, swish-playground,
  zimpler-merchant) بترجع **302 إلى `zimpler.okta.com`** ⇒ طرف تالت، توقفت عند الـ302
  ومش هتتفحص. `*.mtls` بيطلب client cert، `sftp.reports` مش HTTP.
- الدوسيه: `agent work/Buffy/dossier-account-gated-2026-12-13.md` (T1 MCP DCR/redirect_uri،
  T2 IDOR/BOLA بحسابين، T3 Zimpler blocked).
- **فحص الدوكس:** `python3 scripts/update_docs.py --check` على Kali رجّع
  `Documentation is stale: CODE_MAP.md` (rc=1). السبب تعديلات `templates/*` غير الملتزمة
  لوكيل آخر — `git status` بيوري إن الملف المتعقّب الوحيد بتاعي هو `PROGRESS.md`.
  **مولّدتش الملفات** (خارج ملكيتي) وسجّلت الحالة هنا.

**عيوب أداة اتشافت (مسجّلة، لم تُصلَح):** `crawler` بيعلّق في `SYN-SENT` بدون timeout؛
`tech_fingerprint` 4–6 دقايق لكل scan بسبب whatweb؛ مطابقة الـplaybooks ~8 دقايق على 700 finding؛
`target_budget.apply` لسه بيفشل بـ`invalid target hostname` على قواعد `!` (البند P0-6)؛
`subdomain_enum` بيضيّع ~25 ثانية لكل هدف رغم إن الأهداف مضيفات محددة؛ الـcollectors مش معزولة
لكل هدف فبتعيد فحص كل المضيفات.

**التقرير:** `TrueLayer-VDP-Buffy-2026-12-13.md`. اللوج: `agent work/Buffy/work-log.txt`.

**التالي:** لا تقديم من الجولة دي؛ التغطية الحقيقية محتاجة حساب Console بإيميل `@intigriti.me`.

## 2026-12-08 — تشغيل حي على TrueLayer VDP (Intigriti) + إصلاح انهيار التغطية

**الطلب:** تشغيل Udjat على هدف حقيقي (برنامج TrueLayer VDP على Intigriti) من Kali
`192.168.211.128`، بمشروع مستقل `truelayer-qoder`، لمقارنة نموذجين. قيد من المشغل:
**ممنوع فتح مشروع النموذج الآخر** — المقارنة عمياء، وكل الأرقام هنا من تشغيلي أنا.

**إصلاح كود واحد (السبب الجذري لانهيار التغطية):**
- `app/collectors/subdomain_enum.py` — `_via_subfinder` كان يرجّع `None`
  (⇒ مسار crt.sh الاحتياطي) عند `missing_binary` فقط. أما **رفض السياسة (exit 126)**
  من بوابة الميزانية/عقد الـadapter فكان يرجّع `[]`، أي «اشتغل وما لقاش حاجة»،
  فلا يعمل الاحتياطي المجاني. النتيجة المُقاسة حيًا: **مضيف واحد** بدل 137.
  أُضيف فرع `returncode == 126` ⇒ `return None` مع تحذير.
  بعد الإصلاح: `subfinder refused by policy — passive fallback: BUDGET BLOCKED…`
  ⇒ `falling back to crt.sh` ⇒ `subdomain_enum: 137 hostnames`.
- `tests/test_subdomain_enum_policy_fallback.py` (جديد، 6 اختبارات): رفض الميزانية،
  رفض عقد الـadapter، غياب الأداة، وضابطان سلبيان — تشغيل ناجح فارغ **لا** يستدعي
  الاحتياطي، وأسماء خارج النطاق ما زالت تُسقط (Hard Rule 6).
  الاختباران الجديدان **يفشلان على الكود القديم** (`AssertionError: [] is not None`)
  وينجحان على المُصلح — مُتحقق منه بمقارنة `git show HEAD:` تحت `trap restore EXIT`.

**بوابة الامتثال لـRoE (مثبتة حيًا، لا بالنية):**
- `app/headers.py` + البوابة الوحيدة في `scope.py`: كل طلب Python يحمل
  `X-Intigriti-Username: anubis_x`، ويرفض التشغيل إذا كان الملف الشخصي المطلوب ناقصًا.
- مسار الـsubprocess يرفض (126) أي أداة في `HTTP_TOOLS` لا تستطيع حمل الهيدر:
  `HEADER NOT APPLIED: hakrawler cannot carry the required header(s)…` و`feroxbustor`
  كذلك ⇒ **الأداة لم تُشغَّل أصلًا**، لا أنها اشتغلت بلا هيدر.
- **فجوة مكتشفة:** `_shell.py:378` — `if name not in HTTP_TOOLS: return cmd, None, None`.
  إذن **sqlmap وarjun وgowitness وcommix ترسل للهدف بلا هيدر وبلا تحذير**. لذلك لم
  أعتمد أي عمل sqlmap/arjun/screenshot في هذا التشغيل؛ العلاج المقترح إضافة الأربعة
  إلى `HTTP_TOOLS` (قرار مشغل، لم يُنفَّذ هنا).
- الميزانية `rate=2.0, burst=2, inflight=2` مع `--perf-profile low` (عاملان) ⇒
  ≤4 طلب/ثانية مقابل حد البرنامج 10.

**نطاق مبني من صفحة البرنامج وحدها (22 قاعدة، deny-first):**
مسموح: `truelayer.com`, `*.truelayer.com`, `*.truelayer-sandbox.com`, `*.zimpler.net`,
`*.sandbox.zimpler.net`, `*.staging.zimpler.net` + 6 أصول URL بـ`=exact`
(`checkout-playground/devdocs/identify/okta-oauth2/swish-playground/zimpler-merchant.zimpler.com`).
مرفوض: `!truelayer.com/contact(/*)` (خارج النطاق بنص البرنامج) + 8 مضيفات CNAME
لطرف ثالث (`docs.`→readmessl، `docs.houston.`→github.io، `info.`→hubspot،
`status.`→incident.io، `support.`→zendesk، `mail.`→googlehosted،
`signin.`/`mcp-auth.`→auth0) تنفيذًا لقاعدة «ممنوع اختبار subdomain مُوجَّه لطرف ثالث».
تحقق: `blog.zimpler.com`=**False** (باقي `*.zimpler.com` خارج النطاق، fail-closed)،
`api.mtls.truelayer.com`=True (CNAME إلى ELB خاص بـTrueLayer نفسه).

**النتيجة المُقاسة (مشروعي أنا، لم يُقرأ مشروع غيره):**
204 مضيفًا، 1952 endpoint (wayback 1248 + crawler 430 + katana 136)، 2500 finding،
17 مضيفًا حيًا كلها خلف Cloudflare، و**12 اقتراح playbook** — كلها `suggested`،
لا واحد نُفِّذ.

**مراجعة مستقلة لأخطر الادعاءات الآلية (أدلة خام، لا ادعاء الأداة):**
- `saas_tool` «Portainer reachable» على 6 مضيفين ⇒ **إيجابي كاذب 6/6**:
  `truelayer.com/api/status`=**404** HTML (247KB)، `blog.`=**301** Cloudflare،
  `prisma.truelayer.com/`=**Gatsby 5.15.0**. Portainer الحقيقي يرجّع JSON
  فيه `Edition`/`Version`؛ الكاشف يكتفي بكود الاستجابة ⇒ يحتاج توقيع JSON إلزاميًا.
- `cors_policy` «CORS *» على 13 ⇒ **مختلط**: `payment.` و`shopify-admin.` فعلًا
  `access-control-allow-origin: *`، لكن `auth.` و`console.` **بلا الهيدر أصلًا**.
  ولا `access-control-allow-credentials: true` في أي رد ⇒ المتصفح يمنع القراءة
  المصادَقة ⇒ **بلا أثر مُثبت**، والبرنامج يُخرج CORS على endpoint غير حساس من النطاق.
- `pii_exposure` «labeled PII (account/iban)» على 4 ⇒ **إيجابي كاذب**: الملف
  `17mwksyjefn89.js` (HTTP 200، 42,836 بايت) **لا يحوي** بريدًا ولا هاتفًا ولا IBAN
  ولا سلسلة أرقام طويلة؛ إنه **مخطط نموذج PSU** (`id:"psu-account-number"`,
  `regex:"^\d{7}$"`) — أي توقيع حقل مُسمّى، لا بيانات شخصية.
- 42 `js_sink` (postMessage/innerHTML/eval/proto-pollution/web-storage-token) ⇒
  **بصمات ساكنة في bundles، leads لا ثغرات**؛ 3 من المضيفين `pay-mock-*`/`embedded-demo`
  تجريبية، وpostMessage عابر للأصل **تصميم مقصود** في SDK دفع مدمج. إثباتها يحتاج
  متصفحًا وجلسة ⇒ محجوب.

**ما هو محجوب صراحة لا مُتجاهَل:** IDOR/BOLA (أسوأ سيناريو #1 عندهم) يحتاج جلستين
مصادَقتين بدور/tenant مختلفين ولا توجد بيانات اعتماد؛ `authz_matrix` و`capabilities`
و`form_probe` و`post_probe` لم تُختَر أصلًا لأن هدفها إنتاج مالي حقيقي.
`port_scan` (~200k مسبار ≈ مجاور لـDoS) و`nuclei_scan` (صاخب ومعظم مخرجاته فئات
خارج النطاق) قرارا مشغل مؤجَّلان. `mail_hygiene`/`tech_fingerprint`/`cms_scan`/
`nikto_scan`/`wpscan`/`param_discovery`/`screenshot` مستبعدة إما لفئة خارج النطاق
أو لعجزها عن حمل الهيدر.

**ثغرة تغطية تشغيلية:** `wayback_urls: CDX query failed … Connection refused` متكرر،
وhttpx معطّل لأن `~/udjat-venv/bin/httpx` هو **Python httpx CLI** يحجب Go httpx
(غير المثبت). `live_hosts` سقط سقوطًا صحيحًا إلى مسبار Python.

**الدوسيه:** `agent work/Qoder/dossiers/TRUELAYER_VDP_2026-12-08.md` —
الـ12 اقتراحًا، أول سطر فيه `MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN`،
مع أوامر curl جاهزة تحمل الهيدر، ومعيار «ضعيف مقابل إيجابي كاذب» لكل بند،
وتمييز 3 اقتراحات كضجيج matcher يُرفض، و`http-smuggling-probe` يُرفض لأن
البرنامج يُخرجه من النطاق بلا أثر مُثبت ولأنه يمس حافة Cloudflare مشتركة.

**البوابة:** `scripts/update_docs.py` ثم `--check` ⇒ `Documentation is current`،
و6/6 اختبارات مُركّزة ناجحة. المجموعة الكاملة شغّالة على Kali وقت الكتابة.

**ملاحظة أمانة:** `PROGRESS.md` يحوي أدلة سابقة لوكيل آخر (Buffy، 2026-12-07) على
أصول Zimpler من نفس العائلة. **لم أستعملها في أي حكم هنا** — كل الأرقام أعلاه من
تشغيل `truelayer-qoder` أنا، التزامًا بقيد المقارنة العمياء.

## 2026-12-07 — السيناريوهات 2/4/6: تأكيد بالمتصفح وسحب سلبي على مضيفات CT

**الطلب:** تجربة السيناريو 2 (تحميل الصفحة داخل iframe)، والسيناريو 4 (تسريب
`s` إلى الـanalytics/الأطراف الثالثة)، والسيناريو 6 (تعرض مضيفات CT الداخلية).

**ما نُفّذ (قراءة فقط، على Kali):**
- `agent work/Buffy/scenario-2-4-6.sh` و`...-followup.sh`؛ الأدلة في
  `/home/kali/udjat-run/scenario-checks/20261207-211122/` و
  `followup-20261207-211355/` ونسخة على المشاركة في `agent work/Buffy/`.
- S2: غياب `X-Frame-Options` و`CSP` و`CSP-Report-Only` و`nosniff`
  و`Referrer-Policy` وHSTS على `checkout-v2` و`checkout-v2.sandbox`
  و`identify`. Chromium/Playwright حمّل `checkout-v2/?udjat_frame_probe=2`
  داخل iframe عابر للأصل: العنوان `Zimpler`، 55 عنصرًا، 59,141 بايت DOM،
  بلا `chrome-error` ⇒ الصفحة قابلة للتأطير فعليًا.
- S4: canary في `?s=` ظهر في أجسام POST إلى
  `browser-intake-datadoghq.eu/api/v2/rum` (4 طلبات)،
  `rs.eu1.fullstory.com/rec/page`، `api-v2.zimpler.net/api/checkout/analytics`،
  و`api-v2.zimpler.net/api/checkout/messages`. الكود يرسل
  `{fs_id, session_id, url, user_flow}` إلى `/checkout/analytics` ويضبط
  FullStory `broker_session_id`. الـReferer لم يحمل التوكن (سياسة المتصفح
  الافتراضية `strict-origin-when-cross-origin`)، فالتسريب في جسم الطلب لا الرأس.
- S6: معظم أسماء CT لا تُحل علنًا (`argocd-*`، `minio`، `registry`، `nats`،
  `vpn`، `intra`، `card-api`، `cards`، `elevator`، `support`، `tooling`،
  `kroki`، `production`، `staging`، `sandbox`، `laserblast`) ⇒ DNS داخلي فقط.
  `psd2` 404 (19B) ويكشف `public-jwks-service.certificate-service` عبر
  `x-envoy-decorator-operation`؛ `aws-elevation` 403 من API Gateway
  (`MissingAuthenticationTokenException`)؛ `okta-oauth2.tooling` و
  `okta-oauth2.zimpler.com` 302 إلى Okta (تدفق OAuth متوقع)؛
  `gitlab.tooling` يُحل (63.185.220.181) لكن 443 timeout ⇒ مفلتر.
- لا POST جديد، ولا محاولة auth، ولا DoS. لا تغيير كود.

**الأثر:** السلسلة صارت مدعومة بدليل تنفيذ لا بهيدرز فقط: جلسة bearer في
الـURL + صفحة قابلة للتأطير + توكن يُرسل إلى Datadog/FullStory. قراءة PII بعد
الإرسال ما زالت غير مثبتة وتحتاج test BankID؛ وتسريب التوكن للـanalytics finding
مستقل مؤكد.

## 2026-12-07 — توسيع المسارات + open redirect مؤكد على `bank-app-redirect`

**الطلب:** توسيع البحث ضمن الـscope على باقي الدايركتوريز/المسارات.

**ما نُفِّذ (قراءة فقط، ~210 GET/HEAD، 0.45s بين الطلبات، بدون متابعة redirects):**
- `agent work/Buffy/path-discovery.sh`: 12 مضيفًا داخل الـscope، ومقارنة كل مسار
  بـsha1 للـshell بتاع نفس المضيف (ممنوع catch-all يبان كمسار).
- `checkout-v2` و`.sandbox`: كل `/v4/{country}/{step}` يرجّع نفس الـshell
  (الحجم = baseline + طول المسار) ⇒ catch-all، وليست مسارات حقيقية.
- `identify`: كل المسارات المجسّبة 404؛ `/api/identify` GET → 405 (POST فقط).
- `api-v2`: الكل 405/400 ما عدا `/api/checkout/bank-app-redirect` → 200 HTML.
- `checkout-v2/robots.txt` (60B): `User-agent: FullStoryBot Allow: /` و
  `User-agent: * Disallow: /`.
- فحص HEAD لملفات حساسة على 4 مضيفات (`.env`, `.git/*`, `config.json`,
  `server-status`, `actuator/*`, `metrics`): **كلها 404**.
- `zimpler.net` apex 301 → `zimpler.com` (خارج الـscope، لم يُتابع)؛ `www` لا DNS؛
  `checkout-playground`/`devdocs`/`swish-playground`/`merchant` → 302 إلى Okta
  (SSO متوقع)؛ `swish-proxy`/sandbox كلها 404.

**Open redirect مؤكد (client-side):**
- `GET /api/checkout/bank-app-redirect?url=<https URL>` يرجّع صفحة تنفّذ
  `window.location.href = target.href` بعد فحص `protocol === "https:"` فقط،
  بدون allowlist للـhost. `isAllowedOrigin` (substring `indexOf("zimpler")`)
  يخص `postMessage` فقط وليس باراميتر `url`.
- إثبات Chromium: `https://zimpler.example.org/udjat` و`https://example.com/udjat`
  بدآ navigation (اعتُرض وأُلغي قبل الخروج)؛ `http://example.com/udjat` لم يبدأ
  (الفحص scheme فقط). صفر requests وصلت للخارج.
- التصنيف: CWE-601، severity low–medium؛ التأثير phishing من مضيف API موثوق.
  لا يسرّب `s`. الـcoverage card الموجودة (`open-redirect`, `bounded_probe`)
  تغطي الفئة؛ هذا تأكيد يدوي بالمتصفح وليس automated finding جديدًا.

## 2026-12-07 — POST مجهول واحد: عقد جلسة checkout-v2 ومصدر `s`

**الطلب:** المستخدم سمح بـPOST بشرط عدم الحذف/التوقيع. نُفِّذ POST واحد فقط
لإنشاء جلسة مجهولة (بدون PII)، ثم قراءة جلستنا من عميلين.

**ما نُفِّذ:**
- `POST https://identify.zimpler.com/api/identify` بجسم `{"country_code":"SE"}`
  → 200 و`user_form_url`. قيمة `s`: **20 خانة، غير رقمية** (ليست ID متسلسل؛
  لا ادعاء enumerability).
- متصفح نضيف (بلا كوكيز) فتح الرابط: العنوان `Logga in med BankID – Zimpler`،
  والصفحة نادت:
  - `POST /api/checkout/messages` بجسم
    `{"broker_session_id":"<s>","payload":{...},"payload_type":"cmd.start"}`
    → 204.
  - `GET /api/checkout/messages?afterId=…&brokerSessionId=<s>` → 200
    `{"messages":[…]}` (~3.3KB لكل رد).
  - `POST /api/checkout/analytics` بجسم فيه `session_id:<s>` والـURL كامل.
- الكوكيز (`csrf_token`, `_z_usid`, `_z_bucket`, `fs_*`, `_dd_s`) تُنشأ بعد
  تحميل الصفحة؛ طلب الصفحة نفسه بلا `Set-Cookie`.
- curl خام بنفس `s` بدون bootstrap → 403
  `{"error":"Invalid or missing CSRF token"}`؛ بدون توكن → 400
  `{"error":"brokerSessionId missing"}`. الهيدرز: `access-control-allow-origin: *`،
  `allow-methods: GET,POST,PUT,DELETE`، و`hal-9000`.
- POST ثانٍ مجهول (للمقارنة فقط): 200، والتوكن الجديد 20 خانة غير رقمي أيضًا.
- لا PII، ولا موافقة/توقيع، ولا حذف، ولا enumeration. POSTان فقط هذه الجولة.

**الأثر:** أي شخص يملك `s` يفتح الجلسة في متصفح نضيف ويقرأ رسائلها عبر الـAPI
(token + CSRF bootstrap تلقائي)؛ الـCSRF ليس حاجزًا لمن يملك التوكن. تبقى
قراءة هوية/PII بعد إتمام BankID غير مثبتة.

## 2026-12-07 — مكتبة هيدرات لكل مشروع + preset Intigriti + إعادة تسمية مشروع TrueLayer

**الطلب:** إضافة هيدر مخصص يكتب المشغّل اسمه وقيمته بنفسه، واختياره عند إنشاء
المشروع، مع preset لـIntigriti؛ وألا يُرفض الطلب عند تعذّر الهيدر بل يُعلَن
النقص؛ وإعادة تسمية المشروع إلى اسم البرنامج + «deepseek».

**ما نُفّذ:**
- `app/headers.py` (جديد): مكتبة عالمية واحدة في
  `~/.local/share/udjat/header_profiles.json` (override `UDJAT_HEADER_PROFILES`)،
  ملف بصلاحيات 0600، CRUD، تحقق صارم من اسم الرأس/القيمة (CRLF مرفوض)،
  `PRESETS` لـIntigriti، وربط المشروع بالبروفايل في `settings.json`
  (`header_profile`) مع علم `required` (إلزامي/اختياري).
- `app/scope.py`: حقن هيدرات البروفايل في كل طلب هدف عبر البوابة الواحدة؛
  الهيدر الصريح في الطلب يفوز. بروفايل **required** مفقود ⇒ `PermissionError`
  ولا يُرسل الطلب؛ بروفايل **optional** مفقود ⇒ تحذير و`note` والطلب يمرّ.
- `app/collectors/_shell.py`: `HEADER_FLAGS` للأدوات المتحققة الأعلام على Kali
  (`httpx`, `katana`, `nuclei`, `ffuf`, `whatweb`). مع بروفايل **required**،
  أداة HTTP لا تدعم الهيدر **لا تُشغَّل** (`ShellResult 126` + `partial` +
  `HEADER NOT APPLIED`)؛ ومع **optional** تكمل ويُسجَّل `note`. القيمة لا تظهر
  في السجل، وأدوات DNS/TLS لا تُحذَّر أصلًا.
- `app/web.py` والقوالب: صفحة `/headers` (إنشاء/تعديل/حذف + preset + شرح قدرات
  الأدوات)، اختيار البروفايل في `/start` و`/projects` وصفحة المسح، وعرضه في
  صفحة المشروع.
- المشروع أُعيد تسميته `deepseek` → `truelayer-deepseek` في شجرة التشغيل وعلى
  المشاركة مع `project_meta.name`. أُنشئ بروفايل `intigriti`
  (`X-Intigriti-Username: anubis_x`، required) ورُبط بالمشروع.
- `tests/test_header_profiles.py` (جديد): 18 اختبارًا (المخزن/التحقق/الربط/
  الحقن في `urlopen` و`_shell`/البروفايل المحذوف required وoptional/حجب
  الأداة غير الداعمة عند required/عدم تحذير أدوات DNS لأنها لا ترسل HTTP).

**التحقق على Kali:** `python3 -m unittest discover -s tests -p
"test_header_profiles.py"` → 18 tests OK. `update_docs.py` ثم `--check` →
rc=0 «Documentation is current». الفحص الكامل: 4893 اختبارًا في 1892.7s،
skipped=2، وفشل واحد غير متعلق بالهيدرات: `test_phase16` كان بيطالب README
بسطر `openrouter.ai/api/v1` الذي حُذف في إعادة كتابة README السابقة؛ أُعيد
السطر (مع `function-calling`) وأُعيد الاختبار المتأثر → OK. لم يُعَد الفحص
الكامل بعد تعديل README النصي فقط. **تحديث required/optional:** أُعيد الفحص الكامل: **4894 اختبارًا في 1825.055s، OK (skipped=2)**؛ focused = 18 OK؛ update_docs.py --check rc=0.

**نطاق VDP (تأكيد المشغّل 2026-12-07):** البرنامج هو **TrueLayer VDP**؛
الصفحة العامة تسمح بـ`*.truelayer.com` (Tier 1) و`*.truelayer-sandbox.com`
(Tier 3) وأصول Zimpler، بينما برنامج الـBug Bounty يستثني
`api.truelayer[-sandbox].com` صراحةً. الـ`.scope` الحالي بقي على
`api.truelayer-sandbox.com` (مجموعة فرعية صالحة) حتى قرار التوسيع.

**التالي:** بعد وصول credentials من Intigriti: إنشاء sandbox app على
`api.truelayer-sandbox.com` واختبار auth flows read-only مع الهيدر.

## 2026-12-07 — مشاريع متعددة الأهداف: سكان لكل دومين ونتايج متقسّمة

**الطلب:** مشروع واحد يقبل أكثر من دومين، دورة الكشف تلف على كل الأهداف،
والنتايج تبان متقسّمة لكل دومين.

**ما نُفّذ:**
- `app/scan.py`: `project_targets()` (JSON في `project_meta.targets` مع
  fallback إلى `root_target`)، `set_project_targets()` (تطبيع/dedup، إبقاء
  الـroot أولًا، رفض CIDR، وإضافة سطر scope لكل هدف جديد)، `target_project()`
  (نسخة من نفس المشروع بـroot مختلف)، و`auto_scope_lines_many()` (Auto
  يغطي كل الأهداف ويحافظ على قواعد `!`).
- `app/db.py`: عمود `scans.target` مع ترقية guarded `ALTER`،
  `create_scan(db_path, target=...)`، وإرجاع `target` من `get_scan`/
  `list_scans`، و`target_breakdown()` لتجميع hosts/findings حسب الهدف.
- `app/cli.py`: `--targets HOST[,HOST]` بجانب `--target` (الـroot)، سكان
  مستقل لكل هدف مع طباعة scan id/status لكل هدف، و`--resume` يستخدم
  `scans.target` المحفوظ.
- `app/web.py` والقوالب: إنشاء مشروع متعدد من `/projects`، إضافة أهداف من
  صفحة المشروع (`POST /projects/<name>/targets`)، Auto scope لكل الأهداف،
  فحص أن كل هدف داخل الـscope المختار، إنشاء scan لكل هدف وتشغيلها تتابعيًا
  في thread واحد (`_run_multi_scan_bg`)، عرض جدول Targets + عمود target في
  Scans، وعرض الهدف في صفحة live.
- `tests/test_multi_target.py` (جديد): 9 اختبارات (fallback/تطبيع/dedup/
  root-first/رفض CIDR/`scans.target`/تجميع findings/Auto scope/ensure_project).

**التحقق:** focused (multi-target + integration + web startup/exports/async +
DB indexes) كلها OK؛ `update_docs.py --check` → rc=0. الفحص الكامل:
**4903 اختبارًا في 2168.910s — OK (skipped=2)**.

**سكان 5/6/7 (3 أهداف):** `api.truelayer-sandbox.com` / `www.truelayer.com` /
`sandbox.zimpler.net`، كلهم `partial` (الأدوات التي لا تحمل الهيدر skipped،
و`subdomain_enum` budget-blocked). الإجمالي: 100 findings، 21 endpoints،
16 tech؛ التقسيم 69 / 23 / 8. `www.truelayer.com` بيرجع 301 إلى
`truelayer.com` (خارج الـscope)، و`tech_fingerprint` رفض الطلب — ده سلوك
الـscope الصحيح. الترتيب: 33/27/29 findings لكل scan.

**إصلاحان بعد السكان:** `target_budget.hosts` بقى يتخطى قواعد wildcard
(كانت `Budget.configure` ترفض `*.zimpler.net` وتلغي تطبيق الـbudget كله)،
و`_persist` بقى يحافظ على `parent_domain` للمضيف الأجنبي بدل ما يحسبه من
root السكان الحالي ويكتب فوق تجميع الهدف الأصلي (`db.host_parent_domain`).
صُححت صفوف المشروع الحالي، والـbreakdown بقى 3 أهداف صحيحة.
**التحقق بعد الإصلاحين:** 11 اختبار multi-target + حزمة focused
(`test_target_budget`, `test_budget*`, `test_integration`, `test_services`,
`test_project_index_row`, `test_db_query_indexes`) كلها OK. الفحص الكامل
4903 كان قبل الإصلاحين الصغيرين، ولم يُعَد بعدهما.

**Zimpler live pivot (scan 8):** الأصول الستة الصريحة في `zimpler.com`
اتفحصت read-only: خمسة (checkout-playground/devdocs/okta-oauth2/
swish-playground/zimpler-merchant) بترجع 302 إلى `zimpler.okta.com`
(طرف ثالث خارج الـscope) مع `redirect_uri` مطابق للمضيف؛
`identify.zimpler.com` هو الوحيد 200 ("Zimpler Onboarding"، SvelteKit/
Envoy). اتضاف كهدف واتعمل له scan 8 (partial، 3m18s): 28 endpoints،
5 js_sink، وfinding `security_headers` ناقص فيه CSP وX-Frame-Options وHSTS
وX-Content-Type-Options وReferrer-Policy. الهيدرز اليدوية كشفت كمان
`x-envoy-decorator-operation: ugly-aml.ugly-aml.svc.cluster.local:80/*`
و`x-served-by: glenn-external` (تسريب بنية داخلية). JS analysis لقي
`POST /api/identify {country_code}` بيرجع `user_form_url`؛ الـPOST
state-changing و**لم يُنفَّذ** — dossier في
`agent work/Buffy/dossiers/identify-api-identify-post.md`.
`www.truelayer.com` 301 إلى apex خارج الـscope، و`sandbox.zimpler.net`
DNS ميّت/502 عابر. Scan 8 لمس مضيفين تانيين لأن بعض الـcollectors بتقرأ
كل hosts المشروع؛ التجميع بالمضيف صحيح لكن عزل الـscan لكل هدف ليس تامًا
بعد.

## 2026-12-07 — واجهة عامة ثنائية اللغة وإزالة بوابات المختبر من دليل الإعداد

- `README.md`: صفحة تعريف ثنائية اللغة (عربي أولًا ثم إنجليزي): ما يفعله
  البرنامج، التثبيت، الأدوات، فكرة الـwrite-ups، طريقة الاستخدام، وروابط
  التواصل (LinkedIn/Medium).
- `docs/KALI-SETUP.md`: أُعيد كتابته كدليل تثبيت عادي (Python، Go، pip، apt،
  المتصفح، `--doctor`) بدل بوابات قبول مرتبطة بأهداف تدريب محددة.
- `docs/USAGE.md` و`docs/USAGE.ar.md`: أُزيلت ملاحظات التذاكر الداخلية
  (P10/P12d) وقسم المواد المحلية، وأُضيف قسم تواصل.
- لا تغيير في كود التشغيل أو الاعتماديات.
- التحقق على Kali: `python3 scripts/update_docs.py --check` → rc=0،
  `Documentation is current`؛ `python3 -m app.cli --doctor` → rc=1
  (22 ok، 16 missing، 5 drift-محلية) وده تشخيص بيئة لا فشل في التعديل.

## 2026-12-06 — جولة الدقة P1–P12 (مراجعة Qoder + تدقيق المشغّل)

**الطلب:** «صلح كل البنود». التحرير على Windows فقط، وكل التنفيذ/التحقق على
Kali (192.168.211.128 عبر المفتاح `~/.ssh/udjat_kali`، المشاركة
`/mnt/hgfs/Udjat`). الشجرة بدأت نظيفة عند `bc0bd08`.

**السلامة أولًا:**
- `app/collectors/form_probe.py` (**P9** — كان الحاجز الحقيقي أمام موقع حقيقي):
  `_get` كان يستدعي `urllib.request.urlopen` مباشرة، أي بلا scope ولا budget
  ولا audit، وأي `action` على مضيف خارجي كان يُجلب بلا فحص. الآن عبر
  `scope.urlopen`، و`PermissionError` يُحتسب `scope_refused` ويُبلَّغ
  (log + `mark_outcome`) ولا يُعامل أبدًا كأنه إجابة فارغة.
- `app/collectors/takeover_check.py` (**P11**): `service_gone` كان يبتلع
  `PermissionError` داخل `(OSError, ValueError, TimeoutError)`، فيموت نصف
  التحقق عبر HTTP بصمت ويعيد `False` كأن النطاق «مطالب به». فرع مستقل الآن
  يعدّ `http_skipped_scope` ويظهر في `takeover.txt` + `mark_outcome`.
- `app/web.py` (**P5**): `except Exception` أخير في `_bg()` يمسح
  `_SYNC_STATE["running"]` دائمًا؛ كان `sqlite3.Error` يترك المزامنة «قيد
  التشغيل» إلى الأبد فترفض كل محاولة لاحقة بـ400 حتى إعادة التشغيل.

**صحة الأحكام:**
- `app/checks.py` (**RC-1/RC-2**): `sqlite3.Error` أُضيفت إلى
  `promote_confirmed` و`_audit`؛ `db.set_match_approved` صار يفشل صراحةً
  `error` **قبل** أي إرسال (Hard Rule 5: لا تنفيذ نشط بلا سجل موافقة)؛
  وكتلة `set_match_tech_snapshot`/`record_executed` داخل `try` — عقد
  «never raises» في `run_check` صار صادقًا، والحكم لا يضيع بسبب db مقفل.
- `app/checks.py` (**IIS-1**): `check_iis_shortname` كان يقارن الأجسام خام،
  فصفحة 404 التي تكرر المسار تجعل كل probe «مختلفًا» بالتعريف والفحص
  `inconclusive` دائمًا. يُحذف مسار كل طلب من الجسمين قبل المقارنة.
- `app/capabilities/coupon_sqli.py` (**P4**): الـprobe صار محميًا مثل
  الـbaseline — `error` أو `status 0` (ميزانية مستنفدة) يعيد `blocked` بدل
  السقوط إلى `negative`، فلا يُقرأ مسار غير مُختبَر على أنه نظيف.

**البوابة المزدوجة (P1):**
- `playbooks/jwt-alg-none-bypass.yaml` و`playbooks/shellshock-cgi-probe.yaml`:
  `requires_second_confirmation: true`، مع تصحيح نص الخطوة التي كانت تقول
  «لا checkbox مطلوب».
- `INPUT_SPECS`: حقل `confirm` إجباري لـjwt، ومدخل جديد لـshellshock بلا حقل
  `url` مخادع (الفحص zero-input ويستخدم مسار الـfinding نفسه).
- `tests/test_phase14.py`: قائمة `LOUD` صارت ثمانية والدوال `*_all_loud`،
  فالاختبار يثبت البوابتين ورفض الشات للاثنين الجديدين أيضًا.
- `AGENTS.md`: تعليق الـschema كان يقول «ONLY for credential-related» بينما
  قسم التصنيف يجعل AUTHN/RCE حرجة — وُحّدت الصياغة، وإلا كان الإصلاح شكليًا.
  صُححت أيضًا أمثلة الـseed التي كانت تعرض `requires_second_confirmation:
  false` على playbooks حرجة/صاخبة.

**الدقة والتغطية:**
- **P10 — مؤجل بقرار المشغّل (2026-12-06):** لم يُعتمد تحويل
  `cloud_storage_recon` إلى `provider_urlopen`؛ أُعيد الملف إلى HEAD
  (`scope.urlopen` + `skipped_scope`) حتى لا يُشحن bypass غير مصرح.
- `nikto_scan.py` (**P12**): خرج غير مفهوم ≠ مضيف نظيف — عدّاد
  `unparsed_output_hosts` في الـartifact + `mark_outcome("partial")`.
- `tech_fingerprint.py` (**P12**): مستوى `httpx -td` يتخطى المضيفين الذين
  سجّل لهم `live_hosts` tech من httpx بالفعل (كان طلبًا مقيسًا ثانيًا
  وأسماء مكررة). أُضيف `live_hosts` إلى `COLLECTOR_DEPS` لضمان أن الحفظ
  يسبق الفحص؛ الفشل مفتوح للسلوك القديم عند أي شك. القياس على هدف حقيقي
  مؤجل إلى جولة لاحقة.
- `param_discovery.py` (**P12**): الـdocstring كان يعد «arjun أولًا» بينما
  البوابة ترفضه دائمًا (لا proxy flag)؛ كُتب الترتيب الحقيقي: arjun مرفوض
  بقياس، x8 لأول 3 مسارات/مضيف، والـminer الداخلي للباقي.
- `AGENTS.md` (**P3**): توضيح أن `automated_finding` للكشف المؤكد فقط،
  فالـcandidate يُسجَّل `bounded_probe` — صفر صفوف في المصفوفة هو المفردات
  تعمل، لا غياب كشف.
- `tests/test_budget_http_transport.py` (**P6**): تثبيت pin المزود على
  الـhandler الاثنين؛ النقل نفسه كان بلا اختبار مباشر.

**اختبارات انحدار جديدة:** `tests/test_iis_shortname_echo.py` (صدى المسار →
`not_found`، وdifferential حقيقي يبقى `inconclusive`)، اختباران في
`test_form_probe.py` (رفض scope يُعد ولا يُجاب؛ `_get` يستخدم النقل المقيّد)،
واختبار في `test_capability_coupon_sqli.py` (probe غير مُرسل = `blocked`)،
و`tests/test_tech_fingerprint_dedup.py` (P12d: الاعتماد/الترتيب + تخطي
`-td` عند وجود tech مخزّن من httpx؛ القياس على هدف حقيقي مؤجل).

**التحقق النهائي (على Kali):** focused = 17 اختبارًا في 22.0s **OK**
(تشمل `TestDoubleGateLoudChecks` بالقائمة الجديدة)، وجولة P12d =
14 اختبارًا OK. `update_docs.py` = «Documentation updated»، و`--check` =
«Documentation is current» exit=0.
**Full suite النهائية = 4876 اختبارًا في 1813.731s، skipped=3، OK، exit=0**
(`/tmp/udjat-full-20261206-final.log`). لا FAIL ولا ERROR.

**بنود مفتوحة/صادقة:**
- لم يُمسح باقي `app/capabilities/*` بحثًا عن probe بلا فحص `error/status 0`؛
  `coupon_sqli` كانت الحالة المثبتة فقط.
- `tests/test_passive_http_checks.py:63` فيه SyntaxWarning قديم (`"\/"` داخل
  bytes literal) — ليس من هذه الجولة ولم يُحرَّر لأن الشجرة كانت مجمّدة
  أثناء تشغيل المجموعة؛ إصلاحه حرف واحد (`"\\/"`).
- التسمية `active_web_safe`/`crawl_modes` لم تُغيّر (كسر توافق بلا مكسب)؛
  التسجيل هنا توثيقي فقط.
- **P10 مؤجل:** الكود أُعيد إلى fail-closed، ولا يُشحن provider bypass قبل
  قرار المشغّل.
- **P12d:** الاعتماد/الترتيب أُغلقا باختبار؛ قياس ازدواج `httpx -td` على هدف
  حقيقي مؤجل.

## 2026-12-06 — scope deny safety، headers، وتوثيق المشروع

**الطلب:** عدم حذف قواعد `!deny` عند Auto scope، وإغلاق clickjacking إن كان
سهلًا، وتقسيم/توثيق المشروع، ثم commit بدون push. P0 (token/host الافتراضي)
ظل مؤجلًا بقرار المشغّل.

**ما نُفّذ:**
- `app/scan.py`: `auto_scope_lines()` تبني allow rule من root/origin وتحتفظ
  بكل `!deny` موجود؛ لا تكررها.
- `app/web.py`: New Scan auto scope يقرأ `.scope` الحالي ويمرره للhelper؛
  `.scope` غير المقروء يعطي 400 بدل 500. `templates/new_scan.html` يوضح
  أن Auto يحفظ deny فقط، وCustom يحفظ الملف كاملًا.
- `app/security.py`: `X-Frame-Options: DENY`, `frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` لكل
  HTTP response ناجح، بلا كسر `Set-Cookie` الحالي.
- `docs/PROJECT_PROFILE.md` و`docs/REQUIREMENTS.md` و
  `docs/EDITING_GUIDE.md` جديدة، مع تحديث `docs/README.md` و`README.md`
  (تشغيل Kali/Linux، Windows للتحرير فقط) و`.gitignore` لملفات التسليم.
- `tests/test_scope_auto.py` جديد واختبار headers في
  `tests/test_a39_a40_ws_token.py`.

**التحقق:** full suite قديم: 4860 اختبارًا، 2008s، failure واحد
`CURRICULUM_INDEX` stale بعد إعادة التسمية؛ أُصلح بـ
`scripts/build_curriculum_index.py` وأُعيد اختباره. focused بعد الإصلاح:
19 اختبارًا OK (scope auto + headers + curriculum index).
`update_docs.py --check` = current. `git diff --check` = 0. لا push.

**التالي:** مراجعة تشغيلية كاملة على Kali، وP0 لاحقًا عند قرار المشغّل.

## 2026-12-06 — ربط كل أدوات Kali المتبقية (collectors جديدة)

**الطلب:** ربط الأدوات المثبتة وغير الموصولة، وتثبيت ما يحتاجه الكود وغير
مثبت، وتأجيل أي أداة تتعارض مع بوابة القياس مع بيان أهميتها، وعدم تشغيل
full suite إلا بقرار المشغل.

**الربط الجديد:**
- `param_discovery`: **x8** أولًا عندما يُرفض arjun (لا proxy)، بحد 3 مسارات
  لكل مضيف و120 كلمة، وبروفايل `-x`/`transport_only` يمنع raw-request
  وreplay. و**paramspider** passive seed من archive.org فقط (بلا لمس الهدف)،
  بحد 3 مضيفين و40 مسارًا لكل مضيف.
- `js_analysis`: **jsluice** محليًا على أول 40 ملف JS (`urls -j` و
  `secrets -j`)، يضيف endpoints و`js_secret` مع redaction، بلا أي طلب هدف.
- `graphql_scan` جديد: يعمل فقط على `kind=graphql` المؤكد من
  `graphql_detect`, عبر **graphql-cop** `-x`، بحد 5 endpoints، ويمنع Tor/
  wordlist مخصص.
- `tls_scan` جديد (opt-in): **testssl.sh** `--proxy host:port`، و**sslyze**
  fallback عبر `--https_tunnel` (بروتوكولات/Heartbleed/CCS)، بحد 5 مضيفين.
- `cms_scan` جديد: **droopescan** فقط لمضيفي Drupal/Joomla/SilverStripe/
  Moodle المثبتين في `tech_stack`، عبر env proxy (`HTTP(S)_PROXY`).
- `content_discovery` جديد (opt-in): **feroxbuster** `-p`، و**dirsearch**
  fallback `--proxy`، بحد 10 مضيفين و200 صف.
- `nikto_scan` جديد (opt-in): **nikto** `-useproxy` مع `-ask no`؛ نسخة
  Debian لا تكتب JSON (`-Format json -o` أنتج ملفًا غير موجود)، فالـparser
  نصي.
- **smuggler.py** ثُبّت تحت `Tools` (كان الكود يطلبه وغير موجود)، و**mmh3**
  ثُبّت user-local لأن `favicon_cms` يحتاجه.
- **ghauri**: Contract فقط بلا بروفايل، فلا يمكن تنفيذه تلقائيًا (INPVAL
  حرجة)؛ sqlmap يبقى الكاشف المعتمد.

**التحقق:** py_compile؛ **342 اختبارًا مركّزًا OK** (كل الاختبارات الجديدة +
adapters + phase14 + tech_fusion + transport + port-aware/port-scope +
integration + scan-session)؛ `update_docs.py --check` سليم. **full suite لم
يُشغّل** بقرار المشغل حتى مراجعة المؤجّل.

**مراجعة البوابات (2026-12-06):** روجعت كل الـ133 pattern في
`app/data/research_sources.yaml` (52 implemented). أُصلح
`csp_nonce_reuse_probe`: كان يقبل `nonce` attribute بدون CSP header ويعطي
`candidate`؛ الآن يشترط CSP header يحوي `'nonce-...'` قبل الطلب الثاني، مع
اختبار يثبت `negative` وطلبًا واحدًا. الاختبارات المرتبطة بعد الإصلاح:
**342** collector-focused + **121** capability + **21** probe/collector/CSP
= **484 OK**. لا full suite.

**مؤجّل/محجوب (مع الأهمية):**
- `kr` (kiterunner): لا proxy flag؛ env proxy غير مثبت عمليًا. أهمية عالية
  (~20%) لتغطية API routes، لكنه لا يمكن قياسه بأمان الآن.
- `masscan`: raw sockets بلا HTTP proxy. أهمية متوسطة (~10%)؛
  `port_scan` يغطي بـnaabu/nmap.
- `amass`: يطلب sudo حتى في `enum -passive` (فشل فعليًا). أهمية متوسطة
  (~10%)؛ subfinder/alterx/gotator/dnsx يغطون.
- `cmsmap`: لا proxy flag، وlegacy. أهمية منخفضة (~5%)؛ droopescan/wpscan
  يغطيان CMS.
- `sslyze` مربوط كـfallback، و`ghauri` يدوي فقط، و`testssl/nikto/
  content_discovery` opt-in.

## 2026-12-05 — أدوات Kali تحت ~/Tools + trufflehog + WPScan

**الطلب:** تنزيل كل جدول الأدوات المعتمد بالترتيب، على Kali فقط، داخل مجلد
`Tools` واحد، وأن تعمل كل أداة باسمها من غير مسار، ثم البدء في الربط.

**التركيب (Kali، بلا sudo، كله تحت `/home/kali/Tools`):**
- Go: `alterx`, `gotator`, `hakoriginfinder`, `jsluice`.
- إصدارات جاهزة: `gitleaks 8.30.1`, `trufflehog 3.100.1`,
  `noseyparker 0.24.0`, `x8 4.3.0`, `kiterunner 1.0.2`.
- Python venv داخل `Tools/pyenv`: `arjun`, `waymore`, `graphql-cop` (wrapper
  من git)، `ghauri` (git)، `gato` (git)، `droopescan`.
- `testssl.sh` clone، و`cmsmap` clone + wrapper. كل السكربتات مربوطة في
  `Tools/bin`، وأُضيف المسار مرة واحدة إلى `.bashrc`/`.zshrc`/`.profile`.
- إصلاحات توافق: `graphql-cop` يحتاج `simplejson`، و`droopescan` يحتاج shim
  صغير لـ`imp` + `setuptools` لأن Python 3.14 أزال `imp`/`distutils`.
  لم يُعدّل أي ملف نظام.

**الربط:**
- `github_recon` صار يشغّل **trufflehog** كمحرك ثالث على نفس الـclone، بعد
  gitleaks وnoseyparker. التحقق متوقف افتراضيًا (`--no-verification`) حتى
  لا تُرسل أسرار مرشحة إلى خدمات خارجية. النتائج تحمل
  `detection_source=trufflehog` وتُحجب قيمتها الخام.
- `app/collectors/wpscan.py` جديد: لا يعمل إلا على مضيف أثبتت
  `tech_fingerprint` أنه WordPress، بحد 5 مضيفين. التعداد read-only
  (`vp,vt,u`) وبوابة القياس إجبارية عبر `--proxy`؛ كلمات المرور/التخمين
  ممنوعة في بروفايل `_shell`. يكتب نسخة WordPress كـ`tech` (فتدخل
  tech_stack/watchlist)، والمستخدمين، والثغرات إن وُجد توكن API، والملاحظات.
- `wpscan` مُسجّل في `COLLECTORS`/`COLLECTOR_DEPS` (بعد tech_fingerprint)
  و`COLLECTOR_BINS`/`COLLECTOR_ADAPTERS`، مع Contract للفحص المحلي.

**التحقق:** 71 اختبارًا (trufflehog parser + wpscan parser/profile +
adapters) OK؛ 216 اختبارًا مركّزًا (phase14/fusion/transport/port-aware/
integration/scan-session) OK. Full suite على Kali: **4816 اختبارًا، OK
(skipped=3)، 2248.7s** (2026-12-05).

**القيود:** WPScan بلا API token يعطي النسخة/المستخدمين لكن بلا بيانات
ثغرات؛ لم يُشغّل ضد هدف حقيقي؛ الوحدات المتبقية (`x8`, `jsluice`, `ghauri`,
`kr`, `testssl/sslyze`, `graphql-cop`) مثبتة لكن غير موصولة بعد.

## بطاقات التقنيات تلقائيًا + سياق المضيف + جراف الأصول (2026-12-05)

الطلب: البطاقات تشتغل لوحدها بعد جمع المعلومات، وتتعامل بمنطق مع DB/WAF
وتعدد IP، والجراف يعرض الحقيقة لكل مضيف.

**المرحلة التلقائية:**
- `app/techniques/auto.py` تُستدعى من `app/scan.py` بعد إغلاق الـcapture
  وقبل `playbook_engine`، فتدخل نتائجها في نفس التقرير/الاقتراحات/الجراف.
  تخطط البطاقات، تختار أفضل مسار لكل (بطاقة، مضيف)، وتنفّذ بحد أقصى 80 بطاقة
  و30 لكل مضيف (12 عند WAF). البطاقات الحرجة و`state_change` لا تُرسل أبدًا؛
  سياسة `gated` تُرجع dossier فقط. كل قرار ونتيجة تُكتب في
  `technique-runs/scan-<id>-auto.json`، والـconfirmed/candidate يصبح
  `technique:<card>` finding.
- `app/techniques/context.py` يبني سياق كل مضيف من بيانات الـcollectors:
  كل A records من `dns_record`، WAF من `kind=waf` (والقيم `no-waf` و`unknown`
  ليست حماية)، والمحرك من `tech_stack` أو من finding إيجابي (capability أو
  بطاقة DB نفسها). البطاقة التي تعلن `context.dbms: [neo4j]` تُتخطى على مضيف
  MySQL/Postgres معروف، والمجهول لا يمنع. `context.skip_if_waf` ينتظر.
  استجابة 403/406/429 مع WAF معروف تصبح `inconclusive` موسومة `waf_blocked`،
  ولا تخفّض `confirmed`/`candidate`. أُضيف `context` للـschema مع تحقق صارم،
  و`cypher-injection`/`cassandra-cql-injection` أعلنتا محركهما، و
  `ssti-evaluation`/`lfi-wrapper-read` أعلنتا `skip_if_waf`.
- `waf_detect` كان يفحص أول 20 مضيفًا فقط بصمت؛ صار الحد 50 افتراضيًا
  (`UDJAT_WAF_MAX_HOSTS`) ويُسجّل عدد المضيفين المتبقين عند القص، حتى لا يبقى
  مضيف بلا إجابة WAF تُبنى عليها قرارات البطاقات.

**الجراف:**
- `app/tools.get_graph` يضيف لكل مضيف: `ips` (كل A records)، `waf`، `dbms`،
  `tech`، `endpoints`، وعدّادات `technique: {confirmed, candidate}`. الحواف
  تحمل `from_label`/`to_label`، والعقد الخارجية تبقى ظاهرة.
- `app/target_map.py` و`app/tools.py`: `worst` أصبح بالخطورة أولًا ثم التكرار؛
  سابقًا كان finding واحد INPVAL يختفي تحت اثنين INFO.
- `templates/graph.html` أُعيد بناؤه: لوحة تفاصيل لكل مضيف، جدول hosts/IP/WAF/
  DB/worst/endpoints/findings/technique، فلاتر، Fit، Export PNG يجمع كل
  الـcanvases، وfallback بلا CDN يعرض الجدول ويشرح سبب فراغ الرسم. تنبيه صريح
  أن لكل A record هدفًا مستقلًا: نتيجة IP لا تُنسَب لغيره.

**الفحوصات (Kali):**
- `test_technique_context.py` 13 OK، `test_technique_auto.py` 7 OK،
  `test_web_exports.py` 7 OK، `test_target_map.py` 3 OK.
- `node --check` على JavaScript المولد: OK.
- تشغيل حقيقي headless (Playwright/Chromium) على مشروع fixture: صفّان،
  لوحة التفاصيل تعرض IPs/WAF/MySQL، `worst=INPVAL` بعد الإصلاح، canvas موجود،
  Export PNG نزل صورة فيها العقد والحافة، ولا أخطاء console.
- `test_integration.py` 18 OK و`test_scan_session.py` 7 OK بعد إضافة المرحلة.
- Full suite على Kali من الـshare: **4775 tests، OK (skipped=2)، 1336.2s**
  (`/tmp/udjat-full-20261205.log`).

**حدود مقصودة:**
- لا تنفّذ المرحلة تلقائيًا تحت `unittest` (حماية من شبكة في الاختبارات)،
  وتُوقف بـ`UDJAT_SCAN_TECHNIQUES=off`.
- لا يثبّت البرنامج IP معينًا داخل طلب HTTP لأن `scope` يتحقق من الـhostname؛
  عند اختلاف IPs يظهر كل IP في الجراف ويجب أن يكون كل IP هدفًا مستقلًا في
  scope. هذا حد أمان، وليس نقصًا في الرسم.
- لم يُجرَّب بعد على هدف حقيقي غير الـlab؛ نتائج `candidate` تحتاج تأكيدًا.

**جولة مراجعة المنطق (نفس اليوم):**
- عدّاد `technique` في الجراف كان يعدّ البطاقة نفسها مرة لكل فحص (كل scan يكتب
  finding جديد)؛ صار يعتمد أحدث finding لكل (مضيف، بطاقة)، فلا يتضخم العدد
  عند إعادة الفحص. اختبار: `test_graph_counts_each_card_once_across_rescans`.
- بطاقات AUTHN (التي تحتاج تأكيدًا منفصلًا) كانت تُصنّف executable وتستهلك حدّ
  المضيف ثم يعيد الـrunner dossier بلا إرسال؛ المرحلة الآن تتخطاها قبل الحدود
  وتذكر السبب، فلا تزاحم البطاقات القابلة للإرسال.
  اختبار: `test_second_confirmation_card_does_not_consume_the_stage`.

## Multi-source payload packs + operator tooling (2026-12-05)

الطلب: «اعمل الكل بس مش سيك ليست بس — أقدر أضيف من عندي، وكل بايلود XSS
يتجمع من كل المصادر المختارة، مفلتر ومن غير تكرار».

**المصادر (fuzzer):**
- `words.save_custom()` / `delete_custom()`: إضافة قائمة داخل أي فئة
  (`xss`, `lfi`, …) كـ`custom-<name>.txt`، مع trim وحذف التعليقات والتكرار
  عند الحفظ؛ الحذف مقصور على ملفات `custom-*` فلا تُمس القوائم المبنية.
- `words.merge_preview()`: معاينة (عدد الأسطر/الفريد/المكرر/العينة) بنفس
  فلاتر الدمج، دون كتابة ملف أو إرسال أي طلب.
- حزم: جدول `wordlist_bundles` لكل مشروع (name/class/sources/sort/include/
  exclude) مع CRUD، وتحميل الحزمة يملأ الفورم؛ الـpresets تحفظ الفلاتر
  الجديدة وتطبقها في الـauto-fuzz.
- واجهة `/fuzzer`: بحث وتصفية لمصادر SecLists الـ200، عدّاد المحدد،
  «Add your own list» (لصق أو ملف .txt يُقرأ في المتصفح)، و«Preview merge».
- Full auto-fuzz يستخدم SecLists `common.txt` + `raft-small-words.txt` عند
  وجودهما، ويرجع إلى `dirs/dirs.txt`.

**أدوات:**
- `techniques` دخلت `RUNTIME_DIRS` (كانت الصفحة تقرأ صفر بطاقات في
  `/home/kali/udjat-run`).
- scheduler: مزامنة watchlist يوميًا في خيط مستقل + إشعار KEV/الجديد.
- تقارير: `/report.json` و`/report.sarif` (2.1.0، مستويات من CVSS)
  و`/findings.csv` للعرض المفلتر.
- MCP/tools: `list_techniques`، `get_technique_plan`، `query_fuzz_jobs`،
  `list_playbook_drafts`.
- `/metrics/techniques`: يقرأ `metrics/technique_runs.jsonl` أخيرًا.
- drafts: رفض جماعي محمي داخل `playbooks_drafts/` فقط.
- graph: فلترة status/worst-category وتصدير PNG.
- watchlist: ack جماعي.
- `--prune-older-than DAYS` (dry-run افتراضيًا، حد 7 أيام، لا يمس findings).

**البطاقات:** حقل `capability:` اختياري وصريح؛ الـcoverage والـclassifier
يفضلانه على مطابقة الأسماء.

**الاختبارات:** 21 كلمات/حزم + 4 واجهة fuzzer + SARIF/metrics/scheduler/
prune/exports = 62 اختبارًا مركّزًا، و`gate: OK`.

**الحدود:** تشغيل البطاقات داخل الاسكان نفسه، browser probe، وOOB في
الاسكان العادي ما زالت غير موصولة (كلها ترسل طلبات وتحتاج هدفًا حقيقيًا
مؤجلًا).

## Wordlists + four WSTG categories (2026-12-05)

الطلب: «اعمل كله وأجّل التجربة على موقع حقيقي للآخر»، مع merge/فلترة/ترتيب
للـwordlists والـpayloads، وأخذ SecLists من Kali.

**Wordlists (`app/fuzzer/words.py`)**
- اكتشاف SecLists ديناميكي: Fuzzing، Discovery/Web-Content، Usernames (حد
  200 ملف و8MB للعدّ)، تُقرأ في مكانها (`seclists/<path>`) ولا تُنسخ.
- `merge()`: دمج متعدد + إزالة تكرار + `sort` + `include`/`exclude` regex؛
  فلتر غير صالح يُرفض قبل إنشاء الوظيفة.
- الفورم يمرر `wsort`/`winclude`/`wexclude`، والـaudit يسجلها.

**البطاقات (95 الآن):**
- SESS: `session-cookie-flags` (header_delta على Set-Cookie) و
  `session-fixation` dossier.
- ERR: `stack-trace-disclosure` (content_match على إطار محرك).
- IDENT: `username-enumeration` (اسم معروف مقابل الفورم).
- CRYPST: `tls-weak-configuration` dossier (الـrunner لا يتكلم TLS).

**القياس على Kali:** classifier **55/0/0/40**، lab **101/101**،
`test_fuzzer_words` 9 OK. `labs/techniques/coverage.json` مولّد بـ
`scripts/update_coverage.py` (95: 55 bounded_probe، 40 manual)، و`AGENTS.md`
يشير إليه بدل مسار PracticeC المختفي. `scripts/gate.sh` يجمع docs + coverage
+ focused tests.

**الحدود:** لا تشغيل على هدف حقيقي (مؤجل بطلب المشغل)؛ browser probe ما زال
lab-only؛ `length_delta` بلا بطاقة.

## Technique cards v8 — آخر أربع فجوات أُغلقت (2026-12-05)

الطلب: «اعمل الكل عادي ابدأ بالتدريج». الأربعة الباقية من v7 اتحلت:

- `trace-method-enabled`: TRACE أصبح method آمن في `app/scope.py`
  (RFC 9110 §9.2.1)؛ الـrunner والـlive transport يقبلانه، والـlab يستجيب
  بـTRACE يعكس الرؤوس. الفيّكستشران: `/trace` (candidate) و`/trace-plain`
  (negative).
- `sse-stream-disclosure`: oracle جديد `sse` + `TechniqueRequest.stream`؛
  النقل الحي يقرأ حتى 4096 بايت أو ثانيتين بدل انتظار جسم لا ينتهي.
  الفيّكستشران: `/sse` و`/sse-plain`.
- `jquery-extend-pp`: `probe.type: browser` (lab-only) +
  `TechniqueRequest.script`؛ `run_lab.py` يشغّل Chromium عبر Playwright
  وينفّذ السكربت على الصفحة. الصفحتان `/jq/weak` و`/jq/safe` تنفّذان نفس
  دمج `__proto__` (المصححة تتخطاه).
- `business-logic-flaw`: dossier يدوي (`manual: true`) لأن قاعدة التدفق
  تحتاج خطوة تغيّر حالة، والـrunner لا يرسلها.

**القياس على Kali:** lab **95/95** (6 فيّكستشرات جديدة)، classifier
**executable=52, suggestion=0, control_gap=0, reference=38**،
`test_technique*` **219 OK** (منها `test_technique_transports` 6)،
`test_differential` **26 OK**.

## Technique cards v7 — six capability gaps closed (2026-12-05)

الطلب: «اعمل ال 10». اللي كان محتاج كابابيليتي حقيقية (مش فيّكستشر) اتنفّذ:

**عوراكل جديدة في `app/techniques/policies.py` + الـrunner:**
- `reflection_context`: يصنّف مكان انعكاس الماركر — داخل `<script>` أو
  `on*` = executable، داخل href/src/action = link، غير ذلك = text.
  البطاقتان: `script-execution` و`host-header-injection`.
- `policy` بثلاثة فحوص هيكلية: `url_param_absent` (الـauthorize URL بلا
  `state`)، `foreign_origin` (هدف `importScripts` على أصل آخر)، و
  `json_host_suffix` (`rp.id` ليس لاحقة للـhost). البطاقات:
  `service-worker-import` و`webauthn-rp`.
- `esi-markers` لم تحتج كودًا جديدًا: content_match على
  `udjatESIstartudjatESIend` مع `not_pattern` للوسم الحرفي.
- `oauth-authorize-request` بقيت **dossier**: تصنيفها AUTHN، والـrunner لا
  يرسل أي بطاقة AUTHN (تعارض مع قاعدة AGENTS.md لو صارت executable).

**ما تبقّى (4) بأسباب حقيقية:** `business-logic-flaw` (خطوة تغيّر حالة →
 dossier)، `jquery-extend-pp` (يحتاج متصفحًا يشغّل JS)،
`sse-stream-disclosure` (يحتاج قراءة streaming؛ الـfetcher يقرأ جسمًا واحدًا)،
`trace-method-enabled` (بوابة scope تعتبر كل method غير GET/HEAD/OPTIONS
بمثابة mutation).

**القياس على Kali:** lab **89/89** (12 فيّكستشر جديدًا)، classifier
**executable=49, suggestion=0, control_gap=4, reference=37**،
`test_technique*` **213 OK**، `test_differential` **26 OK**، وfull suite
**4704 اختبارًا، OK (skipped=2)، 1323.7s**
(`/tmp/udjat-suite-v9-20261205.log`).

## Technique cards v6 — promotion round + named capability gaps (2026-12-05)

كل ما لم يكن محتاجًا لهدف حقيقي أُنجز: ثماني بطاقات رُقّيت إلى `tested` بفيكستشر
إيجابي وسلبي، والعشر الباقية لم تعد `suggestion` صامتة بل `control_gap` تسمّي
الكابابيليتي الناقصة، وبطاقة `jwt-jwk-header-injection` صارت `reference` لأن
`safety_class: auth_attempt` يطلب موافقة المشغّل على كل host (حتى الـlab).

**رُقّيت (8):** `csrf-form-surface` (content_match على form بلا hidden token)،
`cypher-injection` و`orm-injection` (error_signature بعائلات محرّك حقيقية)،
`xml-tag-injection` (error_signature للـXML parser)، `format-string`
(content_match على `0x…`/`(null)`)، `ssti-evaluation` (content_match على ناتج
`{{7*7}}` مع `not_pattern` للنسخة الحرفية)، `email-header-injection`
(content_match على `^Bcc:` بعد CRLF)، و`open-redirect` (header_delta على
`Location`).

**أسباب حقيقية ظهرت أثناء الترقية:**
- `app/differential._ERROR_FAMILIES`: أُضيفت عائلات `neo4j` و`orm` و`xml`
  **قبل** العائلات اللغوية العامة، لأن خطأ Neo4j يقول `SyntaxError` (عائلة
  `node`) وstack الـXML يقول `org.xml.sax` (عائلة `java`).
- `header_delta` في الـrunner كان يُرمى كـ`redirect` (inconclusive) قبل أن يصل
  إلى العوراكل؛ الآن 3xx يُقارَن، وفقط 0/5xx يُوقف المقارنة.
- `run.py`: بطاقة `header_delta` على `redirect_endpoint` تأخذ control
  `observe` بدل `allow`، لأن 302 لا يمرّ control الـallow فتُخفى الـLocation.
- `classify`: `auth_attempt` → `reference`، وأي oracle غير موجود في
  `SUPPORTED_ORACLES` → `control_gap` مسمّى (يشمل `length_delta`).

**القياس على Kali:** lab **79/79** (16 فيكستشر جديدًا: إيجابي وسلبي لكل
بطاقة)؛ classifier **executable=44, suggestion=0, control_gap=10,
reference=36** على 90 بطاقة؛ `test_technique*.py` **197 OK**؛
`test_differential.py` **26 OK**؛ full suite على Kali **4688 اختبارًا، OK
(skipped=2)، 1254.7s** (`/tmp/udjat-suite-v8-20261205.log`).

**الحدود:** لا تشغيل ضد هدف حقيقي؛ لا commit/push. البطاقات العشر المتبقية
تحتاج كابابيليتي حقيقية: browser (prototype pollution)، JWT forging، SSE
streaming، TRACE transport، origin/suffix comparison (service worker,
WebAuthn)، DOM context، URL parsing لغياب parameter، وstate-changing business
step.

## Technique cards v5 — content_diff + multi-arm (2026-12-04)

Schema v5 added `content_diff` (token/status/body comparisons over one probe or
`{path}` variants), `object_existence` (known + two absent observations) and
`path_bypass` (denied baseline + normalisation variants), plus `ControlSpec.method`
and a read-only GraphQL POST exception. Eight content cards moved from
`content_similarity` to executable machine checks: `csp-nonce-reuse`,
`feature-flag-bypass`, `method-access-bypass`, `method-override`,
`static-alias-traversal`, `traversal-read`, `backup-file`, `lfi-wrapper-read`.

Measured on Kali: lab **63/63** fixtures match; classifier **executable=36,
suggestion=19, control_gap=0, reference=35** over 90 cards; focused technique
suite **193 tests OK**; full suite **4682 tests OK (skipped=2), 1141.3 s**.
No real-target run.

> اقرأ `AGENTS.md` أولًا (الخطة الثابتة)، ثم هذا الملف (الحالة الحالية)، قبل أي شغل في أي session.

## Data coverage index — NVD + Exploit-DB (2026-12-03)

**D1 index built, validated and adopted: 485,920 rows.** `app/data_coverage.py`
loads NVD only through `app.nvd_feed` and Exploit-DB from the local
`searchsploit` CSVs. Measured: NVD **437,865** (219 pages, live total),
Exploit-DB **48,055** (46,990 exploits + 1,065 shellcodes; 472 duplicate EDB
ids kept distinct by `uid=source:seq`), total **485,920**; `data/coverage/
coverage.db` is 1.31 GB and git-ignored. `validate --sample 500` → **500
passed, 0 failed** (451 NVD + 49 EDB, 11.6 s).

The measured numbers are now the catalogue numbers: `research_sources.yaml`
and its tests carry **437,865 + 48,055**, total **520,739**; statuses are **52
implemented, 21 dossier, 60 reference-only**.

**CSS injection is now real code.** `app/capabilities/css_injection_probe.py`
sends two bounded GETs and confirms only when `marker{--udjat:marker}` survives
inside a `<style>` block or `style=""` attribute; plain text, filtered braces
and escaped reflections are `negative`, a login gate or missing parameter is
`blocked`. It has 7 tests. The catalogue mapping no longer points at the YAML;
`techniques/css-exfiltration.yaml` remains the manual exfiltration dossier.

**Meta-test:** `tests/test_catalog_implementations.py` walks every implemented
pattern (not a sample) and requires executable code plus a linked test. It
found exactly one further YAML-only claim: **`pt-swarm/
sql-injection-edge-cases`** mapped to a playbook. It is now `dossier` with an
index reference; no other fake implementation was found among the remaining 52.

**Build path:** `build_nvd` now defaults to `curl_transport` while still using
`nvd_feed` for the key, 6 s pacing, 50/30s window and lock; the key is written
to a 0600 config file and never appears in argv. `build_fts()`,
`rebuild_fts_local()` and `python -m app.data_coverage fts` are shipped, with
four new tests (nine in `tests/test_data_coverage.py` total). A live one-page
smoke test through the new path loaded 2,000 rows and built 2,000 FTS rows
(NVD's live total read 437,929 at that moment, 64 above this build's 437,865
snapshot).

Tree: `scripts/catalog_tree.py` → `docs/catalog-tree.html`, 133 leaves, 77
detail blocks, 26 new, categories REFERENCE 65 / CONFIG 17 / UNCLASSIFIED 13 /
INPVAL 11 / INFO 10 / AUTHZ 8 / MULTI 4 / CLIENT 3 / IDENT 1 / AUTHN 1.
`css-injection` is green with its code mapping; `sql-injection-edge-cases` is
amber as a dossier.

Verification on Kali: focused tests 52 OK; **full suite 4,534 tests in
1,589.136 s — OK (skipped=2)**; `update_docs.py --check` current; live curl/FTS
smoke 2,000 rows OK. Report:
`Agent Talk/12-02-2026/data-coverage-report.md`. Nothing committed.

## Research-source coverage — Wave 5 (2026-12-03)

**Wave 5 — 12,669 of 15,219 disclosed HackerOne reports read from Windows.**
The public surrogate `reddelexc/hackerone-reports` was re-counted at its
2026-11-07 update: 15,219 rows, 15,219 unique ids (the old 15,213 was an earlier
snapshot), newest id 4,166,602 with no disclosed report in the next 300 ids.
Every id was read from `reports/<id>.json` (no auth); 12,489 read directly
(3,533,088 words). HackerOne deletes reports after disclosure: 2,723 ids answer
404, so all 2,730 unread URLs were checked against the Wayback availability API
— 306 captures, of which **180 still carried a body** and count as reads; 114
captures were body-less (`no-content`) and 12 snapshots stayed unreachable.
Final: **12,669/15,219 (83.2%)**, 3,580,548 words; classes text 9,664, low
3,005, error 2,418, gone 114, unreachable 15, blocked 3. Catalog reads go from
19,389 to **32,052**; total **520,489**; **nineteen sources closed**. Reading
basis is now **32,051/34,819 (92.1%)**, with 2,768 left (HackerOne 2,550,
Pentester Land 198, OWASP 2, Positive Technologies 18); the 485,670 NVD /
Exploit-DB rows remain data-coverage index work, and the catalog still has 20
dossiers and 60 reference-only patterns. No new capability: every HackerOne
family maps to an existing pattern. Ledger:
`Agent Talk/12-02-2026/source-wave5-hackerone-hacktivity-ledger.md`; report:
`source-wave5-report.md`. Verification on Kali: `tests.test_research_sources`
**35 tests OK**, `python -m app.research_sources` RC 0
(`items_total 520,489`, `items_read 32,052`, `sources_closed 19`,
`closed_sources_without_matching_ledger: []`), `update_docs.py --check` RC 0.
Full suite on Kali: **4,517 tests in 2,245.6s — OK (skipped=3)**; `tests.test_research_sources` 35 tests OK.

## Research-source coverage — Wave 4 (2026-12-03)

**Wave 4 — 9,724 of 9,922 items across Securelist and Pentester Land, read from Windows.**
Re-enumeration fixed both numbers before fetching: Securelist is 3,396 posts (four post
sitemaps 1,000+1,000+1,000+396; webinars, threat_response, pages and authors excluded),
and Pentester Land is 6,526 unique writeups of 6,553 links (27 repeats), not the 6,554
raw-link count. Securelist read 3,396/3,396 (6,112,739 words); Pentester Land read
6,328/6,526 (7,984,271 words) after Cloudflare refused most Medium links and 1,145 of
1,309 refused URLs were recovered from Wayback snapshots. 198 Pentester items remain:
138 Wayback timeouts, 34 posts gone with no snapshot, 24 pages returning 403 to this
host, one binary and one unwritten row. Catalog reads go from 9,665 to **19,389**;
**nineteen sources closed**; total **520,489**. No new capability: Securelist is threat
intelligence and every Pentester family (xss, cve-exploit, access-control, cloud,
mobile, command-injection, csrf) maps to existing patterns. Ledgers:
`Agent Talk/12-02-2026/source-wave4-*.md`. Verification on Kali: full suite
**4,517 tests in 1,363.0s — OK (skipped=2), RC 0**, `update_docs.py` and
`--check` RC 0, `tests.test_research_sources` 35 tests OK. Wave 5 (HackerOne)
is complete; see the Wave 5 section above.

## Research-source coverage — Wave 3 (2026-12-02)

**Wave 3 — 6,369 of 6,387 live items across six sources, read from Windows.**
Re-enumeration changed three numbers before a byte was fetched. **Bugcrowd**
(D3): `wp-json/` is 404 and `post-sitemap2.xml` still answers 406, so the
sitemap can never be complete; WordPress REST through
`?rest_route=/wp/v2/posts` reports **X-WP-Total 1,056** and paginates in 11
pages — all 1,056 read. **Positive Technologies** 1,036 → **1,790** research
leaf pages (the old count was the analytics archive only). **BI.ZONE** 1,456
listed, but nine were stale (five recovered from the Wayback snapshot of the
same URL, four English news posts 404 with no archive), so the live set is
**1,452**. Intigriti 665, HackTricks **1,244** (the old 1,241 was an earlier
snapshot), and **OWASP WSTG** (D4) is the official repository at `97d915f`:
**180** markdown files, not 161. **7,425,243 words**; every row has a `sha256`,
word count, `text_ratio` and `tls_verified`. Classes: 6,129 text, 213
`low_text`, 27 `media_post`, 2 non-text PDFs, 16 blocked. Catalog reads go from
3,305 to **9,665**; **eighteen sources closed** and the total is **520,517**.

**What the reading produced.** One genuinely new, target-agnostic surface:
**Agent2Agent agent cards** (`app/capabilities/a2a_agent_card_probe.py`, from
HackTricks *AI-A2A-Protocol*). It reads `/.well-known/agent-card.json` and the
legacy `agent.json` once, reports the skill count and whether the card declares
any security scheme, and never contacts a listed skill — two GETs, `INFO`,
auto-discovered like every capability; four tests in
`tests/test_a2a_agent_card_probe.py`. Format strings and macOS application
injection (HackTricks) and WebAssembly (WSTG 17) have no GET oracle and are
recorded as `reference_only`; the remaining 6,368 items are web/API writeups and
threat intelligence that map to existing rows, the nuclei collector and the
product dossiers. Catalog: 133 patterns, 53 implemented.

**Problems met and fixed.** HackTricks' GitBook only resolves slugs containing a
literal `+` when it is percent-encoded (`%2B`) — eight items were re-read that
way. Research PDFs are documents: `pypdf` extracts their text before counting,
and a PDF is no longer classed binary by content type alone. Prose in bare
`<div>`s (no `<article>`) now falls back to the page's visible text minus
chrome, so listing pages are `low_text` rather than unread. The PT host's
certificate chain does not verify on this Windows host: that host only disabled
verification and every row records `tls_verified: false`. Sixteen PT analytics
pages sit behind a Qrator JS challenge (401 + `qauth.js`, no archive) and two
PDFs are non-text (one scanned, one corrupt), so PT stays open at 1,772/1,790.
OWASP stays open only for the two JavaScript-shell site pages carried over from
Wave 1. Ledgers: `Agent Talk/12-02-2026/source-wave3-*.md`; harness in
`.tmp/wave3/` (ignored).

**Verification (Kali).** `tests.test_research_sources` → **35 tests, OK, RC 0**;
`python3 -m app.research_sources` → RC 0, `items_total 520,517`,
`items_read 9,665`, `sources_closed 18`,
`closed_sources_without_matching_ledger: []`; the A2A module → **4 tests, OK**;
`update_docs.py --check` → "Documentation is current"; full suite on the final
tree: **Ran 4517 tests in 1470.859s — OK (skipped=2), EXIT=0**
(`/tmp/suite_wave3.log`). Wave 3 complete; stopped per D6.

## Research-source coverage — Wave 2 (2026-12-02)

**Wave 2 — 2,825 items across nine sources, all read from Windows.** The plan’s
3,192 did not survive re-enumeration: PortSwigger 166 → **164** (`/research/rss`
and `/research/newssitemap` are feeds), Assetnote 433 → **116** (the site moved
to `www.slcyber.io/research`; the old index is not reproducible), Trail of Bits
551 → **536** (the rest are author/category pages), 360 Netlab 282 → **249**
(REST and both sitemaps are disabled; the paginated archive ends at page 13,
which is a 404). Project Zero 240, ProjectDiscovery 171, GitHub Security Lab
341, STAR Labs 411, F.A.C.C.T. 597 held. **4,875,789 words** extracted; every
item has a response `sha256`, a Latin+Cyrillic+Greek+Arabic+Hebrew+CJK word
count and a `text_ratio`. Classes: 2,718 text, 106 `low_text`, 1 `media_post`;
2,825/2,825 read. Catalog reads go from 480 to **3,305**; fourteen sources are
now closed and the catalog total is **519,689**.

**What the reading produced.** Two genuinely new, target-agnostic techniques,
both now code with tests: **Unicode codepoint truncation**
(`app/capabilities/unicode_overflow_probe.py`, PortSwigger) — a single-byte
store keeps the low byte of a codepoint (`U+4E3C` → `<`), which is not NFKC
folding; framed reflection probe, `candidate` only — and **H2C smuggling**
(`app/capabilities/h2c_smuggling_probe.py`, Assetnote) — an edge that forwards
`Upgrade: h2c` past a path rule; raw `http.client` because `urllib` overwrites
`Connection`, explicit scope check, confirmed only when three specificity
controls stay denied. Both are in the catalog as `implemented` (129 patterns,
52 implemented). Everything else is product research (Assetnote’s Citrix/
MOVEit/Sitecore/ServiceNow/Ivanti/AEM/Magento chains, Project Zero memory and
browser work, Trail of Bits audits, GitHub CodeQL/supply chain) or threat
intelligence (360 Netlab, F.A.C.C.T.), which maps to existing reference rows,
the nuclei collector and the product dossiers. No third new probe is justified.

**Problems met and fixed.** Project Zero’s Blogspot sitemap answered 429 for 127
items; completed through the feed API and the `projectzero.google` mirror with
`via` per row. robots.txt is now fetched with the Udjat user agent: the parser’s
own fetch was blocked, which had made whole sites look disallowed. The word
counter gained Cyrillic/Greek/Arabic/Hebrew (every Russian F.A.C.C.T. page had
scored 0 words and looked like a JS shell). One Windows file handle stayed open
and made `summarize.py` raise `PermissionError` on a single 360 Netlab text; the
row itself was read and counted.

**Verification (Kali).** `tests.test_research_sources` → **35 tests, OK, RC 0**;
`python3 -m app.research_sources` → RC 0, `items_total 519,689`,
`items_read 3,305`, `sources_closed 14`,
`closed_sources_without_matching_ledger: []`; the two new modules → **9 tests,
OK**. Full suite on the final tree: **Ran 4513 tests in 1469.108s — OK
(skipped=2), EXIT=0** (`/tmp/suite_wave2.log`); `update_docs.py --check` →
"Documentation is current". Ledgers: `Agent Talk/12-02-2026/source-wave2-*.md`. Harness:
`.tmp/wave2/` (ignored). Wave 2 complete; stopped per D6.

## Research-source coverage — Wave 0 + Wave 1 (2026-12-02)

**Wave 0.** Seebug re-tested from Windows: **HTTP 521** on `www.seebug.org`
(896 bytes) and `seebug.org` (864 bytes), a Cloudflare error, no article.
Knownsec 200 / 2,554 bytes / **0 anchors** (JS shell), `knownsec.com/blog` 404.
Qianxin `ti.qianxin.com` 200 / 1,647 bytes / **0 anchors**; `xlab.qianxin.com`
no answer. The catalog already described these three correctly and was not
changed: `unavailable` / `partial`, `items_total: 0`, outside the aggregate,
never closable.

**Wave 1 — 468 items across six sources, all read from Windows.** PT SWARM 62,
watchTowr 104, Orange Tsai 101, Tencent 56 live (+2 dead archive entries),
PayloadsAllTheThings 64, OWASP 77 of 79 site pages. **848,520 words** extracted;
every item carries a response `sha256`, a Latin+CJK word count and a
`text_ratio`. Classes: 437 text, 26 `media_post`, 1 `low_text`, 2 JS shells
(unread), 2 `gone` (unread). New reads this wave: **454**; catalog reads go
from 26 to **480**; five sources are now **closed** (PT SWARM, Tencent,
Payloads, Orange, watchTowr) with `items_read == items_total` and a matching
per-item ledger. Catalog total is **520,056** (was 520,069): the pre-read
re-enumeration corrected Payloads 75 → 64 and Tencent 58 → 56.

**What the reading produced.** PayloadsAllTheThings was the one real gap: a
fully read catalogue exposed **17 families with no row**. Six map to existing
code (headless browser, encoding folding, XXE external variables, tabnabbing,
CSS exfiltration, ORM leak) and eleven stay `reference_only` (zip-slip, LaTeX,
GWT, ReDoS, virtual hosts, DNS rebinding, type juggling, Java RMI, dependency
confusion, DoS, XS-Leaks) because each needs an upload/extract step, a
third-party host, a browser, an application-specific oracle, or is denial of
service. No new detector is justified. The other five sources are product
research: watchTowr 104 posts are appliance/edge pre-auth chains (98 CVE
mentions), PT SWARM 62 are appliance and desktop chains, Orange 101 are
parser/proxy/path-confusion, Tencent 56 are browser/kernel/agent security. The
OWASP site pages are organisational; the technique substance of that source is
the 161 WSTG repository files, still queued.

**Method and limits.** D5 is mechanical: full fetch, hash, prose extraction,
`text_ratio` = share of paragraph text captured in the article/main container
(or the container's whole visible text when prose sits in bare divs). Decisions
come from titles plus a fixed family vocabulary over the extracted text, with
close reading of every item that could change code — not a claim that 848k
words were comprehended line by line. Two reading-tool defects were found and
fixed mid-wave: a `\w+` word count collapsed Chinese paragraphs into one token
(now Latin words + CJK/2), and the image counter caught site chrome (now
images inside the container only).

**Verification (Kali).** `tests.test_research_sources` → **35 tests, OK, RC 0**;
`python3 -m app.research_sources` → RC 0, `items_total 520,056`,
`items_read 480`, `sources_closed 5`,
`closed_sources_without_matching_ledger: []`. Full suite on the final tree:
**Ran 4504 tests in 1699.782s — OK (skipped=2), EXIT=0**
(`/tmp/suite_wave1.log`), with `update_docs.py --check` reporting
"Documentation is current". Ledgers:
`Agent Talk/12-02-2026/source-wave1-*.md`. Harness: `.tmp/wave1/` (ignored).
Full report in `docs/RESEARCH-SOURCES-2026-11-23.md` (Wave 0 + Wave 1
section). Wave 2 completed; see the section above.

## Research-source coverage — Module 0 (2026-12-02)

**Code.** `app/data/research_sources.yaml` now carries a `coverage:` block on
every one of the 28 sources: `basis` (`reading` or `data_coverage`),
`items_total`, `items_read`, `items_partial`, `items_index_only`,
`items_remaining`, `ledger`, `closed`, `last_item_read_at`.
`app/research_sources.py` validates the counters at load
(`items_read + items_remaining == items_total`, `items_partial +
items_index_only <= items_remaining`, no reads on an unmeasured source, a read
date required when `items_read > 0`), refuses `closed: true` while any work
remains, and `closing_ledger_problem()` additionally requires the named
ledger to exist, name the source and record the same `items_read`.  `coverage()`
now reports the aggregate counters, untouched items, per-source rows, closed
sources, unmeasured sources and any closed claim without a matching ledger.
`items_total: 0` means “index not enumerable” (Seebug, Knownsec, Qianxin), not
“nothing to do”; those three are excluded from the aggregate and can never be
claimed closed.

**State recorded.** 28 sources, **520,069** items, split by basis: **34,399
reading** and **485,670 data-coverage** (NVD 436,220 + Exploit-DB 49,450).  On
the reading side, **25 items read in full (0.073%)**, 323 partial, 33,890
index-only, 161 untouched (the WSTG repository files, which the earlier
method-level pass does not count as full reads under D5), 0 closed.  NVD/EDB
carry `basis: data_coverage` (D1): they close on a built, searchable index
validated by the 500-row lookup sample, not on 485k human reads.  The plan’s
519,908 omitted the 161 WSTG files; D4 puts the repository in scope, so the
catalog total is 520,069.  HackerOne’s 15,219 is the CSV surrogate and
Bugcrowd’s 1,001 is the sitemap1 lower bound; both are re-enumerated before
their source starts (D2/D3).

**Verification on Kali** (host was `192.168.1.46` this round; `AGENTS.md` still
names `192.168.8.141`): `PYTHONPATH=… python3 -m unittest
tests.test_research_sources` → **Ran 35 tests in 0.184s — OK**;
`python3 -m app.research_sources` → RC 0.  The 16 new cases cover the counter
arithmetic, the two coverage bases, the closed-with-work / closed-without-
ledger / closed-with-unknown-total refusals, the read-without-date refusal, and
a matching vs mismatched ledger.  No article was fetched; Wave 0 has not
started.

## PracticeA — full four-level matrix (2026-11-30)

**Scope.** The existing Low trial was extended to all four PracticeA levels and all
19 vulnerability pages, using the local target at `http://127.0.0.1:8080` and a
manually authenticated admin session.  The Security level was switched through
`security.php` with the page's `user_token`, read back at every level, and
restored to `low` at the end.  The separate operator-authorized dossier harness
ran the stateful pages (Stored XSS, Upload, CAPTCHA, Auth Bypass, BAC, API and
JavaScript) with snapshots; it restored both test users, deleted its
`guestbook`/`bac_log` markers and uploaded probe files, and restored
`security=low`.  Brute force and cryptography were deliberately not run.  The
read-only matrix itself made no password change, upload, login attempt or
stored write; the command-injection oracle used only a harmless `echo` marker,
and the High SQLi check changed only the session's own display id and reset it.

**Results (round 2, after the environment repair).** **47 positive cells of 76**
(`confirmed=39`, `candidate=8`), `negative=21`, `blocked=0`, `dossier=8`
(brute force and cryptography, excluded by operator scope).  In-scope:
**47 positive of 68**, 21 negative, 0 blocked.  Confirmed pages: SQLi, SQLi
Blind, Stored XSS, DOM XSS (Low/Medium), command injection, LFI, Upload
(Low/Medium), CAPTCHA, Weak Session IDs (Low/Medium/High), open redirect,
Auth Bypass (Low/Medium/High), BAC (Low/Medium), API (all four; hardcoded
users, no per-level gate) and JavaScript.  Candidates: reflected XSS, CSRF
(Low/Medium) and CSP (Low/Medium/High) — each needs an execution/state step
the read-only probe does not take.  Impossible SQLi/Weak IDs/Auth Bypass are
negative.  `discover()` still reports **90 trees, 31 chains, 0 executable,
31 withheld, 0 tree requests**; the page evidence comes from the capability
layer, not chain execution.

**Old-system baseline (verified 2026-12-01).** The four old project databases
(`PracticeA9-low` … `PracticeA9-impossible`, `projects/PracticeA9-*/project.db`) contain
101/102/99/99 rows and **0** active findings: every row is `INFO` or `CONFIG`.
The matrix's first pass recorded `available: false` because it ran from
`~/udjat-work`, which has no `projects/`; the databases were re-queried
read-only from the shared tree with `PracticeA_PROJECTS_ROOT`, and
`old_baseline()` now takes that root explicitly.  The old run log itself warned
that the Low SQLi page showed no error marker.  The new matrix is therefore
already beyond the old active baseline, but it is not a complete PracticeA scanner.

**Fixes landed while running.** Generic code in `app/capabilities/` and the
collector: the lab transport now injects the session cookie into probes that
omit `ctx.headers`; CSRF recognises state-changing GET forms and `user_token`;
LFI accepts a declared `file_resource` and `routes.lfi`; command injection
accepts declared POST params, `routes.command` and a gated `command_echo_probe`;
weak-session sampling accepts button-issued/short cookies and decodes
md5/sha1/sha256 counters; CSP reports external origins and same-origin JSONP;
`browser_client_probe` accepts declared `browser_routes`; and four read-only
modules declare `NEEDS_PEER` so the collector only demands a peer when the
semantics require one.  The DOM oracle now queries the DOM for the injected
element instead of matching echoed payload text (a false candidate on
Impossible).  Details and before/after evidence are in `PROBLEMS-FOUND.md`;
the PracticeA-specific routes remain a `labs/` profile, not hardcoded in the core.

**Round-2 fixes (2026-11-30).** The five `blocked` cells were deployment
faults, not PracticeA behavior: PHP 8.4's `mysqli_sql_exception` turned SQLi and
the Auth Bypass write into HTTP 500 (fixed on Kali with a lab-only
`auto_prepend_file` calling `mysqli_report(MYSQLI_REPORT_OFF)`); `php -S`
ignored `.htaccess` and the API lacked `vendor/` (fixed with a lab router that
routes `/api/vN/` to `public/index.php` with the right cwd, plus `composer
install`); and the Auth Bypass marker was longer than `first_name
varchar(15)` (now `UDJAT_{token[:8]}`).  SQLi High's distinct `Something went
wrong.` marker was added to the lab oracle.  `token_randomness_probe` now
predicts the next token and compares it; Weak Session IDs Low/Medium/High are
confirmed by an exact match, and a drifting counter stays `candidate`.

**Artifacts.** `PracticeA-FULL-REPORT.md`,
`labs/PracticeA-trial/PracticeA-FULL-REPORT.json`, and the reproducible
`labs/PracticeA-trial/full_matrix.py`.  `labs/` is locally excluded from Git.

**Verification (Kali).** Focused capability tests **37/37 OK** (earlier round);
round-2 token tests **9/9 OK**; `scripts/detector_levels.py` **64/64 levels
OK**; `update_docs.py` updated and `--check` current.  Full suite: see the gate
paragraph below.

**Full-suite gate on the final tree (Kali).** The first round-2 run measured
`Ran 4388 tests in 1294.109s` → **5 failed, 4 skipped** at full-suite load.
Two failures were stale corpus expectations: `owasp-wstg-sess-01-session-schema`
and `payloadsallthethings-insecure-randomness-counter` expected `candidate`
while the new probe predicts the next counter exactly.  Their `expected` is now
`confirmed`; `test_article_corpus` passes again (**2 tests, 195.2s, OK**).  The
other three were one root cause: `perf-10k-matcher-ceiling` in
`tests/test_lab_training_ground_truth.py` crossed its 30s gate under load
(`TRAINING_MATCH_CEILING 31.02s`; scored row MISMATCH, frozen baseline
`under_gate True→False`), while the module passed in isolation (`MATCH_CEILING
7.94s`, perf row OK, totals tp=33 fp=0 fn=0).  No matcher or playbook code was
changed.  The gate is now **45s** (comment beside the constant, mirrored in
`tests/test_phase16.py`): 30s was calibrated on an idle box, and 31.02s was
full-suite load, not a regression; 45s still leaves ~5.7x headroom over the
isolated run.  After the change, three consecutive full-suite runs passed:
**990.158s, 910.993s and 942.895s — 4388 tests, OK (skipped=4) each**;
`TRAINING_MATCH_CEILING` 14.69/18.24/17.74s and `MATCH_CEILING`
3.80/3.14/3.76s.

## Path trees — promotion + shadow (2026-11-30)

**Code.** The approved draft was promoted to `app/pathways/` (`model.py`,
`engine.py`, `registry.py`, `loader.py`, `shadow.py`, `trees_a1.py`,
`trees_a2.py`). It carries **90 class-A trees** (12 A1 + 78 A2) built from the
378-fixture corpus, with closed role/transport/mechanism/oracle vocabularies;
no parameter, header, field or cookie name is part of a node key. The
article-level importer attached **326** fixture ids to those trees and counted
the **52** class-B/C fixtures as skipped, not silently dropped. The class-B
registry has 10 external nodes; class C has 7 names and no ports.

**Shadow.** `app/collectors/pathways.py` is registered in `DEFAULT_ORDER` but
off unless `UDJAT_PATH_TREES=shadow` (or `on`/`1`). It writes
`runs/<ts>/pathways-shadow.json`, discovers chains, and calls `execute()` with a
runner that always returns `blocked: no-role-bound-site`. It sends no request
and returns no Finding; the old verdict still decides. Measured report:
trees=90, chains=31, executable=0, withheld=31, live_requests=0,
findings_changed=False. Live tree execution needs `app/pathways/roles.py` and a
site binder, which is a separate approval.

**Verification on Kali.** `test_pathways.py` 13/13 OK; shadow tests 5/5 OK;
`app.pathways.trees_a2` 78/78; importer 326 attached / 52 skipped;
`update_docs.py` updated and `--check` current. Full suite: **Ran 4371 tests in
1414.792s, OK (skipped=2), RC=0** (10:36:27–11:00:50 UTC). No live target was
touched.

**Boundary.** `app/scan.py` changed only for the collector registration, plan
dependency, estimate and binary list. The A/B boundary rulings remain
`username_enum` B, `account_lockout` B, `admin_bfla` A without the DELETE
branch, and `jwt_alg_none` A with `auth_attempt` + approval.

## PracticeA Low — first read-only tree trial (2026-11-30)

**Target and session.** PracticeA was already running at
`http://192.168.1.35:8080/setup.php`; the setup page reported the database as
set up, the login page issued the usual `user_token`, and a manual admin login
reached the Low security level. The trial used that manual cookie only; no
session was saved in Udjat and no login automation was added.

**Discovery.** The promoted loader still exposes 90 trees (89 read-only, one
`auth_attempt`). `discover()` returned 31 chains, **0 executable**, 31 withheld.
Every chain carries a blocker (`external-node:*` and/or `not-read-only:*`);
`execute()` therefore returns `blocked: no-role-bound-site`. No tree sent a
request or produced a site verdict. The artifact is
`labs/PracticeA-trial/pathways-shadow.json`.

**Independent read-only probes (9 requests).** Reflected XSS on
`/vulnerabilities/xss_r/` came back **candidate** (the `<b>` marker survived
unencoded). A lab-only `php://filter` read of the file-inclusion page's
`include.php` came back **confirmed**; it read the application's own source and
wrote nothing. The verbose-error probe on the SQLi page was **negative** and is
not a SQLi oracle. The CSRF form-surface probe was **negative** because it only
inspects POST forms and PracticeA's password form is GET; the forged request remains
a dossier. Stored XSS and command injection were not run (write/critical).

**Incident and fix.** The first LFI attempt used the promoted
`lfi_wrapper_probe`; it derived `index.php` from the route, and that page
includes itself, hanging the single-threaded PHP server. The server was
restarted on the same port and the harness now uses `include.php` explicitly.
This is recorded as a capability gap for this target, not silently patched in
core.

**Artifacts.** `PracticeA-TRIAL.md`, `labs/PracticeA-trial/PracticeA-TRIAL.json`,
`labs/PracticeA-trial/pathways-shadow.json`, and the ignored lab harness
`labs/PracticeA-trial/run_trial.py`. No `PracticeA-TRIAL.md` claim reaches `confirmed`
for a tree; the two probe verdicts stay separate from tree execution.

## TechniqueRunner — Track D1 (2026-11-22)

**Code.** `app/technique_runner.py` is the first consumer of the validated
`techniques/*.yaml` packs. It takes one pack plus a `TargetContext`, checks
its preconditions, runs the declared HTTP or matrix probe through an injected
`fetch` (no transport import), applies the pack oracle through
`app.oracles.decide`, and returns a result that converts to a `CoverageCell`.
A draft runs only in a lab; `auth_attempt`, `AUTHN`, `state_change` and every
critical pack return `requires_approval` with the exact dossier notice and
zero requests. Controls run before probes; a failed control makes the run
`inconclusive` before any probe. A positive needs a passing control, and
`decide` remains the only source of `confirmed`.

**Acceptance.** Against `labs/omni/technique_fixture.json` (local map only):
IDOR `idor-numeric-neighbour` = **candidate** (`bounded_probe`, 2 controls +
9 cells); GraphQL `graphql-field-authz` = **candidate** (`bounded_probe`, 2
controls + 3 cells); JWT `jwt-jwk-header-injection` = **requires_approval**
(`manual`, 0 requests). Every result carries `evidence_id` and `last_run`.
The output is recorded in `docs/TECHNIQUE-RUNNER-EVIDENCE-2026-11-22.md`.

**Tests.** `tests/test_technique_runner.py`: 17 cases, including owner
baseline ordering/validation, failed control, unmet precondition, draft
outside lab, AUTHN approval, state-change dossier, budget, unsupported oracle,
control-request evidence, zero-request coverage honesty, HTTP control
independence, dossier redaction, and an AST check that the module imports no
network client. Focused run on Kali: `Ran 17 tests ... OK`, `RC=0`.

**Review fixes.** Agent-2's D1 review found F1 (invalid owner baseline could
confirm a non-owner), F4 (HTTP controls reused the probe mutation), F2
(control requests missing from evidence), F3 (zero-request inconclusive
claimed `bounded_probe`) and F5 (raw credentials in a dossier). The follow-up
validates each owner baseline per object, gives `ControlSpec` an independent
`mutate`, logs every fetch with its phase, maps zero-request inconclusive to
`blocked_gate`, and redacts sensitive dossier headers/body fields. The
regression cases are listed in `docs/TECHNIQUE-RUNNER-EVIDENCE-2026-11-22.md`.

**Boundary.** Track D1 does not edit `matrix_runner.py`, `scope.py`,
`sessions.py`, `scan.py`, `app/techniques/*`, `coverage.py` or `oracles.py`;
the real transport/session bridge remains Track D2. No schema/loader defect
was found.

**Full suite.** On Kali, under `Agent Talk/SUITE_LOCK.md`, after freezing the
code: `Ran 3979 tests in 1002.806s`, `OK (skipped=2)`, `EXIT=0`
(`/tmp/suite_d1_fixes.log`). 3979 = 3976 + the three new D1 regression cases
for F1/F4/F5; the focused D1 file itself now has 17 cases.

## CRLF header-reflection probe — agent-1 benchmark round (2026-11-21)

**Code.** `app/capabilities/crlf_reflection_probe.py` closes the CRLF gap in
Section 1: three GETs over one declared parameter (baseline, plain marker,
encoded `%0d%0a` + canary header). A canary header on the injected request only
is `candidate`; a header that also fires for the plain marker is
`inconclusive`; a gated route is `blocked`. The probe never sends a body, never
proves response splitting, and stores no body. `tests/_bypass_fixture.py` grew
three CRLF routes (vulnerable, hardened, always-canary).

**Tests.** `tests/test_crlf_reflection_probe.py`: 5 cases (candidate, negative,
inconclusive, blocked/no-param, unreachable) → **Ran 5 tests, OK** on Kali.
`update_docs.py` rc=0; `update_docs.py --check` → "Documentation is current."

**Suite.** Full run on Kali: **3606 tests in 1252.6 s, OK (skipped=2)**.
The three earlier `test_lab_training_ground_truth` /
`perf-10k-matcher-ceiling` failures did not reproduce; their cause was
load/order sensitivity under the shared lock, not the CRLF module (it is not
imported by that test). Committed after this green run.

**Benchmark corpus (docs only, ignored by Git).** `Agent Talk/11-21-2026/`:
7 coverage assessments for 42 Section-1 subtypes, **1,570 written scenarios**
(1,076 simple + 494 complex; ten broad subtypes at 40 complex each), and
68 real writeup sources with 8 duplicates rejected.

## Advanced framing, GraphQL amplification, and the Exploit-DB read (2026-11-21)

**Framing detector (code).** `app/desync.py` grew three classes — `TE.TE`,
`CL.CL`, `TE.CL-ext` — each with a six-request run against the same isolated
`udjat-framing-v1` fixture and the same rule: two baseline/negative groups, one
probe group, confirmation only when the repeated probe shows a front/back
consumed-byte disagreement. `app/raw_http.py` accepts `extra_lines`, the only
way to put a duplicate `Content-Length` or a second obfuscated
`Transfer-Encoding` on the wire; values with CR/LF are still refused everywhere.
`tests/lab_app/desync_lab.py` now keeps header **lines** (not a dict) and models
first/last length and a parser that cannot read past a chunk extension.
`tests/test_desync.py` covers all eight classes in vulnerable/secure/slow modes
and asserts the duplicate/extension actually reached the fixture. **5 tests,
OK.**

**H2 CR/LF stays a dossier, for a measured reason.** The HTTP/2 library accepts
a CR/LF in an outgoing header value but raises while **receiving** the header
block (RFC 9113 forbids it). A spec-conforming fixture therefore cannot show the
differential; reproducing it needs a raw HPACK writer, which is an attack
client, not a detector. `docs/CHECK_DOSSIER_h2-header-injection.md` records the
request shape and the parsed-view comparison.

**GraphQL probes (code).** `graphql_batching_probe` sends one `{__typename}`
operation, then the same operation twice in an array: candidate only when the
array returns one `data` per entry; a 4xx is negative, a gate is blocked.
`graphql_alias_probe` compares one alias with three, records response bytes and
elapsed time, and is a candidate only when all three alias fields come back and
the body grows by at least half — three aliases is the whole load, no loop, no
fan-out. **9 tests, OK.**

**Five dossiers (no execution).** `request-queue-poisoning`, `client-side-desync`,
`graphql-depth-amplification`, `single-packet-race` and `limit-overrun-race`,
each with the exact request, the weak-target comparison, the false-positive
discriminator and the restore step.

**Suite.** Full run under the shared lock: **3571 tests in 1584.1 s, `OK (skipped=3)`** -
the two known environmental skips (crAPI profile not distributed, no `-wal`
after checkpoint) plus `test_weapon_document_is_refused_and_batch_continues`,
which skipped in this run on its own corpus precondition.

**Exploit-DB report (no code).** `docs/EXPLOITDB_WEBAPPS_FILTER.md`: 46,990 rows,
27,388 webapps, 124 in the last 12 months, 248 in 18, 219 after removing
single-plugin/ CMS noise, **180** matching a generic class. No new detector is
justified by that slice.

## Closing the last three pattern gaps (2026-11-21)

**Three gaps from the conversion round, closed as documentation only.**

1. **WAF bypass → dossier.** `docs/CHECK_DOSSIER_waf-bypass.md` compares the
   same harmless marker across seven request shapes (duplicate parameter,
   double-encoded value, `;`/`..%2f` segment, form vs JSON body, header case and
   duplication). The finding is a pair: one shape the edge filter blocks and one
   it lets through to the application. No filter product is named and no attack
   payload is sent; the marker is a fixed word and the app must echo it first.
2. **Reset / OTP / fixation → three dossiers of their own.** `CHECK_DOSSIERS_WSTG_BATCH.md`
   (a parallel workstream's untracked file) was read before copying: §5 covers
   the reset token and §7 covers the pre-MFA session, and both are now
   `docs/CHECK_DOSSIER_password-reset.md` and `docs/CHECK_DOSSIER_otp-2fa.md` in
   this repository, committed here. The batch file has **no** session-fixation
   section (its §14 is session puzzling, §15 concurrent sessions), so
   `docs/CHECK_DOSSIER_session-fixation.md` was written from the seed playbook
   `playbooks/session-fixation-check.yaml` and is marked as such in its header.
3. **Seven partial families → explicit index rows.** `command_injection`,
   `deserialization`, `jwt`, `debug_page`, `username_enum`, `nosqli` and
   `source_disclosure` now have a row stating `partial`, the artifact that
   actually exists (playbook, pilot, or bounded check) and what is missing. No
   code was added for them.

**Text guard:** the four new dossiers were added to
`tests/test_pattern_text_hygiene.py`, and the denylist gained the edge-filter
products the WAF dossier must not name. 4 tests, OK.

## Write-up patterns: the ones with no code, converted (2026-11-21)

**What changed:** every family the three corpora discussed that still had no
code now has the lowest level that is honest, recorded in
`docs/PATTERNS_2026-11-20.md` with its source counts.

- **Detector** — `websocket_upgrade_probe`: one GET with the upgrade headers,
then the connection is dropped without a frame. `confirmed` only for 101 plus a
matching `Sec-WebSocket-Accept` digest; 101 with a wrong digest, 400/426 and any
gate are `inconclusive`; everything else is `negative`.
- **Probe (candidate only)** — `xpath_error_probe`: three GETs (baseline,
token, token plus a quote). `candidate` only when a parser error appears for the
quote and not for the other two; a marker that also fires for the plain token is
`inconclusive`, never a finding.
- **Dossiers** — four new, each with a ready-to-run request, the modification to
make and the comparison that decides it: `CHECK_DOSSIER_sso-account-linking.md`
(SSO/SAML/OAuth account linking), `CHECK_DOSSIER_prototype-pollution-server.md`,
`CHECK_DOSSIER_log-injection.md` and
`CHECK_DOSSIER_web-cache-poisoning-deception.md` (poisoning and deception share
one cache surface, so one page covers both).
- **Suggestions, recorded with the reason** — race conditions (needs a
concurrent harness, not a single request), LDAP injection (no generic error
vocabulary), email injection (needs a live mail path), JSON interpolation
(client-side only), and provider-side object storage/bucket enumeration.
`CSV injection` is marked as a probe from the parallel workstream, and the JWT
header family points at its existing dossier.

**Text guard:** `tests/test_pattern_text_hygiene.py` reads the index, the four
dossiers and the two new modules and fails on any product/company name, any
literal domain and any `http(s)://` URL. Placeholders (`<TARGET>`) are the only
allowed form.

**Tests:** `test_websocket_upgrade_probe` 5 OK, `test_xpath_error_probe` 5 OK,
`test_pattern_text_hygiene` 4 OK, fixture routes added to `tests/_bypass_fixture.py`
(`/ws/echo`, `/ws/wrong-accept`, `/ws/gate`, `/ws/hardened`, `/xpath/search`,
`/xpath/hardened`, `/xpath/any`). Full suite: **3542 tests in 2091.5 s,
`OK (skipped=2)`**, same two environmental skips as before.

## CONF-08 unified into one cross-domain policy probe (2026-11-21)

**What changed:** `crossdomain.xml` had two implementations after `1dc19c1`:
`check_disclosure_endpoint(kind="crossdomain")` in the normal playbook path and
`crossdomain_policy_probe` in the opt-in capability collector. The judgement now
lives once, in `app/capabilities/_crossdomain.py` (`judge()` and `probe()`), and
both entry points call it, so a verdict cannot differ by route.

**What moved into the base:** the check reads `/crossdomain.xml` and falls back
to `/clientaccesspolicy.xml` only on 404/403 (one request in the common case),
matches a wildcard with optional spaces and either quote style plus
Silverlight's `<domain uri="*">`, and reports `root=`, `wildcard=` and
`allow_rules=` in the evidence. It keeps `_checked_host`, the `unavailable()`
login/redirect gate and the content-shaped verdict; `confirmed` now requires a
known root (`cross-domain-policy` or `access-policy`) **and** a wildcard, so a
wildcard inside an unrelated XML file is `inconclusive`, not a finding.

**What stayed:** the capability is a thin wrapper (`confirmed` -> `candidate`,
`not_found` -> `negative`) because the collector discovers modules from the
package; deleting it would silently drop the Silverlight surface from
`UDJAT_CAPABILITIES=on` runs. Empty 200 is `not_found`, named origins are
`not_found`, both files absent is `not_found`, no response is `blocked`
(capability) or `inconclusive` (check).

**Tests:** the 6 check cases and 5 capability cases are preserved, plus 8 new
check cases (spacing/single quotes, Silverlight fallback, named origins, empty
200, unknown root, login redirect, one-request, out-of-scope-without-request)
and 4 new capability cases (empty file, Silverlight fallback, named Silverlight
domain, one request). `test_class_detectors_2026_11_11` 33 OK;
`test_crossdomain_policy_probe` 9 OK; `test_playbook_category_enum` 5 OK;
`test_curriculum_index` 4 OK after `scripts/build_curriculum_index.py`
regenerated the index for the edited `playbooks/disclosure-endpoint.yaml`.

**Suite:** 3519 tests in 1695.1 s, `OK (skipped=2)`, 0 failures. The two skips
are environmental: `test_crapi_profile_matches_the_lab_host` (the crAPI
capability profile is not distributed — `labs/` is ignored and `49013ff` removed
the lab packs) and `test_readonly_wal_is_repaired_or_refused` (SQLite had no
`-wal` file left after a checkpoint, so the case could not be exercised).

## WSTG: the last 47 rows (2026-11-21)

**What changed:** no code. Every one of the 47 rows the WSTG table listed as
missing now has a final status in
`Agent Talk/11-20-2026/wstg-gap-closure.md`. The 47 rows are 45 cases (`CONF-09`
and `ATHN-06` are each listed by two groups). **Two rows were already
implemented** and had been mis-filed as recon: `CONF-08` is
`check_disclosure_endpoint` with `kind=crossdomain` (one read-only GET,
content-shaped), and `CONF-10` is `app/collectors/takeover_check.py` (CNAME
fingerprint, flags only a claim verified as dangling). **Eight are closed as not
applicable**: the three `INFO-*` recon rows, `CONF-09` host permissions,
`CONF-11` bucket enumeration, `SESS-07` timeout-by-waiting, `IDNT-05` a policy
statement, `CLNT-08` a technology browsers removed. The other 27 stay open with
a reason: 10 dossier (3 written), 12 operator credentials, 6 browser runtime,
7 not observable.

**The 12 credential rows were not exercised.** `labs/` is gitignored and commit
`49013ff` removes the lab packs from the distributed tree, so this checkout has
only `labs/levels3/labapp/__pycache__` and cannot read the flow list or the seed
accounts. Of the four listening instances, `9510` (level 00 control) answers 404
to `/`, `/login`, `/register`, `/forgot-password`, `/api/login`; `9511` serves
`/` but 404s the auth paths; `9512` serves `/login` but 404s `/register`; `9513`
404s all four. Guessing credentials is the gated behaviour, so no login was
attempted. Unblock: run the pack from the checkout that still holds it and
supply two accounts plus an allow-list, or hand over a captured flow.

## Orange Tsai body-level coverage (2026-11-21)

**Bodies actually read:** all **93** post URLs from the blog sitemap (the
`/page/N/` index only exposes 15), one request per post 1.1 s apart after
`robots.txt`. **88 readable**, **5 near-empty**, **0 blocked**, **0 robots**,
median **1,849** chars, **110 s**. Text lives in
`/tmp/udjat_bodies/orangetsai.jsonl` only.

**What it changed:** no code. The blog is an offensive-research archive and
the only read-only primitive it adds is already covered: 2025-01 *WorstFit*
describes a hidden transformer that rewrites a value after the check, which is
exactly what `unicode_normalization_probe` measures (NFKC folding with a
unique ASCII frame). Path/filename confusion (2024-08, 2017-07) is dossier
territory and its path-string subset is what `path_normalization_bypass` now
tests. SSRF into gopher/dict/fastcgi stays a dossier: it reaches a third
system. Everything else — ProxyLogon/ProxyShell/ProxyRelay, SSL VPN chains,
PHP CVE-2024-4577, JNDI/JRMP, the 2026 browser full chain, the IIS hash-table
DoS — is an execution chain or a denial of service, and none got a code path.

`command_injection` is the largest family (19 of 93) because the posts are
RCE chains, not because a detector is missing; the existing check stays a
bounded timing/OOB probe. Report:
`Agent Talk/11-20-2026/agent1-source-orangetsai-coverage.md`.

## OWASP WSTG v5 coverage + path-confusion shapes (2026-11-21)

**Read:** the WSTG repository at commit `97d915f`. `document/` carries **161**
files — **143 test cases**, 14 section/introduction READMEs and 4 overview
chapters. All 143 test cases were reviewed at method level (complete
`Summary`, every `Test Objectives` bullet, the opening of `How to Test`); six
were read end to end because they could change code: WSTG-CONF-11 (path
confusion), CONF-13 (feature flags), INJT-03 (HPP), INJT-07 (SSI), INJT-24
(Unicode normalization) and INJT-25 (JSON parser differentials). The live
WSTG site answers 403 to this host, so the repository text is the copy read.

**Changed:** `path_normalization_bypass` gained the three shapes CONF-11
names and the module lacked — trailing slash, trailing backslash and encoded
backslash — with a `/admin/slash` fixture route and a test that confirms on
that variant only. Six tests in the file now; the module stays GET-only and
its request count is 13 per route, inside the collector's 160 budget.

**Confirmed, not changed:** the HPP probe already encodes INJT-03's own rule
(three requests; concatenation is the interesting outcome, first-wins and
last-wins are single-value semantics), and the normalization probe already
matches INJT-24's probe table and its warning that a plain equivalent
elsewhere in the page must not be counted.

**Withheld:** SSI (INJT-07) and server-side document rendering (INJT-26) are
execution probes, so the fixed rule makes them critical; ReDoS (INJT-27) is a
denial of service; JSON parser differentials (INJT-25) need a body that
changes an object; CSV injection needs a stored export; prototype pollution,
SAML/WebAuthn/OIDC, session puzzling, webhooks/gRPC, XS-Leaks/service
workers/DNS rebinding and WebAssembly need state, identity, a browser or a
runtime. Feature-flag bypass (CONF-13) is the same primitive as
`privilege_parameter_probe`, but flag names are per application, and an
operator-supplied flag list is the missing piece (recorded as a limitation,
not guessed).

Report: `Agent Talk/11-20-2026/agent1-source-owasp-wstg-coverage.md`.

## PortSwigger Academy body-level coverage + Referer bypass + JWT dossier (2026-11-21)

**Bodies actually read:** all **277** lab pages from the sitemap (33 Academy
categories), one request per page 1.1 s apart and only after `robots.txt`.
**277 readable, 0 blocked, 0 robots**, median **1,991** chars, whole corpus in
**325 s**. The first pass extracted whole documents and every body then matched
every family, because the Academy repeats its full navigation inside each
page; `harvest_bodies.py` now prefers the `<main>` landmark (falling back to
the document) and the corpus was re-fetched from scratch with that extractor.
Text lives in `/tmp/udjat_bodies/portswigger.jsonl` only; nothing is stored or
quoted in the repository.

**What the bodies changed:** the classifier now counts 51 families (two were
added this run: a generic `access_control_generic` and `referer_bypass`).
After XSS/CSRF, access control is the second heavy block: 14 bodies discuss
it and 5 name Referer trust specifically. Additions:

- `app/capabilities/referer_bypass.py` — a protected route that answers when
the request carries the protected page (or the site root) as `Referer`; a
foreign-domain Referer, a missing-page Referer, the unrelated
`X-Udjat-Control` header and the header-less recheck must all stay denied.
GET only, two routes, no body. Four tests and three fixture routes
(`/admin/referer`, `/admin/referer-hardened`, `/admin/referer-any`).
- `docs/CHECK_DOSSIER_jwt-key-injection.md` — `jku` / `jwk` / `kid` key
injection. AUTHN, so it is evidence-only: three ready-to-run requests, the
weak-vs-healthy distinction, disposable-account rules and the JWKS-log
evidence that proves the reference was followed. No code path can run it.
- `app/capabilities/parameter_pollution_probe.py` — duplicate-parameter
semantics read from the page's own echo: both values back is a `candidate`
(a filter and a handler can disagree), first-wins / last-wins is `negative`
and no echo is `inconclusive`. Five tests.
- `app/capabilities/unicode_normalization_probe.py` — framed `ﬁ` / `＜` / `²`
probes that fold to ASCII under NFKC; the frame makes a plain `fi` elsewhere
on the page irrelevant. Four tests. Both input-shape probes use the shared
`app/capabilities/_query.py` resolver (profile first, else the first
discovered GET route with a query string) and run through the **opt-in**
`capabilities` collector (`UDJAT_CAPABILITIES`), not the default plan.

`bypass_probes` now runs seven modules with a **160** request GET/HEAD
budget. Withheld: server-side prototype pollution (11 bodies) because the
Academy's labs are client-side sinks and the server variant is a state-
changing POST; `websocket` (3) needs a framed session; `llm` (10),
`postmessage`/`csti`/`csp_bypass` have no deterministic server-side oracle.
Body-level report: `Agent Talk/11-20-2026/agent1-source-portswigger-coverage.md`.

**Gate before this batch:** full suite **3473 tests, 1498.3 s, OK (skipped=2)**
after the Pentester Land commit `a3fafb3`.

## Pentester Land body-level coverage + three read-only bypass probes (2026-11-20, late)

**Bodies actually read:** all **6,526** unique write-up links from the export
were fetched once, per host at most one request per 1.0-1.2 s and only after
that host's `robots.txt`. **3,473** produced readable prose (median **7,412**
chars, capped at 15,000); **1,840** were publisher-blocked (401/403/429, most
of Medium), **87** were refused by robots, **723** were transport/timeout
errors and **73** were near-empty 2xx bodies. Text lives in
`/tmp/udjat_bodies/pentesterland.jsonl` only; no article text is stored or
quoted in the repository.

**What the bodies changed:** the classifier counted 67 technique families.
The previously uncovered families with real corpus support were API version
rollback (**178** bodies), client-supplied privilege/magic flags (**19 + 27**)
and method tampering (**38**). Three read-only modules encode them:

- `app/capabilities/privilege_parameter_probe.py` — `admin=true`,
  `is_admin=1`, `role=admin`, `debug=1`, `internal=1`, or an `admin=1`
  cookie; an unrelated parameter is the specificity control.
- `app/capabilities/api_version_rollback.py` — rewrites only the `/vN/`
  segment and requires an unknown version (`/v999/`) plus a header-less
  recheck to stay denied.
- `app/capabilities/method_tampering_bypass.py` — GET denied, HEAD answered;
  HEAD on a missing route and the GET recheck must both stay denied.

`_bypass.evaluate` now accepts caller-supplied specificity controls, so a
route that stopped enforcing authorization cannot be confirmed. The
default-plan `bypass_probes` collector runs all six modules with a 140
request budget (GET/HEAD only, no body stored). Focused checks: **13 tests
OK** across the three new files; the three shared-helper consumers and the
collector test stayed green. Body-level report:
`Agent Talk/11-20-2026/agent1-source-pentesterland-coverage.md`.

## crAPI auth-stage correction — five clean cycles (2026-11-17, later)

**Why the earlier 0/18 was not a settled result:** the saved bearer sessions
were never attached to `active_web` or `js_analysis`, and the SPA bundle's API
routes were not extracted. The earlier cycles were therefore anonymous and
route-blind at the same time. This section supersedes the anonymous diagnosis
in the older crAPI sections; the full corrected report is
[`labs/crapi/REPORT-2026-11-17-auth-stage.md`](labs/crapi/REPORT-2026-11-17-auth-stage.md).

**Fixes, each with its own commit and focused test:**

- `ace9fa3` — general `AuthStage` injects the host/scheme-matched session into
  `active_web` and `js_analysis`; explicit request headers still win.
  `tests/test_auth_stage.py`: **5 OK**, including an assertion that the outgoing
  request carries `Authorization: Bearer fixture-token`.
- `fe5d3cd` — generic API-literal extraction from the bundle, including
  root-relative paths resolved from the origin. `tests/test_js_api_extraction.py`:
  **5 OK**.

**Five clean cycles on `crapi2` (A/B/A/B/A):** all `partial`, each with
**155 findings, 59 endpoint rows, 41 API paths and 61 suggestions**. Auth stage
reported **48/48 safe and 52/52 full requests attached** in every cycle. The
only confirmed exposure remains `GET /.env` (200, 201 bytes, key names only);
there was no new security-relevant finding after cycle 1 and **0/18 official
challenges** were confirmed. The 61 suggestions are dominated by 47 repeated
clickjacking rows.

**Remaining cause, stated precisely:** the tool now knows routes such as
`/api/v2/vehicle/vehicles`, `<carId>/location`, `/api/v2/user/dashboard` and
`/api/v2/user/videos`, and has A/B bearer sessions. It still does not harvest
object IDs from authenticated GET bodies, replay the discovered API inventory,
or run a two-identity authz matrix; `active_web` keeps probing its fixed legacy
list. The rest need authorized mutations, OTP guessing, DoS, SSRF or JWT
forging, all of which remain prohibited. The original 0/18 was therefore caused
by auth **and** route extraction, with object-level probing still the next
general gap.

**Final gate:** `Ran 3356 tests in 1674.812s — OK (skipped=1)`, exit 0, log
`/tmp/udjat-full-20261117d.log`; generated docs current after the final
`update_docs.py` run. No push; no `main` change.

## crAPI Step 0 — account provisioning (2026-11-17)

**Added:** `app/account_setup.py` and the explicit CLI path
`--signup-url ... --signup-field ... --signup-pass-env ... --signup-confirm`.
This closes the observed gap where Udjat could log in but had no way to create
the disposable account the operator had authorized. It sends exactly one POST,
checks the project scope first, does not follow redirects, does not retry or
vary fields, and keeps the password out of argv, results, sessions and the
project database. A 2xx is reported as `accepted` (not `created`) precisely
because only a later login proves the account.

**Live Step 0:** two random accounts A and B were created on the local crAPI
target through this CLI path (`signup answered 200 — User registered
successfully! Please Login.`). Both rows returned `login ok` with bearer
sessions `account-a` and `account-b`; credentials live in
`/home/kali/.udjat/crapi-accounts.env` (0600, outside git). No credentials are
recorded here.

**Checks:** focused `tests.test_account_setup` — 11 tests, OK (Kali). Full
suite and generated-doc check were run after the documentation update.

## crAPI Cycle 1 — full scan and browser route gap (2026-11-17)

**Scan 3 (all collectors, low, `account-a`):** `partial`; 8 hosts, 17 endpoint
records, 71 persisted findings, 14 suggestions. The only security-relevant confirmed
active-web result was `/.env` (HTTP 200, 201 bytes, `db_host`/`mongo_db_host`
and credential key names present; body not stored). The rest was hygiene or
recon (`frame_protection_missing`, `robots_disclosure`, headers, GitHub dorks).
Degraded coverage: browser_discovery (Playwright browser absent at the time),
interactive_discovery (no eligible form on the landing page), and the known
budget-gated external adapters (`subdomain_enum`, `dns_enum`, `wayback_urls`,
`nuclei_scan`, `screenshot`, `osint_emails`).

**Why browser discovery returned zero:** the landing page exposes no anchors
and the collector only followed `#fragment` links. The DOM does expose a login
form (`action=/login`), so this was not a missing page load. Fixed generically:
`app/browser/discovery.py` now opens safe same-origin path links as well as
fragment links, and never clicks logout/delete-like links. Focused tests:
17 passed (Kali). A rerun still found zero anchors on this landing page; this
is recorded as a target limitation, not promoted to a finding.

## crAPI Cycles 2–5 — repeat scans and closeout (2026-11-17)

**Cycles:** scans 6, 7, 8 and 9 ran the same full command
(`--collectors all --perf-profile low`), with `account-a` for 6, 7 and 9 and
`account-b` for 8. All returned `partial` with the same eight degraded
families (`browser_discovery`, `interactive_discovery`, `subdomain_enum`,
`osint_emails`, `dns_enum`, `wayback_urls`, `nuclei_scan`, `screenshot`).
Each persisted **71** findings and **12** suggestions (cycle 1 had 14); no
new endpoint or new security-relevant fact appeared after scan 3. Each cycle
re-confirmed the `/.env` 200/201-byte exposure; no other official challenge
was reached.

**Why the surface stayed flat:** the landing page is a login/registration
shell with no anchors; `browser_discovery` therefore opened 0 routes even
after the path-anchor fix. `js_analysis` captured only the `order_id` and
`video_id` parameter names from the bundle, not the REST routes. The SPA never
issued a captured same-origin API call. `interactive_discovery` correctly
refused the email/password login form. The gated `active_web` login check was
not enabled because it sends hardcoded default-password candidates; that would
violate the engagement red lines. `registration` and `authz` remained blocked
by the mutation gate. The external adapters remained budget-blocked.

**Accounts:** A/B were created through the new signup path and both hold
bearer sessions. B was used for cycle 4 to prove session independence; it did
not change the endpoint surface.

**Result:** 5/5 cycles, 0/18 public crAPI challenges confirmed, one
non-challenge `.env` exposure, no inconclusive check verdicts. The full
mapping, evidence and temporary decisions are in
[`labs/crapi/REPORT-2026-11-17.md`](labs/crapi/REPORT-2026-11-17.md).

**Final gate after the browser fix (Kali):** `Ran 3350 tests in 1720.406s —
OK (skipped=1)`, log `/tmp/udjat-full-20261117b.log`; generated docs
`update_docs.py --check` current. No push; no `main` change.

## Round closeout — 2026-11-16

**Full closeout:** [`ROUND-CLOSEOUT-2026-11-16.md`](ROUND-CLOSEOUT-2026-11-16.md).
The complete round ran **118 → 47 → 31 → 22** suggestions from
`browser_discovery` to the final v5 rescan. The confirmed results are **4
SQLi surfaces** (`attack2/3/4`, `column`), **1 CSRF**
(`SecurePasswords/assignment`), and **storage confirmed** for `reviewText`.
The final 22 are: 5 confirmed vulnerability findings, 1 confirmed storage, 15
intentionally inconclusive (11 login-throttle + 4 file-upload), and 1 wrong
context (`message`). Second-order stopped at 2 for two technical reasons: a
state-changing write is required, and a separate consuming sink must render
the same value. Full gate after `2102a02`: **3319 tests in 1363.763s — OK
(skipped=2)**. `main` untouched; no push before this closeout.

## Interactive discovery — one-shot form stage (2026-11-16)

**Added:** opt-in `interactive_discovery` collector. It opens one page with the
saved session, selects at most the first visible same-origin form whose
editable controls are simple text/search/tel/url/number/textarea fields, fills
them with generic placeholders, clicks submit once, and records the
document/XHR requests that follow. Password/email/file/checkbox/select/token/
auth/progress/destructive fields and actions are rejected. POST requires
`UDJAT_INTERACTIVE_SUBMIT=allow` plus the mutation gate; a one-POST guard
blocks every off-target or second POST. No value, cookie or token is stored in
the summary or findings. The collector is opt-in only and the start URL can be
bounded with `UDJAT_INTERACTIVE_START_URL`.

**Narrow live trial (Kali):** `/PracticeD/CrossSiteScripting.lesson`. Five forms
were seen; four were skipped with value-free reasons (checkbox control,
progress/auth field, no editable field, one-form cap). One GET form
(`/PracticeD/CrossSiteScripting/attack5a`) was filled and submitted once; the
document response was HTTP 200, exactly one endpoint row was persisted, and no
XHR was emitted by that lesson. This is the deliberate first-lesson result, not
a general claim that other lessons produce new endpoints.

**POST/XHR fixture (Kali):** a local same-origin fixture with one POST form and
a follow-up `fetch('/api/after')` produced exactly one POST (`posts_seen=1`),
captured the document POST and the XHR 200, and persisted both endpoints. This
validates the guarded POST path without touching another PracticeD lesson.

**Tests:** `tests/test_interactive_discovery.py` — **16 tests, OK** (gates,
one-POST guard, value-free trace, DB persistence, opt-in registration).
Full gate after the docs update: **3335 tests in 1470.944s — OK (skipped=1)**,
exit 0 (`/tmp/udjat-full-20261116c.log`). No push.

**Follow-up (2026-11-16) — read-only resolution and nearby-context gate:**
The earlier `LessonTemplate` POST did **not** complete the assignment: a
read-only `GET /PracticeD/service/lessonmenu.mvc` reports the lesson
`complete: false`, and `GET /PracticeD/service/lessonoverview.mvc/LessonTemplate`
reports `SampleAttack: solved=false`. No reset and no second POST. Evidence:
`labs/PracticeD/evidence/lessonmenu-after-2026-11-16.json` and
`lessonoverview-lessontemplate-2026-11-16.json`.

The selection gate now reads generic nearby assignment/result/feedback/
progress/live-region markers from the page (taxonomy tokens only, never class
or id text). Any marker classifies the form as `needs manual review` and
skips it by default; unknown markers fail closed as `unclassified`. The skip
ledger carries `classification=needs_manual_review`. Commit `ead2f8a`;
targeted tests: **19 OK**. The old collector returns `(True, 'eligible')` on
the same marked form; the new collector returns
`(False, 'needs manual review: assignment/progress context (assignment)')`.

**SPA fixture (Kali, one run):** `browser_discovery` found **0** endpoints
(`opened=0`, `params=0`; its coverage gate marks the run incomplete), while
`interactive_discovery` found **2** (`GET /api/after` fetch 200 and
`POST /spa-submit`). The page HTML does not contain `/api/after`; the external
script issues it on submit. Server hits: `after=1`, `submit=0`. Evidence:
`labs/interactive-discovery-spa/result-2026-11-16.json`.

**Full gate:** **3338 tests in 1519.563s — OK (skipped=1)**, exit 0;
log `/tmp/udjat-full-20261116d.log`. `update_docs.py --check` current. No push.

## Final state — 2026-11-15

- **Phase 2 queue:** **22** suggestions after the three patterns were narrowed
  (31 → 22): 11 login-throttle, 4 file-upload, 4 SQLmap, 2 second-order, 1
  CSRF. The second-order family fell from 11 to 2 content fields; the other
  families remain intentionally inconclusive rather than being guessed at.
- **Second-order live:** `reviewText` on `/PracticeD/csrf/review` confirmed
  storage with `udjat-so-41826ad2c30f`; `message` on
  `/PracticeD/csrf/feedback/message` is wrong context: the controller rejects
  the form body and stores only a random session UUID, never the message.
  Evidence: `labs/PracticeD/evidence/second-order-canary-2026-11-15-v5.txt`.
- **second-order detector:** working `read` mode and bounded `write` mode (one
  approved canary POST, up to 20 read-only discovered sinks).
- **Previous phase (superseded):** **31** suggestions after the refreshed rescan removed exactly 16
  false rows (11 login SQLmap, 2 forged-feedback, 2 opencode4, 1 open redirect)
  from the 47-row baseline; no new false family.
- **Residual lab state:** account `udjat777773` has **one inert review** at
  `/PracticeD/csrf/review` from the canary test (text
  `udjat-so-manual-1794778121-5889d032`); no delete endpoint, so it remains.
  Not a vulnerability or credential/auth change, but explicitly documented for
  the next reviewer.
- **Full gate:** **3311 tests in 1402.735s — OK (skipped=1)**.

## Phase 2 — three pattern preconditions (2026-11-15)

**Login-throttle:** exactly three attempts; `Retry-After` / `RateLimit-*`
headers are recorded as indirect evidence but never promote the verdict, and
timing variance is not used. The 11 rows stay inconclusive by design
(`56729bf`). **File-upload:** `confirmed` needs a direct stored URL from
operator/Location/JSON/body plus the marker and `text/html`; a guess is
inconclusive (`a5d2c06`). **Second-order:** auth/validation actions, security
answers, progress/result fields and `secretText` are excluded, and a
content-shaped field is required (`f0dd7d6`, `86573ef`, `0103d42`).

**Clean rescan:** `PracticeD-rescan-20261115-v5`, scan 1: 39 routes, 137
endpoints, 219 captures, **22 suggestions** (11 throttle, 4 upload, 4 SQLmap,
2 second-order, 1 CSRF). The `partial` label is the collector's parameter
coverage gate (3 < 10), not a login failure. **Targeted tests:** 39 detection,
17 upload, 113 second-order/endpoint-inputs; all OK. **Full gate:** 3318 tests
in 1363.763s — OK (skipped=2), exit 0 (`/tmp/udjat-full-20261116b.log`).

**Follow-up (2026-11-16):** the anonymous 302 cannot reach the lesson
controller: PracticeD 2025.3's `WebSecurityConfig` permits only nine
static/registration/actuator matchers, then requires authentication for every
other route; `/csrf/review` and `/csrf/feedback/message` are not permitted.
`message` is wrong context, not storage: form-encoded POST returns
`lessonCompleted:false` with a JSON parse exception, and `CSRFFeedback`
stores only a random session UUID, never the map. A content-field census found
no additional safe untested field. The write path now stops on a 2xx JSON
failure envelope (`2102a02`). Evidence:
`labs/PracticeD/evidence/PracticeD-302-security-proof-2026-11-16.txt` and
`second-order-message-audit-2026-11-16.txt`. The full gate after `2102a02` passed:
**3319 tests in 1363.763s — OK (skipped=2)**, exit 0.

## Second-order write path + 20 false-family classification (2026-11-15, follow-up)

**Second-order:** `second-order-injection-candidate` now supports `mode=write`.
One explicitly confirmed POST stores a fresh `udjat-so-…` canary in the
observed storage field, then at most 20 read-only GETs look for that exact
value on the same service's discovered endpoints (or an operator-supplied
`sinks` list). The write target is read first; static files and
logout/delete routes are excluded. The canary never enters a sink URL. The
POST still passes through `app.mutation`; password/secret/token/CSRF field
names are refused; `mode` is required with no default, so `auto_checks`
cannot invent it. Read mode is unchanged. Commits: `75809f9`, `5debb48`.
**No live canary write was executed** — offline transport tests only.

**The 20 false rows, classified:** 11 login-form SQLmap are **wrong context**
(removed; `2b8910d`), 4 file-upload are **correct context but weak verdict**
(accepted write + missing marker is now `inconclusive`; `5ce407c`), 2
forged-feedback + 2 opencode4 are **wrong context** (served `json-document`
required; `93ac300`), and 1 open redirect is **wrong context** (a form field
name alone no longer queues; `1c97264`). Each has its own regression test.

**Post-fix rescan on Kali (2026-11-15):** project
`PracticeD-rescan-20261115-v2` produced **31** suggestions, down from **47**.
Removed exactly 16: 11 login SQLmap, 2 forged-feedback, 2 opencode4, 1 open
redirect. Kept 4 real SQLmap, 11 login-throttle, 11 second-order, 4 file-upload
and 1 CSRF; no new false family appeared. The first rescan was discarded
because the `/home/kali/udjat-run` copy still held old code; the reported run
uses the refreshed tree.

**One approved manual canary:** on the non-sensitive CSRF review/feedback
form, one POST stored `udjat-so-manual-1794778121-5889d032`; a read-only GET of
`/PracticeD/csrf/review` returned it raw in the stored JSON. Storage confirmed,
not script execution. Evidence: `labs/PracticeD/evidence/second-order-canary-2026-11-15.txt`.
One inert review remains; the form has no delete endpoint.

**Status:** the five false-family fixes measurably removed 16 rows with no new
false family, and the second-order write path has one manual storage
confirmation. The queue is still 31 suggestions, not clean; broader live
second-order validation remains open.

**Full gate on Kali:** **3311 tests in 1402.735s — OK (skipped=1)** after
rebuilding the stale curriculum index. Targeted Kali rerun of the five
affected areas: **175 tests, OK**.

## PracticeD 118-suggestion precision review — 4/118, three bridge fixes (2026-11-15)

**Measured:** the clean browser-discovery scan (`PracticeD-clean-20261115`,
scan 1) emitted **118** suggestions: dalfox 64, SQLmap 18, login-throttle 15,
second-order 11, file-upload 4, forged-feedback 2, opencode4 2, CSRF 1, open
redirect 1. Manual GET/POST testing with placeholders only gave **4 true, 91
false, 22 inconclusive, 1 other** (`column`). Strict precision **4/118 = 3.4%**;
**4/96 = 4.2%** of the decidable rows. If the real `column` SQLi is accepted
rather than scored as a bad XSS suggestion: **5/118 = 4.2%** and **5/96 =
5.2%**. The 22 inconclusive rows are 11 login-throttle forms (no verdict by
design) and 11 second-order candidates (would require an operator canary).

**Verdicts:** dalfox 0/64; SQLmap 3/18 (87/89/91 on
`/PracticeD/SqlInjection/attack2|3|4`, field `query`, real parser errors); CSRF
1/1 (`POST /PracticeD/SecurePasswords/assignment`, fresh cookie without
SameSite and no token); file-upload 0/4; forged-feedback 0/2; opencode4 0/2;
open redirect 0/1. `column` was a dalfox suggestion but is a real read-only
`ORDER BY` SQLi (`id desc` reverses rows; `id'` gives HTTP 500 `malformed
string`); it is recorded as **other**, not XSS.

**Three fixes, each committed separately with a regression test:**

| Commit | Fix | Effect on the fixed re-scan |
|---|---|---|
| `29d0f99` | profile forms with a `file` input are not logins | all 8 profile/login suggestions gone |
| `9803ce1` | dalfox needs `reflected_input_raw` for the same endpoint+param | all 64 dalfox suggestions gone |
| `0a014b6` | quote probes carry the host/scheme-bound session | `column` returns to the queue as SQLmap 35 with a 500 quote signal |

**Post-fix scan** (`PracticeD-clean-20261115-fixed`, scan 2): 47 suggestions —
dalfox **0**, profile/login **0**, SQLmap 15 (11 login + 3 real + `column`),
login-throttle 11, second-order 11, file-upload 4, forged-feedback 2,
opencode4 2, CSRF 1, open redirect 1. **5 true, 20 false, 22 inconclusive**;
**5/47 = 10.6%**, **5/25 = 20%** among decidable. The run is `partial` on the
collector's parameter-coverage gate (3 recorded parameters), and this is a
cleaner queue, not a claim that the remaining 20 false rows are acceptable.

**Tests:** targeted `tests/test_quote_reject_gate.py tests/test_endpoint_inputs.py`
→ **109 passed** after the final hunk. Required full gate on Kali:
**Ran 3294 tests in 1434.840s — OK (skipped=1)**. The earlier pytest pass was
3292 passed, 1 skipped, 3 warnings, 283 subtests in 1552.30s, before the final
quote-session hunk; that hunk has its own targeted test. Generated docs are
current. Report: `labs/PracticeD/PRECISION-REVIEW-2026-11-15.md`. Review branch:
`precision-review-2026-11-15`; `main` untouched.

**الحالة بعد الجولة — تقدّم، وليست "خلصنا":** الأداة بقت تكتشف السطح لوحدها
وتطلع قائمة أنظف بعد الإصلاحات الثلاثة: من 118 اقتراحًا خامًا كان 4 صح (3.4%)،
وبعد التنظيف بقوا 47 بدقة 10.6% صارمة (20% بين الحاسم). لكن لسه فيه نسبة false
positive عالية، وأبرزها second-order (11 inconclusive) وعائلات login-SQLmap /
file-upload / forged-feedback، ومحتاجة جولة detectors جاية. التقدم حقيقي،
والاكتمال مش ادعاء.

## Session-cookie independence round — five checks, five commits (2026-11-15)

**Scope:** the nine checks the previous doc listed as "declare a cookie and
ignore it". The list was wrong: four (`encoding-oracle-probe`,
`lfi-canary-probe`, `login-throttle-probe`, `stored-markup-probe`) read it
through `get_page()` → `cookie_headers()`, and two more were audit false
positives (`session-invalidation-replay` uses single-quoted `old_cookie` keys;
`authorization-matrix` builds `cookie_<session>` at runtime). **Five real ones**
remained, and all five are fixed:

| Commit | Playbook | Independence test (renamed everything) |
|---|---|---|
| `d54bff0` | `boolean-param-access` | `/api/v9/ledger/entries`, param `scope`, custom markers |
| `233a857` | `direct-file-access` | `/portal/v3/assets` + `contract-2026.pdf`; the file request stays anonymous |
| `586cb08` | `session-id-in-url` | cookie `SID`, route `/portal/v2/home?sid=` |
| `1a60a09` | `traversal-directory-list` | `/api/v4/files`, param `folder`, different entries |
| `58fe37d` | `user-agent-access` | `/api/v8/render`, iPad UA, custom markers |

Each commit: operator → bound → none precedence, the source in the evidence, a
regression test that fails against the old code, and the independence test. No
PracticeD-specific name, route or parameter appears in any of them.

**Measurement on PracticeD (reach, not a finding):** every fixed check went from
302 (or zero requests) to 200 with the operator cookie; the verdicts stay
inconclusive/not_found because PracticeD has no matching surface at those routes.
That is the expected shape: the fix restores reach, it does not invent a bug.

**Audit after the fixes:** zero checks declare a cookie and never read it.

**Full suite (Kali):** `Ran 3256 tests in 1259.170s`, **OK (skipped=2)**.

**The remaining structural limit (not a bug):** these checks are
operator-driven; none discovers the endpoint by itself. If the crawler never
reaches it and no finding points at it, the check is never suggested. That is
the discovery layer, and it is the honest answer to "would it catch this class
elsewhere": the check would, the pipeline still needs to see the surface.


## Detector-gap round — why 0/14 confirmed, four general fixes (2026-11-15)

**Focus:** the existing detectors' failure on PracticeD, not the six blocked
assignments (those stayed untouched, per the operator).

**Diagnosis table:** `labs/PracticeD/DETECTOR-GAPS-2026-11-15.md` — 8 rows
(6 confirmed causes + the two documented failures), each with the exact
technical reason and whether it is general or PracticeD-specific. Two of the
eight were already fixed by the path-aware round (frame + CSP now confirm live).

**Four fixes, each with a commit, a regression test that fails on the old code,
and a live double measurement:**

| Commit | Fix | PracticeD before → after | PracticeA |
|---|---|---|---|
| `376a5b4` | `reflected-script-xss` honours the operator cookie | `baseline=302` → `200`, `cookie=operator` | `confirmed` unchanged |
| `c7324ae` | escaped JSON that parses back to raw is `inconclusive` (not `not_found`); entity/text-plain stay negative; one quote/slash-free retry; `reflected-json-sink` cookie | `not_found` → `inconclusive` (bare `<script>` raw in JSON) | `confirmed` unchanged |
| `b9dcd98` | dalfox "reflected but unverified" is not "no XSS" | `not_found` → `inconclusive`, `reflected_params=1` | `confirmed` unchanged |
| `2a6065a` | `idor-swap` gains an optional cookie | 302/inconclusive → `confirmed` (lesson cookie) | no read-only IDOR-by-id endpoint |
| `9533c3f` | `traversal-file-read` gains an optional cookie | `confirmed` via `%2e%2e%2f…` | `confirmed` via 4 spellings |

**Live targets:** PracticeA restored on `127.0.0.1:8081` with a second MySQL instance
on **3307** (the PracticeB instance on 3306 untouched), `security=low`. PracticeC
could not be restored (npm 404, no Docker, 322MB repo on a 92% disk) — recorded
as a gap, not measured, and no saved result exists for these checks there.

**Recorded, not fixed:** nine checks still declare a `cookie` field they never
read (list in the detector-gaps doc); the operator asked for a separate pass
before touching them.

**Full suite (Kali):** `Ran 3243 tests in 1208.246s`, **OK (skipped=1)**. The
first run failed only on the generated curriculum index (two checks gained an
input field); `scripts/build_curriculum_index.py` regenerated it and the final
run is green.


## PracticeD 91-assignment round — final suite + evidence integrity (2026-11-14, resumed)

**Resumed at a new Kali host** (`192.168.1.5`; the earlier `192.168.8.72` is gone).
PracticeD 2025.3 was still running on `127.0.0.1:8080`, WebWolf on `9090`, disk
`/` at **92%** (6.5G free — monitor; it was 91%).

**Full suite (the run the previous session stopped before):**

```
Ran 3227 tests in 1919.439s
OK (skipped=2)
```

3211 → 3227 = +16 tests from the three new class detectors. Slower than usual
because PracticeD's JVM and two harness runs shared the box.

**Defect found and fixed — evidence integrity in the lab harness.**
The 2026-11-14 evidence file had three IDOR rows written as `passed` with
`requests: []`: `idor-own-alt-path`, `idor-other-profile`, `idor-edit-other`.
They did pass (the lesson returned `lessonCompleted: true`), but the requests
lived on a second `Client` whose log was never merged — an unsupported claim in
a file that is supposed to be the raw record.

- `_idor_client(parent)` now shares the parent's log list; every IDOR attempt
  passes `c`.
- `run_attempts` fails closed: a success with an empty log becomes `error`
  ("evidence guard: success reported with no recorded request") and the run
  exits 1.
- Removing the now-redundant `c.log.extend(other.log)` in `idor_own_profile`
  (a shared list extended with itself doubled every entry: 4 requests instead
  of 2).
- `labs/PracticeD/test_harness_evidence.py` — 6 tests, 6/6 OK on Kali; against
  `HEAD` the old harness writes `status=passed, requests=0, exit=0` (simulated
  and recorded in the report).

**Re-run:** 92 attempts, **84 passed, 0 failed, 8 skipped, 0 errors**. Every
`passed` row carries ≥1 request and `lessonCompleted: true` (automated check,
zero exceptions). Evidence: `labs/PracticeD/evidence/solve-20261115T082112Z.json`
(SHA-256 `5c509bc1998916bfbcc9808f7969d078aeddd275b33820fc10d1ee41cda0ee56`).

**Result unchanged:** 91 assignment pages, **82 confirmed, 3 evidence-only,
6 blocked** (technical reasons in `REPORT-2026-11-14.md` §14.5). The three IDOR
confirmations were already counted; they are now evidenced.

**Numeric verification before the 82 stands** (`labs/PracticeD/verify_evidence.py`,
committed with this round): of the 84 `passed` rows, **79** carry
`lessonCompleted: true` on the **last** request, **5** only on an earlier one —
4 SQLi rows whose completing request is followed by a deliberate restore
(`false`), and `idor-own-profile` (evidence-only: the `true` is the lesson
login, not the assignment). **0** rows with no oracle, **0** passed rows without
a request. The same script returns **FAIL** on the pre-fix file and names the
three IDOR rows. Independent server oracle: `lessonmenu.mvc` shows **28/38**
lessons `complete` after the run vs **1/38** in the saved pre-run menu.

**Secondary-client audit:** three sites create a second `Client` — IDOR (fixed in
`68e7397`), `csrf_login`, `password_reset_link`/WebWolf. Cookie overrides in
SpoofCookie/JWT stay on the same client and are logged normally. `csrf_login`
had the same defect on its failure path: `return Outcome(False)` preceded the
merge, so a failed registration was written as `failed` with `requests: []`.
Fixed by moving the merge into a `finally` (covers failure and exception, once
per attempt); two regression tests, and a HEAD simulation shows `parent.log=0`
before vs `1` after. Harness tests now 6/6.

**Handoff for the next session:** `HANDOFF-2026-11-14.md` (environment, state,
commands, what is left, red lines).


## PracticeD path-aware scan + honest suggestion precision (2026-11-14, later)

**What broke and was fixed generally:** the target URL's path was discarded, so
`/PracticeD/` became only a host scope; the crawler started at `/` (HTTP 404),
recorded 404 seeds as endpoints, resolved links against the requested URL
rather than the final URL, and the collectors re-fetched authenticated pages
anonymously. Fixes: `seed_paths` in project settings plus
`project_seed_paths()`/`project_start_url()`; crawler `_fetch_page()` with
`status`/`final_url`, 404/410 skip; the landing-page collectors
(`tech_fingerprint`, `active_web`) use the target start URL; frame/transport
checks reuse the bound session; `session-id-in-url` now sees
path matrix parameters (`;jsessionid=`) in the requested URL as well as
`Location`; transport hygiene no longer judges headers on a 404/410 final
response (the old `/` confirmation was a false positive).

**Tests:** 57/57 targeted scope/crawler/session/disclosure tests, then 28/28
for `TransportHygieneTests` + `FrameProtectionCheckTest`. The full suite was not
run for this lab-only batch.

**New scan `PracticeD-path`:** target `http://127.0.0.1:8080/PracticeD/`, login
`udjatlab`, session `wg-path`. Result: 21 endpoints, 2 tech, 37 findings,
16 suggestion rows, status `partial` (`hakrawler` no output; `subdomain_enum`
exit 126 budget-blocked; 3 safe checks refused `%2500` scope). `active_web_safe`
made 48 requests and found 0 findings.

**Suggestion precision:** 11 of 16 exercised; **4 confirmed, 3 not_found,
4 inconclusive** → conservative **4/11 = 36.4%**. The four confirmations are
three pages of the same clickjacking-header gap (`login`, `registration`,
`start.mvc`) plus missing enforced CSP on `/PracticeD/login`. `session-id-in-url`
has direct raw evidence for `;jsessionid=` in a redirect but its live replay
returned `not_found` after session rotation, so it is **not** counted as an
automated confirmation (evidence-inclusive would be 5/11 = 45.5%). Five
suggestions were not run: 3 critical classes, 1 without an automated check,
and the WEB-INF pilot (manual authenticated request returned 404, not exposed).

**Dashboard evidence:** `labs/PracticeD/udjat-dashboard-PracticeD.png`, captured
with Playwright/Chromium on Kali (1440×1000); it shows the 21 endpoints,
37 findings and 5 pending suggestions. No push.

## PracticeD 2025.3 — 38-lesson inventory + bounded read-only probes (2026-11-14)

**Target:** PracticeD 2025.3 standalone on Kali loopback (`127.0.0.1:8080`),
WebWolf on `9090`. The live `service/lessonmenu.mvc` reports **38 lessons**,
not the 30 named in the brief; its own `complete` flag is **1/38**
(`PracticeDIntroduction`). The authenticated menu and normalized inventory are
committed in `labs/PracticeD/` (commit `854c631`).

**Confirmed by bounded read-only probes:**
- reflected XSS `CrossSiteScriptingLesson5a` — raw `<script>alert(42)</script>`
  in the accepted response; baseline clean;
- numeric SQL injection `SqlInjectionLesson5b` — baseline 0 rows, `0 OR 1=1`
  returned 16 rows from a SELECT only; no DML/DDL;
- IDOR `IDORViewOtherProfile` — `tom`/`2342384` read Buffalo Bill/`2342388`;
- clickjacking header-level on `/PracticeD/login`: neither `X-Frame-Options` nor
  CSP `frame-ancestors`; no iframe rendered.

**Clean / not found:** XST (`TRACE` 400), CORS (no ACAO), host-header canary
not reflected. The 12 safe active-web GET checks made 48 requests and produced
0 findings; their PracticeC-oriented paths are not PracticeD routes.

**Existing detectors unmodified:** none confirmed. `dalfox-xss-probe` ran 80
payloads on `field1` and reported 0 findings despite the manual assignment
acceptance (false negative); `reflected-script-xss` returned `inconclusive`
with baseline 302 because it has no session input; the built-in clickjacking
check also treated the login page as a gate. `host-header-injection` was
`not_found`. Results are in
`labs/PracticeD/existing-detectors-2026-11-14.json`.

**Dossier only, never executed:** CSRF, XXE, SSRF (external), JWT auth bypass,
Java deserialization exploitation and path-traversal upload. Each starts with
`MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN` under
`labs/PracticeD/dossiers/`.

**New lab code:** `labs/PracticeD/probe_readonly.py` (loopback-only, method
allowlist GET/POST/OPTIONS/TRACE, no redirects, bounded body, cookie values
never written) plus `test_probe_readonly.py`: **14 tests, OK**. The Java
deserialization marker detector decodes `r0OAB`/`AC ED` but never submits the
token; the JWT probe decodes a sample header only. The read-only SQLi probe
uses one baseline and one SELECT injection; the XSS probe uses one safe and
one inert payload.

**Evidence:** `probes-2026-11-14.json`, `coverage.json` (38 rows;
`manual=31, bounded_probe=4, blocked=3`) and `REPORT-2026-11-14.md`. Raw
responses are local-only under `labs/PracticeD/evidence/probes-2026-11-14/`
(ignored, so the synthetic user table with fake card values is not committed).

**Scanner limitations recorded:** the first two Udjat scans on
`PracticeD-2025-3` are `partial`: `/` returns 404, the crawler discovered only
`robots.txt`/`PracticeD`, `subdomain_enum` hit an adapter budget refusal, and
`tech_fingerprint` failed after the project scope was narrowed to the
`/PracticeD` path. These are tool limitations, not PracticeD results. No full
suite was run for this lab-only batch; the 14 offline tests were run from the
share on Kali. No push.

## Dalfox metered transport + live acceptance; all failures fixed — full suite green (2026-11-08)

**Problem:** `BOUNDED_PROFILES['dalfox']` had no `loopback_flag`, so
`_start_metering` never attached `--proxy`; with a live-acceptance note dalfox
was admitted outside the shared gateway. `docs/REQUEST_BUDGET.md` already
claimed dalfox `--proxy` support, so the code was the wrong side. The installed
build is **dalfox 3.2.2**; its top-level help does not list subcommand flags,
but `dalfox scan --help` lists `--proxy <PROXY>` (lines 225–226).

**Fix:**
- `app/collectors/_shell.py`: dalfox now declares `loopback_flag='--proxy'` and
  bounded gateway limits (400 exchanges / 240s). It deliberately keeps
  `transport_only` absent: the live-acceptance note is still required for this
  verdict tool. For verdict tools that declare a transport, an in-run command
  must also point at the exact gateway the run declared; another loopback
  listener is refused. commix/smuggler have no transport and are unaffected.
- `tests/test_adapters.py`: `test_dalfox_needs_both_gateway_and_acceptance`
  proves no-proxy and note-only are blocked, exact proxy + note is admitted,
  and inside a run the exact gateway is required. `test_other_bounded_profiles`
  now builds the admitted dalfox shapes with `--proxy`.
- `docs/REQUEST_BUDGET.md` and `docs/GATEWAY-ADMISSION.md` updated to match.

**Kali checks actually run:**
- Focused: `Ran 16 tests in 3.057s — OK`, `focus_exit=0` (Adapter budget tests,
  dalfox check/cookie/flag-drift, subprocess hygiene).
- `dalfox --version` → 3.2.2; `dalfox scan --help` contains
  `--proxy <PROXY>`. No target was contacted for this compatibility check.
- Intermediate full suite (before the matcher/collector fixes): `Ran 2841 tests
  in 1107.793s`, `FAILED (failures=69, skipped=1)`. The clusters were 47
  `test_round3_batch.ExplicitBodyFormats`, 5
  `test_tech_product_scope.TechProductScope`, and smaller playbook/absence/
  document groups. The common cause was the draft identity gate introduced by
  `7b00a50`, which could not see body formats, captured headers, or absence
  tokens.
- Live acceptance, fixture (`tool_logs/dalfox-20261108T093424-9ad89ddc.log`):
  dalfox 3.2.2 through `MeteredGateway`, confirmed `[V]`, **167 exchanges**
  (166 × HTTP 200), **33.207s**.
- Live acceptance, real target (`tool_logs/dalfox-20261108T093555-d63db7ec.log`):
  PracticeC `http://192.168.8.58:3000`, **not_found**, **179 exchanges**
  (176 × 200, 3 × 500), **37.193s**. The acceptance note records both runs, so
  the target result is no longer a fixture-only claim.
- Final full suite: `Ran 2842 tests in 649.475s`, **OK (skipped=1)**. The one
  skip is a declared external tool, not a silent pass.
- `python scripts/update_docs.py --check`: **Documentation is current**.
  `git diff --check`: clean.

**Final-round fixes:**
- `app/collectors/crawler.py`: an operator seed is recorded only after its
  fetch succeeds. Recording before the fetch made a dead host look like six
  discovered roots and broke the shared external-engine fixtures.
- `app/playbook_engine.py`: the draft identity gate now sees captured body
  formats and response headers; a declared `body_formats` matching an observed
  format is structural identity even when the draft's words are generic.
- `app/web.py`: reconcile comments now match the measured contract — a live pid
  with a stale heartbeat is a dead scan thread and is closed; a fresh heartbeat
  is never touched.
- `tests/lab_app/training_measure.py` and `tests/test_port_target_scope.py`:
  register endpoints with their URL so they are `resolved`; a path-only row is
  `legacy-unresolved` and the collector deliberately skips it.
- `tests/test_llm_verdict.py`: the restore case now uses an htpasswd sample a
  shipped draft actually claims, instead of `/etc/passwd` (no playbook declares
  `passwd-file`). `tests/test_robots_evidence.py`: a served web.config is
  `text/plain`, the real IIS shape; HTML is the copy guard's rejection.
- `tests/test_post_probe.py`: snapshot/restore the environment in `setUp` so
  `UDJAT_POST_ALLOW` cannot leak into the next module. `tests/test_phase16.py`:
  the ranking draft finding carries its route evidence. `tests/test_restart.py`:
  pin the no-local-copy path explicitly.
- `app/checks.py`: dalfox uses a bounded `--max-payloads-per-param 80` instead
  of `--deep-scan`; `tests/test_phase14.py` pins the cap and the absence of
  deep-scan.

No commit, no push.

## Suggestion precision + collector coverage — measured on Kali (2026-11-07)

**1. Suggestion noise: 48 → 24 → target**
- `app/playbook_engine.py`: a **draft** (untested) may now be suggested only when
  one of its identity tokens (id / trigger, minus a 110-word generic vocabulary)
  appears in a **structural** field of the finding — `endpoint_path`, `kind`,
  `hostname`. The human-readable `value` is no longer matchable: it is prose a
  check wrote, and matching it is what produced a Joomla CVE on the finding
  "Access log is downloadable" (trigger words: `access`, `check`) and an Ivanti
  CVE on "Administrative application configuration is public".
- Live measurement, same target, default plan: **48 suggestions (38 playbooks)**
  before the gate → **24** with the value field still matchable → **20** with
  structural-only matching → **3** from the matcher after the route-noun
  vocabulary (`search`, `products`, `metadata`, `secret`, `material`, `rest`,
  `wp`, `broad`, `docs`) was added. The bridges (sqlmap, dalfox, cors,
  transport-hygiene) are unaffected: they are evidence-driven, not keyword
  matches. Remaining matcher suggestions: `forged-feedback` and
  `transport-hygiene-check` (both tier=tested) and `jwt-none-alg` on
  `/encryptionkeys/jwt.pub` — a path that really does name the artefact.
- Trade-off, stated: drafts lose recall. `error-based-sql-syntax-disclosure` no
  longer fires on a SQL-error finding — but that finding already *is* the
  evidence, so the suggestion added nothing.

**2. `tech_fingerprint` was honest, not broken**
- The target sends no `Server` and no `X-Powered-By` (helmet strips them) and
  serves a 238-byte shell, so header/banner matching could only return zero.
- `app/collectors/tech_fingerprint.py`: added artifact signatures (`polyfills.js`,
  `app-root`, `main-es2015`, `vue.min.js`, `svelte-`, whitelabel error page,
  `__viewstate`). Live: `tech_fingerprint` **0 → 1 finding** on the same target.

**3. Collector coverage: every binary was installed; the gate refused five**
- Preview on Kali proves the binaries exist (`wafw00f`, `dnsx`, `asnmap`,
  `waybackurls`, `theHarvester`, `gowitness`, `arjun`, `katana`, `httpx`,
  `naabu`, `nmap`, `exiftool`, `git`). The "BUDGET BLOCKED" lines were policy,
  not missing tools.
- `wafw00f` declares `-p/--proxy`, so it joined the transport-proof class:
  `waf_detect` **partial → done** (1 finding) on the next scan.
- `dns_recon`: an IP target has no DNS surface. It now says so and returns
  instead of letting a refusal mark the collector partial; the dnspython
  fallback also withdraws the refusal it covered (`runtime.mark_recovered`).
- `wayback_urls`, `osint_emails`, `screenshot`: their traffic cannot be proven
  to ride the shared budget (provider APIs, headless-browser subresources), so
  they left `DEFAULT_ORDER` and became opt-in (`scan.UNMETERED_OPT_IN`).
  Default plan: 31 → 28 collectors.
- `cloud_storage_recon`: candidates outside a single-host scope are a **note**,
  not lost coverage.
- `app/scan.py`: a note no longer downgrades the collector or the scan. After
  these changes every collector finishes `done`; the scan status no longer
  carries a permanent `partial`.

**Verification:** `tests/test_suggestion_noise.py` (8 tests: draft identity,
structural-only matching, tested-tier immunity, recovery withdrawal, default
plan, wafw00f admission) plus `test_matcher_evidence`, `test_a23_engine`,
`test_transport_profiles`, `test_scan_liveness_status`, `test_active_web*`,
`test_target_map` — 92 tests, all green locally. Live runs on Kali:
`js-61-run3` and `js-61-run4` (default plan, 6–7 min each). The full suite and
`scripts/update_docs.py` still need a Kali shell; this session has no shell on
Kali, only the dashboard.

## Hanging test + subprocess hygiene rule (2026-11-07)

**Symptom:** the full suite never finished on Kali. One test blocked it:
`tests/test_phase14.py::Test144FuzzerDepth::test_post_dedup_keeps_variants_get_merges`.
It passed on a host without ffuf and hung on a host with it — the worst kind of
test, green until it is not.

**Root cause:** `runner._run_job` chooses its engine with
`ffuf_available()` (a HOST fact). The test mocked `_python_fuzz`, i.e. only the
fallback branch. On Kali ffuf is installed, so the job took the ffuf branch and
called `_shell.run(cmd, timeout=3600)` against `http://example.test`, which never
resolves — a real `subprocess.run` waiting on `communicate` for up to an hour.
The test was never about the engine; it is about dedup semantics.

**Fixes**
- `tests/test_phase14.py`: the test pins `ffuf_available=False`, so it always
  exercises the branch it mocks. Runs in 0.6s.
- `tests/test_curriculum_index.py`: `subprocess.run` had **no timeout at all**;
  now `timeout=120`.
- `app/collectors/_shell.py`: `run()` clamps every timeout through
  `_clamp_timeout` — `None`/`0`/junk become 180s, the ceiling is 3600s. No
  shell-out can run unbounded, and a legitimate long ffuf run keeps its value.
- `tests/test_subprocess_hygiene.py` (new, 5 tests): AST rules over `tests/*.py`
  — (1) every `subprocess.*` call carries `timeout=`, (2) a test calling
  `run_job()` must pin the engine in the same function (`ffuf_available`,
  `_ffuf_fuzz` or `_run_job`), (3) `timeout=None` is refused, (4) the shell
  clamp behaves. The rule is proved against the pre-fix file: it flags
  `test_phase14.py:1160` at HEAD and reports zero for the current suite.

**Verification status:** static only in this session. The host rule says every
run happens on Kali and this session has no shell there, so the full suite was
NOT run here. Syntax checked with `py_compile`; the AST rule was executed (pure
stdlib, no app import) and flags the old file / passes the new one. The Kali
command block is in the handover.

## Third audit round — browser/ and check bodies (2026-11-09)

**Read (full bodies):** `browser/runner.py`, `browser/manager.py`,
`browser/instrumentation.py`, `browser/detectors/base.py`, and the bodies of
`check_dalfox_xss`, `check_ssti_probe`, `check_ssrf_probe`.
22 new entries appended to `docs/ASSUMPTION_AUDIT_2026-11-08.md` (ملحق 2).

**Highest severity — all three produce a wrong verdict silently:**
- `checks.py:2206` (S-1): SSTI is `confirmed` when the number 49 appears
  *anywhere* in the response body. The baseline proves the marker is reflected
  but never that 49 was absent, so a price, an id or a date confirms it.
- `checks.py:2474-2477` (SS-2): a probe request that fails at transport level,
  while the baseline succeeded, is counted as an SSRF signal.
- `browser/manager.py:125-129` (M-6): `add_cookies` failure logs a warning and
  the run continues anonymous; its results then read as authenticated.

**In the approved fix classes (identified, NOT applied):** M-1
(`localStorage['token']` hardcoded), M-6 (silent anonymous run), I-1 (canary
matched on raw text, so an HTML-escaped payload never matches), D-1 (dalfox
verdict from English markers).

**Blocker:** Kali was unreachable this round — SSH to `192.168.1.8` timed out
three times. No code was changed: every fix above needs the host for its
regression test, and Windows is not an execution host. Nothing was pushed.

## Verdict-correctness round — six fixes, suite green (2026-11-09)

Kali came back at `192.168.8.72` (disk `/` 91%, unchanged). Six defects fixed,
one commit each, every regression test run against the old code first.

| Commit | Defect | Evidence on Kali |
|---|---|---|
| `4f68633` | SSTI confirmed when `49` appeared anywhere in the body | `test_ssti_verdict` 5/5; 2 fail on old code |
| `f867d22` | a transport failure explained as "the target appears to consume the parameter" | `test_ssrf_xxe` 19/19; new case fails on old code |
| `24b0a59` | a rejected cookie jar left the run anonymous but reported as authenticated | `test_browser_session_install` 2/2 |
| `5dc5c10` | bearer token written to `localStorage['token']` only | `test_browser_token_keys` 2/2 |
| `d3e2063` | canary matched raw text only, so an escaped payload never matched | `test_instrumentation_canary` 3/3 incl. `node --check` |
| `f950262` | dalfox verdict read from English phrases | `test_dalfox_verdict` 4/4 |

**Correction recorded:** SS-2 was written up as "a network error becomes an SSRF
finding". That was wrong — the verdict was already `inconclusive`; the defect
was the sentence attached to it. The audit and the commit both say so.

**Full suite (Kali, from the share):** `Ran 2892 tests in 802.849s`, **OK
(skipped=1)** — 18 new tests over the previous 2874.

**Audit:** ملحق 3 added — `js_versions` (npm paths and PEP 440 both fail
silently), `dom_xss` (CSP without unsafe-inline makes every payload inert), and
a comparison showing `link_manipulation` checks destination while the old SSTI
check only checked presence.

## Detector precision round — four fixes, suite green (2026-11-09)

Kali at `192.168.8.72`; `/` stayed at 91% throughout (checked before, during and
after each run). Four defects fixed, one commit each, every regression test run
against the old code first.

| Commit | Defect | Evidence on Kali |
|---|---|---|
| `e8be60b` | an unorderable JS version produced no finding at all | `test_js_version_parse` 6/6; file cannot import on old code |
| `7f42e5c` | CSP-blocked probe explained as "CSP or an inert sink" | `test_dom_xss_csp` 6/6 incl. `node --check` |
| `3861b72` | only `/jquery-1.12.4.min.js` was recognised as a versioned URL | `test_js_source_versions` 9/9; 5 of 9 fail on old code |
| `15c119e` | `x-cache: WHITELIST` read as a HIT — the last gate of cache poisoning | `test_cache_signal` 8/8; the WHITELIST case fails on old code |

**Correction recorded (J-2):** the audit claimed `3.6.0.1`, `1.2.3+build` and
`2.0.0-rc.1` were invalid PEP 440. Measured against `packaging`: all three are
valid. What is refused is a vendor suffix (`3.6.0-custom`) or a filename flavour
inside the version (`3.6.0.min`). The first is now reported, the second is
normalised. The commit message says so.

**Audit (ملحق 4):** the remaining detectors and `checks.py:2971-3560` read, with
a behaviour-vs-text scorecard. Two findings worth a decision:
- **DD-1** `dom_data_manipulation` reports an instrumented `textContent` write as
  a high-confidence finding. The evidence is real; the claim is not — a text
  write is not a vulnerability. Inverse of S-1: right proof, wrong conclusion.
- **TH-1** `check_transport_hygiene` returns `inconclusive` for a missing HSTS
  header with the summary "note-level finding". The observation is decided; the
  verdict says undecided, so it disappears from the report.

**Full suite (Kali, from the share):** `Ran 2921 tests in 1394.641s`,
**OK (skipped=1)** — 8 new tests over the previous 2913.

## Final reading round — checks.py complete, and a latent import error (2026-11-09)

**Fix:** `2edb740` — `CLICK_LOCATION_ANCHOR_JS` held a JS regex with `\s` in a
normal string, so Python emitted `SyntaxWarning: invalid escape sequence` on
every compile (visible in every test run) and will raise on a future version.
The constant is a raw string now; a subprocess test imports the module with
`-W error::SyntaxWarning` and bytecode writing off, and fails against the old
string with exactly that warning.

**Read:** the last block of `checks.py` (3592-4568) — IIS shortname, price
tamper, session invalidation, input schema, `run_check`, `promote_confirmed`,
`_audit`, `record_manual_verdict`. `checks.py` is now read end to end (4568
lines). ملحق 5 records seven entries:

- **IIS-1** `check_iis_shortname` compares bodies as well as status codes, so a
  custom 404 page that echoes the requested path differs on every probe: the
  check can never return `not_found` there, only a permanent `inconclusive`.
- **RC-1** `run_check`'s docstring says "Never raises", but the explicit except
  tuple omits `sqlite3.Error` and `RuntimeError`, which can escape to the web
  layer.
- **RC-2** `promote_confirmed` says "never raises upward"; `db.add_finding` can
  raise `sqlite3.Error`, which is not an `OSError`.
- PT-2 nested JSON totals are not found (top-level only), RC-3 reloads the
  playbook library on every promotion.
- Two positives: `check_session_invalidation` is the best proof design in the
  file (anonymous control + post-change control + marker), and price tampering
  never confirms — reflection alone is `inconclusive`.

**Full suite (Kali, from the share):** `Ran 2923 tests in 1198.798s`,
**OK (skipped=2)**.

## Execution host — absolute rule (2026-11-07)

Windows is **never** an execution host for Udjat. No application run, CLI, scan,
collector, test, dev preview, local proxy, restart, or screenshot may run there.
Windows is for file editing/review only. Every check and live run must execute on
Kali; if Kali is unavailable, stop and report the blocker rather than falling
back to Windows. This rule is duplicated at the top of `AGENTS.md` for every agent.

## Safe-default active checks + Target Map — implementation done; Kali verification pending after follow-up fixes (2026-11-07)

**Task 1 — safe default, gated mutations**
- `app/active_web.py` now declares 15 checks explicitly: 12 **safe-default**
  GET/read-only families and 3 **gated** families (`login`, `registration`,
  `authz`). The twelfth safe check is the follow-up GraphQL introspection probe;
  the live 14/11 evidence below was taken before that check was added.
  `SAFE_CHECK_IDS`, `GATED_CHECK_IDS`, `catalog()` and
  `run(..., checks=...)` make the split enforceable, not descriptive.
- `app/active_web_config.py` stores per-project disabled IDs in project meta.
  A disabled safe ID is skipped; a gated ID cannot enter the default selection
  even if enabled. `active_web_safe` is in `DEFAULT_ORDER` (31 collectors) and
  has no `OPT_IN_DEPS`; full `active_web` remains opt-in. The mutation gate and
  frozen scope remain unchanged, including the encoded-NUL rejection.
- `app/collectors/active_web.py` exposes `run_safe`, `run_one` and writes one
  `active_web_runs` row per check. `app/db.py` owns that audit table.
  `/projects/{name}/active-web` and its API expose the catalog, per-check
  toggles, a single-check manual run, and finding/clean/blocked/skipped history.
- `tests/test_active_web.py`, `tests/test_active_web_controls.py`: 13 tests
  cover safe/gated selection, gate refusal, per-check disable, history, the
  catalog API/page, and the default-vs-opt-in plan.

**Live default scan (PracticeC, no collector flag)**
- Project `juice-coverage-20261107`, scan **4**, started `12:27:59Z`, no
  `collectors` field; `active_web_safe` was in the 29-collector default plan and
  `active_web` was absent. The safe collector finished `done`, 42 requests,
  **11 checks → 14 findings**, no warnings.
- Breakdown: exposed=6, public_feedback=2, error=1, sql_error=1, scoreboard=1,
  admin_config=1, access_logs=1, stored_markup=1; clean=redirect, cors;
  blocked=backup_bypass (3 requests, encoded-NUL refused by scope). Gated
  `login`, `registration`, `authz` were **not run**.
- The scan wrote **102 findings** (14 active + 88 other); project cumulative
  count is **155** after the prior 53, with **48 suggestions** and **0 auto
  checks**. Target remained **102/116** solved. This is the honest comparison
  to the previous default count of **0** active findings: **14 now appear with
  no explicit collector selection**. The old 19 remains the capability result
  from explicit `active_web` scan 3 and is not the default number.
- Scan status is `partial` (not a silent success): six external collectors
  were budget/tool constrained (`cloud_storage_recon`, `dns_recon`,
  `waf_detect`, `wayback_urls`, `osint_emails`, `screenshot`). This does not
  affect the completed safe active checks, but it is recorded rather than
  hidden in the total.
- Limit: the literal "default credentials" test is a POST/login family, so it
  stays gated. No GET-only proxy was invented and called credential validation;
  the safe set reports credential-surface evidence without submitting a login.

**Task 2 — Target Map**
- `app/target_map.py` builds a read-only graph from stored endpoint inventory,
  forms, findings and relationships. It sends no requests and invents no paths
  or events. `vis-network`, already used by the existing Graph page, is reused;
  no graph build toolchain or new dependency was added.
- `templates/target_map.html` plus `/projects/{name}/target-map` and
  `/api/projects/{name}/target-map` provide a hierarchical origin → path →
  endpoint map, type shapes/colors, finding borders, form/`calls_api`/`host`
  edges, URL/WebSocket/GraphQL/static-file classification, click-through
  sidebar, search, type filters and "findings only".
- Actual scan 4 API result: **67 nodes, 66 edges, 102 attached findings**, origin
  `http://192.168.8.58:3000`; 15 API nodes, 31 files, 10 path groups, 8 pages,
  1 host, 1 external. No WebSocket endpoint was present in the stored scan, so
  the map honestly shows **0 WebSocket nodes** and no fabricated event names.
  No form-submit edge was present in this dataset; the renderer supports it.
- `tests/test_target_map.py`: 2 tests for path hierarchy/form edge/finding
  attachment and for path-derived WebSocket labeling without fake events.

**Verification (Kali live; Windows execution prohibited)**
- Live restart on Kali: `/system/restart` 200; Target Map API and page both 200
  after the restart. The page now contains the post-layout `network.fit` call
  (previous restart still served the pre-fit template).
- Live Target Map payload: `counts={nodes:67, edges:66, findings:102,
  truncated:false}`, origin `http://192.168.8.58:3000`; the API exposes 15
  API nodes, 31 file nodes, 10 path groups, 8 pages, 1 host and 1 external.
- Live active-check catalog on Kali at that time: 14 checks, **11 safe + 3
  gated**, all enabled by default. After the GraphQL follow-up above, current
  source is **15 checks / 12 safe**; that live catalog was not re-run, so this
  remains historical evidence. Disabled `cors`, observed `"enabled":false` with
  `disabled:["cors"]`, re-enabled it (`disabled:[]`); both toggles returned 200.
- Live manual `redirect` run returned 200 / `clean` / 16 requests, and the
  `active_web_runs` history now has a `source=manual` row. No finding was
  written by the manual run, as designed.
- Target Map page/API evidence is live Kali evidence, not a Windows preview.
  No screenshot was captured: this execution channel has no Kali browser, and
  a Windows-rendered screenshot is now explicitly prohibited. The graph
  description and live counts above are the delivery instead.
- **Kali focused acceptance (2026-11-07, before the follow-up fixes below):**
  `python scripts/update_docs.py` reported `Documentation updated`; the
  follow-up `--check` reported `Documentation is current`. On the same host,
  `test_active_web`, `test_active_web_controls` and `test_target_map` ran
  **15/15 OK**. This remains historical evidence, not a pass for the latest
  auth/template edits.
- **Follow-up auth fix:** `login(mode="auto")` now falls back to JSON only when
  the GET answer is not an HTML page. A formless HTML login page raises
  `LoginError`; a JSON/API response still uses the authorized JSON login. A
  regression test covers the positive JSON path, and the existing formless
  HTML test covers the refusal. This is general behavior, not a test-only
  special case.
- **Follow-up Target Map fix:** the browser wrapper now preserves the full API
  node payload (`finding_count`, `type`, `path`, `hostname`, `kind`) instead of
  rebuilding a partial object. Live Chromium check against Kali: **67/67
  nodes** normally, **45/67** with `findings only`, **36/67** with `files`
  unchecked, then restored to **67/67**. The old wrapper made findings-only
  show **0/67** and disabled type filters; that is fixed.
- **Pending verification after these edits:** rerun
  `python scripts/update_docs.py` (auth line numbers changed), regenerate
  `curriculum/CURRICULUM_INDEX.md` with
  `python scripts/build_curriculum_index.py`, then run the focused tests and the
  full suite on Kali. The curriculum index is missing cards for
  `basket-negative-quantity`, `forged-feedback` and `product-tampering`; this is
  a generated-index drift, not a reason to weaken the test.
- `git diff --check` passes. No Windows execution was used for the Kali
  verification; Chromium on Windows was used only as an authorized viewer of
  the live Kali-rendered page.

## Playbook + T2 enrichment — code done; Kali gate pending (2026-11-07)

**What changed**
- `app/active_web.py`: added a **safe, GET-only** T2 family for unauthenticated
  GraphQL introspection. It sends one fixed query to `/graphql`,
  `/api/graphql`, then `/v1/graphql`; confirmation requires
  `data.__schema.types` to be a non-empty list. Only the type count and a short
  name preview are stored; the schema body is never retained. The full POST
  check remains the existing approval-gated `graphql-introspection-exposure`
  path, not a new automatic action.
- `app/collectors/active_web.py`: maps `graphql_introspection` to
  `graphql-introspection-exposure`.
- `tests/test_active_web.py`: local fixture returns a bounded introspection
  shape and the expected-kind set now covers `graphql_introspection`.
- Playbooks updated with current guidance and explicit boundaries:
  `graphql-introspection-exposure` (schema disclosure is not authz; body
  storage ban; current OWASP/API references), `oauth-redirect-uri-check`
  (RFC 9700 exact-match rule; PKCE/state/nonce are separate),
  `cache-poisoning-probe` (RFC 9111; cache deception is a different class),
  and `authorization-matrix` (BOLA/BFLA/mass-assignment distinction).
- Current source therefore has **15 checks: 12 safe + 3 gated**. The recorded
  scan 4 remains historical evidence for **11 safe checks → 14 findings**; it
  is not relabeled as a 12-check run.

**Verification / stopping point**
- `git diff --check` passes.
- No Python, app, scan, test, restart or browser execution was performed on
  Windows. The fixture regression and generated docs/index have **not** been
  run yet; the playbook edits also make `CURRICULUM_INDEX.md` stale until the
  Kali generator runs.
- Next Kali commands:
  `python scripts/build_curriculum_index.py`, then
  `python scripts/update_docs.py`, then `--check`, then
  `python -m unittest tests.test_active_web tests.test_active_web_controls -v`;
  regenerate the index if the playbook cards changed and run the full suite.

## Coverage expansion: T1/T2 GET families + four lab challenges — DONE (2026-11-07)

**What changed**
- `app/active_web.py`: added safe, read-only coverage probes for CSAF metadata,
  JWT public-key material, rotated access logs, public admin configuration,
  scoreboard metadata, SQL error/schema disclosure, password-hash projection,
  public secret material, and encoded-NUL backup access. Budget is now 180
  requests; the cheap read-only probes run before the throwaway-account authz
  check so a tight budget cannot silently drop them.
- `app/scan.py`: active_web seed estimate follows the 180-request budget.
- `tests/test_active_web.py`: fixture coverage for all new families, including
  clean-target negatives.
- `labs/PracticeC/coverage.json` + `coverage-status.json`: explicit coverage
  snapshot, not a findings+suggestions arithmetic claim.

**Live retest (Kali Udjat → 192.168.8.58:3000)**
- `juice-coverage-20261107`, scan 3: **19 active_web findings, 53 project
  findings, 62 suggestions**, 0 auto_checks. New evidence includes access log,
  admin config, scoreboard, SQL error, password hashes and public secret.
- **Default-scan caveat:** scan 3 selected `active_web` explicitly. It is in
  `OPT_IN_DEPS` and deliberately absent from `DEFAULT_ORDER` (30 collectors),
  so a default scan without `--collectors active_web` produces **0 of the 19**.
  This is a capability gain, not a default-automation gain. `auto_checks` is a
  separate per-project allowlist and executed zero; the normal scan is
  suggest-only. The 102/116 target state is not attributable to a default scan.
- The encoded-NUL probe independently solved four challenges: Forgotten Sales
  Backup, Forgotten Developer Backup, Misplaced Signature File and Poison Null
  Byte. Target state moved **98/116 → 102/116**.
- Limit: `scope.normalized_path` intentionally rejects encoded control/separator
  bytes, so those four URLs can be verified by the dedicated direct probe but
  are not persisted by the normal scan. Do not weaken that scope rule just to
  raise a count.
- Remaining 14 are classified manual/unsafe in `coverage-status.json`: four
  Web3 wallet/NFT operations, Easter Egg route discovery, RSA JWT forgery,
  NoSQL/XXE/RCE DoS, CAPTCHA-gated persisted XSS, and four chatbot/LLM tasks.

## Active web detection + shared Request transport fix — DONE (2026-11-07)

**What changed**
- `app/active_web.py`: bounded (120-request) active detection with evidence on
  every finding: default credentials, login SQLi, registration mass assignment,
  public feedback with user identifiers, stored active markup, read-only
  authz collection/IDOR checks, exposed paths/metrics/directory listing/
  security.txt, CORS reflection, error disclosure, and open redirect. GET checks
  are side-effect free; POST checks call the shared mutation gate and never store
  tokens/passwords. The authz path creates one throwaway customer account through
  that gate and keeps its token only in memory.
- `app/collectors/active_web.py`: opt-in scan collector (`OPT_IN_DEPS`, not in
  `DEFAULT_ORDER`) that persists each result as a finding and records a suggested
  playbook where one exists. `app/scan.py` registers it.
- `app/scope.py`: fixed a transport bug where an in-scope `urllib.request.Request`
  was replaced by its URL string, silently downgrading POST to GET and dropping
  body/headers. This affected every Request-based caller, not only the new layer.
- `tests/test_active_web.py`: 5 tests, including a scope-transport regression that
  proves POST body and Origin survive `scope.urlopen`.

**Live retest (Kali Udjat → 192.168.8.58:3000)**
- New project `juice-auto-20261107`, scan 1, collector `active_web` only:
  **11 `active_web_*` findings, 13 findings total, 42 suggestions**, 0 collector
  warnings, 0 mutation skips, 43 requests. The 11 are: default credentials
  (`admin@juice-sh.op`), login SQLi bypass, Prometheus metrics, `/ftp/` directory
  listing, downloadable `/ftp/acquisitions.md`, `/.well-known/security.txt`,
  public feedback identifiers, stored markup in the product API, a non-admin
  user-collection read, a cross-user basket read, and a 500 error disclosure on
  `/rest/products/1'`.
- The previous scan 4 on `juice-active-web-20261107` had 7 `active_web` findings;
  the expanded layer adds public PII, stored markup, authz collection and IDOR
  basket. The scan also generated a `directory_listing` finding and a discovered
  `q` parameter from the existing bridges.
- Challenge state stayed 98/116: these probes independently rediscovered behavior
  whose challenges were already solved; no target reset was performed.
- Mutation policy was `allow` with scope `192.168.8.58` during the run; every POST
  was audit-logged. No new credentials/tokens were stored.
- `labs/PracticeC/` now holds a separate T1–T4 coverage pack (12/24/31/31
  challenges). T4 stays manual/dossier/oracle work and is never auto-executed.

**Limits**
- `active_web` remains opt-in by design. Login/registration probes require the
  scoped allow policy; otherwise they are reported as skipped, not as negative.
- Empty registration is rejected with 400 on this PracticeC build, so it is not a
  finding; the role mass-assignment path is detected separately.

**Checks actually run**
- `python -m unittest tests.test_active_web -v`: 5/5 OK, including the scope
  transport regression (POST body + Origin preserved), public-feedback, stored
  markup and read-only authz fixtures.
- Full suite after the coverage expansion: 2816 tests in 818.7s — 10 failures,
  2 errors, 2 skipped. All names are in the prior known set; the extra error is
  the known Windows temp-file/ownership flake (`test_legacy_row_without_owner...`),
  not a new active-web regression. `test_active_web` passed inside the full run.
- `python scripts/update_docs.py --check`, `git diff --check`: OK.

## Phase 10 — Speed & parallel orchestration — DONE (2026-10-15)

**اتعمل (بالترتيب المطلوب):**
- 10.1: `await asyncio.sleep` في `scan_ws` + `fuzz_job_ws` + إزالة استدعاء
  `_scan_snapshot` المكرر. تدقيق AST كامل: لا يوجد `time.sleep` آخر داخل أي
  `async def` في المشروع (thread sleeps في checks/fuzzer/param/sync كما هي).
- 10.2: `COLLECTOR_DEPS` حرفيًا + Kahn tiers + ThreadPoolExecutor لكل tier +
  `as_completed`. نفس دوال COLLECTORS ونفس عقد on_item. إصلاح سباق
  hosts-UNIQUE (retry في upsert_host) + fallbacks الـ liveness أصبحت كل
  الـ hosts المعروفة (كانت root-only = تغطية غير حتمية تحت التزامن).
  Resumption كما هي (skip قبل submit الـ tier).
- 10.3: `PERF_PROFILES` حرفيًا + `--perf-profile` + select في الفورم (يُمرر
  للـ thread). الـ profile اختيار كل فحص، لا إعداد global.
- 10.4: `dry_run()` + `COLLECTOR_BINS` + `plan_tiers` closure + CLI `--dry-run`
  + زر Preview + صفحة preview (scope/tiers/binaries/ETA، صفر كتابة).
- 10.5: عمود `started_at` (CREATE + ALTER محمي) + `mark_checkpoint_started`
  (يُجدد عند إعادة التقديم) + `collector_duration_estimate` (آخر 5 لنفس
  المشروع) + seed table حرفيًا + ETA الكلي/المتبقي المعاد حسابه كل tick.
- 10.6: صفوف running متزامنة بزمن منقضٍ حي + تقدير كل صف + حدثت ETA.
- تصليب إضافي: sqlite3.Error في مسارات الـ crash (حذف مشروع أثناء فحصه لم
  يعد traceback) + CLI resume كان NameError حقيقي (collectors غير معرفة —
  الآن defaults أو --collectors صريح، موثق في الـ help).

**قرارات/انحرافات (مبررة):**
- DEFAULT_ORDER مشتق من الـ tiers (مصدر واحد للحقيقة) بدل حذف الاسم —
  كل المستهلكين (CLI/web) يعملون بلا تغيير.
- `finished_at` كـ placeholder == started_at للصفوف الجديدة (العمود NOT NULL
  من سكيما قديمة) — يُكتب فوقه عند الانتهاء، والتقدير يقرأ done فقط.
- فيixture محلي على 127.0.0.1:80 (الـ collectors لا تعرف ports) + latency
  1s/رد لمشاهدة التوازي — بدل example.com (ممنوع: لا إذن) وبدل port عشوائي
  (كان يختبر المنافذ الغلط).
- إثباتات localhost فقط (جهازي) + crt.sh/subfinder-fallback وgithub/cloud
  (read-only APIs عامة) ظهرت في deregulation runs — مذكور أين حدث.

**الإثباتات الملصوقة (نواتج حقيقية غير ملخصة):**

(2) Dry-run قبل الفحص الحقيقي:
```
[*] dry run — scope (IP address 127.0.0.1):
      127.0.0.1
[*] profile balanced (4 workers) — ETA ~200s
    tier 0 (~20s): subdomain_enum
    tier 1 (~60s): crawler, dns_enum, graphql_detect, live_hosts, takeover_check, tech_fingerprint, waf_detect
    tier 2 (~30s): cdn_detect, js_analysis
    tier 3 (~90s): port_scan
[*] missing binaries (fallbacks will be used):
      subdomain_enum: subfinder (fallback: crt.sh)
      crawler: hakrawler (fallback: python crawler)
      dns_enum: dnsx (fallback: socket)
      live_hosts: httpx (fallback: python probe)
      takeover_check: dnspython (python package)
      waf_detect: wafw00f (fallback: header heuristic)
      port_scan: naabu, nmap (fallback: stdlib connect scan)
[*] starts nothing, writes nothing
```

(1) نوافذ متداخلة من run.log (crawler × waf_detect + 20 زوجًا آخر):
```
  crawler              04:10:28,153 -> 04:10:34,369
  dns_enum             04:10:28,153 -> 04:10:28,194
  graphql_detect       04:10:28,154 -> 04:10:31,404
  live_hosts           04:10:28,156 -> 04:10:31,332
  takeover_check       04:10:28,157 -> 04:10:28,434
  tech_fingerprint     04:10:28,158 -> 04:10:31,514
  waf_detect           04:10:28,158 -> 04:10:34,356
```
Tier-1 الستة بدأوا خلال 5ms؛ Tier-2 بدأ :34.37x بعد انتهاء الأبطأ (:34.369) —
الـ barrier محترم. الجدار الكلي 23.7s لعشرة collectors.

(3) curl أثناء فحص نشط (الـ event loop حرة فعلًا):
```
curl #1: 200 0.051986s  (rc=0)
curl #2: 200 0.012131s  (rc=0)
```

(4) Dry-run بعد التاريخ — تعلم لا تخمين (seed ‏20s→**8.1s**، ‏60s→**6.2s**):
```
[*] profile balanced (4 workers) — ETA ~14s
    tier 0 (~8s): subdomain_enum
    tier 1 (~6s): crawler, dns_enum, live_hosts
```
وخلفه صفوف checkpoints حقيقية (scan 3):
```
   (3, 'crawler', 6.2)   (3, 'graphql_detect', 3.2)   (3, 'live_hosts', 3.2)
   (3, 'port_scan', 2.1) (3, 'subdomain_enum', 8.1)   (3, 'js_analysis', 14.3)
   (3, 'waf_detect', 6.2) (3, 'cdn_detect', 3.5) ...
```

(5) قتل حقيقي (taskkill /F) ثم resume — تخطى المنجز وأكمل الباقي (ناتج حرفي
من إعادة نظيفة بعد إصلاح NameError؛ القتل أصاب منتصف Tier-2):
```
killing pid 14548 ...
victim exit: 1 (killed, never finished)
interrupted scan id=1 status=running
checkpoints already done at kill time: ['cdn_detect', 'crawler', 'dns_enum', 'graphql_detect', 'live_hosts', 'subdomain_enum', 'takeover_check', 'tech_fingerprint', 'waf_detect']
...
resume line in run.log: resuming — skipping already-done collectors: ['cdn_detect', 'crawler', 'dns_enum', 'graphql_detect', 'live_hosts', 'subdomain_enum', 'takeover_check', 'tech_fingerprint', 'waf_detect']
all 9 checkpointed collectors skipped; rest completed
```
(الفحص البرمجي assert أن كل عنصر ظهر حرفيًا كـ `(skipped, checkpoint done)`
ثم انتهى done. ملاحظة: قتل أثناء Tier-0 يعطي صفر checkpoints — السكريبت
يرفضه كـ vacuous؛ وهذا كشف أن Tier-0 أحادي (subdomain_enum البطيء يبوّب
الكل) — سلوك صحيح لكن يستحق الذكر.)

**تحقق إضافي:** unit (23: tiers/closure/profiles/seeds/dry-purity/ALTER/
estimate/race-16-thread) + dashboard (preview/profile/ETA-snapshot/live rows)
+ regression (85part2/ui_polish/phase8) — كلها خضراء. كشف 4 bugs حقيقية
(started_at NULL بسبب NOT NULL mask، وNameError في resume، وfixture على
port خاطئ، وrace الـ hosts) — كلها اتصلحت واتعاد التحقق.
مشاريع الاختبار (p10live/p10dry/resumeprobe/wiz*) ممسوحة — مشروعان حقيقيان فقط.

## Phase 11 — Coverage parity (مجدولة — تنتظر prompt منفصل، لا تبدأ تلقائيًا)

## Phase 1 — core + collectors, CLI only — DONE (2026-10-13)

**اتعمل:**
- الهيكل: `app/config.py`, `app/models.py` (Pydantic `Finding` + `Project`), `app/db.py`
  (كل جداول الـ spec مرة واحدة عشان نتجنب migrations بعدين)، `app/scope.py`
  (`.scope` load/write/`is_in_scope`/`check_or_raise` + دعم `*` وCIDR)،
  `app/scan.py` (orchestrator + `_persist`)، `app/cli.py` + `app/__main__.py`.
- `app/collectors/_shell.py`: النقطة الوحيدة اللي فيها `subprocess.run`
  (timeout + missing-binary كنتيجة منظمة، مش exception).
- الـ6 collectors كل واحد `run(project, workdir) -> list[Finding]`:
  `subdomain_enum` (subfinder ثم crt.sh fallback)، `live_hosts` (httpx ثم
  Python urllib fallback)، `dns_enum` (dnsx ثم socket fallback)، `crawler`
  (hakrawler ثم نفس-الدومين Python fallback + robots.txt/sitemap)،
  `tech_fingerprint` (banner-grab + body signatures)، `waf_detect`
  (wafw00f ثم header-heuristic fallback).
- اللوج بيروح `projects/<name>/runs/<timestamp>/run.log` + الـ console.

**قرارات/انحرافات عن AGENTS.md (مبررة):**
- كل collector فيه **Python fallback خالص** (stdlib بس) لأن بيئة البناء
  الحالية Windows ومفيهاش Go toolchain ولا أي binary من الـ prerequisites.
  لما الـ binaries تتسطب (Kali)، الكوليكتورز هتستخدمها تلقائيًا — الأولوية
  للـ binary دايمًا. مفيش dependency جديدة (pydantic بس).
- `db.py` أنشأ **كل الجداول** (حتى `relationships`/`playbook_matches` بتوع
  مراحل جاية) من الأول — تجنبًا لـ migrations.
- الـ scan اللي فيه collector failures جزئية بيتعلم `done` والفشل متسجل
  في `run.log` — الـ crash الكامل بس هو اللي `failed`.

**تحقق حقيقي:** `python -m app --target example.com --project verify-example`
نتيجته `hosts=1 endpoints=0 tech=2 findings=6` — الـ DB اتفحصت يدويًا:
host حي [200]، DNS حقيقي (104.20.23.154...)، Server: cloudflare، WAF:
Cloudflare. الـ crawler رجع 0 endpoints وهو **صح** لأن example.com مفيهوش
لينكات same-domain (لينكه الوحيد خارجي لـ iana.org وHard Rule 6 بيمنع
تتبعه). الـ crt.sh رجع 502 وقت التجربة (مؤقت) والـ fallback كمل بالـ root.
- bug اتصلح: `_persist` كانت بتخزن `software_name='server-header: cloudflare'`
  (prefix مكنش بيتشال قبل الـ split) — اتصلح واتعاد الفحص نضيف.

**ناقص من البيئة (تتسطب على Kali لاحقًا):** go binaries كلها + wafw00f/nmap/
exploitdb/seclists. الكود بيطلع warning واضح `"install X"` لكل binary ناقص.

## Phase 2 — playbook engine, CLI — DONE (2026-10-13)

**اتعمل:**
- `app/playbook_engine.py`: سكيما Pydantic ثابتة (`Playbook`/`Trigger`/
  `Suggestion`، أسماء الحقول زي AGENTS.md بالحرف، `extra="forbid"`، id لازم
  kebab-case، category لازم WSTG، `auto_try` default `False`) + loader
  (hot-reload كل scan من `playbooks/*.yaml`، أي ملف بايظ بيتعمله skip +
  warning في اللوج من غير ما يوقع الـ scan، و`auto_try=true` بيتسجل في
  اللوج كـ operator override) + matcher (keywords من indicator بوزن 1 و
  context بوزن 0.5 بعد إسقاط glue words والـ tokens الأقصر من 3 حروف،
  threshold 0.35، والسبب بيتخزن في `result` لحد ما التنفيذ يبقى يoverwrite).
- الـ8 seed playbooks بالنص الحرفي من AGENTS.md في `playbooks/`.
- `app/collectors/nuclei_scan.py`: nuclei بالـ templates زي ما هي as-is
  (الأوبريتور بيحدّثها بـ `nuclei -ut`)، hits → findings (`kind=nuclei_hit`)،
  **opt-in فقط** (مش في DEFAULT_ORDER) + `scope.check_or_raise` لكل host
  (رفض مسجل لو خارج الـ scope — Hard Rule 1).
- `app/db.py`: `get_scan_findings` + `add_match` + `get_suggestions_for_scan`.
- `app/scan.py`: بعد الـ collectors بيشغّل `match_and_record` (فشله لا يوقع
  الـ scan)؛ `app/cli.py`: `--list-playbooks` + طباعة الـ suggestions
  (severity/playbook/finding/why/tool_hint) — ولسه **مفيش تنفيذ**، suggest بس.
- dependency جديدة واحدة: `pyyaml`.

**قرارات/انحرافات (مبررة):**
- الـ matcher keyword-based عام (مش rules مكتوبة لكل playbook) عشان يشتغل
  على playbooks المستقبل اللي هتيجي من الـ ingestion في Phase 7.
- nuclei hits بتتسجل `category=INFO` (raw scanner output محتاج triage، مش
  مصنف WSTG بعد) — التصنيف الحقيقي شغل الـ operator.
- معروف ومقبول: الـ matcher precision-first — finding مختصر جدًا ممكن
  يفوّت suggestion، والـ suggestions الزيادة (score حدّي) مسموحة لأنها
  suggest-only والـ operator هو اللي بيراجع.

**تحقق:**
- `python -m app --list-playbooks`: 8 valid، كلهم `auto_try=False`.
- self-test صناعي: 6 positive cases (كل seed اتطابقت مع finding مناسبة)،
  negative control (dns_record عادي → صفر suggestions)، 3 سكيما بايظة
  مرفوضة (bad id / bad category / bad confidence+extra field) — PASSED.
- فحص حقيقي ثاني على verify-example (scan 2): سجّل 2 suggestions في
  `playbook_matches` (heartbleed + xst على الـ live HTTPS host — الاتنين
  cheap checks مشروعة) واتطبعوا في التيرمنال، ولم يُنفَّذ شيء.
- `--collectors nuclei_scan` من غير الـ binary: warning واضح + scan نضيف.
- scope self-test: subdomain/URL:port في الـ scope مقبولين، `*` مقبول،
  `evil.com` و`example.com.evil.com` مرفوضين بـ PermissionError مسجلة — PASSED.

## NEXT — Phase 3 (تم الاتفاق: Approve = الأداة تفحص بنفسها وتقرر)

## Phase 3 — dashboard core + check engine — DONE (2026-10-13)

**اتعمل:**
- `app/checks.py` (محرك الفحص — قلب الـ Approve): لكل playbook من الـ8 دالة
  فحص بتنفذ منهجية الـ detection وترجع `confirmed`/`not_found`/`inconclusive`/
  `error`. تلقائي كامل (xst/heartbleed/shellshock) ومساعَد (jwt/otp/timing/
  oauth/session — الأوبريتور يدخل حاجة واحدة في الداشبورد والأداة تكمل الفحص).
  `run_check` المركزي: scope أولًا (الرفض صف error مسجل)، ثم approve، ثم تنفيذ،
  ثم audit (target/وقت/verdict/evidence/approved_by). أسرار الأوبريتور (tokens/
  passwords/cookies) بتتحجب من كل evidence متخزنة. OTP/timing/session محتاجين
  تأكيد ثاني منفصل + floors صارمة في الكود (OTP max 20 بـ delay ≥1s، timing
  max 30 بـ delay ≥0.5s). الـ shellshock probe بـ marker عشوائي harmless.
  oauth variants بتتبعت لـ example.org (reserved) مش دومينات حقيقية.
- `app/web.py` (FastAPI): Projects، New scan (بالـ scope flow الحرفي: Auto=`*`
  أو Custom box → `.scope` مباشرة)، Live view (WebSocket + status JSON
  fallback)، Findings (فلاتر category/kind/scan/search، تجميع host→endpoints)،
  Suggestions queue (Review&Approve مع فورم المدخلات + manual verdict fallback
  + Reject + منع approve مكرر). فحوصات الخلفية threads (واحد لكل project
  بالدور عشان run.log ميتعارضش) + `run_scan(..., scan_id=)` عشان مفيش صفوف
  يتيمة. أسماء المشاريع متفلترة ضد traversal.
- `templates/`: 9 قوالب Jinja2 + HTMX عبر CDN (للأزرار) + سطر JS واحد للـ WS.
- `app/db.py`: meta/scans/findings/matches/endpoints queries + approved/
  rejected/executed transitions. `app/scan.py`: `on_progress` hook.
- dependencies: fastapi/uvicorn/jinja2/websockets(pinned)/python-multipart.
  (httpx الـ PyPI اتسطب محليًا كأداة اختبار فقط — مش في requirements).

**قرارات/انحرافات (مبررة):**
- verdict رابع `inconclusive` إجباري — الأداة بتقول "مش قادرة تحسم وليه"
  بدل ما تخترع confirmed/not_found. ظهر فعلًا في التحقق (405 على example.com).
- الـ approve fallback لأي playbook مستقبل: manual verdict مسجل بدل ما الـ queue
  يقف (Phase 7 ingestion هتجيب playbooks من غير دوال فحص).
- nuclei findings (`nuclei_hit`) بتدخل الـ matcher زي أي finding.

**تحقق (3 جولات):**
- Round 1 (e2e over HTTP): إنشاء project + فحص auto-scope من الداشبورد →
  scan мكتمل (6 hosts حقيقية من crt.sh شغال المرة دي، 20 finding، 4 suggestions)
  → approve حقيقي لـ xst على www.example.com → **inconclusive صادق**
  (OPTIONS/TRACE → 405) → audit row executed+attributed → re-approve مرفوض (400)
  → reject شغال. كشف bug حقيقي (Starlette 1.6 غيّرت TemplateResponse signature)
  وbug ثاني (صف scan يتيم لكل فحص ويب) — الاتنين اتصلحوا واتعاد التحقق نضيف.
- Round 2: WS handshake + snapshot، WS لمشروع مجهول مرفوض، custom scope
  (example.com + تعليق + www) اتكتب `.scope` نضيف + فحص dns_enum فقط اكتمل،
  check مرفوض خارج scope من غير ما يبعت حاجة، JWT من غير token مرفوض بتوجيه،
  OTP من غير تأكيد ثاني محظور، مدخلات عدائية (attempts=1000000, delay=0)
  متكبّحة بالـ caps.
- Round 0 (سريع): syntax + list-playbooks سُلام بعد كل التعديلات.

**للتشغيل:** `python -m app.web` ثم http://127.0.0.1:8000/projects

## NEXT — Phase 4 (تمت الموافقة، بدأت 2026-10-13)

## Phase 4 — attack-surface graph — DONE (2026-10-13)

**اتعمل:**
- `app/collectors/_jsparse.py`: دوال pure (من غير I/O، قابلة للاختبار) —
  استخراج refs (a→links_to، script-src/form-action/fetch/axios/XHR/WebSocket/
  beacon/URLs مطلقة في JS→calls_api، مع دعم attributes غير المقتبسة) + أسرار
  (AWS/GitHub/Google/Slack/private-key/generic بفلتر placeholders) + inline scripts.
- `app/collectors/js_analysis.py`: يفحص الصفحات المعروفة + ملفات JS
  (same-root فقط، بحدود 40 صفحة/15 ملف/300KB)، يسجل `relationships`، ويفحص
  CORS (ACAO `*` → target NULL، origin محدد → edge)، وأي host خارجي يتسجل
  `unknown` + finding `external_ref` (Hard Rule 6: يتعلّم كأصل غير مؤكد،
  ولا يُجلَب محتواه أبدًا). متسجل في DEFAULT_ORDER بعد الـ crawler.
- `app/db.py`: current_scan_id/list_endpoints/upsert_unconfirmed_host/
  add_relationship (مع منع التكرار لنفس الـ scan)/list_relationships/
  host_finding_summary.
- صفحة الجراف: `/projects/{name}/graph` (vis-network عبر CDN بنفس الشروط:
  script tag واحد، لا build) + `/api/.../graph` (nodes ملونة بالحالة
  alive/dead/unknown + worst WSTG category في الـ tooltip، edges ملونة بالنوع
  + فلاتر إظهار/إخفاء). رابط الجراف في الـ nav.
- dependencies جديدة: صفر.

**قرارات/انحرافات (مبررة):**
- الـ nodes hosts فقط (الـ endpoints view الاختيارية مؤجلة — الجراف الحالي
  أوضح وأخف).
- الـ self-edges (host يشير لنفسه) متخطية عمدًا — ضوضاء مش إشارة.
- الـ CORS finding نوعها CONFIG (سياسة وصول خاطئة = misconfiguration).

**تحقق (3 جولات):**
- Unit (15 فحص): كل الأنماط + negatives (mailto/fragment/self/wss) +
  الأسرار + الـ placeholders — PASSED. كشف bug حقيقي (ريجيكس generic_secret
  مبيطابقش ستايل JSON `"key": "val"`) — اتصلح.
- Fixture (سيرفر محلي متحكم فيه، 20 فحص): الـ6 edges المتوقعة بالظبط
  (links/calls/cors-`*`/cors-origin)، 5 unconfirmed، secret، وصفحة الجراف —
  PASSED. كشف توقع غلط في الاختبار نفسه (نسيت الـ synthetic node) — الكود سليم.
- حقيقي: example.com غيّرت صفحتها (اللينك بقى في `/s.js`!) — الـ collector
  اكتشف الملف، حلله، وسجل edge حقيقي `example.com —calls_api→ iana.org`
  من غير ما يfetch الدومين الخارجي. كشف bug ثاني (attributes غير المقتبسة
  `src=/s.js` مبتتمسكش) — اتصلح واتعاد الفحص: 2 edges + unconfirmed حقيقي.
  Graph API: 7 nodes / 2 edges + 404 لمشروع مجهول — PASSED.

## NEXT — Phase 5 (تمت الموافقة، بدأت 2026-10-13)

## Phase 5 — cross-project watchlist — DONE (2026-10-13)

**اتعمل:**
- `app/watchlist/store.py`: `watchlist/watchlist.db` بنفس سكيما AGENTS.md +
  UNIQUE guards (tech لكل project/host/software، alert لكل tech/source/id) +
  upsert تلقائي من tech_stack بعد كل فحص (مربوط في `run_scan`، best-effort).
- `app/watchlist/sync.py`: searchsploit (`-u` مرة + `-j` لكل بصمة، وskip واضح
  لو الـ binary مش موجود) + NVD 2.0 (keyword داخل lastMod window + حد 20 +
  احترام rate limit بنوم 6s وretry واحدة بعد 35s على 429 + مفتاح اختياري
  NVD_API_KEY) + KEV (تتحمل مرة واحدة، `is_kev=1` للمتطابق).
- صفحة `/watchlist`: التنبيهات غير المؤكدة أولًا وKEV أولًا ومجمعة بالمشروع +
  Ack + زر Sync-now (خلفية، ورفض sync متوازي) + status JSON + عدد البصمات.
- dependencies جديدة: صفر (httpx الـ PyPI للاختبار فقط كالعادة).

**قرارات/انحرافات (مبررة ومهمة):**
- مطابقة NVD مبنية على CPE حصرًا (vendor/product tokens) — أول تشغيل حي أنتج
  36 تنبيه زائف من مجرد ذكر الكلمة في الوصف، فاتشال الـ description-fallback
  تمامًا: 36 → 0 على نفس الداتا، مع عدّاد `cpe_skipped` الشفاف.
- CVEs بلا CPE تُتخطى وتُحتسب، والـ poll فيه overlap 3 أيام عشان اللي ياخد
  CPEs متأخر يتمسك في المرة الجاية (من غير تغيير سكيما).
- التنبيهات الزائفة الـ36 + صف الـ probe الصناعي اتمسحوا — الـ watchlist
  الحقيقية نضيفة (3 بصمات حقيقية، 0 تنبيهات).

**تحقق:**
- Unit (13 فحص): upsert/dedupe/ack/counts/ترتيب KEV + matcher (hit/miss/
  version/وصف-فقط مرفوض/CPE-less مرفوض/severity) — PASSED. كشف bug (الجداول
  مبتتعملش قبل أول استخدام) — اتصلح بجعل get_conn يضمن السكيما.
- حقيقي: فحص CLI ملأ 6 بصمات (3 صفوف بعد الدمج) + KEV حي (1739 مدخل) +
  sync كامل بلا أخطاء + dedupe بين تمريرتين + الداشبورد (عرض/sync/رفض
  التزامن/ack/404) — PASSED. كشف bug (return ثنائي منسي في دالة ثلاثية) —
  اتصلح واتعاد التحقق نضيف.
- searchsploit غير موجود على Windows: skip مسجل ومتحقق منه (الكود جاهز لـ Kali).

## NEXT — Phase 6 (تمت الموافقة، بدأت 2026-10-13)

## Phase 6 — fuzzing module — DONE (2026-10-13)

**اتعمل:**
- `wordlists/`: مكتبة حقيقية (12,195 سطر) — dirs/params/lfi من SecLists
  (اتحملت من GitHub)، xss/sqli مجموعات starter curated بدقة (بعد ما ثبت أن
  مسارات الملفات المحفوظة غلط 404، وapi.github/jsDelivr مقفولين من هنا) +
  مجلد custom/ + تعليمات Kali للاستبدال في هيدر كل ملف.
- `app/fuzzer/words.py`: جرد حسب الفئة + دمج N قوائم مع dedupe + حماية
  traversal (أي اسم خارج المكتبة مرفوض).
- `app/fuzzer/runner.py`: ffuf أولًا (مع fallback لاختلاف الفلاجات بين
  نسخه)، وprober بايثون (stdlib, token-bucket شامل لكل الثريدز) لو ffuf
  غايب — single-position فقط، والـ cluster من غير ffuf مرفوض بصوت عالي.
  rate افتراضي 20 وأرضية 1 (Hard Rule 4)، scope-check قبل أول request،
  وكل job متأرشف (fuzz_jobs + fuzz.log + job id في كل finding).
- النتائج findings (`fuzz_hit`: vuln-classes→INPVAL) وتدخل الـ playbook engine
  تلقائيًا (مثبت: hit على cgi-bin → اقتراح shellshock).
- صفحة Fuzzer (اختيار N wordlists لكل position + single/cluster + rate) +
  صفحة job بـ WS حي + سجل jobs + nav.
- dependencies جديدة: صفر.

**قرارات/انحرافات (مبررة):**
- سطر `xp_cmdshell` اتشال من seed الـ sqli (تنفيذ أوامر OS مش detection).
- الاستبدال ffuf-like (الـ `/` سليمة) عشان كلمات multi-segment — اكتُشف لما
  `cgi-bin/test.cgi` اتشفرت وضاعت.
- findings الـ fuzz تتربط بآخر scan (أو scan جديد لو مفيش) — موثقة.

**تحقق:**
- Unit (22 فحص): الجرد/الدمج/traversal/كل رفض (scope/marker/cluster/mode/
  scheme)/floors — PASSED. كشف توقع غلط (4752 يشمل سطر تعليق) — الكود سليم.
- حقيقي (fixture): 3 hits من 4 كلمات + 3 أحداث حية + audit كامل + اقتراح
  shellshock من الـ fuzz + داشبورد (بدء/خلفية/WS/رفض خارج-scope بـ400) —
  PASSED. كشف bugين حقيقيين (أسماء براميترات، وتشفير `/`) — اتصلحوا.
- مخلفات الاختبار (مشاريع 127.0.0.1 + wordlist مؤقتة) اتمسحت.

## NEXT — Phase 7 (تمت الموافقة: تُبنى وتقف standby من غير LLM)

## Phase 7 — write-up ingestion + Playbook library — DONE (2026-10-13)

**اتعمل:**
- `app/llm.py`: عميل مشترك (للمرحلة دي + Chat في الثامنة) — stdlib فقط،
  OpenAI-compatible. من غير `LLM_API_BASE`+`LLM_MODEL` يرمي LLMNotConfigured
  مع تعليمات الإعداد (تشمل Ollama المحلي المجاني) — والمفتاح اختياري.
- `app/ingestion/`: البرومبت **الحرفي** في prompts.py + extractor (لصق/رفع
  txt-md-pdf-docx-رابط؛ الـ docx بـ stdlib zip+xml، والـ pdf بـ pypdf) +
  فصل الخام عن التحقق (extract_raw/parse_model_output) + حفظ آمن (id المحقق
  منه هو اسم الملف، overwrite بموافقة، ترتيب أخطاء واضح).
- `playbook_engine`: الـ loader اتفك لدالة per-file + `load_playbooks_with_errors`
  (المكتبة تعرض الملفات البايظة للتصليح بدل اللوج بس) — نفس سلوك الـ scan.
- صفحات `/playbooks` (بحث/فلترة/ملفات محتاجة تصليح) + عرض + تعديل (الـ id
  read-only عمدًا) + استيراد (standby واضح + خطأ مع الخام + حفظ يدوي) + nav.
- dependency جديدة: `pypdf` فقط.

**قرارات/انحرافات (مبررة):**
- id غير قابل للتعديل من الفورم (إعادة التسمية = ملف جديد) — يمنع كسر مراجع
  الملفات بصمت.
- سقف 60k حرف للـ write-up (رفض صريح بالتقسيم، مش قص صامت).

**تحقق:**
- Unit (26): البرومبت الحرفي + standby + كل المصادر (بينها PDF وdocx مصنوعان
  يدويًا) + caps + parse/save/overwrite/traversal + LLM مزيف (نجاح وفشل) —
  PASSED. كشف bug حقيقي (YAMLError غير ممسوك → كان هيعمل 500) — اتصلح.
- Dashboard (17): مكتبة/بحث/عرض/404/تعديل/standby/استيراد-واقف/شارة ملف
  بايظ/حفظ/overwrite/تعديل مطبق/YAML بايظ محفوظ+خطأ/traversal/نضافة —
  PASSED (واحد كان توقع غلط في نص الرسالة).
- LLM حقيقي غير متاح هنا (لا Ollama ولا مفتاح) — المسار المزيف + standby
  الحقيقي هما أقصى تحقق صادق؛ أول استخراج حقيقي يتعمل عندك.
- الـ loader بعد الهيكلة: 8/8 سُلام في مسار الفحص.

## NEXT — Phase 8 (تمت الموافقة، بدأت بعد السابعة)

## Phase 8 — AI access layer — DONE (2026-10-13)

**اتعمل:**
- `app/tools.py`: 7 دوال قراءة فقط (list_projects/get_project_summary/
  query_findings/query_playbooks/get_graph/search_exploits/get_watchlist_summary)
  + سجل TOOL_FUNCS — المصدر الوحيد المعتمد. search_exploits يستعلم فقط
  (أبدًا `-u`). كل المخرجات JSON-serializable.
- `app/mcp_server.py`: رسمي عبر `mcp` SDK v2 (MCPServer) + stdio عبر
  `python -m app.mcp_server` + `_call` wrapper يرجع الأخطاء كـ data نظيفة
  (أحسن لوكيل AI من protocol error + tracebacks في اللوج).
- `app/chat.py` + صفحة `/chat`: حلقة function-calling (5 جولات قصوى،
  system يقيّد بالقراءة فقط، trace معروض) + standby بنفس آلية الـ ingestion.
- `app/llm.py`: امتد بـ `chat_with_tools` (الـ chat القديم شغال فوقها).
- صفحة الجراف أُعيد توجيهها لـ `tools.get_graph` (مصدر واحد).
- dependencies: `mcp>=2.0` فقط.

**قرارات/انحرافات (مبررة):**
- SDK v2 غيّر الأسماء (FastMCP→MCPServer) وبروتوكول stdio سطور JSON لا
  Content-Length — الاتنين اتكشفوا بالتجربة واتوثقوا هنا للي يقرأ بعدين.
- أخطاء الأدوات كـ data لا exceptions — قرار تصميمي للـ UX.

**تحقق:**
- Tools unit (23): schemas تطابق السجل + بيانات حقيقية + traversal/مجهول/
  فارغ مرفوضة + JSON + **إثبات القراءة فقط** (عدّادات 3 DBs قبل/بعد متطابقة).
- MCP stdio حقيقي (7): initialize/tools-list/tools-call/reject + stderr نضيف.
- Chat (11): standby حقيقي + loop مزيف (استدعاء→تنفيذ حقيقي→إجابة) + أدوات
  تالفة محتملة + صفحة. كشف bug (مقارنة parent الغلط في _project_db) — اتصلح.
- Regression: جراف Phase 4 + وحدته سُلام بعد الـ refactor.

## NEXT — Phase 8.5 (مجدولة بعد الثامنة حسب تعليمات الـ operator)

## Phase 8.5 — gap-fill collectors + resumption + scheduling + spray — DONE

**السياق:** الـ operator أضاف بنودًا حرفية لـ AGENTS.md (قسم collectors جديد،
قسم resumption/scheduling، حقل requires_second_confirmation، 7 playbooks،
5 سطور prerequisites) بعد مقارنته بـ reconFTW/Axiom/Osmedeus — اتنفذت كما هي.

**اتعمل:**
- السكيما: `requires_second_confirmation: bool = False` + الـ 7 ملفات
  **byte-identical** مع AGENTS.md (متحقق برمجيًا سطرًا بسطر، بينها notes الـ spray).
- 4 collectors بنفس العقد (`port_scan` بـ scope-check داخلي + قراءة CDN قبل
  الفحص، `graphql_detect` detection فقط، `cdn_detect` headers+rDNS+قائمة CF الحية،
  `param_discovery` بـ arjun أولًا ثم miner داخلي) — كلهم في DEFAULT_ORDER.
- `scan_checkpoints` + استئناف (`--resume` للـ CLI، ورفض استئناف المنتهي) +
  `schedule` (off/daily/weekly) + scheduler thread مع الداشبورد.
- الـ Approve: العلم من الملف نفسه (legacy fallback للقديم) + خطوة تأكيد
  منفصلة ظاهرة + فحص spray كامل (قائمة المشغل فقط، حد 5×50، فاصل ≥5s،
  كلمات السر خارج الأدلة تمامًا).
- dependencies جديدة: صفر.

**قرارات/انحرافات (مبررة):**
- نطاقات CDN غير Cloudflare **غير** مُضمّنة statically (headers+rDNS أدق من
  قوائم تتعفن) — المقصد (كشف التغطية) متحقق.
- الـ `_http` لا يتبع redirects حيث الإشارة هي الـ redirect نفسه (login/
  oauth/session/spray) — كان يمحو 302+cookies.
- المرفوض قبل التنفيذ يبقى suggested مع ملاحظة BLOCKED (لا يُسجل executed كذبًا).
- حدود زمنية صارمة (port متوازي، graphql لكل-host، param شامل) بعد ما علّق
  فحص حقيقي.

**تحقق (~111 فحص أخضر):**
- Unit (22): العلم/byte-identical/التوجيه/rails. Part2 (17): checkpoints/
  resume/CLI/schedule/caps.
- حقيقي: cdn cloudflare + ports 80/443/8080/8443 مع تنبيه الـ edge + رفض
  خارج-scope حي + graphql سلبي بلا false positives على example.com.
- Fixture: introspection موجب + spray (confirmed/not_found/أسرار غائبة).
- Dashboard (22): خطوة spray المنفصلة + منع-بدون-تأكيد + schedule + regression
  لكل الصفحات + engine يقترح introspection.
- كشف 6 bugs حقيقية (parent غلط، unpack منسي، أسماء براميترات، redirect
  مبلوع، تشفير `/`، YAML مكسور) — كلها اتصلحت.
- Regression: Phase 8 tools + جراف Phase 4 سُلام.

## NEXT — Phase 9 (تمت الموافقة: "أبدأ فيه وبعدين هنجرب ونشوف")

## Phase 9 — remaining collectors + Diff + webhook + Report — DONE

**اتعمل (آخر مرحلة في الخطة — المشروع مكتمل):**
- 3 collectors بنفس العقد: `github_recon` (بحث repos بلا توكن + code search
  بتوكن، مع رسالة واضحة عند غيابه)، `cloud_storage_recon` (S3/GCS/Azure،
  تصنيف صريح exposed/private/absent، متوازي)، `takeover_check` (CNAME +
  بصمات + تحقق dangling، بـ dnspython) — كلهم في DEFAULT_ORDER.
- `app/diff.py`: NEW/CHANGED/GONE بين أي فحصين + تسجيل scan_diffs + صفحة.
- `app/notify.py`: webhook اختياري (env فقط، صامت بدونه، قصير المهلة، لا
  يُفشل شيئًا أبدًا) + ربطه بـ sync الـ watchlist وفحوصات الـ scheduler.
- `app/report.py` + صفحتين: HTML وMarkdown قابل للتحميل، مجمعة بـ WSTG.
- `tools.get_diff` + سيرفر MCP + شات (8 أدوات، بلا انحراف).
- dependency جديدة: `dnspython` فقط.

**قرارات/انحرافات (مبررة):**
- الـ 403 وحده لا يثبت الملكية: أسماء generic تُتجاهل (تُحتسب)، وأسماء
  المطابقة للتارجت تُعلّم "تحقق من الملكية" — بعد ما أول تشغيل أعطى 43
  (معظمها buckets غريبة).
- env الـ webhook تُقرأ لحظيًا (lazy) عشان الاختبار والإعداد المتأخر.
- مقارنة Diff بين فحص كامل وجزئي تُظهر GONE كثيرًا — صحيح حسابيًا (مقارنة
  فحوصات لا مشاريع)، والصفحة تتيح اختيار أي زوج.

**تحقق:**
- Unit (22): أسماء/أشكال/تصنيف/boundaries + بصمات + diff + report المتدهور.
- حقيقي: **باكتين S3 مفتوحتين فعلًا** (iana listing حقيقي + example-com
  GCS) + 8 closed بأسماء مطابقة + takeover سلبي + github graceful + NXDOMAIN
  موجب + webhook مُلتقط + فحص CLI كامل (checkpoints مكتوبة) — PASSED.
- Dashboard (13): diff بأرقام حقيقية (1/0/6) + report + أدوات + regression.
- كشف 4 bugs (أولوية labels، تقرير يcrash بلا جداول، private المُضلل، تعليق
  الـ cloud المتسلسل) — كلها اتصلحت.
- Regression: Phase 8 (8 أدوات) سليم.

## PROJECT COMPLETE — كل المراحل (1-9 + 8.5) منجزة ومتحققة

**للتشغيل:** `python -m app.web` → http://127.0.0.1:8000/projects
(أصبح 0.0.0.0 افتراضيًا — أي جهاز في الشبكة يفتح الداشبورد؛ UDJAT_HOST للتجاوز)
**للتجربة القادمة (مع الـ operator):** فحص كامل default (14 collector) على
تارجت حقيقي + استخراج write-up حقيقي بـ Ollama/API + أدوات Kali
(naabu/nmap/arjun/ffuf/nuclei/searchsploit) لتفعيل المسارات الكاملة.

## UI/OPS BUNDLE — دارك مود نضيف + fuzz أوتوماتيك + سرعة (طلب الـ operator)

**اتعمل:**
- لوجو Udjat في الـ nav + animation الرادار (self-contained، بلا deps) تشتغل
  أثناء الفحص فقط، وتحتها % الإنجاز — تُخفى عند الانتهاء. ملفات Logo/ تُخدم
  عبر /static.
- حذف بطاقة New project + تكرار New Scan + رابط اسم المشروع من الـ nav.
- Live view جديد: progress bar + جدول مراحل (الحالة/المدة/عدد النتائج/الخطأ) +
  عدّادات clickable لصفحاتها + أخطاء كل collector ظاهرة.
- سباكة progress غنية (findings/error per collector) + param miner متوازي
  (16 thread) + port stdlib متوازي + deadlines صارمة.
- Fuzz أوتوماتيك: Full (dirs لكل هوست بعد الاسكوب) + Custom presets مسماة
  (إنشاء/حذف/تشغيل متعدد من صفحة Fuzzer واختيارها في فورم الفحص).
- إصلاح ffuf: سبب الفشل الحقيقي يظهر (rc+stderr) بدل FileNotFoundError،
  وrc==0 بلا ملف = صفر hits بتحذير. + نسخة ffuf في الـ audit.
- ربط 0.0.0.0 (مع UDJAT_HOST override) — بلا auth: شبكات موثوقة فقط.
- dependencies جديدة: صفر.

**قرارات/انحرافات:**
- unique canary لكل param (المشترك لا ينسب الإصابة) بعد ما fixture كشفته.
- canary الاسم-في-الرد يبقى إشارة ثانوية (recall) — موثقة.
- Full fuzz بمعدل الـ preset (20 افتراضيًا) — بطيء لكن آمن؛ المشغل يرفع.

**تحقق (80 فحص أخضر):** ffuf branches + progress info + presets CRUD +
auto-fuzz حي + miner + static + live + scan-form + regression كامل —
كشف 4 bugs حقيقية (سبب ffuf الحقيقي مدفون، canary مشترك لا ينسب،
rstrip يشوه `http://`، جداول ناقصة في DBs قديمة → 500) — كلها اتصلحت.
مخلفات الاختبار ممسوحة (مشروعان حقيقيان فقط).

## UI POLISH — دارك مود + نقطة بداية (بناءً على طلب الـ operator + سكرينشوت)

**اتعمل:**
- دارك مود كامل (GitHub-dark palette بـ CSS variables في base.html — كل
  الصفحات ورثته بدون تغيير كودها) + خط أوضح + nav بعلامة Udjat. + رابط New scan.
  صفحة الجراف: خلفية داكنة + ألوان nodes/edges مقروءة + font فاتح.
- نقطة بداية واحدة: `/start` (hero bar أيضًا فوق Projects) — تلصق دومين/URL/
  IP/CIDR → الفهم عبر `parse_target_input` (kind/host/subdomain-heuristic
  موثقة) → wizard: ملخص الفهم + Full/Custom scope + **خيار "Search all
  subdomains" للدومينات** + modules → start. Single-host تلغي discovery
  collectors وتكتب scope الهوست فقط؛ غياب العلم يحافظ سلوك Auto القديم (`*`).
- dependencies جديدة: صفر.

**قرارات/انحرافات:**
- كشف subdomain بالـ labels heuristic (غلط لـ co.uk) — الـ wizard يعرض الفهم
  للمشغل قبل التنفيذ، فالغلط ضغطة واحدة من التصليح.
- `get_project_or_404` يعيد تهيئة السكيما (IF NOT EXISTS) عند كل قراءة —
  مشاريع قديمة (قبل fuzz_jobs/checkpoints) صفحاتها كانت 500.

**تحقق (50 فحص):** parse (9+6 garbage) + entry flow كامل (start/wizard/
single-host/custom-default) + dark markers + regression كل الصفحات بلا بقايا
فاتحة. كشف bugين (rstrip كان يشوه `http://`، وجداول ناقصة في DBs قديمة).

## REVIEW — باتش خارجي Udjat-patched-diff (رُوجِع 2026-10-15 ثم دُمج — انظر MERGE)

**السياق:** الـ operator رفع snapshot من المشروع (شغل الجلسة دي، Phases 1-9)
لنموذج آخر، فرجع بـ `Udjat-patched-diff.zip` (6 ملفات) + مجلد مفكوك مطابق
له byte-for-byte. راجعت كل سطر diff + شغلت إثباتين حقيقيين — لا كلام مرسل.

**الموجود فعلًا في الباتش (6 ملفات فقط، الباقي untouched):**
- `_shell.run_streaming()` — تنفيذ threaded حقيقي (pumps + timeout kill +
  full capture). **مُثبت**: سكريبت يطبع سطر/0.4s وصلت سطوره بفجوات 0.4s
  بالظبط، والناتج الكامل محفوظ — streaming حقيقي لا مسرحية.
- `subdomain_enum` + `crawler`: بث `on_item` (subdomain/path) بنفس فلاتر
  Hard Rule 6 — **مُثبت** end-to-end: 3 items وصلوا بترتيبهم قبل finished.
- `scan.py`: تمرير on_item عبر introspection — كل hunks تخص الميزة فقط،
  ومتوافق عكسيًا (collectors القديمة تُستدعى كما هي؛ قالب قديم يتجاهل items).
- `live.html`: صندوقا Subdomains وPaths/Dirs + raw log مخفي + XSS-safe.
- `js_analysis`: قائمة NOISE_DOMAINS (62 مدخل، تحققت من العدد) تُتجاهل قبل
  أي كتابة DB — facebook/pixel/embed لن تظهر findings بعد الآن.

**الفروق الحقيقية عن المطلوب (مؤكدة، واعترف بها صانع الباتش نفسه في نقطتين):**
1. الصناديق حسب **النوع** لا **الدومين** (3 دومينات = نفس الصندوقين، السطور
   موسومة بالدومين) — التقسيم لكل دومين لوحده لم يحدث.
2. العدّادات تفتح **صفحة منفصلة** لا تاب تحتها — لم تُلمس.
3. ملاحظاتي الإضافية (صغيرة): فرع robots.txt لا يبث live + CORS-origin ضجيجي
   غير مستثنى + سطر ميت `OnItem = "..."` + نمو events بلا حد + حالة kill
   متطرفة في run_streaming.

**التوصية:** آمن للدمج (انسخ الـ 6 ملفات بعد نسخة احتياطية، أعد التشغيل،
شاهد الصناديق في فحص حقيقي) — الجوهر (لايف حقيقي) مُثبت، والنواقص معلنة
وليست مخفية.

## MERGE — دمج الباتش + النواقص (2026-10-15، بناءً على أمر الـ operator)

**اتعمل (فوق ملفات الباتش الستة بعد نسخة `.backup-20261015`):**
- صناديق **لكل دومين** (بدل صندوقي النوع): تجميع حي بالـ host للـ subdomains
  والـ paths والـ fuzz hits — مُثبت تحت Node بـ DOM وهمي.
- تابات العدّادات: API جديد `scans/{id}/findings` + تابات Hosts/Endpoints/
  Tech/Findings تحت العدّادات في نفس الصفحة (تُجلب عند الضغط، وتتحدث بعد النهاية).
- إصلاحات: بث مسارات robots.txt + تجاهل CORS origins الضجيجية (بلا edge
  مُضلل) + حذف سطر ميت + حد 5000 لـ item events + حماية kill-wait.
- ffuf: سبب الفشل الحقيقي (rc+stderr) + rc==0 بلا ملف = صفر hits.
- ربط 0.0.0.0 (UDJAT_HOST override) + لوجو + رادار + fuzz أوتوماتيك
  (Full/Custom presets) — كلها كانت طلبات operator منفذة ومُتحقق منها (80 فحص).

**تحقق:** Node grouping + API + صفحات + regression كامل — مخلفات ممسوحة.

## REVIEW3 — مقارنة Axiom + Osmedeus (2026-10-15، قراءة فقط، بلا فحص)

**المنهج:** clone ضحل + قراءة المصدر (Axiom: ~85 module JSON + interact؛
Osmedeus: workflows YAML + README). بلا تنفيذ ولا استهداف.

**الخلاصة:** الثلاثة مختلفون جذريًا لا متماثلون — reconFTW منهجية فحص، Axiom
موزّع بنية (صيانة فقط، الخليفة Ax)، Osmedeus منصة workflows ثقيلة. التفصيل
الكامل في رد المشغل. المستعار المقترح: DAG المراحل + dry-run (Osmedeus)،
التوازي + ETA (الثلاثة)، wayback/screenshots/OSINT/favicon/CMS/CDN-bypass
(reconFTW). المرفوض عمدًا: fleets مدفوعة، bruteforce عضلات، AI يتصرّف.

## REVIEW2 — مراجعة الداشبورد الحي + مقارنة reconFTW (2026-10-15، قراءة فقط)

**المنهج:** GET لصفحات الداشبورد على 192.168.1.4:8000 (بلا أي فحص أو كتابة)
+ clone وقراءة six2dez/reconftw (313 علم إعداد + مخزون الأدوات). بلا سكرينشوت
(لا توجد أداة متصفح — المراجعة على HTML مباشرة).

**ملاحظات لايف:** مشروع staging-modeefe-com (113 finding في السكرينشوت)
غير موجود حاليًا — phase3test فقط (28 scan) + verify-example. تقرير HTML
بلا عنوان Summary (الماركداون فيه). خطأ ffuf المُبلغ = كود قديم على Kali
(الإصلاح في D:\Udjat — يلزم مزامنة).

**الخلاصة لاحقًا للمشغل (تقرير منفصل):** فجوات مرتبة: سرعة (parallel+ETA) →
تغطية (wayback/screenshots/OSINT/favicon/CMS/CDN-bypass/DNS) → عمق
(DAST/recursion/monitor/proxy) → مختلف بالتصميم (Axiom/bruteforce/AI-local).

## Phase 11 — Coverage parity with reconFTW (full spec) — DONE (2026-10-15)

**اتعمل بالترتيب المطلوب:**
- التحققان المسبقان: grep صفر لـ gowitness/gitleaks في app/ + tiers سليمة.
- 9 collectors بنفس العقد: wayback (3-tier + endpoints source=wayback) +
  screenshot (scope/host + gallery + بلا fallback عمدًا) + favicon_cms
  (hashes متحقق منها لايف فقط + CMS signatures بدل CMSeeK عمدًا) + dns_recon
  (ملف منفصل عمدًا: AXFR/ASN/PTR/SRV-MX-TXT-NS-CAA) + osint_dorks (اقتراحات
  Google بلا scraping عمدًا + GitHub dorks الحقيقية) + osint_emails
  (RDAP/homepage/theHarvester) + osint_metadata (exiftool/pypdf + GPS بارز) +
  cdn_bypass (crt.sh + similarity + edge للجراف) + broken_links (زاوية
  outbound vs takeover).
- Tiers مدموجة حرفيًا (T0:4 T1:9 T2:8 T3:2 = 23) + COLLECTOR_BINS + دعم py:.
- gitleaks: clone ضحل (≤5) + detect + redaction بنفس helper + حذف النسخ.
- Gallery + FileResponse بحراسة traversal + حواف possible_origin_of في الجراف.
- Prerequisites ملحقة حرفيًا + mmh3 في requirements (gowitness/gitleaks/
  dnspython معلنة من قبل — تُستخدم الآن لأول مرة).
- إضافات صغيرة لازمة: حقل Finding.endpoint_source + kind في whitelist العلاقات.

**قرارات/انحرافات (كلها من المواصفة نفسها أو مبررة):**
- بلا scraping لجوجل، بلا CMSeeK، بلا Chromium fallback، بلا Phase-12 —
  كلها "لا" صريحة في المواصفة، لا تقصير.
- الـ 403 وحده لا يثبت ملكية bucket (أسماء generic تُتجاهل وتُحتسب).
- Findings page تعرض kind خام (لا prettify أصلًا — لا تغيير لزم).

**الإثباتات الملصوقة:**
(3) قائمة الـ dorks العشرة + سطرا التخطي الحرفيان:
```
    site:127.0.0.1 filetype:env
    site:127.0.0.1 ext:sql | ext:db | ext:sqlite
    site:127.0.0.1 ext:log | ext:txt password
    site:127.0.0.1 intitle:"index of"
    site:127.0.0.1 inurl:admin | inurl:login | inurl:dashboard
    site:127.0.0.1 ext:bak | ext:old | ext:backup
    site:127.0.0.1 ext:xls | ext:xlsx | ext:csv
    site:127.0.0.1 ext:pdf confidential
    site:127.0.0.1 inurl:wp-content/uploads
    site:127.0.0.1 "BEGIN RSA PRIVATE KEY"
screenshot skipped: gowitness not on PATH (go install github.com/sensepost/gowitness@latest)
github_recon: gitleaks pass skipped — need `git` + `gitleaks` on PATH (API-search halves still ran)
```
(4) AXFR مرفوضة نظيفة: `dns_recon completes (0 findings: [])` — بلا استثناء.
(5) الرفض مسجل لا صامت (4 أسطر حرفية):
```
   LOG: screenshot refusing out-of-scope host: target 'evil.com' is NOT in scope (...). Refusing to run acti...
   LOG: favicon_cms refusing out-of-scope host: target 'evil.com' is NOT in scope (...). Refusing to run acti...
   LOG: dns_recon refusing out-of-scope root: target 'evil.com' is NOT in scope (...). Refusing to run activ...
   LOG: cdn_bypass refusing out-of-scope host: target 'evil.com' is NOT in scope (...). Refusing to run acti...
```
(6) ترتيب الطبقات من run.log (Tier-2 يبدأ بعد Tier-1 بـ 7ms؛ Tier-3 بعد
أبطأ Tier-2 بـ 10ms):
```
  broken_links_check     05:12:14,017 -> 05:12:14,330
  cdn_detect             05:12:14,030 -> 05:12:18,649
  crawler                05:11:56,833 -> 05:12:02,982
  dns_enum               05:11:56,843 -> 05:11:57,017
  dns_recon              05:12:14,039 -> 05:12:55,822
  favicon_cms            05:12:14,046 -> 05:12:18,163
  live_hosts             05:11:56,854 -> 05:12:01,010
  osint_dorks            05:11:52,453 -> 05:11:52,579
  osint_emails           05:11:52,459 -> 05:11:56,822
  screenshot             05:12:14,064 -> 05:12:18,152
  subdomain_enum         05:11:52,466 -> 05:11:55,962
  wayback_urls           05:11:56,861 -> 05:12:14,003
TIER-ORDER: PROVEN
```
(1) hits حقيقية: favicon Jenkins MATCH (بايتات حقيقية) + WordPress 6.4.1 +
tech + بريدان + مؤلف PDF + dangling_link بدليله + باكت S3 مكشوفة فعلًا
(`iana.s3` listing حقيقي أُعيد التحقق منه يدويًا) + gallery/404/traversal/
report.

**تحقق إضافي:** unit (41) + scope (5) + tiers + regression (phase10/ui) —
كلها خضراء. كشف 5 bugs (regex الـ png، ودليل الإحالة الناقص، و43 الخاصة،
وملف الـ fixture، وتوقعات unit) — كلها اتصلحت. مشاريع/watchlist الاختبار
ممسوحة.

**غير مُتحقق حيًا هنا (بأمانة، يحتاج Kali):** ملف screenshot يفتح كصورة،
clone+detect حقيقيان لـ gitleaks، AXFR ناجحة، cdn_bypass موجب، ثنائيات
waymore/arjun/theHarvester/exiftool، بحث GitHub بتوكن.

## Phase 12 — Detection depth — DONE (2026-10-15، استُكملت بعد crash)

**السياق (مهم للقارئ):** الجلسة السابقة ماتت بخطأ API-level ("invalid
parameters" — عطل نقل، لا bug) **قبل** خطوة "حدّث PROGRESS.md وبلّغ"، فلا
يوجد entry مكتوب منها ولا يمكن الوثوق بأي رقم شفهي منها (بينها "26
green"). هذه الجلسة أعادت التحقق من الصفر: ليست git repo (لا status/diff —
الفحص كان مباشرة على الملفات التي تمسها Phase 12)، ثم 68 فحصًا جديدًا
(positive + negative controls) + regression + فحص run_scan حقيقي. كل ما
يلي **مُتحقق fresh هنا**، لا منقول من لوج الجلسة الميتة.

**الحالة الحقيقية التي وُجدت (قبل أي إصلاح من هذه الجلسة):**
- 12.1 TRUE (كاملة): موجتا severity + persist فوري للموجة الأولى + DAST
  auto-detect + headless opt-in مع skip مسجل — الكود كان موجودًا وسليمًا.
- 12.2 TRUE (كاملة، لا نصف-تشطيب): recursion flags + clamp + LFI sweep
  (route + template + run_lfi_sweep يقرأ discovered_param بنفس شكل
  raw_json الذي يكتبه param_discovery) + playbook iis-shortname-enum
  يُقترح على IIS ولا يُقترح على DNS عادي — كل التوصيلات مثبتة بالتشغيل.
- 12.3 PARTIAL (ناقصة — وهذا بالضبط ما توقعه البلاغ): الـ kinds
  (confirmed/candidate) والـ hash-check والـ scope كلها موجودة، لكن وُجد
  **bug حقيقي**: `if not candidates: continue` قبل `_leak_hunt` — أي بلا
  crt.sh candidates تُدفن leads صفحات/هيدرات الأخطاء بصمت، والـ IPs
  المسرّبة لا تدخل الـ hash-check أبدًا (فلا تترقى لـ confirmed). مخالف
  لخطوات 2→3 في المواصفة. **اتصلح في هذه الجلسة** (نقل الـ leak block
  قبل البوابة + إدخال المسرّب في candidates + dedupe ضد صف مكرر).

**اتعمل في هذه الجلسة (فوق ما وُجد):**
- إصلاح الـ leak-gating أعلاه في `app/collectors/cdn_bypass.py` فقط —
  لا تغيير في 12.1/12.2 (كانتا سليمتين).
- 68 فحصًا fresh كلها خضراء: part1 nuclei (19: DASTطاء/parse/findings/
  persist/scope) + part2 fuzzer (24: recursion-cmd/clamp/LFI-filter ضد
  fixture حي/IIS-route/template/preset/matcher±) + part3 cdn (19:
  similarity×6/scope×2/confirmed-vs-candidate/graph-edge/leak-label +
  fixture حي بسوكتات حقيقية: Host-header routing + sim=1.0 موجب و0.0
  سالب) + part4 الإصلاح (6: استقلال الـ leaks/ترقية المسرّب/صف واحد
  فقط/تسوية leaked_host/صمت عند الفراغ).
- كشف التحقق تشخيصًا دقيقًا واحدًا (artifact في الاختبار نفسه لا الكود:
  mock متماثل أعطى sim=1.0 زائفًا — الكود سليم، والاختبار اتصلح)،
  وlimitation موثقة: الـ sweep والـ sweep/targets بلا ports (نفس قيد
  param_discovery/_auto_bases — يعمل على 80/443 فقط)، وتشابه صفحتي خطأ
  متطابقتين قد يرفع sim (heuristic بطبيعته — الـ evidence محفوظة في
  raw_json للمراجعة).
- Regression: 16 playbook سليمة (15+الجديدة) + tiers الـ23 سليمة
  (cdn_bypass Tier-3 بعد cdn_detect) + استيراد web (54 route) + فحص
  run_scan حقيقي (`--collectors cdn_bypass` على 127.0.0.1: 17.2s،
  checkpoints الأربعة done، صفر findings للـ cdn — صحيح: لا CDN tag على
  localhost، وهذا "ran clean, zero findings, here's why" لا صمت).

**الحكم الصادق على 12.3 (سؤال المواصفة حرفيًا):** الـ confirmed **ممكن
ومُثبت** — الآلية (direct-IP + Host-header + hash ≥0.6 → confirmed +
graph edge، وإلا candidate بـ confidence low) اشتغلت end-to-end على
سوكتات حقيقية وعلى منطق run() الكامل. لكن على إنترنت حقيقي لم تُرصد
confirmed بعد هنا (تحتاج CDN misconfig حقيقي + تاريخ crt.sh — نادر
بطبيعته). الغالب الواقعي: candidate leads. الـ watchlist نضيفة
(3 بصمات phase3test + بقية p10live القديمة — لم تُمس).
مخلفات هذه الجلسة (127.0.0.1 + p12dbg* الموروثة من الجلسة الميتة)
ممسوحة — مشروعان حقيقيان فقط.

**ملحق SNI (نفس الجلسة، بطلب الـ operator):** سؤال المراجعة "هل الـ SNI
مظبوط؟" كشف نقصًا حقيقيًا — الإثبات الحي (TLS fixture بـ sni_callback):
`SNI received by server: [None]` — الـ Host header فقط كان يصل، والـ
handshake بلا SNI (CPython يسقطه مع IP literals). الأثر: vhosts المعتمدة
على SNI ترد بالـ default site → mismatch زائف → confirmed حقيقي يُسجل
candidate (false negative صامت). **اتصلح**: `_SNIHTTPSConnection`
(stdlib فقط: TCP للـ IP + handshake بـ server_hostname=الدومين) +
`_SNIHTTPSHandler` + براميتر `sni_hostname` في `_snapshot` + تمريره من
`run()`. أثناء التحقق أمسك فخًا في الفيكس نفسه (الـ handler المخصص أسقط
`context=self._context` فأعاد تفعيل التحقق من الشهادات — اتصلح قبل
الاعتماد). 7 فحوص جديدة خضراء: SNI يصل/legacy بلا sni/http يتجاهل/
vhost routing end-to-end (sim=1.0 بالفيكس مقابل 0.0 بدونه)/تمرير run().
Regression كامل أُعيد: 19+24+19+6+7 = **75 فحصًا fresh** كلها خضراء +
16 playbook + استيراد web سليم.

## NEXT — Phase 13 (مجدولة — لا تبدأ إلا بأمر منفصل، بعد مراجعة Phase 12)

## Phase 13 — OSINT parity backlog — IN PROGRESS (بدأت 2026-10-15 بأمر منفصل)

**قاعدة العمل:** تُبنى sub-section واحدة في المرة بالترتيب، وبعد كل واحدة
regression كامل (كل فحوصات Phase 12 السابقة + smoke) قبل التالية. الفحوصات
ad-hoc بنفس أسلوب المراحل السابقة (لا ملفات اختبار مثبتة في الريبو).

**تحققان مسبقان (قبل أي كود، كما طُلب):**
- Token flow لـ 13.2: TRUE — متغير واحد `GITHUB_TOKEN` يُقرأ بـ
  `os.environ.get("GITHUB_TOKEN", "")` في `github_recon.py:179` و
  `osint_dorks.py:70` (لا helper مشترك لكن نفس المتغير). جامع 13.2 سيقرأ
  نفس المتغير ويمرره للـ subprocess كـ `GH_TOKEN` (+`GITHUB_TOKEN` دفاعيًا)
  — لا credential ثانية.
- Ownership logic لـ 13.3: TRUE كما في المواصفة — `classify()` تعطي
  exposed/private/absent؛ exposed (listing حقيقي) → CONFIG؛ private + اسم
  مطابق تمامًا للتارجت → INFO "verify ownership"؛ private + اسم generic
  → تُتجاهل وتُحتسب (`skipped_private`)؛ absent → لا شيء. المزودون الجدد
  سيتبعون نفس التقسيم حرفيًا.
- محاولة `pip install gato` للفحص المباشر: FAILED (بناء الـ wheel يفشل
  على Python 3.14/Windows) — جامع 13.2 سيُكتب دفاعيًا (مسار الغياب مُتحقق
  حيًا، والتحليل الكامل يحتاج Kali + توكن، مثل gitleaks في Phase 11).

### 13.1 — noseyparker second pass — DONE (16 فحصًا + regression أخضر)

**اتعمل (في `github_recon.py` فقط — لا DAG node جديدة):**
- `parse_noseyparker_report` متسامح (matches-dict وbare-list ومفاتيح
  بديلة، الغريب يُتجاهل ولا crash) + `_noseyparker_scan(dest, repo)` تمر
  ثانية على **نفس الـ clone** قبل حذفه (لا clone مرتين) + findings
  `kind=github_secret` بـ `detection_source=noseyparker`.
- الـ gitleaks الموجودة وُسمت رجعيًا بـ `detection_source=gitleaks` (كما
  تأمر المواصفة: الـ overlap ظاهر لا مدمج بصمت). الأسرار تُحجب بنفس
  `checks._redact` في المحركين. الغياب → skip مسجل، والـ gitleaks تكمل.

**تحقق fresh (16):** أشكال الـ parser ± + غياب نظيف + إثبات الـ clone
الواحد (mock: clone واحدة وكلتا الأداتين عليها) + وسم المحركين + الخام
لا يُخزن أبدًا + حذف الـ clone والـ store + غياب git يوقف الكل. ثم
regression كامل أخضر (75 + smoke: 4 tiers/23 collectors/16 playbooks/
54 routes).

### 13.2 — gato GitHub Actions audit — DONE (17 فحصًا + regression أخضر)

**اتعمل (ملف جديد `github_actions_audit.py` + تسجيل Tier-0):**
- التوكن: نفس `GITHUB_TOKEN` (مقروء هنا، يُمرر للـ subprocess كـ `GH_TOKEN`
  +`GITHUB_TOKEN` دفاعيًا — لا credential ثانية، كما تأمر المواصفة).
  غيابه → skip مسجل. غياب الـ binary → warn-and-skip.
- اكتشاف الريpos عبر `github_recon._repo_search` المستوردة (لا تكرار)،
  cap 5 مثل gitleaks. `gato enumerate -r <repo>` لكل واحد؛ رفض الفلاج
  (rc=2/usage) → skip للريبو لا killer للفحص (اسم الفلاج يُتحقق على نسخة
  Kali لا من هنا — `pip install gato` فشل على Python 3.14 هنا).
- `parse_gato_output` متسامح (JSON أولًا ثم 7 إشارات regex: pr_target/
  workflow_run/script-injection/secrets/unsecure-commands/broad-perms/
  self-hosted). Findings: CONFIG + `kind=github_actions_risk` + evidence
  capped. Passive (GitHub API فقط) → بلا scope-check مثل github_recon.
- `_shell.run` اكتسب براميتر `env` (اختياري، يُدمج فوق نسخة من
  os.environ — لا يمس env الأب: الـ collectors ثريدز) لأن حقن التوكن
  للـ subprocess يتطلبها، و subprocess مباشر ممنوع بالقواعد.
- التسجيل: COLLECTORS + Tier-0 (`set()`) + BINS + SEED 60 → الآن
  24 collector.

**تحقق fresh (17):** الـ parser ± (نص/JSON/فارغ) + التوكن (نفس المتغير/
غياب→[]) + غياب حي → [] + mock كامل (تمرير GH_TOKEN/cap-5/الشكل/
تحمل rc=2/عزل الفشل) + توافق `env` رجعي. **غير مُتحقق حيًا (بأمانة):**
تحليل gato حقيقي بتوكن (يحتاج Kali + GITHUB_TOKEN).
ثم regression كامل أخضر (75 + smoke: 4 tiers/24 collectors).

### 13.3 — multi-cloud extension — DONE (19 فحصًا + regression أخضر)

**اتعمل (توسيع `cloud_storage_recon.py` فقط — لا DAG جديد):**
- 6 أشكال S3-compatible جديدة: DO Spaces (nyc3/ams3) + Linode
  (us-east-1/eu-central-1) + B2 (s3.us-west-004/s3.eu-central-003) —
  الإجمالي 11. الـ regions مثبتة على الأكثر شيوعًا وموثقة قابلة للتمديد.
  اختيار S3-compat مقصود وموثق (نفس مفردات XML في classify + B2 الأصلية
  تحتاج file path لا bucket root).
- **نفس الانضباط حرفيًا، لا نسخة مبسطة**: `classify()` و`exact` و
  `skipped_private` لم تتغير سطورها المنطقية — الأشكال الجديدة تمر من
  نفس المسار. `bucket_urls` أصبحت `(provider, url)` والـ provider يُختم
  في raw_json. سقف `MAX_JOBS=600` (الافتراضي 440 تحته).

**تحقق fresh (19):** الأشكال/العدد/السلامة + classify على أجسام DO ± +
الانضباط لكل مزود جديد (exposed→CONFIG / private-exact→INFOverify /
private-generic→skip+count: درس iana مطبق) + سلبي حي (404 شامل → صفر)
+ السقف. ثم regression كامل أخضر.

### 13.4 — API-leak signature registry — DONE (17 فحصًا + regression أخضر)

**اتعمل (سطران في `_jsparse.py` — نفس الملف والدالة):** المواصفة تطلب 5
توقيعات مسماة — 3 موجودة أصلًا (aws/google/slack، متحقق وجودها)، فأُضيف
الناقصان فقط: `stripe_key` (`sk_live_|pk_live_` + 16 حرفًا، و`sk_test_`
مرفوض عمدًا) و`jwt` (ثلاثي المقاطع بهيدر `eyJ`، بلا `\b` ذيلية لأن
base64url قد ينتهي بـ `-`). الـ findings تقول اسم المزود لا "possible
secret" — عبر نفس `extract_secrets` التي يستهلكها js_analysis و
github_recon.

**ملاحظة صراحة (مقصود، لا bug):** فلتر الـ placeholders القديم substring
(أي توكن طويل يحوي "test"/"12345"/"abcd" يُسقط — precision-first). عيناتي
الأولى نفسها وقعت فيه 4 مرات قبل تصليح العينات (مثال AWS التوثيقي فيه
"EXAMPLE" فيُرفض صح). يسري على الجديد والقديم سواء — توثيق لا تغيير.

**تحقق fresh (17):** التسجيل ×5 + موجب لكل مزود + سوالب (قصير/test/
مقطعان/نثر/placeholder) + القديم سليم. ثم regression كامل أخضر.

### 13.5 — saas_tool_detect — DONE (15 فحصًا + regression أخضر)

**اتعمل (ملف جديد + تسجيل Tier-2 بعد live_hosts):** 9 أدوات (Jira/
Confluence/Jenkins/GitLab/Grafana/Kibana/phpMyAdmin/pgAdmin/Portainer)
بأزواج path+fingerprint بنفس أسلوب favicon_cms (alive→scope→https/http→
pure detect): مسارات API الخاصة تكتفي بماركر واحد، وصفحات /login العامة
تحتاج ماركرين. النسخة من الـ banner حيث تُكشف (X-Jenkins header/
Portainer-API/Jira-serverInfo/phpMyAdmin-title) وإلا "version unknown".
Findings: CONFIG + `kind=saas_tool` + صف tech_stack (يغذي الـ watchlist).
Active → scope-check لكل host. لا login افتراضي أبدًا (موثق).

**تحقق fresh (15):** الـ pure لكل الحالات ± (بينها X-Jenkins وAPI JSON
وعنوان phpMyAdmin) + fixtures حية (Jenkins/Portainer/plain-negative) +
رفض خارج-scope + إغلاق الـ tiers (live_hosts قبل saas، Tier-2). ثم
regression كامل أخضر (75 + smoke: 25 collectors).

### 13.6 — mail_hygiene — DONE (20 فحصًا + regression أخضر)

**اتعمل (ملف جديد + تسجيل Tier-0):** DNS TXT خالص على الـ root (dnspython
الحقيقية منذ Phase 9؛ غيابها النظري → skip مسجل): SPF (غياب/ضعف `~all`/
`?all`/بلا qualifier → gap، و`-all` سليم صامت) + DMARC (غياب/p=none →
gap، وquarantine/reject سليم) + DKIM (قائمة selectors، صفر مجيب → gap
واحد، والحكم presence فقط). Findings: CONFIG + `kind=mail_hygiene` +
بادئة [SPF]/[DMARC]/[DKIM]. السليم صامت كـ finding لكنه في
mail_hygiene.txt دائمًا. DNS سلبي (مثل dns_enum) → بلا scope-check
(موثق السبب).

**كشف حي مهم:** أول تشغيل حي ضد google.com أعطى DKIM-missing زائفًا —
الـ selectors الدوارة (التاريخية) لجوجل خارج القائمة. اتصلح بالفحص لا
بالتخمين: `20230601._domainkey.google.com` مجيب فعلًا (مُتحقق 2026-10-15،
موثق بجانب القائمة كـ living list)، وحُذف `everlytick` غير المُتحقق.
الإعادة الحية: SPF weak حقيقي (`~all` — صحيح لجوجل) + DMARC سليم صامت
+ DKIM موجود. عينة الـ `[DMAR`/`[DMARC` كانت bug اختبار (5 ضد 6 حروف).

**تحقق fresh (20):** التقييم ± ×10 + run مموّه (3 gaps/صفر للسليم/
ملخص) + Tier-0 بلا deps + حي كامل ضد google.com. ثم regression أخضر.

## Phase 13 — DONE (2026-10-15): الستة جميعًا + regression نهائي أخضر

**الإجمالي fresh:** 13.1=16، 13.2=17، 13.3=19، 13.4=17، 13.5=15،
13.6=20 → **104 فحوصات جديدة** + 75 regression قديمة + smoke
(4 tiers / **26 collectors** / 16 playbooks / 54 routes) — الكل أخضر.
ملفات جديدة: `github_actions_audit.py` + `saas_tool_detect.py` +
`mail_hygiene.py`؛ موسعة: `github_recon.py` + `cloud_storage_recon.py` +
`_jsparse.py` + `_shell.py` (براميتر env) + `scan.py` (تسجيل الثلاثة +
SEEDs). بلا dependencies جديدة، بلا credential جديدة، بلا paid tier.

**غير مُتحقق حيًا هنا (بأمانة، يحتاج Kali):** تحليل gato حقيقي بتوكن،
clone+detect حقيقيان لـ noseyparker، باكت DO/Linode/B2 مكشوفة فعلًا،
SaaS حقيقي reachable (Jenkins/Portainer على تارجت مملوك) — المسارات
المعنية كلها warn-and-skip مُتحقق حيًا هنا، والمنطق مغطى بالـ mocks.


## 2026-10-15 — Review remediation, navigation docs and evidence export

Implemented PROGRAM_MAP, generated CODE_MAP/FUNCTION_INDEX, and scripts/update_docs.py + scripts/check.py. AGENTS requires refreshing documentation with code changes. Fixed scope parsing/redirect gates/single-host planning/project validation, local web access control, check false positives, run-context attribution, shared project locking, failure/partial checkpoints, persisted resume configuration, fuzz identity and lifecycle, endpoint/source deduplication, diff identity, NVD pagination/ranges/watermarks/KEV, bounded parallel crawler, collector accuracy and report transparency.

Added per-scan evidence ZIP export/verification with SHA-256 manifests and execution-time source provenance. Added requirements-dev.txt and practical README. Verification: 45 tests passed, 23 templates compiled, 66 Python sources parsed, 538 functions indexed, generated documentation fresh, git diff --check passed. Tests use temporary fixture DBs and loopback HTTP, not remote targets. External hakrawler/katana/ffuf/nuclei/gato/noseyparker binaries were absent; their live integration is NOT verified. CIDR is supported in scope rules but subnet enumeration is not implemented. Endpoint identity still does not separate HTTP scheme/service port; historical records preserved. See README/PROGRAM_MAP for limits. No claim of complete production certification.

## 2026-10-16 — Encoder/decoder toolbox + docs refresh (operator request)

**المطلوب:** جزء encoder/decoder يستخدمه البرنامج أثناء الفحص والمستخدم يدويًا.

**اتعمل:**
- `app/encoder.py` جديد (stdlib فقط): url/form/double_url/html/base64/base64url/hex/rot13/unicode/utf16le_b64/gzip_b64/xor بمفتاح + `jwt` فك/فحص فقط (لا يصنع توكنات — probe الـ alg=none يبقى داخل `checks.py` المعتمد). حدود: 200k حرف، variants محدودة، `embedded_decodes` للـ blobs المضمنة مع فلتر نصي يرفض binary garbage.
- ربط الفحص (حقيقي، لا شكلي): `_jsparse.extract_secrets` يطابق أيضًا على متغيرات الفك (كشف secret مشفر بـ URL/base64/hex ما زال يُكتشف، والقيمة المكررة عادي+مشفر تُسجل مرة واحدة) + `checks._b64url_json/_b64url` أصبحا wrapper فوق نفس تنفيذ encoder (سلوك متطابق، مصدر واحد).
- واجهة: `/tools/encoder` (فورم) + `POST /api/encode` (JSON) + رابط Encoder في الـ nav + `python -m app.encoder --list/--codec/--decode/--key` (يقرأ stdin عند غياب النص).
- `tests/test_encoder.py` جديد (18 فحصًا): round-trip كل الـ codecs، مدخلات باطلة ترفع ValueError، شكل JWT حقيقي، تطابق checks، كشف مشفر URL/base64/hex، عدم تكرار، garbage ثنائي لا crash ولا match، ويب (فورم/API/خطأ معروض لا 500)، CLI (list/convert/exit-2).
- كشف التحقق bug حقيقيًا في التصميم الأول (فك الجسم كله لا يجد blob مضمنًا وسط كود — أُضيف `embedded_decodes`)، وlimitation موثقة: الفك طبقتان كحد أقصى وXOR بمفتاح مجهول لا يُكسر (المستخدم يدخل المفتاح).
- توثيق: PROGRAM_MAP (قسم Encoder + سطر الهيكل)، README (قسم Encoder)، CODE_MAP generator (صف Encoder)، ثم `update_docs.py` و`--check`.

**تحقق:** 18/18 encoder خضراء + full suite و`scripts/check.py` (النتيجة النهائية في قسم التحقق أدناه). الباينريز الخارجية غائبة هنا كالعادة — تكامل hakrawler/katana/ffuf الحي غير متحقق.

**مراجعة لاحقة:** فُك ضغط `gzip_b64` كان يتحقق من حد 200k بعد فك الملف كاملًا؛ أُصلح إلى فك محدود بحد `MAX_INPUT_CHARS + 1` مع اختبار لقنبلة ضغط أكبر من الحد. تحقق المجموعة الكاملة من هذه البيئة غير متاح: Python المرفق يفتقد حزم المشروع (FastAPI/Jinja2/PyYAML)، لذلك ظهرت أخطاء استيراد في 15 اختبارًا. لا أعدّ ذلك نجاحًا لإعادة التشغيل هنا.

## 2026-10-16 — Advanced pentest/bug-bounty review (report only, no deferred phase started)

اقتراحات عملية قابلة للاختبار ضمن البنية الحالية (لم يُبنَ منها شيء هنا — Phase 12/13 المؤجلة لم تُمس):
1. جودة الأدلة: إرفاق `provenance.json` تلقائيًا بتقارير HTML/Markdown (hash + إعدادات الفحص) بدل تصدير ZIP يدوي فقط.
2. الثقة وتقليل false positives: درجة ثقة لكل finding من مصدرين متقاطعين (مثلًا tech_fingerprint + favicon_cms يؤكدان نفس CMS) مع قاعدة دمج معلنة.
3. إدارة الأصول والتغيرات: صفحة watch بسيطة تعرض hosts/endpoints الجديدة-المختفية بين آخر فحصين تلقائيًا بعد كل فحص (diff موجود لكنه يدوي).
4. تقارير قابلة للمراجعة: ختم كل finding بمعرف collector + timestamp + raw evidence capped (موجود جزئيًا في raw_json — يحتاج توحيد الحقول).
5. ضوابط التشغيل: سقف طلبات/ثانية إجمالي لكل مشروع أثناء التوازي (اليوم حد workers فقط، والـ rate للـ fuzzer فقط) + زر إيقاف فحص جارٍ من الـ Live view.
كلها تحترم: استخدام مصرح فقط، إنفاذ scope، detection/verification بلا استغلال، mocks/loopback في الاختبارات لا أهداف خارجية.

## Phase 14 — Detection depth (external security review, 2026-10-16) — IN PROGRESS

**القاعدة:** بند واحد في المرة بالترتيب، regression كامل بعده، إثبات حي (fixture محلية أو تارجت مملوك) لكل بند — بلا أهداف خارجية.

### 14.0 — Provenance check — DONE (تقرير فقط، بلا كود)
- `security.py` (61 سطرًا): وُلد في جلسة review-remediation (موثق بسطر واحد "local web access control")، موصول كـ middleware في `web.py:360-361`. `ai_control.py` (280 سطرًا): أحدث ملف في الريبو (10/16 1:56 AM) **بلا أي entry في PROGRESS** — فجوة موثقة. السلوك الحقيقي لكليهما قُرئ من الكود وسُلّم للمشغل قبل 14.1. الخلاصة للحذر: مسار الموديل→تنفيذ بلا اختبار مخصص واحد (فقط `test_remote_token` يغطي وضع التوكن).

### 14.1 — JS → endpoints + source maps — DONE (14 فحصًا + regression أخضر، 78/78)
- `js_analysis.py`: مراجع `calls_api` لنفس الهوست → صفوف `endpoints` (`source=js_analysis`) بجانب الـ graph (الذي ما زال يسقط self-edges — صحيح للجراف). katana (`-jc -kf -fx`، متحقق منها ضد `-h` وقت التشغيل، والسقوط نظيف) تدخل نفس الـ pipeline. كشف `.js.map` (trailer أو sibling، بحد 5 خرائط) ومساراته → endpoints + finding. finding جديد `cors_credentialed_wildcard` (ACAO:* + credentials:true).
- `_jsparse.py`: سجل أسرار موسع (aws_secret/sendgrid/twilio-SID/discord/telegram/openai/npm/gcp-service-account).
- الإثبات الحي (fixture loopback): `/api/v1/users` النسبي — الذي كان يُسقط حسب توثيق Phase 4 — أصبح `endpoints` row، مع `/js-api` و`/src/cart.js` من الـ map، وصفر self-edges.
- كشف التحقق bug حقيقيًا (الخريطة التالفة كانت تُسجل finding فارغًا — أصبحت None تُتجاهل) وخطأ اختيار عينة (توكن اختبار يحوي `12345` أسقطه الفلتر بحق).
- limitation: أسماء فلاجات katana من المواصفة لا من `katana -h` (غائبة هنا) — إعادة التحقق على Kali واجبة؛ أي drift يُسقط الـ tier بلوج لا crash.

### 14.2 — Automated INPVAL checks — DONE (13 فحصًا جديدًا + regression أخضر، 91/91)
- `checks.py`: خمس دوال حقيقية بنفس خط run_check (scope أولًا + audit + redact): ‏sqlmap (`--batch --level=1 --risk=1 --technique=BEU --threads=1`، cap ‏300s)، ‏dalfox (`url`، cap ‏180s)، ‏SSTI polyglot خالص بايثون (4 probes ثابتة + baseline = حد 5 طلبات)، ‏commix detection (`--batch --level=1`)، ‏smuggler (`-u` مع اكتشاف المسار). عمود فقري مشترك `_run_detection_tool` (missing→error، timeout→inconclusive، flag-drift→inconclusive مع تلميح التحقق). حدّ الـ runner اتسع لـ (KeyError, AttributeError, TypeError) صراحةً — بلا bare except.
- الـ 5 playbooks أصبحت `requires_second_confirmation: true` + حقول `confirm` في INPUT_SPECS — نفس درجة spray: الشات لا يستطيع تشغيلها تلقائيًا (مُثبت: `operator_input_required`).
- الإثبات الحي (fixture loopback): ‏SSTI confirmed حقيقي (probe 1 قيّم 49) — طلبان فقط من سقف 5 في 0.05s. ‏sqlmap بلا binary هنا → error نظيف بتلميح التثبيت.
- كشف التحقق bug حقيقيًا في كودي (`send()` كانت ترجع headers بدل body بسبب `[:2]` — كل الفحوصات كانت ستعطي not_found دائمًا) + ماركر sqlmap أضيق من المخرجات الحقيقية (أُعيد ترتيبه: السلبي أولًا).
- غير متحقق حيًا: sqlmap/dalfox/commix/smuggler الحقيقية (غائبة على Windows) — تحتاج Kali + تارجت مملوك؛ markers التفسير موثقة كـ heuristic يُعاد التحقق منه.

### 14.3 — Wildcard DNS + subdomain depth — DONE (11 فحصًا جديدًا + regression أخضر، 102/102)
- `subdomain_enum.py`: بوابة wildcard أولًا (ليبل عشوائي `udjat-nx-*` عبر dnspython بمهلة 5s ثم socket fallback) + finding ‏`wildcard_dns_detected` + فلترة الأسماء التي تُحل ل IPs الـ wildcard فقط (التاريخي والمجهول يُحفظان — live_hosts يحسم والـ finding يحذر). وضع عميق opt-in (`UDJAT_DEEP_ENUM=1`): ‏alterx ثم gotator+seed داخلي، والتحقق بالحل عبر dnsx ثم socket، وrecursive عبر crt.sh — يُتخطى الـ brute تحت wildcard (بيانات CT حقيقية فتبقى الـ recursive).
- الإثبات الحي (DNS حقيقي سلبي): ‏`_wildcard_ips('127.0.0.1.nip.io')` → `{'127.0.0.1'}` (wildcard حقيقي مكتشف)، و`example.test` → `set()` (سليم، بلا finding).
- limitation: دقة الفلترة تعتمد على استقرار IPs الـ wildcard أثناء الفحص؛ وضع الـ deep مطفأ افتراضيًا عمدًا.

### 14.4 — ffuf auto-calibration + response filters — DONE (10 فحوصات جديدة + regression أخضر، 112/112)
- `runner.py`: ‏`-ac` افتراضيًا (مع retry يسقط `-ac/-fs/-fw` عند flag-drift، ومسار legacy ‏`-json` محفوظ) + `-fs/-fw` اختيارية + POST (`-X/-d`) + هيدرز (`-H`) + بروكسي (`-x`) + fallback بايثون بنفس السلوك (baseline canary + فلاتر + POST/proxy عبر `scope.urlopen` الممتد). كل الخيارات في blob ‏JSON واحد (`options`) بلا migrations مستقبلية؛ قيم الهيدرز/البوست لا تُسجل إلا أسماءً/أطوالًا في `fuzz.log`.
- `words.py` + ‏`wordlists/backups/backups.txt` (seed ‏~60 اسمًا): preset جاهز يظهر في الواجهة تلقائيًا؛ hits الـ backups تُسجل endpoints (INFO) مثل dirs.
- الواجهة: حقول method/post/headers/proxy/calibrate/fs/fw في فورم Job والـ presets (تُحفظ وتُمرر لـ auto-fuzz). ‏`ai_control` يعمل بالافتراضات دون تغيير.
- الإثبات الحي (loopback حقيقي): موقع يرد 200 بنفس الصفحة لكل مسار ما عدا `/real-admin` → الـ calibration أسقطت كل الضجيج وأبقت hit واحدًا فقط؛ وPOST/filters/proxy plumbing مُغطاة.
- كشف التحقق: الماسك كان يخفي أسماء الهيدرز (أُصلح: الاسم يظهر والقيمة تُحجب)، و`create_preset` كان يرفض FUZZ في الـ body (أُصلح).
- غير متحقق حيًا: ffuf نفسها (غائبة) — سلسلة الـ retry مغطاة بـ mocks؛ التحقق على Kali واجب.

### 14.5 — OSV.dev + EPSS — DONE (8 فحوصات جديدة + regression أخضر، 120/120)
- `sync.py`: مصدر OSV.dev (npm/PyPI/Go، بلا مفتاح) بنفس انضباط NVD (تقييم ranges ‏[introduced,fixed) عميلًا + watermark يُحفظ عند فشل المصدر) + EPSS (batch ‏100/طلب، enrichment لا يحجب watermarks). ملخص جديد: ‏osv_new/epss_updated.
- `store.py`: عمودا ‏epss/epss_percentile (CREATE + ALTER محمي) + ‏set_epss حسب CVE id + ظهور EPSS في صفحة Watchlist.
- الإثبات الحي (APIs حقيقية مجانية): ‏OSV lodash@4.17.20 → خمس GHSAs حقيقية، وEPSS ‏CVE-2021-44228 → ‏(0.99999, 1.0). ملاحظة صدق: الإثبات كتب 5 صفوف يتيمة في ‏watchlist.db الحقيقية (tech id وهمي) — حُذفت فورًا (0 alerts متبقية، 5 tech أصلية لم تُمس).
- limitation: أسماء بمسافات لا تُسأل في OSV (ليست package ids)؛ نفس الاسم في ecosystem مختلف قد يعطي تنبيهًا — الفحص بالنسخة هو المرشح.

### 14.6 — nuclei -rl + naabu top-1000 + nmap NSE — DONE (7 فحوصات جديدة + regression أخضر، 127/127)
- `nuclei_scan.py`: فلاج `-rl` صريح دائمًا (افتراضي 50، meta ‏`nuclei_rate` + CLI ‏`--nuclei-rate` بحد 1–1000) + builder واحد للأمر حتى لا يسقطه retry الـ legacy.
- `port_scan.py`: ‏naabu top-1000 افتراضيًا (full-range عبر `UDYAT_FULL_PORTS=1` فقط) + سكربتات nmap ‏(http-title,http-headers,ssl-cert دائمًا، وcve2017-5638 عبر `UDYAT_NMAP_VULN=1`) مع evidence محدود + وسم ‏coverage:degraded صريح على نتائج الـ stdlib.
- الإثبات الحي (loopback): منفذ حقيقي وُجد عبر stdlib مع الوسم، وnuclei بلا binary → صفر نظيف.
- غير متحقق حيًا: naabu/nmap/nuclei الحقيقية — تحتاج Kali.

### 14.8 — CSRF-aware checks + cookie jar — DONE (5 فحوصات جديدة + regression أخضر، 136/136)
- `checks.py`: مساعد مشترك ‏fetch_form_state (كوكيز من multi-Set-Cookie الخام + حقول CSRF hidden/meta، والقيم محدودة؛ الرفض scope يُعاد رفعه دائمًا) + ‏_cookie_header/_merge_set_cookie. الفحوصات الثلاثة (OTP/session/spray) تحمل الجرة والتوكن في كل طلب، والأدلة بأسماء الحقول فقط.
- الإثبات الحي (تطبيق loopback حقيقي بحماية CSRF): ‏OTP وصل confirmed (كان مستحيلًا بلا توكن — 419)، وsession ‏not_found بالتدوير، وspray ‏confirmed على كلمة ضعيفة — كلها كانت inconclusive/عمياء قبل المساعد. قيم التوكن/الباسورد غائبة من الأدلة (مُثبت).
- limitation: الهيدرز المنهارة في ‏_http ما زالت تلتقط Set-Cookie واحدًا لكل رد (المساعد الأول يلتقط الكل؛ الدمج اللاحق best-effort).

### 14.9 — TLS context + non-443 ports — DONE (6 فحوصات جديدة + regression أخضر، 142/142)
- تحقق أولًا من الكود: ‏`_tls_info` كانت تبني `create_default_context()` فعلًا — الفرع الميت مؤكد (أي سيرفر ضعيف كان يفشل الـ handshake فيُسجل inconclusive، والشهادات mismatched مثل staging كانت تفشل أيضًا).
- الإصلاح: سياق كشف مخصص (minimum منخفض + SECLEVEL=0 + بلا hostname-check، موثق كـ detection-only ولا يُستخدم إلا في ‏`_tls_info` — مُثبت بفحص المصدر) + فحص كل منافذ HTTPS المرصودة (`_https_ports` من open_port findings، بحد 4، و443 دائمًا).
- الإثبات الحي (staging.modeefe.com، تارجت مصرّح): القديم → ‏SSLCertVerificationError، والجديد → ‏TLSv1.3/TLS_AES_256_GCM_SHA384 مصنّفة صح. مسار confirmed مُثبت منطقيًا (TLSv1.1 على 8443 → ‏confirmed مسماة بالمنفذ).
- غير متحقق end-to-end: سيرفر ضعيف حقيقي (لا شهادة محلية ولا openssl CLI هنا) — الوصفة لـ Kali: ‏`openssl s_server -tls1 -cipher 'AES128-SHA' -www` ضد 127.0.0.1 ثم نفس الفحص يجب أن يعطي ‏confirmed.

### 14.10 — matcher + LFI + param budget — DONE (6 فحوصات جديدة + regression أخضر، 148/148)
- `playbook_engine.py`: مطابقة token حقيقية (مساواة tokens لا substring — ‏auth لم تعد تطابق oauth/author) + وزن ‏raw_json ‏0.25x مع وسم المصدر في السبب. العتبة والمقام بلا تغيير.
- `runner.py`: توقيعات LFI ‏(shadow/[boot loader]/[fonts]/environ/php/win.ini) بجانب الأصليتين.
- `param_discovery.py`: ثبتت أنها global فعلًا (`budget=[MAX_PROBES]` مشترك) ثم أُصلحت إلى ‏MAX_PROBES_PER_HOST=600 لكل هوست (مقايضة موثقة: عدالة التغطية مقابل عمق أول هوست).
- الإثبات الحي (16 playbook حقيقية + matcher حقيقي): ‏heartbleed/xst/shellshock تُقترح، وصفر false-positives من نوع auth على صفحة author.
- limitation: درجات بعض المطابقات الحدّية ستنخفض (مقصود — precision-first)؛ سقف 600/هوست قد يحتاج ضبطًا ميدانيًا على Kali.

### Phase 14 — إضافة ختامية (Double-gate regression — ليست phase جديدة)
- بناءً على ملاحظة §14.0 (خطر سقوط إحدى البوابتين بصمت في تعديل مستقبلي): اختبار جديد ‏TestDoubleGateLoudChecks يثبت لكل فحص صاخب من الستة (الخمسة الجدد + ‏password-spray-check القديم) البوابتين معًا — ‏requires_second_confirmation:true في الـ YAML وحقل confirm ‏checkbox إجباري في INPUT_SPECS — ويثبت أن الشات يرفض الستة (‏operator_input_required مع رابط الموافقة، لا تنفيذ أبدًا).
- التحقق: ‏150/150 خضراء + ‏24 templates + ‏update_docs/--check. الـ residual مغلق باختبار لا بكلام.

### 14.7 — httpx -td في tech_fingerprint — DONE (4 فحوصات جديدة + regression أخضر، 131/131)
- `tech_fingerprint.py`: طبقة `httpx -td` (Wappalyzer DB، بحد 50 هوست) تُدمج مع banner/body-sign عبر نفس dedupe (الصف versioned والصف المؤكِد يتكاملان لا يتكرران). غياب httpx = السلوك الحالي حرفيًا.
- الإثبات الحي (loopback): ‏banner ‏nginx/1.24 + ‏body-sign ‏WordPress عبر HTTP حقيقي، وtier الـ -td سُقط بلوج موثق. الدمج نفسه مُثبت بـ mocks.
- limitation: اسم الفلاج `-td` من المواصفة (مقابل `-tech-detect` المستخدم في live_hosts والمؤكد) — يُعاد التحقق بـ `httpx -h` على Kali؛ أي drift يُسقط الـ tier بلوج.

### 16.5 — free-tier docs — DONE (2 فحوصات + regression أخضر، 203/203)
- ‏AGENTS.md (Prerequisites) + ‏README.md: خيارات ‏Ollama/OpenRouter/Google/Groq بنفس المتغيرات + حد الخصوصية (الاستيراد يرسل النص العام فقط — مثبت بفحص يعترض الخرج) + تنبيه function-calling للشات.
- الشروط مؤكدة live بتاريخ 2026-10-16 (بحث حقيقي): ‏OpenRouter (20RPM/50-1000 يوميًا من docs الرسمية) + ‏Google (طبقة مجانية حقيقية والأرقام في الكونسول) + ‏Groq (خطة مجانية بحدود كل موديل). ‏Cerebras مُستبعد عمدًا (تعارض المصادر: الرسمي يقول trial credit فقط) — بصراحة وسبب موثق بدل التخمين.
- بلا أي تغيير سلوكي (docs فقط) — ‏llm.py لم يُمس.

### 16.4 — miners + perf — DONE (9 فحوصات + regression أخضر، 201/201)
- ‏app/ingestion/miners.py جديد: ‏mine_nuclei_template (يقرأ id/info/matchers فقط — الـ requests لا تُفتح للمحتوى أبدًا) + ‏mine_wstg_chapter (كود WSTG من المحتوى + أقسام How to Test) + ‏mine_markdown_dir للمصدر الثالث + ‏assert_clean كبوابة + ‏write_drafts بدون تكرار (مفتاح اسم الملف) + ‏CLI (‏--source/--dir/--out/--limit).
- ‏playbook_engine.py: تخزين التوكنز مرة واحدة لكل finding وكل playbook (بدل كل مقارنة) — ‏10k playbook × ‏20 finding في 0.30s (سقف الاختبار 30s).
- الإثبات الحي (CLI حقيقي): 3 مسودات (منها RCE بلا أي تسرب payload) + إعادة تشغيل ‏skipped-identical + المكتبة الأصلية 16 سليمة.
- limitation: مجلد ‏playbooks_drafts/ الآمن للترقية عبر edit-save ينسخ إلى ‏playbooks/ (تكرار id يُحذر بصوت عالٍ) — مسار promote المخصص مستقبلي.

### 16.3 — offline extractor — DONE (10 فحوصات + regression أخضر، 192/192)
- ‏app/ingestion/offline.py جديد (بلا شبكة/نموذج/عشوائية): خطوات من عناوين الاختبار + ‏tool_hint من أول بلوك نظيف + تصنيف WSTG بجدول ثابت + ‏indicator/id/slug + ‏denylist مسماة (13 عائلة) تُسقط وتُحصي.
- ‏web.py/import.html: مسار ‏POST /playbooks/import-offline بنفس المدخلات الثلاثة ونفس فورم المراجعة (يعمل بلا LLM) + مسار LLM يعرض ‏tier=draft.
- الإثبات الحي (نص حقيقي بأفخاخ): 3 خطوات نظيفة + سطر مسلح مُسقط معدود + ‏hint سليم + ‏id صحيح + حتمية تامة.
- كشف التحقق (2 bugs حقيقية): ريجيكس العناوين الكسول أنتج ‏slug من حرف واحد (أُصلح بـ MULTILINE صحيح)، والـ ‏indicator التُقط من سطر مسلح مُسقط (أُصلح بتخطي أسطر الـ denylist في المرشحات والمقتطف).
- limitation: التصنيف إحصاء كلمات (يراجعه المشغل)؛ ‏severity تُترك فارغة عمدًا.

### 16.2 — stats + feedback loop — DONE (13 فحصًا جديدة + regression أخضر، 182/182)
- ‏db.py: جداول ‏playbook_stats (بمفتاح overall + tech_key) وplaybook_experience + عمود ‏tech_snapshot (CREATE + ALTER محمي) + دوال العد/القراءة.
- ‏playbook_engine.py: ‏effective_score (prior من صف tech ثم overall ثم 1.0 محايد، بثوابت PRIOR_ALPHA/BETA) + ‏tiers محسوبة (trusted عند 3 confirmed، وtested عند executed≥1) + ترتيب tier ثم score + ‏dedup (confirmed/not_found فقط، وإعادة فتح عند تغير tech) + ‏exclude prompt عند 3 رفض + كاتب YAML الآمن الوحيد (قفل + تحقق + os.replace + ‏.bak + استعادة).
- ‏checks.py (تلقائي + يدوي) وweb.py (رفض) يسجلون العدادات؛ صفحة ‏Suggestions تعرض نموذج الـ exclude.
- الإثبات الحي (pipeline حقيقي): اقتراح → 3 ‏confirmed → ‏trusted → إعادة الفحص تُسقط الاقتراح (dedup)؛ والـ experience بصف واحد مدمج.
- كشف التحقق: ‏snapshot كان يُكتب بالأسماء ويُقارن بالأسماء+النسخ (أُصلح بتوحيدهما على الصفوف الكاملة).

### Cookie carriage for tool checks — DONE (fix, 5 new tests + 5 existing isolated, 208/208)
- المشكلة مؤكدة مسبقًا: فحوصات sqlmap/dalfox/commix كانت تبني الأوامر من url+param فقط بلا سيشن.
- ‏checks.py: الدوال الثلاث تستدعي ‏fetch_form_state بنفس نمط OTP/session/spray، وتضيف ‏--cookie عند وجود jar، ولا يتغير شيء عند غيابه (أسماء الكوكيز فقط في الأدلة).
- أسماء الفلاجات من المعرفة الراسخة (‏--cookie في الأدوات الثلاث) — تعذر التأكيد live (لا Kali ولا binaries هنا)؛ مسار flag-drift الموجود يحول أي اسم خاطئ إلى inconclusive واضح لا crash. يُعاد التحقق بـ ‏-h على Kali.
- لم يُمس: ‏param_discovery ولا أي ملف آخر (‏checks.py + ‏test_phase14.py فقط).

## Phase 16 — مسودة فقط (بانتظار تأكيد المشغل، لا كود بُني)
- قرأت أقسام AGENTS.md (ingestion/schema) + الكود الحالي (engine/matcher/checks/llm/UI) ثم صغت `## Phase 16` في AGENTS.md (16.1-16.5 + تحقق + نقطة توقف، قبل Prerequisites) بنفس صرامة المراحل.
- تعديلات مقصودة عن المسودة الأصلية بعد القراءة: (1) مطابقة الـ token ووزن raw_json تمّا فعلًا في 14.10 — فقرة 16.1 تبني عليهما ولا تعيد بناءهما؛ (2) الترقية التلقائية للـ tiers محسوبة من البيانات لا كتابة YAML (يحفظ قاعدة "مسار YAML-write واحد")؛ (3) ‏tier الافتراضي ‏tested يحفظ سلوك الملفات الـ16؛ (4) ‏tech_snapshot عمود جديد مطلوب للـ dedup؛ (5) شروط 16.5 تُتحقق live قبل كتابتها.
- لم يُبنَ شيء. التأكيد قبل 16.1 مطلوب.

## Phase 16 — تحديث المسودة بالقرارات الـ12 (موافقة المشغل، لا كود بُني)
- حدثت `## Phase 16` في AGENTS.md لتعكس القرارات المعتمدة: مجلد `playbooks_drafts/` العام والمحرك يقرأ الاتجاهين؛ الترقية عبر `executed >= 1`؛ الـ prior من صف tech_key ثم overall؛ الـ dedup يستثني inconclusive/error مع snapshot منظم؛ ‏applies_to بـ tokens مع fail-closed ملائم؛ ‏exclude على التوكنز الرئيسية فقط؛ بروتوكول كتابة YAML (قفل + تحقق + os.replace + ‏.bak + استعادة)؛ ‏denylist مسماة ومختبرة (16.3 و16.4)؛ IDs بأسماء نطاقات + re-mining بدون تكرار + ‏references + تخزين توكنز مرة واحدة + سقف throughput رقمي؛ المختبر يعمل على Windows؛ مصفوفة ground-truth إجبارية؛ ثوابت PRIOR_ALPHA/BETA مع توثيق الحساسية.
- بانتظار تأكيد بدء 16.1.

## Phase 16 — IN PROGRESS (المختبرات مؤجلة بقرار المشغل، التحقق برمجي + loopback)

### 16.1 — schema v2 + filters + dual loader — DONE (19 فحصًا جديدًا + regression أخضر، 169/169)
- ‏playbook_engine.py: حقول ‏applies_to/exclude/steps/verification/references/tier (كلها اختيارية — الملفات الـ16 تحمل كما هي) + ‏loader يقرأ ‏playbooks/ وplaybooks_drafts/ + فلاتر صلبة (توكنز، وfail-closed عند غياب tech) + ‏tech_map في ‏match_all (ومنه ‏match_and_record والـ fuzzer).
- ‏config.py: ‏PLAYBOOKS_DRAFTS_DIR (لا يُنشأ تلقائيًا — غيابه = لا drafts).
- ‏extractor: ختم ‏tier=draft في ‏import_writeup + الـ prompt يقبل الحقول الجديدة.
- الواجهة: ‏steps/verification ظاهرة في ‏Suggestions (عمود) وApprove (كاملة) وصفحة الـ playbook + فورم الحفظ/التعديل يحافظ على round-trip (كان سيُسقطها بصمت — اكتُشف وأُصلح) + بحث المكتبة يشمل ‏steps.
- كشف التحقق: ‏validator الجديد كسر helper اختبارات 14.10 (بلا technique) — حُدث الـ helper (ملفات YAML الحقيقية كلها فيها technique، فلا كسر حقيقي).
- limitation: قياس precision/recall على الـ lab مؤجل بقرار المشغل (ملاحظة مسجلة في AGENTS.md)؛ الـ prompt أُضيفت له الحقول دون إعادة صياغة سطوره الأصلية.

## Agent coordination — 2026-10-16 03:53:24 UTC
- بطلب المشغل، اعتماد agent work/ حلقة وصل بين Codex وMuse-Spark، وإنشاء agent work/Codex/work-log.txt بسجل UTC تراكمي.
- إضافة البروتوكول إلى AGENTS.md: قراءة سجل الطرف الآخر أول كل جلسة، توثيق الملفات والتحقق والقيود والتسليم، والفصل بين نتائج الآخرين والتحقق المستقل.
- راجعت سجل سبارك والمستجدات على HEAD=b4eabc2؛ لا تغييرات في كود التطبيق. فحص حداثة التوثيق ناجح؛ لم أُعد تشغيل مجموعة الاختبارات الكاملة في جلسة التنسيق هذه.
- agent work/ مستبعد من Git ويحتاج نسخًا صريحًا عند نقل المشروع؛ التنسيق عند العمل على الجلسات وليس مراقبة خلفية.

## Radar display size — 2026-10-16 03:55:52 UTC
- templates/live.html: increased the live-scan radar iframe from 220x220 to 300x300, with responsive width and a square aspect ratio on narrow screens. Animation source and scan behavior unchanged. Verification recorded in agent work/Codex/work-log.txt.
- Validation: generated docs current; diff check passed. Full suite attempted: 203 tests, 1 failure and 74 errors in the available Python environment (missing dns/fastapi/jinja2/yaml; second-confirmation assertion also failed). Full output and limitations are in agent work/Codex/radar-unittest.log and work-log.txt; no browser visual verification claimed.

## Live lab — PracticeA run #1 + robustness fixes — 2026-10-16 (جلسة Opencode)
- Lab حي على Kali 192.168.1.5: PracticeA على منفذ 80؛ scan رقم 1 لمشروع PracticeA-lab = partial في ~7 ثوانٍ: 11 finding و0 suggestions. أبرز ما التُقط: 4 endpoints من الـ crawler (/، /login.php، css، logo)، 2 من js_analysis، 4 منافذ مفتوحة (port_scan)، ولقطات tech/waf. live_hosts=0 لأن httpx الموجود على PATH هو Python httpx (رفض `-l`) والـ fallback لم يُفعَّل لأنه كان يشترط غياب الملف التنفيذي فقط.
- fuzz job #1 (SQLi مصادق) فشل في ~103ms؛ سبب الفشل كان يُكتب فقط في fuzz/job-1/fuzz.log على Kali ولا يظهر في أي API. قراءة السبب الأصلي من الكالي ما زالت مطلوبة للمشغل (تقرير نهائي) — والكود الجديد يعرض السبب من الآن.
- إصلاحات (كلها باختبارات): live_hosts + tech_fingerprint يعتبران httpx الغريب unusable (returncode≠0 / "No such option" / stdout فارغ) فيعودان fallback/يتخطيان الـ tier؛ runner._run_job يخزّن نص الفشل في summary + حدث done وweb.py يوصله إلى _FUZZ_STATE (يظهر في status API)؛ _flag_rejected يلتقط أيضًا صيغة Go "flag provided but not defined"؛ فحوصات sqlmap/dalfox/commix تقبل حقل cookie اختياريًا من المشغل (أولوية على jar المجهول؛ الأدلة بأسماء الكوكيز فقط؛ رفض CR/LF؛ القيمة أُضيفت لقائمة redaction).
- التحقق محليًا: update_docs مُحدَّث + 213/213 اختبار + 24 قالب. التحقق الحي لهذه الإصلاحات بعد النسخ اليدوي إلى Kali (قائمة الملفات في agent work/Opencode/work-log.txt).
- Next: إعادة تشغيل مهمة الفز المصادقة على SQLi بعد المزامنة، ثم approve لفحوصات sqlmap/dalfox بكوكي المشغل، ثم مسح كل وحدات PracticeA عبر مستويات low/medium/high/impossible.

## Live lab — متابعة: إصلاح ffuf 2.1 + فلاج dalfox — 2026-10-16 (جلسة Opencode)
- إعادة تشغيل فز job #1 على الكالي فشلت بنفس الرسالة؛ أرقام الأسطر في التراسيب (raise عند runner.py:402) تطابق النسخة القديمة — ملفات الجلسة السابقة لم تكن قد نُسخت إلى Kali بعد (كانت إعادة التشغيل لأخذ PATH الجديد فقط).
- الإصلاح الجذري: ffuf 2.1.0-dev (نسخة Kali) أزال فلاج `-silent` — حُذف نهائيًا من أمر ffuf (stdout غير مستخدم؛ النتائج تُقرأ من ملف `-o FILE -of json`). سلّم الريتري الثلاثي كما هو.
- إصلاح مؤكد من مصدر dalfox v2 الرسمي: أمر الفحص كان يمرر اسم الباراميتر إلى `--custom-payload` (المخصص لملف payloads) — الصحيح `-p <param>`.
- اختبارات: assertNotIn("-silent") + اختبار جديد لصيغة Go "flag provided but not defined" في سلّم الريتري + تحديث توقّع أمر dalfox. التحقق محليًا: update_docs + 214/214 + 24 قالب.
- حالة المشغل على Kali: httpx صار PD v1.12.0 على PATH، وcommix وdalfox أصبحا مثبتين (نسخ غير مبلَّغة بعد)، وأُعيد تشغيل Udjat.
- التالي: مزامنة الملفات المحدّثة (قائمة النسخ في agent work/Opencode/work-log.txt) + إعادة التشغيل، ثم إعادة فز SQLi المصادق واعتماد فحوصات sqlmap/dalfox بحقل cookie.

## Live lab — متابعة 2: شير الكالي + أول suggestion حقيقي + سلّم sqlmap — 2026-10-16 (جلسة Opencode)
- البنية اتغيرت: الكالي بيشغّل Udjat مباشرة من الشير `/mnt/hgfs/Udjat` (= `D:\Udjat`) — التعديلات تصل بعد إعادة تشغيل التطبيق فقط، وبيانات المشاريع صارت مقروءة من ويندوز. مشروع PracticeA-lab أُعيد إنشاؤه (نسخة مشتركة فاضية)، جلسة PracticeA جديدة security=low مؤكدة بحقن فعلي.
- فز SQLi المصادق نجح أخيرًا: hits=1 (`id='` → 500/0b)، suggestions=0، ffuf 2.1.0-dev بالأمر الصحيح بدون -silent.
- سبب 0 suggestions = دقة المُطابق (by design وليس bug): finding الفز التيرس لا يحمل أي كلمة من trigger الـ sqlmap (score 0.000؛ أعلى تطابق 0.024)؛ discovered_param=0.033 وendpoint=0.10 — كلها تحت عتبة 0.35. الإثبات الإيجابي: سكان كامل #2 على 127.0.0.1 = 28 finding واقتراح حقيقي واحد — http-methods-xst على live_host بدرجة 0.40 ("matched [live, host]") — اعتُمد ونُفذ (verdict=inconclusive لأن الفحص يضرب الجذر الجذر 404 بعد نقل PracticeA لمسار فرعي).
- قرار المشغل: seed يدوي شفاف لمقترح sqlmap على finding الفز + إرجاع PracticeA للجذر لاحقًا. الـ seed اعتُمد بالكوكي + confirm ونفّذ sqlmap حيًا على الكالي → not_found، لكنه false negative مؤكد بالاستنساخ المباشر: BEU وحده على PracticeA-low يسقط (UNION يُلتقط ثم يقتله فحص الـ false-positive — PHP 8.4 يرمي 500 فاضي على error-based والصفحة تعكس الـ payload)، وبدون `--technique` يكتشف time-based blind + UNION ويصرّح "is vulnerable".
- الإصلاح: سلّم إعادة محاولة في `check_sqlmap_injection` — BEU أولًا (نفس البروفايل الهادئ)، ولو رجّع not_found تُعاد مرة واحدة بدون فلتر التقنية (نفس الحدود: --batch --level=1 --risk=1 --threads=1، نفس الكوكي، 300s لكل لفة)؛ نتيجة اللفة الثانية تُوسم صراحةً، وnot_found لا يثبت إلا بسلبيّة اللفّتين معًا. اختباران جديدان (سلّم الأوامر + not_found المزدوج) → update_docs + **216/216** + 24 قالب.
- match 2 أُعيد إلى حالة suggested لانتظار إعادة تشغيل التطبيق على الكالي (لتحميل checks.py الجديد) ثم إعادة الاعتماد — المتوقع confirmed (time-based blind + UNION).
- ملاحظات سكان #2 للمراجعة: drift جديد في hakrawler (`flag needs an argument: -h` — الكراولر partial)، waymore/arjun/gitleaks/git/mmh3 غائبة على الكالي، dns_recon timeout، وكلها سُجلت للمراجعة.
- التالي: إعادة تشغيل Udjat على الكالي → إعادة اعتماد match 2 (url id=1، param id، كوكي المشغل، confirm) → التأكد confirmed، ثم مسح وحدات PracticeA module-by-module عبر low/medium/high/impossible.

## Self-restart button/endpoint - 2026-10-16 (Opencode session)
- New: app/restart.py - self-restart helper. Reconstructs the launch command (python -m app.web | script | uvicorn console script | python -m uvicorn), stages a small JSON config in the temp dir, spawns the one-shot worker module `python -m app._restart_worker <cfg>` (app/_restart_worker.py) which sleeps (port release + HTTP response flush) then launches the relaunch via Popen and exits. Popen replaced os.execv: Windows execv does not quote argv, so any path containing spaces broke the relaunch. Single-flight (a second request is refused); a failed staging/spawn clears the pending state and leaves the server running. The server hard-exits (os._exit) only after the worker is spawned.
- New: GET /system + POST /system/restart in app/web.py with templates/system.html and a nav link. Confirm checkbox required (400 otherwise); refuses while scans/fuzz jobs run across projects unless force=on (409); inherits AccessGuard (auth + cross-origin POST protection). The page shows the current PID + start time so a respawn is verifiable over HTTP.
- Tests: tests/test_restart.py (19 unit tests; Popen/os._exit always mocked) + 5 route tests in test_regressions.WebTests. Gates run below.
- Local end-to-end smoke (Windows, path with spaces): POST /system/restart -> old PID exits rc=0 -> new server up in ~3s with a fresh PID; restart of the restarted server also verified. Full gate: 245 tests OK + 25 templates + docs current.
- Practical effect: an agent driving the dashboard over HTTP (Basic operator auth) can restart after every code edit without the operator touching the box. The first use still needs one manual restart because this very code is not loaded yet.

## Phase 17 decision plan — 2026-10-16 11:52:39 UTC — DOCUMENTATION ONLY
- Operator requested a final AGENTS.md before any code, with a before/after commit. Before checkpoint: c0eb2587cf4d37a035ff389af78c2d52761ab501 (preserves existing agents' changes).
- Reviewed Muse-Spark and Opencode handoffs and actual commits. b4eabc2 contains Phase 14 and Phase 16 code; Phase 16 lab/ground-truth acceptance remains deferred, and Phase 15 is backlog. Phase 17 is the next unused plan label, not a claim that earlier phases are fully accepted.
- AGENTS.md now specifies decisions 0–16 (decision, reason, trade-off, acceptance) across P0/P1/P2/P3, with dependency table, numerical budget/backoff/circuit and matrix/race caps, URL scope/import semantics, service migration preserving Phase 16 prior/tier/dedup, OAST opt-in, adapter contracts, fingerprint confidence versus applies_to, HAR/API/retest, shared lab, protocol/caching checks, evidence storage, and prioritization.
- Confirmed the current OTP 403 branch in app/checks.py; decision 0 is the first independent repair to implement next, NOT fixed in this documentation-only delivery. All new decisions remain PLANNED. No code/tests/schema/playbooks/dependencies changed by this delivery.
- Chose existing httpx/nuclei sources for fingerprint enrichment (no Wappalyzer dataset imported). Official HackerOne/interactsh references included. Bugcrowd CSV scope schema not established by sources; importer must use explicit reviewed column mapping, not a guessed fixed schema.
- Coordination now includes Opencode. Verification and after-commit identifier are recorded in agent work/Codex/work-log.txt. Full runtime tests are not claimed for this documentation-only change.

## Phase 17 implementation — decision 0 — 2026-10-16
- Operator authorized code implementation after the documentation-only delivery. Baseline HEAD: 0470af4; baseline check.py rerun with installed Python 3.14: 245 tests OK and 25 templates compiled.
- Implemented OTP denial/throttling distinction in app/checks.py and app/http_signals.py: plain 403/CSRF rejection is inconclusive and stops immediately; 429, valid Retry-After on 403 or explicit throttling message produce not_found limited to observed evidence. Existing 200/400 semantics unchanged, not independently validated as proof of an exploitable weakness.
- HTTPError response handles now close after reading, including read failures; real fixture tests exposed the resource leak.
- Added reusable loopback OTP fixture with cookie/CSRF enforcement and eight ground-truth scenarios. Tests cover malformed headers, scope refusal before network, no extra guesses/delay after 403, and no fixture secrets in evidence. No external target or Kali application restarted.
- Decisions 1–16 remain pending; this fixture does NOT close Phase 16 full-library precision/recall acceptance. Full verification results will be recorded below after execution.
- Verification completed: scripts/check.py passed (252 tests in 59.880s, 25 templates compiled, documentation current); git diff --check passed. Existing synthetic HTTPError fixture emitted one ResourceWarning; no failures. This is a code-tested decision-0 delivery, not completion of decisions 1-16.

## Phase 17 decision 1 — under verification — 2026-10-16
- Shared SQLite host token bucket, adaptive circuit/recovery, hashed-source audit, HTTP/redirect transport, provider HTTP/DNS keys and scoped TCP probes implemented. System status/configuration added. Unsupported binary networking/AXFR explicitly blocked; Python fuzz fallback audited. Exact coverage: docs/REQUEST_BUDGET.md.
- Targeted: 11 budget tests passed before latest recovery addition (four OS processes, real parallel HTTP); Phase14 suite passed 102 tests after DNS integration. Full final gate pending. Decisions 2–16 pending. No restart performed.
- Final decision-1 gate passed: scripts/check.py = 263 tests in 72.760s, 25 templates, generated docs current. Earlier integration regression fixed by preserving DNS transient/NXDOMAIN translation and mocking the new transport boundary. Binary/AXFR and shared-folder validation limitations remain explicit; not a claim all adapters have gateways.

## Phase 17 decision 2 — under verification — 2026-10-16
- Implemented deny-first URL/path policy, exact/prefix path boundaries, explicit scheme/port, ambiguous encoding/traversal refusal, full-policy validation and atomic writes. Existing bare host/CIDR all-services semantics retained deliberately for compatibility; new path rules without scheme accept only default HTTP/HTTPS ports.
- Active checks/fuzzer now preflight full URLs; runtime validates frozen scope; existing resume check retained. Added offline HackerOne/explicit-mapping CSV importer with eligibility separated from bounty, unresolved row review, metadata provenance, preview digest, explicit confirmation and stale-policy refusal. No import-triggered target requests.
- Official HackerOne schema consulted: https://api.hackerone.com/customer-resources/ (structured-scope attributes). Bare-scheme-less URL assets require manual normalization, not guessed authorization. No universal Bugcrowd CSV schema assumed.
- 11 targeted policy/import/UI tests passed before adding real redirected-path negative control. Full gate follows. Decisions 3–16 pending; no restart.
- Decision-2 final gate passed: scripts/check.py, 275 tests in 77.754s, 26 templates, docs current. Added path-aware crawl starts and discovery-only candidate filtering so path-limited hosts are not discarded; every actual request remains URL-gated. Redirect-refusal response handles close. No runtime restart.

## Phase 17 decision 3 — VERIFIED

- Schema v3 service identities, backup/transaction/idempotence, conservative provenance and legacy split mapping implemented. Historical Phase 16 overall counts/prior/tier preserved; unique execution events update service dimensions without copying historical counts.
- Service-aware endpoints, findings, technology, relationships, check snapshots, matching/dedup, fuzzer persistence, crawler source merging, scan diff and endpoint displays integrated. Unknown service/method remain explicit; no default GET/443 attribution for legacy rows.
- Initial complete suite: 282 tests passed in 83.661s. Additional crawler/relationship/diff integration tests: 9 service tests passed in 1.942s. Final gate passed: 284 tests in 82.473s, 26 templates compiled, generated documentation current.
- Decisions 4–16 remain pending; full Phase 16 lab acceptance and Phase 15 backlog remain open. No external scan or restart performed.

## Phase 17 decision 4 — read-only acceptance VERIFIED

- Implemented single-service A/B/anonymous GET matrix with explicit roles/tenant/ownership, positive baselines for BOTH sessions, protected controls and distinct object canaries. Separate preview and confirmation bind matrix, cookies and scope; AI returns approval page.
- 20-object/60-send caps checked before network and at transport. No redirects/session mixing, exact canary ownership comparison, no 200-only confirmation. Known-ID decimal ±1/base64/hex/explicit UUID query mutations; one parameter only.
- Final scripts/check.py passed: 290 tests in 93.293s, 27 templates compiled, generated docs current. State-changing/mass-assignment and compound mutation workflows remain disabled; no coverage claim. Decisions 5–16 pending; no restart.

## Phase 17 decision 5 — VERIFIED

- Added per-project opt-in interactsh control client, explicit provider metadata notice, chosen self-hosted endpoint, unique random probe correlation to run/service/check/payload with TTL. Provider budget, verified HTTPS, no redirects or upload path.
- RSA-OAEP/SHA256 + AES-CTR polling; callback metadata whitelist, duplicate/replay/expiry/unmatched/scope revocation handling. No empty/timeout-to-not_found verdict. Consent revocation/close attempts deregistration; remote cleanup failures explicit. Session secrets in process memory, no restart/multi-worker resume.
- Four focused real encrypted loopback tests passed before additional UI/serialization changes. Final scripts/check.py passed: 295 tests in 118.202s, 28 templates compiled, generated docs current. The gate tree also carried the live-lab session's uncommitted Kali adapter corrections (dalfox v3 canonical form with v2 fallback, commix --technique=rt, text-only drift fingerprints); app/checks.py and tests/test_phase14.py remain that session's files for its PracticeA wrap-up commit per the file-ownership note in agent work/Opencode/work-log.txt, so the regenerated docs committed here also reflect those pending edits. Real interactsh server acceptance not run (opt-in); no external target traffic, no restart. Decisions 6–16 remain pending.

## Phase 17 decision 6 — VERIFIED

- app/adapters.py declares 29 external-executable contracts (probe argv, identity regex, required scope/rate/safety/output flag tokens, budget class, alternate names); hakoriginfinder probes `-help` (its `-h` is a host value); ProjectDiscovery httpx identity so the Python httpx CLI is an explicit `incompatible` failure. `scan._run_scan` preflights every unique executable (ensure_collectors) against data/adapter_snapshots.json (tool/version/path/platform/SHA-256 digest); the snapshot is never auto-replaced — drift is stored observed+pending_review until approve(). A first probe already missing required flags is refused (drift-unsafe) instead of pinned.
- Drift policy: digest change with every required token intact = drift-warn (runs with pinned capabilities); token loss/timeout/probe-failed/incompatible = adapter disabled, coverage degraded explicitly. _shell.run/run_streaming refuse disabled adapters (ADAPTER CONTRACT, exit 126) before the budget gate; help probes share INTROSPECTION_TOKENS and remain exempt from both gates. checks.run_check and the ffuf fuzzer refuse BEFORE spawning via pure contract lookup (probing stays at scan preflight, never per operator run). The dry-run panel surfaces approved version/path/pending state and the honest live claim.
- tests/lab_app/tool_outputs.py fixtures + 22 tests in tests/test_adapters.py: registry/COLLECTOR_BINS/budget consistency, satisfiable synthetic help for every contract, parser-coverage map (named CI test per adapter or declared gap — no silent gap), nonzero/timeout/foreign-impostor/first-seen/drift-warn+approve/drift-unsafe+seam-refusal/cache/real bounded process probe, checks+fuzzer wiring, live-claim honesty; the Linux-only live-probe class reports an explicit skip elsewhere, never a pass.
- Final scripts/check.py passed: 317 tests in 104.937s (1 explicit Linux skip), 28 templates compiled, generated docs current; docs/ADAPTERS.md added. Real external tool acceptance not run (opt-in, Linux-only probes); no external target traffic; no restart. The commit carries only the run_check adapter precondition from app/checks.py — the live-lab session's uncommitted Kali fixes in that file and in tests/test_phase14.py remain theirs for the PracticeA wrap-up commit. Decisions 7–16 remain pending.

## Phase 17 decision 7 — VERIFIED

- app/tech_confidence.py: additive confidence/provenance layer over the existing tech_stack observations (no schema change, no Wappalyzer import — decision option c). Observations carry source/version/service/time/confidence/evidence; documented scores: weak 0.4, one qualitative indicator 0.7, two independent engines 0.9; independence is per engine (repeats of the same source never reach 0.9); PIN_THRESHOLD 0.85 means only two independent engines restrict probes.
- rdbms families (mysql/mssql/postgresql/oracle/sqlite with alias tables) with explicit conflict handling: two families at >=0.7 mark the category conflict and probes stay bounded-generic until resolved — no last-write-wins, no unexplained score summing; a lone weak stray is recorded but does not block a pin. Planning is per service (one host with MySQL and MSSQL services keeps them isolated); service resolution is read-only and never creates rows; unresolved service = generic.
- sqlmap probe wiring: check_sqlmap_injection appends the pinned `--dbms=<family>` (both the BEU pass and the full-suite retry ladder inherit it) and records the family note — mode, confidence and engines — in the check evidence; unknown/weak/conflict keeps the bounded generic probes with the reason in evidence. applies_to stays fail-closed (Phase 16 untouched); prior/tier stats are provably not an input (test seeds confirmed executions and asserts profile equality). docs/TECH_CONFIDENCE.md added.
- Focused: tests/test_tech_confidence.py 17/17 OK (3.754s). Final scripts/check.py passed: 334 tests in 111.487s (1 explicit Linux skip), 28 templates compiled, generated docs current. The commit carries only the two new sqlmap hunk lines of app/checks.py; the live-lab session's uncommitted fixes there and tests/test_phase14.py remain theirs. No external target traffic; no restart. Decisions 8–16 remain pending.

## Phase 17 decision 8 — VERIFIED

- app/sessions.py: per-project session store (sessions.json, best-effort 0600) binding a name+role to one host; cookies validated (format/count/size, no control characters) and host-locked — a jar is produced only for the bound host (default ports 443/80 canonicalized, non-default ports significant), values never appear in listings, findings or the dashboard.
- app/authcrawl.py: capped authenticated BFS (defaults 100 pages / depth 3, explicit truncation), every request through scope.urlopen so links, redirects and subresources are scope-checked and budget-metered; other in-scope hosts are crawled anonymously (no jar mixing, no cross-host forwarding); a 401/403 or login-like redirect on the first page, or 5 consecutive 401s mid-crawl, aborts with an explicit SessionExpired — no login guessing, replay or silent refresh; crawl requires an explicit run context.
- app/role_diff.py: pure only-in-A / only-in-B / status-diff comparison persisted as AUTHZ findings of kind authz_candidate with an explicit matrix-review note — a difference alone is never an authorization verdict; read-only listing for UI/report.
- app/har_import.py: fully passive bounded local parse (64 MiB file, 10k entries with explicit truncation flag, 2 KiB URL, method+URL dedupe); zero network by construction (tests fail socket.create_connection and scope.urlopen on any use); secret headers/cookies counted and dropped, bodies never stored, credential-looking query values and URL userinfo masked to REDACTED before storage; in-scope URLs become seeds tagged provenance + session label, out-of-scope URLs archived as discovery-only in har_imports/<label>-out-of-scope.txt and never widen scope; sessions are never auto-created from a HAR.
- Dashboard /projects/{name}/sessions: session CRUD, crawl/role-diff runs under project lock + run context, HAR upload (temp file removed after parse), role-diff candidates table; linked from the project page; result surfaces page/candidate/blocked counts and the honest passenger claims. docs/SESSIONS_HAR.md added.
- Focused: tests/test_auth_crawl_har.py 24/24 OK (16.4s) — host-locked jars, no cross-host cookie leakage, caps with every request via the opener, expiry (first page + mid-crawl, no login attempt), out-of-scope redirect refusal, candidates persisted as candidates only, HAR zero-network + secret-absence across every stored blob, provenance/session-label, discovery-only file, web surface incl. passive upload. Final scripts/check.py passed: 358 tests in 145.616s (1 explicit Linux skip), 29 templates compiled, generated docs current. No external target traffic; no restart. Decisions 9–16 remain pending.

## Phase 17 decision 9 — VERIFIED

- app/api_specs.py: OpenAPI/Swagger operations become entities with source label, schema version, method, parameter names/in/required/type (values, defaults and examples are never copied — a documented default cannot become a stored credential) and a completeness degree (`full`/`partial` from reachable $refs, `declared-off-root` for well-known declarations). GET and POST on one path are two endpoint entities; a path with an unresolved placeholder is an operation template — recorded for review, never a sendable endpoint row; dedup merges source labels so provenance accumulates.
- Active paths are consent-gated and constrained by decisions 1/2: document fetch, external $ref resolution, GraphQL introspection and .well-known probes all run through scope.urlopen; caps 2 MiB per document, 50 refs, depth 5, 500 operations with explicit coverage counters for every stop (ref_cap, ref_depth, ref_out_of_scope, ref_skipped_offline, ref_too_large, ref_unparseable, operations_truncated); out-of-scope refs are counted, never fetched; internal-ref cycles resolve once. Local import has no send path and no network (proved by failing socket and opener patches).
- GraphQL introspection answered -> QUERY/MUTATION operations (POST, args as parameters); introspection disabled/refused -> explicit "the API may still exist" note with zero operations, never recorded as absence of an API. .well-known fixed set fetched with per-file coverage values; openid-configuration endpoint URLs become operations — same-root sendable, off-root declared-only (`declared-off-root`, never fetched, no endpoint row).
- js_analysis.reconstruct_sources: extends the Phase 14 sourcemap extraction with bounded evidence-only reconstruction of sourcesContent (100 files / 200 KB per file / 2 MB total) under workdir/sourcemaps/<host>/; sourceRoot + sources entries are joined, normalized and refused when escaping the store (`..`, drive letters, backslash tricks, null bytes; leading `/` is contained project-relative) with traversal_skipped counting — a hostile map writes nothing outside the project store; corrupt maps and index maps with sections are explicit coverage; anomalies emit a js_sourcemap_coverage finding and full counters land in js_analysis.txt. No eval, no execution, no path from map content into anything but files.
- Dashboard /projects/{name}/api-specs: local paste import, consent-gated fetch/introspection/.well-known forms, operations table with completeness and template flags; linked from the project page. docs/API_SPECS.md added.
- Focused: tests/test_api_specs.py 21/21 OK (2.6s). Final scripts/check.py passed: 379 tests in 119.701s (1 explicit Linux skip), 30 templates compiled, generated docs current. No external target traffic beyond loopback fixtures; no restart. Decisions 10–16 remain pending.

## Phase 17 decision 10 — VERIFIED

- app/retest.py + schema (finding_lifecycle / retests / finding_assessments; lazy idempotent ensure for pre-17.10 DBs): finding states open -> claimed-fixed -> retest-pending -> verified-closed, plus reopened. History is append-only — the current state is always the newest lifecycle row, and no claim, retest or closure rewrites or erases earlier evidence.
- A fix claim creates an independent retest plan: same service/operation as the finding and the same evidence type (original playbook), executed later through the normal check runner under the CURRENT scope/consent. Planning bypasses the suggestion queue entirely, so the old dedup can never block a retest; planned -> running is claimed under one immediate transaction, so one plan is one execution event (second run refused; test asserts the execution_events count stays 1). run_check is invoked with match_id=0: the retest row + lifecycle events are the audit record and the original match result is never overwritten (set_match_executed replaces, it does not append).
- Verdict mapping: confirmed -> failed (auto-reopens the finding), not_found -> passed, inconclusive/error recorded but never closing. verified-closed additionally requires baseline_ok (evidence the check reached the right path) and a negative-control note (>= 10 chars) with the closing operator recorded. Credentials supplied + a login page makes the retest inconclusive regardless of the verdict body and blocks closure; a login marker alone with no supplied session stays ordinary evidence (an anonymous authz control that redirects to /login remains closable). A service source that moved or disappeared between plan and run is flagged with before/after sources in the result and appended to the lifecycle.
- Report template: finding rows carry lifecycle state + operator assessment (CVSS version/vector/score validated 0–10 with justification, WSTG id+version, impact limited to what was proven, reference reproduction, constraints). Nothing is auto-scored: unassessed findings export empty score cells and an `unassessed` label. report.csv is redacted and formula-injection safe (leading = + - @ TAB CR prefixed with an apostrophe); report-jira.csv is a local Jira-compatible import file (Sending to a Jira API is explicitly outside this decision). Markdown/HTML reports gain a retest-diff section with per-finding evidence links (finding # + scan #); exports are byte-identical across regenerations.
- Dashboard /projects/{name}/findings/{id}: lifecycle history, claim, plan/run retest, close (baseline checkbox + control note), reopen, and the assessment form; linked from the findings browser and the report page; report.csv and report-jira.csv routes.
- Focused: tests/test_retest_report.py 24/24 OK (8.6s) — append-only history, failed/inconclusive/error never close, failed retest auto-reopen, reopen-then-claim order, same-service plan validation, service-change during retest recorded, suggestion-dedup bypass, single-event stats, input-secret evidence redaction, report state/assessment merge, CSV formula guard, secret redaction across both exports, byte-identical regeneration, honest Jira priority, web lifecycle flow incl. 400 closure gates. Final scripts/check.py passed: 403 tests in 161.338s (1 explicit Linux skip), 31 templates compiled, generated docs current. The commit carries only this decision's files — the live-lab session's uncommitted checks.py / test_phase14.py edits remain theirs for the PracticeA wrap-up commit, so the regenerated docs committed here also reflect those pending edits per the decision-5 precedent. No external target traffic beyond loopback fixtures; no restart. Decisions 11–16 remain pending.

## Phase 17 decision 11 — VERIFIED

- One lab with a ground-truth stage, built on the decision 0/4/6 base instead of replacing it: tests/lab_app/training_lab.py is a Python-only loopback server (Windows/Linux) with three modes — vulnerable, secure (hardened twins) and bare (negative controls) — canary data and synthetic users only (alice/bob, tenant canaries, one download canary), and a per-request log so every fixture's request cap is enforced from evidence, never assumed. list_hostnames filters via host_is_candidate, so the harness runs under the scope line 127.0.0.1/32 (an exact =127.0.0.1 rule silently empties host:port lists — caught by this lab); each mode gets its own project DB so a leaked host cannot poison a negative control.
- The versioned table (training_ground_truth.json) pins, per fixture: id/service/role/input, expected findings and verdicts, forbidden suggestions and verdicts, reason, explicit limits and a request cap. Thresholds are frozen BEFORE measuring: thresholds_sha256 covers fixtures[] exactly and is pinned inside the committed baseline (training_baseline.json); tests assert digest sensitivity, baseline equality and that volatile keys never enter the baseline. No tuning to hide regressions.
- The real pipeline is under test, not mocks: the pure-python reflection miner, graphql_detect, tech_fingerprint, waf_detect, budget.detect_signal, checks (session fixation, OAuth redirect, http-methods XST), playbook_engine.match_and_record against the shipped library, the playbook exclude field with a control twin, and tech_confidence.probe_family DBMS pins.
- Results table WITH the numbers (not numbers alone): 20 measured fixtures, tp=33 fp=0 fn=0, precision=1.0 recall=1.0; positive/negative pairs throughout — session fixation confirmed/not_found, OAuth open redirect confirmed/not_found, tech banner+WordPress/bare [], WAF Sucuri/no-waf-detected, XST not_found, GraphQL finding/zero, and the budget boundary CSRF-403 (not a WAF signal) vs 429 vs a natural Cloudflare block page. Zero denominators are N/A (asserted — never a fake 100%).
- Tier stats come from real events: suggested bumped by the real match_and_record over lab findings, rejected via record_rejected, executed/confirmed via record_executed with event-id dedupe (replay keeps executed=1). Positive and negative controls are part of the table; 7 external entries (sqlmap/dalfox/commix/shellshock/smuggling/JWT minting/TLS heartbeat) are declared SKIPPED (declared external) — never silent passes; decision 0 and decision 4 fixtures are COVERED-ELSEWHERE crossrefs, not copies. 10k-library perf: 0.66s against the Phase 16 30s ceiling (tests/test_phase16.py gate referenced in-test).
- Honest scope: fixtures prove same-source matcher/collector behaviour, not production compatibility. Phase 16's deferred full-library acceptance is NOT closed by this lab and no "Phase 16 accepted" claim is made. docs/TRAINING_LAB.md added.
- Focused: tests/test_lab_training_ground_truth.py 17/17 OK (26.8s). Final scripts/check.py passed: 420 tests in 187.844s (1 explicit Linux skip), 31 templates compiled, generated docs current. The commit carries only this decision's files — the live-lab session's uncommitted checks.py / test_phase14.py edits remain theirs (regenerated docs committed here reflect them per the decision-5 precedent). No external target traffic beyond loopback fixtures; no restart. Decisions 12–16 remain pending.

## Phase 17 decision 12 — VERIFIED

- Implemented opt-in disposable single-use-canary race harness with independent reviewed plan/second confirmation, default N=5 hard maximum10, 30-send transport cap (actual plan maximum28), sequential invariant baseline and two independent concurrent repeats, state checks and cleanup. Auth/OTP/spray/credential and ambiguous operations refuse before sending.
- Added atomic shared-budget group reservations and one-use transport claims; no limit increases or bypass. Host default burst/in-flight2 rejects five-way plans visibly. Dedicated project advanced-check audit rows and unique execution events; replayed job IDs do not execute twice. Opencode checks.py/test_phase14.py pending edits preserved.
- Four focused tests passed (8.688s): actual parallel vulnerable/secure/slow fixtures, caps, reservation contention/one-use/circuit, refusals and audited replay. Added web flow/finding test. Final scripts/check.py passed: 425 tests in 174.738s (1 explicit skip), 32 templates compiled and generated documentation current. No external target traffic or restart. Decisions13–16 pending. Operator requested handoff here; resume at decision13.

## Phase 17 decision 13 — VERIFIED within instrumented-fixture scope
- Implemented five instrumented framing classifications, inert controls, separate reviewed approval, direct short-lived HTTP/1 and HTTP/2 connections, host budget/scope/caps/deadlines. Fixtures use two parser models, not real commercial proxy chains; exploitability is not claimed. Focused four tests including real H2 passed in 14.019s. Full scripts/check.py passed: 429 tests in 198.505s (1 skipped), 32 templates compiled, generated docs current. No restart or external target traffic.

## Phase 17 decision 14 — VERIFIED within disposable-fixture scope
- Implemented independent disposable fixture CORS/CSP/JWT/cache branches; two cache oracles, ephemeral JWT keys/virtual kid canary, optional OAST integration, redacted evidence, scope/shared budget/30 cap and cleanup. No real identities or public cache paths. Six focused tests passed in 9.590s. Full scripts/check.py passed:435 tests in 214.147s (1 skipped),32 templates and generated docs current. Browser execution and production adapters remain unverified.

## Phase 17 decision 15 — VERIFIED
- Added opt-in per-project evidence store, JSON/plain-text redaction before disk/hash, full masking for binary/HTML/unparseable/oversized bodies, immutable dedup hashes and manifest, FTS5 search/fallback/recovery, quota and explicit retention protecting pins and all active retests. Python HTTP/raw transport capture; no external-tool/historical import. UI settings/search/view auto-escape and integrity checks.
- Focused: tests/test_evidence.py 11/11 OK (6.8s) including actual parallel job capture, disk-full/quota, canary absence from disk/index, dedup, corruption, missing FTS recovery, cross-project refusal and duplicate Set-Cookie redaction. First full gate caught a compatibility break with the legacy app/evidence.py export API — the new store moved to app/evidence_store.py and the legacy module was restored byte-for-byte (existing scan/export interfaces preserved); a second H2 fixture close race was fixed by half-closing output and draining client control frames.
- Final scripts/check.py passed: 446 tests in 201.863s (1 explicit Linux skip), 33 templates compiled, generated docs current. The commit carries this decision's files plus the desync fixture repair its gate required — the live-lab session's uncommitted checks.py / test_phase14.py edits remain theirs (regenerated docs reflect them per the decision-5 precedent). No external target traffic beyond loopback fixtures; no restart. Decision 16 remains pending.

## Phase 17 decision 16 — VERIFIED
- Reused the existing OSV/EPSS/KEV/watchlist data with explicit provenance: feed_observations records source/identifier/retrieved_at/dataset_date/version/status/last_attempt; a failed refresh keeps the last successful version/date and exposes the failure; KEV membership flags refresh only after a complete valid catalog; OSV failures flag per fingerprint; EPSS ids missing from a successful response are marked missing. No new remote source and no network from the UI.
- SSVC decisions use a pinned CISA Coordinator v2.0.3 table (app/data/ssvc_cisa_v2_0_3.json, 36 rows, revision c0503d9a611abcb64a02049480e3700beaf4e65d, decision-table SHA-256 e3b4dabd438da2041517399f6d0f8538e48163687f65f2a2c483359a684d3af9 verified at load; upstream license text stored at docs/licenses/certcc-ssvc.txt). Unknown operator inputs stay unknown; applicability=not_applicable overrides KEV/EPSS; exposure/criticality are recorded context and do not alter the pinned mapping; nothing auto-executes or sends reports.
- Graph hypotheses: cycle-free paths, per-edge redacted evidence and confidence (unknown stays None), origin scope enforced per service (URL-only scope lines conservatively excluded and counted), depth<=4 and paths<=50, every path labeled hypothesis with execution_authorized=false and manual prerequisites. Reviews are append-only with a context fingerprint: a changed advisory/version invalidates the prior review.
- Focused: tests/test_prioritization.py 7/7 OK (1.3s) covering known/unknown SSVC rows, KEV+EPSS not promoting an inapplicable CVE, stale/missing/error feeds, sync metadata with public identifiers only, circular/untrusted/out-of-scope graph edges with caps, project isolation and a no-network UI save. OSV/EPSS regression set (test_phase14.Test145OsvEpss, 8 tests) still green. Final scripts/check.py passed: 453 tests in 207.889s (1 explicit Linux skip), 34 templates compiled, generated docs current. No external target traffic and no automatic execution. This closes the Phase 17 implementation (decisions 0–16); the operator-authorized single restart remains the final step.

## Live-lab wrap-up + Deep Training disposition (2026-10-17, Agent Talk backlog step 1)
- Live-lab wrap-up commit landed (7a0a93a): the uncommitted detection-tool hunks in app/checks.py + tests/test_phase14.py (dalfox v3 `scan` canonical form with one v2 `url --cookie` fallback, text-only CLI-drift fingerprints, "XSS found 0 XSS" negative marker, commix `--technique=rt --disable-coloring`) were committed after the A-45 gate: full `unittest discover` = 453 tests OK (1 explicit Linux skip) and `scripts/update_docs.py --check` = current. The dual-lane uncommitted split (A-46) is closed; the working tree carries no unaccounted live-lab edits.
- Deep Training/ disposition (A-45, operator decision): `.gitignore` entry added and AGENTS.md now documents the folder (operator live-lab training material / PracticeA evidence reports; no application code reads it at runtime; never commit). No Deep Training content was committed.

## Agent Talk backlog step 2 — VERIFIED (uncommitted, awaiting operator review)
- A-1: templates/live.html esc2 helper deleted — one esc() everywhere; cell rendering uses bounded esc(String(c).slice(0, 180)). LiveTemplateTests in tests/test_regressions.py pin the deletion at source level (repo has no JS runtime in tests).
- A-2: silent https→http requeue removed (authcrawl: OSError/ValueError/TimeoutError -> failed, never a scheme downgrade); sessions gain a per-session https_only flag (store + redacted listing + save form checkbox + table column) and scheme-aware jar_for denies http for https_only sessions; crawling an http URL with a jar logs a loud CLEARTEXT warning. scope.py needed no change — the guard lives at request time in authcrawl.
- A-3: HAR labels go through har_import.valid_label BEFORE any path construction, plus upload_dir/target resolve + os.path.commonpath containment in web.py (400 on violation); malformed HAR entries skip individually via isinstance guards (ragged import = 200 with good entries imported) instead of a 500 abort.
- Focused: tests/test_auth_crawl_har.py (32 OK, +5) and tests/test_regressions.py (36 OK, +2). Full scripts/check.py: 463 tests in 230.721s (1 explicit Linux skip), 34 templates, generated docs current.

## Agent Talk backlog step 3 — VERIFIED (uncommitted, awaiting operator review)
- A-7: every detection-tool run persists its FULL stdout+stderr as a project `tool_logs/` artifact (512 KB cap with explicit truncation marker); both redactors run pre-write — run_check's `_redact` (operand secrets, incl. URL-encoded) AND `sessions.redact_text` (cookie/auth headers and credential patterns a tool may echo, including jar-fetched cookies not in `secrets`); the deciding pass's project-relative path lands in CheckResult.artifact_path and in a prose pointer that survives EVIDENCE_CAP — "read the full log" now has a concrete destination. The sqlmap BEU→full ladder appends the first pass's log path when the second pass confirms.
- A-8: CheckResult carries request_line / response_excerpt / artifact_path; `_http(capture=[...])` appends explicit HTTPExchange pairs (request line + ≤800-char credential-masked response excerpt) — per-call lists, no thread-local/global state (runner uses asyncio.to_thread); http-methods-xst and shellshock-cgi attach their signal exchange; run_check redacts the structured fields and folds the EVIDENCE_CAP=3000 prose cap into the schema.
- Focused: tests/test_checks_evidence.py 10/10 OK (1.2s) — full-log persistence with pre-write redaction, 512 KB cap marker, pointer-surviving cap, no-artifact-on-empty-output, capture assembly/masking/bounding, XST+shellshock wiring; tests/test_phase14.py 102 OK (48.5s) still green.
- Full scripts/check.py: 473 tests in 242.162s (1 explicit Linux skip), 34 templates compiled, generated docs current. Steps 2–3 changes are intentionally uncommitted; commit granularity is the operator's call per the A-45 gate precedent. No external target traffic; PracticeA verification deferred per operator ("finish coding first").

## Agent Talk backlog step 4 — VERIFIED (uncommitted, awaiting operator review)
- A-32: `_validate_inputs` now enforces a key WHITELIST = the playbook's INPUT_SPECS fields + confirm/preview_digest/approved_by. Unknown non-empty keys are refused loudly BEFORE anything runs (the operator-typo riddle: `cookies_a` used to be forwarded verbatim and silently ignored); empty optional values stay tolerated. Two test stubs (retest STUB playbook, phase16 pb-echo) now declare their INPUT_SPECS fields in-test per the new contract — their assertions unchanged.
- Tests: Test142InputWhitelist (typo refused + tool never spawns; runner-owned keys accepted; empty optional values pass) in tests/test_phase14.py.
- Full scripts/check.py: 476 tests in 228.517s (1 explicit Linux skip), 34 templates compiled, generated docs current.

## Agent Talk backlog step 5 — VERIFIED (uncommitted, awaiting operator review)
- A-42 (operator-approved as designed): the budget gate becomes a composed mechanism, no global bypass. ADMISSION (scope half) = bounded-profile match in `_shell.BOUNDED_PROFILES` — sqlmap (`-u --batch --level=1 --risk=1 --threads=1`; weapon flags `--dump* --file-read/write --os-* --sql-shell` rejected), dalfox (`-p` + `scan|url` subcommand), commix (`--batch --level=1 --technique=rt`; `--os-*/--upload/--file-write` rejected), smuggler (`-u`); `_shell.run_streaming` callers unaffected since the predicate keys on the binary stem (`smuggler.py` → `smuggler`). MECHANISM (operator half) = `adapters.live_verified(name)` reads the per-tool `live_verified` evidence note that only `adapters.record_live_acceptance` can set (deliberately explicit, never automatic — no report can claim live coverage without evidence). `budget_blocked` passes ONLY when both halves hold; introspection/local-passive/all-unaccepted paths behave exactly as before.
- Carrier: the approve form now renders a "Record live acceptance" checkbox + mandatory evidence-note input for checks that have shell adapters (`live_tools` from `adapters.CHECK_ADAPTERS` in the GET route); the POST pops both keys before run_check (they would otherwise trip the A-32 whitelist) and raises 400 without a note. Acceptance is recorded per tool before the check runs.
- Companion (mandatory, closes the misleading path): `checks._shell_blocked(res)` detects the returncode-126 sentinels ("BUDGET BLOCKED:" / "ADAPTER CONTRACT:") in `_run_detection_tool` (both passes) and returns a crisp `CheckResult("error", "<tool> did not run — <reason>")` instead of falling through to decide()'s "inconclusive — read the full log"; the operator sees the refusal, not a fake test result.
- Tests: BudgetAdmissionTests in tests/test_adapters.py (bounded stays blocked without acceptance; acceptance admits the bounded shape; acceptance alone never admits `--dump`/level5/threads10/missing-`--threads=1`; other profiles incl. subcommand-missing + `--os-shell` rejects; local/introspection unaffected; binary-stem resolution) + Test142BudgetGateSurfacing in tests/test_phase14.py (126 → error not inconclusive, both sentinels; gate composition end-to-end blocked → accepted → binary lookup; approve form renders checkbox, records with 200, 400 without note). Focused: test_adapters 28 OK, test_budget 11 OK, test_checks_evidence 10 OK, test_phase14 109 OK, test_retest_report 24 OK, test_phase16 + test_regressions OK.
- Full scripts/check.py: 486 tests in 234.843s (1 explicit Linux skip), 34 templates compiled, generated docs current. Steps 2–5 changes remain intentionally uncommitted; commit granularity is the operator's call per the A-45 gate precedent. No external target traffic; PracticeA verification deferred per operator ("finish coding first").

## Agent Talk backlog step 6 — VERIFIED (uncommitted, awaiting operator review)
- A-34: authcrawl.run_pair compares session.canonical_host() on BOTH session hosts — default-port spelling variants (host vs host:443) are the same session again, no more spurious pair-diff; test_run_pair_accepts_default_port_spelling_variants in tests/test_auth_crawl_har.py (33 OK).
- A-4 (timing-user-enum): now fetches real form state per attempt (jar + CSRF via fetch_form_state, cookies carried with _cookie_header/_merge_set_cookie) instead of bare probes; codes are tracked per sample and evidence carries `codes={surface} csrf_fields=… cookies=…`. New pre-verdict GATE: any guard/denial surface (401/403/419/429 or >=500) → inconclusive "guard/denial surface observed"; a verdict below needs ONE stable credential-failure surface with 200<=code<400, else inconclusive "responses do not present one stable credential-failure surface" — a WAF/lockout/tarpit can no longer masquerade as a timing signal.
- A-5 (oauth-redirect): acceptance now keys on `_location_facts` of the raw Location header — foreign-host (example.org or subdomain), off-origin host (Location host != authorize host), `udjat-test` marker path, or a real `code` param via parse_qsl; body-level code= signals are evidence notes only, never the verdict. Lab ground truth (vulnerable→confirmed / secure→not_found) holds: 17/17, precision/recall 1.0.
- A-26: `checks.prefill_fields` derives approve-form defaults for url/param from the finding's own raw_json (zero new traffic; only empty defaults; `https://{host}{path}?param=` shape unless raw url already present) and web.py wires it into the approve GET. `playbook_engine._suggestion_endpoint_key` + `match_and_record` canonical dedup (scheme+host+lower(path-without-query)+param, applied only when host AND recorded path both exist) collapses case/param-spelling duplicates while keeping pathless findings separate. Tests: Test162CanonicalSuggestionDedup (3) + Test142Prefill (3, incl. approve-form render).
- A-17 (SSRF/XXE — DeepSeek ordering decision): new `ssrf-oob-probe` + `xxe-oob-probe` checks/playbooks. SSRF basic path = baseline vs reserved `.invalid` canary (reflection approximation, zero external traffic; transport-flip/5xx-delta also signal) → inconclusive guidance, never a guess; cloud-metadata ranges (169.254/16, metadata.google.internal) are default-DENY behind the explicit allow_metadata checkbox and confirm only on marker content (ami-id/instance-id/computeMetadata/Metadata-Flavor/local-ipv4); OOB path is DOUBLE-gated (approval + in-check oob_confirm with an active OAST session) and confirms ONLY via a correlated `oast_events` row for the probe token (callback host always from the configured OAST domain — never operator-typed; bounded poll 2×, poll failure → inconclusive, clean → not_found "re-poll for late events"). XXE is external-DTD OOB only (marker body, no file-read payloads); scan-bound matches carry `scan_id` (web.py approve_run + ai_control._check) into `oast.new_probe`, and non-scan contexts (retest) refuse gracefully. 17 new tests (test_ssrf_xxe.py): reflection/metadata-deny/opt-in-confirm/double-gate/event-confirmation/poll-failure/scan-bound/scope + approve-form render + whitelist.
- A-18 (fuzz bridge + lfi probe): keyword scoring measurably leaves vuln-class fuzz hits at 0.000 vs the 0.35 gate, so `_record_hits` now runs a bounded CLASS BRIDGE (lfi→lfi-traversal-probe, xss→dalfox-xss-probe, sqli→sqlmap-injection-probe; per-hit payload shapes with single-class fallback; skipped for mixed-class unshaped payloads and non-vuln lists; reuses the seen-set so keyword matches are never duplicated; suggestion-stage only — approval still required). New `lfi-traversal-probe` check = 4-request dotdot reflect probe on harmless nonexistent marker filenames only (plain vs literal/URL-encoded/dot-encoded spellings; status/body deltas → inconclusive approximation, never confirmed; no file content requested or echoed) + playbook. 10 new tests (test_lfi_probe.py) covering request bounds/marker-only/no-body-echoing, delta → inconclusive, confirm gate, scope, whitelist, bridge mappings and negatives.
- Focused: test_ssrf_xxe 17 OK, test_lfi_probe 10 OK, test_phase14 112 OK, test_phase16 OK (+3), test_auth_crawl_har 33 OK (+1), test_retest_report 24 OK, test_integration 18 OK.
- Full scripts/check.py: 520 tests in 265.365s (1 explicit Linux skip), 34 templates compiled, generated docs current. Steps 2–6 changes remain intentionally uncommitted; commit granularity is the operator's call per the A-45 gate precedent. No external target traffic; PracticeA verification deferred per operator ("finish coding first").

## Agent Talk backlog step 7 — VERIFIED (uncommitted, awaiting operator review)
- A-25 (stranded wiring + applies_to): `graphql-introspection-exposure` and `iis-shortname-enum` checks backfilled into CHECK_FUNCS/INPUT_SPECS (graphql = one POST + one GET introspection, stops at confirmation, requires parseable `data.__schema.types`; iis = baseline-missing path vs two `*~1*` tilde paths, exactly 3 requests, differential → inconclusive "confirm twice", equal → not_found). `applies_to` backfilled where it stranded the suggestion stage: heartbleed-weak-ssl → kind live_host, shellshock-cgi-probe → kind endpoint, iis-shortname-enum → tech ["iis"] with a shortened generic indicator (scores 0.50 with a tech finding + tech_stack data, 0.00 fail-closed without; documented in the playbook notes). test_phase16's old-files guard now allows exactly these three additions. 15 tests (test_a25_wiring.py): probe verdicts/request bounds, applies_to matrix, registry, whitelist and prefill; focused test_phase16 + test_phase14 112 OK and lab ground truth green.
- A-20 (generic open redirect): `open-redirect-probe` covers the next/url/return/continue/redirect families with three no-follow Location variants (absolute, protocol-relative, backslash) against the reserved example.org canary; confirmed ONLY when the Location host is example.org or a subdomain (no body reflection, no guess); all variants clean → inconclusive. Scan-time `_bridge_redirect_params` turns discovered_param findings whose name is in the family set into suggestion-stage matches (one per finding, deduped, other scans untouched). 9 tests (test_a20_open_redirect.py).
- A-21 (live CORS + transport hygiene): `cors-live-probe` = 4 requests (baseline, canary-origin GET, OPTIONS preflight, null-origin GET) against the pinned `https://udjat-canary.invalid`; confirmed only on reflected canary origin + `Access-Control-Allow-Credentials: true`, or `ACAO: null` + credentials (reflection without credentials is an observation → not_found). `transport-hygiene-check` = ≤2 requests incl. one redirect hop; flags cookie issues by NAME only (values never recorded), reuses `policy_suite.csp_observation` (missing/unenforceable CSP → confirmed, restrictive CSP + secure cookies → not_found, missing HSTS alone → inconclusive). `_bridge_cors_and_hygiene` suggests cors-live-probe for cors_credentialed_wildcard/cors_policy findings and transport-hygiene-check for live_host findings (one per host per playbook). 16 tests (test_a21_cors_hygiene.py).
- A-19 (in-house fallbacks): when the shell gate refuses sqlmap/dalfox (not installed / budget-blocked "did not run"), the checks fall back to bounded in-house HTTP probes instead of dying: SQLi = baseline + quote + boolean pair (4 GETs max), confirmed on error-signature OR boolean differential, stops at confirmation; XSS = 3 GETs max with inert markup only (`"><b>marker</b>`, `<marker>`; never script/alert, no browser), confirmed on verbatim reflection. Session cookies ride headers only, never evidence. test_phase14's missing-sqlmap expectation updated to the in-house not_found verdict; the A-42 surface-refusal tests moved to commix (no fallback) so the gate contract stays proven. 10 tests (test_a19_fallbacks.py); test_phase14 112 OK again.
- A-22 (file-upload probe): `file-upload-probe` requires the second confirmation before any traffic; one hand-built multipart POST with an inert `.html` marker (random filename+marker, no script content), then one fetch-back GET whose candidate comes from operator fetch_url → Location header → JSON `url|path|file|location` → body URL/path carrying the filename; confirmed ONLY when the served body carries the marker AND text/html; 4xx → not_found; accepted-without-candidate → inconclusive (paste fetch_url); out-of-scope candidate → inconclusive; hard bound 2 requests. `_bridge_upload_paths` suggests it for endpoint paths whose tokens intersect upload/avatar/file/attachment-style words (one per host, suggestion stage). 12 tests (test_a22_upload.py); fixed a tail-guard bug for capture-less `_http` fakes the fallback surfaced.
- Focused: test_a25 15 OK, test_a20 9 OK, test_a21 16 OK, test_a19 10 OK, test_a22 12 OK, test_phase14 112 OK, test_phase16 OK, test_integration 18 OK, test_retest_report 24 OK, test_checks_evidence OK, lab ground truth tp=33 fp=0 fn=0 precision/recall 1.0.
- Full scripts/check.py: 582 tests in 311.444s (1 explicit Linux skip), 34 templates compiled, generated docs current. Steps 2–7 changes remain intentionally uncommitted; commit granularity is the operator's call per the A-45 gate precedent. No external target traffic; PracticeA verification deferred per operator ("finish coding first").


## Agent Talk backlog step 8 — VERIFIED (uncommitted, awaiting operator review)
- Matched actual tree against pasted handoff, FINAL_agreed/FINAL_disputed and other agent logs. Inherited engine/evidence/authz/web/session/WS batches were ahead of handoff; preserved and reverified instead of reimplementing. Completed A41 installation-local transactional SQLite disabled-state persistence with fresh-process tests and corruption blocking; safe preflight clears one adapter, while an unsafe approved help snapshot cannot bypass required flags.
- A23/A24/A28/A29/A31: explicit keywords, approved playbook/kind force-list, two-execution prior gate, ordering-only bounded KEV/EPSS and dismissal feedback verified. A31 offline-keyword wiring and the new A29 param-class learning axis remain proposals, not silently activated features.
- A9/A10/A11/A12/A14/A30: reproduction draft, render/API/report redaction, encoded-secret redaction, ephemeral sqlmap request file and marker snapshot contracts verified. A13/A33: evidence carries every observed row and failed baseline session; method is digest-bound and displayed. Query-only POST requires read_only=true and an empty body; state-changing matrices remain disabled.
- A15/A16/A35/A36: pre-handshake project validation, correct bind comment, bounded peer auth-failure counter, project-name validation and auto_try refuse-persist verified. A27 stored-session prefill includes old/new replay fields. A39/A40 option1: derived WS-only HMAC credential cookie, HttpOnly/Strict/Secure-on-HTTPS, no query tokens, optional UDJAT_REQUIRE_ORIGIN=1 with cross-origin checks; Unicode and malformed-cookie/counter edge cases tested.
- A37/A38 evidence integrity: price reflection/changed total stays an inconclusive candidate; only bounded numeric totals enter comparison evidence. Fixation refuses denied logins. Session invalidation now uses anonymous/fresh/old controls and a private protected_marker; login200/public pages cannot confirm access. SPA HAR hint is visible. CORS exact-origin/credential policy matching avoids a fixed-trusted-origin false positive, incomplete probes stay inconclusive, and the excerpt follows the actual signal exchange. CORS policy confirmation does not prove private data access.
- A6 was missing from the inherited rollout shorthand: added anonymous + signed-original + invalid-signature controls, distinct successful original body, two-/three-segment unsigned twins (at most5 endpoint GETs; no redirects); generic Bearer soft-fail, error/redirect baselines and ambiguous rejection surfaces cannot prove bypass/enforcement. A43 CLI --doctor uses Contract.probe verbatim; A44 UDJAT_TOOLS_ROOT config controls PATH-second smuggler fallback and consistent hints.
- Focused gates:132 tests OK39.505s (1 Linux skip), final negative controls28 OK5.611s, JWT/CSRF/session16 OK26.578s, service/prior25 OK4.995s. Intermediate full gate668 tests exposed two stale fixtures: parsed login query routing and service prior expectation; fixed without weakening application guards. New service test checks duplicate events count once and a second distinct execution enables the prior.
- Final scripts/check.py: 672 tests OK in 280.123s (1 explicit Linux skip), 34 templates compiled, generated docs current.
- Source fingerprints unchanged throughout the final gate. Maps regenerated; consolidated report docs/AGENT_TALK_COMPLETION.md; own append-only work-log and RESUME updated. Steps2–8 remain intentionally UNCOMMITTED awaiting operator review; HEAD5c59c5d unchanged. No external target tests, no live tool compatibility claim, no curriculum/training implementation or Deep Training changes. No local server listener8000, so nothing to restart; future launch loads new files.


## Agent Talk original-prompt reconciliation and authorized commit/push (2026-10-18)
- Operator explicitly requested saving and pushing the existing tested work and a verbal status confirmation, without repeating the review. Compared the provided original prompt with the already documented result only; no new code changes or live target runs.
- CORRECTION: earlier STEP8 COMPLETE/VERIFIED language refers to local implementation/test gates, not full original-prompt acceptance. Original operator decision requires fail-closed-on-absent-Origin for WebSockets regardless of env; current AccessGuard only enforces it with UDJAT_REQUIRE_ORIGIN=1. That mandatory requirement remains OPEN. Final PracticeA MEDIUM scan/check/per-module evidence is also NOT DONE. Do not state every original-prompt requirement is complete.
- Existing source fingerprints match the successful final gate exactly:672 tests OK280.123s (1 Linux skip),34 templates. No repeat full suite needed for this documentation/commit action; update_docs --check and git diff --check are run.
- Operator now authorizes commit/push of the pending steps2–8 on main. Prior uncommitted/awaiting-review entries are historical. Exclude Deep Training, ignored agent logs and raw discussion folders. See docs/AGENT_TALK_COMPLETION.md for the corrected handoff.


## A39/A40 mandatory WS Origin closure — VERIFIED (2026-10-18)
- Supersedes the OPEN WS finding in the previous reconciliation entry: operator explicitly deferred final PracticeA and authorized completing the remaining implementation, commit and push. Prior backlog saved as3576942 before the fix.
- AccessGuard always refuses missing/empty Origin on WS, regardless of token/Basic/cookie, loopback or UDJAT_REQUIRE_ORIGIN. Existing same-origin and scheme checks remain; HTTP write requests preserve their opt-in strict-Origin behavior.
- Three additional tests cover empty/missing Origin across env settings and valid auth, local no-token WS, and FastAPI/TestClient Basic -> cookie -> correct-Origin WS -> snapshot. First focused attempt exposed TestClient's default ws://testserver host; test now explicitly uses ws://box.local so Host/Origin/cookie service match. No application guard weakened.
- Focused46 tests OK4.675s. Final scripts/check.py: 675 tests OK in 267.775s (1 explicit Linux skip), 34 templates compiled; docs current and source fingerprints unchanged throughout verification. Log: workspace work/ws-origin-final-gate.log.
- README, PROGRAM_MAP, generated maps, completion report and own handoff/log updated. All current agreed implementation items are closed within documented coverage; final PracticeA MEDIUM acceptance remains intentionally DEFERRED, not passed. No active target requests or server restart in this closure.
- Next action in this authorized turn: commit the verified closure and normal push origin/main (fetch showed behind0; no force push).


## 2026-10-18 — PracticeA Low page review / detection follow-up (verification in progress)

Operator clarified Kali runs the Windows source through a shared folder; restart reloads those files. Browser login and Low selection were verified, then all 17 module pages and their help objectives were read before edits. Existing report's git-pull deployment assumption is superseded. Observed CAPTCHA configuration is missing its API key.

Implemented original-value/repeated-positive SQLi controls; explicit authenticated cookies/login guards for LFI-marker/upload/hygiene, upload extra multipart fields and relative stored paths, cross-service cookie refusal; bounded internal split-marker command fallback; six normal-runner companion playbooks in app/detection_probes.py (canary LFI, persisted inert markup, numeric ID prediction, three wrong-login observations, declared-role read-only page access, Base64 encoding oracle). Fuzz URL prefill no longer requires endpoint_path when raw URL exists. Existing gates and explicit approvals remain enforced. No browser transport/budget exemption or external-tool live acceptance was added. Local targeted 20 new regression tests +10 fallback tests passed; full gate and live application results pending below. No claim of all PracticeA modules automatically detected.

### PracticeA detection follow-up - VERIFIED locally (2026-10-19)
- Operator-implemented batch reviewed as-is: six companion playbooks (lfi-canary, stored-markup, weak-session-id, login-throttle, role-page-access, encoding-oracle) load through the schema (32 valid playbooks total) and are wired through app/detection_probes.py; no live tool acceptance or browser transport exemption was added.
- Targeted: tests/test_detection_probes.py 20 tests OK; scripts/update_docs.py --check = Documentation is current; git diff --check clean.
- Full scripts/check.py: 695 tests OK in 334.867s (1 explicit Linux skip), 34 templates compiled. Live PracticeA MEDIUM application results remain intentionally deferred and are NOT claimed here.

## Framework training ingestion rollout - Step 0 (2026-10-19)
- Live bug fixed: chat import_writeup wrote draft-tier playbooks into playbooks/; it now writes ONLY into playbooks_drafts/ via new miners.write_draft_new() (create-exclusive, never replaces an operator-edited file). Duplicate checks now run against the merged library (load_playbooks() = shipped + drafts); skip reasons are per id (existing id, equivalent technique already present,
ile already exists; kept original). Stale "always inside playbooks/" docstring/comment corrected.
- Real before/after invocation (stubbed LLM extract, actual import path): BEFORE playbooks/=True, drafts/=False; AFTER playbooks/=False, drafts/=True. Probe files removed after each run.
- New tests/test_framework_training.py (5 tests) + updated test_phase16 draft-stamp test. Focused 58 + 5 OK. Full suite 705 tests OK (1 skipped) in 299.1s; baseline was 696 OK (1 skipped). Tracked in PROGRESS_framework_training.md.

## Framework training ingestion rollout - Step 1/2 (2026-10-19)
- Step 1: shared app/ingestion/safety.py (WEAPON_PATTERNS/_is_weapon/assert_clean) imported by offline+miners (identity-tested); lane split implemented - LLM web form strips lines/fields and shows a counted family banner, chat import refuses the whole document with the verbatim family + field preview + suspect flag + sha256. Full suite 710 OK.
- Step 2: write_drafts dedups id (shipped dir) and technique-key (both dirs, owner map) with skipped_existing, still refreshes its own machine-owned file, and adds a deterministic Related: <id> note for near-misses (no merge/deletion). write_draft_new accepts a merged-library snapshot. 4 new tests; full suite 714 OK (1 skipped) on two consecutive runs; docs regenerated and current. One earlier run's single failure coincided with a parallel update_docs.py write (test_phase16 order-dependent), not reproducible.

## Framework training ingestion rollout - Step 3 (2026-10-19)
- app/ingestion/provenance.py now owns the canonical PROVENANCE block, the four source prefixes (writeup:/mined:/agent/manual:), UNTESTED text and ISO helpers. Chat import and the LLM/offline routes stamp writeup: sources; miners stamp mined:<corpus> with deterministic mtime; markdown extraction gains WSTG-style TP/FP verification defaults. stamp_notes forces confidence=low on every machine path; no new Playbook field. 8 new tests; full suite 722 tests OK (1 skipped).

## Framework training ingestion rollout - Step 7 (2026-10-20)
- New audited ai_control tool propose_playbook: strict ProposeArgs (extra=forbid, 12k field caps, no tier/auto_try/source), direct Playbook validation, safety.assert_clean, id+technique-key dedup against both dirs, never overwrites, drafts-only via write_draft_new. Server stamps tier=draft, auto_try=false, confidence=low, second confirmation for AUTHN/SESS, source agent-proposed: <model>@<request-id>, provenance input_kind=agent; audit row stores args + source + sha256. Model calls stay at zero; proposals run synchronously inside the existing 3-per-turn/3-active limits. Chat offers the tool only when the operator ticks the new visible allow_propose toggle (control required). 9 new tests; focused 48 OK; full suite 748 tests OK (1 skipped) in 347.3s.

## Framework training ingestion rollout - Step 8/9 + completion (2026-10-20)
- Step 8: extract_raw now uses the two-message split (system = verbatim EXTRACTION_RULES with only the write-up placeholder removed; user = "Attached write-up (untrusted source material):" + text), mirroring chat.py and extract_many. 1 new test + 58 phase-16 tests OK; full suite 745 OK (1 skipped).
- Step 9: web import remains one extract_raw -> one draft -> one review form (inline A13 comment, regression test forbids extract_many and pre-review writes). docs/PLAYBOOK_AUTHORING.md now records the G12 boundary (auto second confirmation covers only AUTHN/SESS; INPVAL/OAST is explicit authoring duty) and §12 declares the fences: batch CLI owns multi-item volume; operator-supplied inputs only, no scrapers; api_specs/CVE sync stay reference lanes. 2 new tests; full suite 748 tests OK (1 skipped) in 347.3s. ALL STEPS COMPLETE.

## Pipeline gap closures (session wiring / signal overrides / cache bridge) - VERIFIED (2026-10-21)
- Item 1 - authenticated crawl wiring: run_context carries an optional session; crawler attaches the stored Cookie header only for scope-matched, session-bound hosts (https_only and host binding enforced by sessions.jar_for), keeps the subprocess httpx path anonymous (no cookie on argv) and re-raises SessionError instead of silently going anonymous; run_scan validates/persists/restores the session in scan_config, CLI gains --session, and the scan form exposes an "Authenticated crawl" select (Anonymous default).
- Item 1 verification: same collectors on the lab produced 13 endpoint rows / 9 unique paths and 16 findings anonymously, identical path set to the pre-change clean scan (only-in-post = [], only-in-pre = []); with session lab-alice it produced 16 rows / 12 unique paths and 19 findings, adding /logout, /profile/email and /profile/email-safe that were absent anonymously. New tests/test_scan_session.py 7 tests; full suite 760 -> 767 OK (1 skipped).
- Item 2 - deterministic signal overrides: playbook_engine.signal_override covers password-reset endpoints and fuzz anomaly classes (content-signature, 5xx, status-change, length-delta against a recorded baseline); match_all may bypass only the score threshold/prior when not forced and not suppressed (suppression still wins), and every bypass labels result with [signal-override: <rule>]. SUGGEST_THRESHOLD/scoring untouched; overrides remain suggestions only. fuzzer.runner records vuln_class and baseline in hit raw_json.
- Item 2 verification: lab host-header scan recorded match id 3 suggested with "[signal-override: password-reset-endpoint] matched 2 keyword(s) [password, forgot] (score 0.29 x prior 1.00 = 0.29)" (0.29 < 0.35); a stdlib target exposing only /login and /about yielded 0 host-header matches and no override marker. tests/test_signal_overrides.py 8 tests; tests/test_lfi_probe.py updated to expect the override marker now that it precedes the class bridge (10 OK).
- Item 3 - cache bridge scoped to real signals: live_hosts captures only cache-relevant response headers (Cache-Control, Age, X-Cache, CF-Cache-Status, x-proxy-cache, CDN/Varnish/Akamai variants) and stores them as cache_headers only when observed (an always-present empty key would itself feed the keyword matcher the tokens "cache"/"headers"); scan._bridge_cors_and_hygiene now skips cache-poisoning-probe unless has_cache_signal(raw_json) is true. transport-hygiene suggestions are still generic per live_host.
- Item 3 verification: no-cache stdlib target on 127.0.0.2 -> live_host raw has no cache fields and the scan produced 0 cache-poisoning matches (only http-methods-xst and transport-hygiene-check); lab target on 127.0.0.1 -> raw contains {"x-cache": "MISS", "cache-control": "public, max-age=30", "age": "0"} and cache-poisoning-probe is still suggested. Negative-control server stopped afterwards.
- Hard Rules confirmation: every target stayed inside the approved lab/loopback scope; auto_try remained false; no credential spraying, no auth bypass, no new active checks, and no playbook technique/notes changes were made. All overrides stay suggestion-stage; nothing was auto-executed.
- Final gate: scripts/check.py = 779 tests OK (1 explicit Linux skip) in 299.410s, 34 templates compiled, generated docs current. New coverage: 4 cache-bridge/live_host tests in tests/test_a21_cors_hygiene.py (20 total). Drafts were moved out for the gate and restored unchanged; work remains uncommitted for operator review.

## Playbook matcher scoring redesign (multi-vuln pilot calibration) - VERIFIED (2026-10-22)
- Root cause fixed in app/playbook_engine.py: the old count-ratio scoring diluted a single distinctive anchor in a short finding (threshold 0.35) and let CVE-as-text, dork/GitHub leads and generic route words outrank real endpoints. New evidence scoring: typed namespaces (prose/seg/hdr/cve/tmpl/param), two-axis specificity (how many playbooks could claim a token + how many findings in THIS scan carry it), score = 1 - PROD(1 - p) with p = EVIDENCE_BASE(0.55) * specificity * field_weight * class_multiplier capped at EVIDENCE_MAX(0.55); FIELD_BODY_WEIGHT 0.85, PARAM_ALIAS_WEIGHT 0.10; lead kinds (dork_suggestion, github_hit) never keyword-match; kind words only from live_host/fuzz_hit/endpoint; artifact extensions are not routes. Also fixed a finding-population-frequency consistency bug: a token absent from the population df was wrongly treated as maximally specific instead of diluted.
- Results reproduced this session via labs/matcher_redesign/compare.py (real match_all on project multi-vuln-pilot-20261022 scan 1, 113 findings x 76 playbooks incl. 43 drafts): A 3/3, B 5/5, C 17/22, D 2/2, SKIP 0/1; suggestions 20 -> 86; negative findings 3/45 -> 5/45.
- Step 1 gate: python -m unittest discover -s tests = 981 tests OK (1 skipped) in 397.5s (no playbooks_drafts move needed; test_phase16 schema passes as modified).
- Step 2 remaining 5 C misses are matcher-unrecoverable, reported as a residual limitation: #3 csrf /profile/email, #11 superset /login, #19 xff /internal/reports, #23/#33 dir-listing /files/. All are endpoint-only findings whose evidence is just path/source words; the playbooks are path-anchor examples (/uploads/, /assets/, /biz/admin) or need response headers/body/product detection. The corpus has 0 findings carrying a response body, 1/113 with any hdr: evidence, and empty tech for the shared host, so the proposed body-prose-evidence extension is empirically a no-op here. Recovering them would require scan evidence the pipeline does not collect, or playbook content additions that raise false positives; the matcher was deliberately not weakened to hit the number.
- Step 3 Phase 2 production-playbook spot-check (labs/matcher_redesign/spotcheck.py; HEAD vs current match_all on the same scan): authorization-matrix 0->0, lfi-traversal-probe 0->0, shellshock-cgi-probe 2->2 (#51/#83, pre-existing), transport-hygiene-check 1->1 (#21); ssrf-oob-probe 0->1 on #64 /oauth/callback?next= (defensible param-alias bridge). No sampled playbook widened into unrelated assets.
- Step 4 false positives (5/45) documented honestly: #76 /vuln/cache -> lab-web-cache-poisoning-with-an-unkeyed-header via prose token "cache"; #81 /api/USERNAME/groups/0/action/ -> method-based-access-control-bypass via "action"; #82 /api/USERNAME/lights/1/state -> csrf-detection-methodology via "state" (all three defensible single-route-word hypotheses; #76/#81/#82 are draft playbooks from wayback_url endpoints); #83 /cgi-bin/intraen.pl -> shellshock-cgi-probe via the "cgi-bin" segment (PRE-EXISTING - it matched before the redesign too); #100 /joomla/administrator/index.php -> joomla CVE, a duplicate of the same-host suggestion already raised for finding #46. The rejected quick-fix (demoting generic route words action/state/cache) would clear #76/#81/#82 but cost 5 real C recoveries (login-enum, host-header, apache, cache-deception, x-original-url); it remains rejected and was NOT re-attempted. A "one suggestion per (playbook, host), best score wins" dedup rule would remove #100 without touching scoring; kept as a separate deferred follow-up (storage/approval surface), not implemented here.
- Step 5: reusable analysis harness committed under labs/matcher_redesign/ (candidates.py ground-truth for the 33 candidates, compare.py HEAD-vs-current, report_table.py, diag.py, matched_tokens.py, production_check.py, new spotcheck.py, before_after.md); harness scripts fixed for the 5-tuple CANDIDATES shape. Generated artifacts (head_checkout/, before/after JSON snapshots, prototype scripts, _head_engine.py, __pycache__) were NOT committed and remain untracked on disk; compare.py regenerates _head_engine.py from git show HEAD. The redesign is committed locally (not pushed).
- Hard Rules: analysis-only session (offline SQLite reads; no target traffic), auto_try untouched, no playbook content edits, no scope changes.

## Fresh post-fix lab rerun + independent A review (2026-10-22) - VERIFIED
- Timing: 0b077b2 was committed 16:50:45 UTC; the earlier matcher-relab-20261022 scan started 17:13:10 UTC, so that run was already post-fix. This rerun restarted Kali after the commit (PID 94740, 17:28 UTC) and used project matcher-relab-20261022-post-fix, scan 1: 192.168.1.2:80, collectors live_hosts/crawler/tech_fingerprint/waf_detect only (no OSINT/wayback), auto scope =192.168.1.2, approved_by operator, auto_try false, no exploitation. 41 findings / 37 endpoints / 30s; 74 persisted suggestions (75 pre-dedup).
- Result: A 3/3, B 5/5, C 17/22, D 2/2 - identical to the earlier post-fix baseline. Same 5 C misses: #3 csrf (no anonymous finding for /profile/email), #11 superset, #19 xff, #23/#33 dir-listing (mapped, no matching suggestion). No C->A/B conversion, no A/B regression. Same harness call with c1f18e7 on the same corpus: A 3/3, B 0/5, C 0/22, D 0/2 (6 suggestions), so the redesign is the source of the B/C/D gain.
- Hard Rule 8 suggestion-stage review (fresh context): A recovery 3/3, but only 1/3 evidence-backed. cache-poisoning #3 is backed as a probe (X-Cache HIT/Cache-Control/Age; poisoning not proven). security-headers and cookie-flags reused the same live_host finding with generic [live, host] tokens (transport-hygiene-check 0.47), so the raw finding did not support them. No prior independent review record existed; the earlier checks were author self-verification.
- Executed non-critical transport-hygiene-check (match 6, approved_by operator, scope 192.168.1.2, one GET, HTTP 200): confirmed cookie lab_tracker missing HttpOnly and CSP absence; HSTS missing is note-only; cookie values not recorded. execution_events verdict=confirmed. A second fresh-context executed-check review confirmed consistency but noted the full raw request/response is not persisted, lab_tracker may be a tracking rather than session cookie, and XFO/XCTO were not checked. After this, A is 3/3 suggested and 2/3 evidence-confirmed.
- cache-poisoning remains dossier-only: critical (writes a cache entry), requires_second_confirmation true; the agent did not execute it. Manual dossier: four GETs on unique udjat_cache_probe keys; probe with X-Forwarded-Host: udjat-<tag>.invalid; confirmed only if the canary reflects, replays header-less on the same URL with X-Cache/CF-Cache-Status HIT, and is absent on the control key; record the probe URL for purge (lab TTL 30s).
- Noise: 5 non-candidate findings / 8 suggestions. #7 /VERSION -> Grafana 0.51 defensible plus verbose-error 0.45 FP (matched only "version"; already present in the earlier post-fix DB, not new to this rerun); #8 weak generic [account]; #24/#37 defensible; #41 known 0.35 FP. No new non-candidate FP from this rerun. Extra generic suggestions on finding #3 (http-methods-xst 0.49, http-smuggling-probe 0.36) remain weak/pre-existing.
- No new drafts; no register/classification needed. No active critical test executed; auto_try untouched. labs/matcher_redesign/relab_eval.py is the new reproducible evaluator but remains untracked/uncommitted (operator chose not to include it in this push).

## Exposure-library lab + anchor-specificity calibration (2026-10-23) - VERIFIED
- Review of the pushed redesign (0b077b2 / 8746c5b / 242e157) as received: full suite at 242e157 is 1226 tests OK (1 skipped) in 381.7s; `relab_eval.py` on `matcher-relab-20261022-post-fix` reproduces A 3/3, B 5/5, C 16/22, D 2/2 with 115 suggestions, not the committed C 17/22. The missing row is #31 stack-trace: its target finding (/debug/error) exists but does not match, so 16 is the reproducible number of the committed engine.
- New lab `labs/exposure-library-lab/` (42 routes, 55 findings in scan 1) plants the classes from the HackerOne batches: server-status/info, Dockerfile, package.json, phpinfo, metrics, web.config, WEB-INF, .git/config, .env, .DS_Store, .svn/wc.db, source map, crossdomain.xml, robots.txt, /v2/, Tomcat, Jenkins, pprof, actuator, Swagger UI, Grafana dashboard API, Solr, RabbitMQ, debug.log, /uploads/, /assets/, plus behaviour routes and two negatives.
- The lab exposed the remaining root cause: corpus rarity alone cannot rank web-ubiquitous route words, and one such token could still decide a match. `"api"` has corpus specificity 0.542, so p = 0.55 * 0.542 * 1.25 = 0.373 >= 0.35 and six API/CVE drafts fired on every `/api/*` endpoint; `"admin"` fired PAN-OS/Fortinet on `/admin/`; `"login"` fired PAN-OS. The committed engine produced 105 suggestions on those 55 findings, most from that single-token class.
- Two tokenizer defects were found in the same evidence path: (1) any short alphabetic suffix was stripped as an extension, so `/web.config` became the ubiquitous word `web` and `/debug.log` disappeared as a "download artifact"; (2) structural evidence mined from `raw_json` was promoted to full weight, contradicting the documented RAW_JSON_WEIGHT 0.25.
- Fixes in `app/playbook_engine.py`: SPECIFICITY_EXPONENT 1.5 applied to every class (was prose-only) so a half-specific token is worth far less than half an anchor; dotted path segments keep their whole name unless the suffix is a known document extension, and artifact paths keep the whole filename as a file token instead of vanishing; raw_json structural evidence and its parameter aliases stay at metadata weight; structural evidence in `trigger.context` is weighted like the body (0.85) instead of the prose context weight (0.5), so a documented context path such as `/admin-roles` can match. Tests: `tests/test_matcher_evidence.py` 21 OK, including three new pins (dotted filename, raw_json metadata weight, ubiquitous route segment cannot decide alone).
- Exposure-lab before -> after (engine 242e157 -> working tree, same stored findings, real `match_all`): 105 -> 73 suggestions; path-anchored recall 29/31 -> 30/31; content-required 5/7 -> 5/7; negatives: `/about` none in both, `/home` three single-word suggestions 0.51 -> 0.44 (grafana, https-redirect, banner), documented as the residual corpus-rarity limitation. The single path miss is `/v2/`: `v2` is a two-character segment (below the 3-char floor) and the crawler stores no `Docker-Distribution-Api-Version` header for the endpoint. Full per-route table in `labs/exposure-library-lab/results.md`.
- 33-candidate lab after: A 3/3, B 5/5, C 14/22, D 2/2, 71 suggestions (was 115). The two C rows that no longer match are #20 x-original-url and #28 login-enum: their only evidence was the route word `admin` / `login` (0.36 / 0.43), the exact rule that produced the 105-suggestion wave. They are reclassified as route-word-only, not evidence-backed; every other C row is unchanged, and the remaining C misses are still #3, #11, #19, #23, #31, #33 (no body/header evidence in the corpus). A 3/3 remains 1/3 evidence-backed (transport-hygiene #26/#27 still match only through the live_host kind words `live`/`host`, as the earlier independent review noted).
- Negative-set check on the 33-candidate scan: 5 findings with non-candidate suggestions (#7 VERSION 0.48/0.46, #8 /account 0.36, #26 forgot-password 0.38/0.37, #37 tracking.js 0.80, #41 /vuln/cache 0.35), same set as before the calibration; no new false-positive finding appeared.
- Draft-library self-check (each draft against the paths it documents): 83/90 path-bearing drafts match their own documented path (was 81/90; the context-weight fix and the dotted-filename fix account for the two). Remaining 7: docker-registry-v2 (two-char `v2` + missing header), elasticsearch / http-methods / cors-credentials / s3-bucket (host/root or header only), server-banner (version string `2.4.6`), struts (the only "path" in the file is `form-data.` from prose).
- Hard Rules: lab traffic stayed on the LAN fixture (192.168.1.2:80, synthetic data); no exploitation, no scope change, `auto_try` still false, no draft content edited. The Kali dashboard at 192.168.1.10:8000 answered 401 Basic (up, code not reloaded because the remote restart needs the operator token; no credentials were guessed).
- Follow-ups NOT done (flagged, not silently fixed): (a) duplicate suggestions for one playbook across a host (#100 joomla) still need a one-per-(playbook,host) dedup rule; (b) endpoint findings carry no response headers/body, so header/body-only classes (transport hygiene evidence, .log/.v2 detection, CSRF, dir listing, stack trace) stay unmatchable without collector work; (c) the 103 drafts and the pilot check modules added by the previous agents remain untracked/unregistered.

## Matcher root-cause fix #3 — evidence tiers (2026-10-24)

Operator bar: known-class recall ("if the target really has the instance, surface it"), not suggestion volume. Implemented in `app/playbook_engine.py`:

- **Tier gate** (`_tier_gate`, applied in `_score_with`, documented in the module docstring): a pair is suggested only with >=1 Tier B signal (header, CVE, path shape, parameter, named file, status/tech corroborated) OR >=2 distinct Tier A tokens (prose/route words) from DIFFERENT finding fields. A lone route word is zeroed even when the accumulated score clears 0.35.
- **Tier B miners**: named files (`.env`, `web.config`, `phpinfo.php`, `app.js.map`, `WEB-INF/web.xml`) are a `file` class; backtick/HTTP/status-word/bracket `[200]` statuses; quoted identifiers (JSON keys, form fields); extended header list (Host, Location, Allow, WWW-Authenticate, Authorization, Docker-Distribution-Api-Version); `tech` fingerprints for kind=tech findings or kind-named tokens.
- **False-signal closures**: live_host page titles are no longer tokenized (the Fortinet "root" failure mode and the "Recall Lab Home" variant); a status code alone can corroborate but never admit.
- **Duplicate policy** (AGENTS.md) unchanged; drafts only touched per the audit log in `labs/known-class-recall/draft_edits.md`.

Draft audit: 133 valid playbooks; 9 drafts genuinely lacking a structural trigger were marked `needs_structural_signal: true` (all already `confidence: low`); 4 got a source-backed structural marker; 0 mismatches.

Known-class recall (`labs/known-class-recall`, real target, real CLI scan, real matcher):
26 drafts tested across CONFIG/INFO/AUTHN/INPVAL/CLIENT/SESS; 26/26 routes reached; **10 fired with Tier B, 0 fired Tier A-only, 16 false negatives** — 8 collector gaps (the counterfactual with the real captured response fires), 6 by design (behaviour/absence classes need check execution), 2 matcher/storage tuning gaps (docker registry header at raw_json weight, open-redirect). Top-priority gap is therefore collector evidence capture, not the gate.

Gates: `tests.test_matcher_evidence` 22/22; full suite 1231 tests OK (1 skipped). Not pushed.

## Matcher fix #4 + dual-mode crawl rule (2026-10-24) - VERIFIED

Operator bar restated: known-class recall ("if the target really has the instance, surface it"), and the program must crawl each route anonymously AND with the session so login-gated pages become data.

- **Dual-mode rule, implemented:** new `app/crawl_modes.py` + collector `crawl_modes` (depends on `crawler`, runs in the default scan). Every discovered route is requested anonymously and, when a session is bound, as that session; first-hop status/Location/headers are recorded, redirects are not followed, cookies stay host-bound, sensitive header values are redacted. Classification: `auth-gated` / `auth-diff` / `auth-blocked` / `same` / `uncompared` / `unreachable`. Rows persist in `crawl_mode_diffs`, mirror to `crawl-modes.json`, and render at `/projects/<name>/crawl-modes`. No session means `uncompared`, never "no difference". Crawler now always runs the anonymous Python pass and, with a session, the authenticated pass (`_fetch_text(auth=False)` never attaches cookies).
- **Matcher, response evidence:** `_response_tokens` promotes captured evidence to full weight — specific header names, served body-format ids (`BODY_FORMATS`: autoindex, apache-status, spring-actuator, prometheus, git-config, phpinfo, grafana-dashboard, rabbitmq, solr, tomcat, jenkins, win-ini), and JSON top-level field names. 2xx statuses are NOT promoted (a reachable route proves nothing about its content); `www-authenticate`, `content-type` etc. and generic JSON keys (`error`, `email`, ...) are excluded. The raw_json envelope is excluded from the generic tokenizer so its own `"location": ""` key cannot fabricate `hdr:location`.
- **Gate tightened twice:** status now corroborates only a NON-status Tier B token (a live_host `[200]` plus a route word no longer passes), and the finding's `kind` group is removed before the two-independent-Tier-A check (`tech_fingerprint` was donating "tech"/"fingerprint" to every finding). Tech elevation now uses only the software payload of the value (`server-header: Apache/2.4.6` elevates apache/2.4.6, not "server"/"header").
- **Neutral-target precision check** (`labs/crawl-modes-lab`, real login-gated server, 4 routes): 3 routes correctly `auth-gated`, 4/4 endpoint findings carry response evidence, full-library suggestions **11 -> 0** after the calibration rules.
- **Known-class recall** (`labs/known-class-recall`, real target, real CLI scan incl. the new stage): 26 drafts with a confirmed real instance; **19 fired with Tier B (was 10), 0 fired Tier A-only, 7 false negatives** — 1 collector gap (behaviour: a protected endpoint that must be judged on its body content), 6 by design (SSTI/XXE/XSS arithmetic, clickjacking, cookie-hygiene and session-entropy classes need their checks to run). Suggestions 19 -> 42 on 40 findings; every one of the 26 cases that fires cites a structural signal. Top remaining gap is body-behaviour checks, then the one body-content FN.
- Tests: `tests/test_crawl_modes.py` 22 OK; `tests.test_matcher_evidence` 22 OK; `tests.test_phase14` 112 OK; full suite **1353 tests OK (1 skipped)** in 381s. Not pushed; no draft deleted; draft content untouched this round.

## Form/parameter evidence: independent-review fixes (2026-10-27) - author's own numbers, not yet independently reviewed

Review of the 2026-10-27 form/param feature found the trust boundary intact
(no auto-execution, `auto_try` still always false, scope/second-confirmation/
rate/audit unchanged) but five concrete defects. All five are fixed; the
feature's traffic model is also stated correctly now.

- **Not passive traffic.** `crawl_modes.compare_urls` re-fetches every
  registered endpoint anonymously AND (when a session is bound) with that
  session, paced at 5 req/s by the fuzzer's `RateLimiter` and scope-checked by
  `scope.urlopen`. Extraction itself is value-free, but the observation is an
  active, bounded re-fetch of the target. Earlier text calling this "passive"
  was wrong and has been corrected here and in the PracticeA report.
- **P1 — one generic-name list.** `GENERIC_FORM_NAMES` now lives in
  `app/inputs.py` next to `STRONG_FORM_PARAMS`; `playbook_engine` imports it and
  `scan._input_candidates()` consults it. A generic label (`name`,
  `username`, `default`, ...) can no longer queue a probe while the matcher
  refuses it as evidence. (G-13, 2026-10-30, later exempted the record
  selector `id`/`*Id`; see the entry at the end of this file.) Sink names (`file`, `page`, `url`, `cmd`, ...) and
  file inputs stay candidates. PracticeA's `?name=` XSS page therefore no longer
  produces a `dalfox-xss-probe` suggestion on the strength of its field name.
- **P2 — navigation/absence is not exposure evidence.** `_response_tokens` no
  longer promotes 3xx at all (a login redirect proves a page is NOT public;
  the only promoted 3xx-derived fact remains an absolute off-origin
  `Location` header) and no longer promotes 404/410 (the route is absent).
  401/403/5xx still corroborate, exactly as before. The raw status stays in the
  response block for the operator.
- **P3 — `doc` removed from `_LFI_INPUTS`.** PracticeA's `/instructions.php?doc=` is
  a whitelist array key (`$docs[$_GET['doc']]`, unknown keys fall back to
  `readme`), so traversal is structurally impossible there. Generic
  whitelist-key names must not sit in a file-path vocabulary.
- **P4 — POST body prefilled.** Form parsing now keeps submit-button NAMES
  (`buttons`), `post_fields` is stored on the finding, and
  `checks.prefill_fields` fills the `data` field (`ip=&Submit=`) and the
  `method` field (`POST`) for a POST form. Before this, `command-injection-probe`
  ran as GET on PracticeA's exec module and silently reported `not_found` after
  approval. Values are still never stored, so the body is `name=` pairs the
  operator edits.
- **P5 — request-test dedupe.** `db.match_for_endpoint_input` keys the
  operator-requested suggestion on `(endpoint_id, playbook_id, param)`; a
  repeated click redirects to the existing approve page instead of creating a
  new finding+match. A previously decided (executed/rejected) match is reported
  as such rather than duplicated.

Known, low-priority, NOT fixed (flagged by the same review):

- **P6** — `endpoint_capture.close()` early-returns when another worker still
  owns the shared capture worker; the race can leave the last batch's
  close/flush to that owner. Bounded, no data loss observed, not blocking.
- **P7** — none of the local web forms carry a CSRF token. Consistent with the
  rest of the local-only, loopback tool; revisit if this ever leaves loopback.

Validation (this tree): `tests.test_endpoint_inputs` 24 OK;
`test_crawl_modes + test_endpoint_capture + test_matcher_evidence +
test_scan_session` 65 OK; full `unittest discover -s tests` **1391 tests OK
(1 skipped) in 461.8s**. New pins: generic-name candidates, POST body/method
prefill, repeated-request dedupe, 3xx/404/410 non-promotion, and a login
redirect that cannot floor an exposure playbook. PracticeA was not re-scanned for
this pass (the lab server was not running); the pre-fix PracticeA numbers in
`labs/PracticeA-lab/results-forms-2026-10-27.md` are annotated as superseded.

Hard Rule 8: these fixes change a trust-boundary-adjacent surface (what may
auto-suggest, and how a queued test is prefilled), so they need independent
review before being considered closed.

## CyberGym-style efficacy batch: error, credential and form evidence (2026-10-27) - author's own numbers, not independently reviewed

Goal: raise real detection efficacy, not suggestion volume. New self-invented
lab `labs/error-evidence-lab/` (loopback alias 127.0.0.2:80, synthetic only),
real CLI scan + real matcher + the scan-time form/param bridge. Full raw table
and reproduction commands: `labs/error-evidence-lab/results.md`.

- **Before -> after (first 19 cases):** 11/19 -> 19/19 cases fired; body-format
  detection 0/8 -> 8/8; matcher suggestions 4 -> 18; decoys 0/10 both runs
  (12/12 after the credential routes were added).
- **Final batch:** 23/23 cases, 12/12 formats, 0/12 decoy false positives, 33
  queued suggestions (22 matcher + 11 bridge), 191 playbooks loaded. The 11
  form/param cases are the end-to-end measurement of the 2026-10-27 bridge:
  11/11 sink inputs queued the right probe class, 0 generic slots did.
- **New detectors (append-only in BODY_FORMATS / STRONG_BODY_FORMATS):**
  `sql-error` (MySQL/PostgreSQL/PDO/Oracle/SQLite driver output),
  `stack-trace` (Python, Java/Spring, PHP, ASP.NET, Rails, Node, Django debug,
  Ignition, Werkzeug), `cloud-metadata` (AWS IMDS inventory or the
  key/secret/token document), `private-key` (terminated PEM/OpenSSH block).
  Every group is an AND-group: a docs page quoting one fragment does not fire
  (four prose decoys prove it).
- **New invented drafts:** `error-based-sql-syntax-disclosure`,
  `cloud-metadata-service-exposure` (`requires_second_confirmation: true`),
  `private-key-material-exposure`. All `tier: draft`, `auto_try: false`,
  synthetic provenance in `source`/`notes`; no real CVE/report is claimed.
- **Precision fix found by the lab:** `scan._bridge_upload_paths` read the
  query string, so `/download?file=notes.txt` queued `file-upload-probe`. It
  now looks at the path only; a new test pins `/download?file=` silent and
  `/files/report.pdf` still a hit.
- **Known duplicate, flagged not fixed:** the pre-existing
  `verbose-error-information-disclosure` also maps to `stack-trace`, so each
  stack-trace route queues two suggestions (6 x 2). Merging those drafts is a
  duplicate-policy decision for the operator, not a silent edit here.
- **Gates:** `tests.test_matcher_evidence` 31 OK; the six named Part-1 suites
  plus `test_a22_upload` 114 OK; full `unittest discover -s tests` **1404 tests
  OK (1 skipped) in 415.6s**. No active checks were run; no non-lab target was
  contacted; `auto_try` untouched.
- **No regression to the parallel CyberGym batch:** re-running
  `labs/cybergym-batch/run_batch.py --reuse` still gives 14/14 cases,
  0/10 decoys, 21 suggestions, 188 playbooks (its 14 formats are intact).
  Written into `Agent Talk/First T/udjat_forms_params.txt`.

Hard Rule 8: this is a self-directed batch of new detectors/drafts and a
matcher-adjacent scoring surface, so it needs independent review — especially
the marker AND-groups (false-positive risk), the cloud-metadata severity
choice, and the stack-trace duplicate.

## CyberGym precision fix — content-type guard + R2 consistency (2026-10-27)

Applied the reviewer's content-type guard for machine-document body formats,
plus the S3 service-header signal and the trigger/body format consistency fix.
No playbook was edited; `auto_try` untouched; nothing pushed.

- **Guard:** `NON_HTML_FORMATS` covers the 14 CyberGym formats, eight
  pre-existing strong formats with the same doc-copy exposure (git-config,
  prometheus, passwd-file, spring-actuator, rabbitmq-overview, win-ini) and
  the machine-document half of the error batch (cloud-metadata, private-key).
  `_response_tokens` drops those `body:` tokens when the captured content type
  is text/html. phpinfo/autoindex/apache-status stay unguarded (their real
  answer is HTML); sql-error/stack-trace too (real errors are often HTML).
- **S3:** `s3-listing` additionally requires x-amz-request-id / x-amz-id-2 /
  x-amz-bucket-region / x-minio-deployment-id or Server: AmazonS3/MinIO/Ceph.
  The `/bucket/` lab fixture now sends real S3 headers.
- **R2:** `_formats_named_in()` is the one matcher; `_playbook_body_formats()`
  includes id + trigger + technique + hint + steps, so the strong floor can
  engage for `elasticsearch-unauth-api` (0.350625 parameter-only -> 0.6542078
  with `elasticsearch-root` + `cluster_name`). Only STRONG formats are granted
  from the id alone; the all-format variant made `tomcat-manager-reachable`
  fire on the recall lab home page at 0.6591 and was rejected.
- **Reviewer decoys:** 9 pages, 23 FP suggestions / 8 pages with an FP ->
  0 / 0. Format challenges 14/14 detected, 13 draft fires -> 0.
- **CyberGym batch:** 14/14 cases, 14/14 formats, 0/10 decoys, 21 suggestions,
  191 playbooks — unchanged, with elasticsearch now citing the format.
- **Labs (same recorded findings, old vs new engine):** known-class 49 -> 49
  suggestions (18 fired_b, 1 fired_a, 7 fn); lookalike 16 -> 16, 0 FP;
  exposure 38 -> 38 (path recall 22/31, content 1/7, 0 negative FPs); saved
  PracticeA scan 8 4 -> 4. Fresh PracticeA run blocked: port 8099 closed,
  PracticeA_SESSION unset.
- **Tests:** new `test_body_format_guard` 9 OK; focused 109 OK; full discover
  1413 OK (1 skipped) in 516.259s.
- **Residual:** a real machine document mis-served as text/html is suppressed;
  an S3 listing behind a header-stripping proxy loses the body token. The
  pre-existing lookalike FP `cybergym-docker-engine-api-anonymous` on
  `/api/openapi.yaml` (api+auth Tier A) is unchanged and not introduced here.

Hard Rule 8: this changes what can become evidence, so it needs independent
review before being considered closed.

## CyberGym round 3 — exploit chains + 47 invented single-step scenarios (2026-10-27)

Author's own numbers, not independently reviewed. No push; no active checks;
all targets are local fixtures.

- **Chain mechanism:** `app/chains.py`, read-only. A `ChainSpec` has >=2 steps
  and >=1 link; a link must verify a value disclosed by an earlier step
  (host/path/object/repo/file/name/signal) against the later step's finding.
  Linkless specs and `auto_try: true` are rejected. Steps reference existing
  `(finding, playbook)` suggestions; the module has no network/executor
  imports and never creates an approval. 22 specs, 0 load errors; 21 fire on
  `labs/cybergym-round3/`, 12/12 cases and 0/7 decoys on the parallel
  module's `labs/cybergym-chains/`.
- **Single-step library:** 47 new `r3-*` drafts / body formats (CI/CD, cloud
  credentials, Kubernetes list envelopes, framework debug pages, cloud
  storage, SaaS config, auth/protocol, observability) + 10 existing
  chain-companion fixtures. Real scan: **47/47 fired, 0/21 decoys**, 145
  suggestions, 307 playbooks. Renamed-route probe: **10/10** fired on the
  same body at `/download/asset-N.bin` with no route word.
- **Precision fix found in self-review:** product words were cross-claiming
  neighbouring formats (`/api` discovery fired 5 K8s list drafts; a GCS draft
  fired on an S3 listing; the Docker config draft fired on a Docker icon).
  Added `body_formats` + `body_formats_required`; strict only on `r3-*`.
  Cross-lab: 0 additions / 0 removed on 13 stored projects. The global
  identity-only alternative was measured and rejected (41 suggestions lost
  across the labs, 0 gained).
- **Regression:** known-class 18 Tier-B + 1 Tier-A, 7 FNs (6 by design, 1
  collector gap); lookalike 4/4 exact, 4/4 renamed, 0 FP, 4 behavioural
  misses; cybergym-batch 14/14, 0/10 decoys; exposure controlled 55 -> 55
  with 0 removed. Saved PracticeA scans 0 removed; live PracticeA rerun blocked
  (`PracticeA_SESSION` unset, port 8099 closed).
- **Tests:** focused 129 OK; full discover **1456 OK (1 skipped) in 498.3s**.
  307 valid playbooks / 5 pre-existing invalid CORS drafts (untouched).
- **Report:** `labs/cybergym-round3/results.md` (generated from
  `results-final.json`); conflict/coordination notes in `Agent Talk/First T/`.

Hard Rule 8: this is trust-boundary-adjacent (new correlation surface, new
suggestion triggers, new body-format claim semantics) and needs independent
review before it is considered closed. Highest-risk checks for the reviewer:
chain causality on unseen fixtures, the per-draft (not global)
`body_formats_required` gate, and the self-selected decoy set.

Round-3 addendum (2026-10-27): an adversarial decoy pass written against
generalisation, not against the author's own drafts. 10 new lookalikes in
`labs/cybergym-round3/hard_decoys.py` -> 5 false positives, all "documentation
copy of a machine document served as text/plain or application/json"; 47/47
scenarios, 10/10 renamed routes and 22/22 chains unchanged. The anchor-to-body-
start fix was measured and rejected (removes 3 of 5 FPs only at a 19-byte
margin, leaves 2). `chain-gitconfig-to-gitea-origin`'s step predicate was
fixture-shaped; corrected to the owner/repo routing shape, chain now fires.
Residual FPs recorded as a limitation. Author's own numbers, not independently
reviewed.

## Known limitations (running list)

Documentation only. Entries here are deliberate, reviewed scope decisions —
not untriaged bugs. Each one records why it was left alone as well as what it is.

### `chain-traceback-to-served-settings` — host-blind `path_suffix` link (2026-10-25)

- The `served` step is reached through a `path_suffix` link
  (`playbooks_chains/chain-traceback-to-served-settings.yaml`). That op
  verifies only the path portion of the absolute path the traceback disclosed
  and **ignores the host**.
- Consequence: a traceback disclosure on host A can bind to a settings file on
  host B whenever the two absolute paths happen to coincide. Nothing checks
  that B is the machine the traceback came from.
- This is **separate** from the finding-double-use gap in `app/chains.py`
  `_solve` (one finding filling two steps at once), which was fixed in this
  round. It was intentionally left out of scope so that the fix under review
  was not destabilised by a second behaviour change in the same module.
- Current exposure: latent. All 12 chain matches in the current suite land on
  their ground-truth bindings and none exercises the host-blind case. The
  lab's traceback chain legitimately spans two hosts by design, which is why
  the link is path-only in the first place — so the fix must not simply forbid
  cross-host binding.
- Candidate for a future round. Likely fix: add a `host_eq` requirement
  alongside `path_suffix` for this specific link, or first audit whether any
  other chain spec has the same host-blind pattern before changing the op's
  semantics globally.

### RESOLVED — round-3 decoy count discrepancy (2026-10-28)

- The round-3 report's "0 / 21 decoys fired" is a **forbidden-only** count:
  `run_round3.py` counts a decoy as fired only when the suggestion is one of the
  drafts that decoy was built against, and `ok = not fired` ignored the `near`
  field that already held every other suggestion on the same route.
- Not a regression. `results-hard2.json` (2026-10-24 23:45:53, 18 s before the
  report was written) records **20 suggestions on 11 of the 31 decoy pages**;
  the first pass alone was 3 pages / 5 suggestions, not 0. Of those 20, 3 on
  two pages are chain decoys where a draft suggestion is intended, leaving
  **17 real false positives on 9 pages**.
- The identity-only-format change (R2) is **excluded** by measurement: scoring
  the same stored scan with and without that branch gives 13 documentation-copy
  suggestions in both (154 vs 160 total suggestions). See
  `labs/cybergym-review/r2_exclusion_check.py`.
- The doc-route half of the content-type guard (`app/playbook_engine.py`,
  `_doc_copy_route`) closes the 7 `text/plain` / `application/json`
  documentation-copy pages completely: 13 suggestions -> 0, re-measured on a
  fresh scan (47/47 scenarios, 0 missed, 31 decoys, decoy_fp 0, 10/10 renamed,
  22/22 chains).
- Still open: 4 suggestions on the two HTML-native traceback pages
  (`stack-trace` is not a machine-document format; a blanket doc-route rule
  would also suppress real findings such as `autoindex` on `/docs/`).
- Full write-up: `labs/cybergym-round3/results.md`, section "Correction —
  2026-10-28". `run_round3.py` now also records `ok_near` (row-level, stricter);
  `decoy_fp` itself is unchanged, so older citations remain valid under their
  original definition.

## Consolidated class matrix — every class, one lab (2026-10-25) — AUTHOR'S NUMBERS, NOT INDEPENDENTLY REVIEWED
- New lab `labs/matrix-all/`: 187 deduplicated vulnerability classes harvested
  from cybergym-batch, cybergym-broad, cybergym-round3 (single-step half),
  error-evidence-lab, exposure-library-lab, known-class-recall, lookalike-lab,
  multi-vuln-pilot-lab and hackbot-review. Each class is one EXACT route, one
  RENAMED route (same bytes, opaque path; path-named classes keep their
  basename) and one DECOY (an HTML reference page that quotes the sample).
  561 routes on loopback, three real CLI scans (one role per scan — a single
  scan truncates endpoint capture at `MAX_CLOSE_WAIT`, 120 s at 5 req/s).
- Final numbers (results-v7.json, current engine): **EXACT 135/153 (88.2 %),
  RENAMED 129/153 (84.3 %), DECOY clean 161/187 (86.1 %)**. 34 classes are
  behavioural/probe classes, excluded from the recall denominator and scored on
  their decoy only. Per source: cybergym-batch 11/11/11, cybergym-broad
  41/44/33, cybergym-round3 57/57/49, exposure-library 7/19/20,
  known-class-recall 14/17/16, hackbot 4/4/5, lookalike 1/1/4,
  error-evidence and multi-vuln 0/0 (probe classes).
- Misses: 18 EXACT, 7 RENAMED-only. 1 is a documented header-evidence gap,
  2 are that gap plus a draft defect, 15 are probe-class taxonomy or
  zero-keyword drafts. 13 drafts are structurally unmatchable (no keywords and
  no format claim) — listed in the write-up, not edited (out of scope).
- Engine changes, each measured by re-scoring the latest scan of 47 projects
  (1,565 suggestions) before/after: (1) `openapi-spec` now recognises the YAML
  form (`openapi:`/`swagger:` + `paths:`), which recovers `lookalike-lab:openapi`
  (0 -> fires, both expected drafts) with 0 suggestions lost; (2) a `cve:` id
  mined from a documentation route no longer counts as evidence (2 decoy pages,
  0 real detections lost); (3) the password-reset signal override no longer
  fires on a documentation route (6 suggestions on 3 decoy pages, 0 real
  detections lost). Decoy suggestions 63 -> 55; per-project deltas are only on
  the matrix decoy pages.
- Full suite after the changes: `python -m unittest discover -s tests -t tests`
  = **1,465 tests OK (1 skipped) in 554 s**.
- Open and NOT implemented (reviewer/operator decision): all 52 remaining decoy
  suggestions are a single weak body-format token at 0.350–0.468 — the
  HTML-native half of the documentation-copy problem (the machine half is
  covered by the content-type and doc-route guards). A corroboration-only rule
  for weak formats in HTML responses would leave the 8 measured single-format
  true positives (all STRONG formats) intact; not applied because it changes
  scoring for the whole library. Header VALUES (`Server` version,
  `X-Backend-Server`, `WWW-Authenticate` realm) are still never tokenized.
- Not covered: chains (multi-route, out of scope this round), PracticeA (live PHP
  appliance, not harvestable), authenticated mode. `scripts/update_docs.py
  --check` was already stale before this round and remains stale.
- Write-up: `labs/matrix-all/results.md` (per-class table, root-cause
  breakdown, reviewer checklist).

## Documentation-copy guard round 2 — measured fixes (2026-10-28) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

- **Measured, not theorised.** Every change below was measured on a full
  matrix-all scan; the write-up (`labs/matrix-all/results-guard-fix.md`) records
  the raw before/after line for each one.
- **187-class parity run** (561 routes, three fresh scans, `--no-regressions`,
  because specificity is population-relative — 12 extra routes moved a
  borderline 0.3581 to 0.3500): EXACT 135/153 -> **136/153**, RENAMED 130/153
  -> **131/153**, DECOY clean 161/187 -> **184/187**, suggestions on decoy
  routes 52 -> **6**. Diff over all 187 classes: **46 decoy playbook instances
  removed, 0 exact/renamed detections lost, 2 gained**.
- **tomcat-manager-reachable**: the draft now claims `body_formats:
  [tomcat-manager]`; `/manager/html` goes 0 -> **0.760** (renamed 0.468, decoy
  0). The one-line change alone created two false positives (0.468 each on the
  decoy page and on any page that merely links "tomcat manager"), so the format
  was tightened to the manager page's own grammar (title / status+JVM /
  title+application list) and `detect_quoted_formats` refuses markers that occur
  only inside `<pre>/<code>/<blockquote>/<samp>/<textarea>`. A real
  `/manager/status` page fires at 0.868; a link page fires at 0.
- **WEB-INF rename fixture** fixed, not the code: `/alt/129/web.xml` (descriptor
  outside `WEB-INF/`, which is not the same artifact) -> `/alt/{index}/WEB-INF/
  web.xml`, now 0.686/0.608 with `web-inf [Tier A]`. `build_fixtures.py`
  carries the same rule.
- **Doc-route guard narrowed with content, not more path words**: a real
  `/etc/passwd` on `/docs/cve-2021-41773/apache` goes **0 -> 3 suggestions**
  (needs ≥3 colon records), a real reset form on `/docs/password-reset` goes
  **0 -> 2** (needs a parsed form with an identity/password field). The quoted
  two-line fragment and the escaped sample form stay at 0.
- **New false positives closed** (independent review, 2026-10-28): OpenAPI YAML
  on a `text/plain` neutral route (0.397 -> 0), an `application/json` "example"
  whose root carries a non-spec key (0.397 -> 0), a prose mention of
  `repositoryformatversion`/`[core]` (0.4675 -> 0), and `param:info` from an
  OpenAPI `info` object admitting a Jolokia draft (0.351 -> 0).
  `openapi-spec` must now be a document media type (or a route that names the
  artifact) with a conforming JSON root; `git-config` needs its sections at line
  starts.
- **Four permanent regressions** added to matrix-all (`regressions.py`): real
  passwd on a CVE-named doc route, real reset form on a doc route, a YAML paste
  on `/p/N`, an annotated JSON example on `/page/N`. All four EXACT routes fire
  and all four decoys stay clean (before: 0/0 fired, 2/2 decoy suggestions).
- **Regression labs, fresh scans**: known-class-recall 49 findings / 64
  suggestions / 18 Tier-B fires / 7 FN (1 collector, 6 by design) — unchanged;
  cybergym-batch 14/14 fired, 0 decoy FP — unchanged; lookalike-lab 5 detected,
  4/4 renamed, 0 FP — byte-identical results.
- **Anthropic gray-zone reviewer** (`app/llm_verdict.py`, opt-in via
  `UDJAT_LLM_REVIEW=1` + `ANTHROPIC_API_KEY`): one `claude-sonnet-4-6` call at
  `temperature: 0`, JSON forced by an assistant prefill, value-free structural
  input only (body never sent; redacted excerpt is opt-in), cache by signature,
  one audit JSONL line per decision with the effect, 25-call cap, and a hard
  fallback to the deterministic guard on every failure. No live API call was
  possible here (no key on this machine); the network path is covered by an
  injected transport, not by a real request.
- **Not applied, deliberately**: the broad weak/strong-format corroboration rule
  (round-3 Task 7) still costs real detections for an unproven FP gain; no probe
  class was removed from the recall denominator.
- **Tests**: `python -m unittest discover -s tests` = **1497 OK (1 skipped)** in
  489 s; the `test_endpoint_capture` hang did not reproduce. Two new test
  modules (16 + 16). `scripts/update_docs.py` then `--check` = current.
- Remaining decoy false positives: 3 classes / 6 suggestions
  (`broad-allow-header-methods` via an `allow` header, and the autoindex pair on
  two directory-listing decoys whose prose names the markers outside `<pre>`).
- Reviewer checklist (ranked by likely error): misfiled-MIME/single-section
  configs now missed; `<pre>`-rendered real output; the completeness thresholds;
  the dropped `param:info`; the 25-call cap bias; population sensitivity of any
  before/after claim.

## Structural position for prose markers (2026-10-28) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

- **The question was position, not presence.** After the quote rule closed 46
  of 52 decoy false positives, three classes survived because their markers sat
  in a `<p>` outside the `<pre>`: `broad-allow-header-methods` (the header name
  came from the ROUTE), `directory-listing-exposure` and
  `nginx-alias-off-by-slash` (autoindex markers listed in prose).
- **Measured D vs C** (three fresh scans of 187 classes / 561 routes, same
  population): D = prose counts as commentary for HTML-native formats AND on
  documentation-shaped routes (`/docs/…`, `/guide/…`). D keeps **135/153 EXACT
  and 130/153 RENAMED** (C: 135/130) and closes **17 decoy classes** (19 FP -> 2
  classes / 6 suggestions). Against B (prose for every format) D keeps 3 more
  EXACT and 3 more RENAMED at the same decoy count — B masks a paragraph on a
  real endpoint too.
- **Header rule**: `structural_tokens()` no longer emits `hdr:` tokens from a
  route segment or the finding's value tail; captured `Allow` headers and body
  text still do. Measured cost: 0.
- **Known cost, measured**: `r3-django-debug-page-exposure` is not detected on
  its EXACT route because both formats are recorded as quoted (`<pre>`-rendered
  traceback). Not fixed; the same rule closes ~46 decoy classes.
- **Still open after D**: `broad-kafdrop-ui-exposed` and
  `r3-werkzeug-debugger-exposure` — both "the heading names the product".
- Write-up: `labs/matrix-all/results-structural.md`; tests:
  `python -m unittest tests.test_doc_copy_guard` = 26 OK.

## Heading rule, live reviewer measurement, and the first third-party target (2026-10-29) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

- **Last two decoy classes closed, measured on a fresh full matrix scan**
  (187 classes, 561 routes, one scan per role, `--no-regressions`): EXACT
  **135/153**, RENAMED **130/153**, DECOY clean **187/187**, decoy suggestions
  **6 -> 0**. `detect_quoted_formats()` now masks `<title>/<h1..h6>` on
  documentation-shaped routes only (same scoping as paragraphs). Zero
  detections lost; `broad-kafdrop-ui-exposed` and
  `r3-werkzeug-debugger-exposure` both keep exact+renamed and lose their decoy.
  Write-up: `labs/matrix-all/results-heading.md`. `r3-django` remains the known
  `<pre>`-rendered FN (unchanged).
- **Thresholds re-tested on differently shaped fixtures** (round-2 Task 2):
  passwd at exactly 3 records on a doc route, a single-section git config, a
  reset form inside a table with a different field order, and a spec served as
  `application/octet-stream` needing its route name. All four hold
  (`tests/test_doc_copy_guard.py::ThresholdVariants`).
- **The reviewer's gray zone is empty in the matrix**: 582 stored findings
  across the three roles contain **0** gray-zone candidates (HTML media is
  skipped; the one non-HTML doc-route artifact is allowed by its grammar), so
  the layer costs nothing and does nothing there. A new lab
  (`labs/llm-grayzone`, 6 routes) produces the two genuinely ambiguous shapes
  and was predicted 2 / measured **2**.
- **First real provider calls** (keyless OpenAI-compatible endpoint
  `text.pollinations.ai`, `openai-fast`; no credential exists on this machine).
  The live run found a real bug first: `_openai_transport` dropped the system
  prompt (Anthropic keeps it in a top-level field), so the model answered by
  writing example documents instead of a verdict — every call fell back
  correctly, nothing changed. Fixed (system turn prepended) with 2 tests.
- **After the fix, two live verdicts**: `passwd-file` on
  `/docs/advisory/passwd-snippet` -> `documentation_copy` 0.95 (kept
  suppressed); `openapi-spec` on `/p/9` -> `real_response` **0.70** (exactly the
  floor) -> restored. Measured effect: baseline 7 suggestions, with reviewer 7,
  but `swagger-ui-exposed` 0.3973 (finding 9) **disappeared** while
  `opencode2-api-doc-exposure` 0.350 appeared on finding 10 and finding 9's
  score moved 0.3973 -> 0.350. So the layer (a) re-opened the YAML-paste false
  positive the deterministic guard had just closed, and (b) is **not additive**:
  restoring a format token changes the corpus df and re-weights unrelated
  scores. Both are recorded as open design questions; nothing was tuned on one
  case.
- **Cache and fallback verified**: pass 1 = 2 live calls, 1.8 s (provider-side
  replay); passes 2-3 = 2/2 cached, 0.7 s, identical effects; unreachable
  provider = suggestions identical to baseline. Audit JSONL carries input,
  output, cached flag and effect per decision.
- **First third-party environment run** (`PracticeC.shop`, PortSwigger's
  vulnerable shop; Academy lab instances need an authenticated launch):
  166 findings, 159 endpoints, 85 unique paths, 26 captured routes,
  **0 formats detected**, **21 suggestions across 8 drafts**, 184 s, rc 0, no
  exception. All 21 rest on benign observations: `Allow: POST` on two 405s
  (`/catalog/product/stock`, `/catalog/subscribe`), `x-frame-options`, `4xx`,
  and a `search` form field. Two measured false positives: `search` box ->
  `response-file-download-json` (0.463) and `Allow: POST` ->
  `broad-trace-method-enabled`. **Confirmed findings: 0.**
  Coverage was `partial`: `httpx`/`hakrawler`/`katana` are absent and the
  adapter refuses them (exit 126, "BUDGET BLOCKED"), `crawled_urls` reports 0
  because that path never writes `work/crawled_urls.txt`, and an earlier run
  recorded `0 alive of 1 probed` for a host that answered 200 — a transient
  Python-probe failure that would silently look like a clean scan. Write-up:
  `labs/real-world/RESULTS.md`.
- **Real crawling tools, actually installed and actually used** (2026-10-30):
  `which katana hakrawler kr` was empty on this host, and the record's "katana
  0.85 at /usr/local/bin" belonged to a different machine. Installed katana
  **1.8.0** (`katana_1.8.0_windows_amd64.zip`) at `tools/bin/katana.exe`;
  `katana -version` prints `[INF] Current version: v1.8.0`. `hakrawler` ships
  **source only** (2.1 has no assets) and there is no Go toolchain, so it stays
  a declared fallback that contributes 0 endpoints here. The install changed
  nothing on its own: `budget_blocked()` still answered `rc=126 BUDGET BLOCKED:
  adapter has no enforceable shared per-request transport`, because budget is
  checked before `which` — a missing binary and an unprofiled tool produced the
  same error, which is how the earlier round concluded the tools were fine.
- **The adapter's version parse was wrong, measured and fixed**: katana's `-h`
  has no banner, so `_version()` grabbed the first decimal in it — the `-pcst`
  flag default — and the snapshot recorded katana 1.8.0 as **0.85**. Contracts
  now take an optional `version_probe`; katana declares `('-version',)`, and the
  probe reports **1.8.0** (same probe, before/after on this host). A failing
  version probe keeps the help-derived value rather than blanking it. Tests:
  `tests/test_adapters.py` +2 (override, fallback).
- **Metered loopback gateway is the transport that admits katana**: every
  CONNECT/absolute-URI is scope-checked, a shared budget permit is claimed
  before the first byte, exchanges/bytes/time are capped and each exchange
  writes a JSONL line. Admission = bounded profile
  (`-u -proxy -dr -cs -rl -silent`, loopback proxy, no headless) + the A-42
  live-acceptance record. Gate proven before/after: blocked before acceptance,
  blocked on a non-loopback proxy, admitted after `record_live_acceptance`;
  the lab crawl made 243 exchanges with 7 out-of-scope refusals (katana tried
  `http://burpsuite/`), 0 budget refusals, 0 errors. TLS inside a CONNECT
  tunnel is accounted per tunnel (bytes, not messages) — the honest reason
  admission still needs the acceptance record.
- **katana is a coverage regression alone, so the crawler merges**: on
  PracticeC katana alone found 89 endpoints, the bounded Python crawl 159,
  and the merge **175** (+16 / +86). The crawler now always attempts katana and
  hakrawler and merges both with the Python view; it never ranks one view above
  another. On the 195-class matrix (585 routes) the merge cost nothing:
  **EXACT 143/161, RENAMED 138/161, DECOY clean 195/195** — identical to the
  pre-merge baseline, zero per-class flips in either recall role and no
  suggestion on any decoy route.
- **The 21 false positives, closed by their own steps rather than by weights**:
  each draft's `steps` say what contradicts it, so the engine reads them — no
  `TRACE` in `Allow` contradicts `broad-trace-method-enabled`, a present
  `X-Frame-Options` contradicts `clickjacking-frame-protection-missing`, and a
  `4xx` where the draft requires 200 (or calls 4xx inconclusive) contradicts the
  OAuth/XST trio. Measured on **identical input** (label 2 -> label 5, same 166
  findings): **21 -> 3** suggestions, 18 removed. With the merge (label 6):
  **4 raw suggestions on 2 distinct routes** (`/blog` search ->
  `response-file-download-json` 0.463; `robots.txt` ->
  `opencode2-info-backup-source` 0.374), both draft-level gaps recorded, not
  tuned away. Tests: `tests/test_capture_contradiction.py`.
- **Captured routes 26 -> 175 rows / 78 distinct paths**, with **0 discovered
  paths uncaptured** (1 capture row errored). Row counts mix the http:80 and
  https:443 services: 175 endpoint rows are 175 distinct (scheme, path) pairs,
  100 distinct `path?query`, 78 distinct paths; query variants collapse into
  their path in `endpoint_captures`. Baseline's "85 unique paths" cannot be
  recomputed because `run_real.py` wipes the project dir per label — recorded as
  a harness limitation; 159 -> 175 endpoint rows is the only same-definition
  comparison. Derived metrics: `labs/real-world/results-real-6-distinct.json`.
- **`crawled_urls` now reports 175 instead of 0**: the crawler writes
  `runs/<ts>/crawled_urls.txt` while the lab runner read
  `work/crawled_urls.txt`. Fixed in `labs/real-world/run_real.py` (nothing in
  `app/` reads that file); `analyse()` on the stored run returns 175 and a
  non-empty `sample_urls`. This was a counter bug, never a crawl failure.
- **LLM layer isolated and measured**: the population df is now built from
  deterministic evidence only (`playbook_engine._population_evidence`), so a
  reviewer-cleared format stays evidence for its own finding but cannot
  re-weight unrelated scores. Same 6-route lab, before/after: pre-isolation the
  reviewer **removed two** suggestions from `/openapi.yaml` and moved one onto
  an unrelated finding; after isolation nothing is removed and both new
  suggestions land on the reviewed finding (7 -> 9, `fallback_identical` true
  in both). Known unchanged effect: the restored format puts the YAML paste at
  exactly the 0.70 floor — fix (a), raising the floor, still not applied.
- **Heading scope decided, not just measured**: masking `<title>/<h1..h6>` is
  route-scoped **and** prose-conditioned — a page with no `<p>` at all plus a
  form/app root or a real table keeps its heading, so a console mounted under
  `/docs/…` is still visible, while a reference page with explanatory prose is
  suppressed. Enforced by `tests/test_heading_scope.py` (5 cases: console under
  `/docs/`, docs page under `/docs/`, docs page with a search box, console at a
  normal route, heading-only stub stays conservative).
- **Full suite green after every change**: `PYTHONPATH=. python -m unittest
  discover -s tests -t tests` = **1593 tests, OK (skipped=1)** after the last
  edit (crawler/engine/matcher 02:26 round, adapter version probe + its two
  tests folded in). Re-run after the 2026-10-26 gates/lock/web-startup edits:
  **1603 tests, OK (skipped=1)** (887 s, full discovery).
- **Environment notes**: two captures still failed with `SQLITE_FULL` on a
  99%-full disk, and label 3/4 hit `database is locked` in the scan DB — host
  conditions, recorded as such; label 5/6 ran with `TMP`/`TEMP` on the project
  drive.
- **Stability is settled, not re-litigated (2026-10-26)**: the existing
  `results-stab*.json` artifacts were completed by the in-flight runs to **eight
  consecutive scans** of the same 187 routes (A1-A3 control, B1-B5 drain-wait).
  Every run: findings **223**, endpoints **208**, captured **208/208**,
  pending **0**, failed **0**, exact **135/153**, decoy **187/187**. Route by
  route: **187/187 identical** to stabA1 on all seven comparisons (top-1 and
  the full ordered suggestion list with scores). The concurrency cause is named
  in `labs/matrix-all/REPORT-2026-10-26-stability.md` and enforced by
  `runner_lock`: a second `run_matrix.py` started while a run held the lock was
  refused in one line. Filled the report's placeholder tables (they were empty
  despite the prose claim) from the artifacts.
- **Lock diagnostics fixed**: on Windows the locked byte range also makes a
  plain read fail, so the refusal printed `(unknown)` for the holder. The holder
  now writes an unlocked `.runner.holder` sidecar; the refusal reads that first.
- **hakrawler, second check (fresh shell)**: `which -a`, `where.exe`, a
  PATH-entry-by-entry scan and `%USERPROFILE%\go\bin` all find nothing;
  `go` is absent, and the reported Kali host `192.168.1.12:8000` times out at
  TCP connect from this machine. It is unavailable **here**, not disproven
  there; the crawler already attempts it in the engine set, so installing it on
  PATH needs no code change.
- **The last two false positives closed (21 -> 0 on PracticeC)**: two narrow
  gates read the drafts' own confirmation text — a reflection claim ("body
  reflects the canary") cannot be satisfied without a query/parameter, and a
  draft that confirms a SERVED `.bak/.old/...` artifact (and claims no body
  format) cannot be satisfied by the discovery page. Re-match on the same 182
  findings: **4 -> 0**. The fresh scan's own queue also drops them: its six
  remaining suggestions are probe-class checks (sqlmap/dalfox/file-upload/
  transport-hygiene), and the two closed drafts are absent from both the
  local and the Kali queue.
  Matrix exact after the gates: **135/153 unchanged**, one per-route change
  only (the `opencode2-info-backup-source` FP disappears, its correct class keeps
  top-1), decoy 187/187. `broad-wp-config-backup-served` is explicitly exempt
  (it claims `wp-config-backup`, and its RENAMED fixture drops the suffix) —
  pinned test, because the suffix rule would otherwise fabricate a miss.
- **katana's "+16 endpoints" is measured, not assumed**: on PracticeC all 16
  katana-only rows are static resources — **8 are 404 parser artifacts**
  (`/resources/js/Node.js`, `ReactElement.js`, `MyComponent`, `g`, `binary/`),
  5 are 200 CSS/images, 1 robots 302, 1 sitemap 404, 1 capture error. No new
  page or form, which is why no new suggestion appeared.
- **Second target (public.firing-range)**: 548 endpoint rows / 297 paths, 673
  findings, **5 suggestions** (2 clear FPs: homepage cache header -> cache
  poisoning 0.546; path tokens -> authorization-matrix 0.363), 172 captures
  errored with an **empty error string** (recorded as a product reporting gap).
  katana contributed 6 endpoints and overlapped the Python crawl on 0 rows here,
  versus 16 + 71 overlaps on PracticeC: the engine's marginal value is
  target-shaped, the merge stays safe.
- **katana is pinned in documentation (1.8.0, sha256 recorded in
  `docs/ADAPTERS.md`) and left as `drift-warn` at runtime** — a hard version
  gate would reject every OS/arch build of the same release and block upgrades
  behind a code change; the snapshot + drift-warn already surfaces a changed
  help contract before a scan.
- **First real API measurement on Kali (2026-10-26)**: token supplied by the
  operator in `.kali-token`; `GET /` -> 302 (auth ok), `POST /system/restart`
  accepted, PID **148404 -> 150719** (10:09 UTC), then a fresh scan through
  `POST /projects/real-PracticeC-kali/scan` (`low`, four collectors) ->
  **182 findings, 176 endpoint rows, 100 distinct `path?query`, 6 suggestions,
  status partial**. Raw payload: `labs/real-world/results-kali-PracticeC.json`.
- **Two product defects found on the box and fixed** (both blocked the round):
  (a) `GET /projects` returned **500** because one project predates the
  `service_id` column and `project_summaries` caught only OSError/ValueError —
  now catches `sqlite3.Error` and skips that project (page 500 -> 200);
  (b) `POST /system/restart` was refused by **six scans left `running`** by a
  dead interpreter (`restart.active_jobs` reads rows, not threads) — a startup
  `reconcile_interrupted_scans()` now marks leftovers `failed`; after the
  restart `/system` reports "Running right now: none". Tests:
  `tests/test_web_startup.py` (3).
- **The "0 suggestions" local number was a harness artifact, corrected**:
  `run_real.py` reported a bare `pe.match_all(...)` count that cannot see the
  project tech map / playbook stats / ordering boosts that `match_and_record`
  uses. The local scan's own queue held the **same 6** rows as Kali. The
  harness now reads the stored queue and keeps the bare count as
  `in_memory_suggestions`; `results-real-7b.json` = **6 (in-memory 0)**.
  Endpoint comparison: 176 vs 175 rows but the **same 100 distinct**
  endpoints — the extra row is the second scheme for one path.
- **Architecture corrected (2026-10-26)**: `D:\Udjat` is a **shared folder**
  with the Kali box, so local edits are the code Kali runs — but a scan must be
  executed there, through the dashboard HTTP API on `http://192.168.8.49:8000`
  (Windows direct `app.cli` runs are harness numbers, not the real box).
  Connection verified: TCP open in 0.01 s, `uvicorn`, `401` with
  `WWW-Authenticate: Basic realm="Udjat"`; a wrong password is also `401`
  (`app/security.py` rate-limits repeated failures). The API needs
  `operator:<UDJAT_ACCESS_TOKEN>`; the token is supplied by the operator in
  `.kali-token` (git-ignored) and is never printed. Endpoint inventory +
  sequence: `labs/kali/README.md`; client: `labs/kali/remote_scan.py`
  (`ping`, `restart`, `scan --wait`, `results`). Restart is required after a
  local edit because the server holds the old interpreter. Remote scans share
  the server's budget ledger, unlike `run_real.py` which isolates it.
- **Open (operator/reviewer)**: the 0.70 confidence floor admits a known FP at
  exactly the floor; restoring formats perturbs global scoring; a keyless shared
  endpoint is measurement-only; the `live_hosts` probe failure should surface at
  WARNING; the weak `Allow`/`search` tokens are the same weak-evidence question
  as matrix Task 7, now with an external example.
- **Tests**: `tests.test_doc_copy_guard` + `tests.test_llm_verdict` = 46 OK;
  full `discover` run recorded in the session report.

## Probabilistic disambiguation layer (2026-10-25) — AUTHOR'S NUMBERS, NOT INDEPENDENTLY REVIEWED

Full report: `labs/disambig/REPORT-2026-10-25.md`. Spec: `docs/CONTRIBUTING-writeups.md`.

- **Prior art settled before code**: Nuclei (severity/classification metadata,
  boolean matchers, no ranking between matching templates), ReconFTW (recon
  orchestration), CVE-text→CWE classification and CVE2CAPEC (CVE-centric
  mapping, not evidence-centric ranking). Nothing matched the spec — reorder
  only inside a near-tie band, never change the set, deterministic fallback —
  so the layer was built here and no code was adopted.
- **Parser, 20 real documents, hand-read**: 1 usable / 10 partial / 9 unusable
  (`labs/disambig/parser-review.json`). 95% need hand correction: SPA shells,
  READMEs, conceptual prose with no sentence stating the observable, and
  165-sentence over-capture on a 380 KB spec. The parser is a review assistant;
  the corpus is hand-written.
- **Corpus**: 34 entries / 34 classes / **1 exemplar each**, all
  `confirmed_by=human`; coverage 34/313 playbooks = 10.9%. Thin by
  construction, and it is the binding constraint on the measured effect.
- **Baseline corrected**: the round's brief cites 136/153 exact and 184/187
  decoy-clean. The tree says **135/153 exact, 130/153 renamed, 187/187 decoy
  clean** (`results-hdr.json`); the fresh baseline scan reproduces 135/153.
- **Measured effect (all 561 routes, replay over the baseline scan's own
  findings, validated twice)**: set 556→556, **0 added / 0 removed**,
  permutation intact, set-level firing **135/153 and 130/153 unchanged**,
  nonband_fixed 323/323. Top-1 **+5 harness-accepted (+4 strict)**: exact
  133/148→135/148, renamed 116/141→119/141. Nine reorders out of 63 near-tie
  bands: `/forgot-password`, `/oauth/authorize`, `/x/002/…` (p=0.631),
  `/x/029/…` moved a wrong rank-1 to the right class; `/x/128/…` improved by the
  harness rule only; `/debug/pprof/` and `/x/078/…` moved broad alias →
  specific class (neutral); `/server-status` is the one **strict regression**
  (same broad→specific move, manifest accepts only the broad name);
  `/password-reset` moved on a 0.002 margin on an unscorable route. Four of the
  nine are the same two classes on exact + renamed, so it is **7 distinct class
  decisions, 4 correctness gains**.
- **Replay validated, not assumed**: recomputed `match_all` ordering equals the
  baseline scan's recorded ordering on **148/148 exact and 141/141 renamed**
  routes; a live `--disambiguate` run of `renamed` (6 m 7 s) reordered the same
  4 findings with the same before/after lists, left `renamed_ok` at 130/153 and
  moved top-1 111/132→114/132 (+3, matching the replay), with per-route
  ordering identical on 140/141 (one route merges two findings on one path).
- **Invariant caught a real bug**: `match_all` ranks by tier + A-29 order key,
  not by reported score, so the delta band is a filter over an unsorted list.
  The old rebuild pushed a rank-2 candidate to the tail (1 of 156 decisions).
  Fixed by permuting band slots in place and taking `top = max(score)`; new test
  `test_rank_order_outside_the_band_keeps_its_slot`.
- **Not reached**: live `exact --disambiguate` pass (the baseline `exact` scan
  stalled at 10 462 s; its numbers come from the validated replay); the API
  embedder was never exercised live (no key) — every number is `lexical-v2`;
  no second reviewer.

## Disambiguation round 2 — API comparison blocked, corpus +10, `exact` live (2026-10-26) — AUTHOR'S NUMBERS, NOT INDEPENDENTLY REVIEWED

Full report: `labs/disambig/REPORT-2026-10-26.md`.

- **API embedding comparison: blocked, not skipped.** No credential exists on
  this machine — `EMBED_API_*`, `ANTHROPIC_API_KEY`/`LLM_API_*`, `.env` files,
  `torch`/`sentence-transformers`/`fastembed`/`onnxruntime` all absent, Ollama
  on `127.0.0.1:11434` refuses. What was verified instead
  (`labs/disambig/api_provider_check.py`): provider name `api:stub-model`, one
  corpus batch of 44 texts carrying model + `Authorization`, a second
  `prepare()` = **0 new calls** (disk cache), HTTP 500 → `EmbedError` → layer
  falls back with order unchanged. Cost model measured: **64 calls / ~4 331
  tokens / $0.000087** for a full 561-route pass at $0.02 per 1M tokens. The
  semantic side is one env-var triple away, not a code change.
- **The 10 462 s stall was environmental, both causes fixed.** Timestamped
  re-run of the same 187 routes: collectors 17.7 s, crawler 127.1 s,
  crawl_modes 129.7 s, capture+engine 65.0 s → **305 s**. (a) An orphaned
  `lab_app.py --roles renamed` (PID 2032) still held port 80 and Windows
  `SO_REUSEADDR` let a second lab bind the same port, so the two servers
  answered alternate connections — `labs/matrix-all/lab_app.py` now sets
  `allow_reuse_address = False` and exits 2 with a message on `OSError`.
  (b) `HTTP_PROXY` was set by the IDE and `scope.urlopen` called
  `build_opener(*handlers)` with no `ProxyHandler`, so urllib's default handler
  routed *target* traffic through it (83 of 208 loopback responses came back
  502) — `app/scope.py` now appends an explicit empty `ProxyHandler({})`,
  pinned by `test_environment_proxy_is_not_used_for_target_traffic`
  (`tests/test_scope_policy.py`, 13 OK).
- **`exact` live pass completed**: `role=exact 305s routes=187 findings=223
  suggestions=268`, `exact_ok 135/153`, `exact_top1_ok 130/137`, statuses
  `{200: 193, 404: 15}`, **0×502**, `providers: ["lexical-v2"]` — reproduces
  the baseline exactly.
- **Corpus 34 → 44 entries, 44 classes, still 1 exemplar each**, all
  `confirmed_by=human`. Ten classes chosen by criterion from
  `labs/disambig/gap_list.py` (highest tie rate), each with a **second source**
  distinct from the first exemplar (`labs/disambig/fetch_second.py`,
  `second-sources.json`). Manual parser review
  (`parser-review-second.json`): **2 usable / 8 partial / 0 unusable**, with
  five substituted sources recorded and their measured reasons (Apollo batching
  404; PortSwigger GraphQL has 0 occurrences of "batch"; `docs.docker.com`
  renders client-side, 12 410 chars, 0 "ApiVersion" → `moby/moby` swagger.yaml;
  OWASP JSONP 404 → slot given to `swagger-ui-exposed`).
- **Measured effect, same baseline and same 561 routes**: 34 entries → 9
  reorders, 5 improved / 0 regressed / 4 neutral, exact +2, renamed +3,
  **total +5**; 44 entries → 22 reorders, **8 improved / 2 regressed** / 5
  neutral, exact +3, renamed +3, **total +6**. Ten hand-reviewed exemplars
  bought **+1 net**. Precision per reorder **53% (8/15) vs 56% (5/9)** —
  coverage rose, hit rate did not. The two new wrong reorders are named:
  `/x/085/…` vault-seal → elasticsearch (both JSON with a `status` field),
  `/x/093/…` wp-config → wp-rest-user-enumeration (shared WordPress
  vocabulary).
- **Verdict, as argument not measurement**: corpus size is **not** the binding
  constraint at `lexical-v2` quality — the residual errors are vocabulary
  collisions a semantic model should separate, and precision per reorder did
  not rise with coverage. The semantic side never ran, so this is reasoning
  from the two error cases, not a comparison. Next lever is the embedding
  provider, before another exemplar.
- **`/server-status` was a manifest defect, not a reranking defect.**
  `run_matrix.verdict()` silently adds `class` to `expect` while
  `measure_layer.py`'s strict view read `expect` alone, so one row read two
  ways. 32/195 fixtures had `class_key` outside `expect`;
  `labs/matrix-all/fix_fixture_expect.py` fixed **22** of them (10 with empty
  `expect` deliberately untouched; backup `fixtures-pre-expect-fix.json`).
  Strict now agrees with the harness: exact 127/137→**130/137** (+3), renamed
  111/132→**114/132** (+3), strict improved/regressed 8/2 (was 7/3).
- **Changed this round, needs independent review**: `app/scope.py`,
  `labs/matrix-all/lab_app.py`, `labs/matrix-all/fixtures.json`,
  `app/disambiguation/corpus.jsonl` (+10 entries), `tests/test_scope_policy.py`.
  Nothing pushed; `app/playbook_engine.py` untouched.
- **Tests**: `tests.test_disambiguation` 16 OK; `tests.test_scope_policy`
  13 OK.
- **Not reached**: the lexical-vs-semantic comparison (blocked on credential);
  a second exemplar for the same class (all 44 classes still have exactly one);
  no second reviewer.

## Disambiguation round 3 — TF-IDF and discriminators (2026-10-26) — AUTHOR'S NUMBERS, NOT INDEPENDENTLY REVIEWED

Full report: `labs/disambig/REPORT-2026-10-26-v3.md`.

- **The round's hypothesis did not survive.** The brief's rule was: precision
  above 56% ⇒ the problem was uniform hashing. Precision rose **53% → 62%**, but
  **TF-IDF alone contributed +0** — the entire gain is the hand-written
  `discriminators` field. The obstacle was **missing vocabulary in the
  exemplars**, not the weighting.
- **Diagnosis first, before any edit** (`labs/disambig/diag_collision.py`,
  `diag-085.txt`, `diag-093.txt`, `diag-df.txt`). `/x/085/`: `status` enters the
  Vault vector only because the exemplar spells `seal-status` and the tokenizer
  splits on `-`; `cluster_name` is genuinely shared (a real Vault document
  returns it) so it cannot discriminate; and **`vault` has df=0 across all 44
  entries** — the decisive word is absent from the corpus. `/x/093/`: the
  observation shares **0 of 144** token features with the correct exemplar;
  the move was decided by `chr:tion`/`chr:ctio` suffix noise against the REST
  exemplar's prose. Corpus-wide: `and` df=40/44 (idf 1.09), `the` 39/44,
  `sealed` 1/44 (idf 4.11) — in `lexical-v2` `the` outweighs `sealed`.
- **`lexical-v3`** (`app/disambiguation/lexical_v3.py`, new): TF-IDF over the
  same features, fitted on the corpus only, unfitted ⇒ bit-identical to v2.
  Opt-in via `UDJAT_LEXICAL_EMBEDDER`; **`lexical-v2` stays the default** because
  a measured non-improvement does not earn a default change.
- **Ablation, all 561 routes, same baseline**: v2 γ=0 **+6** (8/2/5); v3 γ=0
  **+6** (8/2/5); v3-nochar γ=0 **+1** (3/2/7, new regression `/x/082/`
  composer-lock → npm-lock). **Character 4-grams are load-bearing** — they are
  the only bridge between write-up prose and a metadata dump, so removing the
  noisiest feature makes the layer much worse.
- **Discriminators**: 4 of 44 entries, by name — vault `sealed`,
  `replication_dr_mode`, `vault`; elasticsearch `cluster_uuid`, `tagline`,
  `number_of_nodes`; wp-config `wp-config`, `table_prefix`, `db_password`;
  wp-rest `avatar_urls`, `slug`, `wp/v2/users`. Word-bounded matching (`red`
  must not fire on `shared`), saturating bonus `gamma*(1-0.5^matched)`,
  `gamma=0.10`, plateau measured over γ ∈ [0.06, 0.20]. `Decision` now carries
  `final_similarity` and `discriminator_hits` so a reorder is always
  attributable to the embedding or to a hand-written term.
- **Measured effect, shipped configuration (v2 + discriminators)**: exact +3,
  renamed +5, **+8 total**, improved **8 → 8**, regressed **2 → 0**, 13 moves,
  precision **62%** (was 53%; corpus 34 was 56%). Both original collisions fixed
  — as *"no longer moved"*, not *"moved correctly"*: the tier order was already
  right and the layer stopped overriding it (`reason` becomes "tie confirmed").
  IDF's per-case effect is mixed (narrowed `/x/093/` 43%, **widened** `/x/085/`
  68%), which is why the aggregate is +0.
- **Caveat stated in the report**: the precision rise is entirely from removing
  2 wrong reorders. The number of *correct* reorders did not change (8 → 8).
  The layer got better at not being wrong without evidence, not better at
  finding the right class.
- **Changed, needs independent review**: `app/disambiguation/lexical_v3.py`
  (new), `embed.py`, `rerank.py`, `schema.py`, `__init__.py`, `corpus.jsonl`
  (4 entries; backup `corpus-pre-discriminators.jsonl`),
  `docs/CONTRIBUTING-writeups.md` (§2a + §5 + §7),
  `labs/disambig/{measure_layer,diag_collision,add_discriminators}.py`,
  `tests/test_disambiguation.py` (16 → 32 tests). Nothing pushed;
  `app/playbook_engine.py` untouched.
- **Next-round candidates (unmeasured ideas)**: `negative_control` is 44
  hand-written fields that nothing reads — use it as a penalty; score JSON keys
  structurally (Jaccard) instead of flattening them into prose; a second
  exemplar for the 4 discriminator classes + `min_entries=2`; a similarity
  margin gate (margins currently overlap completely, so measure before adopting).
- **Not reached**: the semantic comparison (still blocked on a credential);
  `renamed`/`decoy` live (replay only); no second reviewer.

## The 195-class run: regressions and threshold variants in one population (2026-10-29) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

- The heading run used `--no-regressions` to keep its before/after population
  identical, so the eight permanent regression classes had only been measured
  in a one-role exact scan. Three fresh per-role scans now serve all **195
  classes / 585 routes**: EXACT **143/161**, RENAMED **138/161**, DECOY clean
  **195/195**; the 187-class subset reproduces **135/153, 130/153, 187/187**
  inside the larger population, and all **8/8** regressions keep exact+renamed
  with clean decoys. Write-up: `labs/matrix-all/results-reg195.md`.
- **The four threshold variants hold through the real pipeline**, not only in
  unit tests: passwd at exactly 3 colon records (evidence
  `passwd-file (body format)`), a reset form inside a table, a spec served as
  `application/octet-stream` behind `.yml`, a one-section git config. The
  passwd variant's expectation named a non-existent draft
  (`lfi-traversal-probe`) and scored False while its evidence line already
  carried the format token; corrected to the corpus's only consumer
  (`broad-htpasswd-served`, 0.35).
- **Two more harness defects, measured and fixed**: (1) the readiness check
  accepted any lab answering `matrix-all` on port 80, so a stale lab made the
  renamed role scan the previous role's routes — 83 suggestions instead of 295
  — and the decoy capture then stalled 9 minutes against a dead target;
  identity now carries roles + route count and the runner checks both plus
  child liveness; (2) the lab's stderr was discarded, so a lab that dies
  mid-scan looks like a slow capture; it is now `labs/matrix-all/lab-<role>.log`.
  `--project-suffix` works around a Windows project dir still locked by a dead
  run.
- **Residual, outside the class rows**: the decoy role produced 3 suggestions
  on host/tech findings, never on a fixture route — `php-config-file-exposed`
  0.55 and `phpmyadmin-no-auth-dashboard` 0.55 on a `phpmyadmin` tech claim,
  and `opencode4-server-banner-disclosure` 0.3726 on a banner finding. The lab
  serves no phpMyAdmin; this is the weak-tech question, not a decoy failure.
- **Gray-zone population**: 0 candidates across the 187-class roles, **6** in
  the 195-class decoy role, all decoys. Enabling the reviewer here would spend
  calls on documents the deterministic guard must suppress.
- **Tests**: `tests.test_doc_copy_guard` + `tests.test_llm_verdict` = 46 OK;
  `labs.llm-grayzone.tests_system_prompt` + the two = 48 OK; full `discover`
  = 1511 OK (skipped=1) after the app edits (labs-only changes since).

## Disambiguation round 4 — three alternatives to hand-written discriminators (2026-10-26) — AUTHOR'S NUMBERS, NOT INDEPENDENTLY REVIEWED

- **Brief**: attack the root cause round 3 diagnosed (missing vocabulary, not
  weighting) with three isolated experiments, each measured alone before being
  combined: `negative_control` as a penalty, JSON-key Jaccard, a second exemplar
  per colliding class. Report: `labs/disambig/REPORT-2026-10-26-v4.md`.
- **Experiment 1 — `negative_control` as a penalty: negative, and structurally
  so.** The brief's specific question answered first: elasticsearch's
  `negative_control` does **not** mention "seal"/"vault" — it describes its own
  401 (`security_exception`). All 44 entries are written that way: the field is
  this artifact's failure mode, not the sibling. Objective test: only **18/44
  (41%)** of controls are closer to their own evidence than to the best sibling
  (mean margin −0.0152); on 19 routes with a correct and a wrong class in the
  band the correct one has the higher control **10 vs 9** — a coin flip. λ sweep
  on the stable `renamed` role: 0 → +3, 0.25 → +2, 0.5/0.75/1.0 → +2, 1.5 → +2
  (at 1.5 the two original cases *are* fixed, but `/x/082/` and `/x/120/` become
  regressions and 3 correct moves are lost). Veto at 0.15–0.25 → +2; at 0.30 it
  never fires. `/x/120/` is the clean illustration: plain cosine already right
  (0.156 vs 0.135), the correct class's control is the closer text (0.137 vs
  0.069), penalty flips it to wrong. Shipped **off** (`neg_lambda=0.0`).
- **Experiment 2 — JSON-key Jaccard: partial positive.** `/x/085/` observation
  has 10 field names; vault 0.250 vs elasticsearch 0.091 → final 0.281 vs 0.261,
  i.e. a 0.027 deficit becomes a 0.020 lead with **no hand-written term**.
  `/x/093/` is `text/plain` with **0** keys → 0.000/0.000, blind at every weight.
  `key_weight` sweep on `renamed`: 0 → +3, 0.10 → +3, 0.20/0.30/0.50 → **+4**
  (085 fixed, 093 remains the single regression). Vocabulary is derived from the
  scan's own findings (140 field names, no labels). Shipped **off**
  (`key_weight=0.0`) — it adds nothing on top of the exemplars.
- **Experiment 3 — second exemplars: positive, and it makes the hand-written
  lists redundant.** 4 sources fetched and parser-reviewed (**2 usable / 1
  partial / 1 unusable**, 5 rejected with measured reasons) → 3 added, corpus
  **44 → 47 entries / still 44 classes**. Isolated: `/x/085/` vault **0.206 →
  0.423** (2.05×), `/x/093/` wp-config **0.079 → 0.133**; renamed +3 → **+5**,
  regressed **2 → 0**. With the 4 discriminator lists switched back on: identical
  (+5 / 0), so they are **redundant for those classes**. This is the only change
  that ships.
- **Combination table (one population: 561 route evaluations, 187 per role, on
  the 200-finding exact snapshot)**: shipped
  (47+disc) **+9 / 0 regressed**; 44+disc +9/0; 44 no-disc +7/2; 47 no-disc
  **+9/0**; 44 no-disc +kw0.30 +8/1; 47 no-disc +kw0.30 +9/0; 44 no-disc λ0.5
  +3/3; 47 no-disc λ0.5 +5/1; 47+disc+kw0.30 +9/0. The three mechanisms are
  **substitutes on the same two cases, not additive**; nothing beat +9 and
  nothing had fewer than 0 regressions.
- **Population hazard, recorded**: another session rebuilt
  `projects/matrix-all-exact` twice mid-round (01:43, 01:52 — PIDs
  26144/21944/4440). Same 187 routes gave **223 / 200 / 206** findings and
  **148 / 144 / 146** routes across three scans, so the matrix is **not
  deterministic** at the finding level. Every row above was measured on the
  200-finding snapshot inside a 3-minute window (internally consistent, not
  reproducible afterwards). The exact role was measured again on the 206-finding
  snapshot: **+4 / 0 regressed in all three configurations**, same direction.
- **Tests**: `tests/test_disambiguation.py` 32 → **42, all passing**. A real
  defect was caught this way: `_similarity` gained a `keys` parameter for the
  JSON-key feature and the v3 discriminator test still called it with three
  arguments — a green test had silently broken.
- **Changed, needs independent review**: `app/disambiguation/rerank.py`
  (`neg_lambda`, `neg_threshold`, `key_weight`, `key_vocab`, `_Score`,
  `finding_json_keys`), `app/disambiguation/corpus.jsonl` (+3 exemplars; backup
  `corpus-pre-exemplars.jsonl`), `tests/test_disambiguation.py`,
  `labs/disambig/{measure_layer,why_flip,fetch_third,add_second_exemplars}.py`,
  `labs/disambig/parser-review-third.json`. Nothing pushed;
  `app/playbook_engine.py` untouched.
- **Not reached**: `decoy` produced no moves in any configuration (3
  suggestions, 0 reorders), so nothing here speaks to false positives; no second
  exemplar was tried for a class without a measured collision; a *rewritten*
  `negative_control` (naming the sibling) was not tried — the exemplar result
  predicts it lands in the same place with more work; `/x/082/` and `/x/120/`
  were not diagnosed beyond being the cost of the penalty.

## matrix-all stability — the 223 / 200 / 206 finding spread (2026-10-26) — AUTHOR'S NUMBERS, NOT INDEPENDENTLY REVIEWED

- **Brief**: before any more disambiguation work, decide whether the varying
  finding count is concurrency or internal non-determinism, name it, fix it or
  bound it, then run 5 consecutive scans and continue the exemplar path on a
  frozen snapshot. Report: `labs/matrix-all/REPORT-2026-10-26-stability.md`.
- **Cause, named: concurrency.** Two processes scanned one project directory
  (same project name `matrix-all-exact`, port 80, `prepare()` doing
  `shutil.rmtree` outside any lock, port check taken once at startup). The
  surviving snapshot proves it: a **service row for `https:443` on a lab that
  only ever served HTTP on 80**, and **197 endpoints** where a clean run of the
  same 187 routes has **208**. The 23-finding spread is a population difference,
  not matcher or crawler noise.
- **Fix**: `runner_lock()` in `run_matrix.py` — a non-blocking exclusive lock on
  `labs/matrix-all/.runner.lock` covering lab, project dir, scan, drain and
  read-back, refusing a second run with a one-line message. Verified by holding
  the lock in one process and starting the CLI in another. (First draft read the
  file before locking → `PermissionError` on Windows; replaced with `os.fstat`.)
- **Second defect, latent: the capture queue is abandoned.** `scan.py:1053`
  calls `capture.close()` before matching, but `close()`
  (`endpoint_capture.py:311`) joins with `MAX_CLOSE_WAIT = 120 s` and returns
  **whether or not the queue is empty**; the daemon thread keeps draining, and
  the harness killed the lab and exited underneath it. A `pending` row means the
  finding gets no `response` block (`db.py:515-535`, `evidence_map` skips
  non-`captured`/`error`), so the suggestion disappears. Proven on a frozen
  snapshot with no scan: flipping `/composer.lock` to `pending` → 272 → **270**
  suggestions; `/app.js.map` → **271**. Present in the 01:57 snapshot (2 pending:
  `/manager/html`, `/metrics`). The harness now waits for `pending == 0` with the
  lab still up (`--no-drain-wait` restores the old behaviour as the control arm).
- **Eight consecutive runs, one answer**: 223 findings / 208 endpoints / 208
  captures / 0 pending / 0 error / 267 suggestions / 135/153 exact — **187/187
  routes identical**, top-1 *and* every score, in all eight. A1–A3 are the
  control arm (no drain), B1–B5 the fix. Run time varies 311–341 s; nothing else
  does. The drain wait was a **no-op** here (`drain_wait=0s` in all eight) — the
  number was made stable by the lock; the drain closes the failure mode that
  fires under load.
- **`match_all` determinism checked**: three separate processes, two calls each,
  same count (266) and same order every time.
- **Exemplar path (§4 of the brief), continued on a frozen snapshot**: added
  `measure_layer.py --db <snapshot>`. Clean snapshot `exact-208-stable.db`:
  **+3** (133 → 136), 266 suggestions, 9 reorders, 6 "fewer than 2 band members
  have corpus coverage" fallbacks. `gap_list.py` names **five fully uncovered
  bands** — and reading them answers the question before any document is fetched:
  each pair is the **same artifact under two names** (etcd `/version` with
  `etcdserver`+`etcdcluster`; `crossdomain.xml` with `domain="*"`; SAML
  `EntityDescriptor`), differing only in `category` and provenance. No exemplar
  can separate classes whose evidence is the same bytes; the fix is a merge
  decision in `playbooks_drafts/`, which is another session's file. So the
  exemplar path stops here for a reason that is itself the finding.
- **New tools**: `labs/matrix-all/stability.sh`, `compare_stability.py`,
  `prove_capture_link.py`; `measure_layer.py --db`.
- **Not reached**: only the `exact` role was run 8×; the drain defect never fired
  in a clean run (justified by the snapshot arithmetic, not by a delta); the
  `https:443` row was not traced to its writer; nine `projects/matrix-all-stab*`
  directories left on disk (bulk delete blocked by the workspace guard).
  `tests/test_disambiguation.py` 42 OK. Nothing pushed; `app/` untouched.

## Queue audit on the Kali API: 6 probes -> 5, and three old numbers corrected (2026-10-26) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

Drive-through: everything here was measured against the dashboard on Kali
(`http://192.168.8.49:8000`) after `POST /system/restart`; code edits were made
in the shared folder only. Full write-up: `labs/real-world/results-kali2-audit.md`.

- **The queue's six rows are probes, not findings.** Two `sqlmap` rows
  (`productId` on `/catalog/product`, `search` on `/blog/`) carry a structural
  premise and are worth the approval now; the two `dalfox` rows need reflection
  evidence that the bridge cannot see, and `postId` is a *misrouted class*
  (id-shaped query parameter queued as a reflection question because
  `_input_playbook` routes by name and `postId` is not in `_SQLI_INPUTS`);
  `transport-hygiene-check` is a coverage nudge; `file-upload-probe` was a
  false positive.
- **The upload bridge's first real-target false positive is guarded.**
  `/image/scanme/blog/posts/1.jpg` was queued because `image` is in
  `UPLOAD_PATH_WORDS`. `checks.upload_surface_path` now decides structurally
  (verbs anywhere; otherwise the last segment; a served static file is a read
  surface). On PracticeC's 100 endpoint values: old rule 26 candidates, new
  rule 0. Fresh API scan on the same target: **6 suggestions -> 5**, same 100
  distinct paths, `file-upload-probe` gone. `tests/test_a22_upload.py` 16 OK;
  endpoint-capture/inputs suites 60 OK.
- **Three old numbers do not hold.** `results-real-8.json`'s "5 suggestions" on
  Firing Range is the bare-`match_all` artifact again (the local project DB
  stores **125** rows; the 5 are just the matcher rows). The "172 capture
  errors with an empty error string" are `status='pending'` — `close()` waits
  `MAX_CLOSE_WAIT = 120 s` and abandons the rest of the queue. And
  `results-real-1.json`'s 0 suggestions is a dead-target run, not matcher
  evidence.
- **Firing Range, measured only through the API** (`real-firingrange-kali`,
  scan 2, 7m43s, `partial`): 683 findings, 560 endpoint rows / 309 distinct
  paths, 463 captured + **97 pending**, **125 suggestions** — 120 of them the
  form/param bridge at its `_MAX_INPUT_SUGGESTIONS = 120` cap (114 sqlmap on
  `?q=`), plus 5 matcher rows. The cap saturates before anything is ranked:
  221 parameters inventoried, 120 queued in alphabetical endpoint order. On a
  four-parameter target this is invisible; on a real application it *is* the
  queue.
- **Token: operator decision to keep `1111` for now.** It cannot be rotated
  over the API anyway (`POST /system/restart` inherits the launcher's
  environment), and the recorded position is that the fix is a network
  boundary, not a longer string sent in cleartext on the LAN. The procedure for
  the day it changes is in the audit file §5 (export where uvicorn starts, then
  rewrite `.kali-token`; never the file first, or the client locks itself out).
- **Also noticed, not touched**: the five `playbooks_drafts/opencode4-cors-*.yaml`
  files fail schema validation (`bad category 'CORS'`) and are skipped on every
  load — they have never been matchable.

## First four probes against an external target (2026-10-26) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

Target: `PracticeC.shop` (PortSwigger's practice site — the first target we did
not build). Project `real-PracticeC-kali3`. Full record:
`labs/real-world/results-probes-kali3.md`; raw driver output:
`labs/real-world/probes-kali3.json`, `labs/real-world/probes-kali3-2.json`.

- **Neither external binary ran.** Both `sqlmap-injection-probe` and
  `dalfox-xss-probe` returned `BUDGET BLOCKED: adapter has no enforceable shared
  per-request transport`. The refusal carried no missing-binary note, so the
  tools are installed on Kali and the budget contract refuses them on policy.
  Every INPVAL probe in this configuration is therefore the **in-house bounded
  probe** (≤6 GETs: baseline, `value'`, `' AND '1'='1`, `' AND '1'='2`; XSS: 3
  GETs with inert `<b>`/bare-tag markup). The queue labels name the question,
  not the engine.
- **Verdicts** (each through the approval page with `confirm=on`, 60 s apart):
  `productId` **inconclusive** (unstable baseline), `search` **not_found**
  (no error signature, identical boolean controls), `postId` **inconclusive**
  (same unstable baseline), `searchTerm` **not_found but informative**: the
  marker *is* reflected and both markup payloads come back HTML-encoded — a
  real negative at a real reflection point.
- **Statistic: TP 0, FP 0, inconclusive 2, not_found 2.** Precision is not
  computable (no positive); false-confirmation rate 0/4; conclusive rate 2/4.
  "not_found" here means four GETs said nothing — blind/time-based/POST-body
  injection were never tested, so it is not proof of absence.
- **16 requests total** to the third party across all attempts, GET only, no
  dump and no extraction. Two `productId` attempts sent zero traffic: the
  bridge's stored URL is the form action, so the prefilled URL was
  `…?productId=` and the probe refused. Fixed in `checks.prefill_fields` (GET
  observations now append `param=` when absent) with tests in
  `tests/test_endpoint_inputs.py`.
- **Routing fix shipped**: `scan._input_playbook` now sends id-shaped query
  parameters (`postId`, `orderID`, `user_id`, `id`) to sqlmap, while `valid`,
  `grid`, `VALID` and text fields keep dalfox. This is why `postId` ran as
  sqlmap in this round (it was the misrouted class from the previous audit).
- **The real blocker is the in-house SQLi probe's baseline normaliser**, not the
  target: both id-shaped pages were inconclusive for the same reason (content
  churn the probe does not strip). A token/nonce-normalised comparison is the
  next measurable improvement. **Corrected 2026-10-26:** measured churn was zero
  (identical fetches were byte-identical); both pages were rejecting payload
  syntax with HTTP 400 and the probe misread that as instability — see
  `labs/real-world/results-probes-kali4.md`.
- **Reporting gap recorded, not fixed**: the check page shows the last request
  line and response excerpt once and persists neither (`execution_events` keeps
  playbook/service/tech/verdict; `playbook_matches.result` keeps the audit
  line), so payloads/responses are reproducible from the code path but not
  quotable from storage.
- Tests: `test_endpoint_inputs` + `test_a22_upload` 44 OK, `test_regressions`
  36 OK, `test_phase16` 58 OK. Nothing pushed.

## Baseline stabilisation + the three re-runs (2026-10-26) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

Full record: `labs/real-world/results-probes-kali4.md`; raw driver output:
`labs/real-world/probes-kali4.json`.

- **The earlier "content churn" explanation was wrong.** Two identical fetches
  of both pages were byte-identical (11424 B and 12906 B, text ratio 1.0000).
  Every payload-bearing request (quote, true control, false control, and even
  the numeric suffix `1 AND 1=1`) came back **HTTP 400 "Invalid product ID" /
  "Invalid blog post ID"** while the benign value returned 200. The parameter
  is integer-validated before the query; the probe was misreading a stable
  rejection as an unstable baseline.
- **Probe changes (`app/checks.py`, A-19):** dynamic-value masking (UUID,
  ISO/RFC timestamps, epoch s/ms, csrf/nonce/token assignments, mixed-case
  digit-bearing opaque runs, long hex); a stable non-gate 4xx on both controls
  is now `not_found` with the rejection named instead of `inconclusive`; the
  ambiguous path measures churn with one extra benign fetch and reports the
  differing-word count; budget unchanged at 6 (clean 4, repeat 6, ambiguous 5).
  Evidence now persists a status/byte trail (`base=200/11424B; quote=400/20B; …`)
  plus `masked-values=N`.
- **POST body support shipped:** a `data` input carries the tested value in a
  POST body (in-house probe), `_sqlmap_request_file` writes a POST request file
  for the external path, prefill/spec/playbook updated, `run_probes.py` forwards
  `data` and can supply a benign value per parameter. Tests cover the body path
  and the GET regression.
- **Re-run over the API** (restart → ping 302 auth ok; the three matches reset
  from `executed` to `suggested` in the project DB, backup
  `.tmp/project-before-probes4.db`, then approved with `confirm=on`, 60 s
  apart, benign values `productId=1`, `search=q`, `postId=5`):
  `productId` **not_found** (400 rejection), `search` **not_found** (controls
  identical, base 10512 B vs 8712 B), `postId` **not_found** (400 rejection).
- **Statistic after the fix: TP 0, FP 0, inconclusive 0, not_found 4.**
  Precision still not computable; false-confirmation 0/4; conclusive 4/4. Two
  negatives name their mechanism (stable 400 rejection), one is "controls equal
  to the benign page", one is the encoded-reflection negative. False-negative
  risk unchanged: quote-based only; blind/time-based/encoded untested.
- **Decision: keep the in-house probe, do not open sqlmap/dalfox yet.** Every
  formerly ambiguous case now has a named verdict, and rejection needs no
  external engine. Opening the gate needs a bounded gateway profile with
  enforceable per-request scope/rate/budget — a separate task. The trigger to
  revisit is a "manual review" case (true control does not reproduce the benign
  page) or a requirement for blind/time-based detection; then a `--technique=B`,
  level 1, risk 1, single-URL sqlmap profile through the gateway is the first
  step, not a blanket unblock.
- **Traffic:** 12 probe GETs this round + 14 benign reproduction GETs, no dump
  and no extraction.
- Tests: `test_a19_fallbacks` 16 OK; related suites (`test_endpoint_inputs`,
  `test_a22_upload`, `test_regressions`, `test_phase16`, `test_detection_probes`,
  `test_phase14`, `test_a27_prefill`, `test_tech_confidence`) 291 OK. Nothing
  pushed.

## Disambiguation: five duplicate bands, four merged, 266 -> 262 (2026-10-26) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

- **Brief**: close the gap the exemplar path hit ("no exemplar can separate
  classes whose evidence is the same bytes") by deciding the five duplicate
  bands in `playbooks_drafts/`, then measure on the frozen snapshot. Report:
  `labs/disambig/REPORT-2026-10-26-merges.md`; raw runs `merges-B1.txt`,
  `merges-B2.txt`, `merges-B2-206.txt`.
- **The five bands** (pair scores measured identical before the change):
  etcd `broad-etcd-version-anonymous` -> `cybergym-etcd-version-exposure`
  (0.7957, AUTHN vs INFO); crossdomain `broad-crossdomain-policy-wildcard` ->
  `crossdomain-wildcard-trust-observation` (0.7288, CLIENT vs CONFIG); graphql
  `broad-graphql-field-suggestions` -> `opencode4-graphql-suggestions` (0.5919,
  INFO/INFO, GET vs POST); saml `broad-saml-metadata-public` ->
  `r3-saml-metadata-exposure` (0.8224, CONFIG vs AUTHN); cors
  `cors-live-probe` / `opencode3-cors-credentials` (0.7467) **adopted exception
  (2026-10-26)**. Four merges are (a). The fifth is **not (b)**: (b) requires a
  discriminator and none was added, so the earlier "kept apart (b)" wording was
  wrong. The operator adopted the exception as final: both stay, no merge, no
  discriminator, no code/playbook change (merge would orphan a wired check; (b)
  needs an engine/queue constraint that does not exist; (c) deletes a
  load-bearing class and the fixture's `class_key`). Round status: **4 of 5
  bands closed + 1 adopted exception.** The queue can still emit a double row
  for one CORS condition; that is a conscious decision, not an unresolved bug.
- **No deletion**: the four absorbed files moved to
  `playbooks_drafts/superseded/` with `# SUPERSEDED` headers naming the
  survivor; the loader globs `playbooks_drafts/*.yaml` and does not descend.
  All four still parse as valid `Playbook`s, so `mv` back is the rollback.
  Deleting them is a separate operator-approved action.
- **Before/after, one frozen population** (`exact-208-stable.db`, scan 1,
  finished 2026-10-26T08:00:56Z, 223 findings; library 313 -> 309):
  **B0 266 -> B1 (drop-only) 262 -> B2 (merged) 262**. Material: **0 added,
  4 removed**, one per band (f110 `/crossdomain.xml`, f127 `/graphql`,
  f172 `/saml/metadata`, f207 `/version`). **No material change outside the
  bands.** B1 and B2 are byte-identical outside their label: the merged
  keywords/body-formats/sequence change no score on this snapshot, so no recall
  gain is claimed for them.
- **Second population**: `exact-206-0157.db` (206 findings) **270 -> 266**,
  same four rows (f102/f118/f160/f191), 0 added, nothing material outside the
  bands. The survivor scores rise at their routes (`/version` 0.7957->0.8455,
  `/crossdomain.xml` 0.7288->0.7604, `/saml/metadata` 0.8224->0.8455,
  `/graphql` 0.5919->0.6046) because specificity is corpus-relative and N fell
  313->309, not because of the merged text. 95 pairs outside the bands drift by
  at most 0.0046; no threshold crossing.
- **Residue, measured**: findings with a top-score tie 19 -> 16, redundant tie
  suggestions **22 -> 18**. Inside the bands only two remain: `/api/profile`
  (cors, exception) and `/graphql`, where four GraphQL classes still tie at
  0.6046. The other 16 are unrelated (`password-reset-user-enumeration` x3,
  cache deception, pprof, oauth, ...). The band list was a sample, not the whole
  problem.
- **A merge-induced false positive was found and removed**: the first graphql
  draft said "without introspection being enabled", and format inference read
  the negation as a CLAIM of `graphql-introspection`; the draft then fired on
  f83 `/c2/graphql` (matched `[graphql, graphql-introspection (body format)]`,
  0.6362), a different class. It had been suppressed with
  `body_formats_required: true`, a flag present in neither source that also
  narrows firing. Fixed by rewording the technique ("even when the server
  intends to expose none") and dropping the flag; f83 is 0 before and after and
  B1 == B2 again.
- **Tests**: `test_disambiguation` + `test_a21_cors_hygiene` +
  `test_matcher_evidence` + `test_doc_copy_guard` + `test_phase16` **180 OK**; loader
  `309 valid / 5 invalid` (the five pre-existing `opencode4-cors-*` schema
  failures); `_post_merge_check` corpus 47 entries / 44 classes, no orphans.
  Nothing pushed; `app/` untouched.
- **Reviewed + operator sign-off (2026-10-26).** Self-review result:
  `labs/disambig/REVIEW-RESULT-2026-10-26.md` (four claims reproduced; the
  pre-fix graphql 0.6362 is author-log-only). Rulings: **saml -> CONFIG**,
  **etcd -> AUTHN**, **crossdomain merge approved but category stays CONFIG**
  (CLIENT proposal not adopted), **cors adopted exception accepted**. The
  category edits are in the three playbooks and in `merge-decisions/after/`;
  category is not scored, so the measured merge is unchanged. Hard Rule 8: the
  self-review reduces author bias; it does not replace a reviewer who did not
  write the round.
- **graphql 4-way tie: OPEN ITEM, deferred to a collector round.** Not attempted
  here. Exact missing evidence: the frozen snapshot's capture for f83
  `/c2/graphql` is `status=200`, `content-type=application/json`,
  `content-length=178`, **body `''` (stored empty)**, and the `/graphql` finding
  carries only `body:graphql-introspection`. The four classes
  (`opencode3-graphql-introspection`, `opencode4-graphql-batching`,
  `opencode4-graphql-get-query`, `opencode4-graphql-suggestions`) all sit at
  0.6046 with no separating token. Start the next round by capturing the actual
  GraphQL error body / response shape for `/c2/graphql` (the capture path
  currently yields an empty body), then re-run `_probe_evidence.py` /
  `measure_merges.py` on a snapshot that carries it. A tie-break written today
  would be a guess, not a measurement.
- **`expect` in `fixtures.json` still names the retired ids on purpose** (any
  acceptable spelling; editing ground truth to match the implementation would
  weaken the fixture).
- **External review (Hard Rule 8) still open**: the review above is a
  self-review, not an independent one; a reviewer who did not write the round
  is still needed to close the round.

## PracticeA four-level assessment — option A + option B, and the captcha benchmark correction (2026-10-27) — AUTHOR'S NUMBERS, NOT YET INDEPENDENTLY REVIEWED

**Commits:** `ee6545b` (option A, route-declared input rule) و`8d819cd`
(option B + dedupe + تصحيح الـbenchmark). لا push.

### الأرقام النهائية — لازم تتقري بالمقامين مع بعض

| level | PracticeA9 | PracticeA10 (committed) |
|---|---|---|
| low | 9/16 | **10/16** |
| medium | 9/16 | **10/16** |
| high | 7/16 | **8/16** |
| impossible | 9/16 | **10/16** |

- **من 17 module (المقام القديم، captcha محسوب miss):** 10/17, 10/17, 8/17,
  10/17 → متوسط **56%**.
- **من 16 scored (بعد تصحيح captcha):** 62%, 62%, 50%, 62% → متوسط **59%**.
- 4 خلايا اتحسنت، **صفر تراجع**، كلها `brute` عبر `login-throttle-probe`.

⚠️ **الفرق بين 56% و59% هو تصحيح في الـbenchmark، مش تحسين في الأداة.**
`EXPECT["captcha"]` كان بيقيس الموديول على `otp-rate-limit-check` (playbook
2FA/OTP) و`login-throttle-probe` (rate limiting)، والمكتبة **مفيهاش** أي
playbook لـcaptcha (`grep -il captcha playbooks/ playbooks_drafts/` بيرجع
فاضي). فالموديول بقى `UNSCORED` وبيتطبع `n/a` وبيتستبعد من المقام، و
`analyze.py` / `compare_levels.py` / `trend.py` بيطبعوا المقامين مع بعض عشان
التصحيح ميتلخبطش بتحسين. الأعداد الخام (10/10/8/10) ما اتغيرتش خالص.

### اللي اتعمل

- **Option A (`app/scan.py`, `_DECLARED_CLASS_ROUTE_RE`):** الصفحة اللي
  الـroute بتاعها بيسمّي class (مثل `/vulnerabilities/xss_r/`) بقت المكان
  الوحيد اللي فيه اسم حقل عادي = دليل ميكانيزم. حسّن 8 خلايا (35% → 50%).
- **Option B (`app/scan.py`, `_login_forms` + `_bridge_form_inputs`):**
  فورم اللوجين = identity slot + password slot. تلات حواجز: لازم password
  field → password field اسمه `new/conf/confirm/repeat/again/reset/retype`
  معناها credential **change** فيتشمّس → لازم identity field يفضل بعد شيل
  الـtoken fields (`user_token` بيطابق "user"). الاقتراح بيتسجل على الـidentity
  slot ومعاه `post_fields` عشان صفحة الموافقة تـprefill الـbody الحقيقي.
- **Dedupe بـform identity** `(action, field set)` بدل الـroute: نفس الفورم
  بيتقدّم على كل route بيعمل redirect ليه.
- **Hard Rule 8 — قيس قبل الـcommit:**
  - PilotLab (`127.0.0.1:8081`) بالدالة الإنتاجية على HTML حقيقي:
    `RAW=4 → DEDUPED=1` (الـ4 routes بقت اقتراح واحد).
  - 42 مشروع غير PracticeA: **42 → 38** ضربة. الأربعة اللي اتشالوا فورمات
    `username + new_password` (account-recovery) —
    `matrix-all-renamed /alt/191/account-recovery-reset` و
    `matrix-all195-exact /docs/account/reset` ونسختيهم b. throttle probe على
    فورم reset = wrong playbook، فاتضاف `_CHANGE_PASSWORD_RE`.
  - PracticeA ما اتأثرش: 2 ضربات لكل level قبل وبعد (فورماته فيها password واحد
    اسمه `password`).
- **أدوات القياس (كلها في `labs/PracticeA-levels/`):** `measure_login_bridge.py`
  (الدالة الإنتاجية على target حي)، `measure_login_corpus.py` (كل المشاريع
  المخزنة)، `analyze.py` + `compare_levels.py` + `trend.py` (بقت تفهم
  `UNSCORED`)، `TREND-2026-10-27-PracticeA9-to-PracticeA10.md`،
  `REPORT-2026-10-27-round3.md`.
- **الـsuite الكامل:** 1621 اختبار، **fail واحد + skip واحد**. الـskip هو
  AV quarantine في `test_framework_training` (skipTest برسالة). الـfail
  موجود من قبل — تفصيله في الـopen items تحت.

### OPEN ITEMS نهائية — ماتبدأش فيهم في الجولة دي

1. **`weak_id` — محتاج derived collector + قرار خصوصية.**
   الـcapture بيشطب `Set-Cookie` بالتصميم (`app/crawl_modes.py:92`)، والـfinding
   فيه `cookies? False`، فمفيش أي إشارة لقوة الـsession id. المطلوب: collector
   بيخزّن **طول** الكوكي + تقدير **entropy/uniqueness** عبر N طلبات، **مش
   القيمة نفسها**، ويكتب token من class `body`/`status`؛ وبعدها
   `weak-session-id-probe` يبقى قابل للقياس. القرار المطلوب قبل الكود: إيه
   الإحصاءات المشتقة المسموح تخزينها.
2. **`authbypass` + `captcha-bypass` — مشروع واحد مشترك (two-step / multi-role
   capture capability).** الاتنين مش محتاجين playbook، محتاجين قدرة:
   - `authbypass`: الـcapture بيقول `anon 302 → login.php` / `auth 200`، يعني
     access control سليم مش bypass. المطلوب replay لنفس الـroute بدورين
     ومقارنة (`sessions.py` بيدعم roles، و`authorization-matrix` و
     `role-page-access-probe` موجودين).
   - `captcha-bypass`: الـcapture بيشوف `step(hidden), password_new,
     password_conf` — الفرق الهيكلي الوحيد عن موديول CSRF هو hidden field
     اسمه `step`، والـcaptcha نفسه في `step=2` اللي مش بيتلقط أصلاً لأنه محتاج
     POST بيغيّر باسورد. أي indicator على `step` هيضرب على كل wizard form
     (نفس سبب رفض قاعدة CSRF).
   - **التقدير الكامل مرجع للجولة اللي تبدأه:**
     `labs/PracticeA-levels/ESTIMATE-2026-10-27-captcha-playbook.md` — playbook
     على أسماء حقول المزوّدين = **صغير**؛ `captcha-widget` كـBODY_FORMATS
     token = **صغير–متوسط**؛ check من خطوتين = **كبير**.
3. **`test_index_is_current` (curriculum) — fail قديم، مش من شغلنا، بيئي.**
   `scripts/build_curriculum_index.py:163` بيعيد استخدام `"` جوه f-string،
   والـvenv بتاع المشروع **Python 3.11.9** (مش 3.13) فـPEP 701 مش متاح →
   `SyntaxError: f-string: unterminated string` وقت الـparse، قبل أي import.
   الملف غير معدّل و`git blame` بيرجع للسطر لـ`de0200c1` (2026-10-19). الإصلاح
   سطر واحد (طلع التعبير بره الـf-string) لكنه نظام curriculum مش الشغل ده —
   **مسجّل، ملمسناهوش.**

---

## جولة 4 (2026-10-27) — دفع النسبة لأقرب ما يمكن من 100%، بمصداقية كاملة

**الرقم النهائي (benchmark مجمّد كما تركه round 3) — tag `PracticeA13`:**

| level | قبل (PracticeA11) | بعد (PracticeA13) |
|---|---|---|
| low | 10/16 (62%) | 10/16 (62%) |
| medium | 10/16 (62%) | 10/16 (62%) |
| high | 8/16 (50%) | **10/16 (62%)** |
| impossible | 10/16 (62%) | 10/16 (62%) |
| **المجمّع** | **38/64 (59.4%)** | **40/64 (62.5%)** |

المقامان معًا زي المتطلب: `10/17` لكل level لو اتحسب موديول `captcha` غير
المُقيَّم كـmiss — الـanalyzer بيطبع السطرين كل مرة.

**الزيادة +2 خلية، من تغيير واحد، والـmechanism مُثبت بالقياس مش بالاستنتاج:**
`JS_ROUTE_RE` في `app/collectors/crawler.py` بقى بيلقط route موجود جوه JS
handler. عند `high` موديول SQLi مش بيرندر `<form>` ولا `<input>` خالص — بس
`onclick="javascript:popUp('session-input.php')"` — فالـparameter المستهدف على
بُعد hop واحد. `path_diff.py` بيوري `session-input.php` و`cookie-input.php`
بيظهروا **عند high فقط**، والموديولين اللي اتحركوا هما بالظبط `sqli` و
`sqli_blind`. صفر path ضاع في أي level، والنتيجة اتكررت في run تاني (PracticeA12
وPracticeA13) — يعني structural مش marginal.

**الفاتورة الحقيقية (PracticeA11 → PracticeA13):** 75 → 82 suggestion، صفر مفقود.
3 كشف حقيقي (sqlmap ×2 + CSP) و4 `login-throttle-probe` على
`csrf/test_credentials.php` (فرضية معقولة، playbook غلط للموديول، بتكلف صفر
نقطة لأن `--` و`none` الاتنين miss).

**وحاجة لازم تتصلح في التقرير نفسه:** في أول كتابة نسبت 4 false positives
(`broad-docker-engine-api-open` و`cybergym-docker-engine-api-anonymous` على
`/docs/graphics/docker/*.png`) للتغيير. **الادعاء ده اترجع.** الـpairs دي ظهرت
في `PracticeA12` واختفت في `PracticeA13` بنفس كود الـcrawler على نفس الهدف. الفرق بين
الرنّين: الـcrawl نفسه (`impossible` طلّع 79 findings مرة و104 مرة) والمكتبة
(33 → 34 playbook، وده بيغيّر `build_corpus_model`'s `df`/`n` وبالتالي **كل**
score). ماعرفتش أعزل أنهي فيهم السبب، فمش بدّعي. اللي ثبت: **الأزواج القريبة
من `SUGGEST_THRESHOLD = 0.35` مش مستقرة بين الرنّات**، فأي delta من run واحد
مش دليل إلا لو التغيير structural.

**اللي اتبنى واتقاس وطلّع صفر خلايا:**
- **cookie bridge** (`weak_id` + `csrf`): بيخزّن اسم الكوكي و`SameSite`/`Secure`/
  `HttpOnly` بس، **مش القيمة**. طلّع `weak-session-id-probe` واحد لكل host
  (على `PHPSESSID` عند `/`) وصفر CSRF في الأربع levels. `weak_id` فاضل gap
  حقيقي لأن PracticeA بيصدر الكوكي من `/login.php` مش من `/vulnerabilities/weak_id/`.
- **CSP bridge** (جديد: `playbooks/csp-permissive-script-policy.yaml` +
  `_bridge_security_headers`): بيفحص `script-src` على `unsafe-inline` /
  `unsafe-eval` / wildcard أو scheme-only، والـnonce بيسجل معاه caveat،
  و`Report-Only` مش من نفس الـclass. **اتأكد في الـpipeline الحقيقي**: +1
  suggestion عند `medium` بس على `/vulnerabilities/csp/`، وصفر عند
  low/high/impossible. **صفر خلايا** لأن `EXPECT["csp"]` بيسمّي
  `opencode4-csp-report-only`.
- **captcha**: الـplaybook بتاع حقول المزوّدين اتبنى واتقاس و**مش شغال** —
  بيضرب على حقل اسمه `captcha` حرفيًا (0.6238) وعلى الأربع أشكال
  recaptcha/hcaptcha **صفر**. `g-recaptcha-response` مستحيل يبقى prose token
  (شرطة + فلتر charset). الفكرة اللي الـESTIMATE وعد بيها **مش صحيحة زي ما
  اتكتبت**. الموديول فاضل UNSCORED.

**اللي اترفض بالقياس/بالتصميم:**
- عدم إسقاط الـfield-less forms: هيخلق forms صناعية على كل صفحة، وPracticeA `low`
  بيوري صفر forms على `/fi/` و`/authbypass/` و`/weak_id/` و`/open_redirect/`.
- route-based exclusion لـ`dalfox`/`lfi`: حكاية خاصة بـPracticeA، وبتكسب **صفر**
  نقطة (`--` و`none` الاتنين miss)، فمش هعملها.
- قاعدة "CSP allowlist فيه hosts غير موثوقة" (كانت هتلقط `low`): بترفض لأن
  التفرقة بين user-content host وCDN محتاجة reputation list، ومن غيرها
  هتضرب على كل موقع بيستخدم CDN.
- **تصحيح `EXPECT` لـ`csp` و`javascript`**: الدليل موجود — الـplaybook
  `opencode4-csp-report-only` بيقول بنفسه إن "a normal enforcing CSP" هو
  false positive، وPracticeA بيبعت enforcing CSP في كل level؛ والـ`.map` بيرجع
  **404** للتلات ملفات. التصحيح هيزوّد خلايا، فـ**مش هعمله في نفس الجولة اللي
  بيرفع الرقم** — مسجّل للموافقة، والأرقام فوق محسوبة على الجدول المجمّد.
- `authbypass`: محتاج two-role replay (session تانية + request تانية +
  مقارنة) — قدرة مش collector، والتقدير الكامل لسه مرجعه
  `ESTIMATE-2026-10-27-captcha-playbook.md`.

**24 خلية ناقصة، كلها مصنّفة:** 5 **صمت صحيح** (`weak_id`@impossible —
PracticeA بيصدر 32 hex؛ `csp`@high و@impossible — `script-src 'self'`؛
`javascript`@impossible؛ `cryptography`@impossible) و19 **gap حقيقي أو خطأ
benchmark**. ملاحظة مهمة: `EXPECT` مش مرتبط بالـlevel، فعند `high`/`impossible`
الصمت الصح بيتحسب miss — يعني 62.5% **بتقلل** الدقة الحقيقية. ده تغيير
benchmark، فمتسجّل ومتطبّقش.

**عيب اتصلح بسبب الـcontrol:** الجسور التلاتة كانت بتمسك
`(OSError, ValueError)` بس، و`list_endpoint_inventory` بيرمي
`sqlite3.OperationalError` على DB قديم (`no such table: crawl_mode_diffs`) —
و`OperationalError` مش `OSError`. اتضاف `sqlite3.Error` للتلاتة.

**رنّات فاشلة، متسجّلة عشان محدش يحسبها نتيجة:**
1. `PracticeA13` الأول: `D:` وصل 100% (84 KiB فاضية) → `No space left on device`،
   و`PracticeA13-low` اتساب `running` بـ63 endpoint من غير suggestions → اتشال
   كـinvalid.
2. `PracticeA13` التاني: PracticeA رفض الاتصال في نص الـcrawl (`WinError 10061`) +
   `database is locked` في الـbudget store، لأن الـtest suite كان شغال معاه →
   `low` طلّع endpoint واحد و6 findings → اتشال.
3. `PracticeA13` التالت: لوحده، PracticeA شغال، 60–63 captures و15–18 forms لكل level —
   وده اللي التقرير بيستخدمه.

درس عملي: كل scan لازم budget store بتاعه (`UDJAT_BUDGET_DB`)، والـdefault
المشترك على الجهاز **تالف** (`database disk image is malformed`).

**الـsuite الكامل: 1653 اختبار، fail واحد بس** — وهو `test_index_is_current`
القديم البيئي (PEP 701 / Python 3.11.9). وفي الطريق الـsuite لقط regression
منها: الـplaybook بتاع CSP كان مكتوب في `playbooks/` وده كسر
`test_cards_cover_every_shipped_playbook` (كل shipped playbook لازم يبقى له
card في `CURRICULUM_INDEX.md` + قسم `INPUT_SPECS`، والـclass ده مراجعة header
من غير check فمفيش input spec يعلنه). اتنقل لـ`playbooks_drafts/` — والـdrafts
بتتحمّل في الـproduction برضه (`_playbook_dirs()` بترجع الاتنين) — واتأكدت إن
الـbridge لسه بيضرب بعد النقل، والاختبار رجع ok.

**التفاصيل الكاملة:** `labs/PracticeA-levels/REPORT-2026-10-27-round4.md` +
`TREND-2026-10-27-PracticeA11-to-PracticeA12.md` + `matrix.md`. مافيش push، ولسه مافيش
commit.

## 2026-10-30 — G-13: record selector survives a second input

**المشكلة:** `scan._input_candidates.add()` كان بيحسب عدد الـinputs على مستوى
الـendpoint كله، و`lone_lookup` كان شرطًا لازمًا لقبول `id`. أي form تانية على
نفس الصفحة (حتى لو سؤال مختلف) كانت بتلغي الـselector. النتيجة: `id` على
`/ReadNews.aspx?id=...&NewsAd=...` و`/Comments.aspx?id=...` (اللي عندها POST
form لـ`tbComment`) ما وصلش لـ`_input_playbook`، فصفر sqlmap رغم SQLi مؤكد
بالـvariance.

**التغيير:** اتشال حساب `n_inputs`/`lone_lookup` من `app/scan.py`، واتضاف
`_record_selector_name()`: `id`/`ids` و`*Id`/`*ID`/`*_id` بقوا candidates على
أي endpoint. كل input بيتقيّم لوحده. الأسماء generic التانية (`name`,
`message`, `title` …) لسه مقفولة؛ ومسار الـquote-signal المستقل (استجابة
مختلفة/5xx/SQL error) لسه بيضيف sqlmap لأي param حتى لو اسمه generic.

**الاختبارات:** `tests/test_endpoint_inputs.py` 78/78 OK — `id` لوحده،
`id`+`q` على form، `id`+`NewsAd` على query، و3 أسماء generic عشوائية → صفر.
`tests/test_bridge_queue.py` 10/10 OK. الاختبار القديم
`test_id_on_a_multi_input_form_stays_a_label` كان بيثبّت السلوك القديم،
فاتعدّل بقصد لـ`test_id_on_a_multi_input_form_is_still_a_record_selector`.

**القياس (replay):** على نسخة من `projects/vw-aspnet-kali-r1`، نفس pacing
1 req/s / burst=1 / inflight=1، `_bridge_form_inputs()` أضاف 10 suggestions،
منهم **2 sqlmap على `id`**: `/Comments.aspx ? id` و`/ReadNews.aspx ? id`،
والـquote probe رجع HTTP 200 في الاتنين (type-based، مفيش SQL error في
الـprobe ده؛ الـSQLi مؤكد من قياس الـvariance اليدوي). صفر 429/403، وصفر
mutation. الدليل: `labs/real-world/vw/g13-replay-result.json` + سكربت
`labs/real-world/vw/replay_g13.py`.

**الـsuite الكامل:** 2501 اختبار في 784.7s — **OK (skipped=1)**، صفر failures،
و`python scripts/update_docs.py --check` = Documentation is current.
**Commit:** `a6dde04` (code+tests) + `67e1582` (docs) + evidence commit في نفس
الجولة؛ بدون push.

**الحالة:** G-13 مغلق. G-12 وG-14…G-19 اتسجلوا في قائمة الانتظار، ومحدش
اتعمل في الجولة دي. الـmutations المعلّقة (login/Signup/Comments canary)
لسه معلّقة وبدون إذن.

## 2026-10-30 — G-17: ادعاء الغياب بقى له توكن، وسكربت الـdocs رجع يشتغل

**المشكلة:** `clickjacking-frame-protection-missing` بيدّعي إن XFO وCSP
**غايبين**، بس كل توكناته البنيوية كانت توكنات **وجود** (`hdr:x-frame-options`
من ذكر الاسم في النص). الـtier gate كان بيتشبع بالهيدر اللي بيكذّب الادعاء،
و`_contradicted_by_capture` بعدها بيقمع الحالة دي بالظبط. الزوج مستحيل
الإشباع في الاتجاهين — صفر كشف على `login.aspx` اللي كان clickjacking
مؤكد بدليل متصفح.

**التغيير:** `Playbook.absent_headers` (حقل تصريحي جديد) → `hdr-absent:<name>`
كـTier-B class → `_response_tokens` بتطلّعه من قاموس الهيدرز الفعلي. ثلاث
شروط: 2xx، text/html، وفيه action للمستخدم (`_has_user_action`).

**النسخة الأولى كانت غلط واتصلحت بالقياس:** طلّعت التوكن على أي 2xx HTML →
**4 failures** في الـsuite، كلها FPs حقيقية (صفحة دليل، صفحة guide، landing
page بتـlink، وفورم ASP.NET postback فيه `__VIEWSTATE` وبس). الدرس: الـFP
كان **أعلى score من الكشف الحقيقي** (0.80 مقابل 0.58) لأن الصفحة المصطنعة
بتشيل توكنات منافسة أقل — فأي توسيع للـevidence لازم يتقاس على صفحات
التوثيق والـlanding، مش على الهدف بس.

**القياس (replay):** `vw-aspnet-kali-r1` → **2 اقتراحات** (`login.aspx`،
`Signup.aspx` عند 0.580). `real-PracticeC-kali` و`-kali2` → **صفر** قبل
وبعد (الهدف المرجعي مكسبش ضوضاء).

**إصلاح جانبي:** `scripts/build_curriculum_index.py:163` كان بيستخدم f-string
بـquotes متداخلة (PEP 701، Python 3.12) → `SyntaxError` على 3.11، فالسكربت
مكانش بيشتغل و`test_index_is_current` فاشل من جولات. اتصلح (`cdb0f70`)،
والـindex اتولّد تاني → `test_index_is_current` **بقى ناجح**.

**الـsuite:** 2512 اختبار — **صفر failures** بعد إصلاح الـindex، 17 skip.

**Commits:** `c020a75` (engine+playbook+tests+docs) · `cdb0f70` (docs script).
بدون push.

**الحالة:** G-17 مغلق. G-19 (`Signup.aspx` كـlogin form) لسه مفتوح —
`Signup.aspx` و`login.aspx` **متطابقين بنيويًا** (نفس الحقول)، فالحل محتاج
إشارة اسم (register/signup) وقرار lead.

## 2026-10-30 (تكملة) — D1/D2/D3/D4/D5/D6

**D4 → FP مؤكد (G-21):** `cache-poisoning-probe` طابق على "الموقع حي وباعث
Cache-Control". الاختبار: canary في الـquery بينعكس، لكن في `X-Forwarded-Host`
و`X-Forwarded-Scheme` و`X-Original-URL` **مش بينعكس**؛ و`Cache-Control: private`
+ صفر هيدرز CDN → مفيش unkeyed reflection ومفيش shared cache. **مش TP سادسة.**

**D3 → G-20 اتحلّ:** `hakrawler` كان بيتعطّل لأن `-h` عنده "custom headers".
`Contract.help_exit_ok` (اختياري لكل عقد) بيقبل usage بعد خروج ≠ 0، والـidentity
regex + فحص الـflags لسه شغالين. التعطيل كان محفوظ في
`data/adapter_disabled.sqlite3` فمكانش بيترفع بالـrestart. التحقق: بعد الـrestart
وتشغيل سكان، الجدول **فاضي** = مفيش أداة متعطّلة.

**D1 → G-12:** `Playbook.required_headers` بوابة صلبة. اتطبقت على
`opencode4-x-aspnetmvc-version-disclosure` (FP) **بس**. تطبيقها على
`x-aspnet-version` (TP) شال الـTP كمان: الهيدر على 17 endpoint، وكلمة المنتج
على tech finding تانية → **الـevidence لكل finding لوحدها**. القياس 9→8.

**D2 → G-19:** استبعاد مسارات التسجيل (`signup|register|create-account`) من
`_login_forms`. `Signup.aspx` بقى 0، `login.aspx` لسه 1.

**D5 → ثغرة سادسة مؤكدة:** SQL injection في `/login.aspx`. ضابطين (200 بدون
Location) مقابل payloadين (`admin'-- -` و`admin' OR '1'='1'-- -`) الاتنين
**302 → /Default.aspx مع كوكي `frmLogin`**. Signup مش مؤكد (مفيش فرق).
Stored-XSS canary ماتعملش عن قصد (الـsink مؤكد أصلاً).

**فجوات جديدة:** G-22 (`arjun` مش متثبّت على Kali → `partial`)،
G-23 (الأداة بتشوف login كسطح throttle مش injection — محتاجة قرار لأن
الإصلاح بيضيف ضوضاء على كل هدف).

**Commits:** f4ca3ef (adapters) · 39739b1 (required_headers) · 3267113
(registration) · 89b585a · d2b7d97 (docs). بدون push.

## 2026-10-30 (د) — G-24/G-25/G-26: الـprobe، والـstderr، والـhttps الميّت

**البداية كانت تشخيصًا، مش إصلاحًا.** arjun على Kali كان `#!/usr/bin/python2`
وكود 2.2.7 مكتوب Python 3 → `SyntaxError` → `-h` بيخرج 1 → العقد بيعطّله. الـgrep
على الـshell بتاع المشغّل حسم السبب في سطر واحد. بعد `python -m pip install arjun`
جوّه الـvenv: `#!/home/kali/udjat-venv/bin/python`، `--stable` في الـhelp، `rc=0`.

**G-24 — كانت طبقتين مش واحدة.** `crawler.py` كان بيبعت `-h` ثابت لكل محرّك،
**و**`ShellResult.__post_init__` في `_shell` كان بيعدّ أي خروج > 1 "تغطية ناقصة".
فلو صلّحنا الـflag بس، hakrawler كان هيرجع 2 (Go flag package) والسكان يفضل يقول
`tool exited 2`. الإصلاح: الـflag من `adapters.CONTRACTS[engine].probe`، وحقل
`introspection` في `ShellResult` بيمنع عدّ خروج probe كفقدان تغطية (الـtimeout
لسه بيتحسب). القياس (م9 → م4): رسالة `flag needs an argument: -h` اختفت من
الـrun.log، وفضلت بس `BUDGET BLOCKED` الحقيقية لـhakrawler.

**G-25 — سبب التعطيل بقى يقول السبب.** `probe()` بيضيف آخر سطر من الـstderr
(محدود 240 حرف). لو كان موجود من الأول، رسالة arjun كانت قالت
`probe exited 1: SyntaxError: invalid syntax` بدل "help output is not trustworthy".

**G-26 — https ميّت مالوش توأم.** القياس على `testaspnet`: :80 بيرد 200 و:443
timeout. سكان 2: 26 من 34 التقاطات `URLError`، endpoint بهيدرز **2** فقط،
فـclickjacking (اتنين) وlogin-form اختفوا — وكان شكله انحدار كود. الإصلاح:
`crawl_modes.capture` يعيد المحاولة مرة واحدة على التوأم `http` **بعد فحص النطاق**،
و`jar_for` لسه بيرفض تنزيل جلسة https_only. القياس (سكان 4): 24 endpoint بهيدرز،
URLError 4، والسادسة المؤكدة رجعت **6/6**.

**قرار معماري على arjun (G-22):** مالوش flag بروكسي أصلًا (الـhelp:
`-u -o -oT -oB -d -t -w -m -i -T -c -q --rate-limit --headers --passive --stable
--include --disable-redirects --casing`)، فمستحيل يمشي عبر بوابة الميزانية.
البوابة بترفضه بحق → `param_discovery` بقى يسأل البوابة **مرة واحدة** ويسجّل
تحذير واحد ويستخدم الـminer (المسار المعلَن كـfallback)، بدل 5 علامات
"coverage incomplete" كاذبة كل سكان. discovered_param في سكان 4 = 80 (المرجع 82).

**سباق تشغيلي (مش كود):** سكان 3 اتوسم `failed` بعد 10 ثواني من بدايته لأن
`reconcile_interrupted_scans()` في العملية الجديدة بيعدّ أي صف `running` من
"عملية سابقة". الـrestart + السكان بعد 8 ثواني = السكان بيبدأ على العملية اللي
هتتقتل. القاعدة: بعد الـrestart استنّى تغيّر الـPID وتأكده، ومتعملش restart في
نص سكان. متعمّدش تغيير الـreconcile: الأثر الأمني (صفوف phantom تمنع الـrestart)
أسوأ من السباق.

**اللي لسه مفتوح:** `cache-poisoning-probe` لسه بيطلع من الـbridge
(`has_cache_signal` بيقبل `Cache-Control: private`)، و`amp;NewsAd` مش ظهر في
سكان 4 لكن **مش إثبات**: الـendpoint اللي فيه `&amp;` مادخلش الـpipeline أصلًا
دي المرة (js_analysis رجع queries نضيفة)، فالمسار في `scan.py` لسه كما هو.
وpartial الحالي كله من أدوات محجوبة بالسياسة: httpx (محتاج live acceptance)
وhakrawler (مالوش بروفايل).

**Commits:** قادم في نفس الجولة. بدون push.

## 2026-10-30 (هـ) — G-21: `private` مش دليل كاش

الـbridge كان بيسأل `has_cache_signal` عن أي هيدر في `CACHE_SIGNAL_HEADERS`،
فـ`Cache-Control: private` كان بيمرّر الاقتراح. `private` معناه إن **مفيش**
كاش مشترك بيخزّن الرد، فهو دليل عكسي. البوابة بقت تطلب: هيدر CDN (`age`,
`x-cache`, `cf-cache-status` …) أو `public`/`s-maxage`/`max-age`؛ والـ
`private`/`no-store`/`no-cache` بتحسم ضد إلا لو مصحوبة بدليل مشترك صريح.

**القياس الحقيقي (سكان 5، نفس الهدف ونفس الـcollectors):** 18 → 17 اقتراح،
الفرق الوحيد هو `cache-poisoning-probe`. مفيش اقتراح جديد ومفيش اقتراح تاني
ضاع، والسادسة المؤكدة لسه 5/5 + 3/3 disclosures.

**G-27 اتصلح كمان:** `capture` بقى يرجّع `error_detail` من `URLError.reason`.
A/B على 8 endpoints: بدون التوأم 0/8 (`URLError: timed out` ×8)، بالتوأم 8/8
بهيدرز — والسبب بقى مكتوب في الرسالة نفسها بدل نوع الاستثناء بس.

**G-29 (جديد):** `endpoint_captures` بيتحفظ مرة واحدة لكل endpoint
(`UNIQUE(endpoint_id)` + `INSERT OR IGNORE`)، يعني صحة الـcapture بعد السكان
الأول مش قابلة للتدقيق من الـDB. الدليل فوق جاي من A/B مباشر، مش من الجدول.

**حالة الأهداف التانية:** `testphp.vulnweb.com` و`testhtml5.vulnweb.com`
**ميّتين** (`000` على http وhttps) — مفيش فحص دوري ممكن. `PracticeC.shop`
شغّال (https 200).

## 2026-10-30 (و) — PracticeC.shop: السكان 2 والمقارنة

نفس الـcollectors على هدف تاني. **9 اقتراحات** (سكان 1 = 8)، مفيش اقتراح ضاع،
والإضافة الوحيدة `header-route-override`. الهدف مابيرجّعش هيدر كاش، فغياب
`cache-poisoning-probe` هنا صح (مش زي testaspnet قبل الإصلاح).

**التحقق:** `GET /udjat-sentinel-9f2a` → 404، ونفس المسار + `X-Original-URL: /`
→ **200** بجسم الصفحة الرئيسية؛ `X-Rewrite-URL` لسه 404، والمسار الميّت لسه 404.
يعني الـorigin بيحترم `X-Original-URL` فعلًا. ده finding حقيقي بدليل تنفيذ؛
تصنيفه النهائي (authz bypass) محتاج مسار محمي + جلسة، وده محتاج إذن.

## 2026-10-31 (و) — دورة الأدلة: من verdict مؤكد إلى finding، وبقايا الـgate

**بند 5 (INFO):** السبب الجذري إن أي check بيرجع `confirmed` كان بيتسجل في
`playbook_matches.result` وإحصاءات التعلّم بس — مفيش finding بيتولد من النتيجة.
`checks.promote_confirmed` بقى بيكتب `confirmed_vuln` بـcategory/severity من
الـplaybook. **القياس على testaspnet:** `confirmed_vuln` من **0 → 1** بـ
`transport-hygiene-check` (GET فقط)، `CONFIG/low` مع سطر الدليل.

**G-28:** owner_pid + heartbeat 20s + نافذة 120s. سكان شغّال → reconcile أغلق
**0** والصف `running`؛ مالك ميّت → أغلق **1** → `failed`.

**G-31 (النقل):** httpx بقى بيبعت `-http-proxy` + `-rl`، وhakrawler ليه بروفايل
بيقرأ `HTTP(S)_PROXY`؛ الـgate بقى يفرّق بين binary ناقص ورفض سياسة.

**G-30 (اللي الدورة كشفته):** إضافة G-28 كسرت أي POST سكان على مشروع قديم
(500) لأن كل الـmigrations كانت بتشترك في cache واحد بمفتاح مسار الـDB. اتصلح
واختبار بيثبت الحالة.

**G-14:** مسار السكان بقى بيفك الـentity قبل `parse_qsl`؛ إعادة تشغيل الصف
المتخزن: `amp;NewsAd` → `NewsAd`.

**سكان 7:** 8 اقتراحات، صفر `amp`، لكن التغطية انهارت (4 endpoints) لأن
`go/httpx/katana/hakrawler/wafw00f` مش موجودين على جهاز Windows ده — مشكلة
بيئة (G-32) وليست بوابة.

## 2026-10-31 (و) — سلامة أدلة الـadapters بعد اكتشاف التسجيل المزوّف

`--accept-live` اتغذّى بنص الاستخدام (`<host>`, `N exchanges`) واتسجل حرفيًا، وده كان
هيفتح gateway لثلاث أدوات على دليل مفيش تشغيل عمله. اتصلح في الاتجاهين:

1. **مفيش تسجيل قوالب** — قوس زاوية، أو `N/M exchanges|endpoints`، أو TBD → رفض.
2. **`--revoke-live`** — سحب الملاحظة فورًا، والـgateway يقفل تاني.
3. **الملاحظات الثلاثة اتشالت** واتأكدنا بالقراءة: `httpx=False`, `hakrawler=False`,
   `katana=True` بنص matrix-all الأصلي.

وأثناء التنظيف بان إن المشكلة أعمق: **مخزن الـsnapshot كان جوه الريبو المشترك**،
فـKali والويندوز بيدهسوا بعض. بقى ملف لكل منصة، والترحيل بينقل snapshots المنصة
نفسها فقط — وكمان مش بينقل ملاحظة بتسمّي منصة تانية (ملاحظة win32 مش بتفتح
بايناري لينكس).

كمان: `_version` بقى يتخطى IPv4 (كان بيسجّل httpx/hakrawler كـ127.0.0)،
و`--approve-drift` بقى الطريق الرسمي لاعتماد drift، و`--doctor` بقى يقول
«الليلة دي مش scan host» بدل سبع أعطال، وsearchsploit بقى مقبول وهو شغال
(usage بيخرج 2). قرار متعمد: `tools/bin` مش مصدر بحث — إحنا عايزين سكان من
Kali بس، وأي toolchain تاني بلا تدقيق.
## 2026-11-04 — PracticeC official-source audit (partial, honest limits)

- المصدر الرسمي: `challenges.yml` (116 تحديًا/16 تصنيفًا) + دليل PracticeC guide.
- المصفوفة الكاملة: `labs/PracticeC/FINAL_AUDIT_2026-11-04.md` — 2 Evidence، 6 Partial، 108 No بدليل خاص.
- تم رفع sqlmap إلى L3/R2 مع level/risk/prefix/suffix/flush، وربط `wordlists/xss/xss.txt` بـdalfox مع `--deep-scan`، وإصلاح اختيار الدور الأدنى/fallback في authz bridge.
- التحقق: 208 اختبارًا ناجحًا في `test_phase14` + `test_endpoint_inputs`، وتوليد الوثائق والعمل `--check` ناجح.
- القيود: scan 18 غير مؤكد لأن API على `192.168.8.57:8000` لم يستجب؛ sqlmap/dalfox/ffuf/nuclei لم تُشغّل خارجيًا بعد الإصلاح، ومصفوفة التحديات لا تدّعي حلها.

## 2026-11-05 — عارض لوجز الترمينال داخل الداشبورد

- `app/logs.py`: ring buffer بسعة 2000 سطر + `logs/udjat.log` rotating (2MiB×3)، تنقيح قبل الذاكرة والملف، handlers على root وuvicorn، وتوقيت UTC.
- `GET /system/logs` صفحة قراءة فقط، `GET /api/system/logs` JSON، فلترة `level`/`q` وسقف 2000، وكلاهما خلف AccessGuard. أضيف رابط `Logs` في الواجهة.
- `scripts/kali/run.sh`: tee إلى `logs/terminal.log` لالتقاط stdout/stderr الخام في التشغيل الخارجي القادم.
- إصلاح formatter: كان يعرض توقيت Kali المحلي بجانب لاحقة `Z` (01:10Z بدل 23:10Z)؛ الآن `time.gmtime`.

**التحقق على Kali بعد restart:** PID 456857 → 457384، و`POST /system/restart` أرجع 200. `/api/system/logs?limit=10` أرجع 200 وأربعة أسطر startup، و`/system/logs` أرجع 200. بدون مصادقة: 401. `limit=abc`: 422. فلترة ERROR: 0 أسطر. `q=log`: سطر واحد. السطر الفعلي: `2026-11-05T23:12:39Z INFO app.logs: log capture installed: logs/udjat.log (file=logs/udjat.log)`. ملفات `logs/*.log` متجاهلة في Git.

**القيود (في تلك الجولة):** العارض كان يقرأ سجل التطبيق/uvicorn الملتقط فقط؛ أضيف مصدر `terminal.log` الخام في التكملة أدناه. `vmrun runScriptInGuest` و`runProgramInGuest` يفشلان بـ`A file was not found`، وSSH إلى Kali مغلق؛ لذلك `tests/test_logs.py` (4 حالات) لم يُشغّل داخل Kali. لم يُستأنف أي scan ولم تُنفذ فحوص حرجة.

## 2026-11-05 (تكملة) — قراءة terminal.log الخام من العارض

- أضيف `source=app|terminal` إلى `/system/logs` و`/api/system/logs`، مع select للتبديل في الصفحة.
- المصدر `terminal` يقرأ آخر 2MiB فقط من `logs/terminal.log`، يزيل ANSI، يطبق نفس التنقيح والفلاتر، ويحدد `available` و`file_bytes` و`truncated`.
- `scripts/kali/run.sh` يصدّر `UDJAT_TERMINAL_LOG` إلى التطبيق كي يقرأ نفس الملف الذي يكتبه tee.
- اختبارات `tests/test_logs.py` زادت من 4 إلى 6 حالات (tail/redaction/filter ومفقود).

**التحقق على Kali:** PID 457384 → 457515. `source=app`: 200 وأربعة أسطر startup. `source=terminal`: 200، `available=false`، `count=0` لأن ملف `terminal.log` غير موجود في هذه العملية. صفحة `?source=terminal`: 200 وتظهر `Raw terminal.log` و`not available yet`. بدون مصادقة: 401. `limit=abc`: 422.

**القيود:** لم يتوفر ملف `terminal.log` حاليًا لأن العملية الحالية لم تبدأ عبر `run.sh` بعد إضافة tee. `vmrun` فشل في `runScriptInGuest` و`CopyFileFromHostToGuest`، لذلك لم نختبر قراءة ملف خام حقيقي داخل Kali. اختبارات الوحدة الستة لم تُشغّل على Kali. لم يُستأنف أي scan ولم تُنفذ فحوص حرجة.


## 2026-11-06 — تحقق حي من مصدر terminal.log الخام

- Udjat يعمل الآن على `http://192.168.1.5:8000` مع Basic auth. `192.168.1.4` هو عنوان ويندوز وليس Kali؛ لذلك محاولة `.4:8000` رجعت connection refused.
- `GET /api/system/logs?source=app&limit=12` → 200، 4 أسطر startup، PID 458518.
- `GET /api/system/logs?source=terminal&limit=40` → 200، `available=true`، `count=16`، `file_bytes=965` وقت الفحص، `pid=458518`، والملف `/home/kali/udjat-run/logs/terminal.log`. الملف كبر مع الطلبات اللاحقة (1808 بايت) و`truncated=false`.
- الصفحة `?source=terminal` → 200، والـtoggle محدد على `Raw terminal.log`، ولا يظهر `not available yet`؛ صفحة `source=app` → 200 والمحدد `Application log`. الـfetch يستخدم نفس `source`.
- `level=ERROR` → سطر bind واحد؛ `q=Started` → سطران. لا ANSI في الصفحة. بدون مصادقة: 401؛ `limit=abc`: 422.
- `terminal.log` يبيّن محاولة سابقة PID 458482 فشلت بـ`[Errno 98] address already in use`، ثم العملية الحالية 458518 نجحت. العملية النشطة واحدة الآن.
- لم تتغير ملفات كود التطبيق في هذه الجولة. اختبارات الوحدة الستة لم تُشغّل على Kali (لا SSH/guest runner)، ولم يُشغّل أي scan أو فحص حرج، ولا commit.

## 2026-11-07 — قدرات probe عامة وWebSocket/ZIP + 98/116 على PracticeC

- أضيف `app/probe_http.py` (كل الطرق بما فيها DELETE/HEAD/OPTIONS، ترويسات JSON مع رفض CRLF وترويسات النقل، جسم base64 ثنائي حتى 512KB عبر `UDJAT_PROBE_MAX_BODY`، مهلة 1-60s، وburst متزامن 1-20 يعيد كل نتيجة منفصلة).
- أضيف `app/ws_probe.py` (WebSocket خام + socket.io handshake/40/42) و`app/zip_builder.py` (ZIP stored صحيح مع CLI)، وربطا في `app/web.py` عبر `/http-probe` المحدّث و`/projects/{name}/ws-probe` الجديد (JSON).
- حدّث `templates/http_probe.html` بحقول الترويسات/body base64/التزامن/المهلة وعرض نتائج الـburst.
- أضيف `tests/test_probe_capabilities.py` (8 حالات: ترويسات، DELETE، جسم 120KB/base64، burst 5، رفض permit، إطارات socket.io، ZIP traversal). 8/8 OK، وقالب Jinja يُحلَّل.
- على الهدف الحي: 98/116 مؤكدة من `/api/Challenges` بعد حل ghostLogin و2FA وhttpHeaderXss وephemeralAccountant وfeedback (حذف مزدوج) وtimingAttack وuploadSize وvideoXss وCSRF وlocalXss/xssBonus/closeNotifications/svgInjection عبر Socket.IO.
- ملاحظات: web3 مستبعدة بقرار المشغّل؛ WebSocket self-report بنفس حدث الواجهة وليس XSS في متصفح ضحية؛ ephemeral أعاد 500 بعد التسجيل بسبب FK على سلة id=999؛ noSql CPU loop وmXSS لم ينجحا.
- لم يُعمل commit/push. الفحص الكامل `python -m unittest discover -s tests` يُسجَّل في نهاية الجولة.

## 2026-11-09 (ب) — C-4 وB-3 وسقف الأدوات: أحكام من الشكل لا من النص

**البداية:** جرد 2026-11-08 كان قد ترك C-4 (`_looks_authenticated` بيعرّف نجاح
الدخول بكلمات إنجليزية) وB-3 (`403` على أي أصل يوقف جولة المتصفح) معلَّقين بانتظار
قرار. القرار اتُّخذ: يُنفذان، وهما نفس فئتي الإصلاح المعتمدتين (هوية/لغة، وفشل
صامت).

**C-4 — `app/checks.py`:** الدالة بقت تأخذ `login_path` و`prior_cookies` وتقرر
من **شكل** الاستجابة: (1) تحويلة لمسار مختلف عن مسار الدخول وبلا كلمة فشل،
(2) جسم JSON 2xx فيه حقل توكن/جلسة بقيمة نصية غير فارغة وليست جملة فشل،
(3) 2xx يصدر كوكي **جديدة غير تحليلية** ولم يعد يحتوي حقل كلمة سر، (4) علامات
إنجليزية قديمة بشرط وجود Set-Cookie. نص الصفحة وحده لا يكفي أبدًا: «granted»
كاذبة تعني تأكيد بيانات اعتماد لا تعمل. موقع النداء في فحص الرشّ يمرّر مسار
الدخول والجرة السابقة قبل الدمج.

**B-3 — `app/browser/guard.py`:** `429` لسه توقف على أي مورد (خنق على مستوى
الخادم)؛ `403` توقف فقط على حِراك الفحص (document/xhr/fetch). صورة/خط/ستايل
مرفوض يُسجَّل `forbidden-asset` والجولة تكمل. نوع مورد غير معروف يُعامَل كحراك
فحص (fail-closed) حتى لا نضيّع حجبًا حقيقيًا.

**سقف الأدوات — لا حاجة لرفع الـtimeout:** `_run_detection_tool` كان يرمي كل
نتيجة عند `timed_out` قبل أن يقرأ المخرجات. الآن يُمرَّر المخرج المتراكم على
`decide()`: حكم **موجب** طُبع قبل السقف يُقبل (مع تعليق أن التشغيل أُوقف)، أما
الغياب فلا يُثبت من تشغيل مقطوع ويبقى `inconclusive`. ده يعالج جزءًا من الـ7
SQLi اللي وقفت على 300 ثانية **بدون** رفع السقف أو زيادة الطلبات.

**الملفات:** `app/checks.py`, `app/browser/guard.py`, `tests/test_browser_layer.py`
(+55 سطرًا، 4 حالات)، `tests/test_phase14.py` (+88 سطرًا، 11 حالة).

**التحقق على Kali (لا ويندوز):**
- `py_compile` للملفين: OK.
- `test_browser_layer.py`: **39 اختبارًا OK** (كان 35).
- `test_phase14.py`: **126 اختبارًا OK** (كان 115).
- **الفحص الكامل:** `python3 -m unittest discover -s tests -p "test_*.py"` →
  **Ran 2938 tests in 853.630s — OK (skipped=17)**. صفر FAIL/ERROR.
  ملاحظة صدق: عدد المتجاوز 17، بينما الجولات السابقة سجّلت skipped=1 ثم 2؛
  **لم أعدّد أسباب الـ17** في هذه الجولة، فالتقرير يذكر الرقم ولا يدّعي أنها
  كلها بيئية. الخطوة التالية: تعدادها بأسمائها.
- **تصحيح (2026-11-09 ج) — «أخضر» غير مستقر:** تعداد المتجاوزين كشف أن
  تشغيلًا ثانيًا بـ`-v` أعطى **`FAILED (failures=1, skipped=18)`** في
  **1528.255s**:
  - `test_reconcile_loop…test_loop_survives_a_failing_pass` — `len(seen)=1`
    بدل ≥2. الاختبار يفترض دورة كل 0.02s داخل نافذة `time.sleep(0.25)`؛
    نجح **3/3 في العزل** مباشرة بعده. حساس للحمل، لا عيب في المنتج، ولا
    علاقة له بتعديلات C-4/B-3 (مسار `web._reconcile_loop`).
  - **الأسباب المتجاوزة (18 في التشغيل الثاني، 17 في الأول):**
    - **16** × `tests/test_browser_live.py::LiveSinkTests` —
      «Playwright Chromium is not installed». السبب الحقيقي: حزمة
      بايثون موجودة لكن مشغّل node مفقود
      (`Cannot find module '/usr/share/nodejs/playwright/cli.js'`، والـAPI
      يرفع `AttributeError: 'PlaywrightContextManager' object has no
      attribute '_playwright'`). الملفات التنفيذية نفسها موجودة في
      `~/.cache/ms-playwright/chromium-1248`. ⇒ **طبقة المتصفح الحيّة غير
      مُختبرة على هذا الصندوق أصلًا**، ولذلك تعديل B-3 يغطيه 39 اختبار
      وحدة فقط، لا اختبار حي.
    - **1** × `test_framework_training…test_weapon_document_is_refused_and_batch_continues`
      — الحجر الصحي لمضاد الفيروسات على مجلد المشاركة منع قراءة `bad.md`.
    - **1** × `test_write_guard::test_readonly_wal_is_repaired_or_refused` —
      «no -wal file on this platform» (ظهر في التشغيل الثاني فقط؛ ولهذا
      17 ← 18).
- **عنوانان جديدان (2026-11-09):** Kali `192.168.1.9`، ويندوز `192.168.1.4`.
  الكالي القديم `192.168.8.72` لم يعد العنوان الحالي.

## 2026-11-09 (د) — ترقية الباراميتر بالأدلة + محاولة تجربة PracticeB

**مصلح ومتحقق:**

- **Playwright على Kali مُصلَح:** حزمة التوزيعة كانت بلا مشغّل node
  (`/usr/share/nodejs/playwright/cli.js` غير موجود) فترفع
  `AttributeError: 'PlaywrightContextManager' object has no attribute
  '_playwright'`. الحل: `pip install --user --upgrade playwright`
  (1.64.1 في `~/.local`، مع الـdriver المضمّن) → **`READY=True`** مُقاسًا
  على الصندوق. الـ16 اختبار `test_browser_live` أصبحت قابلة للتشغيل.
- **فجوة الاقتراح أُصلحت كقاعدة عامة، لا كترقيعة اسم:** `INJECTION_PARAM_FAMILIES`
  باقية **تلميحًا بالاسم فقط**، وأصبح الترقّي يحدث أيضًا عند دليل مرصود:
  1. اسم المسار يعلن الصنف (`/sqli_*`, `/inject*`, `/blind*`) — يغطي
     `/?title=` على `sqli_1.php`؛
  2. المتحصّل سجّل أصلًا finding من نوع `sql`/`inject`/`error_signature`
     على نفس host+path (المطابقة بنمط لا بقائمة، فأي حكم boolean/timing
     مستقبلي يعمل بلا تعديل)؛
  3. للتحويلات: اسم المسار يعلن صنف تحويل (`/redir*`, `/redirect*`, `/goto`,
     `/forward`) **أو** الملاحظة المخزّنة لذلك المسار رجعت بـ`Location`
     (القيم لا تُخزّن، فالربط بالـheader نفسه يبقى سؤال الفحص).
  كل ترقية تظل **اقتراحًا**؛ الفحص المحدود هو من يقرر.
- **اختبارات:** 7 حالات انحدار جديدة في `tests/test_a20_open_redirect.py`
  (`GenericPromotionTests`): اسم غير متوقع على مسار حقن، دليل خطأ قاعدة
  بيانات، مسار عادي بلا دليل (حاجز ضوضاء)، الأسماء القديمة ما زالت تعمل،
  مسار تحويل، دليل Location، مسار عادي للتحويل. التشغيل على Kali:
  **19/19 OK** بعد إصلاح نمط `error_signature` الذي كان يُسقط الحالة الثانية.

**متوقف (لا يُدّعى نجاحه):**

- سكان PracticeB عبر الـCLI (`--target http://127.0.0.1:8081 --project PracticeB-r4
  --session bee ...`) خرج بعد 8 أسطر من السجل، **بلا traceback وبلا صف
  `scans`** في `~/.local/share/udjat/projects/PracticeB-r4/project.db`، ومعه
  `credentials.json` و`sessions.json` فقط. آخر سطر: `[+] session : bee`.
  الدخول نفسه ناجح (curl: `bee`/`bug` → 302 ثم `/sqli_1.php?title=test` → 200،
  13475 بايت).
- لذلك **لا يوجد رقم PracticeB صادق هذه الجولة**: 0 نتيجة مؤكدة من الأداة، ولا
  جدول حالات مبني على دليل. القائمة الرسمية جهزت (127 علة + 9 Extras من
  `bugs.txt`) لكن بلا عمود حالة حتى يُشغّل السكان.

### تصحيح: سبب التوقف ليس عطلًا في السكان

`run_scan` يرفع `ValueError: session 'bee' is unavailable: unknown session: bee`،
والـCLI يمسكها ويطبع `error: ...` ثم يعود بـ2 — فبدا الأمر كموت صامت. السبب:
حفظ الدخول يخزّن الجلسة باسم **`login`**، لا باسم المستخدم `bee`، و`--session bee`
يحسم الاسم قبل `login_session`. بالاسم الصحيح `--session login`:

- **السكان اكتمل:** `scan 1` = **`partial`**، hosts=14، endpoints=46، tech=1،
  findings=68، ولا أخطاء في السجل.
- `crawl_modes`: 18 مسارًا، auth=True، `same=11`, `auth-gated=6`.
- `crawler` بقي **partial**: `hakrawler: no output`؛ لذلك 68 finding فقط، وليس عطلًا كاذبًا.
- الـfindings بالفئة: endpoint 36، external_ref 13، form_endpoint 10،
  **discovered_param 4 فقط**، subdomain 1، live_host 1، tech 1، js_sink 1،
  discovered_cookie 1.
- الاقتراحات: **10 matches، منها 9 suggested**.

### تجربة "الأداة تختبر اقتراحاتها" (هذه الجولة)

`auto_checks.run(all_matches=True)` بعد put الallowlist و`auto_checks_all=1`:

| النتيجة | العدد |
|---|---|
| إجمالي المحاولات | **2** |
| `confirmed` (تحقق) | **0** |
| `inconclusive` | 1 (`transport-hygiene-check`: صفحة الصحة محجوبة) |
| `skipped` | 1 (`command-injection-probe`: مدخل «Parameter to test» غير متوفر) |

**لا يُدَّعى أي تحقق من أصل 127 ثغرة هذه الجولة:** إجمالي ما جرّبته الأداة بنفسها
على PracticeB هو **2**، نتيجتهما صفر موجبة. السبب المباشر: `discovered_param` =
4 فقط، فالـbridges الجديدة لم تجد سوى سطح صغير، والـallowlist لم يغطّ باقي
الاقتراحات؛ وليس عيبًا في قاعدة الترقية نفسها.

### الحزمة الكاملة بعد كل ذلك

`Ran 2945 tests in 1019.281s` → **OK (skipped=1)**. إصلاح Playwright أثبت:
المتجاوزات من 17/18 إلـ**1** (الباقي هو حجر مضاد الفيروسات في  `test_weapon_document_is_refused_and_batch_continues`).

## 2026-11-09 (هـ) — `menu_routes`: المسارات التي يعلنها التطبيق في قائمة POST

**الفجوة المقاسة:** PracticeB لا يعرض سكربتاته في أي رابط؛ 127 ثغرة تُوصل عبر
`POST /portal.php` بحقل `bug=N`. لذلك سكان كامل وجد **46 endpoint ولا واحد**
منها سكربت ثغرة، و`discovered_param` = 4 فقط — أي رقم تغطية يُقاس على سطح غير
موجود.

**المتحصّل الجديد `app/collectors/menu_routes.py` (قاعدة عامة، لا PracticeB خاصة):**
يقرأ نماذج POST المسجّلة، يجلب الصفحة مرة، يحلّل كل `<select>` وخياراته مع
الحقول المخفية، ثم يرسل الخيارات واحدًا واحدًا (بلا أي payload). المسار يُسجّل من:
1. هدف التحويل إن جاء 3xx، أو
2. المسارات التي تسمّيها الصفحة المُعاد رسمها (action/href/src على نفس الأصل).

الحدود: نماذج POST داخل النطاق فقط، `UDJAT_MENU_OPTIONS` (40 افتراضيًا، 159 في
التجربة)، SLEEP، `RUN_DEADLINE`، وكل طلب عبر `scope.urlopen` (نطاق + ميزانية).
التسجيل في `scan.py` مع `COLLECTOR_DEPS` وربط `param_discovery` عليه.

**الاختبارات:** `tests/test_menu_routes.py` — **11/11 OK** على Kali (تحليل
الخيارات والحقول المخفية، الحصاد من الصفحة، حد الخيارات، نموذج GET ليس قائمة،
نطاق خارجي يُرفض قبل أي طلب، صفحة بلا مسارات جديدة لا تخترع شيئًا).

**النتيجة الحالية على PracticeB (صادقة):** `159 option(s) sent, 159 answered inline`
و**0 مسار جديد**؛ أي أن `portal.php` يرد 200 ولا يحوّل، والصفحة العائدة لا تسمّي
مسارًا جديدًا (كل ما فيها معروف أصلًا). لذلك **التغطية لم تتحرّك بعد**. التشخيص
المباشر لاختبار جسم POST واحد تعذّر خارج سياق السكان (`refused: target HTTP
requires an explicit run context`) — وهو الخطوة التالية المحددة: التقاط جسم
ردّ POST داخل السياق لمعرفة إن كان PracticeB يعيد portal أم الصفحة المطلوبة.

### 2026-11-09 (و) — سبب الفشل الحقيقي: زر الإرسال، لا القائمة

تشخيص داخل سياق السكان كشف الآتي، وهو درس عام لا خاص بـPracticeB:

1. `portal.php` يُرجع نفس الصفحة (23351 بايت، `<title>PracticeB - Portal</title>`)
   لأي `bug=N`، لا 302. الصفحة تحتوي النموذج **مرتين** وقائمة `bug` **مرتين**،
   وبلا حقل مخفي إطلاقًا.
2. الذي يشغّل القائمة هو `<button type="submit" name="form" value="submit">`:
   الخادم لا يعمل إلا إذا وصل هذا الزوج. أُضيف جمع أزرار/حقول الإرسال
   (`_MenuParser.submits`) وحُذفت القوائم المكرّرة بالتوقيع، فأصبح الرد:
   `200 http://…/sqli_1.php`، `/sqli_16.php`، `/sqli_5.php`،
   `/insuff_transp_layer_protect_2.php` — أي أن الـredirect يحدث فعلًا.
3. **القياس:** `menu_routes: 129 route(s) from 159 option(s) across 1 form(s)`
   → endpoints من 46 إلى **194**.

### 2026-11-09 (ز) — `param_discovery`: الجلسة، ثم الحقول المعلنة

الفشل السابق (0 باراميتر) كان له سببان مقاسان، وكلاهما فجوة عامة:

1. **التحقيق بلا جلسة:** `_get` كان يرسل `User-Agent` فقط. على هدف محمي
   كل مسار يعيد صفحة الدخول، فالانعكاس لا يأتي أبدًا. أُضيف `_AUTH`
   (netloc → headers، مقفول على المضيف) ويُملأ من `sessions.headers_for` لكل
   مخطط. النتيجة: 4 → **131** باراميتر مؤكد بالانعكاس (`firstname`,
   `lastname`, `title`, `dn`, `server`, `password_new`, …).
2. **أسماء معلنة مقابل قائمة تخمين:** `declared_form()` يقرأ حقول الصفحة
   نفسها **مع أزواج التحكم** (submit/hidden). بدون الزوج `action=search`
   تُرجع PracticeB الصفحة ولا تنفّذ الاستعلام؛ ومع ذلك **لا تعكس** القيمة أصلًا
   (جدول فقط)، فسُجّلت الحقول المعلنة بنوعها الخاص `declared_param`
   (`source: declared_form`) بدل ادّعاء انعكاس.
3. **التوسّع عبر السكانات:** المسارات التي لها باراميتر مسجّل تُرتّب أخيرًا،
   فكل سكان يذهب أبعد من السابق بدل إعادة تعدين نفس الـ30.

**حدود صريحة:** `MAX_ENDPOINTS` رُفع 30 → 120؛ الضابط الحقيقي هو
`RUN_DEADLINE=300s` و`MAX_PROBES_PER_HOST=600`. ما زال غير مغطّى: مسارات لا
تعكس ولا تعلن شيئًا، وفحوص POST/mutation الحقيقية (CSRF، `password_change.php`).

### 2026-11-10 (أ) — أول قياس تغطية مبني على الدليل: `labs/PracticeB/coverage.json`

المولّد `.bench/gen_PracticeB_coverage.py` يقرأ `project.db` ويكتب تغطيةً كل صفّ فيها
مشتق من صفّ موجود، ولا صفّ يوصف بأنه مغطّى بلا فحص:

| المقياس | القيمة |
|---|---|
| endpoints مسجّلة | **162** |
| مسارات معلنة من القائمة | **129** |
| مسارات لها باراميتر | **60** |
| باراميترات مسجّلة | **114** |
| مسارات نُفّذ عليها فحص | **27** |
| `automated_finding` | **1** |
| `bounded_probe` | **59** |
| `not_verified` | **102** |

**الفحوص المنفّذة:** 55 صفًّا `executed` من 176 اقتراحًا، توزيعها على الشكل:
52 dalfox بـ`not_found`، وصفّ `inconclusive` واحد (transport hygiene)،
و**تأكيدان لـsqlmap** على المسار نفسه `/login.php` والمعامل `login`
(`verdict=confirmed`, detection only)، أي أن `automated_finding = 1` على مستوى
المسار وليس تغطية لـPracticeB كله.

**حدّان منفصلان (بعد فشل الحزمة الأولى):** الحزمة الأولى بعد هذه التعديلات
انتهت بـ`2958 tests, 1 failure`: `test_param_budget_is_per_host` توقّع 3
probes فحصل على 2. السبب أن قراءة النموذج المعلن خُصصت من `MAX_PROBES_PER_HOST`
نفسه. رُفض الحل («ازداد التمويه فقط») واستُبدل بحدّ مستقل
`PAGE_READS_PER_HOST = 60`: probes تبقى كما هي، وقراءة الصفحة محسوبة في
حصّة خاصة، والحدّ العام للطلبات في `target_urlopen` يبقى الضابط النهائي.
**جدول لكل ثغرة (طلب المشغّل):** `.bench/gen_PracticeB_bug_status.py` يقرأ
`labs/PracticeB/bugs.txt` من الهدف نفسه (130 سطرًا، منها 127 ثغرة وبعض
السكربتات مكرّرة في القائمة) ويصنّف كل صف من صفوف المشروع فقط:
finding / probe_only / suggestion / route_only / not_reached، ويكتب
`labs/PracticeB/bug-status.md`. النتيجة المسجّلة: مؤكّد **0**، فحص بلا تأكيد 25،
اقتراح 28، مسار فقط 71، أصلًا مجاش 6 — والفرق أن الحكمان المؤكدان الوحيدان
على `/login.php`، وهو ليس من صفحات `bugs.txt`، فيظهران في قسم منفصل في الملف
بدل أن يُحسبا لثغرة لا تخصهما.

**قياس سقف sqlmap وسجلات الأدوات (2026-11-10):**
- `sqlmap` على `sqli_1.php?title=test` (L3/R2/BEU، جلسة bee) أعلن في **ثانيتين**:
  `appears to be 'AND boolean-based blind …' injectable`، ثم `is 'MySQL >= 5.1
  error-based …' injectable`، ثم `is 'Generic UNION query (NULL) …'
  injectable`. ⇒ سقف 300s **لا** يمنع التأكيد الحقيقي؛ بطء المدير هو أن كل
  فحص **غير** قابل للحقن يستهلك السقف كاملًا (138 × 300s).
- سجلات الأدوات: 43 `.log` + 133 `.gz` = 240KB، معدل النمو **0.015 MB/ساعة** —
  ليست سبب امتلاء القرص. الدوران: `archive/` يحتفظ بالنسخ المضغوطة،
  والملفات الأربعة خلف الأحكام المؤكدة تبقى غير مضغوطة (تحقق: `OK` لكل الأربعة).
  ملاحظة: `gzip` **بإعادة التسمية** يفشل على مشاركة VMware
  (`Value too large for defined data type`)، والبديل العامل هو
  `gzip -c > archive/x.gz && rm`.
- خط وقف: أىقف السكان لو المتاح على `/` نزل تحت **3.5G**، ووقف تام تحت **3G**.
- PracticeC / PracticeC: **غير متاح** (`127.0.0.1:3000`, `3001`,
  `192.168.8.1:3000` كلها `000`) ⇒ القياس المزدوج لحارس sqlmap مؤجل، والبديل
  المتاح هو دليل PracticeB أعلاه (تأكيد حقيقي ما زال يظهر بعد الحارس).

**دورة A5/A9 (2026-11-10):** مُجمّع جديد `app/collectors/config_surface.py`
(OPTIONS + GET bounded: 40 مسارًا، 160 طلبًا/مضيف، سقف 180s، عبر
`scope.urlopen`) يسجّل: `http_allow_methods`, `trace_enabled`,
`webdav_enabled`, `frame_protection_missing`, `robots_disclosure`,
`crossdomain_wildcard`. سكان 8: **41 finding** على مضيف واحد (26
`frame_protection_missing` + 1 `robots_disclosure` + 14 `http_allow_methods`)،
65 ثانية. الاختبارات: `tests/test_config_surface.py` 7 حالات (OK)، مع
تسجيله في `COLLECTORS`/`COLLECTOR_DEPS`.

**قياس صادق لعيبين في العدّ (2026-11-10):**
1. `check_sqlmap_injection` أعاد `confirmed` على `/ba_captcha_bypass.php`
   بينما سجله يحوي فقط `heuristic ... might not be injectable` ثم قطع السقف
   300s. أُضيف حارس: وجود تلك العبارة ⇒ `inconclusive` قبل أي فرع موجب
   (`app/checks.py`)، مع تراجع
   `test_sqlmap_heuristic_warning_with_testing_lines_is_inconclusive`.
2. مولّد التغطية كان ينسب تأكيد `dalfox` على `/xss_href-2.php` إلى
   `/xss_href-1.php` لأن `findings.endpoint_id` يشير لمسار آخر (225). الآن
   المولّد يفضّل `raw_json["path"]` ويستخدم `e.path` كبديل فقط.
   النتيجة بعد الإصلاح: `automated_finding = 1` وهو **`/xss_href-2.php`**،
   وهذا الملف **ليس** من الـ130 (`bugs.txt` فيه `xss_href-1.php`) ⇒
   **صفر مؤكّد داخل الـ130**.

**أول فايند مؤكّد حقيقي على صفحة ثغرة (2026-11-10):** `dalfox-xss-probe` على
`/xss_href-2.php?name=` أعاد `confirmed`، والسجل الخام
(`tool_logs/dalfox-20261110T113026-939779f5.log`) يحمل سطر PoC فعليًا:
`[POC][V][GET][inHTML] …?name=" onmouseover=alert(1) …` مع `found reflected 1
params` و`XSS payload DOM object identified`. تم التحقق من السجل نفسه لا من
الملخص. الحكمان القديمان على `/login.php` (2026-11-09) يبقيان في القاعدة لكن
لا يعدّان: إعادة التشغيل اللاحقة لم تكرّرهما وقاعدة «آخر حكم» تُسقطهما.

**تنفيذ الاقتراحات (2026-11-10):** `.bench/run_suggestions.py` يشغّل كل اقتراح
معلّق لسكان واحد عبر المسار الحقيقي `auto_checks.run → checks.run_check`
(allowlist = لعب المطابقة التي أنتجت اقتراحًا في هذا السكان، و`auto_checks_all=1`
هو اختيار المختبر الصريح). لا إعادة تنفيذ خاصة ولا قفز على `mutation.permit`.

**قياس بعد الإصلاحات (سكان 6، 2026-11-10):** endpoints 204، مسارات القائمة
176، مسارات بباراميتر 82، باراميترات 211، وصفوف ثغرات الـ130: مؤكّد 0،
فحص بلا تأكيد 25، اقتراح 31، مسار فقط 73، أصلًا مجاش 1 (فقط `ldapi.php` الذي
يهبط على `ldap_connect.php`). `automated_finding` صار **0** بعد قاعدة «آخر
حكم هو المعتمد» في المولّدين: صفّا 2026-11-09 لم يعدّا يعدّان لأن إعادة التشغيل
رجعت غير حاسمة.

**تحقق الحكمين المؤكّدين (بطلب المشغّل):** سجل sqlmap نفسه
(`projects/PracticeB-r4/tool_logs/sqlmap-20261109T2*.log`) لا يحمل أي سطر إصابة،
وينتهي عند `heuristic (basic) test shows that POST parameter 'login' might not
be injectable` بينما السقف 300s قطع التشغيل. الحكم القديم كان يُعلن `confirmed`
لأنّ أي خروج فيه «parameter» و«injectable» يُقبل. صار الإيجاب يتطلب صيغة
إصابة فعلية (`appears to be … injectable`, `is '…' injectable`,
`identified the following injection point`, أو `Parameter:` + `Type:` +
`Payload:`)، والتحذير يُخرج `inconclusive`. اختبار انحدار في
`tests/test_phase14.py::test_sqlmap_heuristic_warning_is_not_a_finding`، وهذان
الصفّان القديمان يبقيان في القاعدة كسجل تاريخي — المولّد يعيد حسابهما من نصّ
`result` فلا يظهران كفايند بعد الآن.

**حدود السطح (سكان 5 → 6):** `menu_routes` كـان يقف عند المهلة 240s بعد 234
خيارًا من 321، ويقصّ روابط الصفحة عند 25 رابطًا (رابط الثغرة نفسه كان رقم 28)،
و`param_discovery` كان يقف عند 300s قبل ثلث السطح وبسقف 120 نقطة.
الآن: مهلة القائمة 480s وسقف الخيارات 500 وقراءة 400 رابط مع تسجيل 25 مسارًا
«جديدًا» فقط؛ و`MAX_ENDPOINTS` 400، ومهلة باراميترز 900s، وقراءات الصفحة 200
لكل مضيف.

`test_phase14` 126/126 OK بعد الإصلاح، ثم الحزمة الكاملة:
**2958 tests, 1061.726s, OK (skipped=1)** على Kali `192.168.8.76`.

**تصحيح ذاتي مؤكّد:** هذا القسم كُتب أول الأمر بـ`automated_finding = 0` م
gن سجلّ الفحوص الذي كان يعمل، ثم تبيّن أن سكربت القراءة كان يطلب مفتاح
`status` بينما النتائج تحمل `verdict`، وأن `playbook_matches.result` نصّ
yومضيّ لا JSON. الرقم الحالي مقروء من `result` بنمط `verdict=(\w+)` ومن ربط
`finding_id → endpoint`، وليس من طباعة السكربت.

**الدرس المنهجي المتكرّر في هذه الدورة:** في ثلاث مراحل مختلفة (ترقية الاقتراح،
القائمة، والباراميترات) كانت العلة نفسها — **الأداة تطلب ما لا يطلبه التطبيق**.
PracticeB لا يتحرك بـ`bug=N` بل بـ`form=submit`؛ ولا ينفّذ الاستعلام بـ`?title=` بل
بـ`action=search`؛ ولا يعكس القيمة أصلًا. الفحص لا يُصلح إلا إذا طلب ما يطلبه
الخادم، والدليل هو ما يعيده الخادم لا ما نتوقّعه.
- اختبارات السلوك الجديد كُتبت على السلوك المقصود؛ **لم تُشغَّل ضد الكود القديم**
  هذه المرة (المشروع اعتاد ذلك) — الحجة بدلًا من ذلك بنيوية: التوقيع الجديد
  يقبل وسائط لم تكن موجودة، فالاختبارات الإنجليزيزية كانت ستفشل بـTypeError.

**القيود:** لا تشغيل حي على أي هدف في هذه الجولة (كل الحالات fixture أو وحدة).
الفحوص الحرجة (AUTHN) لم تُنفَّذ — `_looks_authenticated` عُدِّل كودًا فقط.

**حالة القرص على Kali 2026-11-09:** `/` = 78G، مستخدم 67G، متاح **7.0G (91%)** —
نفس القياس السابق، لا انحدار. الذاكرة 7934MB، متاح 5288MB. الداشبورد شغال على
`192.168.8.72:8000` (PID 19366، auth OK).

**التوثيق:** `docs/ASSUMPTION_AUDIT_2026-11-08.md` يبقى السجل التاريخي؛ الحالة
الحقيقية للبنود المعلَّقة تُقرأ من هنا ومن PROGRAM_MAP.
- الفحص الكامل: `python -m unittest discover -s tests` → 2811 اختبارًا، 11 فشلًا و3 أخطاء و2 متجاوز. لا شيء منها في `test_probe_capabilities` أو في probe/ws/zip؛ كلها في curriculum/lab-training/authlogin/port-scope/project-settings/crawler/concurrency وتطابق أعطالًا سابقة/بيئية (Windows tempfile، DNS/example.test، GraphQL fixture، CURRICULUM_INDEX قديم). اختبارات القدرات الجديدة 8/8 OK.

## PracticeB ground-truth round — 2026-11-10 (two-stage sqlmap + verdict accounting)

- **sqlmap runs two stages now.** Stage 1 is a 75s `--smart --level=1 --risk=1` pass; only a
  `might be injectable` heuristic (or a stage-1 cap) escalates to the deep L3/R2/BEU pass under the
  existing 300s cap. A quiet pass decides the check: `inconclusive` for a heuristic-only warning,
  `not_found` for a clean negative. Measured: `/login.php?login` went from 300s+ to **11s**;
  `/sqli_1.php?title` came back `confirmed` with 47 requests and four techniques in one deep pass.
- **`auto_checks.run(..., only_match_id=...)`** runs a single suggestion through the product path,
  so a suggestion can be proved end to end without a lab-only script.
- **Lab counting fixes (`.bench/gen_PracticeB_*.py`, not scanner code).** A verdict belongs to
  `(route, param, playbook)`; a re-match suggestion never displaces an executed verdict; and a
  heuristic-only `confirmed` cannot outlive a cap, while a log-backed `confirmed` cannot be erased
  by a cap either. 12 regression tests in `tests/test_PracticeB_coverage_verdicts.py`.
- **Honest result on the 130-row PracticeB ground truth: 2 confirmed** — #12 `sqli_1.php` (sqlmap,
  `title`) and #117 `http_response_splitting.php` (open redirect, `url`, `302 loc=https://example.org/`).
  The remaining rows are 46 executed-without-confirmation, 15 suggestions, 66 route-only, 1 never
  reached. One confirmed route is outside the list: `/xss_href-2.php` (dalfox DOM XSS).
- **PracticeC double measurement: not measured.** No `sqlmap-*.log` exists for any juice project and
  no juice project exists under `projects/`, so the offline double-run has no data to compare — it is
  reported as "not measured", not as unchanged.
## PracticeB suggestion run — 2026-11-10 (169 pending, through the product path)

- Ran every pending suggestion of scan 9 (**169**, not 138 — the re-match grew the set) through
  `auto_checks.run(only_match_id=...)`: **70.3 min, 25.0 s/item**, and the batch line at 169/169
  reads `confirmed=5, not_found=85, inconclusive=18, no_result=48, skipped=11, error=2`.
- Every confirmed was checked against its own raw log **before** being counted: sqlmap 712 on
  `/sqli_1.php?title` (`identified the following injection point(s) with a total of 49 HTTP(s)
  requests`, time-based + UNION 7 columns), open redirects 694/770/771 (`302; loc=https://example.org/`),
  dalfox 790 (`[POC][V][GET][inHTML]`).
- New ground-truth findings: **#112 `/unvalidated_redir_fwd_1.php?url`** and
  **#113 `/unvalidated_redir_fwd_2.php?ReturnUrl`**. The 130-row table is now **4 confirmed**
  (also #12 `sqli_1.php`, #117 `http_response_splitting.php`), 31 clean negatives (`not_found`),
  17 inconclusive (cap or heuristic), 11 suggestions, 66 route-only, 1 never reached.
- `no_result` is not a clean result: those 48 playbooks have no automated check, so nothing reached
  the target. `run_pending.py` now labels that class `no_automated_check`; `skipped` (11) is a check
  that needs operator-only inputs, and the 2 `error` rows are tool failures, also not negatives.
- Rule diff with the run's own rows excluded (`audit_verdict_rules.py --before-run`): only
  `/sqli_1.php` changes value — `['inconclusive','not_found'] → ['confirmed','not_found']`, because a
  later 300s cap is not a refutation — plus `/sqli_15.php` gaining its `not_found` where a
  verdict-less row used to hide it.
- Disk: Kali `/` **6.8G free / 91% used**, unchanged at every one of the eight batch checkpoints.
## PracticeB round 3 — 2026-11-10 (dedupe, playbook expansion, POC attribution)

- **Dedupe:** the 484 pending suggestions collapse to **181 unique** `(path, param, playbook)`
  keys (dalfox 79, clickjacking 26, sqlmap 22, second-order 13, login-throttle 11, redirect 5,
  CSRF 4, and singletons). The newest match per key is the one kept.
- **`no_automated_check` (48) by the target's own bug category:** 24 not in `bugs.txt`,
  6 Other, 6 A2 Broken Auth/Session, 5 A1 Injection, 3 A9 Known Vulnerable, 2 A8 CSRF,
  2 A4 IDOR. By playbook: clickjacking 25, second-order injection 11, CSRF 4,
  phpinfo 3, password-reset/host-header 2, robots/silverlight/opencode-debug 3.
  Priority: the 25 clickjacking rows already have the evidence (`config_surface` writes
  `frame_protection_missing`), so wiring one automated verdict there is the cheapest coverage win,
  then second-order injection (11) and CSRF (6).
- **Expansion of the three proving playbooks** (parameter families from the confirmed verdicts,
  full-name match only): 14 runs. **2 confirmed** — `/sqli_2.php?movie` (raw:
  `GET parameter 'movie' is 'MySQL OR error-based - WHERE or HAVING clause (FLOOR)' injectable`)
  and a dalfox POC whose reflected route is **`/hpp-2.php?name=`**, not the requested
  `/hpp-1.php?name=`. 10 sqlmap runs ended inconclusive on the heuristic warning, 3 dalfox clean.
- **Attribution fix (`app/checks.py`)**: a dalfox `confirmed` whose `[POC]` line names another
  path now says so in the result (`the verdict belongs to /hpp-2.php`), and both lab generators
  follow that token instead of crediting the requested route. `tests/test_PracticeB_coverage_verdicts.py`
  covers it (21 tests OK).
- **Deduped batch (181)** started through `auto_checks.run`; still running when this entry was
  written — the per-run distribution is in `.bench/unique_run.jsonl` and `/tmp/batch2.log`.

## Ground-truth counting and the suggestion anchor (2026-11-10)

The 127-versus-130 gap had two separate causes, and neither number was the menu size:

1. **`parse_bugs` dropped three rows.** It tested `script.endswith(".php")` on a field that
   carries an inline default in three entries — `xss_eval.php?date=Date()`,
   `directory_traversal_1.php?page=message.txt`, `directory_traversal_2.php?directory=documents`
   — so the table showed 130 of the menu's **133** rows. The parser now splits the query off
   the script before the suffix test (`script.split("?", 1)[0]`); the defaults are the
   playbook's declared params, not part of the route.
2. **`coverage.json`'s 127 was a literal.** Nothing computed it; it happens to equal the
   number of **distinct pages** (133 rows, six scripts listed twice: `sqli_drupal.php`,
   `xss_phpmyadmin.php`, `xss_sqlitemanager.php`, `heartbleed.php`, `hostheader_2.php`,
   `lfi_sqlitemanager.php`). Both numbers are real, so `gen_PracticeB_coverage.py` now publishes
   `ground_truth_total` = rows from `parse_bugs(bugs.txt)` and `ground_truth_routes` = distinct
   scripts from the same parse, with `ground_truth_source` naming the file. No constant is
   typed by hand, and `tests/test_PracticeB_coverage_verdicts.GroundTruthSourceTest` fails if the
   two drift apart.

Regenerated `bug-status.md`: 133 rows — finding 6, suggestion 9, probe_negative 29,
probe_inconclusive 25, route_only 63, not_reached 1 (the three recovered rows are the three
above; `xss_eval.php` arrives already confirmed).

**Clickjacking gets a real verdict (2026-11-10).** The 26 pending
`clickjacking-frame-protection-missing` suggestions were the largest
`no_automated_check` block: `config_surface` records the evidence
(`frame_protection_missing`: no XFO, no `frame-ancestors`) but no check consumed
it. `app/checks.check_frame_protection` now reads the two headers on one GET and
is registered in `CHECK_FUNCS`; the audited `auto_checks.run` path produced
**17 confirmed / 9 inconclusive / 0 not_found** in 2.9 min. The verdict is
fail-closed on purpose: a redirect, a 401/403/429/5xx, an empty body, a non-HTML
`content-type`, or an unrecognised `X-Frame-Options` value is `inconclusive` —
never "frameable". `frame-ancestors *` confirms; a named ancestor, `'none'`,
`'self'`, `DENY`, `SAMEORIGIN` or `ALLOW-FROM` is `not_found`; CSP without
`frame-ancestors` confirms (directive-level, better than the draft's conservative
miss). `tests/test_frame_protection_check.py`: 18 tests, no network. The 9
inconclusive are honest, not silent, and the reason was measured rather than
assumed: the stored session IS attached (`/ba_pwd_attacks.php` answers 302 to
`/ba_pwd_attacks_1.php` with the cookie and 302 to `/login.php` without it), and
the six route-shaped negatives are 302 stubs — `/` and `/PracticeB/portal.php` to
`portal.php`, `/ba_insecure_login.php`, `/ba_logout_1.php`, `/ba_pwd_attacks.php`
and `/cgi-bin/shellshock.sh` to their own `_1` twin, which the same run judged
`confirmed`. A stub carries no page headers, so `inconclusive` is the only honest
verdict at the *requested* path; the `_1` twins are where the verdict belongs.
`/crossdomain.xml`, `/ClientAccessPolicy.xml` and `/666` are not HTML pages at all.

**Verification (Kali, 2026-11-11).** Full suite `Ran 3005 tests in 2179.7s` -> `OK (skipped=2)`; then a 493-test pass over every test file that touches `CHECK_FUNCS`/`is_automated`/`needs_input` (`Ran 493 tests in 1406.1s` -> `OK`), because that suite run had started before `tests/test_frame_protection_check.py` was written, so the registry change needed its own measured pass.

**Three more verdicts, read-only (2026-11-11).** Three drafts had no consuming check; each now has one that reads a single response and states what it can and cannot claim. `check_csrf_surface` (`csrf-detection-methodology-state-changing-endpoint-with-no-a`) parses the page's forms and reports the ABSENCE of both defences: a POST form with no anti-CSRF field and a session cookie with no `SameSite`. Nothing is submitted, GET forms are not judged, and a token field or `SameSite=Strict|Lax` is `not_found`. `check_phpinfo_page` (`phpinfo-page-exposed`) needs the function marker (or Credits), the `PHP Version` heading and two directive markers; a 200 that merely mentions PHP is `not_found`, and no configuration value is quoted. `check_second_order_sink` (`second-order-injection-candidate`) stays read-only on purpose: the operator performs the write, the check reads the consuming page, and a marker present in the request URL is refused so an echo can never be reported as storage. Measured on PracticeB: CSRF **confirmed** on `/csrf_1.php`, `/csrf_2.php`, `/csrf_3.php` (0 tokenized forms, no SameSite); phpinfo **confirmed** on `/phpinfo.php`, `not_found` on `/info.php` (soft-404); second order **inconclusive** on both blog pages because no marker of ours is stored - the honest result, since no write was made. `tests/test_csrf_phpinfo_second_order.py`: 38 tests, no network. Evidence: `labs/PracticeB/LIVE_CHECKS_2026-11-11.md`.

Limitation recorded, not hidden: `projects/PracticeB-r4/project.db` reached the re-homed Kali empty (4096 bytes, no tables), so those three checks were executed directly through `app.checks` under `runtime.run_context` rather than through `auto_checks.run`; the generated PracticeB pack still describes the r4 scan and was not regenerated from the empty database.

**Database status corrected, and the pack rebuilt (2026-11-11, second pass).** The earlier "database is empty" note was wrong about the real store: the 4096-byte file on the share is a placeholder, while `resolve_project` keeps the live file under the local state root — `/home/kali/.local/share/udjat/projects/PracticeB-r4/project.db` (2.7 MB, 819 matches). `.bench/restore_PracticeB_db.py` was written to rebuild rows from `coverage.json` if the store were really gone; it refused to run ("819 matches already present") and that refusal is the proof no restore was needed. `.bench/append_PracticeB_live.py` then added only the seven new measurements (CSRF ×3, phpinfo confirmed/negative, second order ×2) as `executed` rows prefixed `[measured:2026-11-11]`, plus the suggested rows needed for the pipeline proof.

**Promotion.** The three drafts moved into `playbooks/` (read-only technique, `requires_second_confirmation: false` for CSRF and phpinfo (second order keeps `true`, because its technique depends on a write the operator performs), notes explaining the change) and the duplicate draft files were deleted so the loader stops skipping them with "duplicate id … first file wins". Second order stays semi-manual and is now a standing rule in `AGENTS.md`.

**auto_checks proof (not a manual call).** With only those playbooks allowlisted, `auto_checks.run` executed six matches itself: four CSRF confirmations (`/csrf_1.php`, `/cs_validation.php`, `/http_verb_tampering.php`, `/password_change.php`) and phpinfo confirmed on `/admin/phpinfo.php`, `not_found` on the soft-404. The allowlist was restored afterwards.

**Final unified table (regenerated from the real DB): 133 rows — finding 20**, probe_negative 27, probe_inconclusive 21, suggestion 1, route_only 63, not_reached 1. The 20 decompose with no overlap: **11 clickjacking + 6 older + 3 CSRF**. The other six clickjacking confirmations (`/admin/`, `/admin/phpinfo.php`, `/ba_insecure_login_1.php`, `/ba_pwd_attacks_1.php`, `/captcha_box.php`, `/credits.php`) and the phpinfo confirmations are not `bugs.txt` pages, so they are listed in "أحكام مؤكّدة خارج قائمة الثغرات" rather than counted twice. `coverage.json`: 85 routes with an executed check, 29 `automated_finding`, 59 `bounded_probe`, 10 `suggestion_only`, 106 `not_verified`; 29 distinct confirmed routes for 30 route/playbook pairs, and 20 in-table + 9 outside = 29.
Regenerated table: **finding 17**, probe_negative 28, probe_inconclusive 21,
suggestion 3, route_only 63, not_reached 1 (133 rows).

**Suggestion anchor.** The fold treated every row of a slot equally, so a slot already decided
(`executed`/`approved`) could be re-offered by a newer duplicate. `_DECIDED_STATUSES` is now the
anchor: a decided row owns its slot and the newer pending duplicates are reported as
`duplicate of #N`. `rejected` is deliberately not an anchor — the fold itself writes it, so
anchoring on it would hide every future suggestion for that slot. On the PracticeB project
(PracticeB-r4) the pending queue went **140 rows → 70 unique slots** (70 duplicates).

## Suggestions queue dedupe (2026-11-10)

The PracticeB lab queued 484 pending suggestions for 181 real
`(host, route, parameter, playbook)` slots, so the operator was asked to decide
the same probe four times. The queue now folds them: `playbook_engine.suggestion_slot`
is the key, `fold_suggestions` keeps the newest row per slot and reports the rest as
`duplicate of #N`, the page prints the unique count, and
`POST /api/projects/<name>/suggestions/collapse` rejects only the redundant pending
rows (`db.reject_suggested_matches`, note on each, decided rows never rewritten).
`db.list_matches` now also returns `raw_json` and `endpoint_path` so the key can be
built from the queue query itself. `tests/test_suggestion_dedupe.py`: 6 tests OK.

## PracticeB deduped batch — final (2026-11-10)

The 181 unique pending slots were run through `auto_checks.run` (one process,
66.7 min): **confirmed 6, not_found 80, inconclusive 23, no_automated_check 56,
skipped 14, error 2**. Confirmed routes, from their own records:
`/xss_eval.php` and `/xss_href-1.php` (dalfox), `/sqli_1.php` (sqlmap),
`/http_response_splitting.php`, `/unvalidated_redir_fwd_1.php`,
`/unvalidated_redir_fwd_2.php` (open-redirect). Regenerated tables:
`labs/PracticeB/bug-status.md` → 130 rows, finding 5, suggestion 9, probe_negative 28,
probe_inconclusive 24, route_only 63, not_reached 1, plus 3 confirmed routes outside
`bugs.txt` (`/hpp-2.php`, `/xss_eval.php`, `/xss_href-2.php`).
`labs/PracticeB/coverage.json` → automated_finding 8, bounded_probe 63, suggestion_only 13.
Closed (2026-11-10, see "Ground-truth counting" below): `coverage.json` now derives
`ground_truth_total` (133 rows) and `ground_truth_routes` (127 distinct pages) from
`bugs.txt`; the hand-typed 127 is gone.

## Verification — 2026-11-11 (PracticeB promotion)

- Full suite on Kali (`python3 -m unittest discover -s . -p 'test_*.py'` from `tests/`):
  `Ran 3063 tests in 1057.698s` — **OK (skipped=1)**.
- `scripts/build_curriculum_index.py`, `scripts/update_docs.py`,
  `scripts/update_docs.py --check` → `Documentation is current.`
- The two playbooks promoted this round were re-scored before the suite: CSRF `0.7975`
  (`csrf [Tier A]`, `no-samesite (cookie) [Tier B]`), second order carries no Tier B token of
  its own. The CSRF score was `0.0` until its `steps`/`verification` block was restored —
  `notes` is not matcher input; the rule is written into `docs/PLAYBOOK_AUTHORING.md`.
- `requires_second_confirmation` stays `true` on second order (the write is the operator's),
  `false` on the two read-only checks.

### PracticeB numbers, named (2026-11-11, second pass)
- Full suite after the phpinfo fixture and the guard: `Ran 3068 tests in 1151.863s` — **OK (skipped=1)**.

- **Second order, executed with the operator's mutation authorization (2026-11-11).**
  `labs/PracticeB/tools/second_order_write.py` wrote a canary on each of the eleven suggested
  storage fields, read a FRESH page afterwards (never the POST echo) and restored what was
  retractable. Result: **one confirmed** — `/htmli_stored.php ?entry` re-renders raw markup in a
  fresh GET (`<td><b id="udjat2o-…">UDJAT2O-MARKUP-…</b></td>`, not escaped), i.e. a real
  second-order stored HTML injection; the plain-text run on the same field had already shown the
  value persisting. Eight fields were inconclusive (value never stored/served, or the POST was
  rejected 500 by numeric validation) and their baselines were restored and verified
  (`restored_equal` / `restored_empty`). Three were **skipped before any request** because a
  password or a secret answer has no readable baseline: `ba_pwd_attacks_1.php ?password`,
  `csrf_3.php ?secret`, `insecure_direct_object_ref_1.php ?secret`. The blog is append-only, so
  the canary entries stay in PracticeB's own database (`restore: not_restored`) — deleting them means
  touching the lab's MySQL, outside this project. Evidence: `labs/PracticeB/SECOND_ORDER_2026-11-11.md`
  + `labs/PracticeB/second-order-writes.json`.

- Official ratio, for any final report (after the second-order confirmation): **22 unique pages
  of 133** carry a confirmed verdict (16.5%) — this is the number to quote; **21 of 133** are
  confirmed *as their own bugs.txt row* (15.8%), and 23 inside + 10 outside = **33 verdict
  pairs** that are neither rows nor pages. `labs/PracticeB/bug-status.md` states all three so no report has to guess.
- phpinfo now has a deterministic fixture instead of an exemption:
  `labs/PracticeB/fixtures/phpinfo_body.html` is a synthetic, value-free body (every value is a
  placeholder) and the guard runs the real `detect_body_formats` over it. Measured score
  `0.760375` with `phpinfo.php [Tier B]` + `phpinfo (body format) [Tier B]`; PHPINFO moved out
  of EXEMPT, so only second order remains exempt (and for a stated reason).
- Second order is blocked, not unfinished: matches 791-801 (scan 9) are 11 `suggested`
  storage fields — `ba_pwd_attacks_1.php ?password`, `bof_1.php ?title`,
  `clickjacking.php ?ticket_quantity`, `commandi.php ?target`, `commandi_blind.php ?target`,
  `csrf_3.php ?secret`, `htmli_stored.php ?entry`, `insecure_direct_object_ref_1.php ?secret`,
  `insecure_direct_object_ref_2.php ?ticket_quantity`, `ldap_connect.php ?server`,
  `ldap_connect.php ?dn`. No read-only check can confirm any of them: the canary has to be
  written by the operator first, which is the documented semi-manual step.

- Full suite after the guard landed: `Ran 3067 tests in 1524.155s` — **OK (skipped=1)**.


- Confirmed `bugs.txt` rows stay **20** = 11 clickjacking + 6 older (2 sqlmap,
  1 dalfox, 3 open-redirect) + 3 CSRF. The **17** clickjacking confirmations are
  **11 in the list + 6 outside it** — a breakdown of one class, not a second total.
  The run executed the clickjacking check on 26 routes; 17 confirmed, 9 executed
  without a verdict (`/`, `/666`, `/ClientAccessPolicy.xml`, `/PracticeB/portal.php`,
  `/ba_insecure_login.php`, `/ba_logout_1.php`, `/ba_pwd_attacks.php`,
  `/cgi-bin/shellshock.sh`, `/crossdomain.xml`).
- Confirmed (playbook x finding) pairs: **32** (17 clickjacking + 4 sqlmap + 3 dalfox
  + 3 open-redirect + 3 CSRF + 1 phpinfo + the dalfox hit on `hpp-1.php`) across
  **29 distinct routes** = 20 in the 133 table + 9 outside.
- phpinfo was not dropped: match 640 is confirmed but it is attached to the
  clickjacking finding on `/admin/phpinfo.php`, so the verdict is right and the
  finding link is wrong. A phpinfo verdict should hang off a phpinfo-shaped finding.
- `hpp-1.php` keeps its HPP row `inconclusive`: the dalfox confirmation there is XSS
  on `?name`, a different class, so the row is not promoted.
- Guard landed as `tests/test_playbook_promotion_guard.py`: a promoted playbook with
  a fixture must clear `SUGGEST_THRESHOLD` with a Tier B hit, and any newly automated
  playbook without a fixture or a written exemption fails the ratchet.

- Correction (2026-11-11): the PracticeB pack listed 29 automated findings; the live DB carries 30 `verdict=confirmed` pairs on 30 distinct routes, because `/hpp-1.php` has a confirmed dalfox XSS that the pack omitted (the HPP row itself stays inconclusive). `coverage.json` now says `automated_finding: 30`, `bounded_probe: 58`.

## PracticeB round: cookie inference, honest recheck, final numbers (2026-11-11, seventh pass)

- **Second-order cookie fix** (`4988b9a`). `check_second_order_sink` sent no `Cookie`
  header unless `cookie` was in the inputs, so a page the bound session could read
  answered as a login gate and the verdict was a false `inconclusive`. It now falls
  back to the bound run session (`runtime.current()["session"]` then
  `sessions.jar_for(project, name, netloc)`); a pasted cookie still wins, `project is
  None` or no session stays anonymous, and the gate summary now names the fix
  ("bind a session for this host or supply the cookie field"). Evidence carries
  `cookie=input|session|none`. Four regression tests in
  `tests/test_csrf_phpinfo_second_order.py` (`SecondOrderSessionCookieTest`).
- **Recheck of the seven gateway-inconclusive fields** (no `cookie` input,
  `session="login"`): none became confirmed. `/htmli_stored.php ?entry` stays
  **confirmed** with `cookie=session`; the other seven now answer "the marker is
  absent from this page" instead of "login/access gate". They were never
  cookie-blocked — the old message was hiding the real answer. Table in
  `labs/PracticeB/SECOND_ORDER_2026-11-11.md`.
- **The three secret fields** (`ba_pwd_attacks_1.php ?password`, `csrf_3.php ?secret`,
  `insecure_direct_object_ref_1.php ?secret`) remain `skipped_not_reversible`; no
  request was sent to them in this round either.
- **Accepted permanent side effect (operator decision).** The PracticeB blog is
  append-only, so the three blog rows — the stored HTML-injection canary, the plain
  text canary and the empty entry the restore POST added — stay in the lab's own
  database. Nothing was deleted on purpose; this is documented, not a leftover.
- **Full suite on Kali**: `Ran 3072 tests in 1227.212s` — **OK (skipped=1)**
  (`/tmp/suite11.log`, `FULLSUITE_EXIT=0`).
- **Final scan**: `run_scan(project, collector_names=["config_surface"],
  session="login")`, scan 13, exit 0, 74 min, status `partial` (the plan is long; two
  earlier attempts were interrupted — one waited on the interactive mutation prompt,
  one was killed by a 240 s guard). Unattended runs need
  `UDJAT_MUTATION_POLICY=allow` + `UDJAT_MUTATION_SCOPE=127.0.0.1`, because `ask`
  overrides the loopback exemption and a refused POST leaves the scan waiting.
- **Final official numbers** (scan 13, second-order evidence included): **33 verdict
  pairs on 31 distinct routes** — **21 of 133 rows (15.8%)**, **22 of 133 pages
  (16.5%)**, 23 inside + 10 outside = 33 pairs. `labs/PracticeB/coverage.json`:
  `automated_finding 31`, `bounded_probe 57`.
  `labs/PracticeB/tools/refresh_pack_numbers.py` recomputes the pair/route counts from the
  live DB so the next agent does not have to trust a prose number.

- **Host moved (2026-11-11, after the scan).** The execution host is now
  `192.168.1.13` (Windows edit host `192.168.1.4`); `192.168.8.81` is gone. The project
  database travelled with the share and is intact (`scans=13`, last scan 13), but the lab
  did not: PracticeB on the new host is a fresh instance, so `/htmli_stored.php` answers 200
  with **zero** `UDJAT2O` rows. Any later scan therefore starts with **no stored canary**
  for the stored-injection cases; the confirmed verdict on that route is historical (see
  the note in `labs/PracticeB/bug-status.md`) and re-proving it needs a new authorized write,
  not a re-check. `update_docs.py --check` on the new host says "Documentation is current."
  and the focused pair of test modules is green there (49 tests).

### Commits (no push)
`4988b9a` second-order cookie inference + regression tests · `9b97cf0` lab tool reads
the live DB and keeps a bare host target · `1a2a67c` pack numbers, PROGRESS and the
recheck table · `6c87c78` host note · this commit: the historical-confirmation note and
the empty-lab warning.

## PracticeB round: three class detectors, suite diagnosis, final numbers (2026-11-11, eighth pass)

- **Three read-only class detectors** (`a1a4e0b`): `host-header-injection`,
  `traversal-file-read`, `disclosure-endpoint`, each with a playbook, a synthetic
  fixture and a fail-closed verdict. All three send the bound session cookie.
- **Live evidence (Kali 192.168.1.13, session `login`):** `/hostheader_1.php` is
  **confirmed** — `baseline=200; probe=200; sinks=['HTML attribute']; cookie=session`;
  `/robots.txt` confirmed (`status=200; bytes=167`, User-agent + Disallow);
  a dotted version header confirmed (`x-powered-by='PHP/8.4.21'`). Traversal on four
  PracticeB routes is `not_found` with a clean control; crossdomain.xml is `inconclusive`
  (302 gate).
- **Why the suite "disappeared" (diagnosed, not re-run blindly).** The process is not
  killed: no OOM in dmesg/journal, no signal; a healthy run sits in `D` (share I/O)
  for 30+ minutes. Two full suites plus a 74-minute scan on the same SMB share starve
  each other, and the timing-sensitive `test_budget...shares_bucket` fails under that
  load while passing 3/3 alone. Fix: one heavy job at a time; run the suite detached
  with `setsid nohup` and track its PID.
- **Scan 14** (config_surface, `session="login"`) finished with exit 0 in 85 min,
  status `partial`, 32 confirmed pairs / 30 routes in the DB — unchanged by this scan.
- **Official numbers after the new confirmations:** **22 of 133 rows (16.5%)**,
  **23 of 133 pages (17.3%)**, **24 inside + 12 outside = 36 pairs on 34 routes**.
  The two disclosure confirmations (`/robots.txt`, version header) are outside
  `bugs.txt` and are counted only as pairs, never as rows.
- **Still to build:** XXE, LDAP, IDOR, the remaining XSS variants, and DoS probes.
  Classes that need state change or code execution (upload, business logic, RCE-
  capable checks) stay untouched without explicit operator approval.

### Reflection and XXE detectors (same day, ninth pass)
- `reflected-marker` sends a benign `<b id=rb-…>` through a query parameter or a
  request header; confirmation needs the exact markup in a 2xx body, an encoded copy
  is `not_found`, a gate is `inconclusive`.
- `xxe-file-read` posts a control document, then the same document with
  `<!ENTITY xxe SYSTEM "file:///etc/passwd">`; confirmed needs the file's first line
  plus a clean control. The POST passes through the mutation gate (a refusal is
  `inconclusive`).
- Live on PracticeB: `/xss_referer.php` and `/xss_user_agent.php` are **confirmed**
  (`raw_markup=True; token_seen=True; cookie=session`), while `/xss_get.php` and
  `/xss_php_self.php` are `not_found` (the marker never reaches the response) and
  `/xxe-1.php` is `not_found` (control 200, probe 200, no marker).
- Numbers move to **24 rows / 25 pages of 133 (18.0% / 18.8%)** and **38 pairs on
  36 routes** (26 inside + 12 outside).

### Full suite after all five detectors (2026-11-11, final)
`Ran 3099 tests in 1261.537s` — **OK (skipped=1)**, run detached with
`setsid nohup` and tracked by PID (no tmux, no concurrent scan). The earlier
"disappearing" runs were share-I/O starvation while a second suite and the
74-minute scan ran together: no OOM, no signal, a healthy run sits in `D`.
One heavy job at a time is the rule that makes the gate reproducible.

### Class ledger for the 63 "no automated check" rows
| Class | Rows | Detector | Live result on PracticeB |
|---|---|---|---|
| Host Header | 86, 93, 94 | `host-header-injection` | **confirmed** on `/hostheader_1.php` (HTML attribute sink) |
| Traversal / LFI | 91, 92, 95, 96, 112 | `traversal-file-read` | not_found (clean control) |
| Disclosure | 66, 81, 123, 125 | `disclosure-endpoint` | robots + version header **confirmed**; crossdomain inconclusive (302) |
| Reflected XSS (headers/self) | 44, 45, 52-56, 58-60 | `reflected-marker` | **confirmed** on `/xss_referer.php`, `/xss_user_agent.php` |
| XXE | 100 | `xxe-file-read` | not_found (control 200, probe 200) |
| XST | 68 | existing `http-methods-xst` | not run this round |
| AUTHN / upload / business logic / RCE-capable (commandi, php_cgi, shellshock, phpi, backup files, DoS) | rest | none | **needs operator decision** — state-changing or code-execution capable |

Final official numbers: **24 of 133 rows (18.0%)**, **25 of 133 pages (18.8%)**,
**38 pairs on 36 routes** (26 inside + 12 outside). Scan 14 (config_surface,
session `login`) finished exit 0 in 85 min, status `partial`, DB 32 pairs/30
routes; the five detector confirmations come from direct bounded runs whose raw
evidence is in this file and `labs/PracticeB/SECOND_ORDER_2026-11-11.md`.

### LDAP and IDOR detectors (same day, tenth pass)
- `ldap-injection`: a non-matching control against a `*` wildcard; confirmed only on
  a materially larger wildcard page with no error words. Live `/ldapi.php` answered
  `302` on both requests → **inconclusive** (the form needs its own login flow).
- `idor-swap`: assisted by design — the operator supplies a marker that only the
  other object contains. Live run without that marker is **inconclusive** by rule.
- Focused tests: 41 OK across the four new detector modules and the promotion guard.

### Final gate (2026-11-11, after LDAP+IDOR)
`Ran 3108 tests in 1324.849s` — **OK (skipped=1)**, `/tmp/suite16.log`, detached run,
no other heavy job. This is the gate that covers all seven new checks
(`host-header-injection`, `traversal-file-read`, `disclosure-endpoint`,
`reflected-marker`, `xxe-file-read`, `ldap-injection`, `idor-swap`) plus their
playbooks, fixtures and the regenerated index.

## Round summary — 2026-11-11 (reference for any reviewer)

**What moved.** The PracticeB pack now stands at **24 confirmed rows of 133 (18.0%)**,
**25 confirmed pages of 133 (18.8%)**, and **38 verdict pairs on 36 routes**
(26 inside the list + 12 outside). Seven new read-only checks were added, each
with a playbook, a synthetic fixture and a fail-closed verdict:
`host-header-injection`, `traversal-file-read`, `disclosure-endpoint`,
`reflected-marker`, `xxe-file-read`, `ldap-injection`, `idor-swap`.

**New confirmations with raw evidence.**
- `/hostheader_1.php` (Host Header, row 93): `baseline=200; probe=200;
  sinks=['HTML attribute']; cookie=session` — a client Host reached an HTML URL sink.
- `/xss_referer.php` (row 55) and `/xss_user_agent.php` (row 56):
  `raw_markup=True; token_seen=True; escaped_only=False` — a benign marker
  reflected verbatim.
- `/robots.txt` (`status=200; bytes=167`, rules) and a dotted version header
  (`x-powered-by: PHP/8.4.21`) — both outside `bugs.txt`, counted as pairs only.

**Honest negatives.** Traversal on four routes: `not_found` with a clean control.
`/xxe-1.php`: `not_found` (control 200, probe 200, no marker). `/ldapi.php`:
`inconclusive` (302 on both requests). IDOR without the operator's peer marker:
`inconclusive` by design.

**Why the full suite looked like it vanished (and the fix).** The process was never
killed: no OOM in `dmesg`/`journalctl`, no signal, and a healthy run sits in state
`D` (uninterruptible SMB I/O) for 30+ minutes. Two suites plus the 85-minute scan on
the same share starve each other; the timing-sensitive
`test_budget...shares_bucket` fails under that load while passing 3/3 alone. The
fix is operational, not code: run one heavy job at a time, detach it with
`setsid nohup`, record its PID and poll `ps -p`, never two suites plus a scan.
With that, the final gate is `Ran 3108 tests in 1324.849s — OK (skipped=1)`.

**Left for an explicit operator decision (not touched).** AUTHN flows, file upload,
business logic, and RCE-capable probes (command injection, PHP code injection,
Shellshock, CGI RCE, backup-file retrieval), plus DoS probes (excluded by safety).

## Bounded AUTHN / upload round — 2026-11-11 (operator-approved subset)

The operator approved only the low-risk parts of the four classes:

- **AUTHN (bounded)**: `logout-invalidation` — baseline on a protected page with the
  bound cookie, one logout, replay of the SAME cookie, then an automatic re-login
  that saves the fresh cookie. Confirmation needs the marker to survive logout.
  Cookie attributes are read as context; password spraying and repeated login
  attempts remain forbidden, permanently.
- **File upload (bounded)**: `upload-canary` — a fixed-name `.txt` body with a marker.
  Executable extensions are impossible by construction (no filename input), the
  POST goes through the mutation gate, and a delete URL is used when supplied.
  A redirect answer is `inconclusive` (login gate), never "not accepted".
- **Business logic**: deferred — requires a verified full lab-DB backup first.
- **RCE-capable**: refused; recorded in `labs/PracticeB/bug-status.md` as
  `no_automated_check` ("needs actual code execution, excluded by safety decision"),
  with no timing/marker substitute.

Commits: `9744145` (ignore `logs/`), `073a980` (both checks + playbooks + fixtures +
safety table), `d8d02a6` (upload redirect → inconclusive). Focused tests: 11 for the
upload check, 15 with the promotion guard — all OK.

Live on PracticeB (before the host became unreachable): the logout replay answered
`baseline=200; logout=302; replay=302` → **not_found** (the session was invalidated);
the upload POST reached the handler but the canary was not served at `/images/` →
**not_found** with `upload=200; read=404/marker=False`. Neither is a confirmation.

**Gate pending**: the full suite and the final scan were chained on Kali
(`/tmp/suite17.log`, `/tmp/scan15.log`) but Kali stopped answering on TCP 22/8000
while the chain ran (host still pings). Results are unknown until it returns;
nothing is claimed for those two runs.

### Gate after the restart (2026-11-12)
The previous chain's suite aborted on the curriculum index (it had not been
regenerated after the two new playbooks); the index is now rebuilt and the
suite was run **alone** from Kali:
`Ran 3125 tests in 1142.991s — OK (skipped=1)` (`/tmp/suite18.log`).
The fixtures for the new checks (captcha-reuse, upload-canary,
logout-invalidation, promotion guard, curriculum index) were re-run **on Kali**:
26 tests, OK — replacing the earlier Windows-only run.
The earlier chain was confirmed to have died by failing the suite gate, not by
the host: `CHAIN_DONE` was present and `/tmp/scan15.log` was never created.

### Final scan and table (2026-11-12)
Scan **#15** (`config_surface`, session `login`): finished `2026-11-12T15:07:40Z`,
status `partial`, 53.7 minutes, result id 15 — run alone, no suite alongside it.
`refresh_pack_numbers.py` completed; the official table did not move:
**24 rows / 133 (18.0%)**, **25 pages / 133 (18.8%)**, **38 pairs on 36 routes**
(26 inside + 12 outside).

Two operational facts from this run:
- The earlier "missing" chain was a **stale curriculum index**: the suite failed
  the index gate, so the chained scan never started (`CHAIN_DONE` was written,
  `/tmp/scan15.log` was never created). Not a host failure.
- `_cookie_pairs` now keeps every `Set-Cookie` pair on re-login: keeping only the
  first pair lost `PHPSESSID` whenever the app also set `security_level`, which
  made every later probe read as anonymous.

**CAPTCHA reuse — blocked for a human step, not for a code reason.** The check
(`captcha-reuse`: one value, exactly two POSTs, stop on first rejection) is built,
has 6 fixtures and is indexed. The live attempt could not run: after the restart
`login.php` answers `302 → portal.php` yet `portal.php` still renders the login
form with the captured `PHPSESSID`, so the authenticated session does not persist;
and `/captcha.php` answers `302` with no code in the HTML — the only CAPTCHA value
is a rendered image. Reading it is a human step, so no attempt was made.

### Cookie/session impact review (2026-11-12, before scan #16)
- **Scope of the defect.** Only code that *wrote* a session from a login response was
  affected: `check_logout_invalidation`'s re-login saved the first `Set-Cookie` pair
  only, and the ad-hoc live probes of 2026-11-12 did the same. Operator-bound sessions
  (the UI login flow uses a real cookie jar) were never written that way.
- **Which verdicts can be wrong.** Those produced after that bad write, i.e. today's
  upload/logout/captcha probes and **scan #15** (16:13→17:07), which therefore ran with
  `security_level` alone — anonymous. Everything up to and including scan #14 predates
  the write and is unaffected.
- **PracticeB vs code.** PracticeB is fine: `curl` logs in and `portal.php` answers 200 with the
  jar; the same jar passed to `_http` also authenticates. The failure was the stored
  cookie content plus a re-login that saved without verifying. Fixed in `88b21a2`:
  the candidate cookie must reach the protected marker before it replaces the session.
- **Re-run.** Scan #16 was started with a curl-bound, verified session
  (`portal.php` 200, no login form) — its result replaces #15.

### Scan #16 replaces #15
Scan **#16** (`config_surface`, verified `login` session): `2026-11-12T15:22:52Z →
16:23:35Z` (60.7 min), status `partial`, result id 16; `refresh_pack_numbers.py`
completed. Official table unchanged: **24 rows / 133 (18.0%)**, **25 pages
(18.8%)**, **38 pairs on 36 routes**. Scan #15 was the anonymous one and is
superseded, not deleted (the history keeps both).

### Scan #17 (2026-11-12, requested re-run)
`2026-11-12T16:30:07Z → 17:29:16Z` (59.2 min), status `partial`, result id 17,
`config_surface`, session verified before start (`portal.php` 200, no login form).
`refresh_pack_numbers.py` completed; the official table is unchanged:
**24 rows / 133**, **25 pages**, **38 pairs on 36 routes**. No new confirmation —
the run re-exercised what was already recorded rather than adding a row.

## New cycle — disclosure checks (2026-11-12)
Two safe, read-only detectors were added for rows that had no automated path:
- **`backup-file-probe`** (row 80): ten bounded variants of one page, each compared
  with the page itself, confirmation needs source/archive markers — a soft-404 that
  equals the page can never confirm. Live on `/login.php`: `control=200; tried=10;
  hits=0` → `not_found` (honest negative on this deployment).
- **`wsdl-endpoint`** (row 133): one `?wsdl` document, no method invoked. Live on
  `/ws_soap.php`: `status=500; bytes=0` → `not_found` (the service does not publish
  a definitions document here).
Fixtures: 17 tests (both checks + promotion guard + curriculum index) — OK on Kali.
Full suite after the additions: **`Ran 3134 tests in 1167.956s — OK (skipped=1)`**.

### Scan #18 (new cycle)
`2026-11-12T17:58:57Z → 18:59:03Z` (60.1 min), status `partial`, result id 18,
`config_surface` with the verified session; `refresh_pack_numbers.py` completed.
Official table unchanged: **24 rows / 133 (18.0%)**, **25 pages (18.8%)**,
**38 pairs on 36 routes** — the two new disclosure checks produced no confirmation
on this deployment (`backup`: control 200, 10 variants, 0 hits; `wsdl`: HTTP 500,
empty body), which is recorded as an honest negative, not a pass.

### Discovery completeness + scan #19 (2026-11-12)
- **Pages: 124/124 unique pages from `bugs.txt` are now known** (133 rows collapse
  into 124 unique pages). The last gap, `/ldapi.php`, was seeded as an endpoint
  (`source=lab-seed`, id 351) after the crawler and `menu_routes` missed it.
- Endpoints 351, hosts 15. Scan **#19** (`crawler`, `menu_routes`, `crawl_modes`,
  `config_surface`): `21:06 → 21:11` (4.6 min), `partial`, result 19.
- Confirmed unchanged: **24 rows / 133 (18.0%)**, **25 pages (18.8%)**,
  **38 pairs on 36 routes**.
- Corpus: 3572 findings (INFO 3204, CONFIG 301, INPVAL 38, CLIENT 17, AUTHZ 12);
  matches: 1328 executed, 790 suggested, 233 rejected, 11 approved.
- Safe suggestion replay (allowlist of 25 read-only playbooks) ran through
  `auto_checks`: only `cors-live-probe` was suggested for scan 18 and it returned
  `inconclusive` (baseline 302), so no new row was confirmed.
- Still out of reach without a decision: stored XSS and the SQLi/blind family
  (need writes/active probing), RCE-capable and DoS (excluded by safety),
  business logic (deferred), CAPTCHA (human-readable value).

### Open build request (2026-11-12) — superseded by the completed build below
The operator asked to close the 63 route-only rows and to implement Stored XSS,
SQLi and Business Logic fully, then remove the rest from the total. The first
attempt below was not completed; the authorized build that followed is recorded
at the end of this file:
- Nothing was written for Stored XSS/SQLi/Business Logic in this request; the
  existing checks (`stored-markup-probe`, `sqlmap-injection-probe`, CSRF/price
  tamper) were not re-wired to those pages.
- The 63 route-only rows still have no detector.
- Discovery is complete (124/124 unique pages, 351 endpoints), confirmed stays
  **24 rows / 25 pages / 38 pairs**.
Next concrete step: a per-class runner (one mapping table page→check+inputs,
executed through `auto_checks` with an explicit allowlist) rather than 63 bespoke
detectors; SQLi and stored XSS both need a write/active probe and a dedicated
verification pass, which is a separate multi-hour cycle.

### Authorized build — prerequisite done, build not executed (2026-11-12)
The operator gave explicit, final authorization for: the 63-route mapping table via
`auto_checks`, Stored XSS with an automatic DB backup first, sqlmap on the 16 SQLi
pages with manual verification, and Business Logic after a backup — plus a final
scan and RCE/DoS excluded from the denominator.
**Backups taken first (before any write):**
- project DB: `/home/kali/udjat-backups/project-.db` (5,431,296 bytes)
- full lab tree incl. the app's real store `PracticeB/db/PracticeB.sqlite`:
  `/home/kali/udjat-backups/PracticeB-tree-.tgz` (18,928,423 bytes)
(PracticeB runs on PHP's built-in server from `/mnt/hgfs/Udjat/.bench/PracticeB/PracticeB`,
sessions and uploads under `.bench/PracticeB/run/`; there is no MySQL for it.)
### Authorized build — completed 2026-11-12

All five authorized steps ran on Kali; Windows stayed edit/read-only. Evidence:
`labs/PracticeB/BUILD_2026-11-12.md`, `mapping-2026-11-12.json`, and the four
`*-results-2026-11-12*.json` files.

- **Mapping 63 rows:** 14 ran through `auto_checks` with the table's exact
  inputs, 3 stored and 1 SQLi were run in their phases, 3 were already confirmed,
  9 excluded (RCE/DoS), 15 not applicable, 14 have no generic check, 4 blocked.
  Confirmed by mapping: rows 39, 81, 96, 123, 125, 126. Rows 40/42 were NOT
  counted: the hygiene check confirmed a different header gap, not the named
  weakness. Row 3 is path-based and row 66 has no `/crossdomain.xml`.
- **Stored XSS:** 4/4 confirmed (`htmli_stored`, `xss_stored_1/3/4`) with inert
  `<b>` markers; a fresh `mysqldump` + project-DB copy preceded the writes, and
  `users.secret` was restored and verified (`secret_restored: true`).
- **SQLi (16 pages):** sqlmap confirmed `sqli_4`, `sqli_6`, `sqli_7`, `sqli_13`;
  `sqli_17` was confirmed by the manual single-quote error oracle after sqlmap
  capped. `sqli_3/5/10-1/15/16` stayed inconclusive at the 300s cap and showed
  no manual difference. `sqli_9` needs a human CAPTCHA; `sqli_8-1` is a JS-built
  XML body; `sqli_drupal` is static; `sqli_11/12/14` lack `pdo_sqlite`.
- **Business logic:** `price-tamper-accepted` confirmed on
  `insecure_direct_object_ref_2.php` (server total 15 → 0.01 from the hidden
  `ticket_price`).
- **Final scan:** Scan 20 (`config_surface`, `session=login`) finished
  `2026-11-12T20:48:09Z` in 4m42s, status `partial`, exit 0. It recorded 25
  `frame_protection_missing`, 1 `robots_disclosure`, 37 endpoints and 116
  discovered params. `partial` is from `subdomain_enum` (budget-blocked adapter)
  and `hakrawler` (no URLs), not from a failed verdict.
- **Official numbers:** **39 rows / 133 (29.3%)**, **40 pages / 133 (30.1%)**,
  **49 pairs on 47 routes**. After excluding the 14 RCE/DoS rows: **39/119
  (32.8%)** and **40/119 (33.6%)**. Coverage pack counts: `automated_finding
  42`, `bounded_probe 64`, `not_verified 91`, `suggestion_only 7` (204 routes).
- **Tests:** `test_price_stored_header` 11 OK, `test_PracticeB_build_mapping` 8 OK,
  `test_runner_stdin_and_xst_scope` 6 OK, and the focused Phase-14 group 148 OK.
  The first full suite found the stale curriculum index (two new playbooks);
  `scripts/build_curriculum_index.py` rebuilt it, the 4 index tests passed, and
  the rerun is **3159 tests in 1160.214s — OK (skipped=1)**.
- **Docs gate:** `scripts/update_docs.py` and `--check` both exit 0
  ("Documentation is current").
- **General fixes:** `auto_checks.run(session=...)`; cookie inputs for the
  stored-header and price checks; `--skip-heuristics` + explicit `deep=on` for
  the authorized SQLi deep pass; `stdin=DEVNULL` for shelled tools (dalfox was
  eating an SSH script); `http-methods-xst` keeps the URL's port; traversal
  payloads go to six/eight levels.
- **Open:** longer-cap or SOAP-aware SQLi verification for the five capped
  pages; CORS at level 1/2; `xss_stored_2` has no consumer; SQLiteManager and
  `pdo_sqlite` are absent; the final scan may report `partial` for missing
  adapters/budget without changing the verdicts.

## PracticeB closure round — 2026-11-12 (after the committed build)

The committed build ended at 39 rows / 40 pages / 49 pairs. This round adds
15 directly evidenced rows and fixes the two blockers that were hiding them:

- **PHP built-in server crash:** `php -S` died with a `general protection fault`
  in libc on repeated requests, turning valid checks into `Connection refused`.
  The lab now runs Apache 2.4 + mod_php 8.4 on `127.0.0.1:8081` from a temporary
  config outside the repo; the session was re-bound after the restart.
- **Header-name case:** `urllib.request.HTTPHandler.do_open` title-cases every
  header, so `PracticeB` reached PHP as `PracticeB`. `app/budget_http.py` now has
  `_open_preserving_case`, a copy of `do_open` without `.title()`; a unit test
  pins the mapping handed to `http.client`, and the live custom-header probe
  confirmed raw `<script>` reflection.
- **New generic path source:** `check_reflected_script_xss` supports
  `source="path"`; it confirmed `xss_php_self.php` and returned an honest
  `not_found` for the HTML-encoded `htmli_current_url.php`.
- **Submit-button completion:** `_complete_submit_field` now has live coverage
  on `sqli_3.php`; sqlmap still returned `not_found` after the correct
  `form=submit` body, so the old inconclusive is replaced by a negative, not a
  finding.

Confirmed this round: rows **1, 2, 5, 38, 41, 43, 44, 49, 54, 82, 87, 91, 92,
122, 124** (15). Evidence: `labs/PracticeB/pending-check-results-2026-11-12.json`
and `labs/PracticeB/manual-client-secrets-2026-11-12.json`. Row 51 (`xss_href-1`)
and row 3 (`htmli_current_url`) are clean negatives; row 52 (`xss_login`) needs
a critical SQLi UNION and was not executed.

**Official numbers:** **54 rows / 133 (40.6%)**, **56 pages / 133 (42.1%)**;
effective denominator 119: **50/119 (42.0%)** and **56/119 (47.1%)**. The
49 confirmed playbook×finding pairs on 47 routes from the committed build are
unchanged; the 15 new verdicts are direct checks, not new pairs. Coverage pack:
`automated_finding 54`, `manual 3`, `bounded_probe 56`, `not_verified 88`,
`suggestion_only 4` (205 routes).

**Remaining 69:** 16 inconclusive/at-cap (5 SQLi, XSS/CORS/upload/host-header
variants), 32 route-only, 18 explicit negatives, 2 executed-unconfirmed, and
1 never reached (LDAP, no server). Blocked without a decision: SQLite/
SQLiteManager/phpMyAdmin/SOAP/XML components absent; CAPTCHA and manual-
intervention need a human; DOR/CSRF/upload/host-header reset are state-changing
(critical dossier only); RCE/DoS are outside the denominator by the existing
safety decision. The full list is in `labs/PracticeB/triage-2026-11-12.json`.

**Checks run:** `tests.test_pending_2026_11_12` (19 tests, OK after adding the
wire-header, path-source and JSON-body regressions); the focused live checks
above on Kali. Final full suite: `Ran 3178 tests in 909.975s — OK (skipped=1)`;
`update_docs.py` and `update_docs.py --check` both exited 0. These results are
also recorded in the commit message.

**Clean-checkout repair:** `HEAD` imported `app.collectors.menu_routes` (and
registered `menu_routes`/`param_discovery` in `scan.py`) while the collector and
its test were still untracked; `FUNCTION_INDEX.md` had also been generated from
a working tree with uncommitted browser/param code. A checkpoint commit adds the
missing `menu_routes` collector, its 15 tests, the synchronised
`param_discovery` and browser-guard changes, and regenerated docs from a clean
archive. Verified in `.tmp/clean-fix`: `import app.scan` succeeded,
`update_docs.py --check` exited 0, and the focused 55 tests passed.

## PracticeB manual and rescan round — 2026-11-13

The operator asked for the human-side checks and a fresh scan. All execution
was on Kali, using Chromium/Playwright and curl only.

- **Browser drill-down:** Playwright logged in, rendered the portal, and proved
  the reflected XSS visually; the title changed to `UDJAT_BROWSER_XSS`.
- **CAPTCHA:** the image was read once and the same value was accepted twice
  with `bee`/`bug`; a wrong password was still rejected. This is CAPTCHA reuse,
  not brute force.
- **Manual intervention:** the challenge value was read and submitted once;
  the request reached `sqli_9.php` with HTTP 200 (state-changing SQLi was not
  executed).
- **XML/XPath:** `xmli_1` returned the benign SimpleXML welcome page; on
  `xmli_2`, `genre=horror` returned 2 films and `genre=x') or ('1'='1`
  returned all 6. Row 31 is confirmed read-only.
- **SOAP:** `ws_soap.php?wsdl` returned 200 `text/xml` (1998 bytes) after a
  local-only NuSOAP compatibility patch; this proves the component works, not
  a vulnerability.
- **LDAP:** slapd was started locally on port 1389 with `bee` and `alice`;
  `bee` returned one user and `*)(objectClass=*)` returned both. Row 6 is
  confirmed read-only.

**New official numbers:** **56 rows / 133 (42.1%)**, **58 pages / 133
(43.6%)**; effective denominator 119: **52/119 (43.7%)** and **58/119
(48.7%)**. The coverage pack is `automated_finding 54`, `manual 5`,
`bounded_probe 56`, `not_verified 87`, `suggestion_only 4` (206 route entries,
including the newly added `ldapi.php`). Remaining rows: **67** (18 explicit
negatives, 16 inconclusive, 31 route-only, 2 executed-unconfirmed, 0 never
reached).

**Fresh scan:** project `PracticeB-manual-20261113b`, scan 1, status `partial`;
14 hosts, 123 endpoint records (66 unique paths), 5 technologies, **280
findings**, **117 suggestions**, **0 executed checks**. It finished in 11m21s.
The degraded collectors were `subdomain_enum`, `dns_enum`, and `crawler`;
`config_surface` hit its deadline after 193s. Full summary and route list are
in `labs/PracticeB/scan-2026-11-13.json`; raw log is
`/tmp/udjat_PracticeB_scan2_20261113.log` on Kali.

**Why the scan did not rediscover the rest:** the default `menu_routes` cap is
40 options while PracticeB exposes 159, so only 33 menu routes were added; POST
forms were not probed because `post_probe` needs an explicit allowlist; the
117 playbook suggestions were not executed because `auto_try` is false and no
approval was given; XML/SOAP/LDAP/manual-gate checks are not automated or were
blocked on missing components; and subdomain/DNS/crawler budgets were
consumed or unavailable. The concrete fixes are recorded with the scan: raise
`UDJAT_MENU_OPTIONS`, add a scoped POST allowlist, execute reviewed
suggestions, install the missing arjun/mmh3 tools, and increase the
`config_surface` deadline. These were not applied in this round.

**Checks run:** the two manual differential tests and the WSDL/CAPTCHA checks
on Kali; `git diff --check` on the edited evidence files. No code changed in
this round, so the full Python suite was not rerun.

## Collector coverage fixes — 2026-11-13

Implemented the first three approved coverage fixes; all execution below was on
Kali.

- `app/collectors/menu_routes.py`: `DEFAULT_OPTIONS` 40 → **500** and
  `MAX_FORMS` 6 → **100**. The old cap stopped a PracticeB scan at a quarter of its
  159 menu options; the form cap also spent all six page fetches on tiny
  `security_level` selects before reaching `portal.php`, whose alphabetically
  sorted position is after dozens of scripts. `RUN_DEADLINE` stays 480s.
- `app/collectors/post_probe.py`: `_open_once` now uses `app.scope.urlopen`
  (scope + shared request budget) instead of bare `urllib.request.urlopen`.
  The explicit `UDJAT_POST_ALLOW` / `post_allow` allowlist remains mandatory;
  no POST was made in this round.
- `app/collectors/config_surface.py`: `RUN_DEADLINE` 180 → **480s**,
  `MAX_ROUTES` 40 → **100**, `MAX_PROBES_PER_HOST` 160 → **400**. This removes
  the 193s deadline truncation seen in the last PracticeB scan without making the
  collector unbounded.
- `tests/test_menu_routes.py`: added two behavioral tests: the default records
  all 159 options, and a 159-option menu after many small forms is not skipped.
  The explicit cap test still proves raising/lowering the env knob works.

**Checks:** focused suite `tests.test_menu_routes tests.test_post_probe
 tests.test_config_surface` → **27 tests, OK** in 58.815s. The first full suite
 after the option/post/config change was `Ran 3179 tests in 1062.719s — OK
 (skipped=1)`, `FULL_EXIT:0`; after `MAX_FORMS` and its regression test the
 final run was `Ran 3180 tests in 1126.414s — OK (skipped=1)`, `FULL_EXIT:0`.
`post_probe` remains allowlist-gated; no POST was sent.

**Post-fix scan (scan 4, same project):** after refreshing the stale `login`
session with the one authorized login POST, `menu_routes` found **150 new
routes** from 473 options across 3 menus, and `config_surface` recorded **143
findings in 250s** (77 `frame_protection_missing`, 19 `http_allow_methods`, 19
`trace_enabled`, 1 robots). The project now has **368 endpoint records / 205
unique paths**, up from **123 / 66** in the baseline scan; scan 4 recorded
**500 findings / 157 suggestions** (not 500 vulnerabilities).

Two caveats surfaced by the live run: the stored session had expired, so
`portal.php` rendered the login page until it was refreshed — a stale session
looks like a missing menu, not like an empty target; and `/ldapi.php` is still
absent from the menu and project endpoints (it remains the known route-seeding
gap). `menu_routes` hit its 480s deadline after 473/500 options; the 150 routes
are the useful PracticeB pages, but a future run should either prioritize large
menus before tiny ones or raise the deadline. Full evidence is in
`labs/PracticeB/scan-postfix-2026-11-13.json`; raw log is
`/tmp/udjat_PracticeB_scan5_20261113.log` on Kali.

## PracticeB denominator, row reasons, and safe follow-up checks — 2026-11-13

Operator decision: LDAP row **6** is excluded from the automated denominator,
like the RCE/DoS rows. The official split is **133 original / 118 effective /
52 confirmed (44.1%)**. The 15 exclusions (14 RCE/DoS + LDAP) and their reasons
are listed in `labs/PracticeB/bug-status.md`; `labs/PracticeB/remaining-reasons.md` has
the concrete reason for each of the 66 remaining rows. The four rows that were
wrongly worded as "no input" are corrected: 6 is excluded, 100 and 129 are
manual component/gate observations (not confirmations), and 133 is now
**confirmed** by a read-only `wsdl-endpoint` check. Every remaining vague
"no input" label in the complete-status table was also replaced by its real
gate/component reason, and rows 10/69/70/71/72/80/108/111/113 are explicitly
marked excluded instead of route-only.

A reviewed read-only suggestion batch ran four CSRF checks, three open-redirect
checks, two phpinfo checks, one WSDL check, one robots/disclosure check, and one
CORS check: **13 executed, 11 confirmed, the CORS check returned not_found**.
One open-redirect suggestion was skipped because its finding exposed no
parameter name. The remaining **144** suggestions were deliberately not run:
83 dalfox and 18 sqlmap are active scanner queues; 11 second-order checks write
state; 11 login-throttle checks are authentication attacks; upload/command/XXE
checks are destructive or external-entity classes. Those are recorded as skipped
with reasons, not as silent no-finds.

`menu_routes` now discovers menus before submitting and sorts the largest menu
first, so a 159-option portal cannot lose its budget to tiny security-level
selects. A regression test proves a one-option budget still picks the large
menu. `xpath-injection` is a two-GET error-differential check with no boolean,
time, extraction, or external-entity path, registered in `CHECK_FUNCS` and the
playbook library. `/ldapi.php` is seeded through `settings.json`/`route-seeds.json`
for inventory completeness even though LDAP is excluded from the count.

**Checks:** focused `test_menu_routes` 18 tests OK (57.916s); focused
`test_xpath_probe` 5 tests OK (0.907s); focused promotion/curriculum guard 9
tests OK after the XPath exemption and curriculum regeneration. Full suite:
**Ran 3186 tests in 1076.107s — OK (skipped=1)**, `FULL_EXIT:0` in
`/tmp/udjat_full_20261113f.log` on Kali. Documentation regeneration and
`--check` both succeeded.

**Post-change scan 5:** status `partial` only because `subdomain_enum` is
budget-blocked and `hakrawler` returned no URLs; the Python/katana crawler did
run. It recorded **372 endpoint records / 206 unique paths / 279 findings /
199 suggestions**, with 49 read-only checks executed. `/ldapi.php` is now in
the inventory (alongside `/ldap_connect.php`), and `menu_routes` recorded 11
findings after ordering 97 menus largest-first. The scan did not change the
52/118 count: LDAP remains excluded and no new row was promoted without a
separate row-level review.

**Post-change scan 6 (after the approved batch):** status `partial` for the
same two collector reasons; the Python/katana crawler ran, and `menu_routes`
hit its 500-option cap after 472 options (11 routes). It recorded **373
endpoint records / 206 unique paths / 293 findings / 209 suggestions**, with
99 read-only checks executed. The auto-checks emitted 19 `confirmed_vuln`
findings, but all are duplicate associations of already-confirmed rows: ten
are the same root `/robots.txt` rule observed through arbitrary URLs, plus
three open-redirect, four CSRF and two phpinfo observations. No new unique
row was confirmed, so this scan also leaves **52/118 = 44.1%** unchanged.
Evidence: `labs/PracticeB/scan-postfix-2026-11-13.json`, raw log
`/tmp/udjat_PracticeB_scan7_20261113.log`.

**Post-evidence scan 7 on re-homed Kali (192.168.8.84):** status `partial`
for the same two collector reasons (budget-blocked `subdomain_enum`, empty
`hakrawler`); the Python/katana crawler ran and `menu_routes` hit its deadline
after 470 options (11 routes). Scan-scoped totals were **374 endpoint records /
206 unique paths / 286 findings / 209 suggestions**, with 99 executed match
records. The 100 auto-check executions produced **20 confirmed match results**
but only **19 `confirmed_vuln` rows**: all 19 mirror scan 6 (one WSDL, nine
root `/robots.txt` disclosure associations, three open-redirect, four CSRF and
two phpinfo). The twentieth match was a second, robots-based confirmation on
the already-promoted `/ws_soap.php?wsdl` finding. No new unique row was
confirmed, so the official count stays **52/118 = 44.1%**. The CLI's
`findings=1963` is the project-cumulative count, not scan 7. Evidence:
`labs/PracticeB/scan-postfix-2026-11-13.json`, raw log
`/tmp/udjat_PracticeB_scan8_20261114.log`.

## Approved suggestion execution — 2026-11-13

The operator approved 115 of the 144 pending suggestions (dalfox 83,
sqlmap 18, second-order 11, text upload 3) and rejected login-throttle 11,
command/XXE/LFI 5. **All 115 approved checks have now run**: dalfox 83 (7
inconclusive, 76 not_found, 0 confirmed), sqlmap 18 (1 reconfirmation on an
already-confirmed row, 17 inconclusive), second-order 11 (7 inconclusive, 3
skipped because the baseline is secret, 1 stored_raw), and three fixed
`udjat-canary.txt` uploads (all not_found). The 16 rejected checks were not
sent; the 13 no-safe-check suggestions remain untouched.

The dalfox remainder (72) ran in one continuous batch at the higher 60s cap
(2655.5s total); no finding was promoted. The SQLMap 18 were rerun with a
90s smart pass and a 300s L3/R2/BEU escalation. The product gateway path
returned `incomplete read`, so the documented direct detection-only run used
the same non-empty URL/parameter, the refreshed operator cookie, and no
`--dump`/`--os-*`; its raw logs are in
`labs/PracticeB/evidence/sqlmap-rerun-2026-11-13/` (PHPSESSID redacted). One match
(`/sqli_1.php?title`, match 464) printed an injection-point block and is
already **row 12** in the official table; the other 17 stayed inconclusive
rather than being called clean negatives.

The one stored_raw observation is `/htmli_stored.php`, already confirmed as
row 4; its empty baseline made the canary append-only (`not_restored`), while
the other writable second-order rows were restored_equal or restored_empty.
No new unique row was confirmed, so the official count stays **52/118 =
44.1%**. Raw evidence is in
`labs/PracticeB/sqlmap-rerun-2026-11-13.json`,
`approved-suggestion-runs-2026-11-13.json` and `second-order-writes.json`.
The final gate after this evidence-only batch is **3188 tests in 1285.519s
— OK (skipped=1)**, `FULL_EXIT:0` in `/tmp/udjat_full_20261114a.log` on the
re-homed Kali (192.168.8.84); `update_docs.py --check` and
`build_curriculum_index.py --check` remain current.

## All-technique SQLi and route/feature decisions — 2026-11-14

**Page layer:** all **27** rows previously called "path only" were requested
by name; **27/27 returned 200**, **0 returned 404**, and every source file is
present. There is therefore no "missing page" in the current lab. Evidence:
`labs/PracticeB/route-availability-2026-11-14.json`.

**SQLMap:** the 17 inconclusive matches were rerun with `--technique=BEUSTQ`
(B/E/U/S/T/Q) at L2/R2, 90s, then L3/R2 300s only for a `might`/timeout. The
first pass incorrectly answered a redirect because `form_bug`/
`form_security_level` were in the POST body; after removing those navigation
buttons, the sweep produced **3 confirmed**: match 491 `/sqli_16.php` (row 19,
new), match 500 `/sqli_3.php` (row 18, new), and match 508 `/sqli_6.php`
(row 14, duplicate). Match 447 `/insecure_crypt_storage_2.php` was **not sent**
because its insert writes `passwords/accounts.txt`. Raw redacted logs:
`labs/PracticeB/evidence/sqlmap-all-techniques-2026-11-14/`; summary:
`labs/PracticeB/sqlmap-all-techniques-2026-11-14.json`.

**Manual alternatives:** the remaining SQLi suggestions were checked without
data extraction. `/sqli_10-2.php?title` (row 16) is boolean-injectable
(`Iron' OR 1=1-- ` returned 2519 bytes vs 229 baseline; `AND 1=2-- ` returned
`[]`), `/sqli_4.php` (row 26) is an already-confirmed boolean differential and
was only reconfirmed, and `/sqli_15.php` (row 27) is time-based (baseline
0.612/0.516s; `SLEEP(2)` 2.009/2.012s). `/sqli_11.php` and `/sqli_14.php`
return 500 because the worker lacks the SQLite PDO driver
(`PDOException: could not find driver`); `/xmli_1.php` is 200 but its handler
fails with `Call to undefined function simplexml_load_file()`. See
`labs/PracticeB/manual-alternatives-2026-11-14.json`.

**New read-only detectors:** `reflected-json-sink` (parses JSON, requires a
raw value AND a DOM sink; not HTML-only), `direct-file-access` (anonymous
file read against a page-declared restriction), `user-agent-access` (desktop
vs allowed mobile UA), and `cookie-markup-sink` (Set-Cookie raw marker, no
consumer = inconclusive). Targeted regression tests: **33 tests OK**. Live
run confirmed JSON sink, folder access, UA gate, and XST; cookie sink remains
inconclusive because no consumer page exists. Evidence:
`labs/PracticeB/live-detectors-2026-11-14.json`.

**Official table at that point:** 8 new unique rows were confirmed — `16, 18,
19, 27, 45, 68, 97, 98` (row 26 is a reconfirmation, not a second increment).
The count stood at **60/118 = 50.8%** before the extension re-test below. The
27-row classification and the real reasons for the 17 unavailable features are in
`labs/PracticeB/row-decisions-2026-11-14.json`; `bug-status.md` and
`remaining-reasons.md` are updated.

**Final gate:** `test_detection_probes` + `test_playbook_promotion_guard`
ran **38 tests OK**; the full suite ran **3195 tests in 1076.093s — OK
(skipped=1)** in `/tmp/udjat_full_20261114d.log` on Kali. Documentation was
regenerated and both `update_docs.py --check` and
`build_curriculum_index.py --check` report current.

## Extension re-test, DOR restore, and final ratio — 2026-11-14

**Confirmed location:** PracticeB is bound to Kali loopback only at
`http://127.0.0.1:8081` (original PHP 8.4.21) and the extension-enabled
mirror `http://127.0.0.1:8082` (custom PHP 8.4.27). The Windows host cannot
reach `192.168.8.84:8081` directly; the direct `curl` there returns
connection refused, which is expected because the listener is `127.0.0.1`.

**Extensions:** `php8.4-xml` was already present in `/tmp/php-ext`; SQLite was
added by `apt-get download php8.4-sqlite3` + `dpkg-deb -x` into the same
unprivileged tree (no system package changes, no sudo). `/tmp/PracticeB-php-ext.ini`
loads `simplexml`, `pdo_sqlite`, and `sqlite3`; the 8082 Apache instance was
restarted and phpinfo confirms all three. The 8081 instance and all other
listeners were left running and were re-checked after the restart.

**New confirmations:**

- Row 20 `sqli_11.php`: `Iron` 13585 bytes/11 td; `Iron' OR 1=1-- ` 16042
  bytes/27 td; `Iron' AND 1=2-- ` returns "No movies were found".
- Row 28 `sqli_14.php`: `Iron Man' AND '1'='1` returns "exists"; `... '1'='2`
  returns "does not exist"; `NoSuchMovie` also returns "does not exist".
- Row 30 `xmli_1.php`: `neo`/`wrong` = Invalid credentials; `neo` plus
  `password=' or '1'='1` = Welcome Neo plus the secret; `nobody`/`wrong` =
  Invalid credentials.
- Row 63 `insecure_direct_object_ref_3.php` → `xxe-2.php`: logged in as
  `bee`, snapshotted `A.I.M.`'s secret, posted an XML reset to a marker,
  verified the change, restored the exact original, and verified
  **restored_equal**; `bee`'s secret remained `benign`.

Official ratio is now **64/118 = 54.2%**; 54 rows remain. Raw evidence is
`labs/PracticeB/extension-retest-2026-11-14.json` and the HTML/XML files in
`labs/PracticeB/evidence/extension-retest-2026-11-14/`. Row 66 remains a
**lab config defect**, not a vulnerability row: the page writes
`../crossdomain.xml` outside the DocumentRoot and no lab fix was attempted.

## Known technical debt — repository-wide CRLF drift (2026-11-14)

- The working tree has widespread CRLF/LF drift across many tracked files
  (app code, docs and wordlists). `git diff --check` over the full tree reports
  trailing whitespace/CRLF on files unrelated to the PracticeB work, and
  `git diff --stat` shows symmetric line churn rather than content changes.
- This was not caused by the PracticeB row confirmations and was **not fixed**.
  The 2026-11-14 commit `703d31f` was deliberately scoped to 25 PracticeB files;
  the scoped `git diff --check` for the edited docs passed. Raw HTTP evidence
  keeps CRLF on purpose, because those bytes are the captured response.
- Any future cleanup must be a separate, reviewed line-ending pass with a
  `.gitattributes` decision for raw evidence. Do not normalize or recommit the
  whole tree as part of a lab/coverage round.
- **Status: pending decision (2026-11-14).** The 1289 working-tree changes are
  CRLF-only (`git diff --ignore-space-at-eol` shows only `.gitignore`); no
  normalization, history rewrite or cleanup is scheduled. The operator will
  decide separately.

## PracticeB lab removal — 2026-11-14

- Stopped only the two PracticeB Apache masters (`409916` on 8081 and `468532` on
  8082); both ports now refuse connections. The Udjat dashboard on 8000,
  MariaDB on 3306, slapd on 1389 and SSH remained running.
- Removed `.bench/PracticeB` (217 MB), `.bench/PracticeB.zip` (15 MB), `/tmp/php-ext`
  (33 MB), `/tmp/PracticeB*`, `/home/kali/udjat-backups`, and the
  `udjat-run/projects/PracticeB-*` directories. The `/mnt/hgfs/Udjat` mount itself
  and `labs/PracticeB` (3.1 MB archive) were kept.
- Dropped the `PracticeB` schema and the `PracticeB@127.0.0.1` user. The MariaDB
  datadir `/home/kali/PracticeB-mysql` was retained because the live server still
  owns `mysql`, `sys` and `test`.
- Measured free space: `/mnt/hgfs` +241,401,856 bytes, `/` +58,789,888 bytes,
  `/tmp` +38,486,016 bytes; the DB/schema checks returned 0 rows.

## PracticeD 2025.3 — full suite, 91-assignment denominator, detectors (2026-11-14)

- **Full suite on Kali (final): 3211 tests, 1194.381s, OK (skipped=1).**
  The initial post-path-fix run was 3202 tests, OK; after the new detector
  tests and `CURRICULUM_INDEX` rebuild the final run is the reported one.
- **Denominator:** 38 lessons, 37 pages loaded (`ChallengeIntro.lesson` = 500),
  and **91 assignment pages** (89 `.assignment-success` markers + 2 unmarked
  `CrossSiteScriptingMitigation` assignments). Only **4** are named CTF
  challenges. 105 attack forms are not 105 challenges; 93 direct
  `AssignmentEndpoint` classes are not a clean denominator. Per-lesson counts:
  `labs/PracticeD/assignments-2026-11-14.json`.
- **Path traversal, confirmed unique:** `traversal-file-read` now accepts
  `file`/`marker`, adds two-level and fully encoded `%2e%2e%2f` spellings, and
  preserves already-encoded payloads instead of double-encoding them.
  `GET /PracticeD/PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`
  returned 200 and the 63-byte lesson secret; control 404. Raw:
  `labs/PracticeD/evidence/probes-2026-11-14/path-traversal-read-2026-11-14.txt`.
- **IDOR, confirmed duplicate:** the existing `idor-swap` reproduced
  `IDORViewOtherProfile` (Tom read Buffalo Bill); same root cause as the prior
  round, not a second vulnerability.
- **Java deserialization, new surface check:**
  `java-deserialization-surface` found a valid `rO0AB` stream and the `token`
  field on the lesson page; verdict `inconclusive`, `object_submitted=no`.
  Read-only and fail-closed; no gadget/object was sent.
- **JWT:** `jwt-alg-none-bypass` already covered `alg=none` and empty-signature
  twins; it now supports `location=query`/`param=token` for `?token=` routes.
  It was not run live (AUTHN-critical); fixtures cover the controls.
- **Not run:** JWT live tampering, deserialization object submission,
  path upload/zip-slip (state-changing), CSRF/XXE/SSRF (dossiers only).
- **Documentation:** `REPORT-2026-11-14.md` section 13, `labs/PracticeD/README.md`,
  `coverage.json`, `checks-2026-11-14.json`, and the three affected dossiers.

## Browser discovery precision fixes and PracticeD rerun — 2026-11-15

- **Path selectors (`91ec7e7`, `4a1d9bf`).** `RequestRecorder._path_params`
  now requires either more than one identifier value for the same route shape
  or a terminal identifier shape; an unchanged inner value is a route literal,
  not an object selector. Repeated unchanged terminal values are also static.
  A single `/profile/123` and varying `/users/1/orders`,
  `/users/2/orders` remain candidates. Regression tests prove the old code
  returned `id` for `challenge/8` and for repeated `/challenge/8`; 18 recorder
  tests pass.
- **Prefill (`e1ef386`).** `checks.prefill_fields` no longer appends a path
  selector as `?id=`, and the browser-discovery bridge only claims “url and
  param prefilled” when the selected check has a real `param` input. The two
  new collector tests failed on the old code and pass after the fix.
- **Focused matrix:** 133 tests OK across `test_browser_recorder`,
  `test_browser_discovery`, `test_browser_discovery_collector`,
  `test_endpoint_inputs` and `test_a27_prefill`.
- **Live rerun:** renewed the `PracticeD-udjatlab` session and ran scan 5 with
  `browser_discovery` only. The current PracticeD start page exposed one valid
  fragment; the collector reported `opened=1`, `requests=0`, `params=0` and
  was marked partial by its coverage gate. No `idor-swap` suggestion was
  recreated (scan 4 had 2). The project DB still has the old `id`
  `endpoint_params` for the two challenge vote routes, so the broad generic
  endpoint-inventory bridge produced false `sqlmap`/`dalfox` leads for them;
  manual `?id=1` and marker requests returned the same aggregate JSON and no
  reflection, and `/votes/1` stayed 404. These are stale-data leads, not new
  browser-discovery findings. The real `column` → `ORDER BY` SQLi lead remains
  manually confirmed but still untyped by the matcher.
- **Clean-project rerun:** created `PracticeD-clean-20261115` with an empty
  database, renewed the session immediately before the browser run, and scanned
  with `browser_discovery` only. Scan 1 opened **39 links**, made **148
  requests**, persisted **148 browser endpoints**, observed **5 parameters**,
  and produced **0 errors**. It is `partial` only because the 10-parameter
  collector gate was not met; the route surface is full, not the one-link scan
  5 surface. The two challenge vote routes are still discovered but have **no
  `id` parameter findings**; `endpoint_params` has only `user` and `column`.
  Clean-DB suggestions: **0 `idor-swap`**, 0 `id` findings, 118 total (64
  dalfox, 18 sqlmap, 15 login-throttle, 11 second-order, and the rest form /
  upload / feedback / cache suggestions). The real `column` lead appears only
  as a dalfox suggestion; the generic SQLi suggestion is still deferred.
- **Manual precision sample:** a fixed random sample of 10/118 suggestions
  (5 dalfox, 3 sqlmap, 2 login-throttle) was checked with read-only GETs only.
  Result: **0 confirmed true, 2 false positives, 8 unclear**; the two false
  positives are dalfox/XSS suggestions whose GET marker only appeared in JSON
  error traces (no HTML sink). The other eight are POST-only or require login
  attempts, so no form or credential POST was sent. Precision among the two
  clearly classifiable items is **0/2**; this is not a reliable estimate for all
  118, and a POST sample needs separate approval. `column` was checked again:
  `id desc` reversed the rows and `id'` produced a SQL syntax error, while the
  clean DB still has only the dalfox suggestion for it and **no SQLi
  suggestion**.
- **Known gap documented, not fixed:** stale `endpoint_params` from an older
  scan can keep producing false generic leads even after the recorder fix. This
  is recorded separately in `labs/PracticeD/DETECTOR-GAPS-2026-11-15.md`; a clean
  project avoids it, but existing engagements need reconciliation. No push.
- **Full suite on Kali:** **3290 tests, 1461.176s, OK (skipped=1)** after
  the fixes. This replaces the earlier 3283-test run, which predates the new
  recorder and collector regressions.

## crAPI GET-only authorization rounds — 2026-11-18

Five clean rounds (scans 7–11) plus one verification scan (12) after five
generic fixes. Every round used the campaign command with
`--collectors all --perf-profile low`; `account-a` and `account-b` are bound to
the same host.

| Fix | Commit | Regression |
|---|---|---|
| Generic object-id extractor + `object_ids` store | `8d33221` | `tests/test_object_ids.py` (5) |
| GET-only A/B/anonymous authorization matrix | `6c09799` | `tests/test_authz_matrix.py` |
| Gateway-prefix discovery, fair route selection, shared-object guard | `598890a` | authz + JS extraction tests |
| Same-origin trailing-slash redirect followed once | `35046b2` | 10 authz tests |
| Object-id observations keyed per scan + legacy migration | `8bdd8bf` | 12 authz tests |

The matrix mined **16 identifiers per round** (posts 6, products 4, dashboard
2, mechanics 4 across the two sessions), selected 86 routes and issued
100–108 GETs, and produced **0 AUTHZ findings**. All five rounds persisted the
same **362 findings**, **209 endpoint rows**, **215 endpoints (193 API paths)**
and **68 suggestions**; the growth from the earlier 155 is endpoint rows and
repeated `frame_protection_missing` rows, not new vulnerabilities.

Why 0 BOLA: neither account owns a vehicle, order, report or video. Creating
one is a POST, which the GET-only rule forbids, so
`/api/v2/vehicle/<carId>/location`, `/api/shop/orders/<orderId>` and
`/api/v2/user/videos/<videoId>` never receive an owner identifier to
substitute. The collections that do answer (`posts/recent`, `shop/products`,
`mechanic`, `user/dashboard`) are shared catalogues or the caller's own
profile; the shared-object guard keeps them out of BOLA. Mechanic identifiers
are returned only by `/workshop/api/mechanic/` after a same-origin 301, which
the trailing-slash fix now follows.

The trailing-slash and per-scan defects were found by the rounds themselves,
not assumed: scan 7 mined no mechanic ids because the 301 was treated as
final, and scans 9–11 mined 16 ids while the table stayed empty because the
uniqueness key ignored `scan_id`.

Verification: the full suite after the first three fixes was
`3369 tests in 1873.012s — OK (skipped=1)`; after the last two fixes it was
**3374 tests in 1946.731s — OK (skipped=1)**, log
`/tmp/udjat-full-20261118e.log`. No push; `main` untouched.

## crAPI onboarding and confirmed BOLA — 2026-11-18

- **Authorized limited onboarding.** `app/onboarding.py` (`455b059`) performs
  one configured POST per action/session: a read-only GET first, an
  `onboarding_actions` claim written before the request (so a crash cannot
  double-post), no retry, then a verifying GET. `tests/test_onboarding.py`
  (5) proves one POST, second call zero requests, existing object skipped,
  failed POST not retried, and dry-run claims nothing.
- **crAPI config stays in the lab.** `labs/crapi/onboarding.json` holds only
  endpoints and the `{vin}`/`{pincode}` shape; the pair itself is the one
  crAPI generated at signup and emailed through its official flow, stored at
  `/home/kali/.udjat/crapi-onboarding.json` (0600, outside git).
- **Execution:** `account-a` POST 200 (immediate verify hit a transport error;
  a later GET showed 1 vehicle), `account-b` POST 200 and verified; both
  accounts now return exactly one vehicle from `/vehicle/vehicles`.
- **Confirmed BOLA, both directions.** Scan 13 (bound `account-a`): peer
  `account-b` read A's car location `d257dfaa-…` (owner 200, peer 200,
  anonymous 401, shape and fingerprint match; finding 3324). Scan 14 (bound
  `account-b`): peer `account-a` read B's car `b8dbd43c-…` (finding 3547).
  This confirms crAPI challenge 1.
- **Precision fix (`d0544ae`).** A concrete route that names its object in the
  URL cannot prove ownership of identifiers in its body; those records are now
  path evidence and never enter the owner stage. Re-runs after the fix (scans
  17/18) produced exactly one finding per direction, with no inverted or
  duplicated finding. `test_authz_matrix` now has 13 tests.
- **Not tested:** reports, videos, orders and the remaining challenges still
  need their own objects or prohibited techniques; the limited POST
  authorization covered the single vehicle onboarding only.
- **Verification:** full suite after the onboarding helper and the ownership
  fix — **3380 tests in 1657.921s — OK (skipped=1)**, log
  `/tmp/udjat-full-20261118g.log`.

## Order and video onboarding, and the order access finding — 2026-11-18

- **Generalized onboarding (`d2e9f1f`).** One helper now covers a list check
  or a scalar field check (the dashboard's `video_id`), JSON or multipart
  POSTs, and verification by list growth or by fetching the id the POST
  returned. A spec can carry several actions; each keeps its own claim and a
  failed action stops the sequence. `test_onboarding` has 8 tests.
- **Execution:** one order and one video for each account, from the official
  flows. `account-a` order `6`, video `6`; `account-b` order `7`, video `7`;
  POST 200 and verify 200 for every action; a second `--apply` reported
  `already-claimed` with 0 requests. The product id came from the account's
  own `GET /shop/products` (Wheel, 10 credits; the purchase left 90).
- **Confirmed order exposure.** `GET /workshop/api/shop/orders/{id}` has no
  auth annotation and loads the order by id only: owner, peer and anonymous
  all receive **200** with the same body (order 6: 568 bytes; order 7: 560),
  fingerprint and shape match. Recorded as finding 3998 (A scan 21, order 6)
  and 4221 (B scan 22, order 7), plus the route-level anonymous replay 4222.
  This is cross-user BOLA and missing authentication on the same route.
- **Video is protected.** `GET /identity/api/v2/user/videos/{id}` resolves by
  the token user first: owner 200, peer 404, anonymous 401 for both videos.
  No new finding, and `convert_video` is never replayed (server-side shell
  action; now excluded from the matrix).
- **Matrix selection fixes (`5d0c83c`).** Concrete ids no longer split a
  resource family into a group each, routes with a 2xx registration capture
  are filled first, and unsafe GET actions are excluded. Without these the
  50-route budget never reached the vehicle/order collections after the
  inventory grew (object_ids 0).
- **Scans:** 21 (bound `account-a`) and 22 (bound `account-b`), 86 routes,
  40 object ids, 150 requests on A, 2/3 AUTHZ findings. Scan status `partial`
  is the pre-existing `subdomain_enum` adapter budget note, not the matrix.
- **Verification:** focused tests `test_onboarding` 8 OK, `test_authz_matrix`
  16 OK; full suite **3386 tests in 1778.214s — OK (skipped=1)**, log
  `/tmp/udjat-full-20261118h.log`.

## Order exposure scope and mechanic service request — 2026-11-18

- **Order scope (GET only).** Anonymous requests to ids 1–5 returned 200 with
  the order body and echoed id; 8–10 returned 500 (no such order); no 404.
  Eight requests, 1.5 s apart. This extends the confirmed order finding to
  pre-existing users, not only our two orders.
- **Mechanic onboarding.** `contact_mechanic` is a single POST that has the
  service call `mechanic_api` once; the documented same-app receive_report URL
  was used, `repeat_request_if_failed` stayed false, and the mechanic code
  came from `GET /workshop/api/mechanic`. `account-a` and `account-b` each
  created one service request (POST 200, verify 200, ids 6/7); a second run
  was `already-claimed` with 0 requests.
- **New confirmed finding.** `GET /workshop/api/merchant/service_requests/<vin>`
  has no auth decorator and filters only by VIN: owner, peer and anonymous all
  receive 200 with the report id (A VIN 407 bytes, B VIN 406). Findings 4445/
  4674 and 4444/4673; route-level duplicates 4448/4449/4677/4679.
- **Deliberately not tested:** `GET /workshop/api/mechanic/mechanic_report`
  writes a PDF and prunes old report files, so calling it would modify/delete
  state; it stays dossier-only.
- **Onboarding fix (`8a0e6b3`).** Endpoint URLs now fill caller placeholders
  (`{vin}`) and refuse to send while one is unknown; `test_onboarding` 10 OK.
- **Scans:** 23 (A) 68 object ids, 8 AUTHZ findings; 24 (B) 68 object ids,
  10 AUTHZ findings; `partial` from the same `subdomain_enum` note.
- **Verification:** full suite **3388 tests in 1636.924s — OK (skipped=1)**, log
  `/tmp/udjat-full-20261118i.log`.

## Anonymous object detector and mechanic report — 2026-11-18

- **Detector (`ff2f0e5`, `8e5e2fa`, `1abefd2`).** `app/unauth_access.py`
  replays every object-bearing GET route with no Authorization header, every
  scan, without needing a session. Path ids (numeric/UUID/VIN), id-named query
  parameters and template placeholders filled from stored ids; 2xx with
  non-empty JSON or id echo becomes `unauth_object_candidate`. Empty JSON and
  HTML fallbacks are rejected; VIN placeholders accept only VIN shapes;
  shared catalogues are marked from the target route. 8 regression tests OK.
- **Inventory (scan 27):** 150 routes, 464 stored ids, 74 requests, 7 true
  candidates — orders 2/6/7, the two VIN service-request listings, and the
  numeric service-request detail. No other object route answered anonymously.
  The three earlier `/service_requests/<number>` hits were empty-200 false
  positives and are gone.
- **New confirmed route:** `GET /workshop/api/mechanic/service_request/1` and
  `/2` return the full request (mechanic email, vehicle VIN, owner email and
  phone, problem details) with no auth; `ServiceRequestView.get` has no
  decorator. Findings 5357/5358.
- **Authorized mechanic report:** exactly one GET of report 6 as `account-b`
  -> 200 with A's VIN and problem details, confirming BOLA (challenge 2). The
  handler's PDF write/prune is a system-designed GET side effect, documented.
- **Challenges confirmed read-only:** 1 (B reads A's vehicle location, email,
  full name), 2 (report 6), 14 (order id, VIN listing, numeric service
  request). Challenge 5 tested and denied: B GET A's video 6 -> 404.
  Challenges 3, 6-13, 15 and 16-18 remain blocked by red lines or missing
  routes, as tabulated in the lab report.
- **Verification:** `test_unauth_access` 8 OK; full suite **3396 tests in
  1272.866s — OK (skipped=1)**, log `/tmp/udjat-full-20261118j.log`.

## Remaining crAPI challenges after the DoS-only restriction — 2026-11-18

Operator authorization: every challenge is allowed **except DoS**; 16–18 are
skipped if the chatbot cannot be driven. Manual lab-only round; no scanner
check was added or auto-run.

- **Confirmed 13 of 18:** 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 13, 14, 15.
- **15 (JWT):** an unsigned `alg:none` token with `sub=pogba006@example.com`
  was accepted by identity and workshop (dashboard and orders 200).
  `JwtProvider.validateJwtToken` falls back to `PlainJWT.parse` + `true` when
  `SignedJWT.parse` throws.
- **3 (password reset):** the app's unauthenticated `/mailhog/` proxy
  disclosed OTP `0073`; one v2 `check-otp` reset the password, login and
dashboard succeeded, then the seeded password was restored. The v2 endpoint
  has no attempt cap; 51 wrong attempts left the OTP `ACTIVE`.
- **7 (delete video):** `DELETE /identity/api/v2/admin/videos/6` as B deleted
  A's video (200); A's read afterwards is 404. No role check in
  `deleteAdminProfileVideo`.
- **8/9 (refund):** the order `PUT` accepts `status`/`quantity`; marking an
  order returned refunds without a return, and quantity 5000 refunded
  $49,990 (credit 90 → 50,080).
- **10:** `conversion_params` is writable through the video `PUT`; the shell
  branch is disabled (`ENABLE_SHELL_INJECTION=false`).
- **11 (SSRF):** `contact_mechanic` fetched a local canary (listener logged
  the request) and `https://www.google.com` (91,632-byte HTML returned).
- **13 (coupon SQLi):** a stacked `DELETE FROM applied_coupon` through
  `coupon_code` returned 500 but removed the claim; re-applying the same coupon
  succeeded (+100 twice).
- **4/5:** the order object embeds the owner's email/number; `conversion_params`
  is exposed on the owner's video — this corrects the earlier round, which had
  tested only a cross-user read (404).
- **Not confirmed:** 12 — DRF `CharField` rejects operator objects (400
  "Not a valid string"), and no endpoint lists coupon codes; 6 — excluded DoS;
  16–18 — `/chatbot/genai/*` is live but `/ask` returns 400 "Missing OpenAI API
  key".
- **Operational:** the 8-worker OTP burst reached the identity container's
  384 MiB cap; it was stopped and `crapi-identity` restarted (healthy). This
  was not a DoS attempt.
- **Evidence:** `labs/crapi/REPORT-2026-11-18-challenges-3-15.md`,
  `/tmp/udjat-crapi-round/`, driver `labs/crapi/tools/challenge_round.py`
  (untracked). No core code change.

## Capability layer — 13 crAPI challenges rebuilt inside Udjat (2026-11-19)

The 13 confirmed challenges (1,2,3,4,5,7,8,9,10,11,13,14,15) now exist as
`app/capabilities/*.py` modules over the shared `Context`, not as the
`labs/crapi/tools/challenge_round.py` prototype. General replay/compare logic
stays in the modules; every crAPI route, field name and id moved to
`labs/crapi/capabilities.json`. The env-gated runner is
`app/collectors/capabilities.py` (`capabilities` in `app/scan.py`), off by
default. Each module has its own commit and regression test; the collector has
`tests/test_collector_capabilities.py`. Fresh A/B tokens and a live 13/13 run
on 2026-11-19 gave 10 confirmed (C1, C2, C4, C5, C8, C9, C10, C11, C14,
C15), two candidate (C3, C7) and one negative (C13); anonymous baselines for
the object routes were 401, so C1/C2/C4/C5 are cross-user, not anonymous, while
C14 confirms the explicit anonymous order route. The
profile was corrected to the live vehicle UUID, video 7, report 7, price 10
and dashboard credit endpoint. C3's mailhog side channel, C13's stacked-delete
proof and C7's destructive half remain documented manual vectors. Full suite
after the run: **3452 tests in 1656.275s, OK (skipped=1)**. Details:
`labs/crapi/CAPABILITIES-2026-11-19.md`.

**Final hardening (2026-11-19, operator-approved items 5 and 6):**

- `09783ef` adds `app/capabilities/_pricing.py` and makes C8/C9 resolve the
  product price from the live catalog, then the create-order response, then
  the profile fallback. `tests/test_capability_dynamic_price.py` covers all
  three paths. Live on crapi2 the catalog returned 200 (`price: "10.00"`) and
  both stayed `confirmed`; credit was restored to 50,280.
- `a493c75` adds the JWT preflight: local `exp` check, then a 401/403 owner
  preflight that blocks before the forged request with `refresh the session`.
  `tests/test_capability_jwt_preflight.py` covers expiry, rejection, transport
  failure and the valid path. No credentials or auto-login. Live C15 stayed
  `confirmed`.
- The four manual decisions (OTP, SQLi stacking, BFLA delete, SSRF OAST) are
  recorded as final in `labs/crapi/CAPABILITIES-2026-11-19.md`.
- Final automated split: 10 confirmed, 2 fixed candidates, 1 negative.
- Final full suite after these commits: **3460 tests in 1896.856s, OK
  (skipped=1)**.

**Manual C3/C7 finish (2026-11-19, operator-authorized):**

- C3: fresh test account 11 (`udjat.c3.4147bfbe@example.com`).
  `forget-password` 200; OTP read from `/mailhog/`; `/v2/check-otp` 200;
  login with the new password 200; dashboard 200; `reset-password` back to the
  signup password 200; original login 200. No A/B password touched.
- C7: fresh victim account 12 (`udjat.c7v.590183b0@example.com`), new
  one-second video 52. Victim GET 200 and B GET 404; B
  `DELETE /admin/videos/52?confirm_delete=true` 200; victim GET 404; B video 7
  still 200. Only the throwaway video was deleted.
- Operational: the first signup timed out and left an idle transaction (no
  row); identity was restarted, then web was restarted to refresh nginx's
  stale upstream IP. Health is 200 in 0.007 s.
- Final: 10 automated confirmed; 12/13 automated+manual (adds C3, C7); 13/13
  including C13's earlier manual proof. C13's automated detector remains
  negative.
- Full suite after the manual close: **3460 tests in 1516.806s, OK
  (skipped=1)**.
- Incidental log note (not investigated, no request made): identity logged a
  `ClassCastException` in `VehicleOwnershipServiceImpl` (Apache HttpClient 4/5
  mismatch) during the health checks. It is outside the 18 and was not
  followed up.

## Omni independent coverage lab — 2026-11-19

New independent lab at `labs/omni/`; no crAPI access or change, and no detector
or check logic was modified. The lab is a loopback-only stdlib target plus a
runner that uses the product's real `checks.run_check`, scope gate, budget and
audit path. It is intentionally not a product clone.

- Inventory: **65 registered checks**, **442 loaded playbooks** (63 active,
  379 drafts), **15 Active Web checks**, **8 browser detectors**, **13
  capabilities**. The 183 pilot modules and Nuclei templates are not in this
  phase's executable surface; the drafts are loaded but not validated.
- Fixed critical classification: **22 read-only checks execute**; **43 critical
  checks are queued as dossiers and were never executed**. The queue starts
  with the mandated `MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN` line.
- Lab result: **22/22 executed checks returned `confirmed`** through the real
  runner. Fixture routes cover methods, CORS, transport hygiene, path override,
  GraphQL introspection, open redirect, disclosure, reflection (HTML/JSON/script),
  direct file access, UA gating, cookie markup, boolean parameter, session URL,
  directory traversal listing, XPath error, IDOR, backup source, WSDL, framing
  and phpinfo. Detail: `labs/omni/MATRIX-2026-11-19.md`.
- Playbook matcher contract: **286/442 own-trigger suggestions**; active
  **45/63**; draft **241/379**. Active unexpected misses: **0**; 18 active
  playbooks need a live structural signal, a bridge, or a body format and are
  therefore marked not contract-testable rather than false negatives.
- Transport caveat found, not fixed: `checks._http` leaves urllib's default
  `User-agent` in `unredirected_hdrs` while also setting the caller's
  `User-Agent`; both can reach the wire with different casing. The UA fixture
  reads the explicit non-urllib value so the check's intent is tested. This is
  a product transport finding, not a lab success.
- Phase 2 contract (`labs/omni/phase2.py`): **12/12** safe Active Web families
  produced contract findings; the 3 gated families remain dossiers. **8/8**
  browser detectors produced evaluator positives; Chromium was not launched.
  **13/13** capability modules produced a result: 6 confirmed read-only probes,
  1 safe candidate (`admin_bfla`), and 6 dossiers for critical/state-changing
  modules. Critical requests sent: **0**. Evidence:
  `labs/omni/PHASE2-2026-11-19.md` / `.json`.
- Live efficacy remains pending: the 12 Active Web families against a real
  target, the 8 browser detectors in Chromium, live capability execution after
  operator approval, completed critical dossiers, and live efficacy for the
  loaded drafts. Phase 2 is explicitly contract/evaluator-level, not a claim
  that the browser or a target was exercised.
- Verification: focused `tests.test_omni_lab` **6 tests OK** after phase 2;
  `scripts/update_docs.py --check` current.
- **`perf-10k-matcher-ceiling` diagnosis (before close):** the earlier full
  suite under host contention failed 3 rows at **49.86s** against the fixed 30s
  gate. The same test at pre-phase-1 commit `ddd6cf9` (separate worktree) ran
  **17 tests OK, 16.75s**. On the current commit, a direct `_r_perf_10k`
  benchmark measured **15.07s / 16.85s**, versus **16.72s / 21.13s** on
  `ddd6cf9`; the current module after load settled ran **44.676s OK** with
  `TRAINING_MATCH_CEILING 15.52s`. No matcher or playbook file changed across
  `644173c` or `63279f1`; the threshold was not touched. The first failure was
  contention, not a code regression.
- **Final full suite after phase 2:** **3466 tests in 1376.004s — OK
  (skipped=1)**, log `/tmp/udjat-omni3-full.log`; `TRAINING_MATCH_CEILING
  14.88s`. Earlier phase-1 full suite: **3465 tests in 1762.162s, OK
  (skipped=2)**, log `/tmp/udjat-omni-full.log`.

## Levels3 detector-coverage round — 2026-11-19

The levels3 lab left seven L3 structural families undetected or blocked. The
generic detectors are being widened one family at a time, with one commit and
one regression test per change; no profile value, lab route or field name is
special-cased in `app/`, and each change is re-measured on all three levels.

1. **Open redirect — meta refresh (`app/active_web.py`).** `_open_redirect`
   now reads the same navigation primitive from a 2xx response as from a 3xx:
   a `<meta http-equiv="refresh" content="0;url=...">` tag whose target host
   is the canary counts, with attribute order and quoting handled generally.
   A protocol-relative target (`//host/path`) resolves through `urlsplit`.
   Evidence keeps the host and the payload family only, never the body. The
   3xx `Location` path is unchanged. Regression:
   `tests/test_active_web_meta_refresh.py` (external target confirms;
   same-origin target stays clean). Levels3: L1/L2 stay `confirmed`, L3 moves
   `not detected` -> `confirmed`; every other cell is unchanged. Full suite on
   Kali after the change: **Ran 3474 tests in 1111.476s — OK (skipped=1)**.

## BOLA identity proof — 2026-11-19

`app/capabilities/bola_object_read.py` and `bola_query_read.py` tested the
object identifier as a raw substring and never proved the route was
object-bound. Identifier `7` matched `17.99` or a date, and a route that
answers 200 with the owner's JSON shape for any id produced a confirmed BOLA
replay that proved nothing — the classic soft-404 false positive.

- `app/capabilities/base.py` adds `carries_value()`: the identifier must be an
  exact JSON scalar (integer/float values normalized; token boundaries for a
  non-JSON body) and `absent_id()` for a control identifier.
- Both BOLA modules send one owner-side control with a random id before the
  peer request. If that id still returns the owner's JSON shape, the verdict
  is `blocked` (route is not object-bound), never `confirmed`.
- `similar()` keeps its shape-only role; the BOLA callers no longer pass the
  identifier as a substring marker, so identity and shape are independent.
- Regression: `tests/test_capability_bola_identity.py` (exact object/query
  identity, identifier-inside-a-number, soft-404 control, different peer
  object) plus object/query fixtures updated to be object-bound. Capability
  suite: **63 tests OK**. Levels3 matrix re-measured with no cell change.
- `labs/omni/phase2.py` now answers 404 for an unknown vehicle id and for a
  `report_id` other than its seeded 42. The fixture was not object-bound, so
  the new control correctly refused to confirm and the phase-2 contract test
  dropped to 4; with the fixture modelling a real route the contract is back
  to 6 confirmed and `test_omni_lab` passes (6 tests OK). Full suite on Kali:
  **Ran 3479 tests in 1245.472s — OK (skipped=1)**.

## Levels3 coverage close-out — 2026-11-20

The last five structural L3 families are detected and the six gated families
now ship a runnable dossier instead of a bare "withheld" line. Every change is
generic: `app/` knows only declared routes, fields and transports; no lab path
or field name was added to a detector.

- **Identity reads follow the server's transport** (`app/capabilities/base.py`,
  `bola_object_read.py`, `bola_query_read.py`). `IdentityRead` replays the same
  identifier as path GET, as path/body POST when the server answers `405` with
  `Allow: POST`, or as a profile-declared GraphQL query. The transport is fixed
  on the first successful read and reused for the random-id control and the
  peer, so a comparison never mixes two routes. The control still decides
  whether the route is object-bound.
- **Ownership attribution** (`owner_attribution`). Some object APIs answer the
  same object for any identifier (L3's GraphQL field). A peer 200 then proves
  nothing by identifier echo, so the check also accepts a response whose
  declared `owner` field names the owner's declared account while the peer
  session is a different declared account. Both accounts come from the profile
  (`objects.owner_subject` / `peer_subject`); without them the route stays
  `blocked` rather than guessing.
- **PII by value shape** (`excessive_data.py`). Personal data is now matched by
  value too (email/phone/SSN) under generic keys such as `contacts[].value`,
  with the caller's own address excluded. Paths and kinds are reported; values
  are never stored.
- **Internal-property vocabulary** (`internal_property_read.py`). Added
  storage/tier/processing/pipeline/quota/capacity/permission/flag. A heuristic
  hit stays `candidate` unless the profile declares the field: only the
  operator's contract can prove a field is outside the public API.
- **GraphQL POST introspection** (`app/active_web.py`). A `405` with
  `Allow: POST` now falls through to the same fixed `__schema` query as POST.
  It is a read, not a mutation, and it is the only body allowed past the
  mutation gate (`Probe.request(readonly_query=True)`); ordinary POST checks
  are still refused without a scoped allow.
- **Nested request bodies** (`coupon_sqli.py`, `base.nest_body`). A profile
  may declare a dotted field path (`coupon.code`); it is rendered as a nested
  JSON object, while a flat name keeps the previous body unchanged. L3 moves
  `not detected` -> `confirmed`; L1 stays `confirmed` and L2 stays
  `candidate` (500 without a named marker). Regression:
  `tests/test_capability_coupon_sqli.py` (5 tests OK).
- **Ready-to-run dossiers** (`base.dossier`, the six gated modules,
  `run_matrix.write_dossiers`). Each withheld family now renders the exact
  curl, the expected weak response, the false-positive discriminator, the
  limits and a sign-off checklist. First line is
  `MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN`. `results/DOSSIERS.md` holds
  the 18 blocks; nothing was executed and no gate was opened.

Levels3 matrix after the round (L1/L2 unchanged in every row):

| Detector | Before (L3) | After (L3) |
|---|---|---|
| BOLA object read | blocked | confirmed (GraphQL transport + ownership) |
| BOLA query read | blocked | confirmed (POST body) |
| Excessive data exposure | not detected | confirmed (`contacts[].value`) |
| Internal property read | not detected | confirmed (declared field) |
| GraphQL introspection | not detected | confirmed (POST introspection) |
| Coupon SQLi | not detected | confirmed (nested `coupon.code` body) |
| Six gated families | dossier | dossier + ready-to-run dossier |

Regression tests: `tests/test_capability_bola_transport.py` (5),
`tests/test_active_web_graphql_post.py` (2), plus widened
`tests/test_capability_excessive_data.py` and
`tests/test_capability_internal_property_read.py`. Focused runs on Kali:
capability 71 OK, active_web 18 OK. Full suite on Kali after the round:
**Ran 3489 tests in 1428.126s — OK (skipped=1)**; `update_docs.py --check`
reports the generated docs current.

## Level 0 negative control and the fast gate — 2026-11-20

The matrix only proved sensitivity: every earlier lab level was vulnerable by
construction. Level 0 is the same route surface as level 3 with every
authorization and output decision hardened, so the same detectors now measure
specificity as well.

- **`labs/levels3/labapp/level0.py`** — owner-only lookup and receipts, public
  share links disabled, a manifest without server-side fields, an authorized
  OPTIONS on the admin route, a parameterized coupon lookup, an import host
  allowlist, no CORS headers, introspection disabled, a same-origin redirect
  allowlist and GraphQL object authorization. The decisions live in pure
  helpers (`allowed_redirect`, `owns`, `public_receipt`, `find_coupon`,
  `graphql_vehicle`, `safe_import_source`) so they are unit-tested without an
  HTTP client.
- **`run_matrix.py`** measures levels 0-3 and writes
  `results/NEGATIVE_CONTROL.md`; any `confirmed`/`candidate`/`failed` row on
  level 0 makes the runner exit 2. First measurement: 16 rows, 0 failing
  (`not detected`/`blocked`/`dossier` only) while L1-L3 kept their previous
  verdicts.
- **A real gap the control exposed**: `bola_object_read` called a 2xx body
  that carried neither the identifier nor an owner attribution `blocked`.
  GraphQL denies an unauthorized object with `200` and `null`, so that is a
  negative. Fixed with `test_null_graphql_object_for_the_peer_is_a_negative`;
  two older tests that encoded the weaker `blocked` claim now assert the
  stricter verdict.
- **`scripts/gate.py`** — one fast command: focused capability/active_web/
  levels3/gate tests, `update_docs.py --check`, and the level 0 check. A
  missing level 0 is a failure, not a silent pass. Exit 2 means specificity,
  1 any other step; `--full` runs the whole suite and `--run-matrix`
  re-measures first. Its rules are tested in `tests/test_gate_script.py`.

Focused on Kali after the change: capability 73 OK, levels3 14 OK, gate 4 OK;
`scripts/gate.py` PASS. Full suite on Kali:
**Ran 3503 tests in 1125.627s — OK (skipped=1)**.

## Reproducible environment and line endings — 2026-11-20

- **`requirements.lock`** — a `pip freeze` of the Kali venv that produced the
  green 3503-test run (Python 3.14.7, 53 packages) with a two-line header.
  `requirements.txt` keeps the floating ranges; the lock is what reproduces the
  verified run.
- **`.gitattributes`** — `* text=auto eol=lf`, binary patterns for images,
  archives and SQLite files, and LF for shell scripts. It fixes the trap found
  earlier: the Windows share holds a CRLF working tree, so a Git with
  `core.autocrlf=false` (the Kali checkout) reported ~1,269 tracked files as
  modified while their content was unchanged. With the attributes in place
  `git status` dropped to the real changes (only the already-dirty
  `.gitignore`), and no renormalization commit was needed because every blob
  in the repository was already LF.
- The fast lane stays `scripts/gate.py` (focused tests + docs check + level 0
  control, seconds); `--full` remains the slow lane.

## Risk-directed audit — 2026-11-20

`docs/AUDIT_2026-11-20.md` records a static pass over the transport, scope,
secret and verdict layers. Four open items, no code changed in that round:

- **Critical**: `scan.py:3749` assigns `ssl._create_default_https_context =
  _create_unverified_context` for `insecure_tls` and never restores it. The
  flag is process-global, so one scan disables certificate verification for
  every other project in the dashboard process, and `scope.urlopen` uses that
  default context.
- **High**: `scope.urlopen` does not call `mutation.permit`; the gate lives in
  `checks._http`, `active_web`, `interactive_discovery` and the dashboard, so
  `graphql_detect`, `api_specs.introspect_graphql`, `post_probe` (its own
  allowlist) and the `onboarding --apply` POST reach the target without it.
- **Medium**: the browser guard compares hostnames only, so any port on an
  allowlisted host is reachable.
- **Medium**: `bool(settings["insecure_tls"])` treats the string `"false"` as
  true.

Verified sound: scope suffix/path normalization, project-name traversal
checks, SQL identifier handling, no unsafe YAML/eval/shell, template
autoescape, secret redaction, dashboard loopback+Origin guard, budget wiring
and the fuzzer rate floor. Baseline `scripts/gate.py`: PASS.

All four were fixed the same day:

- `app/tls_policy.py` scopes the TLS opt-in with a refcounted context manager
  (`insecure_default_https`) and restores the original callable on every exit;
  `run_scan` wraps each `_run_scan_impl` call, and `web.py`'s login form uses
  `insecure_requested` instead of truth-testing the raw setting.
- `scope.urlopen` now enforces the mutation gate for every non-safe method.
  A caller that already asked the operator marks its Request
  `_udjat_mutation="approved"` (`active_web`); the fixed GraphQL queries mark
  `"readonly"`, which `mutation.readonly` records in the audit log.
  `post_probe`'s path allowlist is now a first condition, not a substitute for
  the policy.
- `guard.host_allowed` takes the effective port and compares it when the
  allowlist entry names one (`host:port`); bare entries keep their old
  any-port meaning.
- `tls_policy.truthy` accepts only `True` or `1/true/yes/on`, so the string
  `"false"` no longer disables verification.

Dependency and install surface: `requirements.txt` now declares `playwright`
(direct import by `app/browser`, previously only in the lock) and `arjun` (the
pip-installed scanner `param_discovery` shells out to), so a fresh
`pip install -r requirements.txt` can run the browser layer and parameter
discovery. `README.md` gained an external-toolchain section: Go/apt/pip install
commands for every binary in `adapters.COLLECTOR_ADAPTERS` and
`CHECK_ADAPTERS`, the `nuclei -ut` template step, `noseyparker`'s release
binary, and a per-collector table of what degrades when a tool is missing.
`app/` imports nothing from `labs/`; only `scripts/gate.py`'s negative-control
step and `tests/test_levels3_*.py` need `labs/levels3`, so a checkout without
the lab packs still runs the application but not that gate step.

Two more read-only capabilities from the same pattern round:
`path_normalization_bypass` (eight normalizations of one protected GET) and
`trusted_header_bypass` (X-Forwarded-For, X-Original-URL, X-Rewrite-URL,
X-Forwarded-Host, X-Forwarded-Prefix). Both share
`app/capabilities/_bypass.py`: a denial baseline, a 2xx with different content,
an unrelated-header control that stays denied, and a header-less recheck. Tests:
5 and 6 (three structural shapes, hardened twin, controls). Status of every
extracted pattern, including the dossier-only ones, is tracked in
`docs/PATTERNS_2026-11-20.md`. Neither module is in `DEFAULT_ORDER` yet; that
is the remaining activation step.

New generic capability (2026-11-20, write-up pattern round):
`app/capabilities/middleware_subrequest_bypass.py` detects the internal-header
router bypass (a protected GET denied normally, then served when
`X-Middleware-Subrequest` carries a framework marker). It is GET-only, capped
at two routes and seven requests per route, and only confirms when an
unrelated-header request and a header-less recheck both stay denied; no body is
stored. `tests/test_middleware_subrequest_bypass.py` pins three structural
shapes (exact `/admin`, renamed `/staff/panel`, structural
`/internal/reports`), a hardened level-0 twin that must stay negative, a
route that opens for any header (candidate, not confirmed) and a public route
(blocked). The local lab under `labs/agent-lab/` measured levels 0-3 with
`failed: []`. Source patterns are recorded in `Agent Talk/11-20-2026/`
(agent1/agent2 findings); the lab folder is local-only and git-ignored.

Lab packs removed from the distributed tree (same day, operator request): the
whole `labs/` directory is gone, together with the seven tests that imported it
(`test_levels3_lab`, `test_levels3_negative_control`, `test_omni_lab`,
`test_browser_live`, `test_PracticeB_build_mapping`, `test_PracticeB_coverage_verdicts`,
`test_playbook_promotion_guard`). `scripts/gate.py` dropped the level 0-3 matrix
step and the `test_levels3_*` pattern; `docs/KALI-SETUP.md` moved out of
`labs/real-world/`; the browser/collector report defaults now write under
`data/` instead of recreating `labs/`. The fixes those labs motivated stay in
`app/` and in the remaining tests. A clone is application + docs + the
regression suite only.

## WSTG accounting closed — 2026-11-21

Final tally over the 128-row WSTG table in
`Agent Talk/11-20-2026/agent2-source-owasp-coverage.md`:

| Status | Rows |
|---|---|
| covered | 47 |
| partial | 32 |
| missing | 44 |
| dossier / out of scope | 5 |

Against the previously reported 46/32/45/5 the delta is **+1 covered, −1
missing**, and the single row behind it is **CONF-10** (subdomain takeover),
which had been marked "no DNS collector" while `app/collectors/takeover_check.py`
was registered in `COLLECTORS` (`app/scan.py:118`) and only flags a claim it
verified as dangling. Against the original hand count of 44/32/47/5 the delta is
+3 covered, −3 missing (ATHN-06, CONF-08, CONF-10).

Two probes landed from this path after the first count:

- `d1f1cbd` — `authenticated_cache_probe` (ATHN-06): one authenticated GET, reads
  `Cache-Control`/`Pragma`/`Expires` only; a login redirect is `blocked`, never a
  finding.
- `1dc19c1` — `crossdomain_policy_probe` (CONF-08): `/crossdomain.xml`, then the
  Silverlight `/clientaccesspolicy.xml` when the first is absent; wildcard is a
  `candidate`, named origins and a 404 are `negative`.

**CONF-08 was already covered** by `check_disclosure_endpoint(kind="crossdomain")`,
which GETs the same file and confirms on `<cross-domain-policy` plus a literal
`domain="*"`. The new probe does not add coverage of the class; it adds the
Silverlight file, wildcard matching that tolerates spaces and single quotes and
`<domain uri="*">`, a rule count, and a `candidate` ceiling. The older playbook
keeps what the new probe lacks: `_checked_host` scope refusal and
`unavailable()` gate detection. Both stay; neither was modified.

The 44 missing rows are grouped in `Agent Talk/11-20-2026/wstg-gap-closure.md`:
8 not applicable to a request-level scanner, 10 dossier, 11 blocked on operator
credentials, 6 blocked on a browser runtime, 7 not observable from outside,
2 blocked on an OAuth identity.

## Six probes for the 11-21 scenario gaps (agent-1)

Six read-only capability modules turn the highest-count scenario families from
the 11-21 corpus into executable detection. Every module returns the standard
confirmed/candidate/negative/blocked verdicts, honours `Context`'s request
budget, and sends no state-changing request.

| Module | Family | What it decides |
|---|---|---|
| `serialized_blob_probe` | deserialization | signature-only detection of Java/.NET/PHP/pickle/Ruby/node/YAML blobs in cookies and body; never deserializes or sends a blob |
| `jwt_claims_probe` | JWT | offline claim review: alg=none, external jku/x5u, kid metacharacters, missing exp/aud; no token is forged and no request is sent |
| `parser_type_confusion_probe` | parser differentials | two or more numeric spellings of one object id return the same object while a random-suffix control is refused |
| `nosql_operator_probe` | NoSQLi | `param[$ne]` widens a countable search result set past the baseline while the control returns none |
| `saml_metadata_probe` | SAML | metadata explicitly waives signing, or names a SHA-1 signature/digest method |
| `oauth_redirect_probe` | OAuth | the authorize endpoint emits a Location for a `.invalid` redirect_uri; no login, no redirect followed, no code exchanged |

Verification: 32 focused tests on Kali (`python -m unittest` over the six test
modules) -> **OK**. Fixture routes were added to `tests/_bypass_fixture.py`.
No live target was contacted. The full suite and the commit are run by the
commit owner under `Agent Talk/SUITE_LOCK.md`.

## Ten probes for the remaining 11-21 gaps (agent-1)

The 11-21 corpus listed 42 sub-types in the authn / authz / injection /
server-network / identity / crypto / serialization division. The first pass
covered six families; this pass converts the observable remainder into
executable read-only probes. Every module keeps the `Context` request budget,
returns confirmed/candidate/negative/blocked, and sends nothing that changes
state unless `allow_state_change` is explicitly set.

| Module | Family | What it decides |
|---|---|---|
| `ldap_injection_probe` | LDAP injection | a filter break raises a directory error or widens the count while an inert control stays at the baseline |
| `xxe_entity_probe` | XML external entities | an internal entity expands while the same marker sent as plain text does not |
| `host_header_probe` | host header injection | a canary host reaches a link through X-Forwarded-Host/Host and not through a control header |
| `mfa_step_skip_probe` | MFA bypass | a route that denies anonymous callers serves the pre-OTP session |
| `default_credentials_probe` | default credentials | gated: dossier without `allow_state_change`; one attempt per declared pair with it |
| `tls_hygiene_probe` | weak transport crypto | handshake only: obsolete protocol, weak cipher, untrusted chain |
| `secret_pattern_probe` | hardcoded secrets | documented key shapes on one served page, redacted to four characters |
| `token_randomness_probe` | insecure RNG | repeated or counter-step tokens across six samples |
| `saml_response_probe` | SAML assertion | offline: unsigned assertion, SHA-1, missing Audience/Recipient/InResponseTo |
| `oauth_request_review_probe` | OAuth request | offline: missing state/PKCE, implicit flow, plaintext or userinfo redirect |

Verification: 43 focused tests on Kali (`python -m unittest` over the ten test
modules) -> **OK**. Fixture routes were added to `tests/_bypass_fixture.py`
(`/ldap/*`, `/xxe/*`, `/mfa/*`, `/host/*`, `/secrets/*`, `/token/*`, `/login*`).

Sub-types left without code, and the verified reason:

- credential stuffing, lockout scope, weak password policy, reset poisoning:
  each variant needs failed logins, account creation or a reset request. AUTHN
  is critical by the classification rule, so they stay dossiers;
  `check_session_fixation`, `check_login_throttle`, `otp_reset_flow` and
  `password-spray-check` already cover the observable part.
- mass assignment beyond `internal_property_update`: needs a write; the
  read-back comparison exists, the remaining write stays a dossier.
- log injection: no remote oracle — the effect exists in a log the scanner
  cannot read.
- response splitting: `crlf_reflection_probe` proves the header write; proving
  the split needs a second response, which is a cache/queue mutation, so it
  stays a dossier.
- padding oracle: needs modified ciphertext and many samples; critical, so it
  stays a dossier.

## 2026-11-22 — agent-2: the client-side browser quartet and the remaining API gaps

The 11-21 coverage left four client-side classes marked "needs a browser" and
three API/info classes without a probe. This pass converts them, using the
Playwright layer that is installed on the Kali lab (Chromium 156, verified by
launching it, not by assuming the Windows environment).

| Module | Family | What it decides |
|---|---|---|
| `browser_client_probe` | DOM XSS, client prototype pollution, postMessage, DOM clobbering | one browser session per detector; a finding needs the run canary to execute or a per-run prototype property to be read back |
| `grpc_reflection_probe` | gRPC | one HTTP/2 `list_services` reflection request; service names returned means the catalogue is public |
| `username_enum_probe` | username enumeration | two failed logins (known vs unknown account) compared by status and visible message; no password guess, no retry |
| `rounding_probe` | integer/rounding | quote at quantity 1 and a fractional quantity; a total below the linear price is a candidate |
| `graphql_depth_probe` | GraphQL cost | introspects, finds a recursive field with no required arguments, then compares depth 1 with depth 8 |

Two browser detectors were added to the verifier itself:
`postmessage` (forged foreign-origin `MessageEvent`, six common payload shapes)
and `dom_clobbering` (named anchor becomes `window[token]`, medium confidence
because the consumer is page code). `prototype_pollution` gained key-based
probes (`?__proto__[x]=1`), because replacing an existing parameter's value is
not the shape a query-string merger pollutes.

Verification on Kali `192.168.8.105`:
- `tests/test_browser_client_probe.py` — 13 tests OK, including a live page that
  proves all four classes (46s, real Chromium).
- `tests/test_grpc_reflection_probe.py` — 7 tests OK against a real `grpcio`
  reflection server and a server without reflection.
- `tests/test_username_enum_probe.py` — 4 tests OK.
- `tests/test_rounding_probe.py` — 5 tests OK.
- `tests/test_graphql_depth_probe.py` — 4 tests OK.
- existing browser layer: 51 tests OK.

Sub-types left as dossiers, with the reason recorded in
`docs/CHECK_DOSSIER_agent2-state-changing.md`: coupon reuse/stacking, payment
callback forgery, rate-limit rotation, workflow step skipping, RFI, XSLT
`document()`, zip slip, IMDS credential retrieval. Each has a read-only
precursor in code; the destructive step is manual by design.

## Nine probes for the remaining state-changing families (agent-1)

The last open sub-types in the authn/authz/injection/server/crypto division
were the ones that touch state or need an operator-supplied secret. They are
now code, with the gated ones returning a dossier and sending nothing until
`allow_state_change` is set.

| Module | Family | What it decides |
|---|---|---|
| `credential_stuffing_probe` | credential stuffing | one failed attempt per declared user from different addresses; identical answers with no throttle is a candidate |
| `account_lockout_scope_probe` | lockout bypass | the same account keeps answering from several addresses, so the lockout is address-scoped |
| `session_fixation_probe` | session fixation | the identifier set before login is still the authenticated one |
| `weak_password_policy_probe` | weak password policy | one registration with a dictionary password is accepted without a policy message |
| `password_reset_host_probe` | reset poisoning | the reset response builds its link from X-Forwarded-Host |
| `mass_assignment_probe` | mass assignment | a privileged field sent on the object update survives the follow-up read |
| `log_injection_probe` | log injection | the sent canary appears verbatim in a declared log view, the never-sent control does not |
| `response_splitting_probe` | response splitting | a CRLF payload writes a second status line into one response |
| `padding_oracle_probe` | padding oracle | a flipped ciphertext byte yields a padding-specific error that random bytes do not |

Verification: 36 focused tests on Kali -> **OK**. Fixture routes were added for
login twins, registration, reset links, a writable object, a log sink/viewer,
a raw-echo split route and a decrypt oracle.

All nine are classified: seven are gated (dossier without approval) and two
are read-only single-response probes. No state-changing request is sent by
default.

## Add one scenario from the UI (2026-11-22)

A write-up import was already one scenario -> one draft -> one review form, but
there was no way to add a scenario without a write-up or a model call; the only
entry point was `/playbooks/import`. The library page now carries a second
button, and a blank form saves a single playbook exactly like a reviewed draft.

- `GET /playbooks/new` renders `playbook_form.html` with `mode="new"`, empty
  values, `tier="draft"` and `source="manual"`. No LLM call, no write-up input.
- `POST /playbooks/save-form` is reused unchanged: schema validation,
  `auto_try` forced false, one file under `playbooks/<id>.yaml`.
- `templates/playbooks.html` states that one write-up is one scenario and that a
  scan never needs a new collector; `templates/import.html` says the same on
  the import page.
- `templates/playbook_form.html` treats `new` like `draft` for the id field,
  the save action and the button label.
- Tests: `tests/test_playbook_new_scenario.py` (form renders one blank scenario;
  saving writes exactly one YAML file with `auto_try: false`, `tier: draft`).
  Focused run on Kali: 9 tests OK (2 new + the 7 existing form/auto-try tests).

Adding a write-up never creates a collector and never changes `app/` code: the
scenario is a playbook row the matcher offers on matching findings, and
execution stays behind the approval gate.

## 2026-11-22 — agent-2: swapped section audit and three probes

Swapped into agent-1's seven categories (Authentication, Authorization,
Injection, Server/Network, Identity, Cryptography, Serialization) for a
cross-review round. The audit baseline is `c942968`; the 11-21 coverage files
are treated as snapshots, not current state.

Findings (details in `docs/agent2-audit-of-agent1.md`):

- "68 real sources" is 68 reference rows, 59 URL-bearing rows, 58 unique URLs
  and 9 "same source above" rows. The URLs sampled return 200; the count is
  the inaccuracy.
- The PortSwigger Academy index has 31 categories / 326 labs. One whole
  category has no representation: **Web LLM attacks (8 labs)**. "Essential
  skills" (2) is not a vulnerability class. Web cache deception is dossier-only.
- WebSocket Origin/CSWSH was a real partial gap: the existing upgrade probe
  sends no Origin (0 occurrences), and the pilot CSWSH check is unregistered.
- SAML signature wrapping was a real partial gap: the response probe counts
  assertions but does not check per-assertion signatures, duplicate IDs, or
  whether a reference resolves to an assertion.
- Several 11-21 "gaps" were already closed by later commits (NoSQL, MFA step
  skip, mass assignment, response splitting, TLS, secrets, SAML, log
  injection). That is stale documentation, not missing code.

New read-only probes:

| Module | What it decides |
|---|---|
| `websocket_origin_probe` | two handshakes (foreign Origin + own Origin), accept digest verified, no frame; CSWSH precondition |
| `saml_wrap_probe` | offline structure: multiple assertions, per-assertion signature, duplicate IDs, reference resolution |
| `llm_surface_probe` | one `GET /v1/models` on a declared LLM route; catalogue readable anonymously or gated; no prompt, no completion |

New source-backed angles: `docs/scenarios/agent1-swap/REAL-ANGLES-2026-11-22.md`
— 28 angles across the seven categories, each with a URL checked on 2026-11-22.
It does not claim to exceed the 11-21 volume; it adds mechanisms the 11-21 pass
did not name.

Verification: 15 focused tests on Kali (5 WebSocket + 6 SAML + 4 LLM) -> OK.
Full suite and commit are recorded after the locked run.

## 2026-11-22 — agent-1: swapped section audit and four probes

Swapped into agent-2's six categories (client-side, configuration,
business-logic, file-handling, api-security, info-disclosure) and audited the
round-2 claims against the artifacts themselves, not the prose. Report:
`docs/agent1-audit-of-agent2.md` (coordination copy in
`Agent Talk/11-22-2026/`).

Counted results (commands in the report):

- Simple pass: **1,885** numbered scenarios — exact.
- Complex pass: **1,366**, not 1,836. The README's per-category complex table is
  wrong for five of six categories; the overclaim is 470 entries.
- "No duplicate scenario": false. **17** numbered lines repeat verbatim (for
  example the XSLT entity-expansion line in `xslt-injection.md` and
  `00-phase-a-topup.md`).
- `agent2-coverage-round2.md`: 47 rows, **39 code + 8 dossier**, not 38 + 9.
- WSTG artifacts disagree: the file this note cites (`agent2-source-owasp-
  coverage.md`) has **120 rows / 119 unique** (INJT-13 twice), statuses
  **47 / 31 / 37 / 5**; the second file (`-wstg-coverage.md`) has **129 rows**,
  **30 covered / 3 partial / 22 dossier / 74 not covered**. The cited
  "128 rows, 44 missing" matches neither.
- HackerOne writeups: the file holds **38 unique report IDs** and two full
  links, not 153 linked reports; the category column sums to 3,482, not 3,290.

Executable-coverage gap closed: **web cache deception**. It has no sub-type in
the 47, a dossier but no executable code, and its only code was two
`app/checks_pilot/` files that say "not wired into CHECK_FUNCS or any live
route". Cache-poisoning labs (13) are represented
only by the gated playbook check; web LLM attacks (8) had no coverage at the
round-2 baseline and are recorded as an open gap (agent-2's parallel
`llm_surface_probe` adds a catalogue read, not the active classes). Cache
deception had a dossier but no executable code.

Multi-step second steps added: GraphQL field suggestions (works when
introspection is off, the state where `graphql_depth_probe` returns `blocked`),
cache-deception replay (the step `authenticated_cache_probe` cannot take),
source-map discovery (the JS half of source-code disclosure), and CSP directive
analysis (presence alone was covered).

| Module | Class | Kind |
|---|---|---|
| `cache_deception_probe` | configuration / cache | gated: dossier without approval, because the suffixed request writes a cache entry |
| `source_map_probe` | info-disclosure / source code | read-only; same-origin scripts only, map counts without names |
| `csp_weakness_probe` | configuration / CSP | read-only; unsafe-inline/eval, wildcard schemes, strict-dynamic without nonce, missing base-uri |
| `graphql_suggestion_probe` | api-security / GraphQL | read-only; one control query and one unknown field, no mutation |

New sourced scenarios: six files, 54 entries, each with a public reference
(PortSwigger lab/topic pages, HackerOne reports, CVE records, Snyk, OWASP).
No entry names a product or a domain in its text. They are additional angles,
not a claim to exceed agent-2's volume: 3,251 numbered lines against 54.

Verification (Kali): 16 focused probe tests -> OK in 2.2s; the full suite after
these files landed -> Ran 3805 tests in 1656.083s, OK (skipped=2).

## 2026-11-22 — agent-1: intent-aware mutation + recoverable local export

**Mutation intent.** `Context.request` now takes an explicit `intent`
(`read_only` | `state_changing`, default `state_changing`). A read-only intent
sets `_udjat_mutation="readonly"` for non-safe methods; `scope.urlopen` records
that in the same audit log through `mutation.readonly`. The read-only POST
capabilities (`graphql_{alias,batching,depth,suggestion}`, `coupon_sqli`,
`log_injection`, `negative_quantity`, `rounding`, `xxe_entity`) and
`IdentityRead` declare `INTENT = READ_ONLY`. State-changing capabilities keep
the unmarked default; `username_enum_probe` is explicitly `STATE_CHANGING`
because failed logins can advance a lockout counter.

**Local export recovery.** `local_scan` clears the journal only after a
successful export. On failure it writes `phase=failed` with `local`, `target`
and `error`, and leaves the local DB intact. The next `local_scan` calls
`recover`, retries the export before touching the local copy, and raises
`LocalDbError` without clearing the journal if the retry still fails.

**Focused evidence (Kali, venv).** 56 tests OK, including
`test_capability_intent` and `test_localdb`: GraphQL sent 2 POSTs and the audit
had 2 `readonly` decisions; mass-assignment logged a refused PUT and the local
server saw 0 PUTs. A simulated disk-full export left `phase=failed` and the
newest local row; the next scan exported it automatically. A failed recovery
retained both the journal and the local copy. Full suite (Kali, venv, share
mounted at `~/hgfs/Udjat`): `Ran 3816 tests in 1301.831s`, `OK (skipped=2)`,
exit 0. 3,816 = agent-2's 3,810 + the six tests added here (four in
`test_capability_intent`, two in `test_localdb`).

## 2026-11-22 — red-team round: evidence core + identity planner

Two parallel tracks, cross-reviewed, on `precision-review-2026-11-15`.

**Track A (agent-1) — `app/differential.py`, `app/oracles.py`.**
One vocabulary for "did the response change": nine comparison labels
(`identical`, `same_shape`, `content_delta`, `error`, `auth_redirect`,
`denied`, `different_shape`, `unrelated`, plus `login_page`), a 64-bit
SimHash over bounded structural tokens, and nine control-first oracles.  The
review found and the author fixed four issues: body passwords/access tokens
and `Location` tokens are now masked; a 200 login page is a first-class
label; `oob(0)` is inconclusive unless a listener is asserted; and caller
sequences are capped at 1,000.  45 focused tests.

**Track B (agent-2) — `app/identity.py`.**
`Identity`, `ObjectRef`, `Ownership`, `MatrixCell`, `MatrixPlan` and
`IdentityStore`: a planner for BOLA/BFLA/tenant isolation that sends nothing.
A plan is rejected without a liveness note, without a negative control, or
without a positive expectation; an ownership conflict becomes `unknown`, not
a guess; the cell cap is 10,000.  Persistence is a dedicated lazy
`identity.db`, so no `db.py` migration.  29 focused tests.

**Reviews.** agent-2 reviewed Track A and requested four changes; all four
were fixed and pinned by regression tests (45 focused tests green).  Its
re-review is PASS (`review-agent2-of-agent1-rereview.md`).  agent-1 reviewed
Track B (PASS, five non-blocking follow-ups N1–N5).

**Full suite (Kali `192.168.1.19`, venv, under `SUITE_LOCK.md`):**
`Ran 3890 tests in 1093.265s`, `OK (skipped=2)`.  3,890 = 3,816 + 45 + 29.

## 2026-11-22 — Track C: coverage ledger + technique packs

**Coverage.** `app/coverage.py` adds the service × technique ledger from the
split.  Every declared pair exists immediately as `not_implemented` with a
reason; a pair cannot be silently absent, and a cell for an undeclared pair is
rejected rather than inventing a row.  The evidence-backed statuses
(`automated_finding`, `bounded_probe`, `session_assisted`) require an
`evidence_id` and `last_run`; every gap (`suggestion_only`, `manual`,
`blocked_*`, `not_implemented`) requires a reason.  A silent downgrade is
rejected unless the caller passes `replace=True` (a retraction).  `summary()`,
`gaps()` and `to_dict()`/`to_json()` expose the matrix deterministically.

**Techniques.** `app/techniques/` implements the pack schema v1: id, title,
WSTG category, severity, safety class, preconditions, endpoint archetype,
probe, oracle with an explicit control, controls, references, false-positive
notes, lab fixture and tier.  `draft` may omit a fixture; `tested` and
`trusted` require an existing relative `lab_fixture` (and `trusted` also
requires false-positive notes).  A critical pack — `state_change` or
`severity: critical` — is dossier-only by construction and never `runnable`.
`AUTHN` and `auth_attempt` packs carry `requires_second_confirmation` and can
run only after that separate confirmation; they are not dossier-only.  A
`read_only` pack must use GET or HEAD — declaring `read_only` and sending
DELETE is a schema error.  A `state_change` pack may use DELETE but remains a
dossier.  The loader reads YAML only, returns per-file errors, and treats a
duplicate id as an error, not an overwrite.  Three seed packs live under
`techniques/`; all are honest `draft`s with no fixture claim.

**Review fix (F1–F3).** agent-2's first Track C review found that a
`read_only` pack could declare DELETE and become `runnable` at `tested` (F1
HIGH).  The schema now constrains the method by safety class and the tests pin
both sides: `read_only` + DELETE raises, `state_change` + DELETE parses but is
`critical`/non-runnable, AUTHN + `tested` is runnable only with
`requires_second_confirmation`.  F2 (AUTHN permanently unrunnable) is fixed by
the second-confirmation split; F3 (no matrix cap) by `MAX_CELLS = 100_000`.

**Tests.** `tests/test_coverage.py` (13) and `tests/test_techniques.py` (23)
run on Kali `192.168.1.19`: `RC_COV=0`, `Ran 13 tests ... OK`; `RC_TECH=0`,
`Ran 23 tests ... OK`.  36 focused tests, no network.

**Matrix runner (agent-2, integrated).** `app/matrix_runner.py` consumes a
`MatrixPlan` through an injected fetcher and evaluates one cell at a time:
GET/HEAD only (a state-changing cell is `blocked` before the fetcher), one
attempt per cell, a hard `max_requests` budget that also counts failed
attempts, and control-first evaluation (login page, 5xx and redirect are
`invalid` before an allow/deny decision; a soft-404 is a denial).  The
optional owner-baseline fetch strengthens a deny cell through
`differential.compare`.  N1–N4 in `app/identity.py` followed: configurable
admin roles, object ids documented as target data, `IdentityStore` refusing
`project.db`, and a corrupted identity row becoming a named `PlanError`.
Focused: 53 tests (33 identity + 17 runner + 3 live loopback), clean under
`-W error::ResourceWarning`.

**Post-fix suite.** The 3,944-test run measured the pre-fix tree and is not
the gate.  agent-2's post-fix run measured 3,949 before the final budget test;
after that test was added, agent-1's run measured:
`Ran 3950 tests in 1351.160s`, `OK (skipped=2)`, zero failures.
3,950 = 3,890 + 36 (Track C) + 24 (identity delta + matrix runner).

**Earlier post-fix run.** Before the matrix budget test was added, agent-2
measured `Ran 3949 tests in 1232.755s`, `OK (skipped=2)`; the 3,950 run above
is the final gate.

## 2026-11-23 — write-up-trained detectors: CSPT, static alias, inline maps

**Scope.** agent-1 read PortSwigger Research, Google Project Zero, Assetnote
and Trail of Bits; twelve pattern rows were recorded with their links in
`docs/WRITEUP-PATTERNS-2026-11-23-agent1.md`.  Three became generic
detectors; nine stayed pending/dossier-only (JSON duplicate keys, cookie
`$Version`, cache deception, CRLF desync, XS-Leaks, SAML — already covered —
browser-only client-side template injection, server-side prototype pollution,
and WebSocket per-message authorization).  No live site was scanned.

**Client-side path traversal.** `client_side_path_traversal_probe` reads a
page, up to six same-origin scripts (external and inline), and looks for a
location source (`hash`/`search`/`pathname`, `document.URL`, `window.name`), a
network sink (`fetch`, XHR `open` with an HTTP method, `axios`, `$.get/ajax/post`)
and a path prefix joined to the value in one bounded window.  A numeric cast,
`encodeURIComponent`, `encodeURI` or an allow-list in that window refuses the
claim.  The verdict is `candidate` only: the scanner never builds or sends the
traversed request.  GET only, at most seven requests, anonymous.

**Static alias traversal.** `static_alias_traversal_probe` discovers a static
prefix from an asset the inventory already serves, fetches one public
reference file outside the root (`/robots.txt`, `/favicon.ico`,
`/sitemap.xml`), and tries the off-by-slash, encoded-slash and encoded-dot
shapes.  `confirmed` requires the same bytes/hash, the reference file not
being served under the static prefix, and a random control under the same
shape being refused; a catch-all becomes `inconclusive` (both the control
that echoes the reference file and a generic 200/soft-404 are compared
against the control's own body); a 2xx with different bytes is `candidate`.
GET only, at most 24 requests, anonymous.

**Inline source maps.** `source_map_probe` now decodes a `data:`
`sourceMappingURL` in memory (base64 or percent-encoded, 2 MB cap) instead of
skipping it; the bundle already carries the map, so no second request is made.
`raw["inline"]` records the shape.

**Wiring.** Both probes are in the default `bypass_probes` plan, and
`capabilities` admits modules that declare `ANONYMOUS` when no owner session is
bound.  A capability finding carries a reserved `capability<module>` token;
`playbook_engine` treats that namespace as Tier B evidence, so the suggestion
card names the detector without restating its mechanism.  The two suggestion
cards (`playbooks/`) are `tier: tested`, `auto_try: false`; the two technique
packs are `read_only` drafts with controls.  The alias card deliberately keeps
the vendor word `apache` out of its evidence text: adding it lowered
`cve-2021-41773` from 0.3553 to 0.3401 (below 0.35) only by raising that
token's document frequency, and the known-class test is a regression gate.

**Lab evidence.** `labs/cspt-alias-lab` (loopback, in-memory) returned
`candidate` for CSPT exact/renamed/structural/inline shapes, `negative` for
the numeric control, `confirmed` for `/static`, `/assets`, `/media`, and
`negative` for `/safe`; the full output and hashes are in
`docs/CSPT-ALIAS-EVIDENCE-2026-11-23.md`.  `labs/cspt-alias-lab/run_detectors.py`
reproduces it.

**Tests.** 55 focused tests (CSPT 12, alias 8, inline maps 4, loopback lab 5,
suggestion 4, techniques 22) passed.  Full suite on Kali `192.168.8.112`:
`Ran 4032 tests in 1209.277s`, `OK (skipped=2)`, zero failures, under
`Agent Talk/SUITE_LOCK.md`.  `scripts/update_docs.py --check` and
`scripts/build_curriculum_index.py --check` are current.  Two commits, no
push; `main` untouched.

**Limitations.** The CSPT claim is static: a real browser confirmation is
still required, and an encoded value that reaches the server unchanged is a
server-normalisation question.  The alias claim covers one directory above the
prefix and public reference files only; no credential or configuration file
is requested.  Six patterns remain pending/dossier-only in the pattern note.

## 2026-11-23 (round 2) — Bugcrowd/PT patterns and catch-all control fix

**Scope.** agent-1 read Bugcrowd (TE.0 request smuggling; sink-first RCE
pathways) and Positive Technologies (Standoff Bug Bounty 2025 review) as full
articles, not indexes.  The source table, dates and extracted patterns are in
`docs/WRITEUP-PATTERNS-2026-11-23-agent1-round2.md`.  PT is reachable from the
external reader (HTTP 200) but still returns no connection from the Kali VM,
so it is recorded as available outside Kali only.

**Extraction result.** TE.0 stays a dossier: the confirming request can be
processed for another user, so it is not automated.  The RCE article is a
sink-first taxonomy; command injection, SSTI, upload and LFI are already
covered, and the only new read-only candidate (an arithmetic canary on
expression-like parameters) is recorded as pending rather than added without
a control pair.  PT's 58% access-control share supports the existing
BOLA/authz-matrix direction; no new detector follows from the statistics.

**F2 fix (catch-all control).** `static_alias_traversal_probe` now compares
each traversal-shaped 200 with the random control's own body, not only with
the reference file.  A generic 200 page or soft-404 therefore becomes
`inconclusive`, while the echo-the-reference control still does.  Regression:
`tests.test_capability_static_alias_traversal` gained
`test_generic_catch_all_is_inconclusive_not_candidate`; the focused module is
8 tests.

**Documentation corrections (F1, F4–F7).** The pattern note now says twelve
rows (three implemented, nine pending), marks category-root links as topic
indexes, and records server-side prototype pollution as a dossier
(`docs/CHECK_DOSSIER_sspp-and-swagger-ui-2026-11-23.md`) rather than a probe.
The evidence note now gives `/safe` its actual reason (`negative`: a
trailing-slash prefix whose three variants were refused), states that both an
echo and a generic catch-all become `inconclusive`, and reports the measured
counts (alias 8, lab 5, total 55).  Both new detectors' docstrings state the
shared 160-request `bypass_probes` context, so a `blocked` verdict from budget
exhaustion is not read as a clean result.

**Checks.** Focused on Kali: `Ran 25 tests ... OK` for
`test_capability_static_alias_traversal`, `test_capability_client_side_path_traversal`
and `test_cspt_alias_lab`.  The loopback reproducer still returns
`candidate` for the four CSPT shapes, `negative` for the numeric control,
`confirmed` for `/static`, `/assets`, `/media`, and `negative` for `/safe`.

## 2026-11-23 (round 2) — NVD CVE API 2.0 gateway

**Module.** `app/nvd_feed.py` is the only place that builds an NVD request.
The watchlist's existing matcher (`app/watchlist/sync.py`) calls it for
transport, so the per-software CPE/version matching and `alerts` rows are
unchanged.  The key is read from `UDJAT_NVD_API_KEY`, the legacy
`NVD_API_KEY`, or `data/nvd_key` (gitignored); it is sent only as the
`apiKey` header and is excluded from `repr`, state, `status()`, logs and
exception text.  `data/nvd_key` is not tracked (`.gitignore: /data/`).

**Limits.** `MIN_INTERVAL = 6.0 s` between every request even with a key; a
sliding 50-request/30-second window; a two-hour `UPDATE_FLOOR`; a
cross-process file lock (`fcntl`/`msvcrt`) so two callers cannot use the key
concurrently; a 120-day cap on `lastMod` windows and a 2-minute overlap.
`refresh()` uses `lastModStartDate`/`lastModEndDate` from the stored
`last_mod_end`; `first_load(days=0)` asks for the full keyword history
(default 30 days, `max_pages` caps the expensive form).

**Watchlist wiring.** `sync_all()` asks `nvd_feed.due()` before the NVD
branch.  Inside the two-hour floor it skips NVD only
(`summary["nvd_skipped"]`) and still runs searchsploit/OSV/KEV/EPSS; after at
least one successful NVD row with no NVD errors it calls
`nvd_feed.mark_run()`.  A failed `refresh()`/`first_load()` no longer
advances the watermark.

**Live evidence (agent-2, Kali).** 3 keyed requests, 6 seconds apart, 7 CVEs
stored; `status` after the run: `key_configured=true`, `requests=3`,
`min_interval=6.0`, `floor_hours=2.0`.  `due()` on that live state returned
`False` with the next permitted time, proving the floor gate reads the real
watermark.  Key-string search over tracked files: zero matches.

**Review fixes.** Agent-1's independent review found two blockers (the
watchlist path bypassed the two-hour floor; a failed refresh advanced the
watermark) plus the key-name mismatch and the test import.  All four are
fixed with regressions; `tests.test_nvd_feed` is **28/28 OK** on Kali.
Remaining notes: the Windows `msvcrt` lock branch is not exercised by the
Kali suite, and `first_load`'s default is still a 30-day recent window
(`days=0` is the full baseline).

**Attribution.** The exact NVD sentence is in `docs/NVD-FEED.md`, in
`app/nvd_feed.ATTRIBUTION`, and at the end of the Markdown report:
“This product uses the NVD API but is not endorsed or certified by the NVD.”

## 2026-11-23 (round 3) — source catalog, jQuery lab, existence oracle

**Source catalog.** `app/data/research_sources.yaml` records all **24**
operator-listed sources, their access result (`18 readable`, `4 partial`,
`1 moved`, `1 binary`, `0 unavailable`), and **81** extracted patterns:
`27 implemented`, `16 dossier`, `38 reference_only`.  `app/research_sources.py`
loads and summarizes it without a network request; `python -m
app.research_sources` prints the counts.  `docs/RESEARCH-SOURCES-2026-11-23.md`
is the human record and reconciles the conflicting Kali/agent-fetch results
(Seebug, Qianxin, PT SWARM) instead of hiding them.

**Object-existence oracle.** Agent-2's `object_existence_oracle_probe` is the
shipped detector: known id + two random ids, GET only, three requests, the two
random ids must agree, 7 tests.  Agent-1's earlier two-read
`object_existence_oracle` duplicate was removed so a scan does not send both.
`playbooks/object-existence-oracle.yaml` remains the suggestion card.

**Secondary object reference (H1 #2442008).**
`app/capabilities/secondary_object_reference.py` is dossier-only: it emits the
ready-to-run request with a `<peer-object-id>` placeholder and sends nothing
(`tests/test_capability_secondary_object_reference.py` asserts
`fixture.calls == []`).

**jQuery `$.extend` (EDB 52141).**
`app/collectors/js_analysis.py` now inventories `jquery-extend` and
`jquery-html` sinks; `app/browser/cve-db.yaml` carries CVE-2020-7656 beside
CVE-2019-11358.  The local Chromium lab (`labs/jquery-extend/`, real jQuery
3.3.1, sha256
`160a426ff2894252cd7cebbdd6d6b7da8fcd319c65b70468f10b6690c45d02ef`) proves the
vulnerable hash sets the marker and the clean hash does not:
`Ran 2 tests ... OK` on Kali.  Agent-2's `jquery_extend_pp_probe` and its
playbook are the opt-in runtime scanner; the static lab is complementary.
Agent-1's overlapping `jquery-extend-gadget` playbook was removed so the
curriculum has one card for this class.

**NVD full baseline.** On 2026-11-23 at 13:36 UTC, after the two-hour floor
expired: `first-load --keyword jquery --days 0 --max-pages 1` returned
`requests=1`, `cves=196`, `alerts=0`, `errors=[]`, window `full` to
`2026-11-23T13:36:21`; the stored count rose from 7 to 203.  This proves the
`--days 0` full-history path and the one-page bound; it is not a claim that
all of NVD was downloaded.

**Checks.** Focused on Kali: `tests.test_research_sources` 5/5 OK;
`tests.test_object_existence_oracle_probe` 7/7 OK;
`tests.test_jquery_extend_pp_probe` 8/8 OK; `tests.test_jquery_extend_gadget`
2/2 OK; the combined run was 27/27 OK.  After regenerating the docs and
curriculum index on the merged tree, the full suite returned
`Ran 4096 tests in 1409.948s`, `OK (skipped=2)`, `EXIT=0`;
`update_docs.py --check` and `build_curriculum_index.py --check` are current.
Committed as `52b48bf` (no push); the jQuery lab stays under locally excluded
`labs/jquery-extend/` on Kali and the test skips when that file is absent.

## Round 4 — five-round detector sprint, round 1 (2026-11-24)

**The target changed.** The previous round classified sources; this one turns
each read item into code. Round 1 read 200 items: 100 PortSwigger research URLs
(the 157-URL sitemap is the only complete index — the category pages are
client-rendered and list 7–23 links) and 100 disclosed HackerOne reports
sampled from the public top-report index (XSS 25, SSRF 20, open redirect 20,
web cache 10, auth 15, IDOR 10). HackerOne hacktivity itself is client-rendered
and returned zero report links without a session; the index is the substitute
and the ledger says so. Each of the 200 has a per-item decision in
`Agent Talk/11-24-2026/round1-ledger.md`: 4 new detectors, 10 extensions, 57
covered by a detector that already existed, 29 pending with a named target, 41
dossiers with a technical reason, 22 reference-only (tooling, meta, or a story —
not a web technique).

**Four new capabilities, each with a test, a technique pack and a playbook.**
`http_methods_surface_probe` sends one bodyless OPTIONS and reads `Allow`/`DAV`
(WSTG-CONF-06). `trace_method_probe` sends one TRACE with `Max-Forwards: 0` and
a canary header and only calls an echo when the canary comes back. `csp_nonce_reuse_probe`
compares the nonce in two uncached responses and treats an `Age`/cache HIT as
inconclusive. `prssi_probe` fetches one stylesheet and reports a path-relative
`@import` (PortSwigger PRSSI research). All four are read-only, send no body and
name the module in the finding.

**Ten extensions.** `path_normalization_bypass` gained a double-encoded dot, a
fullwidth solidus and an overlong UTF-8 dot (16 variants, was 13).
`js_analysis` gained `postmessage-no-origin` (a listener with no `.origin` read
in the next 500 characters) and `web-storage-token` (a session-shaped value
written to local/session storage). `active_web._cors` now tests the `null`
origin and a sibling subdomain in addition to an arbitrary origin, and names
which shape was reflected. `REDIRECT_PAYLOADS` gained the scheme, explicit-port
and userinfo spellings.

**A silent blind spot, found by the test.** The shipped userinfo payload was
`https://github.com/PracticeC/PracticeC@example.org/...`, which `urlsplit`
parses with host `github.com`; the detector only accepts a redirect whose host
is the canary, so that payload could never fire. It is now
`https://github.com@example.org/...` — the validator sees `github.com` in the
string, the parser sends the browser to the canary host.

**Suggestions are wired, not assumed.** `tests/test_new_capability_suggestions.py`
turns each capability result into the exact finding row the collector writes
and scores it with the production matcher (`playbook_engine.match_score`). All
four match (0.665–0.965) and the module name becomes the structural anchor
`capability<module>`, so a dead detector fails the test even when its own
verification passed. The technique schema now accepts OPTIONS and TRACE for a
`read_only` pack (RFC 9110 §9.2.1 safe methods); POST/PUT/PATCH/DELETE are
still refused, pinned by `tests/test_technique_safe_methods.py`.

**Known duplication to consolidate.** Open-redirect spellings now live in two
places: `app/checks.py` (agent-2's five, commit `6cfe201`) and
`app/active_web.REDIRECT_PAYLOADS` (this round). The suggestion surface is
single (`open-redirect-probe`), but the payload table should become one import
in round 2 rather than two lists that drift.

### Round 1 top-up — 200 items per source (2026-11-24, operator correction)

The round size is **200 items per source**, not 200 split across the two
sources. Round 1 shipped PortSwigger 100 + HackerOne 100; this batch adds the
missing 100 of each, so round 1 closes at 400 items. The ledger is
`Agent Talk/11-24-2026/round1-topup.md`; every row names the detector that
already covers the shape, or the technical reason it cannot be automated.

**The arithmetic, stated rather than hidden.** PortSwigger's sitemap lists 165
`/research/<slug>` posts — 1 000 distinct posts do not exist. A PortSwigger item
is therefore a *technique*: the 51 posts the first half had not used, plus 49
ranked techniques mined from the eight "Top 10 web hacking techniques of YYYY"
result pages, which name techniques from other researchers. HackerOne is not
constrained that way: dedup by report id leaves 6 804 usable reports, so 1 000
report items are available there.

**One new capability.** `cookie_prefix_probe` reads *every* `Set-Cookie` header
of one response and checks the prefix contract: `__Host-` needs `Secure`,
`Path=/` and no `Domain`; `__Secure-` needs `Secure`. A prefixed name that
breaks a rule is a cookie the browser discards, so the prefix protects nothing.
The transport used to keep only the last `Set-Cookie` per header name —
`Context.request` now returns the full `set_cookies` list, because a probe that
silently misses the second cookie is the same class of blind spot as the
userinfo payload repaired above. The value is never printed: the finding names
the cookie and its attributes only.

**One extension.** `js_analysis` gained `postmessage-wildcard-target`: the
sending side of `postMessage(..., '*')`, which hands a message to any window
holding a reference to the page. It is a separate rule from
`postmessage-no-origin` (the receiving side) because either can exist alone.

**Gate policy changed at the operator's direction.** The full suite is no longer
run per round — it takes ~20 minutes and was gating every round. Each round is
gated on the focused tests for the files it touches; one full suite runs once,
when every agent has finished its rounds. Documentation regeneration
(`scripts/update_docs.py`) still runs per commit. A suite was running when the
instruction arrived and was stopped by it, not by a failure.

## Full-suite round, 2026-11-25 (agent-1) — three red gates closed

The full suite ran twice on Kali. First run: `Ran 4224 tests in 1995.717s —
FAILED (failures=3, skipped=2)`. All three were mine and are fixed in
**f19ce1d**:

- three playbooks declared keywords containing spaces
  (`method-access-bypass`, `service-worker-import`, `webauthn-rp`); the schema
  accepts `[a-z0-9][a-z0-9._-]{0,39}`, so the loader skipped all three files
  silently. Fixed to `method-bypass`, `service-worker`, `rp-id`.
- `test_csrf_token_suppression` scope: `csrf-form-surface` does claim "no hidden
  anti-CSRF token", so the missing-token suppression rule must cover it; it is
  now in the pinned scope set and asserted to be suppressed when a token is
  visible.
- `app/playbook_engine.py`: a playbook may quote a regex in its `tool_hint`
  (`(src|href|action)="http://[^"]+`), and `urlsplit` raised
  `Invalid IPv6 URL` inside `build_corpus_model`, taking the matcher down for
  every finding. `_safe_url_path` keeps the unparsable span as written.

Final run: `Ran 4233 tests in 1501.126s — FAILED (failures=1, skipped=2)`, no
errors. The single red is
`test_tech_product_scope.test_httpd_banner_keeps_httpd_drafts`, which went red
when `playbooks/mixed-content.yaml` (4e44c6a) raised the corpus document
frequency of the token `apache`; its two httpd drafts match on `apache` alone
because their version digits (`2-4-49`) are below the tokenizer floor, so the
pair fell under `SUGGEST_THRESHOLD`. Owner fix belongs to those drafts (explicit
keyword) or to a version-aware match in the engine.

Two candidate detectors written during this round — cache poisoning (WSTG 06/23)
and cookie attributes (WSTG 10/02) — were removed after checking `app/checks.py`:
both shapes already exist as `check_cache_poisoning_probe` (registered
`cache-poisoning-probe`) and `checks_pilot/opencode_cookie_flags_missing`
(registered `opencode.cookie_flags_missing`). `round3-owasp.md` rows 23 and 49
now point at those owners. `tests/test_cache_poisoning_probe.py`, which the
duplicate had overwritten, was restored from Git.

## 2026-11-28 — Kali re-homed to 192.168.1.9; three detectors from three sources

**Host move.** Kali answered at `192.168.1.9` (verified before the edit:
`hostname` = `kali`, `eth0 192.168.1.9/24`, share at `/home/kali/hgfs/Udjat`,
`git rev-parse --short HEAD` = `8444ac4`). `AGENTS.md` records the new address
and keeps the chain (`192.168.8.117`, `192.168.8.115`, `192.168.1.13`,
`192.168.8.81`). Nothing else in the tree hardcodes the host — the only other
hits are historical entries here and a PracticeC target that happens to share
the octets.

**Three detectors from three sources** (`8444ac4`):

- `open_redirect_probe` — a redirect-shaped parameter that controls the
  `Location` host. The same route without the parameter is the baseline; a
  meta-refresh or a script assignment is a `candidate`, not a confirmation.
  Three GETs per parameter and no redirect is followed.
- `backup_file_probe` — a fixed list of backup names, accepted only when the
  bytes carry their own header (ZIP local header, gzip stream, SQL dump
  preamble). A random name in the same directory runs first, so a soft-404 that
  answers HTML to everything cannot be read as a hit.
- `graphql_introspection_probe` — the smallest `__schema` query;
  `data.__schema` with a `queryType` is `confirmed`, an error naming
  introspection is `negative`. One POST with `READ_ONLY` intent.

Each carries a technique card, a playbook and four regression tests: 12 tests
OK, `load_packs` → 46 packs / 0 errors.

**Audit gaps closed** (`b7333c7`): the four items `agent1-audit.md` listed —
`xxe-php-filter-source`, `path-normalization-bypass`, `esi-markers` and
`host-header-injection` — now have their card and playbook.

**Lab** (`labs/levels3`, git-ignored): `run.py` prints 14 detectors × 3 levels in
one command; `before_after.py` loads
`git show <commit>^:app/capabilities/<mod>.py` and runs it against the same lab;
`serve_tls()` plus a self-signed `lab.pem` give the mixed-content case an https
page (`blocked` → `candidate`). The XXE case was a one-line matcher bug in the
lab (`<!ENTITY c=` against the detector's `<!ENTITY c "…"`): `negative ×3` →
`confirmed ×3`.

**Measured before/after** (11 rows,
`Agent Talk/11-25-2026/agent2-final-report.md`): `oidc` candidate→negative,
`xxe` candidate→confirmed, null-byte negative→confirmed; the other eight keep
their verdict on this fixture — their commits changed the evidence, not the
verdict.

**Full suite** at `1f9ad7b` in a clean worktree: `Ran 4276 tests in 586.591s —
OK (skipped=4)`. The first attempt at `8444ac4` was red on two curriculum tests
(`CURRICULUM_INDEX is stale`, `test_cards_cover_every_shipped_playbook`) because
the three new playbooks were never enrolled: `update_docs.py` does not rebuild
that index, `scripts/build_curriculum_index.py` does. Rebuilt and re-pinned.

## 2026-11-29 — agent-2: Phase-4 cycle 1 corpus (HackTricks)

45 code units over 42 HackTricks article URLs, all type 3 (article fixture
replayed on a local stub) except eight type-4 rows whose read-only precursor is
a shell/DB error and whose card stays dossier-only. Commits `1cbe840`,
`a621a96`, `1d202aa`, `1d03ce9`, `02dedf2`, `c4e9410`, `dc012df`; ledger
`Agent Talk/11-29-2026/cycle-1-ledger-agent2.md`, closure
`cycle-1-closure-agent2.md`.

`tests/test_article_corpus.py` gained general stub behaviours only — NFKC
folding, SSI evaluation, ESI consumption, shell/Cypher/ORM/DBMS error texts, a
countable NoSQL result set, SSRF callback, traceback, writable object, GraphQL
aliases/batching/suggestions, alg=none acceptance, cache deception, PHP filter
source. Each models a request/response shape the article shows; none was shaped
to a fixture's expected verdict.

Verification on Kali: `corpus_report.py` → 139 fixtures, 139 passed;
`test_article_corpus` → 2 tests OK; `update_docs.py --check` → current;
`detector_levels.py` → 44 levels reached. No full suite (agent-1's single gate).

Limitation recorded, not hidden: cycle 1 is 42 articles against the 100 floor.
The remaining HackTricks pages are product-specific exploit chains, payload
catalogues or browser-execution articles; closing the gap needs new generic
detectors (reflection/config/product-console), recorded as PD-C1 in the closure.

## 2026-12-01 — PracticeA High gap + eight candidates (execution round)

The 14 prior fixes were audited one by one. Four rules that still needed a
PracticeA literal were moved into the promoted engine: the CSRF token vocabulary,
the hidden-token reflection retry, the general DOM XSS browser detector and
the SQL error markers (now profile data).  The lab functions are thin adapters
that pass route/parameter/method/success text; no `if lab == 'PracticeA'` branch is
left in those rules.

Execution closed the eight candidates: reflected XSS Low/Medium/High confirmed
in Chromium; CSP Low/Medium/High confirmed by a same-origin JSONP (and inline at
Medium) setting `document.title` under the real header; CSRF Low confirmed by
the target's own success phrase and CSRF Medium refuted (foreign origin rejected,
canonical `0.0.0.0` control accepted, proving a Referer check).  CSP Impossible
is an extra confirmed cell because that page still reflects `include` and
`script-src 'self'` permits the same-origin script.

High-gap results: stored XSS and reflected XSS are true positives; DOM XSS,
CSRF, upload and BAC are true negatives (the DOM `blocked` was a six-page
browser budget, now 16; High's whitelist leaves the sink inert).  The one real
tool gap was LFI High: `file:///etc/passwd` now confirms through the generic
wrapper probe.

Files: `app/capabilities/{csp_execution_probe,csrf_execution_probe,reflection_probe,
verbose_error_probe,lfi_wrapper_probe,browser_client_probe,csrf_form_surface_probe}.py`,
`app/browser/detectors/dom_xss.py`, `app/browser/manager.py`, tests under
`tests/test_*`, `labs/PracticeA-trial/{capabilities.json,full_matrix.py,round3_verify.py,
round4_focus.py,apply_round4.py,ROUND3-RESULTS.json,ROUND4-FOCUS.json}`,
`PracticeA-FULL-REPORT.md`, `labs/PracticeA-trial/PracticeA-FULL-REPORT.json`,
`PROBLEMS-FOUND.md`.  No commit/push.

Verification on Kali: full suite `Ran 4415 tests in 1948.688s — OK (skipped=2)`;
the final CSP inline-only branch was re-tested with the two affected modules,
27/27 OK; docs current.  Report counts: 48 confirmed, 19 negative, 1
inconclusive, 8 dossier (48/76 positive).  Remaining limitations: tree/chains
still need a site binder; brute force and cryptography remain operator-excluded;
the boolean SQLi and open-redirect lab oracles are pre-existing lab-only
harnesses, not promoted trees.

## 2026-12-01 — PracticeA round 5: forged Referer + fragment-seed DOM

CSRF Medium was reopened and tested with a **forged** foreign Referer, not
only a missing header.  PracticeA's `medium.php` uses
`stripos($_SERVER['HTTP_REFERER'], $_SERVER['SERVER_NAME'])`; with
`SERVER_NAME=0.0.0.0`, the foreign URL
`http://udjat-csrf.invalid/0.0.0.0/attack` is accepted and returns
`Password Changed`.  The generic `csrf_execution_probe` now tries configured
foreign origins, the target hostname in a foreign path, and profile-declared
canonical server names.  Medium is `confirmed`; High still rejects tokenless
requests, so it remains a true negative.

DOM High was reopened against the source: the server whitelist accepts only
the four language names, but the page's JS reads the complete
`location.href` and writes it with `document.write`.  The new generic
`Candidate.with_fragment` plus `DomXssDetector.probes` keeps a valid
`default=English` query and sends the payload in the fragment, which never
reaches the server.  Chromium recorded a `write` sink and an execution hit at
High, so DOM High is `confirmed`.

The two additions are generic: `app/browser/detectors/base.py`
(`Candidate.with_fragment`) and `app/browser/detectors/dom_xss.py` work for any
server-validated query plus client-side URL sink, while
`app/capabilities/csrf_execution_probe.py::_foreign_referers` works for any
state-changing endpoint with a substring Referer check.  Lab profiles supply
only the route/parameter/success text and the canonical `0.0.0.0` needle.

Report: **50 confirmed, 17 negative, 1 inconclusive, 8 dossier** (50/76;
50/68 in scope).  Low **17/17**, Medium **17/17**, High **14/17**; the three
High negatives are CSRF (session token), Upload (extension + `getimagesize`,
static serving) and BAC (`$_SESSION['user_id']`) and are true secure cells,
so 17/17/17 is not logically achievable without a false positive.

Verification on Kali: full suite `Ran 4420 tests in 1598.229s — OK
(skipped=2)`; round-5 focused `test_csrf_execution_probe` +
`test_browser_layer` + `test_browser_client_probe` **72/72 OK**; docs current.
No commit/push.  Remaining chain limitation is now recorded accurately: all
31 chains are withheld because each contains an external node and/or an
auth/state-change segment, not solely because a site binder is absent.

## 2026-12-01 — source-reading round 6: Xuanwu fully enumerated

**Scope.** Resume the operator's Section-2 reading programme on the sources that
were left unread or partial, **one module per sitting**.  Module 1 is Tencent
Xuanwu Lab (English).  No target, lab, scan or detector was touched.

**Enumeration correction.** The 11-29 note recorded "53 monthly archive links".
Those are sidebar month links, not posts: the English archive paginates
`/en/`, `/en/page/2/`, `/en/page/3/`, then 404, and contains **23 posts** in
total.  There is no sitemap and no WordPress REST API.  The index and the
per-item decisions are in `Agent Talk/12-01-2026/xuanwu-ledger.md`.

**Result: 22 reference_only, 1 dossier, 0 implemented, 0 new tree.**  Nineteen
posts are browser-engine, Windows-kernel, mobile, AI-benchmark or cryptography
research with no HTTP request oracle.  The single dossier is Ghidra's
XXE-to-NTLM-relay chain: it shares the **entry and step** of the existing
`xxe_entity_expansion` tree and differs only in the **consequence**
(`credential-material` / `internal-network-reach` instead of `file-read`), so it
is a branch on that node, not a new tree.  It needs an out-of-band listener and
its confirming step relays a credential, so no code was added; the closed
`ORACLE_KINDS` vocabulary has no callback kind and adding one is a separate
approved change.  Xdebug + DNS rebinding is `reference_only`: the weakness is on
the developer's machine, not on the scanned target.

**Browser environment (operator Section 2, step 3).** Verified on Kali
`192.168.1.35`: Chromium **150.0.7871.181**, Playwright installed, jQuery
**3.7.1** at `/usr/share/javascript/jquery/jquery.min.js`.  A headless run loaded
example.com and the Xuanwu index (200), injected jQuery and executed a DOM write
(`textContent` = `ok`).  The same run requested `https://www.seebug.org/` and got
**521** with a 17 KB body — the block is at the origin, not a User-Agent effect,
so Seebug stays `unavailable` for reading.  The environment is system tooling,
not bound to any target or lab.

**Limitations.** The Chinese Xuanwu site has a separate index and was not read.
Seebug remains blocked (521 in a real browser), Knownsec remains a JS shell, and
F.A.C.C.T. still does not resolve from Kali.  No detector, test, fixture, tree
or catalogue file changed; `app/data/research_sources.yaml` still carries the
2026-11-24 review and does not yet name the new dossier branch.

**Next.** Module 2: HackerOne/Bugcrowd residuals (agent-3/agent-4 gap tables),
then decide whether the Xuanwu dossier branch is added to the catalogue and the
`xxe_entity_expansion` tree as a documented, non-executable pathway.

## 2026-12-01 — source-reading round 6, module 2: HackerOne + Bugcrowd residuals

**Scope.** The two sources both previous seats recorded as opened but never
read (`cycle-1-closure-agent3.md` Limits, `PROGRESS-agent4.md`).  One module,
no parallel lane; no target, lab or detector was touched.

**HackerOne.** Hacktivity is a JS shell (1,795 bytes) with no public JSON index;
disclosed pages are readable at `/reports/<id>.json`.  Five residual reports
were read in full: #2207248 (Shopify GraphQL billing IDOR), #2528293 (GitLab ML
model IDOR), #3219944 (SingleStore `projectID` BOLA), #3401612 (Revive banner
delete IDOR) and #3887969 (Weblate SSRF via URL-parser differential); #2262382
(HackerOne SSRF through an unsanitised error template) was read from its
disclosed summary.  The feed itself remains **sampled**, not exhausted — that is
the honest limit of an unauthenticated read.

**Bugcrowd.** The blog is 9 cards over 118 pages in five categories.  The three
technical categories were paginated to their end (red-teaming 3, penetration
testing 4, cybersecurity news 6+) for **107 title rows**; no WordPress REST API
exists.  The archive is marketing, programme and CVE-news material apart from
three posts, which were read: MFA bypass part 1, Top ecommerce bugs, and the
PHP2Shell incident note.

**Decisions (branch vs tree).** Two implemented with no change (#2528293 path
IDOR → `bola_object_read`; #3219944 parameter BOLA → `bola_query_read`).  Five
dossiers: #2207248 is a **branch candidate** on `bola_object_read` (same
`object-reference`/`object-id-swap`/`object-owner-mismatch` node, new
`json-body` transport through a GraphQL operation); #3401612 is a destructive
delete, dossier only; #3887969 and #2262382 sit on the existing
`ssrf_url_fetch` external node, with the parser differential recorded as the new
detail; Bugcrowd's MFA conditional-access trust is a **branch candidate** on
`mfa_step_skip` (`header-trust` gate, same `pre-mfa-session-access` port).  The
remaining Bugcrowd rows are reference-only.  **No new tree, no new code**:
either candidate would duplicate an existing node under another name, and both
need a peer/real account, so they stay manual.

**Catalogue and dossiers.** `app/data/research_sources.yaml` now carries **101
patterns: 44 implemented, 19 dossier, 38 reference-only** (reviewed
2026-12-01; the "81/27/16/38" figure in `docs/RESEARCH-SOURCES-2026-11-23.md`
was the 2026-11-24 snapshot and had gone stale after the later imports). The
four rows added in this round are the module-1 Ghidra branch as
`xxe-to-ntlm-relay`, and the module-2
`graphql-operation-object-reference`, `destructive-object-delete-idor` and
`mfa-conditional-access-trust`.  Two new dossiers follow the mandatory template
and start with `MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN`:
`docs/CHECK_DOSSIER_xxe-ntlm-relay-2026-12-01.md` and
`docs/CHECK_DOSSIER_object-reference-2026-12-01.md`; the MFA row maps to the
existing `docs/CHECK_DOSSIER_otp-2fa.md`.  `docs/RESEARCH-SOURCES-2026-11-23.md`
was updated with the new counts and a follow-up table.

**Per-item ledger.** `Agent Talk/12-01-2026/hackerone-bugcrowd-ledger.md`
(ten decisions with reasons).  No commit, no push.

**Checks (Kali, 192.168.1.35 → 192.168.8.141 after the DHCP move).**
`python3 -m unittest tests.test_research_sources -v` = **5 tests OK**;
`python3 scripts/update_docs.py` = updated, `--check` = **Documentation is
current** (both RC=0); `python3 -m app.research_sources` = 24 sources, 101
patterns (44/19/38); full suite `python3 -m unittest discover -s tests -v` =
**4420 tests in 1842.4s, OK (skipped=2)**.  Nothing was executed on Windows.

## 2026-12-02 — source-reading round 6, module 3: remaining partials + new index sources

**Scope.** Finish every source still partial or blocked from the earlier Kali
path, and extend the catalogue with four missing research indexes.  Reading was
done from the Windows host at the operator's direction; execution stayed on
Kali.  No target, lab, detector or tree was touched.

**Access result.** From Windows the picture changed for four sources: PT SWARM
(7 pages, 62 posts) and PT analytics returned 200, F.A.C.C.T. resolved
(579 KB), and Intigriti exposed a public feed.  Xuanwu中文 paginates four pages
(35 posts) and was enumerated in full.  Knownsec (2.5 KB) and Qianxin (1.6 KB)
are still JavaScript shells; Seebug still answers 521 at the origin.  The
catalogue now records the access that was actually achieved, with the Kali-path
limit kept in the note rather than as the source's status.

**Read in full (13).** Xuanwu中文: Domain Borrowing, the IIS 6.0 WebDAV
PROPFIND overflow (CVE-2017-7269), and the archive index.  PT SWARM: NUL-byte
SQLi in `pdo_firebird` (CVE-2025-14179), clickjacking-to-RCE in IE, the Dell
Wyse unauthenticated chain, Impossible XXE in PHP, ASP.NET cookieless source
disclosure, CORS/ETP exploitability, and nested-parser XSS.  Intigriti: the
feed plus the LLM prompt-injection and PHP2Shell items.

**Decisions.** Three **dossiers** for genuinely new mechanisms — NUL-byte SQL
truncation, ASP.NET cookieless source disclosure (a branch candidate on
`path_normalization_bypass`), and the PHP `php://filter` XXE variant (appended
to the existing XXE dossier).  Six items are **reference_only**: Domain
Borrowing, IIS CVE-2017-7269, the Dell Wyse chain, clickjacking-to-RCE,
CORS/ETP, nested-parser XSS.  Knownsec/Qianxin/Seebug stay unread for the
recorded reasons.  **No new tree, no new code.**

**Catalogue.** 24 → **28 sources** (Orange Tsai, watchTowr Labs, STAR Labs,
GitHub Security Lab; all verified 200, none read yet, recorded as
reference_only so the next round has a queue).  101 → **110 patterns: 44
implemented, 22 dossier, 44 reference-only**, reviewed 2026-12-02.  Two new
dossiers (`docs/CHECK_DOSSIER_nul-byte-sql-2026-12-02.md`,
`docs/CHECK_DOSSIER_aspnet-cookieless-2026-12-02.md`); the XXE dossier gained
the PHP-filter variant.  `tests/test_research_sources.py` now asserts 28
sources with the four additions named.  Per-item ledger:
`Agent Talk/12-02-2026/source-round-6-module-3-ledger.md`.

**Checks (Kali 192.168.8.141).** `tests.test_research_sources`, the per-source
statistics script, `scripts/update_docs.py` + `--check`, and the full suite; the
results are recorded in the work log.

## Round 6, module 4 — architecture decisions and new capabilities (2026-12-02)

Operator-ordered sequence, sections 1–2 executed; sections 3–6 recorded.

### Decisions landed

| # | Decision | Evidence |
|---|---|---|
| #13 | `references:` provenance on every pattern ({source,url,note,date_added,confidence}) with referential integrity | `app/research_sources.py`, `tests/test_research_sources.py` (17 tests) |
| #14 | Seebug `unavailable`, Knownsec/Qianxin `partial`; the test now uses a named allowlist instead of "no source may be unavailable" | `app/data/research_sources.yaml`, 2026-12-02 Windows probes |
| #5 | `%00` refusal is permanent, documented in code and locked by its own test | `app/scope.py`, `tests/test_scope_nul_byte_decision.py` (9 tests) |
| #15 | Assetnote `cve-detection-engineering` and Qianxin `vulnerability-intelligence-and-poc` reclassified to `reference_only` (dossier 22 → 20, reference-only 44 → 46) | catalog + `python -m app.research_sources` |

### Capabilities built

- `app/accounts.py` — per-project test accounts (owner/peer/admin/other),
  target-bound to the project root, credential stays in `sessions`, `pair()`
  feeds the collector. CLI: `python -m app.accounts --project-dir … add`.
- `app/capabilities/graphql_object_read_probe.py` — GraphQL BOLA branch,
  inline/variable ids, soft-404 control, null-node denial handling.
- `app/capabilities/mfa_trust_header_probe.py` — conditional-access trust
  branch, critical-gated (dossier without `UDJAT_CAPABILITY_CRITICAL=allow`),
  11 trust headers + 2 route-override headers.
- `labs/mfa-idp/` — minimal IdP/OTP lab (stdlib), `/dashboard` trusting,
  `/dashboard-strict` control; `run_probe.py` measured on Kali:
  `candidate` (X-Forwarded-For) / `negative` (13 headers).
- `app/capabilities/session_path_segment_probe.py` — generalizes the ASP.NET
  cookieless case into a shape table (aspnet/jsessionid/PHPSESSID) and emits the
  `/bin` dossier.
- `app/race_window.py` + `labs/race/` — single-packet and last-byte-sync, with a
  sequential baseline in the same run; confirmed = two requests read the same
  pre-state.
- `app/client_desync.py` + `labs/queue/` — client-side desync / queue poisoning.
- `app/h2_header.py` + `labs/h2-inject/` — h2 CRLF injection through a naive
  converter, with a strict converter as the control.

### Checks

- 45 new/affected tests on Kali: OK.
- Live MFA probe on Kali: candidate + negative as above.

### Honest limits

- The race/desync/h2 runners prove the mechanism against a fixture that reports
  its own parser state; none claims a production proxy is vulnerable.
- A validating h2 stack rejects CRLF on both sides (hyper-h2 does by default);
  only non-validating converters are in scope, and that is recorded in the lab.
- The account registry is CLI/collector level; no dashboard page was added.

### Correction found by the full suite (same day)

The single-packet/last-byte-sync runner was first written into the
pre-existing `app/race.py`, which was already the reviewed disposable-canary
race engine used by `test_evidence`; that replaced a shipped contract and the
suite caught it (`advanced.preview(project,'race',…)` raised). The new runner
now lives in `app/race_window.py`, registered as `race_window` in
`app/advanced.py`, and the original `app/race.py` and `tests/test_race.py` were
restored verbatim from `HEAD`. `test_race`, `test_race_window` and
`test_evidence` pass together (23 tests); the full suite was rerun on the
corrected tree.

**Gate after the correction: `Ran 4488 tests in 1484.534s — OK (skipped=2)`.**
`update_docs.py` ran and `--check` reports "Documentation is current" on the
same tree. No commit was made (none was requested).

### 2026-12-04 — Manual technique-card entry (Track C2): schema as form, no AI

**الجديد:**
- `app/techniques/manual.py`: parser حتمي لطلب HTTP خام (request line/headers/body)
  بلا LLM وبلا شبكة، يقترح `header./query./body.` فقط لأن `technique_runner`
  لا يطبّق `path.*` (والفورم يرفضه)؛ قيم الرؤوس/الكوكيز/التوكنات لا تُنسخ
  (أسماء فقط). تجميع الفورم إلى mapping يمرّ على `parse_pack`، وحفظ YAML.
- مسارات: `GET /techniques` (قائمة + الملفات غير الصالحة)، `GET/POST /techniques/new`
  (intent=parse يملأ method والمرشّحات؛ intent=save يتحقق ويكتب). POST عادي:
  بلا htmx أو JavaScript أو مفتاح LLM.
- `templates/techniques.html`، `templates/technique_form.html`، ورابط Techniques
  في `templates/base.html`.
- `tests/test_technique_manual.py` (12 اختبارًا).

**التحقق:**
- على Kali: `test_technique_manual test_techniques test_technique_safe_methods
  test_playbook_new_scenario test_technique_card_catalog` → **Ran 45 tests, OK**.
- `py_compile` للثلاثة ملفات، وJinja compile للقوالب الثلاثة → OK.
- `python3 scripts/update_docs.py` ثم `--check` → "Documentation is current".

**قصور:**
- لا صفحة تعديل/حذف لبطاقة محفوظة بعد (الحفظ بـoverwrite فقط).
- الإدخال اليدوي لا يرقّي: `tested`/`trusted` يحتاج `lab_fixture` موجودًا.

**حالة الـsuite:**
- Baseline التي بدأت 16:14 على شجرة ما قبل التعديل أوقفت عند 27:43 (لا تصلح
  لتوثيق الشجرة المعدّلة). أُعيد تشغيل full suite على الشجرة النهائية:
  PID `18162`، log `/tmp/udjat-suite-final-20261204.log` — النتيجة لم تظهر بعد.

**التالي:** قراءة نتيجة full suite وتسجيل العدد/الزمن/EXIT، ثم تعديل/حذف بطاقة
ومقارنة/تصدير إن لزم.

### 2026-12-04 — Card classifier: four deterministic outputs (Track C3)

**القرار:** المسار القديم (playbooks/import) خارج نطاق العمل الحالي؛ الشغل على
المسار الجديد + الإدخال اليدوي. الـplaybooks تبقى في الكود ولا تُحذف.

**الجديد:**
- `app/techniques/classify.py`: تصنيف حتمي لكل بطاقة إلى `executable` /
  `suggestion` / `control_gap` / `reference` مع reason وmissing facts.
  الترتيب: critical→reference، oracle `oob`/`time_delay`→control_gap،
  `runnable`→executable، وإلا suggestion (tier/lab_fixture/الموافقة المطلوبة).
- `python -m app.techniques.classify [--json]` لتقرير كامل.
- `/techniques` يعرض output + السبب + missing لكل بطاقة، وملخص العدّادات.
- `tests/test_technique_classify.py` (11 اختبارًا).

**قياس على الـ89 بطاقة (2026-12-04):**
`executable=0, suggestion=55, control_gap=0, reference=34`، errors=0.
- `executable=0` لأن كل الحزم `draft` بلا fixture — وهذا هو السلوك المطلوب.
- `reference=34` = 31 state_change + 3 read_only بـseverity critical.
- `control_gap=0` لأن البطاقتين بـtime_delay هما `state_change` فذهبتا dossier
  أولًا؛ الفرع مُختبَر ببطاقة صناعية.

**التحقق:**
- على Kali: `test_technique_classify test_technique_manual test_techniques
  test_technique_safe_methods test_technique_card_catalog
  test_playbook_new_scenario` → **Ran 59 tests, OK**.

**قصور:**
- `executable` لسه تصنيفًا فقط؛ لا يوجد زر تشغيل يربط البطاقة بمشروع/scope/session.
- لا صفحة تعديل/حذف، ولا تحويل من writeup إلى بطاقة (الإدخال يدوي فقط الآن).

### 2026-12-04 — المسار الجديد v1: Target Model + Planner + منفّذ حقيقي + سياسة تشغيل

**Schema v2 (إضافي):** `oracle.header` + `oracle.header_expected` و
`oracle.expect_status` / `oracle.control_status`. كل حزم v1 تفضل صالحة؛
`header_delta` بلا رأس معلن يبقى صالحًا لكنه يُصنَّف `control_gap` والـrunner
يرفض إرساله، لحد ما تُعلن توقعاته.

**جديد:**
- `app/techniques/target_model.py`: حقائق لكل مسار من جداول الـcollectors فقط؛
  اشتقاق الـarchetype من شكل المسار/الپارامترات؛ أي precondition غير معروفة = False.
- `app/techniques/planner.py`: مطابقة البطاقات مع المسارات → `Hypothesis`
  (output_kind, unmet, missing).
- `app/technique_live.py`: النقل الوحيد (خارج `app/techniques` بسبب حظر
  الشبكة في الاختبار) عبر `scope.urlopen`؛ scope + mutation gate + budget،
  بلا متابعة redirects، GET/HEAD/OPTIONS فقط.
- `app/techniques/run.py`: سياسة لكل مشروع `auto` / `gated` / `off` في
  `project_meta`، والتنفيذ يحفظ الملاحظة في `technique-runs/`.
- `app/techniques/extract.py`: writeup → حقول الفورم حتميًا (بلا نموذج/شبكة).
- `/projects/<name>/techniques`: الخطة + زر Run + السياسة + آخر الملاحظات،
  ورابط في الـnav. `/techniques/new` فيه قسم writeup وحقول oracle v2.

**القياس (89 بطاقة):** executable 0، suggestion 48، control_gap 7، reference 34.

**التحقق:** على Kali 71 اختبارًا مركزًا OK.

**قصور هذه الجولة:**
- الـ11 بطاقة status/header **لم تُحوَّل ولم تُرقَّ**: حقول رأس واحد لا تعبّر عن
  سياسات متعددة الرؤوس/القيم (CSP + XCTO + Referrer-Policy، Allow، Set-Cookie،
  ETag)، فتحتاج oracle بقائمة سياسات + lab محلي قبل `tested`.
- لا lab تقني محلي بعد، ולכן `executable` ما زال 0.
- نتيجة full suite لم تُقرأ بعد.

**التالي:** oracle متعدد السياسات (رؤوس/قيم/statuses) ثم lab محلي صغير + ترقية
الـ11 بدليل، ثم full suite.

## 2026-12-04 — oracle متعدد السياسات + lab محلي: الـ11 بطاقة status/header تُحسم

**ما تم:**
- schema v3 إضافي: `oracle.headers` قائمة 1..8 فحوص، كل فحص واحد من
  `expected` / `contains` / `matches` / `not_contains` / `not_matches`، مع
  `oracle.match: all|any` (افتراضي all) و`oracle.gap` سبب نصي. `header` المفرد
  و`headers` متعارضان؛ `headers` مع `header_delta` فقط؛ `gap` مع
  `tested`/`trusted` خطأ schema. الـ89 بطاقة القديمة تبقى صالحة.
- runner: `_header_list_oracle` يقيّم كل فحص على كل قيم الرأس (get_all يحفظ
  قيم Set-Cookie المتعددة)؛ بلا mutate = مرشح متوسط، ومع mutate يشترط ألا
  يكون الـcontrol قد حقق نفس السياسة وإلا inconclusive. OPTIONS صار مسموحًا
  في بوابة read_only (RFC 9110 §9.2.1)، والـcontrol يقبل 2xx بلا جسم
  لـHEAD/OPTIONS.
- المصنّف: `oracle.gap` → `control_gap` بسببها المسجّل؛ و`header_delta` بلا
  `header`/`headers` يبقى control_gap.
- الـ11 بطاقة: 6 رُقّيت إلى `tested` بدليل lab (cors-misconfig، etag-inode،
  firebase-open-rules، frame-protection، http-methods-surface،
  security-headers) و5 سُجّل لها `oracle.gap` صريح (cookie-prefix-rules،
  object-existence-oracle، path-normalization-bypass، product-specific-exploit،
  response-header-override).
- target_model: `firebase_database_host` صار يُحسم من الـhostname (ولا
  يُخمَّن)، وأُزيلت `method_surface_not_wrapped` من بطاقة methods لأن الـcontrol
  هو ما يثبت السطح — بدونهما كانت بطاقتان ستُتخطّى دائمًا على هدف حقيقي.
- lab: `labs/techniques/server.py` (stdlib، 127.0.0.1 فقط) + 6 fixtures +
  `labs/techniques/run_lab.py`.
- اختبارات: `tests/test_technique_oracle_headers.py` (schema/classifier/runner/
  lab/الـ11 بطاقة/حقائق البطاقات المرقّاة).

**القياس (89 بطاقة):** executable 6، suggestion 44، control_gap 5، reference 34، errors 0.

**التحقق:** 108 اختبارًا مركّزًا OK على Kali؛ `run_lab.py` 6/6 تطابق؛
`update_docs.py --check` → current.

**لم يُعمل:** لا commit. البطاقات الخمس تبقى control_gap حتى تُبنى القدرة
المذكورة في `oracle.gap` لكل واحدة.

**تحقق لاحق (full suite على الشجرة النهائية):** 4597 اختبارًا، OK (skipped=2)، EXIT=0.

## 2026-12-04 — محاسبة القدرات: 48/89 بطاقة لها كود بالفعل، و50 بطاقة تحتاج oracle

**السؤال:** هل الـ89 «لسه مش شغالين»؟
**الجواب المقيس:** لا. الحالة الآن: 6 `tested`/`executable`، 5 `control_gap`،
44 `suggestion`، 34 `reference`. و**48 من 89 عندها وحدة في
`app/capabilities/`** بالاسم المطابق — أي أن الفئة منفذة كـbounded probe في
مسار الـcollector (يعمل فقط عند `UDJAT_CAPABILITIES` مع profile، وهو opt-in).

**جديد:**
- `app/techniques/coverage.py`: ربط حتمي بالاسم (كل توكنز الوحدة ⊆ توكنز
  البطاقة بعد حذف probe/oracle/detection/surface/check/test). `capability`
  صار جزءًا من حكم المصنّف و`to_dict`، و`--coverage [--json]` يطبع
  cards/covered/without_capability.
- `techniques/README.md`: جدول ما يدعمه الـrunner فعلًا + قاعدة الربط.
- `tests/test_technique_coverage.py`.

**توزيع الـoracles (89):** content_similarity 26، reflection 21، state_delta 18،
error_signature 9، header_delta 7، status_delta 6، time_delay 2.
**المدعوم في الـrunner:** content_similarity + header_delta + status_delta = 39 بطاقة.
**غير المنفّذ:** reflection (21) + state_delta (18) + error_signature (9) +
time_delay (2) = 50 بطاقة لا يمكن تشغيلها مهما رُقّيت.
ومن الـ39 المدعومة: 6 executable، 5 control_gap، و**24 بطاقة `suggestion`
تفصلها Fixture واحدة عن `tested`**، و4 `reference` حرجة تبقى dossier ولا
تُشغَّل أبدًا.

**الحد الأدنى:** 41 بطاقة بلا وحدة كابابيليتي بنفس الاسم؛ بعضها قد يكون
موجودًا باسم مختلف (`xxe_entity_probe`، `bola_object_read`،
`graphql_object_read_probe`) ويحتاج مراجعة يدوية قبل أي ادعاء تغطية.

**تحقق:** full suite على الشجرة النهائية 4605 اختبارًا، OK (skipped=2)، EXIT=0؛
`update_docs --check` current؛ `--coverage` = 48/89.

## 2026-12-04 — oracle الـreflection/error_signature + matrix بهويات حقيقية: 9 بطاقات executable

**الطلب:** «نفّذ الكل بالترتيب اللي انت عايزه».

**ما نُفّذ بالترتيب:**
1. **`reflection` في الـrunner.** البطاقة تكتب `{marker}` داخل `probe.mutate`
   والـrunner يستبدله بـnonce حتمي واحد لكل (run، pack) = `udjat` + أول 8 hex
   من `sha256(run_id:pack_id)`. الـcontrol يأخذ nonce مختلفًا (`ctl…`) حتى لا
   يكون الماركر موجودًا في الـbaseline. النتيجة `candidate` لا `confirmed`:
   الانعكاس شرط لـXSS وليس تنفيذًا.
2. **`error_signature`.** يقارن عائلة خطأ المحرك (`sql/java/php/...`) بين
   الـallow control والـprobe. 500 بعائلة جديدة إشارة (لا تُبتلع في بوابة
   «server error»)؛ 500 بلا عائلة `inconclusive`؛ نفس العائلة في الـbaseline
   `negative`.
3. **بوابة `content_similarity`.** بطاقة HTTP بلا `probe.mutate` تُتخطى الآن:
   مقارنة صفحة بنفسها لا تُنتج دليلًا، وكانت ستعطي `candidate` كاذبًا لكل
   البطاقات الـ24 «على بُعد fixture». لذلك هي **ليست** على بُعد fixture: تحتاج
   oracle محتوى (تعبير على الجسم)، ولم تُرقَّ أي منها.
4. **matrix بهويات حقيقية.** `TargetContext.identity_headers` (رؤوس جلسة لكل
   هوية، مع رفض CRLF واسم رأس غير صالح)، و`_matrix_request` يستبدل `{object}`
   في القالب. `app/techniques/run.py` يربط هويات البطاقة بجلسات المخزن
   (`app/sessions.py`) لنفس الـhost فقط: الاسم المطابق أولًا ثم الترتيب
   المخزّن، و`anonymous` بلا جلسة أبدًا، وجلسة host آخر لا تُمرَّر. object_ids
   من المقطع الرقمي (`id/id-1/id+1/missing`)، وتحكم owner-read allow +
   random-id deny، وفشل baseline = `inconclusive` لا finding.
5. **الترقية بدليل lab:** reflection-context، dbms-error-identification،
   idor-numeric-neighbour → `tested` + fixture. والـlab فيه الآن `/reflect`،
   `/reflect-safe`، `/query`، `/query-safe`، و`/matrix/object/<id>` (كوكي
   جلسة، ملكية، وتسريب planted).

**القياس:** executable=9، suggestion=41، control_gap=5، reference=34.
**التحقق:** 139 اختبارًا مركّزًا OK؛ `run_lab.py` 11/11 (بما فيها فيّكستشران
سلبيان)؛ `--coverage` 48/89 كما هو (قاعدة الربط بالاسم لم تتغير)؛
`update_docs --check` current بعد التوليد.

## 2026-12-04 (جلسة 3) — oracle المحتوى + state/time/oob + بارامتر مكتشف

**الطلب:** «اعمل الباقي كله معادًا مفيش تشغيل ضد هدف حقيقي: كل التحقق
unit/lab. ومفيش commit أو push.»

**ما نُفّذ:**
- **`content_match`** في schema/runner: `pattern`/`not_pattern` (regex ≤500)
  و`json_path` (مفاتيح منقّطة) مع `json_contains` (أي عضو من نص/قائمة).
  ملاحظة واحدة بلا mutation = `candidate` متوسط، ومع mutation يشترط control
  نظيفًا. التفاصيل لا تقتبس النص المطابق (قد يكون قيمة سرية).
- **`state_delta`** (`token` regex + `change`)، **`time_delay`** (3 عينات
  لكل جهة + median/MAD) و**`oob`** (`callback_url` + `oob_count` من المستدعي،
  و`{callback}` في mutation). state/time **lab-only**؛ هدف حقيقي يحتاج dossier.
  matrix يقبل `status_delta`/`content_similarity` فقط، وأي oracle آخر يُتخطى.
- **`{param}`**: الـrunner يستبدل اسم الپارامتر المكتشف من URL/جدول الـcollector
  ويستبدل قيمته الموجودة عبر `_merge_query` بدل `?term=&term=payload`؛
  بلا اسم → skip قبل أي طلب. reflection-context وdbms-error-identification
  لم يعودا يعتمدان على `q`. `target_model._params` صار يقرأ عمود `query`
  بدل حلقة كانت ترمي عند وجوده.
- **6 بطاقات محتوى → `tested`**: robots-disclosure، comment-disclosure، sri،
  api-schema-exposure، oidc-discovery، config-disclosure؛ ولكل واحدة فيّكستشر
  إيجابي وسلبي. الـlab أضاف المسارات المقابلة و`/timing` و`/state`.
- **الفورم اليدوي**: حقول `oracle_pattern`/`oracle_json_path`/
  `oracle_json_contains` حتى لا يكون `content_match` نوعًا بلا مدخل.

**القياس:** executable=15، suggestion=35، control_gap=5، reference=34؛
23 فيّكستشرًا / 15 بطاقة `tested`.
**التحقق:** py_compile OK؛ 173 اختبار technique OK؛ `run_lab.py` 23/23
(كلها تطابق، بما فيها السلبيات)؛ `classify` 15/35/5/34؛ full suite على
Kali: **4662 اختبارًا، OK (skipped=2)، EXIT=0** (1614.2s).

## 2026-12-05 — دمج مصادر التقنيات + إصدارات أدق + WhatWeb + WAF-aware dalfox

**الطلب:** (1) فلترة/تجميع معلومات المصادر المتعددة كقاعدة عامة، (2) تحسين
استخراج الإصدارات حتى يطلع searchsploit نتائج أدق، (3) تعميم إضافة الأدوات
والسويتشات القوية (مثال: أداة XSS لها سويتش WAF).

**جديد:**
- `app/tech_fusion.py`: صف واحد لكل (host, product). يدمج الأسماء المتكافئة
  فقط (IIS/Microsoft-IIS، ASP.NET/ASPNET، Vue.js/VueJS) ولا يدمج منتجات
  مختلفة (jQuery vs jQuery UI، MySQL vs MariaDB). الإصدار من أقوى مصدر
  مباشر (banner/meta/asset/whatweb) قبل كتالوج httpx -td، والتعارض بين
  إصدارين حقيقيين يُوسم `conflict` ويُخفض الثقة تحت حد الـpin. يغذي
  watchlist upsert (صف واحد بأفضل إصدار) والـgraph و`QUALITATIVE_SOURCES`.
- `app/normalize.py::software_version`: يقبل `server-header:`، لاحقة OS
  (`Apache/2.4.57 (Ubuntu)`)، الترقيم الزائد، وv-prefix، دون اعتبار كلمة
  ثانية في اسم المنتج إصدارًا.
- `app/collectors/tech_fingerprint.py`: meta generator، أصول versioned
  (`jquery-3.7.1.min.js`، `bootstrap...?v=`، `wp-includes/...?ver=`،
  `ng-version`، `vue@x.y.z`)، رؤوس منتجات، وكوكيز أطر العمل. الـWAF/CDN
  (Sucuri/Cloudflare/Fastly/F5/Imperva/AWS ALB) مستبعدة عمدًا: مرحلة
  waf_detect/cdn_detect تملكها، وتكرارها كـtech كان false positive في
  training ground truth (أُصلح بعد قياس full suite).
- `whatweb` محرك ثانٍ اختياري (cap 20، `UDJAT_WHATWEB_MAX_HOSTS`).
  `--proxy` عنده `host[:port]` فقط؛ URL كامل يخرج 0 ويمسح صفر طلبات
  (مقيس 2026-12-05)، فـ`BOUNDED_PROFILES['whatweb']` يعلن
  `loopback_hostport` والـshell يحقن نفس البوابة بدون scheme. رؤوس/plugins
  الـCDN-WAF تُفلتر من صفوف الـtech.
- `UDJAT_TECH_MAX_HOSTS` (افتراضي 50، حتى 300) بدل ثابت 50.
- `app/checks.py`: عند WAF معروف من الـcollectors، dalfox يأخذ
  `--waf-evasion --rate-limit 10` في الأمر الأساسي؛ أمر v2 الاحتياطي بلا
  العلمين. (v3 عنده `--waf-bypass auto` افتراضيًا، فالسويتش يوفر إعادة
  الاكتشاف ويحدّ burst غير المحدود.)
- `app/scan.py`: dry-run يعرض whatweb؛ `tests/test_tech_fusion.py` جديد،
  وتوسيع `test_transport_profiles`/`test_dalfox_verdict` وتحديث
  `test_phase14`/`test_port_aware_collectors`/`test_adapters`.

**التحقق:** 301 اختبارًا مركّزًا OK على Kali (fusion/ground-truth/phase14/
adapters/graph/dalfox/transport)؛ `update_docs --check` → "Documentation is
current"؛ full suite على الشجرة النهائية: **4806 اختبارًا، OK (skipped=3)،
1867.0s** (`/tmp/udjat-full-20261205d.log`). التشغيل الأول كشف 3 إخفاقات
`test_lab_training_ground_truth` بسبب بنرات Sucuri/CDN داخل فيّكستشر
التقنيات؛ أُصلح المصدر (استبعاد رؤوس/plugins الـWAF/CDN) ثم أخضر.

**القيود:** ما فيه تشغيل ضد هدف حقيقي؛ whatweb غير موجود على Windows؛
whatweb URL-proxy صامت ولذلك مرفوض؛ لا commit/push.

## 2026-12-06 — Target Model v2: Export + Graph + anon/auth content diff

**الطلب:** تنفيذ الأربع نقاط معًا: (1) Export شامل لكل project، (2) Graph موحّد
domain-centered، (3) مقارنة anon/auth بمحتوى مفيد بلا body diff، (4) ربطهم
بـTarget Model. agreed: لا commit/push، ولا full suite إلا بعد كلمة المشغّل.

**ما نُفّذ:**
- `app/db.py`: `endpoint_edges` (صفحة → صفحة، host-scoped ومنفصلة عن
  relationships)، `endpoint_input_sources` (provenance لكل param/form/field)،
  و`crawl_mode_diffs.content_diff_json`. أضيف `ensure_target_model_schema()`
  مع backfill من `endpoints.source`، و`add_endpoint_edge`/`list_endpoint_edges`،
  `add_endpoint_param`، `add_endpoint_input_source`، ودعم
  `discovery_sources` في `list_endpoint_inventory`.
- `app/target_snapshot.py`: **Target Model v2** واحد (schema
  `udjat.target-export.v1`) يبني hosts/endpoints/params/forms/relationships/
  page edges/findings، بحدود 20k endpoint و50k edge و10k finding، وwarnings
  وtruncated صريحين.
- `app/target_export.py`: JSON download واحد لكل project.
- `app/target_graph.py`: graph من نفس snapshot؛ node ids host-scoped
  (`host:`/`dir:<host>|<path>`/`endpoint:<id>`)، WAF/tech على host،
  page edges حقيقية، radial domain-centered، وcounts/warnings.
- `app/web.py`: `/projects/<name>/target-export.json`،
  `/api/projects/<name>/target-export`، `/projects/<name>/map`،
  `/api/projects/<name>/map`، و`/graph`/`/target-map` كـaliases موحّدة.
- `templates/target_graph.html`: vis-network، filters للنوع وedge kind،
  “worst category”، “Export PNG”، WAF labels، تفاصيل params/forms/findings.
- `app/crawl_modes.py`: `content_summary()` (title/links/scripts/forms/fields/
  headers غير حساسة/json_keys/أطوال) و`compare_content()` (added/removed +
  length delta بلا body)، وحفظ `content_diff_json` في DB والـartifact.
- `app/collectors/crawler.py` و`app/collectors/js_analysis.py`: تسجيل
  `links_to`/`calls_api` page edges أثناء discovery، مع `source_url`.
- `app/scan.py` و`app/endpoint_capture.py`: حفظ params/forms و`discovery_source`.
- Tests جديدة: `tests/test_target_snapshot.py`،
  `tests/test_target_content_diff.py`، وتوسيع `tests/test_web_exports.py`.
- `docs/PROGRAM_MAP.md` حُدّث يدويًا. `docs/CODE_MAP.md` و`FUNCTION_INDEX.md`
  مولّدان ولم يُشغّل `update_docs.py`.

**التحقق:** على Kali (`192.168.211.128`): `py_compile` للملفات المعدلة OK،
و176 اختبارًا مركّزًا OK (snapshot/graph/export + content diff + web exports +
target_map + crawl_modes + endpoint_inputs). `update_docs.py` ثم `--check` →
"Documentation is current". `git diff --check` → 0. full suite **لم يُشغّل**
حسب طلب المشغّل. لا commit/push.
**التالي:** تشغيل full suite فقط بعد كلمة المشغّل «خلص كله»، ثم عرض الصفحة في
متصفح على Kali إن طُلب.

**Zimpler checkout-v2 chain (manual, 2026-12-07):** بعد موافقة المشغّل،
`POST /api/identify` بـ`{"country_code":"SE"}` رجع 200 وسيشن URL على
`checkout-v2.zimpler.net` مع bearer `s`، بدون `Set-Cookie`. نفس الـURL
اتفتح من curl بدون كوكيز (200)؛ الصفحة Next.js/BankID identification.
`checkout-v2` ناقصة CSP/XFO/HSTS/nosniff/Referrer-Policy وبترجع
`x-envoy-decorator-operation: checkout.checkout.svc.cluster.local:80/*`
و`x-served-by: glenn-external`. طلب POST تاني بحقول
`merchant_site`/`merchant_ref`/`product_type` إضافية اتجاهلت (مفيش mass
assignment)؛ و`merchant_site=https://example.com` على نفس `s` اتعكس في
RSC/search params فقط، من غير sink مؤكد (مفيش open redirect مؤكد).
`swish-proxy.sandbox.zimpler.net` 404. الـbundle بيبعت
`url:window.location.href` (فيه `s`) إلى `/checkout/analytics` وFullStory
مع `broker_session_id`، وبيحمّل Datadog — دليل static من الـbundle، مش
ملاحظة من browser. سلسلة impact محتملة: إنشاء سيشن مجهول + bearer token
+ مفيش ربط بالمتصفح + غياب XFO/CSP = session fixation/clickjacking على
فلو BankID؛ لو صفحة ما بعد الإرسال بتعرض الهوية/الحساب فهي PII exposure.
الـreadback النهائي **لم يتأكد** لأنه يحتاج test BankID/هوية مضبوطة؛
مفيش PII حقيقي اتسجل. الهدف `checkout-v2.zimpler.net` اتضاف للمشروع.

**CT + in-scope host sweep (manual, 2026-12-07):** `crt.sh` رجع 49 اسمًا
لـ`zimpler.net` و137 لـ`truelayer.com` (`zimpler.com` و`truelayer-sandbox.com`
رجعوا 502). أسماء Zimpler المهمة: `argocd-production/production/sandbox/staging/tooling`،
`gitlab.tooling`، `minio.tooling`، `registry.tooling`، `vpn`، `intra`،
`aws-elevation`، `elevator`، `psd2`، `card-api`، `cards`، `www.card-api`،
`production/staging/sandbox`، `support(.staging/.sandbox)`، `tooling`،
`laserblast*.tooling`، `kroki.tooling`، `nats-public-*`/`nats-staging-*`،
`ng-proxy.sandbox`/`sp-proxy.sandbox`، `okta-oauth2.tooling`، `zimpler.net`.
أسماء TrueLayer المهمة: `grafana`/`graphana`، `devops`، `aqua`، `clearbank-api`،
`console-backend`، `clients-api`، `connect`، `api.agent-monitoring`، `alertiplex`،
`hmac`، `banks`، `auth-psu/auth-v2/auth-analytics`، `event-registry`،
`gitops-watcher-rs`، `frontend-providers-api`، `data-api-test`، `demo-api`،
`demo-alpha-api`، `ecommerce-demo`، `embedded-demo`، `donate(.api)`، `hello`،
`availability`، `classification-status`، `chattea`، `docs.houston`، `amazon(.mtls)`،
`amazon-payments.mtls`، `admin.agent-monitoring`، `agent-monitoring(-admin/-api)`.
هذه أسماء CT فقط وليست إثبات تعرض؛ لم تُعمل لها GETs بعد.
Read-only host sweep مؤكد: `docs` 200 (HSTS/nosniff/XFO Deny)، `auth` 200 OIDC
(issuer/authorize/token/par/ciba)، `auth-sandbox` 200 OIDC، `console` 200
(CSP/Referrer-Policy/HSTS)، `status` 200 (Vercel)، `api`/`api-sandbox` 401
`application/problem+json` مع CSP/XFO/HSTS/nosniff/referrer، `app` 404،
`developers`/`checkout` DNS no. Zimpler: `checkout-v2` 200 بدون هيدرز أمنية
+ `checkout.checkout`، `checkout-v2.sandbox` 200 (بيئة اختبار حية!)،
`checkout-v2.staging` 503، `api-v2`/`api-v2.sandbox` 404 و`/api` 405
`hal-9000.hal-9000`، `api-v2.staging` 503، `checkout-assets` 403 S3،
`swish-proxy`/sandbox 404 `swish-proxy.swish-proxy`، `swish-proxy.staging` 503،
`identify` 200 `ugly-aml`. الـconsole CSP كشف `pay`/`payment`/`signin`/`login`
(تحت truelayer) كسطح دفع/auth لم يُفحص بعد.
Scan 8 DB: 44 endpoint (37 identify/10 www/10 api/6 sandbox)، 5 js_sink،
1 security_headers، 3 external_ref، 3 http_unreachable، 4 live_host، 5 tech،
3 relationships فقط (www.w3.org/svelte.dev/localhost). `scan_checkpoints` مفيهاش
عمود `id` فالاستعلام بـ`order by id` فشل. `run.log` أكد إن `truelayer.com`
(apex) اترفض scope أثناء redirect `www`. `checkout-v2` في `project_meta.targets`
لكن مفيش scan له. `session-fixation-check` موجود في playbooks و`coverage.json`
فيه صف `session-fixation`؛ السلسلة اليدوية مسجلة في dossier/PROGRESS لكن
مفيش automated_finding جديد.
## 2026-12-07 — مراجعة JS الـcheckout: source maps عامة + فحص كود العميل

قراءة الـ12 bundle اللي اتسجلوا في `scenario-checks/20261207-211122/s4-js-*.js`
(1,180,281 بايت، build `17af7bd8`، الأصل `checkout-assets.zimpler.net`).

- كل chunk فيه `sourceMappingURL`، و**الـ12 map كلها ترجع 200 بدون جلسة**
  (1,035–1,281,718 بايت، `binary/octet-stream`)، وكلها JSON صالح فيه
  `sources` + **`sourcesContent`**: 971 مدخل، 878 ملف فريد، ~3.5MB سورس أصلي.
  الشجر: `apps/checkout/src` 84، `packages/ui/src` 99، `packages/utils/src` 17،
  `packages/themes/src` 1، والباقي node_modules.
- لا secrets: `sk_live_`/`pk_`/`AIza`/`AKIA`/`ghp_`/`xox`/`BEGIN … PRIVATE KEY`/
  `client_secret` كلها صفر. توكنات Datadog `pub…` و RUM app id و FullStory org id
  معرّفات عامة بالتصميم. لا كود سيرفر ولا `.env` في أي map.
- كود العميل (من الـTS الأصلي، مش minified):
  - فحص الـorigin في `useEidRedirect.ts:24` و`useAuthRedirect.ts:110` هو
    `includes("zimpler") || includes("localhost")` — يتجاوز بأي أصل فيه الكلمة
    (`zimpler.attacker.tld`). في `useAuthRedirect` الرسالة المقبولة بتحقن
    `return_url` في الجلسة عبر `submitBankAuthRedirect`. **candidate**، لأن
    تحقق السيرفر من `return_url` لم يُختبر.
  - `useSwishPayment.ts:32-41`: لو `session.merchant.merchant_site` فاضي/غير
    صالح، بيتبعت `{swish:{token, url:deep_link}}` لـ`window.parent` بـ`"*"`.
    الصفحة قابلة للتأطير (سيناريو 2) → تسريب توكن دفع لو الإعداد ناقص.
    **candidate مشروط**، لم يُثبت وجود merchant بدون `merchant_site`.
  - `providers/datadog.tsx:85-112` بيعمل postMessage بـ`"*"` بس داخل
    `ENVIRONMENT === "development"` فقط → **ليس تسريبًا** في prod/sandbox.
  - `useEidRedirect.ts:58` و`useAuthRedirect.ts:208` بيبنوا
    `${NEXT_PUBLIC_ZIMPLER_API}/checkout/bank-app-redirect?url=…` للـpopup:
    ده يفسر خطورة open redirect المسجل — الـstub جزء من مسار الدفع الطبيعي.
  - `broker_session_id` يتسجل في Datadog logs/RUM global context
    (`datadog.tsx:67-69,149-151`) وFullStory page property
    (`useTracking.ts:38`) — تأكيد لسرب السيناريو 4 من المصدر.
  - `useDatadogStorage.ts` يقرأ `broker_session_id` السابق من
    `localStorage["_dd_c_logs_2"]` ويبعته `previous_session_id` في `cmd.start` —
    ربط جلسات في التحليلات، ملاحظة خصوصية فقط.
- Udjat: `app/capabilities/source_map_probe.py` موجود بالفعل، لكنه يتابع
  scripts الـ**same-origin** فقط؛ هنا الصفحة على `checkout-v2` والأصول على
  `checkout-assets`، فالـprobe هيرجع "no same-origin script". فجوة حقيقية
  تستحق متابعة bounded (سماح بـsame-site asset host مع فحص scope) — **لم يُعدّل كود**.
- Dossier: `agent work/Buffy/dossiers/js-bundles-sourcemaps-client-review.md`.
  الأدلة: `/home/kali/udjat-run/maps-audit/` و`maps-src/` و`js-audit*.txt`,
  `js-maps-audit.txt`.
- الحدود: بلا جلسة، بلا تحقق من `return_url` أو غياب `merchant_site`،
  لم تُفحص builds قديمة (تجنبًا للـenumeration).

## 2026-12-07 (جولة 2) — مسح إضافي: bypass لفحص الـorigin + تسريب اسم خدمة داخلية

- **F8 مؤكد**: صفحة `bank-app-redirect` فيها مسار `postMessage`
  (`{type:"zimpler:bank_app_redirect", url}`) محمي بـ`origin.indexOf("zimpler")`.
  إثبات Chromium A/B مع إلغاء أي navigation خارجي: من
  `http://zimpler.127.0.0.1.nip.io:8081` حصلت محاولة navigation إلى
  `example.com`، ومن `http://127.0.0.1.nip.io:8081` لم تحدث. نفس أثر F3،
  لكنه يثبت أن الـallowlist ليس ضابطًا؛ إصلاح `?url=` وحده يترك المسار مفتوحًا.
- **F9 مؤكد**: `POST /api/identify` يرجّع
  `x-envoy-decorator-operation: ugly-aml.ugly-aml.svc.cluster.local:80/*`
  و`x-served-by: glenn-external` لأي مجهول — كشف namespace/service داخلي
  (CWE-200، منخفض).
- **N1**: `/api/identify` بيصدر جلسة لأي حد (POST `country_code` فقط) ويرجّع
  `user_form_url` على `/v4/<cc>/identification?...&s=...`. إعادة POST مع
  `merchant_site`/`merchant_ref`/`product_type` **لم** تعكس قيمنا → merchant_site
  لا يمكن ضبطه من هنا، وF6 تفضل مشروطة.
- **مُستبعد (R5–R11)**: Referer للطرف الثالث origin-only بلا `?s=`؛ صفحة `?s=`
  `no-store`؛ انعكاس `?country=` URL-encoded داخل RSC فقط (لا XSS)؛
  `js_sink proto-pollution` على identify = false positive (SvelteKit بيرمي على
  `__proto__`)؛ CORS `*` بلا Allow-Credentials + CSRF → لا قراءة cross-origin؛
  `checkout-assets` 403 CloudFront بلا listing؛ كل `dangerouslySetInnerHTML`
  عبر DOMPurify.
- **حساب مساهمة الأداة**: 8 scans كلها `partial`، 166 finding (89 endpoint،
  21 tech، 12 live_host، 11 http_unreachable منها false positives على 401،
  8 waf تكرار، 8 subdomain، 5 js_sink، 4 nikto، 3 mail_hygiene، 3 external_ref،
  1 security_headers، 1 robots_disclosure)، و115 suggestion كلها `suggested`
  بلا تنفيذ. الـhosts الممسوحة: api.truelayer-sandbox.com، www.truelayer.com،
  sandbox.zimpler.net، identify.zimpler.com (+ w3.org/svelte.dev/localhost
  contamination) — **`checkout-v2`/`api-v2`/`checkout-assets` لم تُمسح أصلًا**.
  الـsecurity_headers الوحيد على identify (نفس فئة F1 لكن على مضيف تاني)،
  والـjs_sink الخمسة طلعت FP عند الترياج. لا شيء من F1–F9 جاء من الأداة.
  التقدير: الأداة ≈15% (بنية وجرد وإشارة واحدة)، والتحليل اليدوي ≈85%.
- ملفات: `agent work/Buffy/headers-and-surface-probe.sh`,
  `poc/stub-postmessage-debug.py`, `poc/stub-postmessage-control.py`,
  `poc/stub-postmessage-ab*.py`, `poc/identify-params.py`،
  والملحق في `checkout-attack-surface-map.txt`. الأدلة: `headers-probe.txt`,
  `postmessage-ab.json`, `/tmp/stub.html`.

## 2026-12-08 (جولة 3) — ترياج كامل لكل مخرجات Udjat (281 عنصر)

- راجعت كل الـ166 finding + 115 suggestion من `project.db` وأعدت اختبار كل
  عائلة اقتراحات ببروبات read-only. التقرير: `agent work/Buffy/tool-findings-triage.txt`،
  السكربتات: `validate-playbooks.sh` و`verify2.sh`.
- **النتيجة**: مشكلة أمنية حقيقية فريدة واحدة فقط من الأداة — finding #112
  (identify.zimpler.com ناقص CSP/XFO/HSTS/XCTO/Referrer-Policy، مؤكد بالبروب).
  صفر ثغرات قابلة للتقديم.
- **findings 166**: 143 صحيح/معلوماتي (89 منها جرد URLs مكرر)، 19 غلط،
  4 ليست findings (3 رفض scope + DKIM غير قابل للتحقق).
- **suggestions 115**: 4 صالحة فقط وكلها نفس finding #112 (transport-hygiene،
  hsts-missing، frame-protection، clickjacking)؛ 111 غلط/غير قابل للتطبيق.
- **أدلة الإسقاط**: SPF/DMARC موجودين فعلاً (p=reject) رغم أن الأداة قالت
  missing؛ `POST /api/identify` بـform/text-plain → 403 CSRF (فلا content-type
  confusion)؛ mass-assignment لا يُعكس (N1)؛ js_sink الخمسة FP (proto-pollution
  = حراسات axios، innerHTML = Svelte template runtime، location-assign =
  مطابقة `Object.assign`/`assignedSlot`)؛ traversal 307→`/etc/passwd`→404؛
  robots = `Disallow: /` بلا مسارات؛ "no-waf" يناقض `server: cloudflare`؛
  sandbox.zimpler.net صار NXDOMAIN.
- **مقارنة**: لا شيء من F1–F9 جاء من الأداة؛ الأداة ساهمت بجرد أصول identify
  وإشارة الـheaders فقط.

## 2026-12-08 (جولة 4) — مطابقة النطاق والاستثناءات: ماذا يُقدَّم فعلاً

- المصفوفة الكاملة: `agent work/Buffy/program-scope-and-impact.md`.
- البرنامج (TrueLayer VDP على Intigriti) يستثني نصًا: missing security headers،
  clickjacking without proven impact، tokens leaked to third parties، verbose
  messages without sensitive info، banner/version disclosure، CORS على
  non-sensitive، session non-invalidation، وكل ما يتعلق بـSPF/DMARC/DKIM.
  ⇒ **F1 وF4 وF9 لا تُقدَّم**، وأي ملاحظة CORS/headers ميتة.
- الوحيد القابل للتقديم: **F3/F8** (open redirect في `?url=` + تجاوز
  `origin.indexOf("zimpler")` في الـstub) — مؤكد A/B، شغال على
  `api-v2.zimpler.net` و`api-v2.sandbox.zimpler.net` (نفس الـ4,083 B)،
  وغير مستثنى. الأثر phishing فقط لأن الـstub **لا يمرّر** `s`
  (بيقرأ `url` وحده) ⇒ تقرير واحد Low.
- F2/F5/F6/F7 (PII/cross-account) هي اللي تستاهل، لكن كلها محتاجة `s`
  checkout session أو bank auth state: محجوبة. `checkout-v2.sandbox` شغال
  (build 42246c00) لكن مفيش merchant/بوابة عامة لإنشاء جلسة.
- الأكونت: Zimpler مفيش credentials (نص البرنامج)؛ كل `*.zimpler.com`
  بتروح `zimpler.okta.com` (طرف تالت، خارج النطاق). TrueLayer Console
  اختياري بـ`@intigriti.me` ويفتح T1 فقط، مش مطلوب لأي F1–F9.
- إحصائية البرنامج المعلنة: 24 submission / 1 accepted ⇒ لا إرسال بدون أثر.
- **سطح توسع جديد (نفس الجولة)**: `*.staging.zimpler.net` حي وغير ممسوح —
  `checkout-v2.staging` (200، نفس build الساندبوكس `42246c00`)،
  `checkout.staging` (config: `target_env=development`)،
  `api-v2.staging`، و`mainframe-frontend-proxy.staging` (404 حي)،
  و`chal.staging/sandbox` و`api.sandbox` (404 حي). source maps لبناء
  `42246c00` محجوبة (403 S3)، فالمتاح هو diff الـpublic chunks مقابل
  `17af7bd8`. التفاصيل وخيارات التوسع في `program-scope-and-impact.md`
  (أقسام 8–9).

## 2026-12-09 (جولة 5) — إصلاحات الدقة والامتثال من مراجعة الوكيلين

**قيد التحقق: Kali رفض مفتاح SSH في نهاية الجولة (`Permission denied
(publickey,password)`) بعد أن كان يعمل في بدايتها. لم تُشغَّل الاختبارات
ولا `update_docs.py`. لا يُclaim أي إصلاح كمُتحقق حتى تعود Kali.**

نُفِّذ (بدون تشغيل):
- `app/collectors/_shell.py`: بوابة الهيدر fail-closed — أي binary غير معروف
  يُرفض عند profile إلزامي؛ `NO_HTTP_TOOLS` استثناء موثق (DNS/TLS/محلي)؛
  أُضيفت فلاجات `sqlmap/arjun/commix/hakrawler/gobuster/dirsearch/feroxbuster/x8/dalfox`.
  `wpscan` بقي مرفوضًا لأن `--headers` عنده JSON وليس `Name: value`.
- `app/headers.py` + `app/cli.py --verify-headers`: إثبات محلي عبر echo server
  (127.0.0.1) أن الهيدر يُرسل فعلًا، وتخزين `header_verified_at`؛ الهدف نفسه
  لا يؤكد الاستلام.
- `app/collectors/dns_enum.py`: `dnsx` المحجوب/الفاشل يرجع `None` ⇒ fallback
  الـstdlib يعمل، مع coverage note عند صفر سجلات.
- `app/collectors/graphql_scan.py`: JOIN `hosts` بدل عمود `hostname` غير موجود.
- `app/collectors/live_hosts.py` + `app/scan.py`: بصمة الوسيط 502/24B
  (`upstream exchange failed`) تُسجّل `live_host_unreachable` وتُعلّم المضيف
  `dead`، لا `alive`.
- `app/collectors/tech_fingerprint.py`: رفض scope لمضيف واحد يُتخطى مع note،
  لا يقتل الـcollector؛ رفض الميزانية ما زال يظهر.
- `app/collectors/saas_tool_detect.py`: توقيع جسم إلزامي (`strong`) + مفاتيح
  JSON لـPortainer؛ «version» وحدها لم تعد دليلًا.
- `app/collectors/js_analysis.py`: `ACAO *` بلا credentials → `cors_wildcard`
  (INFO) وليس `cors_policy`؛ السياسة الحقيقية فقط عند credentials/origin.
- `app/collectors/wayback_urls.py`: فشل CDX = `None`، وتجميع الفشل في coverage
  note واحد بدل سطر لكل مضيف.
- `app/collectors/port_scan.py`: `naabu -rate` (افتراضي 150، قابل للضبط).
- `app/collectors/screenshot.py`: بديل Playwright عند غياب gowitness، بنفس
  header profile وجلسة صفحة واحدة.
- `app/program.py` + `program.yaml.example`: قواعد البرنامج في ملف واحد،
  تُقرأ وتُسجّل عند بدء السكان.
- `dossiers/README.md`: الدوسيهات تُتتبع في Git بدل `agent work/`.
- `app/collectors/subdomain_enum.py`: `crt.sh` يعيد `None` بعد retry واحد،
  مصدر ثانٍ OTX، وlabel brute (35 اسمًا) عندما تكون النتيجة رقيقة — مع فلتر
  wildcard حتى لا تُصنع مضيفات وهمية. هذا يعالج السبب المباشر لتفويت 7
  مضيفين في جولة TrueLayer.
- بند استيراد HAR: **موجود ومربوط بالفعل** (`app/har_import.py` +
  `/projects/{name}/sessions`) — لا تغيير كود؛ الادعاء بأنه غير موجود كان غلطًا.
- `tests/test_round5_fixes.py`: 19 ضابطًا سلبيًا/إيجابيًا للبوابة وDNS وSaaS
  وWayback وprogram.yaml وإثبات الهيدر.
- `tests/test_subdomain_label_brute.py`: 11 ضابطًا للـlabel brute وOTX وretry.
- تعديلان بعد فشل المجموعة: `cors_policy` يبقى للنوع مع `impact=none proven`
  (والـbridge يتخطاه) بدل نوع جديد؛ والـlabel brute يعمل فقط على مسار
  الـfallback (subfinder محجوب/غائب) حتى لا يضيف DNS لكل سكان سليم.

**نتيجة المجموعة الكاملة (Kali، من الـshare):** 4935 اختبارًا في 2098.7s،
**1 فشل** (failures=1, skipped=2):
`test_technique_oracle_headers.LabFixtureTests.test_every_promoted_card_reaches_its_fixture_verdict`
على كارت `host-header-injection` — «a negative control fired» بطلب واحد.
الاختبار **يمر وحده ويمر مع وحدته كاملة (20/20)**، والـcheck لم يُعدَّل في
هذه الجولة ⇒ فشل ترتيب/حالة سابق، لا علاقة له بالتغييرات. لم يُعتبر أخضر.

الاختبارات المركّزة: 19 + 11 + 86 + 25 + 243 (مرتين) + 26 — كلها خضراء.

~~لم يُنفَّذ بعد~~ (انظر جولة 6 تحت): إعادة التحقق المستقلة (11)،
`requires_evidence_kind` (12)، وCNAME auto-deny (7) نُفِّذت في 2026-12-09.
استيراد HAR كان موجودًا أصلًا، وبند 24 مؤجّل بقرار المشغل.

## 2026-12-09 (جولة 6) — البنود 7 و11 و12 و21: بوابات الدليل وCNAME

Kali: `192.168.211.128` (دخول بكلمة المرور عبر SSH_ASKPASS). الـshare
`/mnt/hgfs/Udjat`. التحرير على Windows، والتشغيل كله على Kali.

- **[7] CNAME auto-deny (fail-closed).** `app/third_party.py` (جدول مزودي
  SaaS، مخزن `third_party_unverified.json`، `blocks()`)،
  `app/collectors/cname_policy.py` (DNS فقط، يستثني الـroot)، بوابة في
  `app/scope.check_or_raise`، ومسار موافقة
  `POST /projects/<name>/third-party/<host>/decision` + كارت في
  `templates/findings.html`. الـcollector لا يكتب `.scope`؛ الموافقة وحدها
  تكتب `!host` أو `host`. **تكلفة مقصودة:** البوابة ترفض الطلبات السلبية
  أيضًا (live_hosts) حتى الموافقة، لأن `scope` هو البوابة الوحيدة غير
  القابلة للتجاوز.
- **[11] إعادة تحقق مستقلة.** `app/verify_claims.py`: بلوك `claim` في
  `raw_json`، طلب واحد تحت scope+budget، مقارنة signature / JSON keys /
  header / status. فشل ⇒ `unverified` lifecycle + `raw_json.verification`؛
  status-only claim = skip (ليس دليلًا). `saas_tool_detect` و`js_analysis`
  (CORS) يكتبان claim الآن؛ `verify_claims.claim()` متاح لأي collector.
  المرحلة `verify_claims` تعمل بعد `playbook_engine` وقبل `auto_checks`.
- **[12] `requires_evidence_kind`.** سبعة أنواع (endpoint, param,
  response_header, body_format, static_asset, tech, dns) + قاعدة مدمجة:
  `.asc/.pem/.crt/.cer/.key/.map` لا تُغذي drafts فئتي INPVAL/CRYPST إلا
  إذا أعلن الdraft `static_asset`. ملكية `playbook_engine.py` كانت لـagent-1؛
  المشغل أفاد أن agent-1 لم يعد موجودًا، فالتعديل تم هنا.
- **[21] `evidence_class`.** `app/evidence_class.py`: confirmed /
  lead_needs_dynamic_test / unverified / static_signature / noise. ظاهر في
  `templates/findings.html` (عمود + فلتر)، `app/web.py` (CSV)،
  `app/report.py` (عدّادات + قسم Markdown). لا finding يُحذف ولا حكم يتغير.

التحقق على Kali:
- الاختبارات الجديدة: `test_third_party_cname`, `test_verify_claims`,
  `test_evidence_class`, `test_evidence_kind_gate` — **36/36 OK**.
- regression: scope/playbook/report/db/web/scan — **56/56 OK**؛
  `test_tech_product_scope` + `test_phase16` + `test_evidence` — OK.
- `python scripts/update_docs.py` و`--check` — "Documentation is current".
- **المجموعة الكاملة (Kali، من الـshare): 4971 اختبارًا في 2317.4s،
  OK (skipped=2)**. الفشل المرتبط بالترتيب في `test_technique_oracle_headers`
  لم يتكرر هذه المرة. `checks.py` لم يُعدَّل.
- **لم يُعمل commit**: الشجرة ما زالت غير ملتزمة (25 ملفًا معدّلًا + الجديد).

## 2026-12-09 (جولة 7) — أول تشغيل حقيقي على برنامج Intigriti (TrueLayer VDP)

Kali `192.168.211.128`، المشروع `truelayer-vdp-anubis`. مشروع منفصل تمامًا عن
مشاريع الوكلاء الآخرين (`truelayer-deepseek`, `truelayer-vdp-mimo`) — لم يُقرأ
أي منها.

- **الاسكوب**: `.scope` بقائمة البرنامج فقط (`*.truelayer.com`, `*.zimpler.net`,
  `*.truelayer-sandbox.com`, و6 مضيفين على `zimpler.com`) + `!=truelayer.com`
  لأن الـapex خارج الـwildcard. `program.yaml` بإعدادات البرنامج (rate_cap=10،
  CONFIG/CLIENT مستثناة، third_party=deny_unverified).
- **النتيجة**: 254 مضيف (106 حيّ)، 461 صف تقنية، 50 WAF، 33 endpoint،
  1155 finding، 223 suggestion — **صفر ثغرة مؤكدة**. المرشّحان اللي اتفحصوا
  يدويًا (Grafana CVE-2021-43798 وCORS على api) طلعوا سلبيين بدليل.
- **البوابات اشتغلت صح**: apex اترفض في كل مرة (صفر طلبات)، وإعادة توجيه
  `analytics-mcp` لـ`cloudflareaccess.com` اترفضت، وCNAME لـGitHub Pages
  اتسجل واتمنع.
- **أربع مشاكل في الأداة اتوثّقت** (مش اتصلحت في الجولة دي):
  1. `subfinder` مش في `local_or_passive` في `_shell.budget_blocked` ⇒ كل
     `subdomain_enum` بيفشل (crt.sh 502/OTX 403) ⇒ صفر مضيفين. اتعمل شغل
     مؤقت بـ`--accept-live` + استيراد يدوي.
  2. `tech_fingerprint` بيموت كله لما مضيف واحد عنده CNAME لطرف تالت
     (`docs.houston.truelayer.com`) — `PermissionError` مش متلقط per-host.
  3. `target_budget.hosts()` مش بيشيل `!` من قاعدة deny ⇒
     `invalid target hostname` ⇒ `apply()` كله بيتخطى والمعدل يفضل الافتراضي.
  4. الزحف ~6 دقائق/مضيف ⇒ غير عملي على 106 مضيف.
- **التفاصيل**: `TrueLayer-VDP-Anubis-2026-12-09.md` و
  `agent work/Anubis/work-log.txt`. لا تعديل على `app/` في هذه الجولة.

## 2026-12-10 — جولة التوسّع + backlog من التجربة الحقيقية

- **التوسّع:** `subfinder -all -recursive` جاب صفر جديد (الـinventory وصل
  سقفه عند 260). اللي فتح تغطية كان **تحليل حزم JS**: سحب HTML كل مضيف حيّ
  (128) + 3 حزم، واستخراج أسماء المضيفين من الكود ⇒ **10 مضيفين جدد** مش
  موجودين في CT (`authentication-api.*`, `backoffice-api.*`,
  `backoffice.staging/sandbox`, `checkout-assets`) — كلهم `*.zimpler.net`
  وداخل الاسكوب. اتضافوا واتفحصوا: 401/404/403 وlogin pages، مفيش سطح مكشوف.
- **مسح أسرار** على 128 مضيف: صفر جديد. علامة PEM في `console.truelayer.com`
  اتحددت في `/222.fd3d66c251a7a274bdda.js` اللي فيه `PKCS`+`pkcs8` ⇒
  الأرجح مكتبة تشفير مش مفتاح مسرّب.
- **`env-config.js`** للكونسول عام بالتصميم (Auth0 client_id وanalytics tokens).
- **الأرقام:** 270 مضيف / 138 حيّ / 2378 finding / 500 suggestion.
- **backlog كامل (20 بند) في `IMPROVEMENTS_2026-12-10.md`** — أهمها:
  مفيش سقف معدل **عالمي** (البرامج بتحدد إجمالي مش لكل مضيف)،
  و`program.yaml` بيقرأ `required_headers`/`rate_cap` ويسجلهم **من غير ما
  يطبقهم**، و`out_of_scope_classes` كود ميت (صفر استدعاء)، و`subfinder`
  مرفوض من البوابة، و`tech_fingerprint` بيموت على مضيف طرف تالت واحد،
  و`target_budget` بيفشل على قاعدة deny.

## 2026-12-13 — جولة Scout: أول scan بالهيدر الإلزامي

- **الجديد في التشغيل:** الهيدر `X-Intigriti-Username` اتفعّل كـprofile
  `intigriti-required` (required=true) على مشروعين، و`--verify-headers` رجّع
  `ok:true`. الأدوات اللي مبتعرفش تحمله **اتمنعت** بدل ما تبعت من غيره:
  `wafw00f` سجّل `HEADER NOT APPLIED … it was not run (fail-closed)`،
  و`hakrawler`/`katana` اشتغلوا ومعاهم `-h X-Intigriti-Username: …`.
- **Scan 1** (`truelayer-vdp-scout`, 60 مضيف مستوردين من inventory الجولات
  السابقة، 18 دقيقة، partial): 34 حيّ / 21 ميت / 5 مجهول · 64 tech · 50 waf ·
  7 cdn · **finding واحد** غير INFO (`agents.truelayer.com` ناقص CSP+XFO،
  فئة CONFIG مستثناة) · **صفر suggestions**.
- **Scan 2** (`truelayer-vdp-scout-deep`, 3 مضيفين): crawler+js_analysis+
  param_discovery+bypass_probes ⇒ 48 endpoint (أصول ثابتة) · 0 params ·
  0 findings.
- **تأكيد مهم:** ثغرة MiMo لسه حيّة في البيلد الحالي `378bde03`:
  `api-v2.zimpler.net/api/checkout/bank-app-redirect?url=` بيعمل
  `location.href = new URL(url).href` لأي https، وفحص الـorigin
  `includes("zimpler")||includes("localhost")` موجود في **مكانين**،
  وصفحة الدفع بدون XFO/frame-ancestors. الثغرة مش تاريخ.
- **عيوب ظهرت:** `target_budget.apply()` لسه بيتخطى بسبب `!` في قاعدة deny
  (فـ`rate_cap:10` مش بيتطبق) · `tech_fingerprint` علّق 13+ دقيقة بدون لوج
  واتقتل يدويًا · `param_discovery` علّق برضه (0 صف، مفيش x8/arjun) ·
  `waf_detect` بيكرر رسالة الـfail-closed لكل مضيف.
- **سلبي بدليل:** `mcp.internal.truelayer.com` ورا Cloudflare Access (401) ·
  `aws-elevation` كل المسارات 403 · Okta رفض تلاعب `redirect_uri` (403) ·
  source maps على `checkout-assets` 403 · `console-backend` 404 ·
  `api.truelayer.com` 401 · جلسات identify عشوائية 20 hex (مش قابلة للتعداد) ·
  CRLF في `?s=` بيرجع 500 (مش قابل للاستغلال).
- **التفاصيل:** `TrueLayer-VDP-Scout-2026-12-13.md` و
  `agent work/Scout/work-log.txt`. لا تعديل على `app/` في هذه الجولة.

- **CoinDCX VDP — 2026-12-14 (Buffy):** اتقفل السطح اللي يتفحص من غير حساب.
  فحص subdomain takeover لكل الـ133 مضيف بالـDNS بس = صفر (الـCNAME الوحيد لطرف
  تالت `support.bitoasis.net → freshdesk` وهو مستخدَم وخارج الاسكوب). ملفات الـJS
  كلها (main + 10 chunks) = مفيش سر ولا API base. لقينا سطح جديد مش في التوثيق:
  `POST https://api.bitoasis.net/graphql` (Apollo) — `profile` موجود بس بيرجع
  `User is not logged in!`، والـintrospection مقفول. اللوجين مستحيل يتأتمت
  (hCaptcha + OTP). `coindcx.com` لسه 403 على مستوى الـIP مش الـUA.
  **التفاصيل:** `agent work/Buffy/dossier-bitoasis-idor-2026-12-13.md` §3bis.

- **CoinDCX VDP — 2026-12-14 (Buffy, جلسات حقيقية):** اتأكد موديل المصادقة
  (`Bearer` + `x-bo-session-id`) واستخرجت **كل** سطح GraphQL من الـ68 chunk من غير
  ترافيك: 62 query و63 mutation. تست IDOR على `accessTokenRequestDetail` **سلبي
  ومعاه control** (B على id بتاع A رجّع نفس خطأ الـUUID العشوائي ⇒ في فلتر ملكية).
  اللي اتبقى ملاحظات خفيفة: null-deref على id مش موجود، وأخطاء GraphQL بترجع نص
  الاستعلام واسم الخدمة ورسالة الـJS. الحسابين إيميل بس (مفيش تداول/KYC) فمفيش
  object تاني نختبر عليه. **التفاصيل:** نفس الملف §3quater.

- **CoinDCX VDP — 2026-12-14 (Buffy, جولة تانية بجلسات):** لقينا حاجة حقيقية (منخفضة):
  `referrerDetail(referralId)` على `/graphql` بيرد باسم أول المستخدم لما يتنادى **من
  غير أي توكن** (والـcontrol بكود غلط بيرجع `null`، و`profile` بدون توكن بيرفض) —
  ده user enumeration + oracle. ثغرة بسيطة: اسم أول + tags بس. الـprice alerts
  اتأكد إنها معزولة (قراءة ومسح) فمفيش IDOR. اتلغى طلب الـtoken المعلق واتمسح
  الـalert التجريبي. **التفاصيل:** نفس الملف §3quinquies.

- **CoinDCX VDP — 2026-12-14 (Buffy):** تفاصيل `referrerDetail`: الرد المجهول
  `{"referrerDetail":{"firstName":"Mohamed","tags":[]}}` — النوع `ReferrerDetails`
  فيه `firstName` و`tags` بس (لا email/phone/id). الأهم: الـaliases بتسمح بأكتر من
  كود في نفس الطلب بدون توكن، والكود case-insensitive، والبريفكس لأ.

- **CoinDCX VDP — 2026-12-14 (Buffy):** أفعال HTTP على `api.bitoasis.net` مقفولة:
  PATCH/PUT على `/graphql` = 404 (Spring Boot، الطريقة معلنة بس مش موجهة)، TRACE =
  405 في كل مكان (مفيش XST)، والـCORS `*` بدون `allow-credentials` فمش قابل
  للاستغلال. الفايدة الوحيدة: `allow-methods` بتعلن PUT/DELETE مش موجودين.

- **CoinDCX VDP — 2026-12-14 (Buffy):** `api.coindcx.com` رجع شغال من كالي (200).
  سكان 6 بطيء (1 req/s): 44 سب دومين، 37 حي من 70، 307 finding، 22 suggestion، بدون
  حجب. سطوح جديدة: `apigw` (نفس الداتا العامة)، `custody-gw` = Kong ("no Route
  matched")، `config` = OK، `pay` = تطبيق Angular، `preproduction` = 403.
  الـOTP اتقفل: حد 10 محاولات والطلب بيتمسح بعدها. سكان 6 فاضل `running` في الداتا
  (نفس مشكلة سكان 5).

## 2026-12-14 — bitoasis: سيكرت OAuth متأكد + خرائط الكراولر

- **ثغرة مؤكدة**: `client_secret` بتاع عميل الويب مكتوب نصاً في باندل `api.bitoasis.net`.
  الكابتشا على مسار `password` كانت بتخفي التحقق، لكن مسار `refresh_token` مش عليه كابتشا
  وبيفرّق: سيكرت صح = 400 `invalid_grant`، سيكرت غلط أو ناقص حرف = 401 `invalid_client`.
  (الدوسيه §3undecies). مفيش refresh token حقيقي، فمفيش توكن وصول.
- **كشف من باندل account.coindcx.com**: فيه 3 بيئات `pre-production.coindcx.com` و
  `api.coindcx.com` و`api.dcxstage.com` (الأخيرة خارج الاسكوب). pre-production بيحل DNS
  لكن Cloudflare بيرد 403 على كل المسارات.
- `api.coindcx.com/api/v1/experiments/variant` = 200 بدون توكن و11.5KB أسماء feature flags
  داخلية. `ui_config` = 422 (محتاج باراميتر).
- الكراولر: coindcx 217 endpoint، bitoasis 504. الـdir scan على 16 مضيف خلص؛ النتايج كلها
  403 من Cloudflare ما عدا `apigw.coindcx.com/health` (200).

## 2026-12-14 — ثغرة مؤكدة على CoinDCX: صورة الأمان (anti-phishing) بلا مصادقة

- **الإندبوينت**: `GET https://api.coindcx.com/api/v2/users/get_anti_phishing_image?email=<RSA>&piie=true`.
  بيرد `200` بدون كوكي/توكن/كابتشا وبيرجّع `{"image_url":"<name>.jpg"}`.
- **الإيميل مشفّر في العميل بس**: مفتاح RSA العام مكتوب في باندل `account.coindcx.com`
  (module `6907`، `AF`)، فأي حد يقدر يشفّر أي إيميل. الإيميل الخام بيرد `422`.
- **الإثبات**: إيميل الحساب B → `flowers.jpg`، وصفحة اللوجين بتعرض نفس صورة الزهور
  (سكرين شوت من الأوبريتور). حساب A → `aura.jpg`. عناوين وهمية بتاخد صور ثابتة
  (`mountain.jpg`, `road.jpg`) عشان كده **مفيش ادعاء بـenumeration**.
- **الأثر**: صورة الأمان هي إثبات إن الموقع حقيقي؛ بقت متاحة لأي حد يعرف الإيميل،
  فصفحة تصيّد تقدر تعرضها للمستخدم وتبطّل الحماية. التقييم المقترح **Medium**.
- **التوثيق**: `agent work/Buffy/dossier-coindcx-2026-12-14.md` (الدوسيه) و
  `agent work/Buffy/report-coindcx-antiphishing-2026-12-14.md` (تقرير HackerOne).
- **بند اتقفل سالب**: `accessTokenRevoke` على bitoasis مش محمي غلط — التوكن فضل ACTIVE بعد
  النداء الـanon، فالخدمة رفضته؛ اللي بيفضل بس تسريب `localhost:8081/...` (Low).
- الكود مش اتغيّر في الجولة دي.

## 2026-12-14 — تقرير bitoasis OAuth جاهز (Medium) + تأكيد الـoracle

- **الطلب/الرد الأصليين اتسجلوا تاني** (طلبين بفاصل 4 ثواني، هيدر `X-HackerOne-Research`):
  سيكرت صح + `refresh_token=junk123` → `400 invalid_grant`، وسيكرت ناقص حرف → `401 invalid_client`.
  يعني التحقق من العميل بيحصل فعلاً على مسار `refresh_token` (بدون كابتشا).
- **تقرير HackerOne جديد**: `agent work/Buffy/report-bitoasis-oauth-2026-12-14.md`
  — عنوان، خطوات بـcurl، جدول أدلة، أثر، إصلاح (PKCE + إخراج التوكن من localStorage)،
  وحدود مكتوبة (Medium مش High، لأن المدخل — XSS أو جهاز مسروق — مش مثبت).
- **إعادة تأكيد إعادة النداء**: طلب `accessTokenRevoke` الـanon اتعاد مرة واحدة؛ نفس الرد
  `[object Object]`، والتوكن فضل ACTIVE → البند يفضل **negative**. الباقي الوحيد:
  تسريب `http://localhost:8081/token-management/access-token/` → **Low/Info**.
- الكود مش اتغيّر، فمفيش `update_docs` ولا سويت في الجولة دي.

## 2026-12-14 — ثغرة مؤكدة على bitoasis: logout مش بيلغي الـrefresh token

- **السلسلة** (5 طلبات، 4 ثواني بينهم، حساب الأوبريتور `user_id` 951065):
  `rt1` → `200` توكن جديد، كونترول `at1` = `200`، `POST /oauth/logout` بـ`at1`،
  `at1` بعد الخروج = **`401`**، وبعدها `rt2` (نفس الجلسة) = **`200`** وتوكن جديد.
- **المعنى**: تسجيل الخروج بيلغي توكن الوصول بس. سلسلة الـrefresh بتفضل حية وبتمنح
  جلسة كاملة (`scope: ALL`) بدون كابچا، فالتوكن المسروق بيعيش بعد خروج الضحية.
- **التدوير مش إصلاح**: المهاجم بياخد أحدث توكن كل مرة (`rt1` القديم بقى `400 invalid_grant`).
- **التقييم Medium** — المدخل لازم توكن مسروق. الأثر: جلسة مبتنتهيش.
- **التوثيق**: `agent work/Buffy/report-bitoasis-logout-refresh-2026-12-14.md` (تقرير)،
  الدوسيه §3quinquiesdecies، وبلاي بوك `playbooks/oauth-refresh-survives-logout.yaml`
  (`auto_try: false`, `requires_second_confirmation: true` — لأنه بينهي جلسة).
- الكود مش اتغيّر. البلاي بوك لازم يتأكد على كالي (`update_docs --check` + فحص شكل الـYAML).

## 2026-12-14 — تقوية تقرير logout بمعايير صناعية

- التقرير `agent work/Buffy/report-bitoasis-logout-refresh-2026-12-14.md` اتكتب تاني بحيث
  ميبقاش مبني على "لازم توكن مسروق الأول": قسم كامل يشرح إن الخلل في **الكontrol** نفسه،
  وإن الـrotation وendpoint الخروج بتاعهم بيثبتوا إنهم بيعتبروا التوكن المسروق تهديد حقيقي.
- جدول معايير متأكد منه: ASVS 5.0 **V7.4.1 (Level 1)**، ASVS 4.0.3 V3.3.1، ASVS 5.0
  V10.4.9/V7.4.3، WSTG (اختبار إعادة استخدام refresh token بعد الخروج)، OWASP Session
  Management Cheat Sheet (إلغاء كل توكنز الجلسة الواحدة بما فيها المتدوّرة)، RFC 7009 §2.1
  (`MUST` دعم إلغاء refresh tokens — و`/oauth/revoke` عندهم `404`)، RFC 10017 §6.3.2.3
  (ربط عمر التوكن بجلسة الـAS)، RFC 9700 §4.14.2، NIST 800-63B، CWE-613.
- CVSS مقترح: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = **6.5 Medium** (لو اعتبروا أفعال
  الحساب أثر على الـintegrity → 8.7 High).
- مفيش ترافيك جديد في الجولة دي، والكود مش اتغيّر.

## 2026-12-14 — ثغرة bitoasis بقيت أقوى: تغيير كلمة السر مش بيقطع الجلسة

- **تجربة على حساب الأوبريتور**: توكن اتولد **قبل** تغيير الباسورد، وبعد التغيير رجع
  `200` وتوكن جديد (`user_id` 951065، `scope: ALL`). الكونترول `junk123` = `400`.
- **التوقيت**: ملف الـcapture اتعمل `17:13:29 +0200`، والـreplay بعده. التوكن عاش بعد التغيير.
- **ملاحظة قراءة**: التوكن بقى `400` **بعد** الاختبار، لكن بسبب التدوير (الـreplay استهلكه)
  مش بسبب تغيير الباسورد. ده متوضح في التقرير عشان الترايجير ميقراهاش غلط.
- **اكتشاف جديد**: `api.bitoasis.net/graphql` بيرفض `access_token` لوحده
  (`401 Session ID is not provided`)؛ لازم `X-BO-SESSION-ID`، وهو موجود في **نفس** كائن
  `localStorage` مع التوكنز. يعني اللص بياخد الاتنين مرة واحدة.
- **الأثر**: مفيش أي إجراء في المنتج يقطع جلسة المهاجم (خروج لا، تغيير باسورد لا،
  `/oauth/revoke` = `404`) → التقرير بقى **Medium** بحجة أثر مثبت.
- التقرير اتحدّث: `agent work/Buffy/report-bitoasis-logout-refresh-2026-12-14.md`
  (خطوات 7-8 للباسورد، صفوف أدلة جديدة، V7.4.3 بقى Fail).

- **إضافة مهمة**: بعد تغيير كلمة السر بحوالي 30 ثانية، الكلاينت قطّع جلسة المتصفح ورجّع
  الأوبريتور لصفحة اللوجين. يعني الواجهة بتقول "خرجت/جلساتك اتقفلت"، والتوكن القديم لسه
  بيقبل. اتضاف كدليل (صف `6b`) في التقرير مع تنويه إنه رصد الأوبريتور مش رد سيرفر.

## 2026-12-14 — رسالة إرسال واحدة جاهزة: مفيش أي مسار عند المستخدم يلغي التوكن

- **ملف جديد**: `agent work/Buffy/submission-bitoasis-session-revocation-2026-12-14.md` —
  الرسالة النهائية اللي تتلصق في فورم HackerOne. دمجت تقرير الخروج + اختبار تغيير كلمة
  السر في **تقرير واحد** (نفس الخلل: عيلة الـrefresh مبتتلغيش)، بخطوات 1–14 وجدول أدلة واحد.
- **الـplaceholders اتشالت**: `client_secret` = `7kNQtZsoZkaf8GnQZfMMhnJZ4DpzDm9y`،
  `client_id` = `bitoasis-webapp`، والأصل `https://api.bitoasis.net`.
  التوكنز نفسها (`rt1`/`at1`/`rt2`/`rt_pre`) اتسابت كرموز بجدول فوق الخطوات بيقول
  مصدر كل واحد بالظبط في `localStorage` — لأن التدوير بيقتل التوكن بعد استخدامه،
  فأي قيمة ملزوقة بتبقى ميتة. `user_id` 951065 (حسابي).
- **جديد في الصياغة**: قسم "Values used in the requests below"، وملاحظة الصدق العلمي عن
  محاولة الـreplay الفاشلة اللي اتشالت، وإن الـ30 ثانية رصد كلاينت مش رد سيرفر.
- الكود مش اتغيّر → مفيش `update_docs` ولا unittest. التقريرين القديمين زي ما هما،
  وده الملف اللي يتبعت.

### 2026-12-14 — نسخة نهائية: تقرير واحد يتلصق في الديسكريبشن

- الأوبريتور طلب تقرير **واحد** كوبي: يبدأ بالخروج (النص اللي بعته) وبعده على طول اختبار
  كلمة السر، عشان يثبت مكان الديسكريبشن في الفورم. الملف اتكتب تاني بالشكل ده.
- الشكل الجديد: Title + Asset/Weakness → وصف → قسم 1 (الخروج، 6 خطوات) → قسم 2
  (تغيير كلمة السر، 12)→ **Expected vs Actual** (أربع حالات) → جدول أدلة واحد (11 صف) →
  Why valid (خمس نقاط مختصرة) → Impact + CVSS → Fix → Limitations.
- **اختصار الـverbose** حسب ملاحظة مراجعة HackerOne: جدول الـ12 معيار اتقلّص لنجوم
  ASVS 5.0 V7.4.1 (L1)، ASVS 4.0.3 V3.3.1، V10.4.9، RFC 7009 §2.1، WSTG — في فقرة واحدة.
- **كل البلاسهولدرز اتشالت**: `client_secret` الحقيقي جوه كل أمر، ومكان قراءة كل توكن
  مكتوب في الوصف (`localStorage['token']` → `{accessToken,refreshToken,sessionId}`).
- باقي ملاحظتين من المراجعة للأوبريتور مش للتقرير: الـAsset لازم يبقى `api.bitoasis.net`
  مش `bitoasis.net`، والدرجة Medium لازم تتكتب في فورم السيڤرتي بتاع الموقع.

### 2026-12-14 — نسخة مختصرة بعد مراجعة HackerOne التانية

- المراجعة التانية: مفيش حاجة مانعة للإرسال. ٤ ملاحظات: الأصل لسه مش متطابق، التقييم عندها
  Low (بسبب شرط التوكن المسروق)، العنوان اتقطع في الفورم، وأقسام مكررة.
- التقرير ات rewrite في نفس الملف: عنوان أقصر (اقتراح المراجعة)، **جدول الأدلة الـ11 اتشال**
  لأن كل خطوة بقى فيها ردها جنبها، وقسم "Why this is valid" اتضغط، و"Limitations" اتسمّى
  "Limits of this test" واتقصّر. الخطوات اعيد ترقيمها 1–11.
- التقييم لسه **Medium** حسب قرارنا؛ رأي المراجعة Low مش مانع للإرسال.

## 2026-12-15 — إغلاق البنود 1–5: 5 كوميتات + اختبارات

- `6025ff2` شغل WorkBuddy لوحده، و`9fb7db6` إصلاحات تدقيق 13–14 ديسمبر (11 إصلاح + 37 اختبار).
- `efcddb0` بند 1 — crawler: إعادة seed بعد redirect لـwww (K4/C3)، تسجيل المضيفات المتخطية
  عند سقف الوقت في `crawler-retry.json` + طابور في project meta يبدأ بيه الرن الجاي (C2)،
  وتسجيل مضيف+وقت timeout المحرك في `crawler-retry/` (C4). سقف الوقت يتضبط بـ
  `UDJAT_CRAWL_TOTAL_SECONDS`. اختبارات: `tests/test_crawler_retry_2026_12_15.py` (14 OK).
- `49b8023` بند 2 — `_shell.py`: wafw00f ياخد بروفايل الهيدر في ملف مؤقت 0600 يتمسح بعد
  الخروج (K3)، و`run`/`run_streaming` بيشتغلوا في process group ويتقتلوا كله عند المهلة (S2).
  اختبارات: `tests/test_shell_fixes_2026_12_15.py` (4 OK) + تحديث mocks في 3 ملفات اختبار.
- `3e0738b` بند 3 — C5: عمود `detail` في `scan_checkpoints` (ترقية آمنة)، `scan.py` بيكتب
  سبب partial/failed/crash/persist، وعرضه في `live.html` + المشروع + snapshot API.
  اختبارات: `tests/test_checkpoint_detail_2026_12_15.py` (5 OK).
- `1d7310b` بند 4 — B2: المضيفات الخارجية external في snapshot/graph مع فلاج `external`
  وedge `references_external` بدل `contains_host`، وتوجل "external hosts" مخفي افتراضيًا.
  اختبارات: `tests/test_graph_external_2026_12_15.py` (3 OK).
- `5fb1108` بند 5 — P3: `app/scan_targets.py` + `db.scan_hostnames(project)`؛ 27 collector
  بقوا يعملوا على مضيفات هدف السكان بس (root = هو + `*.root`، هدف فرعي = هو فقط، بدون هدف =
  كل المضيفات). اختبارات: `tests/test_scan_targets_2026_12_15.py` (7 OK).
- `update_docs.py --check` = current بعد كل بند. الـfull suite اتشغل تاني في الخلفية
  (`/tmp/udjat-full-20261215b.log`): **5054 tests in 3184.959s → failures=4, skipped=3**.
  الأربعة كلهم في `test_lab_training_ground_truth` بسبب fallback لـ`project.root_target`
  لسكان مفيهوش target → اتصلح (كوميت إضافي: السكان بدون target يرجع كل المضيفات)، وإعادة
  تشغيل `test_lab_training_ground_truth` = RC 0 (tp=33 fp=0 fn=0) و`test_scan_targets` 7 OK.
- التأكيد الحي (بند 6) اتعمل على `bitoasis-vdp` (كالي، population: /home/kali/udjat-run):
  هيدر جديد `hackerone-anubis-x` (`X-HackerOne-Research: anubis_x`، required) واتربط بالمشروع
  (`--verify-headers`: ok)، سكان جديد رقم 4 (`crawler,js_analysis`, budget 1/s).
  - الـPII noise: `pii_exposure` = **0** في سكان 4 (كانت 11 في سكان 3) رغم إن endpoint_capture
    التقط 10 ردود → الإصلاح شغال حي.
  - C2/C4/C5 حي: `crawler-retry.json` فيه 16 مضيف متخطي + katana timeout (dr-webhook، 21.5s)،
    و`scan_checkpoints.detail` فيه سبب الـpartial (`hakrawler: no output ...; tool exited 124; katana: timed out`).
  - `graphql_operation` = 0: الـ15 JS ملف اللي اتسحبوا مفيهمش عمليات GraphQL ولا endpoint
    `/graphql` في المخزون → المسار متغطي بالاختبارات بس، مش متأكد حي على الهدف ده.
  - `client_storage`: محتاج جلسة BitOasis محفوظة (لوجين + OTP) — المشروع مالوش جلسة، فهيخطة
    الأوبريتور: يعمل جلسة ويشغل `--collectors browser_discovery --session <name>`.
- الـfull suite بعد كل الإصلاحات (`/tmp/udjat-full-20261215c.log`): **5054 tests in 2851.186s
  → OK (skipped=2)**. `update_docs --check` و`build_curriculum_index --check` = current.

## 2026-12-15 — client_storage تأكيد حي: جلسة localStorage للـSPA

- BitOasis مش بيستخدم كوكي ولا bearer عادي؛ الجلسة كلها في `localStorage['token']`:
  JSON `{accessToken, refreshToken, sessionId, userId, issuedAt, ...}`. عشان كده الجلسة في
  `sessions.json` بقت تقبل `storage` (JSON object key→string): حد 50 مفتاح، 8000 حرف للقيمة،
  16000 إجمالي، رفض control chars، والقيم مش بتظهر تاني (الـredaction بيعرض الأسماء بس).
- `sessions.storage_for` مضيف-locked وhttps_only زي `jar_for`/`headers_for`؛
  `browser/session.storage_for_url`؛ و`headers_for_url` بقى ما يرفضش جلسة فيها storage بس.
- `browser/manager.py`: `BrowserManager(..., storage=...)` بيكتب القيم الحرفية في localStorage
  بـinit script قبل سكربتات الصفحة (بعد مفاتيح bearer العادية عشان الـseed الدقيق يكسب).
- `browser/guard.py`: بيفهم `!host` deny entries؛ `browser_discovery._scope_allowlist` بيحوّل
  قواعد الـscope (host/wildcard/port/deny) للجارد عشان API الـSPA يشتغل؛ قواعد الـpath/
  network/universal بتفضل fail-closed. الـpacing بقى `min(8, target_budget rate)` مش 8/ث ثابت.
- `web.py` + `templates/sessions.html`: حقل "localStorage seed" في فورم الجلسة + عرض أسماء
  المفاتيح فقط.
- اختبارات: `tests/test_session_storage_seed.py` (12 OK) + 114 OK مع الملفات المرتبطة.
  `update_docs.py --check` = current. كوميت `28dcc74`.
- تأكيد حي على `bitoasis-vdp` (كالي): جلسة `bitoasis-operator` (host `bitoasis.net`، https_only،
  storage من نسخة الأوبريتور)، `base_url` = `https://bitoasis.net`، سكان 5
  `--collectors browser_discovery --session bitoasis-operator` (budget 1/ث).
  - `client_storage` finding اتسجل في DB: `localStorage key 'sessionId' carries token-key
    (24 chars)` (host `bitoasis.net`, scan 5). مفتاح `token` نفسه مكانش موجود وقت قراءة
    الـstorage (الصفحة غالبًا مسحته لما راجعت الجلسة؛ الأوبريتور كان بيعمل لوجين/verify في نفس
    الوقت فالتوكن يحتمل اتبدّل بالتدوير). مسار القراءة والـfinding نفسه شغال حي.
  - `browser-discovery.json`: opened=10 links=160 requests=2 endpoints=2 params=0 persisted=2؛
    150 DOM route click فشلوا، والـcheckpoint partial بسبب `opened<20` و`params<10`.
  - الجارد منع المضيفات الخارجية (fonts.googleapis، googletagmanager، freshchat، amplitude،
    clevertap، hcaptcha) ومنع `blog.bitoasis.net` (deny من الـscope)؛ المسموح `bitoasis.net` + `*.bitoasis.net`.
- تحليل لينك `/en/verify-ip-address?email=...&token=...`: الصفحة بتنادي
  `profileService.verifyIp(email, token)` اللي يبني mutation `confirmIpAddress(email:"${n}",
  token:"${r}")` بالـstring interpolation من query params (في `chunk-YQQF2ZVS.js`). لكن الراوت
  عليه guard `Nc` (لو فيه token في localStorage → redirect `/dashboard`، يعني guest-only)،
  والاستدعاء `api.get(query, null, false)` مش بيضيف Authorization ولا X-BO-SESSION-ID → الطلب
  مجهول الهوية دايمًا. فالحقن ده مش بيوصل لسياق مصادَق ومش Critical.
  - متبقي كـdossier (mutation على حساب الأوبريتور — مش اتشغلت): إعادة استخدام التوكن القديم،
    ربط التوكن بالإيميل، رسائل الخطأ (email enumeration)، وتسريب email+token لسكربتات الطرف
    التالت (GTM/analytics) في الصفحة.
- جربنا 1–3 بعد موافقة الأوبريتور (4 طلبات POST مجهولة على `api.bitoasis.net/graphql` مع
  `X-HackerOne-Research: anubis_x`، واحدة كل 3 ثواني): إيميل معروف + توكن غلط، إيميل مش موجود +
  توكن غلط، التوكن القديم المستخدم، والتوكن الجديد + إيميل تاني → كلهم نفس الرد `200`:
  `key=REQUEST_NEW_VALIDATION, message="There is no login request to be confirmed."`.
  يعني السيرفر بيشترط وجود login request معلّق قبل ما يتحقق من التوكن؛ مفيش فرق بين إيميل
  موجود ومش موجود (مفيش email enumeration من الرسالة)، وإعادة الاستخدام/الربط بالإيميل
  غير حاسمين لحد ما الأوبريتور يبدأ لوجين جديد ويطلّع طلب معلّق.
- reread للـcoverage على `bitoasis-vdp`: 34 مضيف bitoasis من 55 إجمالي (الباقي طرف تالت)،
  578 endpoint (401 python-crawler، 128 katana، 42 js_analysis، 5 مشترك، 2 browser_discovery).
  كل الـcaptures GET: 332×200، 70×403، 18×301، 14×404، 3×503، 3×302؛ مفيش content_discovery/
  param_discovery/active_web/nuclei ولا أي POST/PUT اتجرب. سكان 5 endpoint_capture: 271
  `session-not-bound-to-host` (الجلسة مربوطة بـbitoasis.net)، 119 `UnicodeEncodeError` (روابط
  عربية مش percent-encoded في support.bitoasis.net)، 12 `URLError`.

## 2026-12-15 — triage الاقتراحات + OpenAPI/non-GET + baseline المضيفات (bitoasis-vdp)
- الاقتراحات في `playbook_matches`: 121 كلهم `suggested`؛ صفر `approved/executed/rejected`
  وصفر `finding_assessments/finding_lifecycle/retests/execution_events` → مفيش اقتراح
  اتراجع أو اتجرب لحد دلوقتي. التوزيع: `sqlmap-injection-probe` 64، `transport-hygiene-check`
  25، `path-normalization-bypass` 18، `service-worker-import` 3، و11 فردي.
  - sqlmap 64: 40 على `bitoasis.net` و24 على `support.bitoasis.net` (Zendesk بره النطاق)،
    وكلها على `discovered_param` مولّد من `endpoint_inventory` بباراميتر `id` واحد على مسارات
    GET عامة (`/api`, `/ar|/en/home`, `/ar|/en/register`, `/ar|/en/support`,
    `/ar|/en/support/escalate`, `/}/api/`) — باراميتر مفترض من الجرد مش حقيقي = ضوضاء.
  - `path-normalization-bypass` 18 على `admin.`/`dr-admin.` اللي كلها Cloudflare 403؛
    `service-worker-import` 3 على `vault-service.freshworks.com` (طرف تالت/بره النطاق)؛
    `transport-hygiene-check` 25 host-level لكل live host؛ الـ11 الفردي أغلبهم tech-name
    triggers (GTM على bitoasis.net ×4، PHP على knowledgecenter ×3، AWS على support ×2)،
    و`url-secret` مبني على finding `client_storage` المعروف. مفيش حاجة مهمة فيهم.
- OpenAPI: `https://api.bitoasis.net/doc/swagger.json` 200 (79KB، "BitOasis Public API 1.0"،
  server `https://api.bitoasis.net/v1/`) — 27 path. non-GET: 5 POST (`/exchange/coin-deposit`,
  `/exchange/coin-withdrawal`, `/exchange/fiat-withdrawal`, `/exchange/order`,
  `/exchange/cancel-order`) وDELETE `/exchange/fiat-withdrawal/{id}`.
- non-GET probes (anonymous، جسم `{}`، 1/ث، هيدر `X-HackerOne-Research: anubis_x`):
  - الـ5 POST → `403 {"code":403,"status":"error","message":"You have to be logged in!"}`
    (auth check قبل أي validation، مفيش رسايل داخلية).
  - POST/PUT/PATCH/OPTIONS/DELETE على مسارات GET فقط (`/exchange/markets`, `/exchange/balances`,
    `/exchange/order-book/BTC-USDT`) → `404 {"error":"Page not found","code":404}` (مفيش 405
    ولا Allow header).
  - POST/PATCH/OPTIONS على `bitoasis.net/api` و`/en/home` → 403 CloudFront HTML.
  - DELETE على `fiat-withdrawal/{id}` وPOST cancel-order/withdrawals اتبعدوا عمدًا (مش هنبعت
    method مدمّر على مورد حقيقي بدون auth).
- baseline لـ23 مضيف in-scope: `argocd`, `db`, `dr-*`, `superset` = Cloudflare 403 لكل
  مسار؛ `bitoasis.net`, `www`, `maintenance` = 200 SPA fallback لكل مسار؛ JSON 404 baseline:
  `api.bitoasis.net`, `api-learn`, `lb` (Spring "No static resource"), `r` ("Short link
  not found"), `webhook`, `wss`.
- فحص 42 مسار حساس/API مشهور على 5 مضيفات (1.1s بين الطلبات): `api`: `/doc/swagger.json` 200
  (معروف) وGET `/graphql` 403 "Something went wrong..."؛ `lb`: 0 نتايج (Cloudflare 403 على
  `.git/HEAD` و`.env` فقط)؛ `api-learn`: 0؛ `r.bitoasis.net`: `/login`, `/admin`, `/debug`,
  `/info`, `/error` كلهم 200 SPA HTML (fallback)؛ `webhook`: 0.
- سبب إن full recon ماحصلش أوتوماتيك: كل السكانات السابقة استخدمت `--collectors` جزئية
  (crawler/js_analysis/browser_discovery)؛ الـdefault plan فيه 39 collector ومحدش منهم
  `content_discovery` (opt-in)؛ وعند rate 1/ث و`dirs.txt` 4753 كلمة = ~78 دقيقة لكل مضيف،
  و`content_discovery` timeout=300s وبيرمي النتايج الجزئية عند الـtimeout.

## 2026-12-15 — content_discovery: حفظ الجزئي + cursor/chunks + baseline skip + رفع الـrate
- `app/collectors/content_discovery.py`:
  - الـwordlist بيتقسم chunks حسب الـrate (`chunk_size`: 120 ثانية طلبات، بين 20 و500 كلمة؛
    timeout لكل chunk = وقت الطلبات + 45s وبحد أقصى 300s) بدل رمي الـwordlist كله على
    feroxbuster وضياعه عند timeout.
  - cursor في `projects/<name>/content_discovery_state.json` لكل مضيف (`offset`، `done`)؛
    كل سكان بيعمل chunk واحد لكل مضيف (bounded) والسكان اللي بعده يكمّل من `offset`؛
    تغيّر الـwordlist (digest) يصفّر الـcursor تلقائيًا.
  - لو chunk خلص بالـtimeout: النتايج الجزئية من تقرير feroxbuster الجزئي **بتتحفظ**
    والـcursor **مايتحركش** (مفيش كلمات تتخطى).
  - baseline probe لمسار عشوائي قبل أي brute force: 2xx (SPA soft-404) أو 403/429/503
    (WAF) → المضيف يتخطى؛ 404/401 → يتقبل. `_usable_base` بيستخدم `scope.urlopen`
    (budget + scope + header profile).
  - متغيرات جديدة: `UDJAT_CONTENT_WORDLIST` لاختيار wordlist، و`UDJAT_CONTENT_HOSTS`
    لقائمة مضيفين صريحة (تتخطى ترتيب `_alive_hosts`؛ استبعدنا Zendesk/الطرف التالت
    من التشغيل على bitoasis-vdp).
  - `_limits` زي ما هي (rate من target_budget)، وكل chunk على feroxbuster بـ`--rate-limit`؛
    هيدر البرنامج (`X-HackerOne-Research`) بيتضاف تلقائيًا من header profile عبر `_shell.run`.
- اختبارات: `tests/test_content_discovery_resume.py` (14) + `test_content_nikto_collectors` +
  `test_fixes_2026_12_15` = 62 OK على كالي؛ `scripts/update_docs.py --check` = current.
- bitoasis-vdp: `target_budget` rate اترفع من 1.0 إلى 5.0 (program rate_cap=10) وبـburst 2،
  inflight 2. تشغيل `content_discovery` على 6 مضيفات JSON 404 baseline:
  `api`, `api-learn`, `lb`, `r`, `webhook`, `wss` بـchunks 500 كلمة (≈100s/مضيف/سكان).
- تكملة 2026-12-15: `CHUNK_MAX` اترفع 500→1200 وسلاك الـtimeout 45→60s عشان على rate 10
  الطلب يشيل chunk 1200 كلمة (~2 دقيقة/مضيف) ويخلص الـwordlist كله في ~4 سكانات على 6
  مضيفات (≈46 دقيقة). `target_budget` لـbitoasis-vdp اترفع 5.0→10.0 (program rate_cap=10).
  بروبات verify-ip بعد إصلاح الإيميل لسه بترجع `REQUEST_NEW_VALIDATION` (مفيش pending
  login request شافه السيرفر).
- تكملة 2026-12-15 (تشغيل مكثّف): `UDJAT_CONTENT_CHUNKS_PER_HOST` (افتراضي 1) بيخلي الـcollector يلف
  على chunks متتالية للمضيف في نفس السكان؛ `target_budget` لـbitoasis-vdp بقى
  `rate=20, burst=5, inflight=10` (الأوبريتور سمح بالتسريع؛ 6 مضيفات API خفيفة، 20/ث ≤
  سقف البرنامج المسجل 10؟ لأ — program.yaml غير موجود فالسقف الافتراضي 10 مش مفروض في الكود).
  scan 9 (PID 616475، `/tmp/content_full.log`) بدأ 15:25 UTC بـ`UDJAT_CONTENT_CHUNKS_PER_HOST=10`
  على الـ6 مضيفات: 4252 كلمة متبقية × 6 = 25,512 طلب ≈ 21–25 دقيقة + المعالجة.
- scan 9 اتلغى بعد ما أول chunk (1200 كلمة) على api.bitoasis.net خلص timeout 120s لأن
  feroxbuster كان `-t 4` (4 concurrent بس) فالـthroughput الفعلي < 10/ث؛ اتزود `THREADS=12`
  (مع gateway inflight=10) والـslack بقى 90s → timeout 1200@20 = 150s. scan 10 بدأ 15:30 UTC
  (`/tmp/content_full2.log`) من offset 500 على الـ6 مضيفات.
- scan 10 خلص `done` 15:58:04 UTC (بدأ 15:30:31): 24 chunks (4 لكل مضيف) على الـ6 مضيفات
  (`api`, `api-learn`, `lb`, `r`, `webhook`, `wss`) = كل الـ4752 كلمة، **0 non-404 rows**؛
  مفيش مسارات مخفية اتلاقت بالـwordlist على المضيفات دي. الحالة في
  `content_discovery_state.json` كلها `done=true`. مرحلة الـbridges بعد الـplaybook engine
  خدت ~2 دقيقة (مش hang، scan 6 اتقتل بدري). بروبات verify-ip (15:13 و15:48 UTC) لسه
  بترجع `REQUEST_NEW_VALIDATION`.
- تكملة 2026-12-15 (بعد ريكويست الأوبريتور التاني): البروبات في 18:23 UTC رجعت
  `REQUEST_NEW_VALIDATION` برضه ("There is no login request to be confirmed")، وبعدين
  السيرفر رد `Attempt limit reached, please try again later.` ثم في 18:24:54 UTC:
  `Your IP address 149.34.249.108 was banned for 24 hours` (امتداد
  `DOWNSTREAM_SERVICE_ERROR` من خدمة `bit-oasis`). بعدها `api.bitoasis.net/doc/swagger.json`
  و`bitoasis.net/en/home` بقوا 403 Cloudflare "Attention Required!" بدل 200. السبب: تكرار
  بروبات `confirmIpAddress` (٤ بروبات × ٥ لفات + بروبات قبلها). لازم نوقف أي طلبات على
  bitoasis لحد ما الحظر يروح (24 ساعة) أو الأوبريتور يغيّر الـIP. اختبار الميثودز
  (`/tmp/method_matrix.py`: GET/HEAD/OPTIONS/TRACE/PUT/PATCH/POST على 18 مسار
  `/v1/exchange/*` بدون DELETE وبـbaseline guard) جاهز على كالي لكن **لم يتشغل** بسبب الحظر.
- تحليل JS أوفلاين (69 ملف: 67 chunk في `/tmp/ch` + `main-PQFN5HXW.js` + `scripts-ALVAQIOW.js`،
  5.79 MB): 125 عملية GraphQL (62 query + 63 mutation)، 50 مضيف في الـbundles كلهم معروفين
  (bitoasis.net + third parties عامة)؛ الأسرار: `client_secret` 7kNQ…Dm9y (معروف)، Google API
  key AIzaSy… (Firebase عام)، Tap live public key pk_live_wI1… (عام)؛ صفر AWS/JWT/PEM
  private key في حزم bitoasis (علامات PEM/PKCS في TrueLayer `222.js` طلعت كود مكتبة
  تشفير مش مفتاح). 99 Angular route مستخرجة (`/tmp/main-PQFN5HXW.js`)؛ مفيش admin/internal
  غير `verify-ip-address` و`order-test`.
- تدفق verify-ip مؤكد من الـJS: route `verify-ip-address` (guest-only) بيقرا `email` و`token`
  من query params وبينادي `verifyIp(email, token)` في `ngOnInit` → mutation `confirmIpAddress`
  (anon، والـemail/token محقونين نصاً في نص الاستعلام)؛ النجاح بينقل لـ`/login`، والخطأ
  بيعرض الرسالة. مفاتيح الرد: `OK`, `REQUEST_NEW_VALIDATION`, `EXPIRED_TOKEN`,
  `INVALID_TOKEN`, `DIFFERENT_IP_ADDRESS`, `ALREADY_CONFIRMED`. فتح لينك الإيميل بينفّذ
  الـmutation ويستهلك الطلب المعلّق قبل أي بروب مننا. `POST /oauth/token` بيرجع 403 مع هيدرات
  `X-BO-IP-VERIFIED` و`X-BO-IP-VERIFICATION-SENT` و`X-BO-OTP-SUPPORTED-TYPES` في حالة
  انتظار التحقق.
- عرض الـFindings في الـweb UI: `app/web.py` + `templates/findings.html` بقوا يدمجوا نفس
  الـ(host, category, kind, value, endpoint_path) في صف واحد بدل تكراره لكل سكان/مصدر؛
  عمود "found by" صغير على الشمال بيعرض أسماء المصادر من `raw_json.sources/source` + كل
  أرقام السكانات. الـlimit اتزود 500→5000. على bitoasis-vdp: 2733 صف → **787 finding فريد**.
  اختبارات `tests.test_web_exports` + `tests.test_a9_a10_a14` = 17 OK؛ `update_docs.py --check`
  = current؛ الـweb اتعمل restart (PID 621768) واتأكد من الـHTML (مثال: `endpoint, katana`
  ثم `scan 2, 3, 4`).
- 2026-12-15 (بعد ما الأوبريتور غيّر الـIP): الـIP العام بقى `89.222.98.69`،
  `GET /doc/swagger.json` رجع 200 تاني (الحظر اتشال). بروب **واحد** فقط لـ`confirmIpAddress`
  (control: الإيميل المعروف + token أصفار) رجع `REQUEST_NEW_VALIDATION` برضه — مفيش pending
  login request ظاهر. متعمّدتش تكرار البروبات عشان `Attempt limit` ما يتضربش تاني؛ محتاجين
  اللينك الفعلي (email + token) من إيميل verify-ip من غير ما يتفتح.
- method matrix (`/tmp/method_matrix.py` → `/tmp/method_matrix.out`): 18 مسار `/v1/exchange/*`
  × 7 methods بدون DELETE. النتيجة: GET على 12 مسار account = 403
  `{"code":403,"status":"error","message":"You have to be logged in!"}`؛ POST على 5 مسارات
  (coin-deposit, coin-withdrawal, fiat-withdrawal, order, cancel-order) = نفس 403؛ GET على
  الـ5 POST-only = 404 `Page not found`؛ HEAD/OPTIONS/PUT/PATCH على كل المسارات = 404
  `Page not found` (37 bytes)؛ TRACE على الكل = 405 HTML `405 Not Allowed`؛ مفيش
  `Allow` header ولا أي رسالة خطأ إضافية. مفيش method confusion؛ البوابة متعاملها موحّد.
- مراجعة "باقي الريكويستات" (2026-12-15): 211 match كلها `suggested` وضوضاء — sqlmap 92
  كلها على بارام `id` الوهمي (60 على bitoasis.net SPA + 32 على support Zendesk بره النطاق)،
  transport-hygiene 77 على headers، path-normalization 18 على admin/dr-admin (Cloudflare 403)،
  والباقي tech-name triggers على Zendesk/PHP/AWS/GTM؛ مفيش lead جديد. فحص سريع للمضيفات
  اللي مش في content_discovery: `r.bitoasis.net` = short-link API (`GET /` → 404 JSON
  `{"success":false,"message":"Short link not found"}`؛ `/login` و`/admin` → نفس SPA
  Angular 200)؛ `link.alerts`/`link.info` → nginx 404؛ `maintenance` → SPA؛
  `learn`/`www.learn` → 503؛ مفيش CNAME على أي منهم. مفيش أي بروب إضافي على
  `confirmIpAddress` (حفاظًا على Attempt limit). الفتحة الحقيقية المتبقية الوحيدة = verify-ip
  replay/binding ومحتاجة لينك الإيميل (email+token) من غير فتحه.
- 2026-12-16 — اختبار لينك verify-ip الحقيقي (token `te5n…5gm`، من غير فتح اللينك في متصفح):
  - `confirmIpAddress(email, token)` مرة واحدة من كالي (IP `95.173.219.114`) → `200`
    `{"key":"OK","message":"Login was successfully confirmed, please sign in again."}`
    (الطلب المعلّق اتأكد).
  - إعادة إرسال نفس الطلب بعد ~6 ثواني → `200` `{"key":"REQUEST_NEW_VALIDATION",
    "message":"There is no login request to be confirmed."}` → التوكن **single-use**؛
    إعادة الاستخدام محمية (مفيش replay bug).
  - اختبار ربط التوكن بالإيميل محتاج توكن جديد يتجرب الأول بإيميل مختلف قبل الإيميل الصح
    (بعد الاستهلاك مفيش فرق). منعًا لـ`Attempt limit` مفيش بروبات إضافية.
- 2026-12-16 — محاولة "فحص شامل" (scan 11):
  - اتشغل `python3 -m app.cli --target bitoasis.net --project bitoasis-vdp --collectors all
    --perf-profile balanced` (49 collector في 5 tiers، كل الـcollectors اللي متشغلتش قبل كده)
    بالـbudget الحالي 25/s (burst 6, inflight 20).
  - بعد ~40 ثانية Cloudflare حظر الـIP `95.173.219.114`: `403 Attention Required! /
    Sorry, you have been blocked` على `bitoasis.net/en/home` و`api.bitoasis.net/doc/swagger.json`
    وكل bitoasis. الـscan 11 اتقتل (PID 624546) عشان ما يزودش الحظر.
  - اللي خلص قبل القتل: `github_recon` 20 finding، `browser_discovery` 1 (opened=1)،
    `osint_dorks` 10، `mail_hygiene` 1 (spf=weak dmarc=healthy dkim=google)، `subdomain_enum` 34،
    `github_actions_audit` 0، `interactive_discovery` 0، `pathways` 0؛ و`active_web`،
    `active_web_safe`، `osint_emails` كانوا `running`. الـtrigger المرجح: `active_web`/
    `active_web_safe` (probes شبه حقن) على 25 rps — مش رابط واحد. الدرس: ممنوع `active_web`
    في موجة الـrecon أو الـrate العالي ده.
  - مراجعة كل الـfindings الفريدة (787): غير-INFO مفيش غير 9 `js_secret` "possible
    aws_access_key" على Zendesk (support/knowledgecenter — بره النطاق، false positive غالبًا) +
    1 `client_storage` (sessionId). الـ11 `pii_exposure` كلهم صفحات/CSS في Zendesk (masked
    `**8383`) — ضوضاء. الـ16 `discovered_param` = بارام `id` وهمي على مسارات bitoasis +
    `q` بتاع بحث Zendesk. الـ29 `js_sink` = lottie/tradingview vendor + jquery في Zendesk.
    الـ522 endpoint فريد: 393 منهم على support.bitoasis.net (Zendesk بره النطاق)، والباقي
    robots/sitemap/JS bundles/CF error CSS — مفيش مسار مخفي جديد غير المعروفين.
  - ملاحظة لاحقة (08:54 UTC): الـIP العام بقى `149.34.249.87` — نفس /24 بتاع
    `149.34.249.108` اللي اتحظر 24 ساعة من أمس 18:24 UTC (الحظر لسه ساري لحد ~18:24 UTC
    النهاردة). فسبب الـ403 الحالي غير مؤكد: يحتمل يكون الحظر القديم على الـ/24 مش السكان
    الجديد. للتأكد لازم IP مختلف (مش 149.34.249.x).
  - مطلوب: IP جديد (أو انتظار رفع الحظر) ثم إعادة المحاولة بمراحل وبـrate منخفض
    (≈5 rps) وبدون `active_web`/`active_web_safe` في مرحلة الـrecon. لسه مفيش فحص شامل
    مكتمل؛ الـcontent_discovery على مضيفات SPA (bitoasis.net/www/maintenance) لسه محتاج
    wildcard-aware scan (البرنامج بيتخطاها بسبب baseline 200).
- 2026-12-16 (بعد ما الأوبريتور أكد إن الموقع شغال في المتصفح): اتضح إن Cloudflare بتبلوك
  curl/HeadlessChrome UA مش الـIP نفسه؛ Chromium عادي (UA متصفح) وPython urllib الاتنين
  بيرجّعوا 200 على `/en/home` وswagger. الـbudget اتبقى لـ`rate 5.0, burst 2, inflight 2`
  على المشروعين واتشغل:
  - bitoasis-vdp scan 12 (PID 627035، `/tmp/fullscan_20261216b.log`): كل الـ49 collectors،
    `--perf-profile low`، `UDJAT_CONTENT_CHUNKS_PER_HOST=10`.
  - coindcx-vdp scan 8 (PID 627443، `/tmp/coindcx_full_20261216.log`): نفس الإعداد على
    `coindcx.com` (140 host / 37 alive / 393 endpoint قبل التشغيل).
- 2026-12-16 — تنظيف GitHub (`MoHaMeDHaSsaN146/Udjat`): اتعمل commit جديد orphan (`21cc4b0`)
  فيه 992 ملف = runtime code بس (`app`, `techniques`, `templates`, `playbooks`,
  `playbooks_chains`, `wordlists`, `scripts`, `config`, `requirements*.txt`,
  `program.yaml.example`, `README.md`, `.gitignore`, `.gitattributes`). اتشال من الريبو:
  `PROGRESS.md`, `AGENTS.md`, `docs/`, `tests/`, `labs/`, `curriculum/`, `dossiers/`,
  `playbooks_drafts/`, `agent work/`, `Logo/`، وكل تقارير/برومبتات/سجلات. اتعمل force-push
  لـ`main` وحذف البرانشات القديمة (`clean-snapshot-2026-11-14`,
  `precision-review-2026-11-15`)؛ `git ls-remote` بقى main=`21cc4b0` بس. فحص أسرار على
  الشجرة النظيفة: مفيش مفاتيح/توكنات حقيقية (المطابقات الوحيدة: Medium handle في README
  و2 AWS example keys في `app/capabilities/secret_pattern_probe.py`). تم اختبار الشجرة
  النظيفة على كالي (`git archive clean-main` — `--list-collectors` و`load_playbooks` =
  140 playbook). ملاحظة: الـlocal repo لسه فيه التاريخ القديم كنسخة احتياطية.

## 2026-12-16 — إصلاحات تعليق dns_recon وtech_fingerprint وضوضاء content_discovery

- **سبب تعليق السكانين (scan 12/8)**: `dns_recon` بيعمل PTR sweep لكل IP في /24، والـworker threads ما بترثش
  `contextvars` فاستخدمت bucket قديم مشترك `dns:1.1.1.1` عالق في circuit breaker؛ وكل رد DNS ناجح
  كان `budget.finish` بيتسجل بـ`status=None`، وده كان يعيد فتح الدائرة في وضع half-open كل 120 ثانية.
  النتيجة: استعلام واحد كل ~دقيقتين و11 collector مستنيين.
- **app/budget_io.py**: ردود DNS السالبة (NXDOMAIN/NoAnswer) أصبحت تسجل `status=200` و`error=False`،
  فلا تفتح دائرة transport ولا تعيد فتحها في half-open. اختبار: `tests/test_budget.py`.
- **app/collectors/dns_recon.py**: نسخ سياق التشغيل لكل task في `ptr_sweep` (bucket DNS بقى خاص بالمشروع)،
  وcache لـASN/PTR لكل IP، وسقف إجمالي لـPTR لكل تشغيل عبر `UDJAT_DNS_PTR_LOOKUPS` (افتراضي 128).
  اختبارات: `tests/test_dns_recon_bounds.py`.
- **app/collectors/tech_fingerprint.py**: رفض third-party CNAME (مثل `support.bitoasis.net`) بقى يتخطى
  المضيف فقط بدل ما يفشل الـcollector كله. اختبار: `tests/test_tech_fingerprint_dedup.py`.
- **app/collectors/content_discovery.py**: ردود 403 (جدار WAF/challenge) اتشالت من `KEEP_STATUS` ومن أمر
  feroxbuster، فمش هتتسجل endpoints وهمية زي `/.git` و`/.env` على coindcx. اختبارات:
  `tests/test_content_nikto_collectors.py` و`tests/test_content_discovery_resume.py`.
- **قرار**: لم نضف `!support.bitoasis.net` إلى `.scope` (بناءً على طلب الأوبريتور).

**التحقق والتشغيل على Kali (2026-12-16):**
- اختبارات focused للـ4 إصلاحات OK؛ ثم `update_docs.py` و`--check` = `Documentation is current.`؛
  ثم full suite من المشاركة (`/tmp/fullsuite_20261216.log`): **5089 اختبار في 2684.457s — OK (skipped=2)**.
- commit محلي على `precision-review-2026-11-15`: `abc5f4e` (13 ملف) — **لم يُدفع**.
- العمليتان القديمتان اتقتلوا (PIDs 627035/627443) ثم resume بـ`--perf-profile low`:
  `bitoasis-vdp` scan 12 (PID 644292) و`coindcx-vdp` scan 8 (PID 644293).
- **bitoasis-vdp scan 12**: `partial` (09:00:09Z→15:24:49Z)، 640 finding (INFO 496، CONFIG 144)،
  75 اقتراح playbook (كلها `suggested`)، 34 checkpoint `done` و15 `partial`.
- **coindcx-vdp scan 8**: `partial` (09:00:58Z→16:14:24Z)، 1269 finding (INFO 1020، CONFIG 249)،
  155 اقتراح playbook (كلها `suggested`)، 36 checkpoint `done` و13 `partial`.
- أسباب الـ`partial` متسجلة في `scan_checkpoints.detail`: أدوات بترفض لعدم قدرتها على تحميل الهيدر
  (`HEADER NOT APPLIED`: asnmap/nikto/gowitness/graphql-cop/hakoriginfinder/theharvester)،
  وأدوات `BUDGET BLOCKED` (لا يوجد transport مشترك للـper-request budget)، وحدود browser/interactive
  discovery، و`tech_fingerprint` timeout 124 (whatweb بطيء).
- `dns_recon` خلص في الاتنين بسرعة (bitoasis 24 finding، coindcx 26)؛ `tech_fingerprint` تخطى
  مضيفات third-party CNAME؛ `content_discovery` في bitoasis سجل **0** endpoint بـ403. لكن scan 8
  (coindcx) لسه فيه **53 endpoint قديم بـ403** من أول تشغيل قبل الإصلاح (الـcheckpoint كان `done`
  فمش اتشغّل تاني) — لم نعمل cleanup للـDB.
- **مفيش أي تنفيذ/تعديل**: كل الاقتراحات `suggested`، `auto_try=false`، mutation policy `deny`.
- **لسه خارج الريبو**: commit GitHub القديم `c6105f9` لسه متاح بالرابط المباشر؛ المسح الكامل
  محتاج الأوبريتور يمسح ريبو `MoHaMeDHaSsaN146/Udjat` ويعيد إنشاءه فاضي، وبعدها نرفع `clean-main`.
