# خريطة النظام — Udjat في صفحة واحدة

دليل بصري: كل جزء، وظيفته، مين بينده مين، وإيه اللي بيتكتب فين. الأسماء
والملفات حقيقية؛ الأرقام والمسارات هنا للفهم، والمرجع التفصيلي
`PROGRAM_MAP.md` و`CODE_MAP.md`.

> السيناريو الكامل خطوة بخطوة في `docs/SYSTEM_SCENARIO.md`.

---

## 1) الخريطة الكبيرة

```text
                      ┌──────────────────────────────────────────┐
   المشغّل ──────────►│  الواجهات                                │
                      │  Dashboard (web.py + templates/)         │
                      │  CLI (cli.py)   MCP/AI (tools.py,        │
                      │                        mcp_server.py)     │
                      └──────────────────┬───────────────────────┘
                                         │  target + scope + جلسة
                                         ▼
                      ┌──────────────────────────────────────────┐
                      │  بوّابات الأمان  (قبل أي طلب)            │
                      │  scope.py ─ budget.py ─ mutation gate    │
                      │  sessions.py ─ security.py (AccessGuard) │
                      └──────────────────┬───────────────────────┘
                                         ▼
                      ┌──────────────────────────────────────────┐
                      │  المنسّق  scan.py                        │
                      │  plan_tiers() → tiers → threads          │
                      │  scan_checkpoints (استئناف)              │
                      └───────┬───────────────┬──────────────────┘
             ┌────────────────┘               └──────────────┐
             ▼                                                ▼
  ┌───────────────────────────┐                  ┌───────────────────────────┐
  │  الاستطلاع collectors/    │                  │  الاختبار checks/         │
  │  subdomains → hosts       │                  │  playbook approved match  │
  │  crawl/js → endpoints     │                  │  bounded live probe       │
  │  tech/ports/graphql/...   │                  │  critical → dossier فقط   │
  └─────────────┬─────────────┘                  └─────────────┬─────────────┘
                │ normalize.py + services.py                   │
                ▼                                              ▼
  ┌──────────────────────────────────────────────────────────────────────────┐
  │  project.db: hosts · endpoints · findings · tech_stack · relationships    │
  │              playbook_matches · scan_diffs · fuzz_jobs · scan_checkpoints │
  └───────┬──────────────────┬───────────────────┬───────────────────────────┘
          │                  │                   │
          ▼                  ▼                   ▼
  ┌───────────────┐  ┌───────────────┐  ┌──────────────────────────────────┐
  │ playbook_     │  │ evidence +    │  │ watchlist/watchlist.db           │
  │ engine.py     │  │ report/diff   │  │ tech_watchlist → alerts (NVD/KEV)│
  │ matching      │  │ + runs/       │  └──────────────────────────────────┘
  └───────────────┘  └───────────────┘
```

### الطبقات بالترتيب

| الطبقة | الملفات | بتعمل إيه | بتكتب فين |
|---|---|---|---|
| واجهات | `web.py`، `cli.py`، `tools.py`، `mcp_server.py`، `chat.py` | إدخال هدف، عرض نتائج، تشغيل فحص، أسئلة AI (قراءة فقط) | — |
| أمان | `scope.py`، `security.py`، `sessions.py`، `budget.py`، `budget_http.py` | نطاق، مصادقة لوحة التحكم، جلسات مربوطة بالمضيف، سقف طلبات | audit في budget DB |
| تنسيق | `scan.py` | ترتيب collectors حسب dependencies، تشغيل متوازٍ، checkpoints | `scan_checkpoints` |
| استطلاع | `collectors/*` (~40) | DNS، مضيفات حية، crawl، JS، تقنيات، منافذ، GraphQL، CDN… | hosts/endpoints/tech/relationships |
| تطبيع | `normalize.py`، `services.py` | توحيد هوية endpoint وخدمة (scheme/host/port/path) | endpoints |
| تحليل | `playbook_engine.py`، `checks.py`، `capabilities/*`، `advanced.py` (race/desync/policy) | مطابقة playbooks، فحوصات مقيّدة، فحوصات متقدمة معايرة | `findings`، `playbook_matches`، audit |
| إثبات | `evidence_store.py`، `evidence.py`، `report.py`، `diff.py` | blobs مُنقّحة + hash، تقرير، مقارنة فحصين | `runs/<ts>/`، evidence DB |
| معرفة | `ingestion/*`، `watchlist/sync.py`، `playbooks/` | تحويل write-up لدraft، مزامنة CVEs، مكتبة التقنيات | drafts، `alerts` |
| مساعد | `encoder.py`، `logs.py`، `notify.py`، `scheduler.py` | ترميز/فك، لوج، إشعار، إعادة فحص مجدولة | سجلات |

---

## 2) مسار الفحص (تسلسل فعلي)

```text
target ─► parse/normalize ─► scope.check ─► ensure_project
   └─► run_scan(scan_id)
         دفعات (tiers) محسوبة آليًا من COLLECTOR_DEPS — مش 5 ثابتة.
         المثال المبسّط ده للفهم بس:
         ├─ دفعة 0 : root-only      (subdomain_enum، osint، github، mail)
         ├─ دفعة 1 : hosts لازم     (live_hosts، dns_enum، takeover)
         ├─ دفعة 2 : HTTP سطح       (crawler، js_analysis، tech، ports)
         ├─ دفعة 3 : مسارات/نماذج   (wayback، param_discovery، forms)
         ├─ دفعة 4 : فحص عام آمن    (active_web، config_surface، graphql_detect)
         └─ خارج الدفعات: opt-in    (nuclei، browser، interactive — تُطلب بالاسم)
                    │
                    ├─ بعد كل دفعة: checkpoints + حفظ فوري
                    ├─ نهاية: normalize + dedupe + scan_diffs
                    ├─ playbook_engine.match → suggestions
                    └─ watchlist upsert لـ tech_stack
```

قاعدة مهمة: الأدوات في نفس الـtier بتشتغل مع بعض؛ الاعتماد بين tiers يمنع
تشغيل الكل مرة واحدة. `low/balanced/max` تحدد عدد collectors، مش عدد الطلبات.

---

## 3) بوّابات لا تُتجاوَز (كل طلب يمرّ عليها)

| البوّابة | الملف | متى ترفض |
|---|---|---|
| Scope | `scope.py` | هدف/رابط/مسار خارج `.scope` — رفض + تسجيل |
| Budget | `budget.py`/`budget_http.py` | تجاوز rate أو inflight أو cooldown |
| Mutation | سياسة `ask`/`allow` + `UDJAT_MUTATION_SCOPE` | أي تغيير حالة بلا موافقة صريحة |
| Approval | `playbook_matches` | تنفيذ playbook بلا اعتماد المطابقة (`auto_try` يبقى false) |
| Classification | AGENTS.md §A | الوكيل لا ينفّذ الحرج أبدًا؛ يسلّمه dossier. أنت قد تنفّذه بنفسك إذا سمح الـplaybook، بعد تأكيد ثانٍ |
| Evidence | `evidence_store.py` | كتابة blob فقط عند تفعيلها، ومنقّحة ومُهشَّرة |

---

## 4) تصنيف ما يخرج من النظام

```text
finding ──► fact (مش ثغرة بالضرورة)
   │
   ├─ suggestion  : playbook match بانتظار قرارك
   ├─ probe       : طلب/طلبين محدودين، الحكم candidate كحد أقصى
   ├─ detector    : حكم confirmed بشرط تحكّم سالب واضح
   ├─ dossier     : حرج/state-changing — طلب جاهز لتنفيذك اليدوي فقط
   └─ report      : تجميع وتحليل (مثل Exploit-DB filter) بلا كود
```

---

## 5) من فين تتابع؟

| السؤال | المكان |
|---|---|
| الفحص وصل فين؟ | `scan_checkpoints` ثم `runs/<ts>/run.log` |
| إيه اللي الأدوات لقيته خام؟ | `runs/<ts>/` (ملفات كل collector) |
| إيه اللي اندمج فعليًا؟ | جداول `hosts/endpoints/findings/tech_stack` |
| إيه اللي اتقترح؟ | صفحة Suggestions + `playbook_matches.status=suggested` |
| إيه اللي اتنفّذ ووافق عليه مين؟ | نفس الجدول + audit log |
| إيه الأدلة؟ | evidence manifests + `runs/<ts>/provenance.json` |
| إيه الفرق عن الفحص السابق؟ | `scan_diffs` وصفحة المقارنة |
| إيه الجديد على تقنيات قديمة؟ | `watchlist.db` → `alerts` (وأولوية `is_kev`) |
| السيستم narrating إيه؟ | `logs/udjat.log` + صفحة `/system/logs` |

---

## 6) الحدود المعروفة (لا تخدعك الخريطة)

- هدف الفحص مضيف واحد؛ CIDR مدعوم في الـscope لكن مفيش subnet enumeration.
- هوية الخدمة (schema v3) تفصل host/port/scheme، لكن الدمج بين الفحوصات القديمة والجديدة لا يعيد كتابة بيانات تاريخية؛ الخدمة الخام هي المرجع عند الشك.
- توازي collectors لا يفرض rate إجماليًا واحدًا للمشروع.
- أدوات المتصفح قد تُصدر subresource requests خارج `urllib` — تحتاج مراجعة على بيئة الأداة نفسها.
- `partial` يعني تغطية ناقصة (أداة غائبة/هدف خارج النطاق)، مش نجاح.
