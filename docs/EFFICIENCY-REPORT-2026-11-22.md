# إزاي الأداة تبقى أكفأ في اكتشاف الثغرات من غير أي تدريب LLM

**الخلاصة:** المكسب مش من موديل أذكى. المكسب من تلات حاجات كلها بيانات أو قياس: packs جديدة ليها preconditions/oracle/control، وكارت كفاءة لكل technique، وhypothesis rules مهيكلة بدل شوية tokens مسطحة.

الـ3 الموجودة (`idor-numeric-neighbour`، `jwt-jwk-header-injection`، `graphql-field-authz`) **مش محسوبة كإضافات** في الترتيب ده؛ هي الأساس اللي الإضافات تبني عليه.

## 1) أعلى 5 إضافات — بالترتيب

| # | Pack جديد | Safety | ليه بيرفع الاكتشاف | المصدر |
|---|---|---|---|---|
| 1 | `bfla-role-read` | `read_only` | يكشف API5 (BFLA): route إداري بيتقرأ بـ`member` بدل `admin`. matrix الحالي يقدر يعبر عنه بـ`identities: [admin, member, anonymous]` و`objects: ["{object_id}"]` من غير منطق جديد. | OWASP API5:2023 · WSTG 4.5.3 (Privilege Escalation) · CWE-285 · [PortSwigger access control](https://portswigger.net/web-security/access-control) |
| 2 | `tenant-object-read` | `read_only` | يوسّع الـIDOR الموجود من «جار رقمي» لـ«جار مستأجر»: `tenant(b) != tenant(obj)`. الـD2 adapter جاهز لمستأجرين، فأعلى عائد فوري. | OWASP API1:2023 · WSTG 4.5.4 · CWE-639 |
| 3 | `mass-assignment-fields` | `state_change` (dossier) | يحقن `role`/`tenant_id`/`is_admin` في create/update ثم يقرأ الكائن. مع الـrunner الحالي يرجع `requires_approval`، لكنه يحوّل أخطر شائعة API6 من نصيحة لدوسيه ثابت. | OWASP API6:2023 · CWE-915 · [PortSwigger API testing](https://portswigger.net/web-security/api-testing#mass-assignment-vulnerabilities) |
| 4 | `oauth-redirect-uri-bypass` | `auth_attempt` (dossier) | يختبر allow-list بـ`redirect_uri` معدّل (path/alias/subdomain) بدل ما يسيب OAuth كـplaybook عام. | RFC 6749 §3.1.2 · RFC 9700 · CWE-601 · [PortSwigger OAuth](https://portswigger.net/web-security/oauth) |
| 5 | `host-header-reset` | `state_change` (dossier) | Host poisoning في رابط reset من أعلى أسباب account takeover. مش هيشتغل تلقائيًا؛ الـpack بيثبت الطلب والـcontrol والـdossier. | [PortSwigger host header](https://portswigger.net/web-security/host-header) · CWE-640 |

**شكل البيانات:** كلهم schema v1 — `probe: matrix|http` + `mutate` + `oracle` + `controls` + `safety_class`. مثال للـ#2:

```yaml
probe:
  type: matrix
  identities: [tenant_a, tenant_b, anonymous]
  objects: ["{object_id}"]
oracle: {type: content_similarity, expect: "b sees a's object shape",
         control: "a sees its own object"}
```

1 و2 يتنفذوا تلقائيًا بعد controls؛ 3–5 يترجعوا `requires_approval` مع dossier و0 requests. **مش** هحط cache/desync في الخمسة الأولى: تأثيرهم أعلى لكن blast radius وعدم شيوعهم يخليهم tier تالي.

## 2) الـmetric: Technique Efficiency Card

الـledger موجود فعلًا: `metrics/technique_runs.jsonl` (append-only، 4 seed runs من D1/D2، وكلها fixture/lab). الحقول: `pack_id`, `ground_truth`, `verdict`, `evidence_id`, `requests`, `controls_passed/total`, `retest`, `replay`, `operator_verified`.

| المقياس | المعادلة | البوابة |
|---|---|---|
| `false_positive_rate` | `FP / (FP + TN)` | `≤ 0.2` |
| `precision@confirmed` | `TP / (TP + FP)` | `≥ 0.8` |
| `confirmed_survival` | `confirmed after retest / confirmed retested` | `≥ 0.8` |
| `candidate_yield` | `candidates on vulnerable / runs on vulnerable` | يراقب، مش بوابة |
| `replay_rate` | `same verdict on stored replay / replays` | `≥ 0.9` |
| `requests_per_finding` | `requests / confirmed_true` | يراقب التكلفة |
| `coverage_yield` | `evidence-backed cells / declared cells` | يراقب التغطية |

**الترقية:** pack ما يوصلش `trusted` غير بعد **10 runs** على الأقل، مع `precision@confirmed ≥ 0.8` و`confirmed_survival ≥ 0.8` و`replay_rate ≥ 0.9`. النتائج الحالية candidates مش confirmed، فالمقام لسه صفر — **تسجيل الـconfirmed والـretest يبدأ من أول finding حقيقي**، مش بابتداع رقم.

## 3) الـhypothesis rules — محتاجة تتوسع

الحالي: `TechniquePack.preconditions` قائمة tokens مسطحة (`identity_a_owns_object`)، و`prioritization.graph_hypotheses` مجرد تعداد مسارات؛ مفيش hypothesis ledger. التوسعة كلها YAML:

```yaml
preconditions:
  all_of:
    - fact: identity.owns_object
      identity: "$a"
      object: "$obj"
    - fact: tenant_differs
      left: "$b.tenant"
      right: "$obj.tenant"
controls:
  - probe: "GET {object} as $a"
    oracle: status_delta
    expect: 200
  - probe: "GET {random_object} as $a"
    oracle: status_delta
    expect: 404
min_evidence: E2
max_requests: 20
```

أربع توسعات لازمة:
1. **متغيرات وبوليان:** `$a`, `$b`, `$obj` مع `all_of`/`any_of`/`not` — عشان القاعدة تقول `tenant(b) != tenant(obj)` بدل token نصي.
2. **Controls/falsifiers كبيانات:** probe + oracle + expected، والـrunner يرفض خطة من غير control.
3. **`min_evidence` (E0–E4):** pack ميعلنش `confirmed` تحت المستوى اللي حدده؛ يمنع «similarity = confirmed».
4. **تسلسل وميزانية وprovenance:** `after`/`token_from` للسلاسل، `max_requests`، `stop_on_first_evidence`، و`wstg`/`cwe`/`min_runs` عشان الترقية تبقى قابلة للقياس.

**السطر الأخير:** الخمسة + الكارت بيحولوا «التغطية» من ادعاء إلى رقم، والـpreconditions المهيكلة بتمنع الـpack إنه يبقى نصيحة عامة.
