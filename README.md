# Udjat

**مساحة عمل محلية للاستطلاع (Recon) واختبار تطبيقات الويب — لمشغّل واحد.**

[English](#english) · [دليل الاستخدام الكامل](docs/USAGE.ar.md) · [Docs index](docs/README.md)

> هذه الصفحة ثنائية اللغة: **العربية أولًا ثم English**. GitHub يعرض ملف README واحدًا ولا يبدّله تلقائيًا حسب لغة المتصفح؛ الدليل الكامل متاح بالعربية والإنجليزية من الروابط أعلى الصفحة.

Udjat بيجمع خطوات الشغل المتكررة في اختبار تطبيق ويب في مكان واحد: اكتشاف الهدف، الزحف، تحليل النتائج، اقتراح الفحص المناسب، وتوثيق كل خطوة. كل هدف بيبقى مشروعًا مستقلًا بقاعدة بياناته وتقاريره، وكل فحص نشط محتاج موافقة صريحة منك.

## البرنامج بيعمل إيه؟

- **استطلاع:** نطاقات فرعية، مضيفين حية، DNS/ASN، بورتات وخدمات.
- **بصمة:** التقنيات، WAF، CDN، GraphQL، والأصول اللي ورا خدمات التوصيل.
- **زحف وتحليل:** صفحات، JavaScript، باراميترات مخفية، أسرار مكتوبة بالغلط، وخريطة علاقات بين المضيفين.
- **مقارنة الجلسات:** نفس المسار بدون جلسة وبجلسة مسجّلة، والفرق بيتعرض كملاحظة مش كحكم صلاحيات.
- **مكتبة Playbooks:** مطابقة النتائج مع تقنيات فحص محفوظة وإظهار اقتراح بالثقة والسبب.
- **فحص نشط محدود:** بعد موافقتك، وبـscope وحدود معدل وسجل تدقيق.
- **مخرجات:** داشبورد، تقارير، فروقات بين الفحوص، حزمة أدلة قابلة للتحقق، وwatchlist لمتابعة CVEs.

## قبل أول تشغيل

- استخدم البرنامج على هدف تملكه أو لديك تصريح صريح باختباره.
- شغّله على Kali أو أي Debian حديث. Windows للتحرير والقراءة فقط.
- ابدأ بـ`.scope` محدد، وسيب `auto_try: false` وسياسة الـmutation على `deny`.
- `partial` أو `inconclusive` معناها شغل ناقص، مش نتيجة سلبية.

## التنزيل والتثبيت

يتطلب Python 3.11 أو أحدث.

```bash
git clone https://github.com/MoHaMeDHaSsaN146/Udjat.git
cd Udjat
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements.txt
```

شغّل الداشبورد:

```bash
python -m app.web
```

ثم افتح `http://127.0.0.1:8000`.

لو هتستخدم الاختبارات أو طبقة المتصفح:

```bash
python -m pip install -r requirements-dev.txt
python -m playwright install --with-deps chromium
```

أدوات الفحص الخارجية (ProjectDiscovery وnmap وffuf وغيرها) برامج منفصلة. قائمة التثبيت الكاملة في [docs/KALI-SETUP.md](docs/KALI-SETUP.md)، وللتأكد من الموجود فعلًا:

```bash
python -m app.cli --doctor
```

## الأدوات اللي بيستخدمها

| المجال | الأدوات |
|---|---|
| النطاقات الفرعية وDNS | `subfinder`, `alterx`, `gotator`, `dnsx`, `asnmap` |
| المضيفين الحية والبصمة | `httpx` (ProjectDiscovery), `whatweb`, `wafw00f` |
| البورتات والخدمات | `naabu`, `nmap` |
| الزحف والباراميترات | `katana`, `hakrawler`, `arjun` |
| القوالب والفحوص | `nuclei`, `sqlmap`, `dalfox`, `commix`, `smuggler` |
| الفزر | `ffuf` + SecLists |
| الأرشيف ولقطات الشاشة | `waymore` / `waybackurls`, `gowitness` |
| OSINT وتسريب الأسرار | `theHarvester`, `exiftool`, `gitleaks`, `noseyparker`, `gato` |
| الـCVE والاستغلالات | `searchsploit` / Exploit-DB، NVD، CISA KEV |
| المتصفح | Playwright + Chromium |

كل أداة اختيارية: لو ناقصة، الـcollector اللي محتاجها بيتخطى أو يسجل `partial`، والبرنامج بيكمل.

## فكرة الـWrite-ups

عندك write-up قديم؟ الصقه أو ارفعه من صفحة الاستيراد. البرنامج بيحوّله لمشروع Playbook بصيغة YAML: نوع الثغرة، العلامة اللي تظهر في الـrecon، خطوات الفحص، الأداة المقترحة، والثقة.

- الناتج بيفتح كـ**draft** للمراجعة، مش بيتحفظ على طول.
- كل playbook بيبدأ بـ`auto_try: false`؛ المكتبة بتقترح، ومش بتنفّذ لوحدها.
- الاستخراج بيستخدم LLM اختياري. من غيره تقدر تضيف playbooks يدويًا، وباقي البرنامج شغال عادي.
- أي endpoint متوافق مع OpenAI ينفع، مثل `https://openrouter.ai/api/v1`؛ الشات بيستخدم function-calling على أدوات القراءة فقط، ونموذج محلي مجاني ينفع برضه.
- مع الوقت المكتبة بتكبر بأسلوبك أنت، بدل إعادة كتابة نفس الخطوات في كل مهمة.

## إزاي تستخدمه

1. اعمل مشروعًا للهدف من الداشبورد أو الـCLI.
2. اكتب `.scope` بالمضيف أو النطاق المسموح فقط. ابدأ بالمضيف نفسه، مش `*`.
3. جرّب الخطة من غير أي ترافيك:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler --dry-run
```

4. شغّل اكتشافًا read-only بمعدل منخفض:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler,crawl_modes,js_analysis \
  --perf-profile low
```

5. راجع الـfindings والتغطية والاقتراحات. الاقتراح مش فحصًا منفّذًا.
6. لو هتشغّل فحصًا نشطًا، وافق على المطابقة المحددة؛ والفحوص اللي عليها `requires_second_confirmation` محتاجة تأكيدًا منفصلًا.

## التواصل

- LinkedIn: [mohamed-hassan-540b58256](https://www.linkedin.com/in/mohamed-hassan-540b58256)
- Medium: [@mmohameddhhassann146](https://medium.com/@mmohameddhhassann146)

---

## English

**A local reconnaissance and web-application testing workspace for a single operator.**

[العربية](#udjat) · [Full usage guide](docs/USAGE.md) · [Docs index](docs/README.md)

> This page is bilingual: Arabic first, English below. GitHub renders one README and does not switch it by browser language; the full guide is available in both languages from the links above.

Udjat keeps the repeated parts of a web assessment in one place: discovering the target, crawling it, reading the results, suggesting the right check, and recording every step. Each target is a self-contained project with its own database and reports, and every active check needs your explicit approval.

## What it does

- **Recon:** subdomains, live hosts, DNS/ASN, ports and services.
- **Fingerprinting:** technologies, WAF, CDN, GraphQL, and origins behind delivery services.
- **Crawl and analysis:** pages, JavaScript, hidden parameters, leaked secrets, and a relationship map between hosts.
- **Session comparison:** the same route anonymously and with a signed-in session; the difference is shown as an observation, not an authorization verdict.
- **Playbook library:** matches findings against stored techniques and shows a suggestion with confidence and reason.
- **Bounded active checks:** only after your approval, with scope, rate limits and an audit trail.
- **Outputs:** dashboard, reports, scan diffs, a verifiable evidence bundle, and a CVE watchlist.

## Before the first run

- Use Udjat only on a target you own or are explicitly authorized to test.
- Run it on Kali or a current Debian. Windows is for editing and reading only.
- Start with a precise `.scope`; keep `auto_try: false` and the mutation policy at `deny`.
- `partial` or `inconclusive` means unfinished work, not a negative result.

## Install

Python 3.11 or newer is required.

```bash
git clone https://github.com/MoHaMeDHaSsaN146/Udjat.git
cd Udjat
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements.txt
```

Start the dashboard:

```bash
python -m app.web
```

Then open `http://127.0.0.1:8000`.

For tests or the optional browser layer:

```bash
python -m pip install -r requirements-dev.txt
python -m playwright install --with-deps chromium
```

External scanners (ProjectDiscovery tools, `nmap`, `ffuf`, and the rest) are
separate binaries. The complete install list is in
[docs/KALI-SETUP.md](docs/KALI-SETUP.md); check what is actually installed with:

```bash
python -m app.cli --doctor
```

## Tools it uses

| Area | Tools |
|---|---|
| Subdomains and DNS | `subfinder`, `alterx`, `gotator`, `dnsx`, `asnmap` |
| Live hosts and fingerprinting | `httpx` (ProjectDiscovery), `whatweb`, `wafw00f` |
| Ports and services | `naabu`, `nmap` |
| Crawling and parameters | `katana`, `hakrawler`, `arjun` |
| Templates and checks | `nuclei`, `sqlmap`, `dalfox`, `commix`, `smuggler` |
| Fuzzing | `ffuf` + SecLists |
| Archive and screenshots | `waymore` / `waybackurls`, `gowitness` |
| OSINT and secret leakage | `theHarvester`, `exiftool`, `gitleaks`, `noseyparker`, `gato` |
| CVEs and exploits | `searchsploit` / Exploit-DB, NVD, CISA KEV |
| Browser | Playwright + Chromium |

Every tool is optional: if one is missing, its collector skips or reports
`partial`, and the rest of the program keeps working.

## How write-ups fit in

Paste or upload an existing write-up on the import page. Udjat turns it into a
Playbook draft in YAML: the vulnerability class, the signal to look for during
recon, the testing steps, the suggested tool, and confidence.

- The result opens as a **draft** for review; it is not saved automatically.
- Every playbook starts with `auto_try: false`; the library suggests, it does
  not act on its own.
- Extraction uses an optional LLM. Without one you can add playbooks manually;
  the rest of the program works normally.
- Any OpenAI-compatible endpoint works, for example
  `https://openrouter.ai/api/v1`; chat uses function-calling against read-only
  tools, and a local free model works too.
- Over time the library grows with your own method instead of repeating the
  same steps on every engagement.

## How to use it

1. Create a project for the target in the dashboard or CLI.
2. Write a `.scope` with only the permitted host or domain. Start with the exact
   host, not `*`.
3. Print the plan without sending any traffic:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler --dry-run
```

4. Run read-only discovery at a low pacing profile:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler,crawl_modes,js_analysis \
  --perf-profile low
```

5. Review findings, coverage and suggestions. A suggestion is not an executed
   check.
6. To run an active check, approve that specific match; checks marked
   `requires_second_confirmation` need the separate confirmation as well.

## Contact

- LinkedIn: [mohamed-hassan-540b58256](https://www.linkedin.com/in/mohamed-hassan-540b58256)
- Medium: [@mmohameddhhassann146](https://medium.com/@mmohameddhhassann146)
