# إعداد Kali / Debian

دليل تثبيت Udjat والأدوات اللي بيستخدمها على Kali أو أي توزيعة Debian حديثة.
كل الأوامر من جذر المشروع (`cd /path/to/Udjat`).

## 1. المتطلبات الأساسية

- Python 3.11 أو أحدث
- `git` و`pip` و`venv`
- مساحة إضافية حوالي 400MB لو هتستخدم طبقة المتصفح

## 2. بيئة Python

```bash
git clone https://github.com/MoHaMeDHaSsaN146/Udjat.git
cd Udjat
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements.txt
```

للتطوير والاختبارات:

```bash
python -m pip install -r requirements-dev.txt
```

`requirements.txt` فيه حزم التشغيل. لو عندك `requirements.lock` من بيئة موثقة،
تقدر تستخدمه بدل `requirements.txt`. حزمة Python اسمها `httpx` بتستخدمها
الاختبارات فقط؛ أداة الفحص هي binary من ProjectDiscovery بنفس الاسم وبتتثبت
من Go في الخطوة التالية.

## 3. الأدوات الخارجية

كل الأدوات دي برامج منفصلة بيشغّلها Udjat كـsubprocess. مفيش أداة إلزامية:
الـcollector اللي محتاج أداة ناقصة بيتخطى أو يسجل `partial`، والبرنامج بيكمل.

### Go (ProjectDiscovery وغيرها)

بعد التثبيت ضيف مسار الـbinaries:

```bash
export PATH="$PATH:$(go env GOPATH)/bin"
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/alterx/cmd/alterx@latest
go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest
go install github.com/hakluke/hakrawler@latest
go install github.com/hakluke/hakoriginfinder@latest
go install github.com/Josue87/gotator@latest
go install github.com/sensepost/gowitness@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/gitleaks/gitleaks/v8@latest
nuclei -ut
```

`nuclei -ut` بتنزّل قوالب nuclei المطلوبة قبل collector الـ`nuclei_scan`.

### pip

نفس الـvenv أو `pipx`:

```bash
pip install arjun waymore waybackurls wafw00f theHarvester gato smuggler
```

### apt (Kali/Debian)

```bash
sudo apt install -y nmap sqlmap commix exploitdb seclists libimage-exiftool-perl
```

### أدوات إضافية

- **noseyparker** (Rust): نزّل الـrelease binary من
  `github.com/praetorian-inc/noseyparker/releases` وخلّيه على `PATH`.
- **whatweb**: متاح من مستودع Kali، وبيستخدم كمحرك بصمة ثانٍ لو موجود.

## 4. طبقة المتصفح (اختياري)

```bash
python -m playwright install --with-deps chromium
```

لو Chromium مش بيقوم، ثبّت dependencies النظام مرة واحدة بـroot، وبعدها شغّل
البرنامج كمستخدم عادي — مش بـroot.

## 5. التحقق من التثبيت

```bash
python -m app.cli --doctor
```

`--doctor` بيفحص الـhelp/contracts المحلية للأدوات، ومش بيرسل أي طلب لهدف.
بيرجع exit code غير صفري لو في أداة ناقصة أو غير متوافقة؛ ده تشخيص محلي، مش
شهادة توافق حي.

الاختبارات بتشتغل بدون أي هدف خارجي:

```bash
PYTHONPATH="$PWD:$PWD/tests" python -m unittest discover -s tests
```

## 6. التشغيل

```bash
python -m app.web
```

الداشبورد بيسمع افتراضيًا على `http://127.0.0.1:8000` وبيتحقق من Host/Origin.
للوصول عن بُعد استخدم SSH tunnel أو HTTPS proxy مراجَعًا، ومتحطش أي token في
الـsource control.

خطة بدون ترافيك:

```bash
python -m app.cli --target example.test --project example-test \
  --collectors live_hosts,tech_fingerprint,crawler --dry-run
```

## 7. ملاحظات

- `UDJAT_TOOLS_ROOT` بيغيّر مكان البحث عن الأدوات اللي مش على `PATH`؛ الافتراضي
  `~/tools`. المتغيّر ده مش بيثبّت أدوات ومش بيعدّل `PATH`.
- `UDJAT_DISABLE_SCHEDULER=1` بيوقف الـscheduler الخلفي أثناء الاختبار.
- إعدادات الـLLM الاختيارية: `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL`.
  الاستطلاع مش محتاجها.
- لو أداة ناقصة، التغطية بتقل والـscan بيسجل `partial`؛ متقراهاش كـ"مفيش
  نتائج".
