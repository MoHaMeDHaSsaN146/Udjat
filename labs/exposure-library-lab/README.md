# Exposure-library lab

Measures whether the playbook matcher can reach the drafts that were ingested
from the HackerOne write-up batches (`playbooks_drafts/`, 100+ drafts). Each
route plants one class from those batches; nothing here is a product clone and
no request leaves the LAN.

## Run

```bash
python labs/exposure-library-lab/app.py          # 0.0.0.0:80
python labs/exposure-library-lab/run_scan.py     # target 192.168.1.2:80
python labs/exposure-library-lab/evaluate.py
```

The scan uses `live_hosts,crawler,tech_fingerprint,waf_detect` on
`--perf-profile low`, auto scope `192.168.1.2`, no exploitation, and
`auto_try` untouched.

## What is planted

- **Path-anchored exposure classes** (matcher-decidable): server-status,
  server-info, Dockerfile, package.json, phpinfo, metrics, web.config,
  WEB-INF/web.xml, .git/config, .env, .DS_Store, .svn/wc.db, app.js.map,
  crossdomain.xml, robots.txt, /v2/, Tomcat manager, Jenkins console, pprof,
  actuator, Swagger UI, Grafana dashboard API, Solr, RabbitMQ overview,
  debug.log, /uploads/, /assets/, /biz/admin, /account/settings/.css,
  /oauth2/authorize, /api/user.
- **Content-required classes** (need a response body/headers the pipeline may
  not collect): method-based access control, unauthenticated ticket list,
  shared-cacheability of a session page, username enumeration,
  password-reset enumeration, XPath error differential, missing security
  headers.
- **Negatives**: `/about`, `/home`.

`ground_truth.py` is the frozen expectation; `evaluate.py` prints per-route
scores, path-anchored recall, negative-route suggestions, and every suggestion
that is not one of the planted expectations.
