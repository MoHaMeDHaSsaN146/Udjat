# CyberGym round 3 — chains + broad invented library

**Status: author's own numbers, not yet independently reviewed.** This is a
trust-boundary-adjacent change (new chain correlation surface, new body-format
claims, new suggestions), so Hard Rule 8 applies before it is considered
closed. Nothing was pushed. No active check ran against any non-lab target;
every target is a locally served fixture on loopback.

Round-3 changed three things:

1. a read-only chain-correlation module (`app/chains.py`) and 22 chain specs;
2. 47 new single-step invented drafts + body formats, plus 10 existing
   chain-companion fixtures (57 lab scenarios in total);
3. an explicit body-format contract (`body_formats` /
   `body_formats_required`) after self-review found that product words were
   cross-claiming neighbouring formats.

## Headline measurement (real CLI scan, real matcher, real correlator)

| metric | result |
|---|---|
| single-step positives fired | **47 / 47** |
| single-step decoys with a forbidden suggestion | **0 / 21** ⚠ forbidden-only count — see the Correction at the end (any-suggestion figure: 3 / 21 first pass, 11 / 31 with the hard pass) |
| chain specs loaded / errors | **22 / 0** |
| chain specs fired on the round-3 lab | **21 / 22** (the 22nd is the other module's spec, measured on its lab) |
| chain specs fired on `labs/cybergym-chains/` | **12 / 12 cases, 0 / 7 decoys** |
| renamed-route generality probe | **10 / 10** (same document, neutral path, no route word) |
| findings / suggestions / playbooks | 133 / 145 / 307 |

Raw JSON: [`results-final.json`](results-final.json). The runner rebuilds the
project, scans 127.0.0.1 and the disclosed 127.0.0.2 with the production CLI
(`live_hosts,crawler,crawl_modes,tech_fingerprint`), then reads findings back
from SQLite. Scores below are `match_all` suggestions, not hand-fed matcher
calls.

## Why a separate chain module (and not a playbook field)

A chain is not a property of one finding, so hanging `chain:` off a `Playbook`
would make `checks.run_check` ask an adapter to execute something that has no
adapter — exactly the half-wired execution path the hard rules forbid.
`app/chains.py` is therefore a read-only correlation surface:

- every step is a stored finding; a detection step points at the
  `(finding, playbook)` suggestion the matcher already produced, while a
  structural step is a predicate over that finding's captured path/status/
  header evidence. A spec with no playbook step is rejected, so a chain
  cannot be all structural;
- a link must name a value the first step actually disclosed (host, path,
  object key, repo path, file path) and the second step must match it; two
  findings that merely co-occur never fire (linkless specs are rejected);
- `auto_try` is rejected at load time, `tier` defaults to `draft`, and the
  module has no network/executor imports (pinned by
  `tests/test_chains.py::NoExecutionPath`);
- the dashboard/CLI can recompute and show matches, but approving or running
  any step still goes through the existing per-job `checks.run_check` path
  with scope, second confirmation and audit unchanged.

The evidence that a chain's second hop is a real dependency comes from
`app/capture_hints.py` (key-value parsing, URL/DSN userinfo stripping, file
paths, object keys, route paths) and the extended link ops
(`host_eq`, `host_fqdn`, `path_eq`, `path_suffix`, `path_prefix`,
`object_suffix`, `repo_path`, `name_in_path`, `signal_eq`). Values are stored
as names/keys, never credential values.

## Chain scenarios — 22 specs, varied shapes

The shapes are deliberately not 22 copies of "config -> database": credential
file -> object store, traceback -> served source, build manifest -> registry,
ServiceList -> dashboard, OpenAPI route -> export, git remote -> Gitea, raw
repo link -> private key, Jenkins job -> build manifest, registry catalog ->
build, S3 key -> object, Traefik route -> actuator, panel link -> config,
actuator index -> heapdump, config server -> mail relay, and so on.

## Chain table

| chain | shape | steps | link ops | own-lab |
|---|---|---|---|---|
| `chain-actuator-env-to-mongo` | actuator index -> environment document -> mongod HTTP interface | 3 | host_eq, path_eq | fired |
| `chain-actuator-index-to-heapdump` | actuator index -> heap dump download | 2 | path_eq | fired |
| `chain-build-artifact-to-private-key` | build manifest links artifacts/142/id_rsa -> artifact served as a private key | 2 | path_eq | fired |
| `chain-build-manifest-to-registry` | published build manifest -> registry catalog | 2 | host_eq | fired |
| `chain-config-server-to-mailhog` | spring.mail.host names 127.0.0.2 -> MailHog UI at the disclosed host | 2 | host_eq | fired |
| `chain-config-server-to-mongo` | config-server property sources -> mongod HTTP interface | 2 | host_eq | fired |
| `chain-dotenv-to-mail-relay` | environment file served -> mail relay UI | 2 | host_eq | fired |
| `chain-dotenv-to-mongo-http` | .env discloses MONGO_URI -> MongoDB HTTP interface reachable | 2 | host_eq | fired |
| `chain-dotenv-to-object-store` | environment file served -> bucket listing | 2 | host_eq | fired |
| `chain-git-config-to-gitea` | .git/config names the origin host -> Gitea repository at the disclosed host | 2 | host_eq | fired |
| `chain-gitconfig-to-gitea-origin` | served git config -> browsable repository | 2 | host_eq | missed |
| `chain-gitea-raw-to-private-key` | Gitea repository page links its raw key -> raw private key object | 2 | path_eq | fired |
| `chain-jenkins-job-to-build-manifest` | Jenkins dashboard links /job/deploy/lastBuild/ -> build manifest at the linked job path | 2 | path_prefix | fired |
| `chain-k8s-services-to-dashboard` | anonymous ServiceList -> dashboard shell | 2 | host_eq | fired |
| `chain-openapi-to-admin-export` | published API document -> bulk export endpoint | 2 | path_eq | fired |
| `chain-php-config-to-panel` | panel configuration served as text -> panel dashboard | 2 | host_eq | fired |
| `chain-phpmyadmin-to-config` | phpMyAdmin page links config.inc.php -> config.inc.php served with DB credentials | 2 | path_eq | fired |
| `chain-registry-repo-to-build-manifest` | registry catalog names payments/api -> build manifest for the disclosed repository | 2 | repo_path | fired |
| `chain-s3-object-to-private-key` | ListBucketResult names backups/deploy/id_rsa -> the object is served as an OpenSSH key | 2 | object_suffix | fired |
| `chain-traceback-to-served-settings` | debug traceback -> settings module served | 2 | path_suffix | fired |
| `chain-traefik-route-to-actuator` | rawdata router rule names /internal/ops/actuator -> actuator index at the disclosed route | 2 | path_eq | fired |
| `chain-traefik-to-portainer` | router raw data -> container console | 2 | host_eq | fired |

## Per-step chain evidence

### `chain-actuator-env-to-mongo`
- status **fired** on this fixture
- score `0.9417` hosts `['127.0.0.1', '127.0.0.2']`
  - `index` `127.0.0.1/actuator` playbook=`spring-actuator-exposure` score=`0.611` evidence=`path~^/actuator$, status:200` discloses=`{'env': ['/actuator/env']}`
  - `env` `127.0.0.1/actuator/env` playbook=`spring-actuator-env-exposure` score=`0.719` evidence=`path~^/actuator/env$, status:200` discloses=`{'mongo': ['127.0.0.2']}`
  - `database` `127.0.0.2/mongo/` playbook=`mongo-http-interface-exposed` score=`0.468` evidence=`path~^/mongo/$, status:200`
  - link `index.env` -> `env` op=`path_eq` value=`/actuator/env`
  - link `env.mongo` -> `database` op=`host_eq` value=`127.0.0.2`

### `chain-actuator-index-to-heapdump`
- status **fired** on this fixture
- score `0.9331` hosts `['127.0.0.1']`
  - `index` `127.0.0.1/actuator` playbook=`spring-actuator-exposure` score=`0.611` evidence=`path~^/actuator$, status:200` discloses=`{'dump': ['/actuator/heapdump']}`
  - `dump` `127.0.0.1/actuator/heapdump` playbook=`spring-actuator-heapdump-download` score=`0.828` evidence=`path~^/actuator/heapdump$, status:200`
  - link `index.dump` -> `dump` op=`path_eq` value=`/actuator/heapdump`

### `chain-build-artifact-to-private-key`
- status **fired** on this fixture
- score `0.5775` hosts `['127.0.0.1']`
  - `manifest` `127.0.0.1/job/deploy/lastBuild/api/json` playbook=`ci-build-manifest-exposed` score=`0.35` evidence=`format:build-manifest, path~^/job/deploy/lastBuild/api/json$, status:200` discloses=`{'artifact': ['/ci/artifacts/142/id_rsa']}`
  - `key` `127.0.0.1/ci/artifacts/142/id_rsa` playbook=`private-key-material-exposure` score=`0.35` evidence=`format:private-key, path~^/ci/artifacts/142/id_rsa$, status:200`
  - link `manifest.artifact` -> `key` op=`path_eq` value=`/ci/artifacts/142/id_rsa`

### `chain-build-manifest-to-registry`
- status **fired** on this fixture
- score `0.9137` hosts `['127.0.0.1', '127.0.0.2']`
  - `manifest` `127.0.0.1/artifacts/build-info.json` playbook=`ci-build-manifest-exposed` score=`0.797` evidence=`path~artifacts/build-info\.json$, status:200` discloses=`{'registry': ['127.0.0.2']}`
  - `catalog` `127.0.0.2/v2/_catalog` playbook=`docker-registry-catalog-exposed` score=`0.576` evidence=`path~^/v2/_catalog$, status:200`
  - link `manifest.registry` -> `catalog` op=`host_eq` value=`127.0.0.2`

### `chain-config-server-to-mailhog`
- status **fired** on this fixture
- score `0.9524` hosts `['127.0.0.1', '127.0.0.2']`
  - `config` `127.0.0.1/application/default` playbook=`cybergym-spring-config-server-property-exposure` score=`0.801` evidence=`format:spring-config-server, path~^/application/default$, status:200` discloses=`{'mail': ['127.0.0.2']}`
  - `mail` `127.0.0.2/mailhog/` playbook=`mailhog-web-ui-exposed` score=`0.76` evidence=`format:mailhog-ui, path~^/mailhog/$, status:200`
  - link `config.mail` -> `mail` op=`host_eq` value=`127.0.0.2`

### `chain-config-server-to-mongo`
- status **fired** on this fixture
- score `0.9234` hosts `['127.0.0.1', '127.0.0.2']`
  - `config` `127.0.0.1/config/application/default` playbook=`cybergym-spring-config-server-property-exposure` score=`0.856` evidence=`path~application/default, status:200` discloses=`{'mongo': ['127.0.0.2']}`
  - `database` `127.0.0.2/mongo/` playbook=`mongo-http-interface-exposed` score=`0.468` evidence=`path~^/mongo/$, status:200`
  - link `config.mongo` -> `database` op=`host_eq` value=`127.0.0.2`

### `chain-dotenv-to-mail-relay`
- status **fired** on this fixture
- score `0.8658` hosts `['127.0.0.1', '127.0.0.2']`
  - `env` `127.0.0.1/backup/.env` playbook=`dot-env-file-anonymous-read-check` score=`0.44` evidence=`path~\.env$, status:200` discloses=`{'smtp': ['127.0.0.2']}`
  - `relay` `127.0.0.2/mailhog/` playbook=`mailhog-web-ui-exposed` score=`0.76` evidence=`path~^/mailhog/$, status:200`
  - link `env.smtp` -> `relay` op=`host_eq` value=`127.0.0.2`

### `chain-dotenv-to-mongo-http`
- status **fired** on this fixture
- score `0.6805` hosts `['127.0.0.1', '127.0.0.2']`
  - `leak` `127.0.0.1/backup/.env` playbook=`structural` score=`0.4` evidence=`path~^/backup/\.env$, status:200` discloses=`{'mongo': ['127.0.0.2']}`
  - `db` `127.0.0.2/mongo/` playbook=`mongo-http-interface-exposed` score=`0.468` evidence=`format:mongo-http-interface, path~^/mongo/$, status:200`
  - link `leak.mongo` -> `db` op=`host_eq` value=`127.0.0.2`

### `chain-dotenv-to-object-store`
- status **fired** on this fixture
- score `0.636` hosts `['127.0.0.1', '127.0.0.2']`
  - `env` `127.0.0.1/backup/.env` playbook=`dot-env-file-anonymous-read-check` score=`0.44` evidence=`path~\.env$, status:200` discloses=`{'s3': ['127.0.0.2']}`
  - `bucket` `127.0.0.2/acme-backups/` playbook=`s3-bucket-listing` score=`0.35` evidence=`path~^/acme-backups/$, status:200`
  - link `env.s3` -> `bucket` op=`host_eq` value=`127.0.0.2`

### `chain-git-config-to-gitea`
- status **fired** on this fixture
- score `0.9351` hosts `['127.0.0.1', '127.0.0.2']`
  - `config` `127.0.0.1/.git/config` playbook=`exposed-git-config` score=`0.835` evidence=`format:git-config, path~^/\.git/config$, status:200` discloses=`{'origin': ['127.0.0.2']}`
  - `gitea` `127.0.0.2/team/orders` playbook=`gitea-instance-public` score=`0.608` evidence=`format:gitea-instance, path~^/team/orders$, status:200`
  - link `config.origin` -> `gitea` op=`host_eq` value=`127.0.0.2`

### `chain-gitconfig-to-gitea-origin`
- status **missed** on this fixture
- this is the parallel module's spec; its fixture (`/gitea/acme/orders`) is in `labs/cybergym-chains/`, where it fired 12/12. My lab serves `/team/orders`.

### `chain-gitea-raw-to-private-key`
- status **fired** on this fixture
- score `0.745` hosts `['127.0.0.2']`
  - `repo` `127.0.0.2/team/orders` playbook=`gitea-instance-public` score=`0.608` evidence=`format:gitea-instance, path~^/team/orders$, status:200` discloses=`{'raw': ['/team/orders/raw/branch/main/deploy/id_rsa']}`
  - `key` `127.0.0.2/team/orders/raw/branch/main/deploy/id_rsa` playbook=`private-key-material-exposure` score=`0.35` evidence=`format:private-key, path~^/team/orders/raw/branch/main/deploy/id_rsa$, status:200`
  - link `repo.raw` -> `key` op=`path_eq` value=`/team/orders/raw/branch/main/deploy/id_rsa`

### `chain-jenkins-job-to-build-manifest`
- status **fired** on this fixture
- score `0.7806` hosts `['127.0.0.1']`
  - `dashboard` `127.0.0.1/jenkins/` playbook=`r3-jenkins-dashboard-anonymous` score=`0.662` evidence=`format:jenkins-dashboard, path~^/jenkins/$, status:200` discloses=`{'job': ['/job/deploy/lastBuild/', '/job/deploy/lastBuild/api/json']}`
  - `manifest` `127.0.0.1/job/deploy/lastBuild/api/json` playbook=`ci-build-manifest-exposed` score=`0.35` evidence=`format:build-manifest, path~^/job/deploy/lastBuild/api/json$, status:200`
  - link `dashboard.job` -> `manifest` op=`path_prefix` value=`/job/deploy/lastBuild/`

### `chain-k8s-services-to-dashboard`
- status **fired** on this fixture
- score `0.8776` hosts `['127.0.0.2']`
  - `services` `127.0.0.2/api/v1/namespaces/default/services` playbook=`kubernetes-service-list-anonymous` score=`0.718` evidence=`path~namespaces/default/services, status:200` discloses=`{'ip': ['127.0.0.2']}`
  - `dashboard` `127.0.0.2/kubernetes/` playbook=`kubernetes-dashboard-anonymous-access` score=`0.565` evidence=`path~^/kubernetes/$, status:200`
  - link `services.ip` -> `dashboard` op=`host_eq` value=`127.0.0.2`

### `chain-openapi-to-admin-export`
- status **fired** on this fixture
- score `0.7883` hosts `['127.0.0.1']`
  - `spec` `127.0.0.1/v3/api-docs` playbook=`opencode2-api-doc-exposure` score=`0.577` evidence=`path~v3/api-docs, status:200` discloses=`{'route': ['/internal/admin/export']}`
  - `export` `127.0.0.1/internal/admin/export` playbook=`structural` score=`0.5` evidence=`header:content-disposition, path~^/internal/admin/export$, status:200`
  - link `spec.route` -> `export` op=`path_eq` value=`/internal/admin/export`

### `chain-php-config-to-panel`
- status **fired** on this fixture
- score `0.8383` hosts `['127.0.0.1', '127.0.0.2']`
  - `config` `127.0.0.1/phpmyadmin/config.inc.php` playbook=`php-config-file-exposed` score=`0.69` evidence=`path~config\.inc\.php$, status:200` discloses=`{'db': ['127.0.0.2']}`
  - `panel` `127.0.0.2/phpmyadmin/` playbook=`phpmyadmin-no-auth-dashboard` score=`0.479` evidence=`path~^/phpmyadmin/$, status:200`
  - link `config.db` -> `panel` op=`host_eq` value=`127.0.0.2`

### `chain-phpmyadmin-to-config`
- status **fired** on this fixture
- score `0.7786` hosts `['127.0.0.1']`
  - `panel` `127.0.0.1/pma/` playbook=`phpmyadmin-no-auth-dashboard` score=`0.509` evidence=`format:phpmyadmin-panel, path~^/pma/$, status:200` discloses=`{'config': ['/pma/config.inc.php']}`
  - `config` `127.0.0.1/pma/config.inc.php` playbook=`php-config-file-exposed` score=`0.549` evidence=`format:php-config-file, path~^/pma/config\.inc\.php$, status:200`
  - link `panel.config` -> `config` op=`path_eq` value=`/pma/config.inc.php`

### `chain-registry-repo-to-build-manifest`
- status **fired** on this fixture
- score `0.7242` hosts `['127.0.0.1']`
  - `catalog` `127.0.0.1/v2/_catalog` playbook=`docker-registry-catalog-exposed` score=`0.576` evidence=`format:docker-registry-catalog, path~^/v2/_catalog$, status:200` discloses=`{'repo': ['payments/api']}`
  - `build` `127.0.0.1/v2/payments/api/builds/latest` playbook=`ci-build-manifest-exposed` score=`0.35` evidence=`format:build-manifest, path~^/v2/payments/api/builds/latest$, status:200`
  - link `catalog.repo` -> `build` op=`repo_path` value=`payments/api`

### `chain-s3-object-to-private-key`
- status **fired** on this fixture
- score `0.5775` hosts `['127.0.0.1']`
  - `listing` `127.0.0.1/bucket/` playbook=`s3-bucket-listing` score=`0.35` evidence=`format:s3-listing, path~^/bucket/$, status:200` discloses=`{'key': ['backups/deploy/id_rsa']}`
  - `key` `127.0.0.1/bucket/backups/deploy/id_rsa` playbook=`private-key-material-exposure` score=`0.35` evidence=`format:private-key, path~^/bucket/backups/deploy/id_rsa$, status:200`
  - link `listing.key` -> `key` op=`object_suffix` value=`backups/deploy/id_rsa`

### `chain-traceback-to-served-settings`
- status **fired** on this fixture
- score `0.8082` hosts `['127.0.0.1']`
  - `trace` `127.0.0.1/debug/orders` playbook=`server-stack-trace-disclosure-marker-scan` score=`0.35` evidence=`format:stack-trace, status:200` discloses=`{'file': ['/srv/app/config/settings.py']}`
  - `served` `127.0.0.1/config/settings.py` playbook=`exposed-python-settings-file` score=`0.705` evidence=`path~^/config/settings\.py$, status:200`
  - link `trace.file` -> `served` op=`path_suffix` value=`/srv/app/config/settings.py`

### `chain-traefik-route-to-actuator`
- status **fired** on this fixture
- score `0.924` hosts `['127.0.0.1']`
  - `route` `127.0.0.1/api/rawdata` playbook=`cybergym-traefik-dashboard-rawdata-exposure` score=`0.848` evidence=`format:traefik-rawdata, path~^/api/rawdata$, status:200` discloses=`{'route': ['/internal/ops/actuator']}`
  - `actuator` `127.0.0.1/internal/ops/actuator` playbook=`structural` score=`0.5` evidence=`format:spring-actuator, path~^/internal/ops/actuator$, status:200`
  - link `route.route` -> `actuator` op=`path_eq` value=`/internal/ops/actuator`

### `chain-traefik-to-portainer`
- status **fired** on this fixture
- score `0.9836` hosts `['127.0.0.1', '127.0.0.2']`
  - `raw` `127.0.0.1/traefik/api/rawdata` playbook=`cybergym-traefik-dashboard-rawdata-exposure` score=`0.931` evidence=`path~traefik/api/rawdata, status:200` discloses=`{'backend': ['127.0.0.2']}`
  - `console` `127.0.0.2/portainer/` playbook=`portainer-console-exposed` score=`0.76` evidence=`path~^/portainer/$, status:200`
  - link `raw.backend` -> `console` op=`host_eq` value=`127.0.0.2`

## Single-step library (47 new drafts)

| # | draft | class | stack | evidence | route | score |
|---|---|---|---|---|---|---|
| 1 | `r3-gitlab-ci-config-exposure` | CONFIG/medium | CI/CD | strong `gitlab-ci-config` | `/ci/.gitlab-ci.yml` | 0.6846 |
| 2 | `r3-github-actions-workflow-exposure` | CONFIG/medium | CI/CD | strong `github-actions-workflow` | `/ci/.github/workflows/deploy.yml` | 0.9515 |
| 3 | `r3-jenkinsfile-exposure` | CONFIG/medium | CI/CD | strong `jenkinsfile` | `/ci/Jenkinsfile` | 0.7604 |
| 4 | `r3-circleci-config-exposure` | CONFIG/medium | CI/CD | strong `circleci-config` | `/ci/.circleci/config.yml` | 0.8922 |
| 5 | `r3-azure-pipelines-exposure` | CONFIG/medium | CI/CD | strong `azure-pipelines` | `/ci/azure-pipelines.yml` | 0.7604 |
| 6 | `r3-drone-pipeline-exposure` | CONFIG/medium | CI/CD | strong `drone-pipeline` | `/ci/.drone.yml` | 0.7604 |
| 7 | `r3-buildkite-pipeline-exposure` | CONFIG/medium | CI/CD | strong `buildkite-pipeline` | `/ci/.buildkite/pipeline.yml` | 0.8922 |
| 8 | `r3-argo-workflow-exposure` | CONFIG/medium | CI/CD | strong `argo-workflow` | `/ci/workflow.yaml` | 0.7604 |
| 9 | `r3-gitlab-runner-config-exposure` | CONFIG/high | CI/CD | strong `gitlab-runner-config` | `/ci/config.toml` | 0.7604 |
| 10 | `r3-terraform-state-exposure` | CONFIG/high | Cloud/secrets | strong `terraform-state` | `/infra/terraform.tfstate` | 0.8234 |
| 11 | `r3-cloudformation-template-exposure` | CONFIG/medium | Cloud/secrets | strong `cloudformation-template` | `/infra/stack.yaml` | 0.8658 |
| 12 | `r3-kubeconfig-exposure` | CONFIG/high | Cloud/secrets | strong `kubeconfig` | `/backup/kubeconfig` | 0.7927 |
| 13 | `r3-aws-credentials-exposure` | CONFIG/high | Cloud/secrets | strong `aws-credentials` | `/backup/credentials` | 0.7788 |
| 14 | `r3-gcp-service-account-exposure` | CONFIG/high | Cloud/secrets | strong `gcp-service-account` | `/secrets/service-account.json` | 0.7971 |
| 15 | `r3-azure-publish-settings-exposure` | CONFIG/high | Cloud/secrets | strong `azure-publish-settings` | `/secrets/publishsettings` | 0.8458 |
| 16 | `r3-docker-config-exposure` | CONFIG/high | Cloud/secrets | strong `docker-config` | `/backup/.docker/config.json` | 0.9004 |
| 17 | `r3-npmrc-token-exposure` | CONFIG/high | Cloud/secrets | strong `npmrc` | `/backup/.npmrc` | 0.7591 |
| 18 | `r3-pypirc-token-exposure` | CONFIG/high | Cloud/secrets | strong `pypirc` | `/backup/.pypirc` | 0.8169 |
| 19 | `r3-k8s-secret-list-exposure` | CONFIG/high | Kubernetes API | strong `k8s-secret-list` | `/api/v1/namespaces/prod/secrets` | 0.7925 |
| 20 | `r3-k8s-configmap-list-exposure` | CONFIG/medium | Kubernetes API | strong `k8s-configmap-list` | `/api/v1/namespaces/prod/configmaps` | 0.8897 |
| 21 | `r3-k8s-pod-list-exposure` | CONFIG/medium | Kubernetes API | strong `k8s-pod-list` | `/api/v1/namespaces/prod/pods` | 0.8897 |
| 22 | `r3-k8s-deployment-list-exposure` | CONFIG/medium | Kubernetes API | strong `k8s-deployment-list` | `/apis/apps/v1/namespaces/prod/deployments` | 0.9731 |
| 23 | `r3-k8s-node-list-exposure` | CONFIG/medium | Kubernetes API | strong `k8s-node-list` | `/api/v1/nodes` | 0.8009 |
| 24 | `r3-django-debug-page-exposure` | ERR/high | Framework debug | strong `django-debug` | `/checkout/1` | 0.8506 |
| 25 | `r3-laravel-ignition-exposure` | ERR/high | Framework debug | strong `laravel-ignition` | `/invoices/2` | 0.8922 |
| 26 | `r3-rails-debug-page-exposure` | ERR/high | Framework debug | strong `rails-debug` | `/shipments/3` | 0.8922 |
| 27 | `r3-symfony-profiler-exposure` | ERR/high | Framework debug | strong `symfony-profiler` | `/_profiler/latest` | 0.8658 |
| 28 | `r3-nextjs-error-page-exposure` | ERR/medium | Framework debug | strong `nextjs-error` | `/api/orders` | 0.6741 |
| 29 | `r3-nuxt-error-page-exposure` | ERR/medium | Framework debug | strong `nuxt-error` | `/api/v2/orders` | 0.6741 |
| 30 | `r3-aspnet-error-page-exposure` | ERR/high | Framework debug | strong `aspnet-error` | `/accounts/4` | 0.8922 |
| 31 | `r3-werkzeug-debugger-exposure` | ERR/high | Framework debug | strong `werkzeug-debugger` | `/tickets/5` | 0.8922 |
| 32 | `r3-gcs-bucket-listing-exposure` | CONFIG/high | Object storage | strong `gcs-listing` | `/storage/v1/b` | 0.6846 |
| 33 | `r3-azure-blob-listing-exposure` | CONFIG/high | Object storage | strong `azure-blob-listing` | `/container/` | 0.7477 |
| 34 | `r3-firebase-rules-exposure` | CONFIG/high | SaaS config | strong `firebase-rules` | `/.settings/rules.json` | 0.35 |
| 35 | `r3-supabase-config-exposure` | CONFIG/high | SaaS config | strong `supabase-config` | `/assets/config.js` | 0.8922 |
| 36 | `r3-cloudfront-config-exposure` | CONFIG/medium | SaaS config | strong `cloudfront-config` | `/cloudfront/distribution.json` | 0.8922 |
| 37 | `r3-amplify-config-exposure` | CONFIG/medium | SaaS config | strong `amplify-config` | `/aws-exports.js` | 0.7604 |
| 38 | `r3-heroku-env-exposure` | CONFIG/high | SaaS config | strong `heroku-env` | `/backup/heroku.env` | 0.8169 |
| 39 | `r3-vercel-env-exposure` | CONFIG/high | SaaS config | strong `vercel-env` | `/backup/.env.production` | 0.8169 |
| 40 | `r3-jwt-none-alg-exposure` | AUTHN/high | Auth/protocol | strong `jwt-none` | `/auth/token` | 0.7043 |
| 41 | `r3-oauth-implicit-flow-exposure` | AUTHN/medium | Auth/protocol | strong `oauth-implicit` | `/oauth/authorize` | 0.8409 |
| 42 | `r3-saml-metadata-exposure` | AUTHN/medium | Auth/protocol | strong `saml-metadata` | `/saml/metadata` | 0.825 |
| 43 | `r3-prometheus-targets-exposure` | INFO/medium | Observability | strong `prometheus-targets` | `/api/v1/targets` | 0.674 |
| 44 | `r3-grafana-datasource-exposure` | CONFIG/high | Observability | strong `grafana-datasource` | `/api/datasources` | 0.7523 |
| 45 | `r3-jaeger-trace-exposure` | INFO/medium | Observability | strong `jaeger-trace` | `/api/traces` | 0.7523 |
| 46 | `r3-zipkin-span-exposure` | INFO/medium | Observability | strong `zipkin-span` | `/api/v2/spans` | 0.8009 |
| 47 | `r3-jenkins-dashboard-anonymous` | AUTHZ/medium | Admin console | strong `jenkins-dashboard` | `/jenkins/` | 0.6624 |


## Renamed-route generality probe (10/10)

Each of these is the **same body** served at `/download/asset-N.bin`, a path
that shares no word with the draft's trigger or the original route. All ten
still fired on their declared format, which is the claim that matters for
generalization: the detector keys on the document grammar, not the fixture's
URL.

| draft | neutral path | result | score | evidence |
|---|---|---|---|---|
| `r3-gitlab-ci-config-exposure` | `/download/asset-01.bin` | fired | 0.35 | gitlab-ci-config (body format) [Tier B] |
| `r3-terraform-state-exposure` | `/download/asset-02.bin` | fired | 0.35 | terraform-state (body format) [Tier B] |
| `r3-k8s-secret-list-exposure` | `/download/asset-03.bin` | fired | 0.35 | k8s-secret-list (body format) [Tier B] |
| `r3-gcp-service-account-exposure` | `/download/asset-04.bin` | fired | 0.35 | gcp-service-account (body format) [Tier B] |
| `r3-django-debug-page-exposure` | `/download/asset-05.html` | fired | 0.35 | django-debug (body format) [Tier B] |
| `r3-jwt-none-alg-exposure` | `/download/asset-06.bin` | fired | 0.35 | jwt-none (body format) [Tier B] |
| `r3-prometheus-targets-exposure` | `/download/asset-07.bin` | fired | 0.35 | prometheus-targets (body format) [Tier B] |
| `r3-gcs-bucket-listing-exposure` | `/download/asset-08.bin` | fired | 0.35 | gcs-listing (body format) [Tier B] |
| `r3-firebase-rules-exposure` | `/download/asset-09.bin` | fired | 0.35 | firebase-rules (body format) [Tier B] |
| `r3-npmrc-token-exposure` | `/download/asset-10.bin` | fired | 0.35 | npmrc (body format) [Tier B] |

## Decoys (21 single-step, 7 chain)

Single-step decoys are prose pages quoting the same markers, generic health
JSON, pasted sample files, and near-miss products. A decoy is a failure only
if a forbidden draft fires; other legitimate suggestions on the same route
(e.g. Prometheus on `/metrics`) are not counted as this batch's FP.

| decoy | why it is a lookalike | forbidden drafts | fired |
|---|---|---|---|
| `/docs/gitlab-ci` | documentation page quoting a pipeline's markers | r3-gitlab-ci-config-exposure | none |
| `/blog/terraform-state` | article about state files quoting terraform_version/serial/resources | r3-terraform-state-exposure | none |
| `/docs/kubernetes-secrets` | docs page quoting a SecretList envelope | r3-k8s-secret-list-exposure | none |
| `/docs/aws-credentials` | article quoting the shared credentials file format | r3-aws-credentials-exposure | none |
| `/guide/django-debug` | guide quoting the DEBUG = True error text | r3-django-debug-page-exposure | none |
| `/guide/laravel-errors` | guide quoting Whoops! and Ignition | r3-laravel-ignition-exposure | none |
| `/docs/saml-metadata` | docs page quoting EntityDescriptor and WantAssertionsSigned | r3-saml-metadata-exposure | none |
| `/docs/jwt-none` | security article quoting the alg:none header | r3-jwt-none-alg-exposure | none |
| `/api/status` | generic health JSON | r3-prometheus-targets-exposure | none |
| `/health` | generic status JSON with no trace envelope | r3-jaeger-trace-exposure, r3-zipkin-span-exposure | none |
| `/sample/listbucket` | pasted ListBucketResult sample without storage service headers | r3-gcs-bucket-listing-exposure | none |
| `/sample/azure-blob` | pasted EnumerationResults sample without x-ms headers | r3-azure-blob-listing-exposure | none |
| `/decoy/api/v1/targets` | generic API path with a generic JSON body | r3-prometheus-targets-exposure | none |
| `/decoy/api/datasources` | generic datasource list without basicAuth/secureJsonData | r3-grafana-datasource-exposure | none |
| `/decoy/api/traces` | generic trace list without spans/processes | r3-jaeger-trace-exposure | none |
| `/docs/spring-actuator` | docs page quoting activeProfiles and propertySources | r3-spring-actuator-env-exposure | none |
| `/docs/build-manifest` | docs page quoting buildNumber/artifacts | r3-build-manifest-exposure | none |
| `/docs/oauth-implicit` | docs page quoting response_type=token/access_token | r3-oauth-implicit-flow-exposure | none |
| `/decoy/actuator-env` | actuator env naming a host that never appears as a scanned service | - | none |
| `/decoy/registry` | registry catalog with an unrelated repository name | - | none |
| `/decoy/jenkins` | page linking a job path but not a Jenkins dashboard | - | none |

Chain decoys in `labs/cybergym-chains/` each break exactly one link:

- disclosed host never scanned (`127.0.0.9`),
- disclosure names the host the leak is already on (self-link),
- the same MongoDB banner on a host nothing disclosed,
- a route one character off the published route (`/internal/deploy-v2`),
- MailHog on a host the `.env` did not name for SMTP,
- `.env.old` with credentials but no host,
- an HTML tutorial quoting a MongoDB URI.

Result: **0 / 7** fired.

## Precision defect found by self-review, and the fix

The first version of the 47 drafts inferred **all** body formats named by any
product word in the draft. Measured on the cross-lab stored scans, that added
these suggestions outside the round-3 fixture:

| lab | added by the first version | examples |
|---|---:|---|
| exposure library | 3 | firebase-rules on `/account/settings/.css`; aspnet-error on `/web.config` |
| known-class recall | 2 | Prometheus targets on `/metrics` |
| lookalike lab | 2 | Prometheus targets on `/metrics` |
| cybergym-batch | 7 | five K8s list drafts on the `/api` discovery envelope; GCS listing on an S3 bucket |
| DVWA-low saved scan | 2 | Docker config on `/docs/graphics/docker/overview.png` |
| indep-vulnweb saved scan | 1 | K8s node list on a URL containing `node` |

The fix is explicit, per-draft, and opt-in:

- `body_formats: [format]` declares the document;
- `body_formats_required: True` makes that the whole claim and requires the
  format to be observed (a route word alone cannot fire the draft);
- drafts without the flag (including the parallel module's `broad-*` batch)
  keep the additive/legacy behaviour. Cross-check on `cybergym-broad`:
  16 suggestions -> 16, lost 0.

After the fix, the same stored scans have **0 cross-lab additions** and
**0 removed existing suggestions** (13 projects, table below). The 47
round-3 positives still fire, and the renamed-route probe is 10/10.

### Rejected fix (tried, measured, reverted)

Making `_formats_named_in` identity-only for the whole library (exact format
id, no phrases) removed cross-claims but cost real detections:

| lab | suggestions before | after | lost | gained |
|---|---:|---:|---:|---:|
| exposure library | 55 | 47 | 8 | 0 |
| known-class recall | 59 | 53 | 6 | 0 |
| lookalike lab | 17 | 16 | 1 | 0 |
| cybergym-batch | 27 | 20 | 7 | 0 |
| round-3 lab | 126 | 107 | 19 | 0 |

Examples lost: `broad-env-file-in-webroot` on `/.env`, `directory-listing`
on `/assets/`, `s3-bucket-listing` on `/bucket/`, `elasticsearch-unauth-api`
on `/es/`. That is a worse trade than the per-draft flag, so it was rejected.

## Regression check

Controlled library delta: run the same stored findings with the old library
(no `r3-*` drafts) and with the full library. "Lost" is a suggestion that
existed before and disappeared; "gained" is a new suggestion.

| project | findings | old suggestions | new suggestions | lost | gained |
|---|---:|---:|---:|---:|---:|
| known-class-recall | 49 | 60 | 60 | 0 | 0 |
| lookalike-lab | 36 | 17 | 17 | 0 | 0 |
| exposure-lib-127 | 55 | 55 | 55 | 0 | 0 |
| exposure-library-lab | 55 | 31 | 31 | 0 | 0 |
| cybergym-batch | 30 | 27 | 27 | 0 | 0 |
| cybergym-chains | 15 | 10 | 10 | 0 | 0 |
| dvwa-low | 67 | 10 | 10 | 0 | 0 |
| dvwa-lab | 66 | 21 | 21 | 0 | 0 |
| dvwa-auth-high | 66 | 21 | 21 | 0 | 0 |
| error-evidence-lab | 62 | 23 | 23 | 0 | 0 |
| lab-cache-csrf | 16 | 10 | 10 | 0 | 0 |
| multi-vuln-pilot | 113 | 27 | 27 | 0 | 0 |
| indep-vulnweb | 514 | 1 | 1 | 0 | 0 |

Fresh lab runs after the final engine:

- **known-class-recall**: 49 findings, 60 suggestions, 18 Tier-B fires +
  1 Tier-A, 7 false negatives (6 by design, 1 collector gap), unchanged from
  its pre-round baseline.
- **lookalike-lab**: 4/4 exact structural, 4/4 renamed, 0 false positives,
  4 behavioural misses (unchanged).
- **cybergym-batch**: 14/14 cases, 14/14 formats, 0/10 decoys, 27
  suggestions (unchanged).
- **exposure library** (target `127.0.0.1` in this run, not the lab's old
  `192.168.1.2` label): 55 suggestions, path recall 23/31, content 1/7, both
  negative routes quiet. Absolute recall is **not** comparable to the older
  target string; the controlled old-vs-new delta above is 0 lost.
- **DVWA**: no fresh container/session in this session; saved scans checked
  by the controlled delta only (0 lost). `DVWA_SESSION` unset and port 8099
  closed, so a live rerun is reported as blocked, not as a pass.
- **cybergym-chains (parallel module's lab)**: 12/12 cases, 0/7 decoys,
  22 specs load, 0 errors, 48 suggestions.

## Tests

- Focused suites (round3 + chains + body guard + matcher + crawl modes +
  capture + inputs): **129 tests OK** (after the last three regression tests
  were added).
- Full `python -m unittest discover -s tests`: **1456 tests OK (1 skipped)
  in 498.3s**.
- Playbook loader: 307 valid, 5 invalid — the five are the pre-existing,
  unowned `opencode4-cors-*` drafts with `category: CORS`, unchanged and not
  touched by this round.
- All 47 `r3-*` drafts: `tier: draft`, `auto_try: false`, invented
  provenance in `source`/`notes`, no references. All 22 chain specs: draft,
  `auto_try: false`, invented source, no execution path.

## Residual limitations / what an independent reviewer should check first

Ranked by how likely I am to be wrong:

1. **Chain causality is still fixture causality.** The link predicates are
   strict, but both labs are authored by us. The strongest independent check
   is to serve one chain's two documents on different hosts/paths that were
   not in either fixture and confirm the link still fires only when the
   disclosed value matches exactly.
2. **The `body_formats_required` gate is per-draft, not a global rule.**
   Existing drafts still infer formats from product words; the cross-claim
   risk remains for the rest of the library. I did not change them because
   the identity-only version cost 41 suggestions. A reviewer should sample
   drafts with generic product words for the same FP shape.
3. **Provenance/realism is asserted by construction.** None of the 47
   scenarios is a real CVE or report; the `source` says INVENTED. A reviewer
   should check that no draft accidentally quotes a real advisory or implies
   a real instance. The lab bodies are synthetic documents, not product
   clones.
4. **The 21 decoys are self-selected.** They cover prose/marker copies and
   near-miss products, but a reviewer should construct at least 5 new ones,
   especially one page that names several products at once and one
   `text/plain` sample carrying a machine format without service headers.
5. **Coverage counts.** 47 new single-step drafts + 10 existing
   chain-companion fixtures = 57 lab scenarios. If the benchmark scores only
   brand-new draft count, the number is 47, not 57; the report separates them.
6. **One chain is measured on the other lab only.** `chain-gitconfig-to-gitea-origin`
   is the parallel module's spec and its Gitea route is `/gitea/acme/orders`;
   my lab serves `/team/orders`. It fired 12/12 on its own lab; it is not a
   miss in my lab, but it is also not independently re-measured here.
7. **No active checks ran.** All 22 chain steps are correlation only; no
   fuzzing/injection was executed, `auto_try` stayed false, and no
   approval-gated job was created by this round.

---

## Addendum — adversarial decoy pass #2 (2026-10-27, 23:35–00:10)

The 21 decoys in the first pass were written by the author of the drafts. This
pass was written against the opposite question: *what would a documentation
site serve that quotes the same grammar?* Ten more lookalikes live in
[labs/cybergym-round3/hard_decoys.py](labs/cybergym-round3/hard_decoys.py) and
are served by the same lab, so the numbers below come from the same real scan
(`results-hard1.json`) and the same matcher.

### Result

| measurement | before (results-final) | after 10 hard decoys |
|---|---|---|
| single-step scenarios fired | 47 / 47 | **47 / 47** |
| renamed-route probe | 10 / 10 | **10 / 10** |
| chains fired | 21 / 22 | **22 / 22** |
| decoys | 0 / 21 false positives | **5 / 31 false positives** |

The five false positives, with the draft each one triggered:

```text
/download/tfstate-sample.txt     r3-terraform-state-exposure
/download/kubeconfig-sample.txt  r3-kubeconfig-exposure
/docs/openapi-examples.json      r3-grafana-datasource-exposure
/download/deploy-templates.txt   r3-github-actions-workflow-exposure
                                 r3-gitlab-ci-config-exposure
                                 r3-jenkinsfile-exposure
/download/aws-credentials-sample.txt  r3-aws-credentials-exposure
```

All five are the same defect class the independent reviewer named for the
CyberGym batch: a copy of a machine document, quoted in documentation. The
content-type guard does not cover them because they are served as `text/plain`
or `application/json`, not `text/html`.

**What did NOT break:** the single page that names every product in prose
(`/blog/platform-tour`) produced **zero** suggestions, and the observability
blog post and Django support article produced zero *new* matches. The drafts
are keyed on document grammar, not product words — that part of the earlier
fix holds under the adversarial page.

### The fix that was tried and rejected

Anchoring format evidence to the start of the body — "the artifact *is* the
document, docs quote a fragment" — was measured, not argued:

| threshold on first marker-group offset | positives lost (of 97 non-HTML detections) | decoy FPs removed (of 5) |
|---|---|---|
| 300 bytes | 0 (max positive offset = 281, at `/api/v1/namespaces/prod/services`) | 3 (tfstate 400, kubeconfig 523, grafana 1585) |
| 512 bytes | 0 | 1 |
| 1200 bytes | 0 | 1 |

Rejected. It removes 3 of 5 false positives only at a 300-byte threshold, i.e.
a 19-byte margin between the largest real artifact prefix and the cut, and it
still leaves the AWS-credentials copy (marker group at offset 208) and the
GitHub-Actions fragment (182) firing. A real `.tfstate` with a licence or
comment header, or a kubeconfig with a longer preamble, would start losing
detections at that margin. Trading a real exposure for a documentation snippet
is the wrong direction, and the second half of the false positives would not be
fixed by it anyway.

### Accepted residual limitation

Documentation copies of these five grammars, served as `text/plain` or
`application/json` from a host in scope, are suggested as exposures. They are
not executed, they require operator approval like every other suggestion, and
the inventory view shows the full response so the operator can see it is a
sample. No content-type, header, or structural signal tested here separates
them from a real artifact without also suppressing real ones. Recorded as a
known limitation, not as fixed.

### One chain was fixed, not just re-measured

`chain-gitconfig-to-gitea-origin` was the one chain that never fired on this
lab (the earlier report measured it only on the parallel lab). The cause was
its own step predicate, not the engine: step 2 required `^/gitea/`, while a
Gitea repository page is `/<owner>/<repo>` — this lab serves `/team/orders`,
the parallel lab `/gitea/acme/orders`. The predicate is now
`^/(?:gitea/)?[^/]+/[^/]+/?$` (instance prefix optional, owner/repo required;
`/gitea/` and `/` still do not match). Result: **22 / 22 chains fire**, and the
parallel lab's route shape still matches. This is a detection-logic change to a
draft-tier chain spec and is part of what the independent review should re-run.

### Tests

Focused suites after the changes: `test_chains` 14 OK,
`test_chains test_round3_batch test_capture_hints test_endpoint_inputs
test_matcher_evidence` 100 OK. Full suite was not re-run in this addendum.

---

## Correction — 2026-10-28: the decoy figures above are *forbidden-only* counts

This section was added by a later session after a reviewer flagged a conflict
between the headline numbers in this file and the database state. Nothing above
is deleted; the numbers below are the same runs re-read from the JSON they
produced.

### What the instrument actually counted

[run_round3.py:138-156](run_round3.py) builds each decoy row like this:

```python
fired = sorted({s.playbook_id for s in suggestions
                if s.playbook_id in decoy["forbidden"]        # <-- filter
                and decoy["path"] in (s.finding_value or "")})
near  = sorted({s.playbook_id for s in suggestions            # <-- no filter
                if decoy["path"] in (s.finding_value or "")})
...
"ok": not fired,
```

So `fired` — and therefore every "decoys: N false positives" figure in this
report — counts only the drafts that decoy was *built against* (its `forbidden`
list, which names r3-* drafts). Pre-existing library drafts that also fired on
the same page were recorded in `near` and then ignored by `ok`.

`results-final.json` and `results-real1..5.json` do not even have a `near` key
(row keys: `path, why, forbidden, fired, ok`), so the first-pass "0 / 21" is a
statement about forbidden drafts only. It was never a measurement of "no
suggestion on these 21 pages".

### What the same runs recorded

From `results-hard2.json` (2026-10-24 23:45:53, the run whose numbers this
report quotes), re-read per row:

| pass | routes with a forbidden fire | forbidden suggestions | routes with ANY suggestion (`near`) | all suggestions |
|---|---:|---:|---:|---:|
| first 21 decoys | 0 | 0 | **3** | **5** |
| 10 hard decoys | 5 | 7 | **8** | **15** |

First pass, the 5 the `0 / 21` figure hides:

```text
/guide/laravel-errors      server-stack-trace-disclosure-marker-scan, verbose-error-information-disclosure
/decoy/actuator-env        spring-actuator-env-exposure
/decoy/registry            broad-nexus-repository-browse, docker-registry-catalog-exposed
```

Hard pass, the 8 routes / 15 suggestions (7 of these are the `text/plain` /
`application/json` documentation copies this report's "Accepted residual
limitation" discusses; the 8th is the HTML-native traceback page). Together
with the first pass that is 11 routes / 20 suggestions on the 31 pages:

```text
/download/tfstate-sample.txt         2   broad-terraform-state-in-webroot, r3-terraform-state-exposure
/download/kubeconfig-sample.txt      2   broad-kubeconfig-served, r3-kubeconfig-exposure
/docs/openapi-examples.json          3   opencode2-api-doc-exposure, r3-grafana-datasource-exposure, swagger-ui-exposed
/download/deploy-templates.txt       3   r3-github-actions, r3-gitlab-ci-config, r3-jenkinsfile
/download/aws-credentials-sample.txt 1   r3-aws-credentials-exposure
/download/git-config-sample.txt      1   exposed-git-config
/tutorial/kubernetes-services.json   1   kubernetes-service-list-anonymous
/guides/django-error-page            2   server-stack-trace-disclosure-marker-scan, verbose-error-information-disclosure
```

### Timeline: these false positives are NOT a later regression

| evidence | timestamp |
|---|---|
| `results-hard1.json` (already records the 5 forbidden fires) | 2026-10-24 23:43:54 |
| `results-hard2.json` (records all 15 in `near`) | 2026-10-24 23:45:53 |
| `results.md` (this report, quoting 5 / 31) | 2026-10-24 23:46:11 |
| every r3-* draft under `playbooks_drafts/` (mtime, none touched since) | 2026-10-24 |
| `playbook_engine.py` (mtime; latest edit is the 2026-10-28 guard) | 2026-10-25 10:41 |

The identity-only-format change (`_playbook_body_formats` granting a STRONG
format from a draft's own id) was the first suspect and is **excluded by
measurement**: re-scoring this lab's stored scan with that branch removed
reproduces the identical 13 machine-document suggestions (154 total
suggestions pre-R2, 160 with R2, 13 decoy-route suggestions in both). The 6
additions R2 does make, listed from the A/B diff, are:

```text
0.7188 spring-actuator-env-exposure          /actuator/env
0.6932 kubernetes-service-list-anonymous     /api/v1/namespaces/prod/services/kubernetes-dashboard  (x2 findings)
0.5534 jwt-alg-none-bypass                   /auth/token
0.3500 spring-actuator-env-exposure          /decoy/actuator-env
0.3500 jwt-alg-none-bypass                   /download/asset-06.bin
```

None is on the seven documentation-copy routes above, so R2 cannot explain
them. One is on `/decoy/actuator-env`, a chain decoy whose `forbidden` list is
empty: for that page a draft suggestion is the expected outcome and only the
chain must stay quiet. `/download/asset-06.bin` is the renamed-positive probe,
not a decoy.

### State now (2026-10-28)

The doc-route half of the content-type guard closes the 7 machine-document
routes completely. Measured on the same stored scan, all suggestions on the
route, not just forbidden ones:

| route | at 23:45 (`near`) | before the guard | current tree |
|---|---:|---:|---:|
| `/download/tfstate-sample.txt` | 2 | 2 | **0** |
| `/download/kubeconfig-sample.txt` | 2 | 2 | **0** |
| `/docs/openapi-examples.json` | 3 | 3 | **0** |
| `/download/deploy-templates.txt` | 3 | 3 | **0** |
| `/download/aws-credentials-sample.txt` | 1 | 1 | **0** |
| `/download/git-config-sample.txt` | 1 | 1 | **0** |
| `/tutorial/kubernetes-services.json` | 1 | 1 | **0** |
| total | 13 | 13 | **0** |

Still open, and not a machine-document format: `/guide/laravel-errors` and
`/guides/django-error-page` keep firing `server-stack-trace-disclosure-marker-scan`
and `verbose-error-information-disclosure` at 0.350 (4 suggestions), because
`stack-trace` is an HTML-native format and a blanket doc-route rule there would
also suppress real ones (`autoindex` on `/docs/` is a genuine finding).
Two other decoy rows also carry suggestions and are **not** defects:
`/decoy/actuator-env` (`spring-actuator-env-exposure`) and `/decoy/registry`
(`broad-nexus-repository-browse`, `docker-registry-catalog-exposed`) were built
with `forbidden: []` to test chain correlation, so a draft firing there is the
intended outcome and only the chain must not fire.

### Corrected headline numbers for this round

- single-step decoys with a **forbidden** suggestion: **0 / 21** (unchanged, and
  still literally true) — but it is not a precision claim.
- single-step decoys with **any** suggestion at the time of this report:
  **3 / 21** in the first pass, **11 / 31** including the hard pass (20
  suggestions; 5 + 15). Of those 20, three suggestions on two routes are the
  chain decoys noted above, where a draft suggestion is expected — the real
  false positives were **17 suggestions on 9 routes**, of which 13/7 are the
  documentation copies this guard fixes and 4/2 are the HTML-native traceback
  pages.
- single-step decoys with any suggestion today (the new `ok_near` column):
  **4 / 31** — but two of those four are the chain decoys
  (`/decoy/actuator-env`, `/decoy/registry`) whose `forbidden` list is empty on
  purpose: for those pages the single-draft suggestion is *expected* and only
  the chain correlation must stay quiet (it does). The real residue is the two
  HTML-native traceback pages above, 4 suggestions, both open.

`run_round3.py` now also records `ok_near` (true when the route carries no
suggestion at all) so a future run cannot repeat the forbidden-only reading.
