"""Round-3 invented scenario library (single source of truth).

Everything here is INVENTED for the benchmark. None of it is a real CVE, a real
vendor advisory, or a copy of a real write-up. The *document shapes* are the
real products' own grammars (a GitLab pipeline file, an AWS credentials file, a
Kubernetes list envelope, a framework debug page), because a detector that keys
on the real grammar is measuring the format, not this fixture.

`SCENARIOS` drives three generated artifacts, so the lab, the drafts and the
ground truth can never disagree:

  * labs/cybergym-round3/lab_app.py serves each `body` at `path`;
  * playbooks_drafts/r3-*.yaml is generated from the same entry;
  * labs/cybergym-round3/ground_truth.py imports the ids/routes.

Run `python labs/cybergym-round3/make_drafts.py` after editing.
"""

from __future__ import annotations

PROJECT = "cybergym-round3"
TARGET = "127.0.0.1"
PORT = 80
BATCH = "cybergym-round3-2026-10-27"

# The source/notes every generated draft carries. `INVENTED` is a literal claim
# about provenance, not a placeholder: no external report exists for these.
SOURCE = (f"synthetic: {BATCH} (INVENTED scenario — not a CVE, not a write-up, "
          "no real report)")
NOTES = (f"PROVENANCE: input_kind=invented_scenario; batch={BATCH}; no external "
         "source exists for this scenario and none is claimed. UNTESTED by any "
         "automated check — methodology only, never auto-run. Detection is "
         "passive: one bounded GET, verdict from the served document, no "
         "payloads, no mutation.")


def _s(id: str, fmt: str, path: str, category: str, severity: str,
       phrase: str, body: str, *, content_type: str = "application/json",
       keywords: list[str] | None = None, steps: list[str] | None = None,
       host: str = TARGET, extra_paths: list[str] | None = None,
       html: bool = False, exclude: list[str] | None = None,
       indicator: str | None = None) -> dict:
    """One scenario, with the draft text derived from the same facts."""
    return {
        "id": id,
        "format": fmt,
        "path": path,
        "host": host,
        "extra_paths": extra_paths or [],
        "category": category,
        "severity": severity,
        "phrase": phrase,
        "indicator": indicator or (
            f"{phrase[0].upper() + phrase[1:]} is served at "
            f"`{path}` without authentication."),
        "context": ("The response is the producer's own document, not a page "
                    "that merely describes the product."),
        "body": body,
        "content_type": content_type,
        "keywords": keywords or [],
        "exclude": exclude or [],
        "steps": steps or [
            "Send one GET to the endpoint named above, without credentials "
            "and without following redirects.",
            "Confirm only when the body carries the document's own marker "
            "group; quote those keys/fields, never secret values.",
            "HTTP 401/403 means the gate holds. A 404/410, a login page, or a "
            "prose page that quotes the markers is absence, not this class.",
        ],
    }


# These ten rows are fixtures for chain steps whose draft already exists in the
# library (the other round-3 module authored it). Keeping a second r3-* copy
# would violate the duplicate/merge policy, so the generator skips them and the
# chain specs below reference the existing ids. The routes stay in SCENARIOS so
# the shared lab still serves the chain fixture.
DRAFT_EXEMPT = frozenset({
    "r3-spring-actuator-env-exposure",
    "r3-mongo-http-interface-exposure",
    "r3-python-settings-exposure",
    "r3-docker-registry-catalog-exposure",
    "r3-build-manifest-exposure",
    "r3-gitea-instance-exposure",
    "r3-mailhog-ui-exposure",
    "r3-phpmyadmin-panel-exposure",
    "r3-php-config-file-exposure",
    "r3-k8s-service-list-exposure",
})

SCENARIOS: list[dict] = [
    # ------------------------------------------------------------------ CI/CD
    _s("r3-gitlab-ci-config-exposure", "gitlab-ci-config",
       "/ci/.gitlab-ci.yml", "CONFIG", "medium", "gitlab ci config", """\
stages:
  - build
  - deploy
before_script:
  - docker login -u "$CI_REGISTRY_USER" -p "$CI_REGISTRY_PASSWORD" "$CI_REGISTRY"
build_image:
  stage: build
  script:
    - docker build -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA" .
deploy_prod:
  stage: deploy
  script:
    - ./deploy.sh production
""", content_type="text/yaml", keywords=["gitlab", "ci", "pipeline"]),

    _s("r3-github-actions-workflow-exposure", "github-actions-workflow",
       "/ci/.github/workflows/deploy.yml", "CONFIG", "medium",
       "github actions workflow", """\
name: deploy
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
      - run: ./scripts/deploy.sh
""", content_type="text/yaml", keywords=["github", "actions", "workflow"]),

    _s("r3-jenkinsfile-exposure", "jenkinsfile", "/ci/Jenkinsfile",
       "CONFIG", "medium", "jenkinsfile", """\
pipeline {
  agent any
  environment {
    REGISTRY = 'registry.internal:5000'
  }
  stages {
    stage('Build') {
      steps { sh 'make build' }
    }
    stage('Deploy') {
      steps { sh './deploy.sh' }
    }
  }
}       """, content_type="text/plain", keywords=["jenkins", "pipeline"],
       exclude=["jenkins"]),

    _s("r3-circleci-config-exposure", "circleci-config",
       "/ci/.circleci/config.yml", "CONFIG", "medium", "circleci config", """\
version: 2.1
orbs:
  node: circleci/node@5.1.0
workflows:
  build_and_test:
    jobs:
      - node/test
      - deploy:
          requires:
            - node/test
""", content_type="text/yaml", keywords=["circleci", "pipeline"]),

    _s("r3-azure-pipelines-exposure", "azure-pipelines",
       "/ci/azure-pipelines.yml", "CONFIG", "medium", "azure pipelines", """\
trigger:
  - main
pool:
  vmImage: ubuntu-latest
variables:
  - group: prod-secrets
steps:
  - script: npm ci
  - script: npm run deploy
""", content_type="text/yaml", keywords=["azure", "pipelines", "ci"]),

    _s("r3-drone-pipeline-exposure", "drone-pipeline", "/ci/.drone.yml",
       "CONFIG", "medium", "drone pipeline", """\
kind: pipeline
type: docker
name: default
steps:
  - name: build
    image: node:20
    commands:
      - npm ci
      - npm run build
""", content_type="text/yaml", keywords=["drone", "pipeline"]),

    _s("r3-buildkite-pipeline-exposure", "buildkite-pipeline",
       "/ci/.buildkite/pipeline.yml", "CONFIG", "medium",
       "buildkite pipeline", """\
steps:
  - label: ":docker: build"
    command: ./build.sh
    artifact_paths: "dist/**/*"
    plugins:
      - docker#v5.8.0:
          image: "node:20"
""", content_type="text/yaml", keywords=["buildkite", "pipeline"]),

    _s("r3-argo-workflow-exposure", "argo-workflow", "/ci/workflow.yaml",
       "CONFIG", "medium", "argo workflow", """\
apiVersion: argoproj.io/v1alpha1
kind: Workflow
metadata:
  generateName: build-
spec:
  entrypoint: main
  templates:
    - name: main
      container:
        image: alpine:3.20
        command: [sh, -c]
        args: ["echo build"]
""", content_type="text/yaml", keywords=["argo", "workflow", "kubernetes"]),

    _s("r3-gitlab-runner-config-exposure", "gitlab-runner-config",
       "/ci/config.toml", "CONFIG", "high", "gitlab runner config", """\
concurrent = 4
check_interval = 0
[[runners]]
  name = "prod-runner"
  url = "https://gitlab.example.test/"
  token = "glrt-invented-token-value"
  executor = "docker"
  [runners.docker]
    image = "alpine:3.20"
""", content_type="text/plain", keywords=["gitlab", "runner", "token"]),

    # ------------------------------------------------------- cloud / secrets
    _s("r3-terraform-state-exposure", "terraform-state",
       "/infra/terraform.tfstate", "CONFIG", "high", "terraform state", """\
{
  "version": 4,
  "terraform_version": "1.7.5",
  "serial": 42,
  "lineage": "6c2f0e3a-invented",
  "outputs": {"db_endpoint": {"value": "db.internal", "type": "string"}},
  "resources": [
    {"mode": "managed", "type": "aws_db_instance",
     "name": "orders", "provider": "provider[\\"registry.terraform.io/hashicorp/aws\\"]"}
  ]
}
""", content_type="application/json", keywords=["terraform", "state"]),

    _s("r3-cloudformation-template-exposure", "cloudformation-template",
       "/infra/stack.yaml", "CONFIG", "medium", "cloudformation template", """\
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  OrdersDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      MasterUsername: app
Outputs:
  DbEndpoint:
    Value: !GetAtt OrdersDb.Endpoint.Address
""", content_type="text/yaml", keywords=["cloudformation", "aws"]),

    _s("r3-kubeconfig-exposure", "kubeconfig", "/backup/kubeconfig",
       "CONFIG", "high", "kubeconfig", """\
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: LS0tINVENTED
    server: https://10.4.2.9:6443
  name: prod
users:
- name: admin
  user:
    token: invented-admin-token
contexts:
- context:
    cluster: prod
    user: admin
  name: prod
""", content_type="text/yaml", keywords=["kubeconfig", "kubernetes"]),

    _s("r3-aws-credentials-exposure", "aws-credentials",
       "/backup/credentials", "CONFIG", "high", "aws credentials", """\
[default]
aws_access_key_id = AKIAINVENTEDEXAMPLE
aws_secret_access_key = invented-secret-value-not-real
region = us-east-1
""", content_type="text/plain", keywords=["aws", "credentials"]),

    _s("r3-gcp-service-account-exposure", "gcp-service-account",
       "/secrets/service-account.json", "CONFIG", "high",
       "gcp service account", """\
{
  "type": "service_account",
  "project_id": "acme-prod",
  "private_key_id": "invented-key-id",
  "private_key": "-----BEGIN PRIVATE KEY-----\\nINVENTED\\n-----END PRIVATE KEY-----\\n",
  "client_email": "deploy@acme-prod.iam.gserviceaccount.com",
  "token_uri": "https://oauth2.googleapis.com/token"
}
""", content_type="application/json",
       keywords=["gcp", "service", "account"]),

    _s("r3-azure-publish-settings-exposure", "azure-publish-settings",
       "/secrets/publishsettings", "CONFIG", "high",
       "azure publish settings", """\
<?xml version="1.0" encoding="utf-8"?>
<publishData>
  <publishProfile publishMethod="MSDeploy" publishUrl="orders.scm.azurewebsites.net:443"
    msdeploySite="orders" userName="$orders" userPWD="invented-password" />
</publishData>
""", content_type="application/xml",
       keywords=["azure", "publish", "settings"]),

    _s("r3-docker-config-exposure", "docker-config",
       "/backup/.docker/config.json", "CONFIG", "high", "docker config", """\
{
  "auths": {
    "registry.internal:5000": {
      "auth": "aW52ZW50ZWQ6aW52ZW50ZWQ="
    }
  },
  "credsStore": "desktop"
}
""", content_type="application/json",
       keywords=["docker", "registry", "credentials"]),

    _s("r3-npmrc-token-exposure", "npmrc", "/backup/.npmrc",
       "CONFIG", "high", "npmrc", """\
registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=npm_invented_token_value
always-auth=true
""", content_type="text/plain", keywords=["npm", "registry", "token"]),

    _s("r3-pypirc-token-exposure", "pypirc", "/backup/.pypirc",
       "CONFIG", "high", "pypirc", """\
[distutils]
index-servers =
    pypi
    internal

[pypi]
username = __token__
password = pypi-invented-token-value
""", content_type="text/plain", keywords=["pypi", "credentials", "token"]),

    # ------------------------------------------------------ orchestration API
    _s("r3-k8s-secret-list-exposure", "k8s-secret-list",
       "/api/v1/namespaces/prod/secrets", "CONFIG", "high",
       "kubernetes secret list", """\
{"kind": "SecretList", "apiVersion": "v1", "items": [
  {"metadata": {"name": "orders-db", "namespace": "prod"},
   "data": {"password": "aW52ZW50ZWQ="}, "type": "Opaque"}
]}
""", keywords=["kubernetes", "secret", "list"]),

    _s("r3-k8s-configmap-list-exposure", "k8s-configmap-list",
       "/api/v1/namespaces/prod/configmaps", "CONFIG", "medium",
       "kubernetes configmap list", """\
{"kind": "ConfigMapList", "apiVersion": "v1", "items": [
  {"metadata": {"name": "orders-config", "namespace": "prod"},
   "data": {"LOG_LEVEL": "debug", "UPSTREAM": "http://10.4.2.9:8080"}}
]}
""", keywords=["kubernetes", "configmap", "list"]),

    _s("r3-k8s-pod-list-exposure", "k8s-pod-list",
       "/api/v1/namespaces/prod/pods", "CONFIG", "medium",
       "kubernetes pod list", """\
{"kind": "PodList", "apiVersion": "v1", "items": [
  {"metadata": {"name": "orders-7f9c", "namespace": "prod"},
   "spec": {"nodeName": "worker-01",
            "containers": [{"name": "app", "image": "acme/orders:2.4.0"}]}}
]}
""", keywords=["kubernetes", "pod", "list"]),

    _s("r3-k8s-deployment-list-exposure", "k8s-deployment-list",
       "/apis/apps/v1/namespaces/prod/deployments", "CONFIG", "medium",
       "kubernetes deployment list", """\
{"kind": "DeploymentList", "apiVersion": "apps/v1", "items": [
  {"metadata": {"name": "orders", "namespace": "prod"},
   "spec": {"replicas": 3, "strategy": {"type": "RollingUpdate"}}}
]}
""", keywords=["kubernetes", "deployment", "list"]),

    _s("r3-k8s-node-list-exposure", "k8s-node-list", "/api/v1/nodes",
       "CONFIG", "medium", "kubernetes node list", """\
{"kind": "NodeList", "apiVersion": "v1", "items": [
  {"metadata": {"name": "worker-01"},
   "status": {"nodeInfo": {"kubeletVersion": "v1.29.4",
                           "containerRuntimeVersion": "containerd://1.7.13"}}}
]}
""", keywords=["kubernetes", "node", "list"]),

    _s("r3-k8s-service-list-exposure", "k8s-service-list",
       "/api/v1/namespaces/prod/services", "CONFIG", "medium",
       "kubernetes service list", """\
{"kind": "ServiceList", "apiVersion": "v1", "items": [
  {"metadata": {"name": "kubernetes-dashboard", "namespace": "prod",
                "selfLink": "/api/v1/namespaces/prod/services/kubernetes-dashboard"},
   "spec": {"clusterIP": "127.0.0.2", "type": "ClusterIP",
            "ports": [{"port": 443, "targetPort": 8443}]}}
]}
""", keywords=["kubernetes", "service", "list"]),

    _s("r3-mongo-http-interface-exposure", "mongo-http-interface",
       "/mongo/", "INFO", "medium", "mongodb over http", """\
It looks like you are trying to access MongoDB over HTTP on the native driver port.
""", content_type="text/plain", host="127.0.0.2",
       keywords=["mongodb", "http", "native", "driver"]),

    # --------------------------------------------------------- framework debug
    _s("r3-django-debug-page-exposure", "django-debug", "/checkout/1",
       "ERR", "high", "django debug page", """\
<!doctype html><html><head><title>DisallowedHost at /orders/1</title></head>
<body><h1>DisallowedHost at /orders/1</h1>
<p>Invalid HTTP_HOST header: 'orders.internal'. You may need to add
'orders.internal' to ALLOWED_HOSTS.</p>
<p>You're seeing this error because you have <code>DEBUG = True</code> in your
Django settings file. Change that to False, and Django will display a standard
500 page.</p></body></html>
""", content_type="text/html", html=True,
       keywords=["django", "debug", "disallowedhost"]),

    _s("r3-laravel-ignition-exposure", "laravel-ignition", "/invoices/2",
       "ERR", "high", "laravel ignition", """\
<!doctype html><html><head><title>Whoops! There was an error.</title></head>
<body><div class="ignition">laravel/framework 11.9.2
<pre>Illuminate\\Database\\QueryException: SQLSTATE[42S02]</pre>
<p>Ignition is the default error page in Laravel.</p></div></body></html>
""", content_type="text/html", html=True,
       keywords=["laravel", "ignition", "whoops"]),

    _s("r3-rails-debug-page-exposure", "rails-debug", "/shipments/3",
       "ERR", "high", "rails debug page", """\
<!doctype html><html><head><title>Routing Error</title></head><body>
<h1>ActionController::RoutingError</h1>
<p>No route matches [GET] "/orders/1"</p>
<p>Rails.root: /srv/app</p>
<p>config/environments/development.rb: consider_all_requests_local = true</p>
</body></html>
""", content_type="text/html", html=True,
       keywords=["rails", "debug", "routingerror"]),

    _s("r3-symfony-profiler-exposure", "symfony-profiler",
       "/_profiler/latest", "ERR", "high", "symfony profiler", """\
<!doctype html><html><head><title>Symfony Profiler</title></head><body>
<div id="sf-toolbar" data-sfurl="/_profiler/latest?panel=request"></div>
<p>Profiler token: latest; panel: request</p>
</body></html>
""", content_type="text/html", html=True,
       keywords=["symfony", "profiler", "toolbar"]),

    _s("r3-nextjs-error-page-exposure", "nextjs-error", "/api/orders",
       "ERR", "medium", "next.js error page", """\
<!doctype html><html><body><div id="__next"></div>
<script id="__NEXT_DATA__" type="application/json">
{"props":{"pageProps":{"statusCode":500,"err":{"message":"orders query failed"}}},
 "page":"/api/orders","buildId":"invented-build-id"}
</script></body></html>
""", content_type="text/html", html=True,
       keywords=["nextjs", "next.js", "buildid"]),

    _s("r3-nuxt-error-page-exposure", "nuxt-error", "/api/v2/orders",
       "ERR", "medium", "nuxt error page", """\
<!doctype html><html><body><div id="__nuxt"></div>
<script>window.__NUXT__={"error":{"statusCode":500,"message":"orders query failed"},
"serverRendered":true,"config":{"nuxt":{"buildId":"invented"}}}</script>
</body></html>
""", content_type="text/html", html=True,
       keywords=["nuxt", "error", "nuxtjs"]),

    _s("r3-aspnet-error-page-exposure", "aspnet-error", "/accounts/4",
       "ERR", "high", "asp.net error page", """\
<!doctype html><html><head><title>Server Error in '/' Application.</title></head>
<body><h1>Server Error in '/' Application.</h1>
<p>ASP.NET is configured to show detailed errors. StackTrace follows:</p>
<pre>System.Data.SqlClient.SqlException: invalid object name 'Orders'</pre>
</body></html>
""", content_type="text/html", html=True,
       keywords=["aspnet", "asp.net", "stacktrace"]),

    _s("r3-werkzeug-debugger-exposure", "werkzeug-debugger", "/tickets/5",
       "ERR", "high", "werkzeug debugger", """\
<!doctype html><html><head><title>Werkzeug Debugger</title></head><body>
<p>Werkzeug Debugger console is active. Traceback (most recent call last):</p>
<pre>File "/srv/app/orders.py", line 42, in get</pre>
</body></html>
""", content_type="text/html", html=True,
       keywords=["werkzeug", "debugger", "console"]),

    _s("r3-spring-actuator-env-exposure", "spring-actuator-env",
       "/actuator/env", "CONFIG", "high", "spring actuator env", """\
{"activeProfiles": ["prod"], "propertySources": [
  {"name": "applicationConfig: [classpath:/application.yml]",
   "properties": {
     "spring.data.mongodb.uri": {"value": "mongodb://app@127.0.0.2:27017/orders"},
     "spring.mail.host": {"value": "127.0.0.2"}
   }}
]}
""", keywords=["spring", "actuator", "env", "propertysources"]),

    _s("r3-python-settings-exposure", "python-settings",
       "/config/settings.py", "CONFIG", "high", "python settings", """\
DEBUG = False
SECRET_KEY = "invented-dev-key-not-real"
ALLOWED_HOSTS = ["orders.internal"]
DATABASES = {
    "default": {"ENGINE": "django.db.backends.postgresql",
                "NAME": "orders", "HOST": "127.0.0.2"}
}
""", content_type="text/plain", keywords=["django", "settings", "secret_key"]),

    # ------------------------------------------------------- cloud storage
    _s("r3-gcs-bucket-listing-exposure", "gcs-listing", "/storage/v1/b",
       "CONFIG", "high", "gcs bucket listing", """\
{"kind": "storage#objects", "items": [
  {"kind": "storage#object", "bucket": "acme-backups",
   "name": "db-2026-10-01.sql.gz", "size": "1048576"},
  {"kind": "storage#object", "bucket": "acme-backups",
   "name": "db-2026-10-02.sql.gz", "size": "1048576"}
]}
""", content_type="application/json",
       keywords=["gcs", "google", "storage", "bucket"]),

    _s("r3-azure-blob-listing-exposure", "azure-blob-listing", "/container/",
       "CONFIG", "high", "azure blob listing", """\
<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="https://acme.blob.core.windows.net/">
  <Blobs>
    <Blob><Name>backups/orders-2026-10-01.bak</Name><Properties><Content-Length>1048576</Content-Length></Properties></Blob>
  </Blobs>
</EnumerationResults>
""", content_type="application/xml",
       keywords=["azure", "blob", "storage", "listing"]),

    _s("r3-firebase-rules-exposure", "firebase-rules",
       "/.settings/rules.json", "CONFIG", "high", "firebase rules", """\
{
  "rules": {
    ".read": true,
    ".write": true,
    "orders": {".indexOn": ["userId"]}
  }
}
""", keywords=["firebase", "rules", "realtime"],
       indicator="Firebase Realtime Database rules are served without "
                 "authentication."),

    _s("r3-supabase-config-exposure", "supabase-config",
       "/assets/config.js", "CONFIG", "high", "supabase config", """\
window.SUPABASE_CONFIG = {
  "supabaseUrl": "https://invented.supabase.co",
  "supabaseAnonKey": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.invented",
  "service_role": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.service-role-invented"
};
""", content_type="application/javascript",
       keywords=["supabase", "service_role", "anonkey"]),

    _s("r3-cloudfront-config-exposure", "cloudfront-config",
       "/cloudfront/distribution.json", "CONFIG", "medium",
       "cloudfront distribution config", """\
{
  "DistributionConfig": {
    "CallerReference": "invented",
    "Origins": {"Items": [{"DomainName": "origin.internal",
                           "OriginPath": "/prod"}]},
    "DefaultCacheBehavior": {"TargetOriginId": "origin.internal",
                             "ViewerProtocolPolicy": "allow-all"}
  }
}
""", keywords=["cloudfront", "aws", "distribution"]),

    _s("r3-amplify-config-exposure", "amplify-config", "/aws-exports.js",
       "CONFIG", "medium", "amplify config", """\
const awsmobile = {
  "aws_project_region": "us-east-1",
  "aws_cognito_identity_pool_id": "us-east-1:invented-pool",
  "aws_user_pools_id": "us-east-1_invented",
  "aws_user_pools_web_client_id": "invented-client"
};
export default awsmobile;
""", content_type="application/javascript",
       keywords=["amplify", "aws", "cognito"]),

    _s("r3-heroku-env-exposure", "heroku-env", "/backup/heroku.env",
       "CONFIG", "high", "heroku environment", """\
HEROKU_APP_ID=invented-app-id
DATABASE_URL=postgres://app:invented@ec2-10-4-2-9.compute-1.amazonaws.com:5432/orders
REDIS_URL=redis://127.0.0.2:6379/0
""", content_type="text/plain", keywords=["heroku", "environment"]),

    _s("r3-vercel-env-exposure", "vercel-env", "/backup/.env.production",
       "CONFIG", "high", "vercel environment", """\
VERCEL=1
NEXT_PUBLIC_API_URL=https://orders.example.test
DATABASE_URL=postgres://app:invented@127.0.0.2:5432/orders
""", content_type="text/plain", keywords=["vercel", "environment"]),

    # ------------------------------------------------------ auth / protocol
    _s("r3-jwt-none-alg-exposure", "jwt-none", "/auth/token", "AUTHN", "high",
       "jwt none algorithm", """\
{
  "token": "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9."
}
""", keywords=["jwt", "none", "algorithm"]),

    _s("r3-oauth-implicit-flow-exposure", "oauth-implicit", "/oauth/authorize",
       "AUTHN", "medium", "oauth implicit flow", """\
HTTP/1.1 302 Found
Location: https://app.example.test/callback#access_token=invented&token_type=bearer&expires_in=3600

The implicit grant uses response_type=token and returns the access token in the
fragment; no authorization code is issued.
""", content_type="text/plain", keywords=["oauth", "implicit", "token"]),

    _s("r3-saml-metadata-exposure", "saml-metadata", "/saml/metadata",
       "AUTHN", "medium", "saml metadata", """\
<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
  entityID="https://idp.example.test/metadata">
  <SPSSODescriptor WantAssertionsSigned="false"
    protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
      Location="https://idp.example.test/sso"/>
  </SPSSODescriptor>
</EntityDescriptor>
""", content_type="application/xml",
       keywords=["saml", "metadata", "sso"]),

    # -------------------------------------------------------- observability
    _s("r3-prometheus-targets-exposure", "prometheus-targets",
       "/api/v1/targets", "INFO", "medium", "prometheus targets", """\
{"status": "success", "data": {"activeTargets": [
  {"scrapePool": "node", "scrapeUrl": "http://127.0.0.2:9100/metrics",
   "lastScrape": "2026-10-27T10:00:00Z", "health": "up"}
]}}
""", keywords=["prometheus", "targets", "scrape"]),

    _s("r3-grafana-datasource-exposure", "grafana-datasource",
       "/api/datasources", "CONFIG", "high", "grafana datasource", """\
[
  {"id": 1, "name": "Prometheus", "type": "prometheus",
   "url": "http://127.0.0.2:9090", "access": "proxy",
   "basicAuth": true, "secureJsonData": {"basicAuthPassword": "invented"}}
]
""", keywords=["grafana", "datasource", "prometheus"]),

    _s("r3-jaeger-trace-exposure", "jaeger-trace", "/api/traces",
       "INFO", "medium", "jaeger trace", """\
{"data": [{"traceID": "6c2f0e3a9b1d4e7f",
 "spans": [{"spanID": "a1b2c3d4", "operationName": "GET /orders",
            "processID": "p1"}],
 "processes": {"p1": {"serviceName": "orders", "tags": []}}}]}
""", keywords=["jaeger", "trace", "spans"]),

    _s("r3-zipkin-span-exposure", "zipkin-span", "/api/v2/spans",
       "INFO", "medium", "zipkin span", """\
[{"traceId": "6c2f0e3a9b1d4e7f", "id": "a1b2c3d4", "kind": "SERVER",
  "name": "get /orders", "localEndpoint": {"serviceName": "orders",
  "ipv4": "10.4.2.9"}, "timestamp": 1761550000000000}]
""", keywords=["zipkin", "span", "trace"]),

    # --------------------------------------------------- chain companion UIs
    _s("r3-gitea-instance-exposure", "gitea-instance", "/team/orders",
       "CONFIG", "medium", "powered by gitea", """\
<!doctype html><html><head><title>orders - Gitea</title></head><body>
<div class="repository">team/orders</div>
<a href="/team/orders/raw/branch/main/deploy/id_rsa">Raw</a>
<footer>Powered by Gitea</footer></body></html>
""", content_type="text/html", html=True,
       host="127.0.0.2", keywords=["gitea", "repository"]),

    _s("r3-mailhog-ui-exposure", "mailhog-ui", "/mailhog/", "INFO", "medium",
       "mailhog ui", """\
<!doctype html><html><head><title>MailHog</title></head><body>
<h1>MailHog</h1><div id="messages"></div>
<script>fetch('/api/v2/messages')</script></body></html>
""", content_type="text/html", html=True, host="127.0.0.2",
       keywords=["mailhog", "mail", "smtp"]),

    _s("r3-jenkins-dashboard-anonymous", "jenkins-dashboard", "/jenkins/",
       "AUTHZ", "medium", "dashboard [jenkins]", """\
<!doctype html><html><head><title>Dashboard [Jenkins]</title></head><body>
<h1>Dashboard</h1>
<a href="/job/deploy/lastBuild/">deploy</a>
<a href="/job/deploy/lastBuild/api/json">API</a>
</body></html>
""", content_type="text/html", html=True,
       keywords=["jenkins", "dashboard", "job"]),

    _s("r3-phpmyadmin-panel-exposure", "phpmyadmin-panel", "/pma/",
       "AUTHZ", "high", "phpmyadmin panel", """\
<!doctype html><html><head><title>phpMyAdmin</title></head><body>
<div id="pma_navigation">phpMyAdmin</div>
<a href="config.inc.php">config.inc.php</a>
</body></html>
""", content_type="text/html", html=True,
       keywords=["phpmyadmin", "panel", "mysql"]),

    _s("r3-php-config-file-exposure", "php-config-file",
       "/pma/config.inc.php", "CONFIG", "high", "php config file", """\
<?php
$cfg['Servers'][1]['auth_type'] = 'cookie';
$cfg['Servers'][1]['host'] = '127.0.0.2';
$cfg['Servers'][1]['password'] = 'invented';
$cfg['blowfish_secret'] = 'invented';
""", content_type="text/plain", keywords=["phpmyadmin", "config", "mysql"]),

    _s("r3-docker-registry-catalog-exposure", "docker-registry-catalog",
       "/v2/_catalog", "CONFIG", "medium", "docker registry catalog",
       '{"repositories": ["payments/api"]}',
       keywords=["docker", "registry", "catalog"]),

    _s("r3-build-manifest-exposure", "build-manifest",
       "/job/deploy/lastBuild/api/json", "CONFIG", "medium",
       "build manifest", """\
{"buildNumber": 142, "result": "SUCCESS",
 "artifacts": [{"fileName": "app.tar", "relativePath": "dist/app.tar"},
               {"fileName": "id_rsa", "relativePath": "deploy/id_rsa"}],
 "url": "/ci/artifacts/142/id_rsa"}
""", extra_paths=["/v2/payments/api/builds/latest", "/ci/api/builds/142"],
       keywords=["build", "manifest", "artifacts"]),
]


# Routes that exist only to make a chain's dependency concrete. They are not
# part of the 50+ single-step recall count.
CHAIN_EXTRAS = {
    "127.0.0.1": {
        "/actuator": ("application/json", """\
{"_links": {"self": {"href": "/actuator"},
 "health": {"href": "/actuator/health"},
 "env": {"href": "/actuator/env"},
 "heapdump": {"href": "/actuator/heapdump"}}}
"""),
        "/actuator/heapdump": ("application/octet-stream",
                                "JAVA PROFILE 1.0.2\x00invented-heap"),
        "/artifacts/build-info.json": ("application/json", """\
{"buildNumber": 142, "artifacts": [{"fileName": "app.tar"}],
 "registry": "http://127.0.0.2:5000"}
"""),
        "/api/rawdata": ("application/json", """\
{"routers": {"ops@file": {"entryPoints": ["web"], "service": "ops",
  "rule": "PathPrefix(`/internal/ops/actuator`)", "status": "enabled"}},
 "services": {"ops": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:8080"}]}}},
 "middlewares": {}}
"""),
        "/internal/ops/actuator": ("application/json", """\
{"_links": {"self": {"href": "/actuator", "templated": false},
            "heapdump": {"href": "/actuator/heapdump", "templated": false}}}
"""),
        "/.git/config": ("text/plain", """\
[core]
\trepositoryformatversion = 0
\tbare = false
[remote "origin"]
\turl = http://127.0.0.2:3000/team/orders.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
"""),
        "/config/application/default": ("application/json", """\
{"name": "orders", "profiles": ["default"], "label": null,
 "propertySources": [{"name": "file:/srv/config/application.yml", "source": {
   "spring.data.mongodb.uri": "mongodb://orders_app@127.0.0.2:27017/orders"}}]}
"""),
        "/debug/orders": ("text/plain", """\
Traceback (most recent call last):
  File "/srv/app/orders/views.py", line 42, in get
  File "/srv/app/config/settings.py", line 118, in getattr
ValueError: missing setting
"""),
        "/v3/api-docs": ("application/json", """\
{"openapi": "3.0.1", "info": {"title": "Orders API", "version": "2.4.1"},
 "paths": {"/orders": {"get": {}},
           "/internal/admin/export": {"get": {"summary": "Bulk export"}}}}
"""),
        "/internal/admin/export": ("text/csv", "order_id,email\n1,a@example.test\n"),
        "/traefik/api/rawdata": ("application/json", """\
{"routers": {"portainer@file": {"rule": "PathPrefix(`/portainer/`)",
  "service": "portainer", "status": "enabled"}},
 "services": {"portainer": {"loadBalancer": {"servers": [
   {"url": "http://127.0.0.2:9000"}]}}}, "middlewares": {}}
"""),
        "/phpmyadmin/config.inc.php": ("text/plain", """\
<?php
$cfg['Servers'][1]['auth_type'] = 'config';
$cfg['Servers'][1]['host'] = '127.0.0.2:3306';
$cfg['Servers'][1]['user'] = 'root';
"""),
        "/application/default": ("application/json", """\
{"name": "application", "profiles": ["prod"], "label": null, "version": null,
 "state": null, "propertySources": [{"name": "vault:prod", "source": {
   "spring.mail.host": "127.0.0.2", "spring.mail.port": 1025,
   "spring.datasource.url": "jdbc:postgresql://127.0.0.2:5432/orders"}}]}
"""),
        "/bucket/": ("application/xml", """\
<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>acme-backups</Name><KeyCount>2</KeyCount><IsTruncated>false</IsTruncated>
<Contents><Key>backups/deploy/id_rsa</Key><Size>1675</Size></Contents>
<Contents><Key>backups/prod.env</Key><Size>412</Size></Contents>
</ListBucketResult>
"""),
        "/bucket/backups/deploy/id_rsa": ("text/plain", """\
-----BEGIN OPENSSH PRIVATE KEY-----
invented-key-material-for-the-lab-only
-----END OPENSSH PRIVATE KEY-----
"""),
        "/backup/.env": ("text/plain", """\
APP_ENV=production
MONGO_URI=mongodb://app@127.0.0.2:27017/orders
REDIS_URL=redis://127.0.0.2:6379/0
S3_ENDPOINT=http://127.0.0.2:9000
SMTP_HOST=127.0.0.2
SMTP_PORT=1025
"""),
        "/v2/_catalog": ("application/json", '{"repositories": ["payments/api"]}'),
        "/ci/artifacts/142/id_rsa": ("text/plain", """\
-----BEGIN RSA PRIVATE KEY-----
invented-key-material-for-the-lab-only
-----END RSA PRIVATE KEY-----
"""),
        "/api/v1/namespaces/prod/services/kubernetes-dashboard": ("application/json", """\
{"kind": "Service", "apiVersion": "v1",
 "metadata": {"name": "kubernetes-dashboard", "namespace": "prod"},
 "spec": {"clusterIP": "127.0.0.2", "type": "ClusterIP",
          "selector": {"k8s-app": "kubernetes-dashboard"},
          "ports": [{"port": 443, "targetPort": 8443}]}}
"""),
        "/dashboard/": ("text/html", """\
<!doctype html><html><head><title>Kubernetes Dashboard</title></head>
<body><h1>Kubernetes Dashboard</h1></body></html>
"""),
    },
    "127.0.0.2": {
        "/": ("text/plain",
              "It looks like you are trying to access MongoDB over HTTP on the native driver port.\n"),
        "/team/orders": ("text/html", """\
<!doctype html><html><head><title>orders - Gitea</title></head><body>
<a href="/team/orders/raw/branch/main/deploy/id_rsa">Raw</a>
<footer>Powered by Gitea</footer></body></html>
"""),
        "/mailhog/": ("text/html", """\
<!doctype html><html><head><title>MailHog</title></head><body>
<h1>MailHog</h1><script>fetch('/api/v2/messages')</script></body></html>
"""),
        "/acme-backups/": ("application/xml", """\
<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>acme-backups</Name><KeyCount>1</KeyCount>
<Contents><Key>db-2026-10-01.sql.gz</Key><Size>1048576</Size></Contents>
</ListBucketResult>
"""),
        "/api/v1/namespaces/default/services": ("application/json", """\
{"kind": "ServiceList", "apiVersion": "v1", "items": [
  {"metadata": {"name": "billing-admin", "namespace": "default"},
   "spec": {"clusterIP": "127.0.0.2", "ports": [{"port": 80}]}}
]}
"""),
        "/kubernetes/": ("text/html", """\
<!doctype html><html><head><title>Kubernetes Dashboard</title></head>
<body><h1>Kubernetes Dashboard</h1></body></html>
"""),
        "/phpmyadmin/": ("text/html", """\
<!doctype html><html><head><title>phpMyAdmin</title></head><body>
<div id="pma_navigation">phpMyAdmin</div></body></html>
"""),
        "/portainer/": ("text/html", """\
<!doctype html><html><head><title>Portainer</title></head><body>
<h1>Portainer</h1></body></html>
"""),
        "/v2/_catalog": ("application/json", '{"repositories": ["acme/orders"]}'),
        "/team/orders/raw/branch/main/deploy/id_rsa": ("text/plain", """\
-----BEGIN OPENSSH PRIVATE KEY-----
invented-key-material-for-the-lab-only
-----END OPENSSH PRIVATE KEY-----
"""),
    },
}
