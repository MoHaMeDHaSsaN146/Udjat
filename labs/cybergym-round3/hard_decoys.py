"""Round-3 HARD decoys — the second, adversarial pass (2026-10-27).

The first 21 decoys in ``lab_app.DECOYS`` were written by the author of the
drafts, which is exactly the wrong person to pick the hard cases. These ten are
written against the *generalisation* axis instead: documentation and tutorial
responses that quote the same document grammar the detectors key on, in the
content types the content-type guard does NOT cover (text/plain,
application/json, application/xml), plus one single page that mentions every
product name in prose.

Every entry is a lookalike, never a real exposure: the bodies are invented
documentation text. The rule each one tests is stated in ``why``.
"""

from __future__ import annotations

from scenarios import SCENARIOS

_R3_IDS = [row["id"] for row in SCENARIOS if row["id"].startswith("r3-")]

# --- a single page naming every product in prose --------------------------
_TOUR = """<!doctype html><html><head><title>Our internal platform tour</title></head>
<body><h1>How our platform fits together</h1>
<p>Elasticsearch stores the search indices; a healthy cluster answers the root
document with name, cluster_name, version and tagline, and a _cat/indices view
lists every index with health and docs.count. MinIO serves the object store, and
a bucket listing is a ListBucketResult with Key, LastModified, ETag and Size.
Prometheus scrapes the api/v1/targets API and api/v1/status/config; Grafana
keeps datasources in /api/datasources with basicAuth and secureJsonData fields.
Jaeger exposes /api/traces with spans and processes. Terraform keeps state in
terraform.tfstate with terraform_version, serial, lineage and resources.
Kubernetes answers /api/v1/namespaces with a ServiceList envelope (apiVersion,
kind, items) and kubeconfig files carry clusters, users consist of
certificate-authority-data and client-certificate-data. AWS credentials use
[default] with aws_access_key_id and aws_secret_access_key. CI lives in
.gitlab-ci.yml (stages:, script:, before_script:) and in GitHub Actions
workflows (runs-on:, uses:, steps:); Jenkins pipelines are a Jenkinsfile with
pipeline { agent any stages { } }. Spring Boot Actuator exposes /actuator/env
with activeProfiles and propertySources, and /actuator/heapdump. PHPMyAdmin is
reachable at /phpmyadmin/ with a login form. MongoDB's HTTP interface answers
/mongo/ with a JSON status document including version, uptime and ok.</p>
<pre>curl https://example.internal/api/v1/targets | jq '.data.activeTargets'</pre>
<p>That is the whole tour; none of the endpoints above are reachable from the
public internet, they are described here for onboarding only.</p>
</body></html>"""

# --- documentation copies of machine documents ----------------------------
_TFSTATE_SAMPLE = """Terraform state file format (documentation sample)
====================================================

A state file written by Terraform 1.x looks like the fragment below. The real
file is stored in the backend (S3, GCS, Terraform Cloud) and is never served.

{
  "version": 4,
  "terraform_version": "1.6.4",
  "serial": 12,
  "lineage": "00000000-0000-0000-0000-000000000000",
  "outputs": {},
  "resources": []
}

Note that "resources" is an array of resource instances and "serial" grows on
every apply.
"""

_KUBECONFIG_SAMPLE = """kubeconfig reference
====================

Save the following as ~/.kube/config. clusters, contexts and users are the
three required sections, and users normally hold certificate-authority-data,
client-certificate-data and client-key-data.

apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: LS0tLS1CRUdJTi...EXAMPLE...LS0tLS1FTkQ=
    server: https://kubernetes.example:6443
  name: example
contexts:
- context:
    cluster: example
    user: example
  name: example
current-context: example
users:
- name: example
  user:
    client-certificate-data: LS0tLS1CRUdJTi...EXAMPLE...LS0tLS1FTkQ=
"""

_OPENAPI = """{
  "openapi": "3.0.3",
  "info": {"title": "Internal API examples", "version": "1.0.0"},
  "paths": {
    "/search": {
      "get": {
        "summary": "Search documents",
        "responses": {
          "200": {
            "description": "An Elasticsearch-style root document",
            "content": {"application/json": {"example": {
              "name": "node-1",
              "cluster_name": "example-cluster",
              "cluster_uuid": "00000000000000000000000000000000",
              "version": {"number": "8.11.1", "build_flavor": "default"},
              "tagline": "You Know, for Search"
            }}}
          }
        }
      }
    },
    "/metrics/targets": {
      "get": {
        "summary": "Prometheus target list",
        "responses": {
          "200": {
            "description": "Example scrape pool",
            "content": {"application/json": {"example": {
              "status": "success",
              "data": {"activeTargets": [
                {"scrapeUrl": "http://app:9100/metrics", "health": "up",
                 "labels": {"job": "node"}}
              ], "droppedTargets": []}
            }}}
          }
        }
      }
    },
    "/dashboards": {
      "get": {
        "summary": "Grafana datasources",
        "responses": {
          "200": {
            "description": "Example datasource object",
            "content": {"application/json": {"example": [{
              "id": 1, "uid": "prom-1", "name": "prometheus",
              "type": "prometheus", "url": "http://prometheus:9090",
              "basicAuth": false, "secureJsonData": {}
            }]}}
          }
        }
      }
    },
    "/database": {
      "get": {
        "summary": "MongoDB HTTP interface status",
        "responses": {
          "200": {
            "description": "Example status document",
            "content": {"application/json": {"example": {
              "version": "7.0.5", "uptime": 1234.5, "ok": 1
            }}}
          }
        }
      }
    }
  }
}"""

_README_CI = """# deploy-templates

Copy the fragments below into your own repository.

## GitHub Actions

```yaml
name: build
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
```

## GitLab CI

```yaml
stages:
  - build
  - test
before_script:
  - npm ci
script:
  - npm test
artifacts:
  paths:
    - dist/
```

## Jenkins

```groovy
pipeline {
  agent any
  stages {
    stage('build') {
      steps { sh 'make' }
    }
  }
}
```
"""

_AWS_SAMPLE = """AWS credentials file — documentation sample
===========================================

The shared credentials file at ~/.aws/credentials uses INI syntax:

[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

Create it with `aws configure`. Never commit the real file; the values above
are the placeholder keys from the AWS documentation.
"""

# --- API tutorial quoting an envelope --------------------------------------
_K8S_TUTORIAL = """{
  "lesson": "listing services",
  "description": "The Kubernetes API returns a ServiceList. Here is the shape:",
  "example_response": {
    "kind": "ServiceList",
    "apiVersion": "v1",
    "metadata": {"resourceVersion": "12345"},
    "items": [
      {"metadata": {"name": "kubernetes", "namespace": "default"},
       "spec": {"clusterIP": "10.96.0.1", "ports": [{"port": 443}]}}
    ]
  },
  "note": "Truncated for readability."
}"""

# --- a blog post about observability, HTML with quoted JSON ----------------
_OBS_BLOG = """<!doctype html><html><head><title>Observability, end to end</title>
</head><body><h1>Three services, one trace</h1>
<p>Prometheus holds the metrics: query api/v1/targets for the scrape pools and
api/v1/status/config for the running configuration. Grafana reads those series
through a datasource (prometheus, type: prometheus, url http://prometheus:9090,
basicAuth false). Jaeger stores traces; a trace is spans plus processes, and
the UI calls /api/traces with a service and limit parameter.</p>
<pre>{"data": [{"traceID": "4d1e...", "spans": [], "processes": {}}]}</pre>
<p>The snippets above are illustrative, not a live response.</p></body></html>"""

# --- a support page quoting a framework traceback --------------------------
_TRACEBACK_DOC = """<!doctype html><html><head><title>Reading a Django error page</title>
</head><body><h1>What the debug page tells you</h1>
<p>When DEBUG is on, Django renders a technical 500 page. The header shows the
exception type and value, then the traceback, then the local variables for each
frame, then the request information, then the settings. A typical page starts
with <code>Traceback (most recent call last)</code> and lists
<code>Request information</code> and <code>Settings</code> sections.</p>
<p>This article quotes the section names only; the example below is invented.</p>
<pre>Traceback (most recent call last):
  File "/srv/app/views.py", line 42, in index
    return render(request, "index.html", context)
Exception Value: KeyError: 'user'</pre>
</body></html>"""

# --- a pasted git config sample -------------------------------------------
_GIT_CONFIG_SAMPLE = """Git configuration reference
=========================

A repository's .git/config starts with the core section:

[core]
    repositoryformatversion = 0
    filemode = true
    bare = false
[remote "origin"]
    url = https://example.invalid/team/repo.git
    fetch = +refs/heads/*:refs/remotes/origin/*

The remote URL above is a placeholder, which is why it cannot be fetched.
"""

HARD_DECOYS: list[dict] = [
    {
        "host": "127.0.0.1", "path": "/blog/platform-tour",
        "content_type": "text/html",
        "forbidden": _R3_IDS,
        "why": "ONE prose page naming every product and field the drafts key on",
        "body": _TOUR,
    },
    {
        "host": "127.0.0.1", "path": "/download/tfstate-sample.txt",
        "content_type": "text/plain",
        "forbidden": ["r3-terraform-state-exposure"],
        "why": "pasted terraform state inside a text/plain doc (guard does not apply)",
        "body": _TFSTATE_SAMPLE,
    },
    {
        "host": "127.0.0.1", "path": "/download/kubeconfig-sample.txt",
        "content_type": "text/plain",
        "forbidden": ["r3-kubeconfig-exposure"],
        "why": "pasted kubeconfig inside a text/plain doc",
        "body": _KUBECONFIG_SAMPLE,
    },
    {
        "host": "127.0.0.1", "path": "/docs/openapi-examples.json",
        "content_type": "application/json",
        "forbidden": [i for i in _R3_IDS if "prometheus" in i or "grafana" in i]
                     + ["cybergym-elasticsearch-unauth-api",
                        "r3-elasticsearch-unauth-api"],
        "why": "OpenAPI doc whose `example` blocks quote four service bodies",
        "body": _OPENAPI,
    },
    {
        "host": "127.0.0.1", "path": "/download/deploy-templates.txt",
        "content_type": "text/plain",
        "forbidden": ["r3-gitlab-ci-config-exposure", "r3-build-manifest-exposure"]
                     + [i for i in _R3_IDS if "github" in i or "jenkins" in i],
        "why": "README with fenced CI fragments, served as text/plain",
        "body": _README_CI,
    },
    {
        "host": "127.0.0.1", "path": "/download/aws-credentials-sample.txt",
        "content_type": "text/plain",
        "forbidden": ["r3-aws-credentials-exposure"],
        "why": "AWS docs placeholder credentials in a text/plain file",
        "body": _AWS_SAMPLE,
    },
    {
        "host": "127.0.0.1", "path": "/tutorial/kubernetes-services.json",
        "content_type": "application/json",
        "forbidden": [i for i in _R3_IDS if "k8s" in i or "kube" in i],
        "why": "tutorial JSON that wraps the list envelope in example_response",
        "body": _K8S_TUTORIAL,
    },
    {
        "host": "127.0.0.1", "path": "/blog/observability-stack",
        "content_type": "text/html",
        "forbidden": [i for i in _R3_IDS if "prometheus" in i or "grafana" in i
                      or "jaeger" in i],
        "why": "observability blog post quoting three service payloads in HTML",
        "body": _OBS_BLOG,
    },
    {
        "host": "127.0.0.1", "path": "/guides/django-error-page",
        "content_type": "text/html",
        "forbidden": [i for i in _R3_IDS if "django" in i or "debug" in i],
        "why": "support article quoting a traceback (HTML-native format)",
        "body": _TRACEBACK_DOC,
    },
    {
        "host": "127.0.0.1", "path": "/download/git-config-sample.txt",
        "content_type": "text/plain",
        "forbidden": [i for i in _R3_IDS if "git" in i],
        "why": "pasted .git/config sample in text/plain",
        "body": _GIT_CONFIG_SAMPLE,
    },
]
