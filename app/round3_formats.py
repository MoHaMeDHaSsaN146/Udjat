"""Body-format signatures for the round-3 scenario library (2026-10-27).

Every entry here is the *document grammar* of a real, commonly deployed
artifact: a CI pipeline file, a cloud credential file, a Kubernetes list
envelope, a framework debug page. None of the markers is a product slogan or a
word a prose page can satisfy by accident; each group is the set of keys the
producer itself emits together.

The formats are registered into ``app.playbook_engine.BODY_FORMATS`` at import
time (see the merge block after ``NON_HTML_FORMATS``), so detection and the
matcher's ``body:<id>`` evidence use one table. HTML-native debug pages are in
``ROUND3_HTML_FORMATS`` and therefore stay outside the content-type guard: their
genuine answer *is* HTML. Machine documents are guarded: a text/html page that
quotes a CI file is documentation, not the file being served.
"""

from __future__ import annotations

ROUND3_FORMATS: dict[str, dict] = {
    # --- CI/CD configuration files ---------------------------------------
    "gitlab-ci-config": {
        "phrases": ("gitlab ci config", "gitlab-ci.yml", ".gitlab-ci"),
        "markers": (("stages:", "script:", "before_script:"),),
    },
    "github-actions-workflow": {
        "phrases": ("github actions workflow", ".github/workflows",
                    "github-actions"),
        "markers": (("runs-on:", "uses:", "steps:"),),
    },
    "jenkinsfile": {
        "phrases": ("jenkinsfile", "jenkins pipeline"),
        "markers": (("pipeline {", "agent any", "stages {"),),
    },
    "circleci-config": {
        "phrases": ("circleci config", ".circleci/config"),
        "markers": (("version: 2.1", "orbs:", "workflows:"),),
    },
    "azure-pipelines": {
        "phrases": ("azure pipelines", "azure-pipelines.yml"),
        "markers": (("trigger:", "pool:", "vmimage:"),),
    },
    "drone-pipeline": {
        "phrases": ("drone pipeline", ".drone.yml", "drone ci"),
        "markers": (("kind: pipeline", "steps:", "image:"),),
    },
    "buildkite-pipeline": {
        "phrases": ("buildkite pipeline", ".buildkite/pipeline"),
        "markers": (("artifact_paths:", "plugins:", "command:"),),
    },
    "argo-workflow": {
        "phrases": ("argo workflow", "argoproj.io"),
        "markers": (("argoproj.io/v1alpha1", "kind: workflow", "templates:"),),
    },
    "gitlab-runner-config": {
        "phrases": ("gitlab runner config", "config.toml", "gitlab-runner"),
        "markers": (("[[runners]]", "executor =", "token ="),),
    },
    # --- cloud / secret / credential documents ---------------------------
    "terraform-state": {
        "phrases": ("terraform state", "terraform.tfstate",
                    "terraform_version"),
        "markers": (('"terraform_version"', '"serial"', '"resources"',
                     '"version": 4'),),
    },
    "cloudformation-template": {
        "phrases": ("cloudformation template", "awstemplateformatversion"),
        "markers": (("awstemplateformatversion", "resources:",
                     "type: aws::"),),
    },
    "kubeconfig": {
        "phrases": ("kubeconfig", "kube config", "certificate-authority-data"),
        "markers": (("clusters:", "users:", "certificate-authority-data"),),
    },
    "aws-credentials": {
        "phrases": ("aws credentials", "aws credentials file",
                    "aws_access_key_id"),
        "markers": (("[default]", "aws_access_key_id",
                     "aws_secret_access_key"),),
    },
    "gcp-service-account": {
        "phrases": ("gcp service account", "service account json",
                    "service_account"),
        "markers": (('"type": "service_account"', '"private_key_id"',
                     '"client_email"'),),
    },
    "azure-publish-settings": {
        "phrases": ("azure publish settings", "publishsettings",
                    "publish profile"),
        "markers": (("<publishdata>", "<publishprofile", "publishmethod",
                     "userpwd"),),
    },
    "docker-config": {
        "phrases": ("docker config", ".docker/config.json", "credsstore"),
        "markers": (('"auths"', '"auth"', '"credsstore"'),),
    },
    "npmrc": {
        "phrases": ("npmrc", "npm rc", "authtoken"),
        "markers": (("registry=", "_authtoken="),),
    },
    "pypirc": {
        "phrases": ("pypirc", "pypi credentials"),
        "markers": (("[distutils]", "index-servers", "[pypi]", "password"),),
    },
    # --- Kubernetes / orchestration API envelopes ------------------------
    "k8s-secret-list": {
        "phrases": ("kubernetes secret list", "secretlist"),
        "markers": (('"kind": "secretlist"', '"items"', '"data"'),),
    },
    "k8s-configmap-list": {
        "phrases": ("kubernetes configmap list", "configmaplist"),
        "markers": (('"kind": "configmaplist"', '"items"', '"data"'),),
    },
    "k8s-pod-list": {
        "phrases": ("kubernetes pod list", "podlist"),
        "markers": (('"kind": "podlist"', '"containers"', '"nodename"'),),
    },
    "k8s-deployment-list": {
        "phrases": ("kubernetes deployment list", "deploymentlist"),
        "markers": (('"kind": "deploymentlist"', '"strategy"',
                     '"replicas"'),),
    },
    "k8s-node-list": {
        "phrases": ("kubernetes node list", "nodelist"),
        "markers": (('"kind": "nodelist"', '"kubeletversion"',
                     '"nodeinfo"'),),
    },
    "k8s-service-list": {
        "phrases": ("kubernetes service list", "servicelist"),
        "markers": (('"kind": "servicelist"', '"clusterip"', '"ports"'),),
    },
    "k8s-service": {
        "phrases": ("kubernetes service", "service detail", "clusterip"),
        "markers": (('"kind": "service"', '"clusterip"', '"selector"'),),
    },
    "vault-status": {
        "phrases": ("vault status", "vault health", "cluster_name"),
        "markers": (('"initialized"', '"sealed"', '"cluster_name"'),),
    },
    "etcd-members": {
        "phrases": ("etcd members", "etcd member list", "peerurls"),
        "markers": (('"members"', '"peerurls"', '"clienturls"',
                     '"cluster_id"'),),
    },
    "nomad-job-list": {
        "phrases": ("nomad job list", "taskgroups", "nomad jobs"),
        "markers": (('"taskgroups"', '"datacenters"',
                     '"jobmodifyindex"'),),
    },
    # --- framework debug / diagnostic pages ------------------------------
    "django-debug": {
        "phrases": ("django debug page", "disallowedhost", "debug = true"),
        "markers": (("disallowedhost at", "debug = true",
                     "you're seeing this error because you have"),),
    },
    "laravel-ignition": {
        "phrases": ("laravel ignition", "whoops", "ignition"),
        "markers": (("whoops!", "laravel/framework", 'class="ignition"'),),
    },
    "rails-debug": {
        "phrases": ("rails debug page", "actioncontroller::routingerror"),
        "markers": (("actioncontroller::routingerror", "rails.root:",
                     "config/environments/development.rb"),),
    },
    "symfony-profiler": {
        "phrases": ("symfony profiler", "sf-toolbar", "_profiler"),
        "markers": (("symfony profiler", "sf-toolbar", "_profiler"),),
    },
    "nextjs-error": {
        "phrases": ("next.js error page", "__next_data__", "buildid"),
        "markers": (("__next_data__", '"buildid"', '"statuscode"', '"err"'),),
    },
    "nuxt-error": {
        "phrases": ("nuxt error page", "__nuxt__"),
        "markers": (("__nuxt__", '"statuscode"', '"error"', "nuxt"),),
    },
    "aspnet-error": {
        "phrases": ("asp.net error page", "server error in '/' application"),
        "markers": (("server error in '/' application", "asp.net",
                     "stacktrace"),),
    },
    "werkzeug-debugger": {
        "phrases": ("werkzeug debugger", "werkzeug console"),
        "markers": (("werkzeug debugger", "console", "traceback"),),
    },
    # --- cloud storage / frontend configuration --------------------------
    "gcs-listing": {
        "phrases": ("gcs bucket listing", "google cloud storage",
                    "storage#objects"),
        "markers": (('"kind": "storage#objects"', '"items"',
                     '"bucket"', '"name"'),),
    },
    "azure-blob-listing": {
        "phrases": ("azure blob listing", "enumerationresults"),
        "markers": (("<enumerationresults", "<blobs>", "<blob>", "<name>"),),
    },
    "firebase-rules": {
        "phrases": ("firebase rules", "firebase database rules"),
        "markers": (('"rules"', '".read": true', '".write": true'),),
    },
    "supabase-config": {
        "phrases": ("supabase config", "supabaseanonkey", "service_role"),
        "markers": (('"supabaseurl"', '"supabaseanonkey"',
                     '"service_role"'),),
    },
    "cloudfront-config": {
        "phrases": ("cloudfront distribution config", "distributionconfig"),
        "markers": (('"distributionconfig"', '"origins"',
                     '"defaultcachebehavior"'),),
    },
    "amplify-config": {
        "phrases": ("amplify config", "aws-exports", "aws_project_region"),
        "markers": (('"aws_project_region"',
                     '"aws_cognito_identity_pool_id"',
                     '"aws_user_pools_id"'),),
    },
    "heroku-env": {
        "phrases": ("heroku environment", "heroku env", "heroku_app_id"),
        "markers": (("heroku_app_id=", "database_url=", "redis_url="),),
    },
    "vercel-env": {
        "phrases": ("vercel environment", "vercel env", "next_public_"),
        "markers": (("vercel=", "next_public_", "database_url="),),
    },
    # --- auth / API protocol documents -----------------------------------
    "jwt-none": {
        "phrases": ("jwt none algorithm", "alg none", "jwt alg none"),
        "markers": (("eyjhbgcioijub25l",),
                    ('"alg": "none"', '"typ": "jwt"'),),
    },
    "oauth-implicit": {
        "phrases": ("oauth implicit flow", "response_type=token",
                    "implicit grant"),
        "markers": (("response_type=token", "access_token", "expires_in"),),
    },
    "saml-metadata": {
        "phrases": ("saml metadata", "entitydescriptor", "sso metadata"),
        "markers": (("<entitydescriptor", 'wantassertionssigned="false"',
                     "<singlesignonservice"),),
    },
    # --- observability APIs ----------------------------------------------
    "prometheus-targets": {
        "phrases": ("prometheus targets", "activetargets", "scrapepool"),
        "markers": (('"activetargets"', '"scrapepool"', '"lastscrape"'),),
    },
    "grafana-datasource": {
        "phrases": ("grafana datasource", "grafana datasources",
                    "datasources"),
        "markers": (('"basicauth"', '"securejsondata"'),),
    },
    "jaeger-trace": {
        "phrases": ("jaeger trace", "jaeger traces", "traceid"),
        "markers": (('"data"', '"spans"', '"traceid"', '"processes"'),),
    },
    "zipkin-span": {
        "phrases": ("zipkin span", "zipkin traces", "localendpoint"),
        "markers": (('"traceid"', '"localendpoint"', '"kind": "server"'),),
    },
}

# HTML-native answers: a docs page can quote the same words, so these are
# intentionally NOT in the content-type guard (the guard would delete the real
# answer). They are still strong only where the group is the page's own DOM.
ROUND3_HTML_FORMATS = frozenset({
    "django-debug", "laravel-ignition", "rails-debug", "symfony-profiler",
    "nextjs-error", "nuxt-error", "aspnet-error", "werkzeug-debugger",
})

# A complete document grammar is sufficient identity evidence. The debug pages
# are strong too: their marker group is the framework's own error template,
# and the batch's HTML decoys prove the group is not prose.
ROUND3_STRONG = frozenset(ROUND3_FORMATS)
