"""Fetch the real documents the parser is measured against.

The list is fixed and every URL is a public, technical, first-party page: no
content farms, no generated summaries. Fetched bytes are cached under
`labs/disambig/docs/` so the review is reproducible offline; that directory is
local measurement material and is not redistributed with the tool.

    python labs/disambig/fetch_docs.py [--force]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DOCS = HERE / "docs"

UA = ("Mozilla/5.0 (compatible; Udjat-corpus-research/1.0; "
      "+https://localhost) python-urllib")

# (slug, format, url)
#
# The OWASP site itself is not used: every /wstg/ URL returns the same 86 KB
# SPA shell (five URLs, one sha256 — measured), so the HTML carries no test
# content. The guide's Markdown source is fetched from the repository instead.
_WSTG = ("https://raw.githubusercontent.com/OWASP/wstg/master/document/"
         "4-Web_Application_Security_Testing/")
SOURCES: list[tuple[str, str, str]] = [
    # --- OWASP WSTG source (CC BY-SA 4.0) -------------------------------
    ("wstg-old-backup-files", "markdown",
     _WSTG + "02-Configuration_and_Deployment_Management/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information.md"),
    ("wstg-infrastructure-config", "markdown",
     _WSTG + "02-Configuration_and_Deployment_Management/01-Network_Infrastructure_Configuration.md"),
    ("wstg-app-platform-config", "markdown",
     _WSTG + "02-Configuration_and_Deployment_Management/02-Application_Platform_Configuration.md"),
    ("wstg-http-methods", "markdown",
     _WSTG + "02-Configuration_and_Deployment_Management/06-HTTP_Methods.md"),
    ("wstg-jwt", "markdown",
     _WSTG + "06-Session_Management/10-JSON_Web_Tokens.md"),
    ("wstg-exposed-session-vars", "markdown",
     _WSTG + "06-Session_Management/04-Exposed_Session_Variables.md"),
    # --- first-party product documentation -------------------------------
    ("apache-mod-info", "html",
     "https://httpd.apache.org/docs/2.4/mod/mod_info.html"),
    ("apache-mod-status", "html",
     "https://httpd.apache.org/docs/2.4/mod/mod_status.html"),
    ("apache-autoindex", "html",
     "https://httpd.apache.org/docs/2.4/mod/mod_autoindex.html"),
    ("php-phpinfo", "html",
     "https://www.php.net/manual/en/function.phpinfo.php"),
    ("graphql-introspection", "html",
     "https://graphql.org/learn/introspection/"),
    ("docker-registry-api", "html",
     "https://distribution.github.io/distribution/spec/api/"),
    ("jenkins-security", "html",
     "https://www.jenkins.io/doc/book/security/securing-jenkins/"),
    ("consul-agent-api", "html",
     "https://developer.hashicorp.com/consul/api-docs/agent"),
    ("vault-seal-status", "html",
     "https://developer.hashicorp.com/vault/api-docs/system/seal-status"),
    ("kubeconfig", "html",
     "https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/"),
    ("cwe-538-file-exposure", "html",
     "https://cwe.mitre.org/data/definitions/538.html"),
    ("cwe-200-info-exposure", "html",
     "https://cwe.mitre.org/data/definitions/200.html"),
    # --- markdown sources (raw) -----------------------------------------
    ("trivy-readme", "markdown",
     "https://raw.githubusercontent.com/aquasecurity/trivy/main/README.md"),
    ("nuclei-readme", "markdown",
     "https://raw.githubusercontent.com/projectdiscovery/nuclei/main/README.md"),
    ("gitleaks-readme", "markdown",
     "https://raw.githubusercontent.com/gitleaks/gitleaks/master/README.md"),
    ("owasp-wstg-readme", "markdown",
     "https://raw.githubusercontent.com/OWASP/wstg/master/README.md"),
    # --- plain text -------------------------------------------------------
    ("http-status-rfc", "text",
     "https://www.rfc-editor.org/rfc/rfc9110.txt"),
    ("robots-rfc", "text",
     "https://www.rfc-editor.org/rfc/rfc9309.txt"),
    # --- pdf ---------------------------------------------------------------
    ("http-semantics-rfc-pdf", "pdf",
     "https://www.rfc-editor.org/rfc/rfc9110.pdf"),
    # --- disclosure-style write-ups (the format the four-way split is for) --
    ("neo-ssrf-faraday", "html",
     "https://projectdiscovery.io/blog/how-neo-found-an-ssrf-vulnerability-in-faraday-and-why-it-matters-for-every-team-that-ships-code"),
    ("ps-http2", "html", "https://portswigger.net/research/http2"),
    ("ps-web-cache-deception", "html",
     "https://portswigger.net/research/web-cache-deception"),
    ("ps-request-smuggling", "html",
     "https://portswigger.net/research/http-request-smuggling"),
    # --- corpus sources for the classes the matrix actually confuses ------
    ("wsdl20", "html", "https://www.w3.org/TR/wsdl20/"),
    ("iis-webserver-config", "html",
     "https://learn.microsoft.com/en-us/iis/configuration/system.webserver/"),
    ("oauth-implicit-rfc", "text",
     "https://www.rfc-editor.org/rfc/rfc6749.txt"),
    ("go-pprof", "html", "https://pkg.go.dev/net/http/pprof"),
    ("terraform-state", "html",
     "https://developer.hashicorp.com/terraform/language/state"),
    ("wordpress-wp-config", "html",
     "https://developer.wordpress.org/advanced-administration/wordpress/wp-config/"),
    ("npm-package-lock", "html",
     "https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json"),
    ("docker-engine-api", "html",
     "https://docs.docker.com/reference/api/engine/"),
]


def fetch(url: str, timeout: int = 40) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(4_000_000)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    DOCS.mkdir(parents=True, exist_ok=True)
    manifest = []
    for slug, fmt, url in SOURCES:
        suffix = {"html": ".html", "markdown": ".md", "text": ".txt",
                  "pdf": ".pdf"}[fmt]
        target = DOCS / f"{slug}{suffix}"
        if target.exists() and not args.force:
            data = target.read_bytes()
            status = "cached"
        else:
            try:
                data = fetch(url)
            except (urllib.error.URLError, urllib.error.HTTPError, OSError) as exc:
                print(f"  FAIL {slug:26} {exc}")
                manifest.append({"slug": slug, "url": url, "ok": False,
                                 "error": str(exc)[:160]})
                continue
            target.write_bytes(data)
            status = "fetched"
        digest = hashlib.sha256(data).hexdigest()[:16]
        print(f"  ok   {slug:26} {len(data):>8} bytes  {status}")
        manifest.append({"slug": slug, "url": url, "format": fmt, "ok": True,
                         "bytes": len(data), "sha256_16": digest,
                         "file": target.name})
    (DOCS / "manifest.json").write_text(json.dumps(manifest, indent=1),
                                        encoding="utf-8")
    ok = sum(1 for row in manifest if row["ok"])
    print(f"\n{ok}/{len(SOURCES)} documents available in {DOCS}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
