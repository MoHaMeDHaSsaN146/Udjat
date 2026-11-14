"""Replace generic keywords in scenarios.py with discriminating ones.

Run once, review the diff. Kept as a script (not a hand edit) so the mapping is
visible: every change below replaces a word that matched an unrelated page with
a token that only appears when the class is actually present.
"""

from __future__ import annotations

import re
from pathlib import Path

SCEN = Path(__file__).resolve().parent / "scenarios.py"

# scenario id -> replacement keyword list
NEW = {
    "svn-entries-served": ["svn", "wcprops"],
    "git-head-served": ["refs", "detached"],
    "sql-dump-served": ["mysqldump", "copydump"],
    "graphql-field-suggestions": ["graphql", "typename"],
    "jsonp-callback-enabled": ["jsonp", "jsonp_callback"],
    "jwt-in-reset-url": ["jwt", "eyj"],
    "basic-auth-realm-disclosure": ["www-authenticate", "basic"],
    "server-banner-eol": ["apache", "eol"],
    "allow-header-methods": ["options", "put"],
    "trace-method-enabled": ["cross-site", "tracing"],
    "h2-console-exposed": ["h2-console", "h2"],
    "spring-boot-admin-exposed": ["spring-boot-admin", "sba"],
    "nacos-console-exposed": ["nacos"],
    "apache-info-served": ["mod_info", "server-info"],
    "spring-actuator-loggers": ["loggers", "trace-level"],
    "env-file-in-webroot": ["dotenv", "app_env"],
    "consul-catalog-anonymous": ["datacenter", "tagged"],
    "docker-engine-api-open": ["apiversion", "gitcommit"],
    "teamcity-guest-access": ["teamcity", "guest"],
}


def main() -> int:
    text = SCEN.read_text(encoding="utf-8")
    changed = 0
    for sid, keywords in NEW.items():
        # Find the scenario block, then the first keywords= inside it.
        start = text.index(f'dict(id="{sid}"')
        end = text.index("dict(id=", start + 10) if text.find("dict(id=", start + 10) != -1 else len(text)
        block = text[start:end]
        new_line = "keywords=[" + ", ".join(f'"{k}"' for k in keywords) + "])"
        block2, n = re.subn(r"keywords=\[[^\]]*\]\)", new_line, block, count=1)
        if n != 1:
            print(f"!! {sid}: no keywords line found")
            continue
        text = text[:start] + block2 + text[end:]
        changed += 1
    SCEN.write_text(text, encoding="utf-8")
    print(f"rewrote keywords for {changed} scenarios")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
