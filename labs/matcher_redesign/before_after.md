| candidate | outcome | best expected score BEFORE | AFTER | suggested |
|---|---|---|---|---|
| cache-poisoning | A | 0.38 | 0.85 | yes |
| host-header-reset | B | 0.29 | 0.43 | yes |
| csrf-state-change | C | 0.00 | 0.00 | no |
| apache-41773 | D | 0.03 | 0.43 | yes |
| struts-5638 | C | 0.10 | 0.55 | yes |
| spring-22965 | C | 0.11 | 0.55 | yes |
| fortinet-40684 | C | 0.00 | 0.90 | yes |
| grafana-43798 | D | 0.14 | 0.96 | yes |
| ivanti-46805 | C | 0.10 | 1.00 | yes |
| joomla-23752 | C | 0.11 | 0.87 | yes |
| superset-27524 | C | 0.00 | 0.00 | no |
| panos-0012 | C | 0.00 | 0.55 | yes |
| exchange-26855 | C | 0.00 | 0.76 | yes |
| crlf-splitting | C | 0.21 | 0.41 | yes |
| cache-deception | B | 0.40 | 0.44 | yes |
| actuator | C | 0.33 | 0.55 | yes |
| password-reset-enum | B | 0.00 | 0.00 | no |
| xff-bypass | C | 0.00 | 0.00 | no |
| x-original-url | C | 0.33 | 0.42 | yes |
| git-config | B | 0.50 | 0.78 | yes |
| tickets-unauth | C | 0.20 | 0.55 | yes |
| dir-listing | C | 0.06 | 0.00 | no |
| dot-env | C | 0.31 | 0.55 | yes |
| transport-hygiene | A | 0.36 | 0.47 | yes |
| login-enum | C | 0.31 | 0.42 | yes |
| idor | C | 0.25 | 0.69 | yes |
| stack-trace | C | 0.12 | 0.39 | yes |
| xpath | C | 0.25 | 0.55 | yes |

C recovered: 16/20 unique (17/22 rows incl. the #30 duplicate)

| negative finding | BEFORE max | AFTER max | above threshold AFTER |
|---|---|---|---|
| #30 `site:192.168.1.2 inurl:admin | inurl:login | inurl:dashboard` | 0.67 | 0.00 | no |
| #34 `site:192.168.1.2 inurl:wp-content/uploads — https://www.goog` | 0.67 | 0.00 | no |
| #100 `192.168.1.2/joomla/administrator/index.php` | 0.22 | 0.58 | YES |
| #104 `192.168.1.2/resourceshttps://github.com/material-components/` | 0.33 | 0.38 | YES |

negative findings above threshold: BEFORE 2/59, AFTER 2/59
raw (finding,playbook) pairs above threshold: BEFORE 14, AFTER 88
