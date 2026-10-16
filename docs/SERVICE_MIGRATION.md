# Service identities and migration

Schema v3 is applied by init_project_db. Before any migration it writes a consistent SQLite backup next to the database as project.db.pre-v3-<random>.bak. Schema and data mutation run in one transaction, followed by foreign_key_check. Failure rolls back; re-entry after success is idempotent. Existing FK violations deliberately block migration rather than discard evidence.

To restore: stop all application workers, preserve the current project database and any WAL/SHM sidecars together in a separate backup directory, then restore the chosen pre-v3 backup as project.db. Do not replace a database while processes still have it open. Start the pre-migration code revision when inspecting/restoring the old schema; current code will migrate it again on initialization.

Services use host_id/port/scheme. Endpoint identity additionally uses exact normalized path, ordered query and method; unknown method is distinct from GET. Legacy endpoints with one explicit URL service resolve conservatively; conflicting services split with an endpoint_migration_map. Historical rows are retained. Duplicate resolved rows merge sources into the canonical endpoint. Historical executions and counters are never copied per split.

Findings and technology carry service_id only when URL provenance is unambiguous. Relationship callers can pass independently validated source/target service IDs; old callers retain unknown service. Missing provenance remains visible and cannot suppress a known service. Existing collector coverage may still contain unresolved records. A discovered link does not establish its allowed HTTP method.

Execution dedup uses service + playbook + versioned technology snapshot. Only confirmed/not_found suppress unchanged services. An execution spanning multiple observed services remains unattributed. Unique execution event IDs update legacy overall/kind-tech counters once plus the service dimension. Legacy priors remain a fallback, never evidence of a fingerprint. Promotion floors and alpha/beta thresholds are unchanged.

Verification uses synthetic old databases, backup restore, injected migration failure, split with unchanged counters, service/query/method separation, source merging, relationship attribution, service-isolated tech and scan diffs. No production engagement database was migrated during development.
