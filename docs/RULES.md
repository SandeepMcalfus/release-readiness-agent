# Rule catalogue

Every finding has a stable rule id (`<check>.<rule>`). Use it to override severities
(`rules.severity`), disable a rule (`rules.disabled`) or waive a specific finding (`waivers`).
Severities below are defaults.

## migrations (Liquibase, Flyway)

| Rule | Default | When |
|---|---|---|
| `low-traffic` | HIGH | Changeset/migration id, labels, context, comment or file name matches `rules.low_traffic` (e.g. `cutover`). Action: schedule a low-traffic window |
| `modified-changeset` / `modified-migration` | HIGH | An already-released changeset/versioned migration was edited (checksum changes; Liquibase/Flyway fail validation). MEDIUM for Java migrations |
| `duplicate-changeset` / `duplicate-version` / `duplicate-repeatable` | HIGH | Same identity/version twice (`1.1` = `1_1` = `1.01`) |
| `destructive` | HIGH | DROP TABLE/COLUMN, TRUNCATE, DROP SCHEMA, `mergeColumns`, DELETE/UPDATE without WHERE |
| `rename` | HIGH | Table/column rename (breaks the running version during rollout) |
| `not-null-without-default` | HIGH | NOT NULL added without default/backfill |
| `concurrently-in-transaction` | HIGH | `CREATE INDEX CONCURRENTLY` inside a transaction (fails on PostgreSQL) |
| `changelog-not-included` | HIGH | New changelog file is not reachable from the master changelog (never runs) |
| `include-missing` | HIGH | Master changelog includes a file that does not exist |
| `changelog-renamed` | HIGH | Changelog moved without `logicalFilePath` (released changesets would re-run) |
| `out-of-order` | HIGH | New Flyway version ≤ highest released version (INFO with `out_of_order: true`) |
| `deleted-changeset` / `deleted-migration` | MEDIUM | Released change removed from source |
| `schema-change` | MEDIUM | Type change, drop constraint/view/sequence, SET NOT NULL (drop index: LOW) |
| `locking-ddl` | MEDIUM | Index build without CONCURRENTLY/ONLINE, LOCK TABLE, VACUUM FULL, CLUSTER, REINDEX. HIGH on a large table |
| `unique-on-existing-data` | MEDIUM | Unique index / unique constraint / primary key added to an existing table: the deploy fails if the data already has duplicates. Also flagged when built CONCURRENTLY or on MySQL. Not flagged for tables created in the same release. HIGH on a large table |
| `description-changed`, `invalid-name`, `master-missing`, `parse-error` | MEDIUM | |
| `missing-rollback` | LOW | New change type without automatic rollback and no rollback block |
| `checksum-acknowledged`, `opaque-change`, `undo-without-migration` | LOW | |
| `run-on-change`, `run-always`, `repeatable-changed` | INFO | |

### Large tables

The agent reads the repository, not the database, so it cannot know how many rows a table
has. List the tables that are too big to lock or rewrite during a deploy:

```yaml
rules:
  large_tables: [orders, audit.events, "/.*_history/"]   # name, schema.name, or /regex/ (full match)
```

On those tables, operations whose cost grows with the row count are raised to **HIGH** and marked
"(large table)": `locking-ddl` (index builds without CONCURRENTLY/ONLINE, LOCK, VACUUM FULL, ...),
`unique-on-existing-data`, and the `schema-change` operations that scan or rewrite the table (type
changes, SET NOT NULL / addNotNullConstraint). Dropping an index or constraint is not escalated.
Tables created in the same release are never treated as large. The fix the report suggests is an
online build (`CREATE INDEX CONCURRENTLY` with `runInTransaction="false"` on PostgreSQL, `ONLINE`
on Oracle) or a low-traffic window. An explicit `rules.severity` override still wins.

## workflows (BPMN: Camunda 7/8, Flowable, Activiti)

| Rule | Default | When |
|---|---|---|
| `process-deleted` | HIGH | Process removed: starts/correlation by key break immediately |
| `process-renamed` | HIGH | Process id changed |
| `definition-changed` | MEDIUM | Executable change to a process. Action: write in-flight migration plan |
| `wait-state-removed` | MEDIUM | User task, receive task, catch event, call activity, ... removed/renamed/retyped: in-flight tokens there need mapping |
| `message-changed` | MEDIUM | Message/signal names changed (correlation breaks) |
| `task-type-changed` | MEDIUM | Job type / delegate / topic changed |
| `duplicate-process-id`, `parse-error` | MEDIUM | |
| `version-tag-unchanged` | LOW | Only with `require_version_tag: true` |
| `process-added`, `cosmetic-change` | INFO | New process / diagram-only change |

A changed file under `migration_plans` that mentions the process id downgrades its findings to INFO.

## schemas (Avro, Protobuf, JSON Schema)

| Rule | Default | When |
|---|---|---|
| `incompatible-change` | HIGH | Avro schema-resolution fails for the configured compatibility mode |
| `schema-deleted`, `type-removed` | HIGH | Schema file / message / enum removed |
| `field-number-reused`, `field-label-changed`, `required-added`, `required-removed`, `reserved-reused`, `enum-value-renumbered` | HIGH | Protobuf wire breaks |
| `field-type-changed` | HIGH | Protobuf type change (LOW when wire-compatible) |
| JSON Schema: `required-added`, `property-removed`, `type-narrowed`, `enum-narrowed`, `additional-properties-tightened`, ... | HIGH | Only in the direction the compatibility mode cares about |
| `field-number-not-reserved`, `oneof-changed`, `enum-value-removed`, `logical-type-changed`, `pattern-changed`, `parse-error` | MEDIUM | |
| `field-renamed`, `enum-value-renamed` | LOW | JSON/text-format break only |
| `schema-added` | INFO | |

## config (helm-values, spring, dotenv)

| Rule | Default | When |
|---|---|---|
| `removed-key-referenced` | HIGH | Key removed from values but templates still use it |
| `placeholder-not-overridden` | MEDIUM | New key with a placeholder value (`CHANGE_ME`, empty, `${...}`) is not set for a target environment. Action: add key to environment config |
| `env-drift` | MEDIUM | Key added for one environment but missing in another |
| `env-file-missing` | MEDIUM | No values file for a target environment (LOW for spring) |
| `unresolved-template-value` | MEDIUM | `.Values.x` in a changed template resolves to nothing (HIGH when `required`) |
| `unresolved-placeholder` | MEDIUM | Spring `${key}` without default and not defined for the environment |
| `missing-key` | MEDIUM | dotenv: key used in code / template missing in an env file |
| `no-environments` | MEDIUM | No environments declared, so nothing can be verified |
| `properties-prefix-undefined` | LOW | |
| `parse-error` | MEDIUM | |

## secrets (ExternalSecrets → GCP Secret Manager, AWS Secrets Manager, Vault, inventory)

| Rule | Default | When |
|---|---|---|
| `missing` | HIGH | Referenced key does not exist in the store for an environment. Action: add the key before deploy |
| `disabled-version`, `version-missing`, `scheduled-deletion`, `property-missing` | HIGH | |
| `plaintext-secret` | HIGH | `kind: Secret` with data committed to git |
| `unverified` | MEDIUM (`gating.unverified`) | Store could not be queried (no credentials, 403, offline, network) |
| `unmanaged-reference` | MEDIUM | Workload references a Secret nothing creates |
| `unresolved-key`, `invalid-manifest` | LOW | |
| `find-not-verifiable`, `other-provider` | INFO | |

Only secret **metadata** is read; values are read only with `verify_properties: true`, and never stored or logged.

## messaging (Kafka, RabbitMQ)

| Rule | Default | When |
|---|---|---|
| `undeclared-topic` / `-queue` / `-exchange` | HIGH | Used in code, missing from kafka.yaml / definitions (LOW with `auto_create_topics`) |
| `removed-topic-in-use` (etc.) | HIGH | Declaration removed while code still uses it |
| `invalid-topic-name`, `topic-name-collision`, `dangling-binding`, `no-declarations`, `parse-error` | MEDIUM | |
| `unused-topic` (etc.) | LOW | Declared but not used in code (`report_unused: false` to silence) |
| `unresolved-topic`, `topic-pattern` | INFO | |

## any check

| Rule | Default | When |
|---|---|---|
| `<check>.check-error` | MEDIUM (`gating.check_errors`) | The check crashed; other checks still run |
