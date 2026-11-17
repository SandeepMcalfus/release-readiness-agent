# Configuration reference

`release-agent.yaml` lives in the root of each service repository. Onboarding a project means writing this one file (`release-agent init` generates a first version by detecting the stack).

This page is generated from the code (`release-agent list-checks --json`), so option names and defaults are exact.

## File layout

```yaml
version: 1
project: my-service                 # required
description: ""
owners: [team-a]
environments:                       # list of names, or mappings with extra vars
  - dev
  - name: prod
    gcp_project: acme-prod          # any extra key becomes a var usable as {gcp_project}
target_environments: [prod]         # default: all environments

# Checks: compact form (adapter name) ...
migrations: liquibase
workflows: bpmn
# ... or explicit form with options; `false` disables a check
schemas:
  adapter: avro
  compatibility: BACKWARD
secrets:
  adapter: gcp-secret-manager
  project: "acme-{env}"             # {env} and environment vars are expanded per environment
config: helm-values
messaging:
  adapter: kafka
  topics: ["**/kafka.yaml"]
# Equivalent: put any of the above under a `checks:` mapping.

rules:
  low_traffic: [cutover, "/DO-\\d+/"]   # words, or /regex/; matching migrations need a low-traffic window
  large_tables: [orders, audit.events, "/.*_history/"]   # tables too big to lock or rewrite during a deploy
  severity:                          # override the severity of any rule (wildcards allowed)
    schemas.field-renamed: medium
    "messaging.unused-*": info
  disabled: [migrations.missing-rollback]

gating:
  mode: warn                         # warn = report only; block = exit 1 when threshold reached
  fail_on: high                      # high | medium | low | info
  check_errors: medium               # severity when a check crashes
  unverified: medium                 # severity when an external system could not be queried

waivers:                             # accepted risks; shown in the report but not gated
  - rule: secrets.missing
    match: "payments-api-key"        # regex against subject/file/title/detail
    environment: prod                # optional
    reason: "Created by infra ticket OPS-123 before deploy"
    expires: 2026-12-31              # expired waivers stop applying (and say so)

exclude: ["**/src/test/**"]          # global excludes for every check
plugins: [my_company.release_checks] # extra check modules (see EXTENDING.md)
```

## Severity

| Severity | Meaning |
|---|---|
| HIGH | Must be handled before deploy (window, key, coordination). |
| MEDIUM | Action needed (migration plan, config value). |
| LOW | Advisory. |
| INFO | Informational; hidden unless `--details`. |
| OK | One row per check that ran clean. |

## Checks, adapters and options

### `config`: Config keys

New config keys missing (or left as placeholders) in a target environment.

Default adapter: `helm-values`. Adapters: `dotenv`, `helm-values`, `spring`.

#### `config: dotenv`

| Option | Type | Default | Description |
|---|---|---|---|
| `templates` | list | `["**/.env.example", "**/.env.template", "**/.env.sample", "**/.env.dist", "**/env.example"]` | files listing every key the app needs |
| `env_files` | list | `[".env.{env}", "{env}.env", "env/{env}.env", "config/{env}.env", ".env.{env}.local"]` | per-environment env files, relative to the template dir ('/...' = repo root) |
| `code_paths` | list | `["**/*.py", "**/*.js", "**/*.mjs", "**/*.cjs", "**/*.ts", "**/*.tsx", "**/*.jsx", "**/*.java", "**/*.kt", "**/*.scala", "**/*.go", "**/*.rb"]` | source files scanned for environment variable reads |
| `check_code` | bool | `true` | check env vars newly read in code |
| `placeholders` | list | `["", "CHANGE_ME", "CHANGEME", "TODO", "TBD", "FIXME", "REPLACE_ME", "REPLACEME", "/^<[^<>]*>$/"]` | values meaning 'must be overridden' |
| `ignore_keys` | list | `["PATH", "HOME", "HOSTNAME", "PWD", "USER", "SHELL", "TERM", "LANG", "TZ", "CI", "NODE_ENV", "DEBUG"]` | variable name globs to ignore |
| `report_drift` | bool | `true` | report keys added for one environment but missing in another |
| `exclude` | list | `["**/src/test/**", "**/test/**", "**/tests/**", "**/__tests__/**", "**/*_test.go", "**/*.test.*", "**/*.spec.*", "**/test_*.py", "**/*_test.py"]` | path globs to ignore |

#### `config: helm-values`

| Option | Type | Default | Description |
|---|---|---|---|
| `defaults` | list | `["**/values.yaml", "**/values.yml"]` | chart default values files |
| `env_files` | list | `["values-{env}.yaml", "values-{env}.yml", "values.{env}.yaml", "values.{env}.yml"]` | per-environment values files, relative to the chart dir ('/...' = repo root) |
| `templates` | list | `["templates/**/*.yaml", "templates/**/*.yml", "templates/**/*.tpl", "templates/**/*.json", "templates/**/*.txt"]` | chart templates, relative to the chart dir |
| `placeholders` | list | `["", "CHANGE_ME", "CHANGEME", "TODO", "TBD", "FIXME", "REPLACE_ME", "REPLACEME", "/^<[^<>]*>$/", "/^\\$\\{[^}:]*\\}$/"]` | values meaning 'must be overridden' |
| `null_is_placeholder` | bool | `true` | treat null / empty values as placeholders |
| `ignore_keys` | list | `[]` | dotted key globs to ignore |
| `check_templates` | bool | `true` | check .Values references in templates |
| `report_drift` | bool | `true` | report keys added for one environment but missing in another |
| `exclude` | list | `[]` | extra path globs to ignore |

#### `config: spring`

| Option | Type | Default | Description |
|---|---|---|---|
| `config_files` | list | `["**/application.yml", "**/application.yaml", "**/application.properties", "**/application-*.yml", "**/application-*.yaml", "**/application-*.properties", "**/bootstrap.yml", "**/bootstrap.yaml", "**/bootstrap.properties", "**/bootstrap-*.yml", "**/bootstrap-*.yaml", "**/bootstrap-*.properties"]` | Spring config files (base + profile) |
| `profiles` | dict | `{}` | environment -> list of active Spring profiles (default: [env name]) |
| `code_paths` | list | `["**/*.java", "**/*.kt", "**/*.groovy", "**/*.scala"]` | source files scanned for @Value / getProperty / @ConfigurationProperties |
| `env_var_sources` | list | `["**/values.yaml", "**/values-{env}.yaml", "**/values.{env}.yaml", "**/*deployment*.yaml", "**/*deployment*.yml", "**/*configmap*.yaml", "**/*configmap*.yml", "**/.env", "**/.env.{env}"]` | files declaring environment variables per environment ({env} expanded) |
| `placeholders` | list | `["", "CHANGE_ME", "CHANGEME", "TODO", "TBD", "FIXME", "REPLACE_ME", "REPLACEME", "/^<[^<>]*>$/"]` | values meaning 'must be overridden' |
| `null_is_placeholder` | bool | `true` | treat empty values as placeholders |
| `ignore_keys` | list | `[]` | key globs to ignore (case-insensitive) |
| `report_drift` | bool | `true` | report keys added for one profile but missing for another |
| `exclude` | list | `["**/src/test/**", "**/src/it/**"]` | path globs to ignore |

### `messaging`: Topic drift

Topics/queues referenced in code but not declared (and vice versa).

Default adapter: `kafka`. Adapters: `kafka`, `rabbitmq`.

#### `messaging: kafka`

| Option | Type | Default | Description |
|---|---|---|---|
| `topics` | list | `["**/kafka.yaml", "**/kafka.yml"]` | topic declaration files ({env} expanded per environment) |
| `topic_key` | str | `"topics"` | key holding the topic list in plain YAML / ConfigMap data |
| `auto_create_topics` | bool | `false` | broker auto-creates topics: undeclared topics are LOW |
| `ignore` | list | `[]` | topic name globs to ignore |
| `code_paths` | list | `["**/*.java", "**/*.kt", "**/*.scala", "**/*.groovy", "**/*.py", "**/*.js", "**/*.mjs", "**/*.cjs", "**/*.ts", "**/*.tsx", "**/*.go"]` | source files scanned for broker usage |
| `code_patterns` | list | `[]` | extra regexes (one capture group = resource name) |
| `config_files` | list | `["**/application.yml", "**/application.yaml", "**/application.properties", "**/application-*.yml", "**/application-*.yaml", "**/application-*.properties", "**/bootstrap.yml", "**/bootstrap.yaml", "**/bootstrap.properties", "**/bootstrap-*.yml", "**/bootstrap-*.yaml", "**/bootstrap-*.properties"]` | Spring config used to resolve ${...} names and stream bindings |
| `report_unused` | bool | `true` | report declared resources nothing references |
| `exclude_tests` | bool | `true` | ignore test sources |
| `exclude` | list | `[]` | extra path globs to ignore |

#### `messaging: rabbitmq`

| Option | Type | Default | Description |
|---|---|---|---|
| `definitions` | list | `["**/definitions.json", "**/*rabbitmq*.json", "**/*rabbitmq*.yaml", "**/*rabbitmq*.yml"]` | broker definition files ({env} expanded per environment) |
| `ignore` | list | `[]` | queue/exchange name globs to ignore |
| `code_paths` | list | `["**/*.java", "**/*.kt", "**/*.scala", "**/*.groovy", "**/*.py", "**/*.js", "**/*.mjs", "**/*.cjs", "**/*.ts", "**/*.tsx", "**/*.go"]` | source files scanned for broker usage |
| `code_patterns` | list | `[]` | extra regexes (one capture group = resource name) |
| `config_files` | list | `["**/application.yml", "**/application.yaml", "**/application.properties", "**/application-*.yml", "**/application-*.yaml", "**/application-*.properties", "**/bootstrap.yml", "**/bootstrap.yaml", "**/bootstrap.properties", "**/bootstrap-*.yml", "**/bootstrap-*.yaml", "**/bootstrap-*.properties"]` | Spring config used to resolve ${...} names and stream bindings |
| `report_unused` | bool | `true` | report declared resources nothing references |
| `exclude_tests` | bool | `true` | ignore test sources |
| `exclude` | list | `[]` | extra path globs to ignore |

### `migrations`: DB migrations

Database migrations: low-traffic cutovers, edited history, destructive or locking DDL

Default adapter: `liquibase`. Adapters: `flyway`, `liquibase`.

#### `migrations: flyway`

| Option | Type | Default | Description |
|---|---|---|---|
| `locations` | list | `["**/db/migration/**", "**/db/migrations/**", "**/flyway/**"]` | Migration locations (globs, plain paths, or classpath:db/migration) |
| `exclude` | list | `["**/src/test/**", "**/test/resources/**"]` | Globs to ignore |
| `sql_migration_prefix` | str | `"V"` |  |
| `undo_sql_migration_prefix` | str | `"U"` |  |
| `repeatable_sql_migration_prefix` | str | `"R"` |  |
| `sql_migration_separator` | str | `"__"` |  |
| `sql_migration_suffixes` | list | `[".sql"]` |  |
| `java_migrations` | bool | `true` | Also track V<version>__Name.java/.kt migrations |
| `out_of_order` | bool | `false` | Flyway outOfOrder is enabled |
| `dialect` | str | `"auto"` | Database dialect Choices: `auto`, `postgresql`, `mysql`, `oracle`, `mssql` |

#### `migrations: liquibase`

| Option | Type | Default | Description |
|---|---|---|---|
| `paths` | list | `["**/db/changelog/**", "**/changelog/**", "**/changelogs/**", "**/liquibase/**", "**/db.changelog*", "**/changelog*.{xml,yaml,yml,json,sql}"]` | Globs of changelog files |
| `exclude` | list | `["**/src/test/**", "**/test/resources/**"]` | Globs to ignore |
| `master_changelog` | str/list | `null` | Master changelog path(s)/glob(s); auto-detected when unset |
| `dialect` | str | `"auto"` | Database dialect Choices: `auto`, `postgresql`, `mysql`, `oracle`, `mssql` |
| `require_rollback` | bool | `true` | Flag new changesets that cannot be rolled back |

### `schemas`: Schema changes

Detects schema changes that may break producers or consumers.

Default adapter: `avro`. Adapters: `avro`, `json-schema`, `protobuf`.

#### `schemas: avro`

| Option | Type | Default | Description |
|---|---|---|---|
| `compatibility` | str | `"BACKWARD"` | BACKWARD (new reads old), FORWARD (old reads new), FULL, NONE; *_TRANSITIVE is checked against the base version only Choices: `BACKWARD`, `BACKWARD_TRANSITIVE`, `FORWARD`, `FORWARD_TRANSITIVE`, `FULL`, `FULL_TRANSITIVE`, `NONE` |
| `exclude` | list | `[]` | Extra globs to ignore |
| `paths` | list | `["**/*.avsc"]` | Globs for Avro schema files (.avsc JSON) |

#### `schemas: json-schema`

| Option | Type | Default | Description |
|---|---|---|---|
| `compatibility` | str | `"BACKWARD"` | BACKWARD (new reads old), FORWARD (old reads new), FULL, NONE; *_TRANSITIVE is checked against the base version only Choices: `BACKWARD`, `BACKWARD_TRANSITIVE`, `FORWARD`, `FORWARD_TRANSITIVE`, `FULL`, `FULL_TRANSITIVE`, `NONE` |
| `exclude` | list | `[]` | Extra globs to ignore |
| `paths` | list | `["**/*.schema.json", "**/schemas/**/*.json", "**/json-schema/**/*.json"]` | Globs for JSON Schema files |

#### `schemas: protobuf`

| Option | Type | Default | Description |
|---|---|---|---|
| `compatibility` | str | `"BACKWARD"` | BACKWARD (new reads old), FORWARD (old reads new), FULL, NONE; *_TRANSITIVE is checked against the base version only Choices: `BACKWARD`, `BACKWARD_TRANSITIVE`, `FORWARD`, `FORWARD_TRANSITIVE`, `FULL`, `FULL_TRANSITIVE`, `NONE` |
| `exclude` | list | `[]` | Extra globs to ignore |
| `paths` | list | `["**/*.proto"]` | Globs for .proto files |

### `secrets`: Secrets

ExternalSecret keys must exist in the target environment's secret store.

Default adapter: `gcp-secret-manager`. Adapters: `aws-secrets-manager`, `gcp-secret-manager`, `inventory`, `vault`.

#### `secrets: aws-secrets-manager`

| Option | Type | Default | Description |
|---|---|---|---|
| `paths` | list | `["**/*.yaml", "**/*.yml"]` | Manifest globs to scan |
| `scope` | str | `"changed"` | changed: only manifests touched by the diff; all: every one Choices: `changed`, `all` |
| `stores` | dict | `{}` | SecretStore name -> backend settings (env-expanded) |
| `values_files` | list | `["values.yaml", "values-{env}.yaml"]` | Helm values files relative to the chart root, merged in order |
| `verify_properties` | bool | `false` | Read secret payloads to verify remoteRef.property exists |
| `check_references` | bool | `true` | Flag workload references to Secrets nothing in the repo creates |
| `known_secrets` | list | `[]` | Secret names (globs) created outside this repo |
| `check_plaintext` | bool | `true` | Flag plain Secret manifests with committed data |
| `concurrency` | int | `8` | Parallel backend lookups |
| `timeout` | int/float | `20.0` | Per-request timeout in seconds |
| `region` | str | `null` | AWS region, e.g. 'eu-west-1' |
| `profile` | str | `null` | AWS CLI/SDK profile |
| `role_arn` | str | `null` | Role to assume for read access (boto3 only) |

#### `secrets: gcp-secret-manager`

| Option | Type | Default | Description |
|---|---|---|---|
| `paths` | list | `["**/*.yaml", "**/*.yml"]` | Manifest globs to scan |
| `scope` | str | `"changed"` | changed: only manifests touched by the diff; all: every one Choices: `changed`, `all` |
| `stores` | dict | `{}` | SecretStore name -> backend settings (env-expanded) |
| `values_files` | list | `["values.yaml", "values-{env}.yaml"]` | Helm values files relative to the chart root, merged in order |
| `verify_properties` | bool | `false` | Read secret payloads to verify remoteRef.property exists |
| `check_references` | bool | `true` | Flag workload references to Secrets nothing in the repo creates |
| `known_secrets` | list | `[]` | Secret names (globs) created outside this repo |
| `check_plaintext` | bool | `true` | Flag plain Secret manifests with committed data |
| `concurrency` | int | `8` | Parallel backend lookups |
| `timeout` | int/float | `20.0` | Per-request timeout in seconds |
| `project` | str | `null` | GCP project id, e.g. 'acme-{env}' |
| `endpoint` | str | `null` | Secret Manager API endpoint override |

#### `secrets: inventory`

| Option | Type | Default | Description |
|---|---|---|---|
| `paths` | list | `["**/*.yaml", "**/*.yml"]` | Manifest globs to scan |
| `scope` | str | `"changed"` | changed: only manifests touched by the diff; all: every one Choices: `changed`, `all` |
| `stores` | dict | `{}` | SecretStore name -> backend settings (env-expanded) |
| `values_files` | list | `["values.yaml", "values-{env}.yaml"]` | Helm values files relative to the chart root, merged in order |
| `verify_properties` | bool | `false` | Read secret payloads to verify remoteRef.property exists |
| `check_references` | bool | `true` | Flag workload references to Secrets nothing in the repo creates |
| `known_secrets` | list | `[]` | Secret names (globs) created outside this repo |
| `check_plaintext` | bool | `true` | Flag plain Secret manifests with committed data |
| `concurrency` | int | `8` | Parallel backend lookups |
| `timeout` | int/float | `20.0` | Per-request timeout in seconds |
| `file` | str | **required** | YAML/JSON file: {env: [keys]} or [keys]; entries may be 'key:property' |

#### `secrets: vault`

| Option | Type | Default | Description |
|---|---|---|---|
| `paths` | list | `["**/*.yaml", "**/*.yml"]` | Manifest globs to scan |
| `scope` | str | `"changed"` | changed: only manifests touched by the diff; all: every one Choices: `changed`, `all` |
| `stores` | dict | `{}` | SecretStore name -> backend settings (env-expanded) |
| `values_files` | list | `["values.yaml", "values-{env}.yaml"]` | Helm values files relative to the chart root, merged in order |
| `verify_properties` | bool | `false` | Read secret payloads to verify remoteRef.property exists |
| `check_references` | bool | `true` | Flag workload references to Secrets nothing in the repo creates |
| `known_secrets` | list | `[]` | Secret names (globs) created outside this repo |
| `check_plaintext` | bool | `true` | Flag plain Secret manifests with committed data |
| `concurrency` | int | `8` | Parallel backend lookups |
| `timeout` | int/float | `20.0` | Per-request timeout in seconds |
| `address` | str | `null` | Vault address (default: VAULT_ADDR) |
| `mount` | str | `null` | KV mount path, e.g. 'secret' |
| `kv_version` | int | `2` | KV engine version Choices: `1`, `2` |
| `namespace` | str | `null` | Vault Enterprise namespace (default: VAULT_NAMESPACE) |

### `workflows`: Workflow changes

Detects BPMN process changes that affect in-flight instances (removed wait states, renamed/deleted processes, message correlation changes).

Default adapter: `bpmn`. Adapters: `bpmn`.

#### `workflows: bpmn`

| Option | Type | Default | Description |
|---|---|---|---|
| `exclude` | list | `[]` | Extra globs to ignore |
| `paths` | list | `["**/*.bpmn", "**/*.bpmn20.xml", "**/*.bpmn2"]` | Globs for BPMN files |
| `migration_plans` | list | `["**/migration-plans/**", "**/migration-plan*", "**/*migration-plan*", "docs/**/*migration*"]` | Globs for migration-plan documents; a changed plan mentioning the process id downgrades that process's findings to INFO |
| `wait_states` | list | `[]` | Extra element types or element ids to treat as wait states |
| `require_version_tag` | bool | `false` | Require the Camunda versionTag to change when a definition changes |

