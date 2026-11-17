# Release Readiness Agent

**Ship without surprises.** One reusable agent that checks every release for deploy risks,
and rolls one change out across many repos as risk-checked PRs, for any project.

| Mode | Question | How |
|---|---|---|
| **CHECK** | Is this release safe to deploy? | Every release and PR · read-only · one risk report, whatever the stack |
| **CHANGE** | Roll this change out everywhere | On request · any set of repos · one template in, one risk-checked PR per repo out |

```
Release readiness report: mock-order-service
2 HIGH   1 MEDIUM   0 LOW   3 OK

SEVERITY  CHECK           FINDING                                        ACTION BEFORE DEPLOY
HIGH      Liquibase       DO-2731-orders-status-cutover changeset        Schedule a low-traffic window
HIGH      ExternalSecret  Key missing in GCP Secret Manager (prod)       Add the key before deploy
MEDIUM    BPMN            Process definition changed [order-fulfilment]  Write in-flight migration plan
OK        Avro            Schema change is compatible                    None
OK        Kafka           Topics match kafka.yaml                        None
```

## Checks (pluggable)

| Check | Adapters | Catches |
|---|---|---|
| `migrations` | `liquibase`, `flyway` | Cutovers needing a low-traffic window, edited released changesets, destructive/locking DDL, changelogs never included |
| `workflows` | `bpmn` | Process changes that need an in-flight migration plan, removed wait states, broken message correlation |
| `schemas` | `avro`, `protobuf`, `json-schema` | Changes that break producers/consumers under BACKWARD/FORWARD/FULL compatibility |
| `config` | `helm-values`, `spring`, `dotenv` | New keys missing in a target environment, env drift, template references to removed keys |
| `secrets` | `gcp-secret-manager`, `aws-secrets-manager`, `vault`, `inventory` | ExternalSecret keys missing in the secret store, disabled versions, plaintext secrets in git |
| `messaging` | `kafka`, `rabbitmq` | Topics/queues used in code but missing from kafka.yaml / definitions (and vice versa) |

Rule ids and severities: [docs/RULES.md](docs/RULES.md). Every option: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Three design rules

1. **Config, not code.** Each project declares its stack, environments and risk rules in one
   `release-agent.yaml`. `release-agent init` writes a first version by detecting the stack.
2. **Pluggable checks.** Projects switch on only what they use. Teams add their own checks as
   plugins ([docs/EXTENDING.md](docs/EXTENDING.md)).
3. **Tool adapters.** Each check talks to tools through adapters: Liquibase or Flyway; GCP, AWS
   or Vault; GitHub, GitLab, Bitbucket or Azure DevOps.

## Quick start

```bash
uv sync                                  # or: pip install -e .   (Python 3.12+, needs git)
cd path/to/service
release-agent init                       # detect stack -> release-agent.yaml
release-agent validate
release-agent check                      # working tree vs. merge-base with the default branch
```

```yaml
# release-agent.yaml
version: 1
project: my-service
environments: [dev, prod]
migrations: liquibase
workflows: bpmn
schemas: avro
config: helm-values
secrets: {adapter: gcp-secret-manager, project: "acme-{env}"}
messaging: {adapter: kafka, topics: ["**/kafka.yaml"]}
rules:
  low_traffic: [cutover]
  large_tables: [orders, audit_log]   # locking/rewriting DDL on these is HIGH
gating:
  mode: warn          # start with warn; switch to block when the team trusts it
  fail_on: high
```

## CHECK mode

```bash
release-agent check                                  # PR: working tree vs merge-base with main
release-agent check --base origin/main --head HEAD   # explicit range
release-agent check --release v1.4.0                 # release: tag vs previous tag
release-agent check --env prod --format markdown     # one environment, PR-comment format
release-agent check --write html=report.html --write sarif=report.sarif
release-agent check --post-comment                   # CI: create/update one PR/MR comment
release-agent check --offline                        # never contact secret stores
release-agent check --only migrations,secrets
```

Formats: `text`, `markdown`, `json`, `html`, `sarif`. In GitHub Actions the markdown report is also
written to the job summary.

**Exit codes:** `0` ready (or warn mode) · `1` gate blocked (`gating.mode: block`) ·
`2` config/usage error · `3` runtime error (git, network).

### Behaviour you can rely on

- **Read-only.** Check mode never writes to repos or external systems. Secret checks read
  metadata only.
- **Never silently green.** A crashed check, or a secret store that cannot be queried, is a
  finding (`check-error`, `unverified`), not a pass.
- **Diff-aware.** Only what changed between base and head is judged. Without a baseline (no git,
  first commit) it does a structural full scan and says so in the report.
- **Accepted risks are explicit.** Waivers need a reason and can expire; expired waivers re-activate.

## CHANGE mode

```bash
release-agent change plan  examples/change-templates/ts-4109-audit-partition.yaml   # dry run: per-repo diff
release-agent change apply examples/change-templates/ts-4109-audit-partition.yaml   # branch + commit + check
release-agent change apply ... --open-pr                                             # + push + one PR per repo
```

Per repo: **Branch** (in a separate worktree; your checkout is never touched) → **Apply** the
template steps → **Adapt** (auto-detected `db`, `liquibase_master`, ... pick per-DB content) →
**Check & PR** (check mode runs; the report goes into the PR body; risky PRs open as drafts).
Re-running is idempotent: unchanged repos are `no-op`, existing PRs are updated. One repo failing
never stops the others. See the template schema in
[`src/release_agent/change/template.py`](src/release_agent/change/template.py) and the example
in [`examples/change-templates/`](examples/change-templates/).

Tokens: `GITHUB_TOKEN`/`GH_TOKEN`, `GITLAB_TOKEN`, `BITBUCKET_TOKEN` (or username + app
password), `AZURE_DEVOPS_TOKEN`. They are never logged.

## CI

- GitHub Actions: use this repo as an action, or copy
  [`ci/github/release-readiness.yml`](ci/github/release-readiness.yml).

  ```yaml
  on:
    pull_request:
      paths-ignore: ["**/*.md", "docs/**"]   # drop this if the check is required in branch protection
  concurrency:                              # a new push cancels the run on the old commit
    group: release-readiness-${{ github.event.pull_request.number || github.ref }}
    cancel-in-progress: true
  # ...
  - uses: actions/checkout@v4
    with: {fetch-depth: 2}                  # PR merge commit + its parents is all the agent needs
  - uses: actions/setup-python@v5
    with: {python-version: "3.12"}
  - uses: SandeepMcalfus/release-readiness-agent@main
    env: {GITHUB_TOKEN: "${{ secrets.GITHUB_TOKEN }}"}
    with:
      args: --base HEAD^1 --head HEAD --post-comment
  ```

  Release checks (`--release <tag>`) compare against the previous tag, so they need
  `fetch-depth: 0`.
- GitLab CI: [`ci/gitlab/release-readiness.gitlab-ci.yml`](ci/gitlab/release-readiness.gitlab-ci.yml).

## Running on Aetherion

The agent is also an Aetherion agent (`src/agent/agent.py`) with tool activities in
`src/tools/tools.py`. All logic lives in `src/release_agent` and the wrappers only dispatch to it.

```bash
aetherion run
aetherion test                     # form: mode, repo, base/head/release, config, template, ...
aetherion agent release-readiness-agent '{"mode": "check", "repo": "https://github.com/acme/svc.git", "release": "v1.4.0"}'
```

Modes: `check`, `change_plan`, `change_apply`, `init`, `validate`. Tools return
`{"status": "error", ...}` instead of raising, so deterministic failures are not retried.

## Development

```bash
uv sync --group dev
uv run pytest                       # ~450 tests, real temporary git repos, no network
uv run ruff check src tests
```

Layout:

```
src/release_agent/      core (framework independent)
  config.py engine.py vcs.py models.py cli.py detect.py service.py
  checks/<check>/       one package per check, one module per adapter
  change/               change mode (templates, actions, runner)
  hosts/                GitHub, GitLab, Bitbucket, Azure DevOps
  report/               text, markdown, json, html, sarif
src/agent, src/tools    Aetherion wrappers
docs/ examples/ ci/ tests/
```
