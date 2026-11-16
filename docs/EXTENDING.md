# Writing your own check

A check is a plugin; a project switches it on in `release-agent.yaml`. The agent core does not
change.

```python
# my_company/release_checks.py
from src.release_agent.checks.base import Adapter, Check, Opt, register_check


@register_check
class FeatureFlagsCheck(Check):
    name = "feature-flags"
    title = "Feature flags"
    default_adapter = "launchdarkly"


@FeatureFlagsCheck.adapter("launchdarkly")
class LaunchDarkly(Adapter):
    OPTIONS = {
        "paths": Opt(list, ["**/*.java"], "where flags are referenced"),
        "project": Opt(str, help="LaunchDarkly project key"),      # no default = required
    }

    def run(self, ctx):
        changed = ctx.workspace.changes.touched(self.options["paths"], ctx.exclude)
        if not changed:
            ctx.skipped = True
            ctx.summary = "No flag changes"
            return []
        findings = []
        for change in changed:
            text = ctx.workspace.head.read_text(change.path) or ""
            for env in ctx.environments:
                ...  # look the flag up for env.name
                findings.append(ctx.finding(
                    "missing-flag", "HIGH", "Flag missing in target environment",
                    action="Create the flag before deploy",
                    file=change.path, subject="new-checkout", environment=env.name))
        ctx.summary = "All flags exist"
        return findings
```

Enable it:

```yaml
plugins: [my_company.release_checks]
feature-flags:
  project: web
```

Or ship it as a package exposing the entry point group `release_agent.plugins`.

## Contract

- `ctx.workspace.base` / `.head`: read-only snapshots (`list_files`, `read_text`, `glob`).
- `ctx.workspace.changes`: the diff (`touched(include, exclude)`, `full_scan`).
- `ctx.environments`: target environments; `env.expand("acme-{env}")`.
- `ctx.offline`: do not call external systems; set `ctx.unverified = True` and emit a finding instead.
- Never raise for bad input files. Emit a `<check>.parse-error` finding. An exception is still
  caught and reported as `<check>.check-error` without affecting other checks.
- Rule ids are stable API (`<check>.<kebab-case>`): users reference them in waivers and overrides.
- Set `ctx.summary` so the clean OK row says what was verified.
