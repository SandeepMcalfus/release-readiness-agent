"""Loading and validating release-agent.yaml.

Accepts both the compact form from the proposal

    project: my-service
    migrations: liquibase
    secrets: gcp-secret-manager
    rules:
      low_traffic: [cutover]

and the explicit form

    checks:
      migrations: {adapter: liquibase, paths: ["db/**"]}
      secrets: {adapter: gcp-secret-manager, project: "acme-{env}"}
"""

from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml

from .checks import load_plugin_modules
from .checks.base import registry, validate_options
from .errors import ConfigError
from .models import Severity
from .util.yamlutil import load_one

CONFIG_FILENAMES = (
    "release-agent.yaml",
    "release-agent.yml",
    ".release-agent.yaml",
    ".release-agent.yml",
    ".github/release-agent.yaml",
    ".gitlab/release-agent.yaml",
)
SUPPORTED_VERSIONS = (1,)

TOP_LEVEL_KEYS = {
    "version", "project", "description", "owners", "environments", "target_environments",
    "checks", "rules", "gating", "waivers", "plugins", "exclude", "repo",
}


@dataclass
class EnvironmentConfig:
    """A deployment environment (e.g. prod) and the variables used to expand placeholders."""

    name: str
    vars: dict[str, Any] = field(default_factory=dict)

    def expand(self, value: Any) -> Any:
        """Substitute {env} and {var} placeholders in strings (recursively)."""
        if isinstance(value, str):
            ctx = {"env": self.name, "environment": self.name, **{k: v for k, v in self.vars.items()}}

            def repl(m: re.Match[str]) -> str:
                """Return the value for a {key} match, or leave the placeholder as-is if unknown."""
                key = m.group(1)
                if key in ctx:
                    return str(ctx[key])
                return m.group(0)

            return re.sub(r"\{([A-Za-z_][\w.-]*)\}", repl, value)
        if isinstance(value, list):
            return [self.expand(v) for v in value]
        if isinstance(value, dict):
            return {k: self.expand(v) for k, v in value.items()}
        return value


@dataclass
class CheckSettings:
    """A configured check: whether it is enabled, which adapter it uses and its options."""

    name: str
    enabled: bool
    adapter: str
    options: dict[str, Any]


@dataclass
class Waiver:
    """An accepted-risk entry that suppresses matching findings, with a reason and expiry."""

    rule: str
    match: str | None
    reason: str
    expires: date | None
    environment: str | None = None
    owner: str | None = None

    def is_expired(self, today: date | None = None) -> bool:
        """True if the waiver has an expiry date and today (default: now) is past it."""
        return self.expires is not None and (today or date.today()) > self.expires

    def matches(self, finding) -> bool:  # noqa: ANN001
        """Whether this waiver covers a finding.

        The rule must match exactly, via "*" or a trailing-* prefix; the environment must agree
        if both set one; `match` is a case-insensitive regex (or substring if the regex is
        invalid) tested against the finding's subject, file, title and detail.
        """
        rule_ok = (
            self.rule in ("*", finding.rule)
            or (self.rule.endswith("*") and finding.rule.startswith(self.rule[:-1]))
        )
        if not rule_ok:
            return False
        if self.environment and finding.environment and finding.environment != self.environment:
            return False
        if self.match:
            hay = " ".join(
                str(x) for x in (finding.subject, finding.file, finding.title, finding.detail) if x
            )
            try:
                if not re.search(self.match, hay, re.IGNORECASE):
                    return False
            except re.error:
                if self.match.lower() not in hay.lower():
                    return False
        return True


@dataclass
class GatingConfig:
    """Gate settings: warn or block mode and the severities that trigger or are assigned."""

    mode: str = "warn"             # warn | block
    fail_on: Severity = Severity.HIGH
    check_errors: Severity = Severity.MEDIUM  # severity of "check could not run" findings
    unverified: Severity = Severity.MEDIUM    # severity when an external system could not be queried


@dataclass
class ProjectConfig:
    """The fully parsed and validated contents of a release-agent.yaml."""

    project: str
    version: int = 1
    description: str = ""
    owners: list[str] = field(default_factory=list)
    environments: list[EnvironmentConfig] = field(default_factory=list)
    target_environments: list[str] = field(default_factory=list)
    checks: dict[str, CheckSettings] = field(default_factory=dict)
    rules: dict[str, Any] = field(default_factory=dict)
    gating: GatingConfig = field(default_factory=GatingConfig)
    waivers: list[Waiver] = field(default_factory=list)
    plugins: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    source: str | None = None

    def env(self, name: str) -> EnvironmentConfig | None:
        """The declared environment with this name, or None."""
        for e in self.environments:
            if e.name == name:
                return e
        return None

    def targets(self, override: list[str] | None = None) -> list[EnvironmentConfig]:
        """Environments to check: override, else target_environments, else all declared ones.

        Raises ConfigError for a name that is not declared.
        """
        names = override or self.target_environments or [e.name for e in self.environments]
        out = []
        for n in names:
            e = self.env(n)
            if e is None:
                known = ", ".join(x.name for x in self.environments) or "(none declared)"
                raise ConfigError(f"unknown environment {n!r}; declared environments: {known}")
            out.append(e)
        return out

    @property
    def large_table_patterns(self) -> list[str]:
        """Table names or /regex/ patterns from rules.large_tables, as strings."""
        v = self.rules.get("large_tables") or []
        return [str(x) for x in (v if isinstance(v, list) else [v])]

    @property
    def low_traffic_patterns(self) -> list[str]:
        """Names or /regex/ patterns from rules.low_traffic, as strings."""
        v = self.rules.get("low_traffic") or []
        return [str(x) for x in (v if isinstance(v, list) else [v])]

    def severity_override(self, rule: str) -> Severity | None:
        """Severity set for a rule in rules.severity (exact or trailing-* match), or None."""
        overrides = self.rules.get("severity") or {}
        if rule in overrides:
            return Severity.parse(overrides[rule])
        # wildcard: "migrations.*"
        for k, v in overrides.items():
            if k.endswith("*") and rule.startswith(k[:-1]):
                return Severity.parse(v)
        return None

    def rule_disabled(self, rule: str) -> bool:
        """True if rules.disabled lists the rule, exactly or via a trailing-* prefix."""
        for r in self.rules.get("disabled") or []:
            if r == rule or (r.endswith("*") and rule.startswith(r[:-1])):
                return True
        return False


# --------------------------------------------------------------------------- loading


def find_config(repo_root: str | os.PathLike[str]) -> Path | None:
    """Return the first known config filename that exists under repo_root, or None."""
    root = Path(repo_root)
    for name in CONFIG_FILENAMES:
        p = root / name
        if p.is_file():
            return p
    return None


def load_config(
    path: str | os.PathLike[str] | None = None,
    *,
    repo_root: str | os.PathLike[str] | None = None,
    text: str | None = None,
    overrides: dict[str, Any] | None = None,
) -> ProjectConfig:
    """Load config from text, an explicit path, or by searching repo_root."""
    source: str | None = None
    if text is None:
        if path is None:
            if repo_root is None:
                raise ConfigError("no config given and no repository to search")
            found = find_config(repo_root)
            if found is None:
                raise ConfigError(
                    f"no release-agent.yaml found in {repo_root}. "
                    "Run `release-agent init` to generate one."
                )
            path = found
        p = Path(path)
        if not p.is_file():
            raise ConfigError(f"config file not found: {p}")
        text = p.read_text(encoding="utf-8")
        source = str(p)
    try:
        raw = load_one(text, tolerate_templates=False)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source or 'config'}: invalid YAML: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{source or 'config'}: top level must be a mapping")
    if overrides:
        raw = {**raw, **overrides}
    cfg = parse_config(raw, source=source)
    return cfg


def parse_config(raw: dict[str, Any], *, source: str | None = None) -> ProjectConfig:
    """Validate a raw config mapping and build a ProjectConfig.

    Loads plugins, folds compact-form check keys into `checks`, and rejects unknown keys,
    undeclared targets, bad severities/regexes and unknown checks with ConfigError.
    """
    where = source or "config"
    raw = dict(raw)

    plugins = _as_str_list(raw.get("plugins"), f"{where}: plugins")
    load_plugin_modules(plugins)
    checks_registry = registry()

    # Pull compact-form check keys (`migrations: liquibase`) into `checks`.
    checks_raw: dict[str, Any] = {}
    explicit = raw.get("checks") or {}
    if not isinstance(explicit, dict):
        raise ConfigError(f"{where}: 'checks' must be a mapping of check name -> settings")
    for key in list(raw):
        if key in checks_registry and key not in TOP_LEVEL_KEYS:
            checks_raw[key] = raw.pop(key)
    for k, v in explicit.items():
        if k in checks_raw:
            raise ConfigError(f"{where}: check {k!r} configured twice (top level and under 'checks')")
        checks_raw[k] = v

    unknown = set(raw) - TOP_LEVEL_KEYS - {"checks"}
    if unknown:
        msgs = []
        for k in sorted(unknown):
            close = difflib.get_close_matches(k, sorted(TOP_LEVEL_KEYS | set(checks_registry)), n=1)
            msgs.append(f"{k!r}" + (f" (did you mean {close[0]!r}?)" if close else ""))
        raise ConfigError(f"{where}: unknown top-level key(s): {', '.join(msgs)}")

    version = raw.get("version", 1)
    if version not in SUPPORTED_VERSIONS:
        raise ConfigError(f"{where}: unsupported config version {version!r}; supported: {SUPPORTED_VERSIONS}")

    project = raw.get("project")
    if not project or not isinstance(project, str):
        raise ConfigError(f"{where}: 'project' (string) is required")

    environments = _parse_environments(raw.get("environments"), where)
    targets = _as_str_list(raw.get("target_environments"), f"{where}: target_environments")
    env_names = {e.name for e in environments}
    for t in targets:
        if t not in env_names:
            raise ConfigError(f"{where}: target environment {t!r} is not declared in 'environments'")

    rules = raw.get("rules") or {}
    if not isinstance(rules, dict):
        raise ConfigError(f"{where}: 'rules' must be a mapping")
    for k, v in (rules.get("severity") or {}).items():
        try:
            Severity.parse(v)
        except ValueError as exc:
            raise ConfigError(f"{where}: rules.severity.{k}: {exc}") from exc
    for key in ("low_traffic", "large_tables"):
        val = rules.get(key)
        if val is None:
            continue
        items = val if isinstance(val, list) else [val]
        for item in items:
            if not isinstance(item, str | int) or isinstance(item, bool) or not str(item).strip():
                raise ConfigError(f"{where}: rules.{key} must be a list of names or /regex/ patterns")
            text = str(item)
            if len(text) >= 2 and text.startswith("/") and text.endswith("/"):
                try:
                    re.compile(text[1:-1])
                except re.error as exc:
                    raise ConfigError(f"{where}: rules.{key}: invalid regex {text}: {exc}") from exc

    checks: dict[str, CheckSettings] = {}
    for name, value in checks_raw.items():
        if name not in checks_registry:
            from .checks import LOAD_ERRORS

            module = "configkeys" if name == "config" else name
            if module in LOAD_ERRORS:
                raise ConfigError(f"{where}: check {name!r} is unavailable: {LOAD_ERRORS[module]}")
            close = difflib.get_close_matches(name, list(checks_registry), n=1)
            hint = f" Did you mean {close[0]!r}?" if close else ""
            raise ConfigError(f"{where}: unknown check {name!r}.{hint}")
        checks[name] = _parse_check(checks_registry[name], value, f"{where}: {name}")

    return ProjectConfig(
        project=project,
        version=version,
        description=str(raw.get("description") or ""),
        owners=_as_str_list(raw.get("owners"), f"{where}: owners"),
        environments=environments,
        target_environments=targets,
        checks=checks,
        rules=rules,
        gating=_parse_gating(raw.get("gating"), where),
        waivers=_parse_waivers(raw.get("waivers"), where),
        plugins=plugins,
        exclude=_as_str_list(raw.get("exclude"), f"{where}: exclude"),
        source=source,
    )


def _parse_check(check_cls, value: Any, where: str) -> CheckSettings:
    """Turn one check's config (false/true, adapter name or mapping) into CheckSettings.

    Resolves the adapter (default if unset) and validates its options.
    """
    if value is None or value is False:
        return CheckSettings(check_cls.name, False, check_cls.default_adapter or "", {})
    if value is True:
        value = {}
    if isinstance(value, str):
        value = {"adapter": value}
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: expected an adapter name, true/false, or a mapping")
    value = dict(value)
    enabled = value.pop("enabled", True)
    if not isinstance(enabled, bool):
        raise ConfigError(f"{where}: 'enabled' must be true or false")
    adapter = value.pop("adapter", None) or check_cls.default_adapter
    adapters = check_cls.adapters()
    if adapter not in adapters:
        close = difflib.get_close_matches(str(adapter), list(adapters), n=1)
        hint = f" Did you mean {close[0]!r}?" if close else ""
        raise ConfigError(
            f"{where}: unknown adapter {adapter!r}.{hint} Available: {', '.join(sorted(adapters))}"
        )
    options = validate_options(check_cls.option_schema(adapter), value, f"{where} ({adapter})")
    return CheckSettings(check_cls.name, enabled, adapter, options)


def _parse_environments(value: Any, where: str) -> list[EnvironmentConfig]:
    """Parse `environments` given as a list or a name->settings mapping.

    Each environment needs a unique name; keys other than name/vars are merged into its vars.
    """
    if value is None:
        return []
    out: list[EnvironmentConfig] = []
    if isinstance(value, dict):  # {prod: {vars...}, dev: {...}}
        items = [{"name": k, **(v or {})} if isinstance(v, (dict, type(None))) else {"name": k}
                 for k, v in value.items()]
    elif isinstance(value, list):
        items = value
    else:
        raise ConfigError(f"{where}: 'environments' must be a list or mapping")
    seen = set()
    for item in items:
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, dict) or not item.get("name"):
            raise ConfigError(f"{where}: every environment needs a 'name'")
        name = str(item["name"])
        if name in seen:
            raise ConfigError(f"{where}: environment {name!r} declared twice")
        seen.add(name)
        vars_ = dict(item.get("vars") or {})
        for k, v in item.items():
            if k not in ("name", "vars"):
                vars_[k] = v
        out.append(EnvironmentConfig(name, vars_))
    return out


def _parse_gating(value: Any, where: str) -> GatingConfig:
    """Parse and validate the `gating` section, applying defaults for missing keys."""
    if value is None:
        return GatingConfig()
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: 'gating' must be a mapping")
    allowed = {"mode", "fail_on", "check_errors", "unverified"}
    extra = set(value) - allowed
    if extra:
        raise ConfigError(f"{where}: unknown gating option(s): {', '.join(sorted(extra))}")
    mode = str(value.get("mode", "warn")).lower()
    if mode not in ("warn", "block"):
        raise ConfigError(f"{where}: gating.mode must be 'warn' or 'block'")
    try:
        return GatingConfig(
            mode=mode,
            fail_on=Severity.parse(value.get("fail_on"), Severity.HIGH),
            check_errors=Severity.parse(value.get("check_errors"), Severity.MEDIUM),
            unverified=Severity.parse(value.get("unverified"), Severity.MEDIUM),
        )
    except ValueError as exc:
        raise ConfigError(f"{where}: gating: {exc}") from exc


def _parse_waivers(value: Any, where: str) -> list[Waiver]:
    """Parse the `waivers` list; each needs a rule and reason, and `expires` as YYYY-MM-DD."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{where}: 'waivers' must be a list")
    out = []
    for i, w in enumerate(value):
        if not isinstance(w, dict) or "rule" not in w:
            raise ConfigError(f"{where}: waivers[{i}] needs at least 'rule' and 'reason'")
        if not w.get("reason"):
            raise ConfigError(f"{where}: waivers[{i}] must give a 'reason'")
        exp = w.get("expires")
        if isinstance(exp, datetime):
            exp = exp.date()
        elif isinstance(exp, str):
            try:
                exp = date.fromisoformat(exp)
            except ValueError as exc:
                raise ConfigError(f"{where}: waivers[{i}].expires must be YYYY-MM-DD") from exc
        elif exp is not None and not isinstance(exp, date):
            raise ConfigError(f"{where}: waivers[{i}].expires must be YYYY-MM-DD")
        match = w.get("match")
        if match is not None:
            match = str(match)
        out.append(Waiver(str(w["rule"]), match, str(w["reason"]), exp,
                          w.get("environment"), w.get("owner")))
    return out


def _as_str_list(value: Any, where: str) -> list[str]:
    """Normalise None, a string or a list of scalars to a list of strings; else ConfigError."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(x, (str, int, float)) for x in value):
        return [str(x) for x in value]
    raise ConfigError(f"{where} must be a string or a list of strings")
