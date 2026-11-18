"""Plugin API for checks.

A *check* (migrations, secrets, ...) is a plugin. Each check has one or more *adapters*
(liquibase/flyway, gcp/aws/vault, ...) that know how to talk to a specific tool.

To write your own:

    from release_agent.checks.base import Check, Adapter, Opt, register_check

    @register_check
    class LicenseCheck(Check):
        name = "licenses"
        title = "Licenses"
        default_adapter = "spdx"

    @LicenseCheck.adapter("spdx")
    class Spdx(Adapter):
        OPTIONS = {"paths": Opt(list, ["**/LICENSE"])}
        def run(self, ctx):
            return [ctx.finding("licenses.missing", "HIGH", "No LICENSE file", action="Add one")]

and list the module under `plugins:` in release-agent.yaml (or expose it via the
`release_agent.plugins` entry-point group).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar

from ..errors import ConfigError
from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import EnvironmentConfig, ProjectConfig
    from ..vcs import Workspace


_MISSING = object()


@dataclass
class Opt:
    """Declarative option schema used to validate config and fill defaults."""

    type: Any  # str, int, float, bool, list, dict, or a tuple of those
    default: Any = _MISSING
    help: str = ""
    choices: tuple[Any, ...] | None = None
    item_type: Any = None  # for lists

    @property
    def required(self) -> bool:
        """True when the option has no default and must be set in config."""
        return self.default is _MISSING

    def validate(self, key: str, value: Any, where: str) -> Any:
        """Coerce and type-check one option value, returning the cleaned value.

        Wraps strings into lists, ints into floats and "yes"/"true" strings into bools where
        the schema allows; raises ConfigError on wrong types, choices or list item types.
        """
        types = self.type if isinstance(self.type, tuple) else (self.type,)
        # Convenience coercions
        if list in types and isinstance(value, str) and str not in types:
            value = [value]
        if float in types and isinstance(value, int) and not isinstance(value, bool):
            value = float(value)
        if bool in types and isinstance(value, str) and value.lower() in ("true", "false", "yes", "no"):
            value = value.lower() in ("true", "yes")
        if value is not None and not isinstance(value, types):
            names = "/".join(t.__name__ for t in types)
            raise ConfigError(f"{where}: option {key!r} must be {names}, got {type(value).__name__}")
        if isinstance(value, bool) and bool not in types and int in types:
            raise ConfigError(f"{where}: option {key!r} must be an integer, got a boolean")
        if self.choices is not None and value not in self.choices:
            raise ConfigError(
                f"{where}: option {key!r} must be one of {', '.join(map(str, self.choices))}; got {value!r}"
            )
        if self.item_type is not None and isinstance(value, list):
            for item in value:
                if not isinstance(item, self.item_type):
                    raise ConfigError(
                        f"{where}: every item of {key!r} must be {self.item_type.__name__}; got {item!r}"
                    )
        return value


def validate_options(schema: dict[str, Opt], raw: dict[str, Any], where: str) -> dict[str, Any]:
    """Validate raw options against a schema and return them with defaults filled in.

    Unknown keys raise ConfigError with a "did you mean" hint; missing required keys also
    raise. List/dict defaults are copied so callers cannot mutate the schema.
    """
    import difflib

    out: dict[str, Any] = {}
    for key in raw:
        if key not in schema:
            close = difflib.get_close_matches(key, list(schema), n=1)
            hint = f" Did you mean {close[0]!r}?" if close else ""
            valid = ", ".join(sorted(schema)) or "(none)"
            raise ConfigError(f"{where}: unknown option {key!r}.{hint} Valid options: {valid}")
    for key, opt in schema.items():
        if key in raw:
            out[key] = opt.validate(key, raw[key], where)
        elif opt.required:
            raise ConfigError(f"{where}: option {key!r} is required")
        else:
            d = opt.default
            out[key] = list(d) if isinstance(d, list) else dict(d) if isinstance(d, dict) else d
    return out


@dataclass
class CheckContext:
    """Passed to Adapter.run. Holds everything a check may look at."""

    check: str
    adapter: str
    workspace: Workspace
    project: ProjectConfig
    options: dict[str, Any]
    environments: list[EnvironmentConfig]
    offline: bool = False
    log: logging.Logger = field(default_factory=lambda: logging.getLogger("release_agent"))
    # Set by the adapter:
    summary: str = ""
    notes: list[str] = field(default_factory=list)
    unverified: bool = False
    skipped: bool = False

    def finding(
        self,
        rule: str,
        severity: str | Severity,
        title: str,
        *,
        action: str = "",
        detail: str = "",
        file: str | None = None,
        line: int | None = None,
        subject: str | None = None,
        environment: str | None = None,
        **metadata: Any,
    ) -> Finding:
        """Build a Finding for this check and adapter.

        The rule id is prefixed with the check name if it isn't already; extra keyword
        arguments are stored as the finding's metadata.
        """
        if not rule.startswith(self.check + "."):
            rule = f"{self.check}.{rule}"
        return Finding(
            check=self.check,
            rule=rule,
            severity=Severity.parse(severity),
            title=title,
            action=action,
            detail=detail,
            file=file,
            line=line,
            subject=subject,
            adapter=self.adapter,
            environment=environment,
            metadata=metadata,
        )

    @property
    def rules(self) -> dict[str, Any]:
        """The project's per-rule configuration (the `rules:` section)."""
        return self.project.rules

    @property
    def exclude(self) -> list[str]:
        """A copy of the project's global exclude path patterns."""
        return list(self.project.exclude)


class Adapter:
    """Tool-specific implementation of a check."""

    name: ClassVar[str] = ""
    OPTIONS: ClassVar[dict[str, Opt]] = {}

    def __init__(self, options: dict[str, Any]):
        """Store the validated options for this adapter."""
        self.options = options

    def run(self, ctx: CheckContext) -> list[Finding]:  # pragma: no cover - interface
        """Inspect the change described by ctx and return findings; subclasses must override."""
        raise NotImplementedError


class Check:
    """Base class for a check plugin; holds its metadata and its registry of adapters."""

    name: ClassVar[str] = ""
    title: ClassVar[str] = ""
    description: ClassVar[str] = ""
    default_adapter: ClassVar[str | None] = None
    # Options shared by every adapter of this check (merged with adapter OPTIONS).
    COMMON_OPTIONS: ClassVar[dict[str, Opt]] = {}
    _adapters: ClassVar[dict[str, type[Adapter]]]

    def __init_subclass__(cls, **kw: Any) -> None:
        """Give each Check subclass its own empty adapter registry."""
        super().__init_subclass__(**kw)
        cls._adapters = {}

    @classmethod
    def adapter(cls, name: str):
        """Class decorator that registers an Adapter subclass under `name` for this check."""

        def deco(adapter_cls: type[Adapter]) -> type[Adapter]:
            """Set the adapter's name and add it to the check's adapter registry."""
            adapter_cls.name = name
            cls._adapters[name] = adapter_cls
            return adapter_cls

        return deco

    @classmethod
    def adapters(cls) -> dict[str, type[Adapter]]:
        """A copy of the adapters registered for this check, keyed by name."""
        return dict(cls._adapters)

    @classmethod
    def option_schema(cls, adapter: str) -> dict[str, Opt]:
        """The full option schema for an adapter: COMMON_OPTIONS merged with its OPTIONS."""
        return {**cls.COMMON_OPTIONS, **cls._adapters[adapter].OPTIONS}


_REGISTRY: dict[str, type[Check]] = {}


def register_check(cls: type[Check]) -> type[Check]:
    """Class decorator that adds a Check to the global registry; the check must have a name."""
    if not cls.name:
        raise ValueError(f"{cls.__name__} must define a name")
    _REGISTRY[cls.name] = cls
    return cls


def registry() -> dict[str, type[Check]]:
    """Load built-in checks and plugins if needed, then return a copy of the check registry."""
    from . import load_builtin_checks

    load_builtin_checks()
    return dict(_REGISTRY)
