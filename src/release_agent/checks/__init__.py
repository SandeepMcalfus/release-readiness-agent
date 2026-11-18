"""Built-in checks. Importing a check module registers it."""

from __future__ import annotations

import importlib
import logging
from importlib import metadata

from ..errors import ConfigError

BUILTIN_MODULES = (
    "migrations",
    "workflows",
    "schemas",
    "configkeys",
    "secrets",
    "messaging",
)
ENTRY_POINT_GROUP = "release_agent.plugins"

_loaded = False
_log = logging.getLogger("release_agent")
# module name -> import error, for built-in checks that failed to load
LOAD_ERRORS: dict[str, str] = {}


def load_builtin_checks() -> None:
    """Import every built-in check module and entry-point plugin once, registering their checks.

    Failures are logged (built-in ones also recorded in LOAD_ERRORS) rather than raised.
    """
    global _loaded
    if _loaded:
        return
    for mod in BUILTIN_MODULES:
        try:
            importlib.import_module(f"{__name__}.{mod}")
        except Exception as exc:  # one broken check must not take the others down
            LOAD_ERRORS[mod] = f"{type(exc).__name__}: {exc}"
            _log.error("built-in check module %s failed to load: %s", mod, exc)
    try:
        eps = metadata.entry_points(group=ENTRY_POINT_GROUP)
    except Exception:  # pragma: no cover
        eps = []
    for ep in eps:
        try:
            ep.load()
        except Exception as exc:  # a broken third-party plugin must not break the agent
            _log.warning("could not load plugin entry point %s: %s", ep.name, exc)
    _loaded = True


def load_plugin_modules(modules: list[str]) -> None:
    """Import the plugin modules listed in config; raise ConfigError if any fails to import."""
    for mod in modules:
        try:
            importlib.import_module(mod)
        except Exception as exc:
            raise ConfigError(f"could not import plugin module {mod!r}: {exc}") from exc
