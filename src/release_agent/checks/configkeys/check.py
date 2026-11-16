"""The `config` check: keys that a release needs but a target environment does not have."""

from __future__ import annotations

from ..base import Check, register_check


@register_check
class ConfigCheck(Check):
    name = "config"
    title = "Config keys"
    description = "New config keys missing (or left as placeholders) in a target environment."
    default_adapter = "helm-values"
