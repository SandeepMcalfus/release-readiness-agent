"""Schema changes check: Avro, Protobuf and JSON Schema compatibility between base and head."""

from __future__ import annotations

from ..base import Check, Opt, register_check

COMPAT_MODES = (
    "BACKWARD", "BACKWARD_TRANSITIVE", "FORWARD", "FORWARD_TRANSITIVE",
    "FULL", "FULL_TRANSITIVE", "NONE",
)


@register_check
class SchemasCheck(Check):
    """Check that flags schema changes breaking producers or consumers.

    Adapters (avro, protobuf, json-schema) do the format-specific work; the `compatibility`
    option picks which directions (BACKWARD / FORWARD / FULL / NONE) are enforced.
    """
    name = "schemas"
    title = "Schema changes"
    description = "Detects schema changes that may break producers or consumers."
    default_adapter = "avro"
    COMMON_OPTIONS = {
        "compatibility": Opt(
            str, "BACKWARD",
            "BACKWARD (new reads old), FORWARD (old reads new), FULL, NONE; "
            "*_TRANSITIVE is checked against the base version only",
            choices=COMPAT_MODES + tuple(m.lower() for m in COMPAT_MODES),
        ),
        "exclude": Opt(list, [], "Extra globs to ignore", item_type=str),
    }


from . import avro, jsonschema, protobuf  # noqa: E402,F401  (register adapters)
