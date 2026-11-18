"""DB migrations check: Liquibase and Flyway.

Flags changes that need planning before deploy: low-traffic cutovers (rules.low_traffic),
edits to already-released migrations, destructive / locking DDL, broken changelog wiring.
"""

from __future__ import annotations

from ..base import Check, register_check


@register_check
class MigrationsCheck(Check):
    """Release check for DB migrations; dispatches to the Liquibase or Flyway adapter."""

    name = "migrations"
    title = "DB migrations"
    description = (
        "Database migrations: low-traffic cutovers, edited history, destructive or locking DDL"
    )
    default_adapter = "liquibase"


from .flyway import FlywayAdapter  # noqa: E402
from .liquibase import LiquibaseAdapter  # noqa: E402

MigrationsCheck.adapter("liquibase")(LiquibaseAdapter)
MigrationsCheck.adapter("flyway")(FlywayAdapter)

__all__ = ["MigrationsCheck", "LiquibaseAdapter", "FlywayAdapter"]
