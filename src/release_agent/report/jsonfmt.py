"""Machine-readable JSON report."""

from __future__ import annotations

import json

from ..models import Report

SCHEMA_VERSION = 1


def render_json(report: Report, *, indent: int = 2) -> str:
    """Serialise the report to JSON, tagged with SCHEMA_VERSION."""
    data = {"schema_version": SCHEMA_VERSION, **report.to_dict()}
    return json.dumps(data, indent=indent, default=str, ensure_ascii=False) + "\n"
