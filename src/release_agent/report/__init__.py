"""Report renderers. Same format for every project; rows depend on enabled checks."""

from __future__ import annotations

from ..models import Report
from .html import render_html
from .jsonfmt import render_json
from .markdown import COMMENT_MARKER, render_markdown
from .sarif import render_sarif
from .text import render_text

FORMATS = {
    "text": render_text,
    "markdown": render_markdown,
    "md": render_markdown,
    "json": render_json,
    "html": render_html,
    "sarif": render_sarif,
}


def render(report: Report, fmt: str = "text", **kw) -> str:
    """Render the report in the named format, passing extra keywords to that renderer.

    Raises ValueError for an unknown format.
    """
    try:
        fn = FORMATS[fmt.lower()]
    except KeyError as exc:
        raise ValueError(f"unknown report format {fmt!r}; choose from {', '.join(sorted(FORMATS))}") from exc
    return fn(report, **kw)


__all__ = ["render", "FORMATS", "COMMENT_MARKER"]
