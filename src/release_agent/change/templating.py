"""Tiny, strict, code-free `{{ var | filter }}` templating.

Supported:  {{ name }}  {{ a.b }}  {{ name | upper }}  {{ name | default('x') }}  {{ 'literal' }}
Filters:    upper lower title trim kebab snake camel pascal default(<value>)
An undefined (or None) variable raises TemplateError unless a `default(...)` filter follows it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from ..errors import TemplateError

_EXPR = re.compile(r"\{\{\s*(.*?)\s*\}\}", re.S)
_NAME = re.compile(r"^[A-Za-z_][\w-]*(?:\.[A-Za-z_0-9][\w-]*)*$")
_FILTER = re.compile(r"^([A-Za-z_]\w*)\s*(?:\((.*)\))?$", re.S)
_UNDEFINED = object()


def _words(s: str) -> list[str]:
    """Split text into words at camelCase boundaries and non-alphanumerics (for case filters)."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [w for w in re.split(r"[^A-Za-z0-9]+", s) if w]


def _literal(arg: str, where: str) -> Any:
    """Parse a literal: quoted string, true/false, int or float; none/null/empty give "".

    Anything else raises TemplateError.
    """
    arg = arg.strip()
    if len(arg) >= 2 and arg[0] == arg[-1] and arg[0] in "'\"":
        return arg[1:-1]
    low = arg.lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("none", "null", ""):
        return ""
    if re.fullmatch(r"-?\d+", arg):
        return int(arg)
    if re.fullmatch(r"-?\d+\.\d+", arg):
        return float(arg)
    raise TemplateError(f"{where}: filter argument must be a quoted string or number, got {arg!r}")


FILTERS = {
    "upper": lambda v: str(v).upper(),
    "lower": lambda v: str(v).lower(),
    "title": lambda v: str(v).title(),
    "trim": lambda v: str(v).strip(),
    "kebab": lambda v: "-".join(w.lower() for w in _words(str(v))),
    "snake": lambda v: "_".join(w.lower() for w in _words(str(v))),
    "camel": lambda v: (lambda ws: (ws[0].lower() + "".join(w.capitalize() for w in ws[1:])) if ws else "")(
        _words(str(v))),
    "pascal": lambda v: "".join(w.capitalize() for w in _words(str(v))),
}


def _lookup(name: str, variables: Mapping[str, Any]) -> Any:
    """Variable value by exact name, else by dotted path into nested mappings, else _UNDEFINED."""
    if name in variables:
        return variables[name]
    cur: Any = variables
    for part in name.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return _UNDEFINED
    return cur


def _split_pipes(expr: str) -> list[str]:
    """Split an expression on `|` outside quotes; raises TemplateError on an unclosed quote."""
    parts, buf, quote = [], [], None
    for ch in expr:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == "|":
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if quote:
        raise TemplateError(f"unterminated string in expression {{{{ {expr} }}}}")
    parts.append("".join(buf).strip())
    return parts


def evaluate(expr: str, variables: Mapping[str, Any], where: str = "template") -> Any:
    """Evaluate the inside of one `{{ ... }}`: a variable or literal followed by filters.

    `default(...)` replaces an undefined, None or empty value; a still-undefined result
    raises TemplateError listing the known variables.
    """
    parts = _split_pipes(expr)
    head, filters = parts[0], parts[1:]
    if not head:
        raise TemplateError(f"{where}: empty expression {{{{ {expr} }}}}")
    if head[0] in "'\"":
        value: Any = _literal(head, where)
    elif _NAME.match(head):
        value = _lookup(head, variables)
    else:
        raise TemplateError(f"{where}: unsupported expression {{{{ {expr} }}}} "
                            "(only variables, string literals and filters are allowed)")
    for f in filters:
        m = _FILTER.match(f)
        if not m:
            raise TemplateError(f"{where}: invalid filter {f!r}")
        fname, farg = m.group(1), m.group(2)
        if fname == "default":
            fallback = _literal(farg or "''", where)  # validated even when unused
            if value is _UNDEFINED or value is None or value == "":
                value = fallback
            continue
        if fname not in FILTERS:
            raise TemplateError(f"{where}: unknown filter {fname!r}; available: "
                                f"{', '.join(sorted([*FILTERS, 'default']))}")
        if farg is not None and farg.strip():
            raise TemplateError(f"{where}: filter {fname!r} takes no argument")
        if value is _UNDEFINED or value is None:
            break
        value = FILTERS[fname](value)
    if value is _UNDEFINED or value is None:
        known = ", ".join(sorted(k for k in variables if not k.startswith("_"))) or "(none)"
        raise TemplateError(f"{where}: undefined variable {head!r} in {{{{ {expr} }}}}. "
                            f"Known variables: {known}")
    return value


def render(text: Any, variables: Mapping[str, Any], where: str = "template") -> Any:
    """Render a string. A string that is exactly one expression keeps the value's type."""
    if not isinstance(text, str) or "{{" not in text:
        return text
    matches = list(_EXPR.finditer(text))
    if len(matches) == 1 and matches[0].span() == (0, len(text)):
        return evaluate(matches[0].group(1), variables, where)

    def repl(m: re.Match[str]) -> str:
        """Substitute one expression as text, with bools as true/false."""
        v = evaluate(m.group(1), variables, where)
        if isinstance(v, bool):
            return "true" if v else "false"
        return str(v)

    return _EXPR.sub(repl, text)


def render_str(text: Any, variables: Mapping[str, Any], where: str = "template") -> str:
    """Render and always return a string (bools as true/false, None as "")."""
    v = render(text, variables, where)
    if isinstance(v, bool):
        return "true" if v else "false"
    return "" if v is None else str(v)


def render_any(value: Any, variables: Mapping[str, Any], where: str = "template") -> Any:
    """Render strings recursively through lists and dicts (keys too); other values unchanged."""
    if isinstance(value, str):
        return render(value, variables, where)
    if isinstance(value, list):
        return [render_any(v, variables, where) for v in value]
    if isinstance(value, dict):
        return {render_str(k, variables, where): render_any(v, variables, where)
                for k, v in value.items()}
    return value
