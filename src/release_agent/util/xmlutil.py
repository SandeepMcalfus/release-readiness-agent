"""Hardened XML parsing helpers (namespace-agnostic)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

try:  # pragma: no cover - optional hardening
    from defusedxml import ElementTree as _SafeET  # type: ignore

    def _fromstring(text: str) -> ET.Element:
        """Parse XML with defusedxml, which blocks entity-expansion and XXE attacks."""
        return _SafeET.fromstring(text)

except ImportError:  # pragma: no cover
    _DOCTYPE = re.compile(r"<!DOCTYPE[^>[]*(\[[^\]]*\])?>", re.S | re.I)

    def _fromstring(text: str) -> ET.Element:
        """Parse XML with the stdlib after rejecting entity declarations and removing DOCTYPEs."""
        # Refuse entity declarations outright (billion laughs / XXE), keep plain doctypes.
        if "<!ENTITY" in text.upper():
            raise ET.ParseError("XML entity declarations are not allowed")
        return ET.fromstring(_DOCTYPE.sub("", text))


class XmlError(ValueError):
    """Raised when an XML document is empty or cannot be parsed."""

    pass


def parse(text: str) -> ET.Element:
    """Parse an XML document into its root element, raising XmlError on failure.

    A leading BOM is dropped; if str input is rejected, it is retried as UTF-8 bytes.
    """
    if text is None:
        raise XmlError("empty document")
    # ElementTree refuses str input that carries an encoding declaration in some cases
    stripped = text.lstrip("﻿")
    try:
        return _fromstring(stripped)
    except ET.ParseError as exc:
        raise XmlError(str(exc)) from exc
    except ValueError as exc:
        try:
            return _fromstring(stripped.encode("utf-8"))  # type: ignore[arg-type]
        except Exception:
            raise XmlError(str(exc)) from exc


def local(tag: str | None) -> str:
    """Local part of a (possibly namespaced) tag."""
    if not tag or not isinstance(tag, str):
        return ""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    if ":" in tag:
        return tag.rsplit(":", 1)[1]
    return tag


def attr(el: ET.Element, name: str, default: str | None = None) -> str | None:
    """Attribute lookup ignoring namespace prefixes."""
    if name in el.attrib:
        return el.attrib[name]
    for k, v in el.attrib.items():
        if local(k) == name:
            return v
    return default


def children(el: ET.Element, name: str) -> list[ET.Element]:
    """Direct children of `el` whose local tag name is `name`."""
    return [c for c in el if local(c.tag) == name]


def iter_local(el: ET.Element, name: str):
    """Yield `el` and all its descendants whose local tag name is `name`."""
    for c in el.iter():
        if local(c.tag) == name:
            yield c


def text_of(el: ET.Element | None) -> str:
    """All text inside `el` (including descendants), stripped; empty for None."""
    if el is None:
        return ""
    return "".join(el.itertext()).strip()
