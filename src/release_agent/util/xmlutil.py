"""Hardened XML parsing helpers (namespace-agnostic)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

try:  # pragma: no cover - optional hardening
    from defusedxml import ElementTree as _SafeET  # type: ignore

    def _fromstring(text: str) -> ET.Element:
        return _SafeET.fromstring(text)

except ImportError:  # pragma: no cover
    _DOCTYPE = re.compile(r"<!DOCTYPE[^>[]*(\[[^\]]*\])?>", re.S | re.I)

    def _fromstring(text: str) -> ET.Element:
        # Refuse entity declarations outright (billion laughs / XXE), keep plain doctypes.
        if "<!ENTITY" in text.upper():
            raise ET.ParseError("XML entity declarations are not allowed")
        return ET.fromstring(_DOCTYPE.sub("", text))


class XmlError(ValueError):
    pass


def parse(text: str) -> ET.Element:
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
    return [c for c in el if local(c.tag) == name]


def iter_local(el: ET.Element, name: str):
    for c in el.iter():
        if local(c.tag) == name:
            yield c


def text_of(el: ET.Element | None) -> str:
    if el is None:
        return ""
    return "".join(el.itertext()).strip()
