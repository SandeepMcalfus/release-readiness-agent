"""Avro adapter: real schema-resolution rules (reader vs writer).

BACKWARD: the new schema (reader) must read data written with the old schema (writer).
FORWARD:  the old schema (reader) must read data written with the new schema (writer).
FULL:     both.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ..base import Opt
from . import SchemasCheck
from ._driver import Definition, Issue, SchemaAdapter, SchemaParseError

PRIMITIVES = {"null", "boolean", "int", "long", "float", "double", "bytes", "string"}
PROMOTIONS = {
    "int": {"long", "float", "double"},
    "long": {"float", "double"},
    "float": {"double"},
    "string": {"bytes"},
    "bytes": {"string"},
}


# --------------------------------------------------------------------------- model


@dataclass(eq=False)
class Prim:
    name: str
    logical: str | None = None


@dataclass(eq=False)
class Ref:
    fullname: str
    short: str


@dataclass(eq=False)
class Field:
    name: str
    type: Any
    has_default: bool
    aliases: list[str]


@dataclass(eq=False)
class Record:
    fullname: str
    aliases: list[str]
    fields: list[Field] = field(default_factory=list)
    kind: str = "record"


@dataclass(eq=False)
class Enum:
    fullname: str
    aliases: list[str]
    symbols: list[str]
    default: str | None


@dataclass(eq=False)
class Array:
    items: Any


@dataclass(eq=False)
class Map:
    values: Any


@dataclass(eq=False)
class Fixed:
    fullname: str
    aliases: list[str]
    size: int
    logical: str | None = None


@dataclass(eq=False)
class Union:
    branches: list[Any]


def short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _full(name: str, ns: str | None) -> str:
    if "." in name or not ns:
        return name
    return f"{ns}.{name}"


class Parser:
    def __init__(self) -> None:
        self.named: dict[str, Any] = {}  # fullname -> node (this document)
        self.top: list[Any] = []

    def parse(self, js: Any, ns: str | None) -> Any:
        if isinstance(js, str):
            if js in PRIMITIVES:
                return Prim(js)
            full = _full(js, ns)
            if full in self.named:
                return self.named[full]
            return Ref(full, short(js))
        if isinstance(js, list):
            return Union([self.parse(b, ns) for b in js])
        if not isinstance(js, dict):
            raise SchemaParseError(f"invalid Avro schema element: {js!r}")
        t = js.get("type")
        if t is None:
            raise SchemaParseError(f"schema object without 'type': {json.dumps(js)[:120]}")
        if isinstance(t, (dict, list)):
            # {"type": {...}} wrapper (allowed for nested types)
            inner = self.parse(t, ns)
            if js.get("logicalType") and isinstance(inner, Prim):
                inner.logical = js["logicalType"]
            return inner
        if t in PRIMITIVES:
            return Prim(t, js.get("logicalType"))
        if t in ("record", "error", "enum", "fixed"):
            name = js.get("name")
            if not isinstance(name, str) or not name:
                raise SchemaParseError(f"named type {t!r} without a name")
            new_ns = js.get("namespace") if js.get("namespace") is not None else ns
            if "." in name:
                new_ns = name.rsplit(".", 1)[0]
            full = _full(name, new_ns)
            aliases = [_full(a, new_ns) for a in js.get("aliases") or []]
            if t in ("record", "error"):
                rec = Record(full, aliases, kind=t)
                self.named[full] = rec  # register before fields: recursion
                fields = js.get("fields")
                if not isinstance(fields, list):
                    raise SchemaParseError(f"record {full} has no 'fields' list")
                seen = set()
                for f in fields:
                    if not isinstance(f, dict) or "name" not in f or "type" not in f:
                        raise SchemaParseError(f"record {full}: field needs 'name' and 'type'")
                    if f["name"] in seen:
                        raise SchemaParseError(f"record {full}: duplicate field {f['name']!r}")
                    seen.add(f["name"])
                    rec.fields.append(
                        Field(f["name"], self.parse(f["type"], new_ns), "default" in f,
                              list(f.get("aliases") or []))
                    )
                return rec
            if t == "enum":
                symbols = js.get("symbols")
                if not isinstance(symbols, list):
                    raise SchemaParseError(f"enum {full} has no 'symbols' list")
                node = Enum(full, aliases, [str(s) for s in symbols], js.get("default"))
            else:
                size = js.get("size")
                if not isinstance(size, int):
                    raise SchemaParseError(f"fixed {full} has no integer 'size'")
                node = Fixed(full, aliases, size, js.get("logicalType"))
            self.named[full] = node
            return node
        if t == "array":
            if "items" not in js:
                raise SchemaParseError("array without 'items'")
            return Array(self.parse(js["items"], ns))
        if t == "map":
            if "values" not in js:
                raise SchemaParseError("map without 'values'")
            return Map(self.parse(js["values"], ns))
        # reference to a named type: {"type": "com.acme.Address"}
        if isinstance(t, str):
            return self.parse(t, ns)
        raise SchemaParseError(f"unknown Avro type {t!r}")


def describe(n: Any) -> str:
    if isinstance(n, Prim):
        return n.name + (f"({n.logical})" if n.logical else "")
    if isinstance(n, (Record, Enum, Fixed)):
        return n.fullname
    if isinstance(n, Ref):
        return n.fullname
    if isinstance(n, Array):
        return f"array<{describe(n.items)}>"
    if isinstance(n, Map):
        return f"map<{describe(n.values)}>"
    if isinstance(n, Union):
        return "[" + ", ".join(describe(b) for b in n.branches) + "]"
    return "?"


# --------------------------------------------------------------------------- resolution


class Resolver:
    """Checks whether `reader` can read data written with `writer`."""

    def __init__(self, rreg: dict[str, Any], wreg: dict[str, Any], rname: str, wname: str):
        self.rreg, self.wreg = rreg, wreg
        self.rname, self.wname = rname, wname
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.seen: set[tuple[int, int]] = set()

    def _resolve(self, n: Any, reg: dict[str, Any]) -> Any:
        hops = 0
        while isinstance(n, Ref) and hops < 50:
            target = reg.get(n.fullname)
            if target is None:
                # fall back to an unqualified match
                cands = [v for k, v in reg.items() if short(k) == n.short]
                target = cands[0] if len(cands) == 1 else None
            if target is None:
                return n
            n = target
            hops += 1
        return n

    def check(self, r: Any, w: Any, path: str) -> None:
        r, w = self._resolve(r, self.rreg), self._resolve(w, self.wreg)
        key = (id(r), id(w))
        if isinstance(r, Record) and isinstance(w, Record):
            if key in self.seen:
                return
            self.seen.add(key)

        if isinstance(r, Ref) or isinstance(w, Ref):
            rn = r.short if isinstance(r, Ref) else short(describe(r))
            wn = w.short if isinstance(w, Ref) else short(describe(w))
            if rn != wn:
                self.errors.append(f"{path}: type changed from {describe(w)} to {describe(r)}")
            return

        if isinstance(w, Union):
            for b in w.branches:
                sub = self._sub()
                sub.check(r, b, path)
                if sub.errors:
                    self.errors.append(
                        f"{path}: values of type {describe(b)} written by the {self.wname} schema "
                        f"cannot be read by the {self.rname} schema ({describe(r)})"
                    )
                self.warnings.extend(sub.warnings)
            return
        if isinstance(r, Union):
            for b in r.branches:
                sub = self._sub()
                sub.check(b, w, path)
                if not sub.errors:
                    self.warnings.extend(sub.warnings)
                    return
            self.errors.append(
                f"{path}: type {describe(w)} in the {self.wname} schema is not in the "
                f"{self.rname} schema's union {describe(r)}"
            )
            return

        if isinstance(w, Prim) and isinstance(r, Prim):
            if w.name != r.name and r.name not in PROMOTIONS.get(w.name, set()):
                self.errors.append(
                    f"{path}: type changed from {w.name} ({self.wname}) to {r.name} ({self.rname}), "
                    "which is not a legal promotion"
                )
            elif (w.logical or None) != (r.logical or None):
                self.warnings.append(
                    f"{path}: logical type changed from {w.logical or 'none'} to {r.logical or 'none'}"
                )
            return

        if isinstance(w, Record) and isinstance(r, Record):
            if not self._names_match(r, w):
                self.errors.append(
                    f"{path}: record renamed from {w.fullname} to {r.fullname} without an alias"
                )
                return
            wfields = {f.name: f for f in w.fields}
            for rf in r.fields:
                wf = wfields.get(rf.name)
                if wf is None:
                    wf = next((wfields[a] for a in rf.aliases if a in wfields), None)
                if wf is None:
                    if not rf.has_default:
                        self.errors.append(
                            f"{path}.{rf.name}: field exists in the {self.rname} schema without a "
                            f"default but is missing from the {self.wname} schema"
                        )
                    continue
                self.check(rf.type, wf.type, f"{path}.{rf.name}")
            return

        if isinstance(w, Enum) and isinstance(r, Enum):
            if not self._names_match(r, w):
                self.errors.append(f"{path}: enum renamed from {w.fullname} to {r.fullname} without an alias")
                return
            missing = [s for s in w.symbols if s not in r.symbols]
            if missing and not (r.default and r.default in r.symbols):
                self.errors.append(
                    f"{path}: enum symbol(s) {', '.join(missing)} written by the {self.wname} schema "
                    f"are not in the {self.rname} schema and it has no enum default"
                )
            return

        if isinstance(w, Fixed) and isinstance(r, Fixed):
            if not self._names_match(r, w):
                self.errors.append(f"{path}: fixed renamed from {w.fullname} to {r.fullname} without an alias")
            elif w.size != r.size:
                self.errors.append(f"{path}: fixed size changed from {w.size} to {r.size}")
            elif (w.logical or None) != (r.logical or None):
                self.warnings.append(f"{path}: logical type changed from {w.logical} to {r.logical}")
            return

        if isinstance(w, Array) and isinstance(r, Array):
            self.check(r.items, w.items, f"{path}[]")
            return
        if isinstance(w, Map) and isinstance(r, Map):
            self.check(r.values, w.values, f"{path}{{}}")
            return

        self.errors.append(f"{path}: type changed from {describe(w)} to {describe(r)}")

    def _names_match(self, r: Any, w: Any) -> bool:
        if short(r.fullname) == short(w.fullname):
            return True
        return any(a == w.fullname or short(a) == short(w.fullname) for a in r.aliases)

    def _sub(self) -> Resolver:
        s = Resolver(self.rreg, self.wreg, self.rname, self.wname)
        s.seen = set(self.seen)
        return s


# --------------------------------------------------------------------------- adapter


@SchemasCheck.adapter("avro")
class AvroAdapter(SchemaAdapter):
    kind = "Avro"
    OPTIONS = {
        "paths": Opt(list, ["**/*.avsc"], "Globs for Avro schema files (.avsc JSON)", item_type=str),
    }

    def load(self, text: str, path: str) -> list[Definition]:
        try:
            js = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SchemaParseError(f"invalid JSON: {exc}") from exc
        p = Parser()
        items = js if isinstance(js, list) and all(
            isinstance(x, dict) and x.get("type") in ("record", "error", "enum", "fixed") for x in js
        ) and js else None
        defs: list[Definition] = []
        if items is not None:  # a file holding several named types
            for raw in items:
                node = p.parse(raw, None)
                defs.append(Definition(node.fullname, (node, p.named), _fp(raw), short(node.fullname)))
            return defs
        node = p.parse(js, None)
        if isinstance(node, (Record, Enum, Fixed)):
            key, label = node.fullname, short(node.fullname)
        else:
            key, label = f"file:{path}", path
        return [Definition(key, (node, p.named), _fp(js), label)]

    def build_side(self, index: dict[str, tuple[str, Definition]]) -> dict[str, Any]:
        reg: dict[str, Any] = {}
        for _f, d in index.values():
            for k, v in d.value[1].items():
                reg.setdefault(k, v)
        return reg

    def compare(self, old, new, base_side, head_side, directions, mode):  # noqa: ANN001
        old_node, new_node = old.value[0], new.value[0]
        out: list[Issue] = []
        warnings: list[str] = []
        root = short(describe(new_node)) if isinstance(new_node, (Record, Enum, Fixed)) else "schema"
        for direction in ("backward", "forward"):
            if direction == "backward":
                res = Resolver(head_side, base_side, "new", "old")
                res.check(new_node, old_node, root)
                label = "BACKWARD (new schema reading old data)"
            else:
                res = Resolver(base_side, head_side, "old", "new")
                res.check(old_node, new_node, root)
                label = "FORWARD (old schema reading new data)"
            warnings.extend(w for w in res.warnings if w not in warnings)
            if direction in directions and res.errors:
                out.append(Issue(
                    "incompatible-change", "HIGH", "Avro change may break consumers",
                    detail=f"Not {label.split(' ')[0]} compatible - {label}: " + "; ".join(res.errors[:8])
                    + (f" (+{len(res.errors) - 8} more)" if len(res.errors) > 8 else ""),
                ))
        if warnings and directions:
            out.append(Issue(
                "logical-type-changed", "MEDIUM", "Avro logical type changed",
                detail="; ".join(warnings[:8]) + ". Data still decodes but is interpreted differently.",
                action="Check every consumer interprets the new logical type correctly",
            ))
        return out


def _fp(js: Any) -> str:
    return json.dumps(_strip_doc(js), sort_keys=True)


def _strip_doc(js: Any) -> Any:
    if isinstance(js, dict):
        return {k: _strip_doc(v) for k, v in js.items() if k != "doc"}
    if isinstance(js, list):
        return [_strip_doc(v) for v in js]
    return js
