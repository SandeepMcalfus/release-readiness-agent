"""Protobuf adapter: a tolerant .proto parser plus wire-compatibility rules.

Protobuf compatibility is (almost) symmetric on the wire, so BACKWARD/FORWARD/FULL are
treated alike; NONE disables the compatibility findings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..base import Opt
from . import SchemasCheck
from ._driver import Definition, Issue, SchemaAdapter, SchemaParseError

_TOKEN = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<lc>//[^\n]*)
  | (?P<bc>/\*.*?\*/)
  | (?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
  | (?P<num>[-+]?(?:0[xX][0-9a-fA-F]+|\d[\w.]*|\.\d[\w]*))
  | (?P<ident>\.?[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*)
  | (?P<sym>[{}\[\]()<>=;,:\-+/.])
    """,
    re.S | re.X,
)

SCALARS = {
    "double", "float", "int32", "int64", "uint32", "uint64", "sint32", "sint64",
    "fixed32", "fixed64", "sfixed32", "sfixed64", "bool", "string", "bytes",
}
VARINT = {"int32", "int64", "uint32", "uint64", "bool"}
COMPAT_GROUPS = [VARINT | {"enum"}, {"sint32", "sint64"}, {"fixed32", "sfixed32"},
                 {"fixed64", "sfixed64"}, {"string", "bytes"}]
MAX_FIELD = 536_870_911


def tokenize(text: str) -> list[str]:
    """Split .proto source into tokens, dropping whitespace and comments.

    Stray characters are skipped; an unterminated block comment raises SchemaParseError.
    """
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _TOKEN.match(text, pos)
        if not m:
            if text.startswith("/*", pos):
                raise SchemaParseError("unterminated block comment")
            pos += 1  # tolerate stray characters
            continue
        pos = m.end()
        kind = m.lastgroup
        if kind in ("ws", "lc", "bc"):
            continue
        out.append(m.group(0))
    return out


@dataclass
class PField:
    """A message field: name, number, type, label and enclosing oneof (if any)."""

    name: str
    number: int
    type: str
    label: str  # "", optional, required, repeated, map
    oneof: str | None = None


@dataclass
class PMessage:
    """A message: fields by number plus reserved numbers/names and the file's syntax."""

    fqname: str
    fields: dict[int, PField] = field(default_factory=dict)
    reserved_numbers: list[tuple[int, int]] = field(default_factory=list)
    reserved_names: set[str] = field(default_factory=set)
    syntax: str = "proto2"

    def is_reserved(self, number: int) -> bool:
        """True if `number` falls in any reserved range."""
        return any(a <= number <= b for a, b in self.reserved_numbers)


@dataclass
class PEnum:
    """An enum: value name -> number plus reserved numbers/names."""

    fqname: str
    values: dict[str, int] = field(default_factory=dict)
    reserved_numbers: list[tuple[int, int]] = field(default_factory=list)
    reserved_names: set[str] = field(default_factory=set)


class ProtoParser:
    """Tolerant recursive-descent parser collecting messages and enums from a .proto file."""

    def __init__(self, text: str):
        """Tokenize `text` and start with proto2 syntax, no package and no definitions."""
        self.t = tokenize(text)
        self.i = 0
        self.package = ""
        self.syntax = "proto2"
        self.messages: dict[str, PMessage] = {}
        self.enums: dict[str, PEnum] = {}

    # -- token helpers
    def peek(self, k: int = 0) -> str | None:
        """Token `k` positions ahead without consuming it, or None at end of input."""
        j = self.i + k
        return self.t[j] if j < len(self.t) else None

    def next(self) -> str:
        """Consume and return the next token; raise SchemaParseError at end of file."""
        if self.i >= len(self.t):
            raise SchemaParseError("unexpected end of file")
        tok = self.t[self.i]
        self.i += 1
        return tok

    def expect(self, tok: str) -> None:
        """Consume the next token, raising SchemaParseError unless it equals `tok`."""
        got = self.next()
        if got != tok:
            raise SchemaParseError(f"expected {tok!r}, got {got!r}")

    def skip_block(self) -> None:
        """Consume a `{ ... }` block, including nested braces."""
        self.expect("{")
        depth = 1
        while depth:
            tok = self.next()
            if tok == "{":
                depth += 1
            elif tok == "}":
                depth -= 1

    def skip_statement(self) -> None:
        """Skip to the end of the current statement (`;` or a `{}` block), stopping before `}`."""
        while True:
            tok = self.peek()
            if tok is None:
                return
            if tok == ";":
                self.i += 1
                return
            if tok == "{":
                self.skip_block()
                if self.peek() == ";":
                    self.i += 1
                return
            if tok == "}":
                return
            self.i += 1

    def skip_brackets(self) -> None:
        """Skip a `[...]` options list if one comes next."""
        if self.peek() != "[":
            return
        depth = 0
        while True:
            tok = self.next()
            if tok == "[":
                depth += 1
            elif tok == "]":
                depth -= 1
                if depth == 0:
                    return

    # -- grammar
    def parse(self) -> ProtoParser:
        """Parse the whole file: syntax/edition, package, messages and enums.

        Imports, options, services and extends are skipped. Returns self.
        """
        while self.peek() is not None:
            tok = self.next()
            if tok in ("syntax", "edition"):
                self.expect("=")
                val = self.next().strip("\"'")
                self.syntax = "proto3" if val == "proto3" else ("editions" if tok == "edition" else "proto2")
                self.skip_statement()
            elif tok == "package":
                self.package = self.next()
                self.skip_statement()
            elif tok in ("import", "option"):
                self.skip_statement()
            elif tok == "message":
                self.message(self.package)
            elif tok == "enum":
                self.enum(self.package)
            elif tok in ("service", "extend"):
                while self.peek() not in ("{", None):
                    self.i += 1
                if self.peek() == "{":
                    self.skip_block()
            elif tok == ";":
                continue
            else:
                self.skip_statement()
        return self

    def _fq(self, prefix: str, name: str) -> str:
        """Fully qualified name: `prefix.name`, or just `name` when there is no prefix."""
        return f"{prefix}.{name}" if prefix else name

    def message(self, prefix: str, name: str | None = None) -> PMessage:
        """Parse a message (name read from input unless given) and register it.

        Raises SchemaParseError if the same fully qualified message is defined twice.
        """
        name = name or self.next()
        fq = self._fq(prefix, name)
        if fq in self.messages:
            raise SchemaParseError(f"message {fq} defined twice")
        msg = PMessage(fq, syntax=self.syntax)
        self.messages[fq] = msg
        self.expect("{")
        self._body(msg, None)
        return msg

    def _body(self, msg: PMessage, oneof: str | None) -> None:
        """Parse a message or oneof body up to its closing `}`.

        Handles nested messages/enums, oneofs, reserved and fields; skips options and extends.
        """
        while True:
            tok = self.peek()
            if tok is None:
                raise SchemaParseError(f"unterminated message {msg.fqname}")
            if tok == "}":
                self.i += 1
                return
            if tok == ";":
                self.i += 1
                continue
            if tok == "message":
                self.i += 1
                self.message(msg.fqname)
            elif tok == "enum":
                self.i += 1
                self.enum(msg.fqname)
            elif tok == "oneof":
                self.i += 1
                oname = self.next()
                self.expect("{")
                self._body(msg, oname)
            elif tok == "reserved":
                self.i += 1
                self._reserved(msg)
            elif tok in ("option", "extensions"):
                self.skip_statement()
            elif tok == "extend":
                while self.peek() not in ("{", None):
                    self.i += 1
                self.skip_block()
            else:
                self._field(msg, oneof)

    def _reserved(self, target) -> None:  # noqa: ANN001
        """Parse a `reserved` statement into the target's reserved names and number ranges."""
        while True:
            tok = self.next()
            if tok == ";":
                return
            if tok == ",":
                continue
            if tok[0] in "\"'":
                target.reserved_names.add(tok.strip("\"'"))
                continue
            lo = _int(tok)
            hi = lo
            if self.peek() == "to":
                self.i += 1
                end = self.next()
                hi = MAX_FIELD if end == "max" else _int(end)
            target.reserved_numbers.append((lo, hi))

    def _field(self, msg: PMessage, oneof: str | None) -> None:
        """Parse one field (plain, map or group) into `msg.fields`.

        Raises SchemaParseError if the field number is already used in the message.
        """
        label = ""
        tok = self.next()
        if tok in ("optional", "required", "repeated"):
            label = tok
            tok = self.next()
        if tok == "map" and self.peek() == "<":
            self.expect("<")
            k = self.next()
            self.expect(",")
            v = self.next()
            self.expect(">")
            ftype, label = f"map<{k},{v}>", "map"
        elif tok == "group":
            gname = self.next()
            self.expect("=")
            number = _int(self.next())
            self.skip_brackets()
            self.message(msg.fqname, gname)
            msg.fields[number] = PField(gname.lower(), number, gname, label, oneof)
            return
        else:
            ftype = tok
        name = self.next()
        self.expect("=")
        number = _int(self.next())
        self.skip_brackets()
        if self.peek() == ";":
            self.i += 1
        if number in msg.fields:
            raise SchemaParseError(f"{msg.fqname}: field number {number} used twice")
        msg.fields[number] = PField(name, number, ftype, label, oneof)

    def enum(self, prefix: str) -> PEnum:
        """Parse an enum's values and reserved entries and register it."""
        name = self.next()
        fq = self._fq(prefix, name)
        en = PEnum(fq)
        self.enums[fq] = en
        self.expect("{")
        while True:
            tok = self.next()
            if tok == "}":
                return en
            if tok == ";":
                continue
            if tok == "option":
                self.skip_statement()
                continue
            if tok == "reserved":
                self._reserved(en)
                continue
            self.expect("=")
            en.values[tok] = _int(self.next())
            self.skip_brackets()
            if self.peek() == ";":
                self.i += 1


def _int(tok: str) -> int:
    """Parse an integer token (decimal, hex or octal); raise SchemaParseError otherwise."""
    try:
        return int(tok, 0)
    except ValueError as exc:
        raise SchemaParseError(f"expected a number, got {tok!r}") from exc


def _kind(ftype: str, enums: set[str]) -> str:
    """Classify a field type: the scalar/map type itself, `enum`, or `message`."""
    if ftype in SCALARS or ftype.startswith("map<"):
        return ftype
    base = ftype.lstrip(".")
    last = base.rsplit(".", 1)[-1]
    if base in enums or last in {e.rsplit(".", 1)[-1] for e in enums}:
        return "enum"
    return "message"


def _type_compat(a: PField, b: PField, enums_a: set[str], enums_b: set[str]) -> str:
    """'same' | 'compatible' | 'incompatible'"""
    if a.type == b.type:
        return "same"
    ka, kb = _kind(a.type, enums_a), _kind(b.type, enums_b)
    if ka == "message" and kb == "message":
        same_name = a.type.lstrip(".").rsplit(".", 1)[-1] == b.type.lstrip(".").rsplit(".", 1)[-1]
        return "same" if same_name else "incompatible"
    if ka == "enum" and kb == "enum":
        same_name = a.type.lstrip(".").rsplit(".", 1)[-1] == b.type.lstrip(".").rsplit(".", 1)[-1]
        return "same" if same_name else "compatible"
    for g in COMPAT_GROUPS:
        if ka in g and kb in g:
            return "compatible"
    return "incompatible"


@SchemasCheck.adapter("protobuf")
class ProtobufAdapter(SchemaAdapter):
    """Schema adapter for .proto files: one definition per message and enum."""

    kind = "Protobuf"
    pair_renames = False
    OPTIONS = {
        "paths": Opt(list, ["**/*.proto"], "Globs for .proto files", item_type=str),
    }

    def load(self, text: str, path: str) -> list[Definition]:
        """Parse a .proto file into `message:<fq>` and `enum:<fq>` definitions.

        Each value carries the file's enum names so field kinds can be resolved later.
        """
        p = ProtoParser(text).parse()
        defs = []
        enum_names = set(p.enums)
        for fq, m in p.messages.items():
            fp = repr((sorted((n, f.name, f.type, f.label, f.oneof) for n, f in m.fields.items()),
                       sorted(m.reserved_numbers), sorted(m.reserved_names)))
            defs.append(Definition(f"message:{fq}", (m, enum_names), fp, fq.rsplit(".", 1)[-1]))
        for fq, e in p.enums.items():
            fp = repr((sorted(e.values.items()), sorted(e.reserved_numbers), sorted(e.reserved_names)))
            defs.append(Definition(f"enum:{fq}", (e, enum_names), fp, fq.rsplit(".", 1)[-1]))
        return defs

    def compare(self, old, new, base_side, head_side, directions, mode):  # noqa: ANN001
        """Dispatch to the enum or message rules; nothing when compatibility is NONE.

        A definition that changed between message and enum is an `incompatible-change`.
        """
        if not directions:
            return []
        a, enums_a = old.value
        b, enums_b = new.value
        if isinstance(a, PEnum) and isinstance(b, PEnum):
            return self._enum(a, b)
        if isinstance(a, PMessage) and isinstance(b, PMessage):
            return self._message(a, b, enums_a, enums_b)
        return [Issue("incompatible-change", "HIGH", "Protobuf change may break consumers",
                      detail=f"{old.key} changed kind")]

    def _message(self, a: PMessage, b: PMessage, ea: set[str], eb: set[str]) -> list[Issue]:
        """Wire-compatibility rules for a message, matching fields by number.

        Covers removed/unreserved, reused, retyped, renamed, cardinality, required and oneof
        changes, plus new fields that reuse reserved numbers/names or are required.
        """
        out: list[Issue] = []
        m = a.fqname
        for num, fa in sorted(a.fields.items()):
            fb = b.fields.get(num)
            subj = f"{m}.{fa.name}"
            if fb is None:
                if fa.label == "required":
                    out.append(Issue("required-removed", "HIGH", "Required field removed",
                                     detail=f"{subj} (#{num}) was required; old readers reject "
                                            "messages without it.", subject=subj))
                elif not (b.is_reserved(num)):
                    out.append(Issue(
                        "field-number-not-reserved", "MEDIUM", "Removed field number not reserved",
                        detail=f"{subj} (#{num}) was removed without `reserved {num};` - the number "
                               "can be reused later with a different meaning.",
                        action=f"Add `reserved {num};` and `reserved \"{fa.name}\";`",
                        subject=subj))
                continue
            compat = _type_compat(fa, fb, ea, eb)
            if fa.name != fb.name and compat == "incompatible":
                out.append(Issue(
                    "field-number-reused", "HIGH", "Field number reused for a different field",
                    detail=f"#{num} in {m} was {fa.label} {fa.type} {fa.name}, now "
                           f"{fb.label} {fb.type} {fb.name}. Old data will be misread.",
                    subject=subj))
                continue
            if compat == "incompatible":
                out.append(Issue(
                    "field-type-changed", "HIGH", "Field type changed incompatibly",
                    detail=f"{subj} (#{num}) changed from {fa.type} to {fb.type}; not wire compatible.",
                    subject=subj))
            elif compat == "compatible":
                out.append(Issue(
                    "field-type-changed", "LOW", "Field type changed (wire compatible)",
                    detail=f"{subj} (#{num}) changed from {fa.type} to {fb.type}; values may be "
                           "truncated or reinterpreted.",
                    action="Check every consumer handles the new type", subject=subj))
            if fa.name != fb.name:
                out.append(Issue(
                    "field-renamed", "LOW", "Field renamed",
                    detail=f"{subj} (#{num}) renamed to {fb.name}; binary-compatible but breaks "
                           "JSON / text-format consumers.",
                    action="Check JSON consumers or keep the old name", subject=subj))
            la = "repeated" if fa.label in ("repeated", "map") else "singular"
            lb = "repeated" if fb.label in ("repeated", "map") else "singular"
            if la != lb:
                out.append(Issue(
                    "field-label-changed", "HIGH", "Field cardinality changed",
                    detail=f"{subj} (#{num}) changed from {fa.label or 'singular'} to "
                           f"{fb.label or 'singular'}.", subject=subj))
            elif fa.label != "required" and fb.label == "required":
                out.append(Issue("required-added", "HIGH", "Field made required",
                                 detail=f"{subj} (#{num}) is now required; old writers may omit it.",
                                 subject=subj))
            elif fa.label == "required" and fb.label != "required":
                out.append(Issue("required-removed", "HIGH", "Field no longer required",
                                 detail=f"{subj} (#{num}) is no longer required; old readers reject "
                                        "messages without it.", subject=subj))
            if fa.oneof != fb.oneof:
                out.append(Issue(
                    "oneof-changed", "MEDIUM", "Field moved into/out of a oneof",
                    detail=f"{subj} (#{num}) oneof {fa.oneof or '-'} -> {fb.oneof or '-'}; "
                           "may silently clear other members.", subject=subj))
        for num, fb in sorted(b.fields.items()):
            if num in a.fields:
                continue
            subj = f"{m}.{fb.name}"
            if a.is_reserved(num) or fb.name in a.reserved_names:
                out.append(Issue(
                    "reserved-reused", "HIGH", "Reserved field number/name reused",
                    detail=f"{subj} (#{num}) uses a number or name reserved in the previous version.",
                    subject=subj))
            elif fb.label == "required":
                out.append(Issue("required-added", "HIGH", "New required field",
                                 detail=f"{subj} (#{num}) is required; old writers never send it.",
                                 subject=subj))
        return out

    def _enum(self, a: PEnum, b: PEnum) -> list[Issue]:
        """Report enum values that were renumbered, renamed (same number) or removed."""
        out: list[Issue] = []
        inv_b: dict[int, list[str]] = {}
        for n, v in b.values.items():
            inv_b.setdefault(v, []).append(n)
        for name, num in a.values.items():
            subj = f"{a.fqname}.{name}"
            if name in b.values:
                if b.values[name] != num:
                    out.append(Issue(
                        "enum-value-renumbered", "HIGH", "Enum value renumbered",
                        detail=f"{subj} changed from {num} to {b.values[name]}.", subject=subj))
                continue
            if num in inv_b:
                out.append(Issue(
                    "enum-value-renamed", "LOW", "Enum value renamed",
                    detail=f"{subj} ({num}) renamed to {', '.join(inv_b[num])}; breaks JSON consumers.",
                    action="Check JSON consumers or keep the old name", subject=subj))
            else:
                out.append(Issue(
                    "enum-value-removed", "MEDIUM", "Enum value removed",
                    detail=f"{subj} ({num}) removed; old data with this value becomes unknown.",
                    action=f"Reserve {num} and check consumers handle unknown values", subject=subj))
        return out
