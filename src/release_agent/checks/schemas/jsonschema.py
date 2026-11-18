"""JSON Schema adapter.

A change that *narrows* what the schema accepts breaks BACKWARD compatibility (the new
schema rejects data valid under the old one); a change that *widens* it breaks FORWARD
compatibility (old consumers validating with the old schema reject new data).
"""

from __future__ import annotations

import json
from typing import Any

from ..base import Opt
from . import SchemasCheck
from ._driver import Definition, Issue, SchemaAdapter, SchemaParseError

SCHEMA_KEYWORDS = {
    "$schema", "type", "properties", "items", "required", "$ref", "allOf", "anyOf", "oneOf",
    "definitions", "$defs", "enum", "const", "additionalProperties",
}
ALL_TYPES = {"null", "boolean", "object", "array", "number", "string", "integer"}
# keyword -> direction in which a *larger* value narrows the schema
TIGHTEN_UP = ("minLength", "minimum", "exclusiveMinimum", "minItems", "minProperties")
TIGHTEN_DOWN = ("maxLength", "maximum", "exclusiveMaximum", "maxItems", "maxProperties")

RULE_TITLES = {
    "required-added": "New required property",
    "property-removed": "Property removed from a closed object",
    "required-removed": "Required property removed",
    "type-narrowed": "Type narrowed",
    "type-widened": "Type widened",
    "enum-narrowed": "Enum values removed",
    "enum-widened": "Enum values added",
    "additional-properties-tightened": "additionalProperties tightened",
    "additional-properties-loosened": "additionalProperties loosened",
    "property-added-closed": "Property added to a closed object",
    "constraint-tightened": "Constraint tightened",
    "constraint-loosened": "Constraint loosened",
    "pattern-changed": "Pattern changed",
}


def _types(s: dict[str, Any]) -> set[str] | None:
    """Set of types a schema accepts (`number` implies `integer`), or None if unconstrained.

    A schema with `properties` but no `type` counts as an object.
    """
    t = s.get("type")
    if t is None:
        if "enum" in s or "const" in s:
            return None
        if "properties" in s:
            return {"object"}
        return None  # unconstrained
    ts = set(t) if isinstance(t, list) else {t}
    if "number" in ts:
        ts.add("integer")
    return ts


class Comparer:
    """Walks old and new schemas together, recording narrowing/widening changes in `out`."""

    def __init__(self, old_root: Any, new_root: Any):
        """Keep both document roots (for `$ref` lookup) and start with no results."""
        self.old_root, self.new_root = old_root, new_root
        self.out: list[tuple[str, str, str]] = []  # (rule, direction-broken, message)
        self.seen: set[tuple[int, int]] = set()

    def deref(self, s: Any, root: Any, depth: int = 0) -> Any:
        """Follow local `#/...` `$ref`s within `root`, merging sibling keywords.

        External refs are returned as-is; an unresolvable pointer raises SchemaParseError.
        """
        while isinstance(s, dict) and isinstance(s.get("$ref"), str) and depth < 32:
            ref = s["$ref"]
            if not ref.startswith("#"):
                return s  # external refs are not followed
            target: Any = root
            for part in [p for p in ref[1:].split("/") if p]:
                part = part.replace("~1", "/").replace("~0", "~")
                if isinstance(target, dict) and part in target:
                    target = target[part]
                elif isinstance(target, list) and part.isdigit() and int(part) < len(target):
                    target = target[int(part)]
                else:
                    raise SchemaParseError(f"unresolvable $ref {ref!r}")
            # sibling keywords next to $ref (draft 2019+) are merged
            extra = {k: v for k, v in s.items() if k != "$ref"}
            s = {**target, **extra} if extra and isinstance(target, dict) else target
            depth += 1
        return s

    def merge_allof(self, s: dict[str, Any], root: Any) -> dict[str, Any]:
        """Flatten `allOf` into one schema: union properties and required, first keyword wins."""
        if not isinstance(s.get("allOf"), list):
            return s
        merged: dict[str, Any] = {k: v for k, v in s.items() if k != "allOf"}
        props = dict(merged.get("properties") or {})
        req = list(merged.get("required") or [])
        for part in s["allOf"]:
            part = self.merge_allof(self.deref(part, root), root) if isinstance(part, dict) else {}
            props.update(part.get("properties") or {})
            req.extend(r for r in part.get("required") or [] if r not in req)
            for k, v in part.items():
                if k not in ("properties", "required"):
                    merged.setdefault(k, v)
        if props:
            merged["properties"] = props
        if req:
            merged["required"] = req
        return merged

    def add(self, rule: str, broken: str, msg: str) -> None:
        """Record a change: rule id, the direction it breaks and a message."""
        self.out.append((rule, broken, msg))

    def compare(self, a: Any, b: Any, path: str) -> None:
        """Compare old schema `a` with new schema `b` at `path`, recursing into children.

        Checks boolean schemas, types, enum/const, numeric/length bounds, pattern, object
        keywords, items and anyOf/oneOf; narrowing breaks backward, widening forward.
        """
        if not isinstance(a, dict) or not isinstance(b, dict):
            if a is False and b is not False:
                self.add("type-widened", "forward", f"{path}: schema went from false to accepting values")
            elif b is False and a is not False:
                self.add("type-narrowed", "backward", f"{path}: schema now rejects every value")
            return
        a = self.merge_allof(self.deref(a, self.old_root), self.old_root)
        b = self.merge_allof(self.deref(b, self.new_root), self.new_root)
        key = (id(a), id(b))
        if key in self.seen:
            return
        self.seen.add(key)

        ta, tb = _types(a), _types(b)
        if ta is not None or tb is not None:
            ta_ = ta if ta is not None else set(ALL_TYPES) | {"integer"}
            tb_ = tb if tb is not None else set(ALL_TYPES) | {"integer"}
            if ta_ - tb_:
                self.add("type-narrowed", "backward",
                         f"{path}: no longer accepts type(s) {', '.join(sorted(ta_ - tb_))}")
            if tb_ - ta_:
                self.add("type-widened", "forward",
                         f"{path}: now accepts type(s) {', '.join(sorted(tb_ - ta_))}")

        ea = a.get("enum") if "enum" in a else ([a["const"]] if "const" in a else None)
        eb = b.get("enum") if "enum" in b else ([b["const"]] if "const" in b else None)
        if ea is not None or eb is not None:
            if eb is not None:
                removed = [v for v in (ea or []) if v not in eb] if ea is not None else None
                if removed is None:
                    self.add("enum-narrowed", "backward", f"{path}: values restricted to {eb!r}")
                elif removed:
                    self.add("enum-narrowed", "backward", f"{path}: enum values removed: {removed!r}")
            if ea is not None:
                added = [v for v in (eb or []) if v not in ea] if eb is not None else None
                if added is None:
                    self.add("enum-widened", "forward", f"{path}: enum restriction removed")
                elif added:
                    self.add("enum-widened", "forward", f"{path}: enum values added: {added!r}")

        for k in TIGHTEN_UP:
            va, vb = a.get(k), b.get(k)
            if _num(vb) and (not _num(va) or vb > va):
                self.add("constraint-tightened", "backward", f"{path}: {k} {va} -> {vb}")
            elif _num(va) and (not _num(vb) or vb < va):
                self.add("constraint-loosened", "forward", f"{path}: {k} {va} -> {vb}")
        for k in TIGHTEN_DOWN:
            va, vb = a.get(k), b.get(k)
            if _num(vb) and (not _num(va) or vb < va):
                self.add("constraint-tightened", "backward", f"{path}: {k} {va} -> {vb}")
            elif _num(va) and (not _num(vb) or vb > va):
                self.add("constraint-loosened", "forward", f"{path}: {k} {va} -> {vb}")
        if a.get("pattern") != b.get("pattern"):
            if b.get("pattern"):
                self.add("pattern-changed", "backward", f"{path}: pattern {a.get('pattern')!r} -> {b.get('pattern')!r}")
            if a.get("pattern"):
                self.add("pattern-changed", "forward", f"{path}: pattern {a.get('pattern')!r} -> {b.get('pattern')!r}")

        is_obj = (ta is None or "object" in ta) and (tb is None or "object" in tb)
        if is_obj and ("properties" in a or "properties" in b or "required" in a or "required" in b
                       or "additionalProperties" in a or "additionalProperties" in b):
            self._object(a, b, path)

        if "items" in a and "items" in b and isinstance(a["items"], dict) and isinstance(b["items"], dict):
            self.compare(a["items"], b["items"], f"{path}[]")
        elif "items" in a and "items" not in b:
            self.add("constraint-loosened", "forward", f"{path}: items constraint removed")
        elif "items" in b and "items" not in a:
            self.add("constraint-tightened", "backward", f"{path}: items constraint added")

        for kw in ("anyOf", "oneOf"):
            la, lb = a.get(kw), b.get(kw)
            if isinstance(la, list) and isinstance(lb, list):
                if len(la) == len(lb):
                    for i, (x, y) in enumerate(zip(la, lb, strict=True)):
                        self.compare(x, y, f"{path}/{kw}[{i}]")
                elif len(lb) < len(la):
                    self.add("type-narrowed", "backward", f"{path}: {kw} branches reduced {len(la)} -> {len(lb)}")
                else:
                    self.add("type-widened", "forward", f"{path}: {kw} branches increased {len(la)} -> {len(lb)}")

    def _object(self, a: dict, b: dict, path: str) -> None:
        """Compare object keywords: required, properties and additionalProperties.

        Also recurses into properties present in both and into dict additionalProperties.
        """
        pa, pb = a.get("properties") or {}, b.get("properties") or {}
        ra, rb = set(a.get("required") or []), set(b.get("required") or [])
        ap_a, ap_b = a.get("additionalProperties", True), b.get("additionalProperties", True)
        closed_a, closed_b = ap_a is False, ap_b is False

        for r in sorted(rb - ra):
            self.add("required-added", "backward", f"{path}.{r}: property is now required")
        for r in sorted(ra - rb):
            self.add("required-removed", "forward", f"{path}.{r}: property is no longer required")
        for p in sorted(set(pa) - set(pb)):
            if closed_b:
                self.add("property-removed", "backward",
                         f"{path}.{p}: property removed and additionalProperties is false")
        for p in sorted(set(pb) - set(pa)):
            if closed_a:
                self.add("property-added-closed", "forward",
                         f"{path}.{p}: property added but the old schema forbids extra properties")
        if not closed_a and closed_b:
            self.add("additional-properties-tightened", "backward",
                     f"{path}: additionalProperties changed to false")
        elif closed_a and not closed_b:
            self.add("additional-properties-loosened", "forward",
                     f"{path}: additionalProperties no longer false")
        elif isinstance(ap_a, dict) and isinstance(ap_b, dict):
            self.compare(ap_a, ap_b, f"{path}{{*}}")
        for p in sorted(set(pa) & set(pb)):
            self.compare(pa[p], pb[p], f"{path}.{p}")


def _num(v: Any) -> bool:
    """True for an int or float value that is not a bool."""
    return isinstance(v, (int, float)) and not isinstance(v, bool)


@SchemasCheck.adapter("json-schema")
class JsonSchemaAdapter(SchemaAdapter):
    """Schema adapter for JSON Schema files; one definition per file."""

    kind = "JSON Schema"
    OPTIONS = {
        "paths": Opt(
            list,
            ["**/*.schema.json", "**/schemas/**/*.json", "**/json-schema/**/*.json"],
            "Globs for JSON Schema files", item_type=str,
        ),
    }

    def load(self, text: str, path: str) -> list[Definition]:
        """Parse a JSON file into a single `file:<path>` definition if it looks like a schema.

        JSON without schema keywords is skipped; the fingerprint ignores descriptive keys.
        """
        try:
            js = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SchemaParseError(f"invalid JSON: {exc}") from exc
        if isinstance(js, bool):
            return [Definition(f"file:{path}", js, json.dumps(js), path)]
        if not isinstance(js, dict) or not (SCHEMA_KEYWORDS & set(js)):
            return []  # a JSON file that is not a schema (e.g. an example payload)
        fp = json.dumps(_strip(js), sort_keys=True)
        label = js.get("$id") or js.get("title") or path
        return [Definition(f"file:{path}", js, fp, str(label))]

    def compare(self, old, new, base_side, head_side, directions, mode):  # noqa: ANN001
        """Run the Comparer and turn changes breaking an enforced direction into Issues.

        pattern-changed is MEDIUM, everything else HIGH; bad `$ref`s give a parse-error issue.
        """
        if not directions:
            return []
        c = Comparer(old.value, new.value)
        try:
            c.compare(old.value, new.value, "$")
        except (SchemaParseError, RecursionError) as exc:
            return [Issue("parse-error", "MEDIUM", "JSON Schema could not be compared",
                          detail=str(exc) or "schema nesting too deep",
                          action="Fix the schema file before deploying")]
        out: list[Issue] = []
        for rule, broken, msg in c.out:
            if broken not in directions:
                continue
            sev = "MEDIUM" if rule == "pattern-changed" else "HIGH"
            out.append(Issue(
                rule, sev, f"{RULE_TITLES.get(rule, rule)}: JSON Schema change may break consumers",
                detail=f"Not {broken.upper()} compatible: {msg}", subject=msg.split(":", 1)[0],
            ))
        return out


def _strip(js: Any) -> Any:
    """Copy of the JSON without description, title, examples and $comment (for fingerprints)."""
    if isinstance(js, dict):
        return {k: _strip(v) for k, v in js.items() if k not in ("description", "title", "examples", "$comment")}
    if isinstance(js, list):
        return [_strip(v) for v in js]
    return js
