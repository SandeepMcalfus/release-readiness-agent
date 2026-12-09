"""Extra coverage for the `schemas` check: Avro parsing/resolution edge cases, Protobuf parser
and wire-compatibility rules, and JSON Schema narrowing/widening rules."""

from __future__ import annotations

import json

import pytest

from src.release_agent.checks.schemas._driver import SchemaParseError
from src.release_agent.checks.schemas.avro import AvroAdapter, Parser, describe
from src.release_agent.checks.schemas.jsonschema import Comparer, JsonSchemaAdapter, _types
from src.release_agent.checks.schemas.protobuf import ProtoParser, _int, tokenize
from tests.conftest import make_workspace, rules_of, run_check

# =========================================================================== Avro

A = "schemas/user.avsc"


def rec(fields, name="User", ns="com.acme", **extra):
    return json.dumps({"type": "record", "name": name, "namespace": ns, "fields": fields, **extra})


def avro(tmp_path, base, head, compat=None):
    ws = make_workspace(tmp_path, {A: base}, {A: head})
    return run_check(
        ws, "schemas", {"adapter": "avro", **({"compatibility": compat} if compat else {})}
    )


@pytest.mark.parametrize(
    "schema,msg",
    [
        (5, "invalid Avro schema element"),
        ({"name": "x"}, "without 'type'"),
        ({"type": "record", "fields": []}, "without a name"),
        ({"type": "record", "name": "R", "fields": {}}, "no 'fields' list"),
        ({"type": "record", "name": "R", "fields": [{"name": "a"}]}, "needs 'name' and 'type'"),
        (
            {
                "type": "record",
                "name": "R",
                "fields": [{"name": "a", "type": "int"}, {"name": "a", "type": "long"}],
            },
            "duplicate field 'a'",
        ),
        ({"type": "enum", "name": "E"}, "no 'symbols' list"),
        ({"type": "fixed", "name": "F", "size": "16"}, "no integer 'size'"),
        ({"type": "array"}, "array without 'items'"),
        ({"type": "map"}, "map without 'values'"),
        ({"type": 7}, "unknown Avro type"),
    ],
)
def test_avro_malformed_schemas_raise(schema, msg):
    with pytest.raises(SchemaParseError, match=msg):
        AvroAdapter({}).load(json.dumps(schema), A)


def test_avro_malformed_schema_reported_as_parse_error(tmp_path):
    findings, _ = avro(
        tmp_path, rec([{"name": "id", "type": "string"}]), json.dumps({"type": "enum", "name": "E"})
    )
    assert rules_of(findings) == ["schemas.parse-error"]
    assert findings[0].severity.name == "MEDIUM" and "symbols" in findings[0].detail


def test_avro_parser_wrapped_type_dotted_name_and_named_ref():
    p = Parser()
    node = p.parse({"type": {"type": "long"}, "logicalType": "timestamp-millis"}, None)
    assert describe(node) == "long(timestamp-millis)"
    r = p.parse(
        {
            "type": "record",
            "name": "com.other.Addr",
            "namespace": "ignored",
            "fields": [{"name": "self", "type": ["null", "Addr"]}],
        },
        None,
    )
    assert r.fullname == "com.other.Addr"
    # {"type": "<named type>"} resolves to the registered node
    assert p.parse({"type": "com.other.Addr"}, None) is r
    assert (
        describe(p.parse({"type": "array", "items": {"type": "map", "values": "Unknown"}}, "ns"))
        == "array<map<ns.Unknown>>"
    )
    assert describe(object()) == "?"


def test_avro_top_level_non_named_schema_is_keyed_by_file(tmp_path):
    defs = AvroAdapter({}).load(json.dumps({"type": "array", "items": "string"}), A)
    assert [d.key for d in defs] == [f"file:{A}"]
    findings, _ = avro(
        tmp_path,
        json.dumps({"type": "array", "items": "string"}),
        json.dumps({"type": "array", "items": "int"}),
    )
    assert rules_of(findings) == ["schemas.incompatible-change"]
    assert "schema[]" in findings[0].detail


def test_avro_array_to_map_is_incompatible(tmp_path):
    findings, _ = avro(
        tmp_path,
        rec([{"name": "v", "type": {"type": "array", "items": "int"}}]),
        rec([{"name": "v", "type": {"type": "map", "values": "int"}}]),
    )
    assert rules_of(findings) == ["schemas.incompatible-change"]
    assert "type changed from array<int> to map<int>" in findings[0].detail


def test_avro_enum_renamed_needs_alias(tmp_path):
    def e(name, aliases=None):
        t = {"type": "enum", "name": name, "symbols": ["A"]}
        if aliases:
            t["aliases"] = aliases
        return rec([{"name": "s", "type": t}])

    findings, _ = avro(tmp_path, e("Status"), e("State"))
    assert rules_of(findings) == ["schemas.incompatible-change"]
    assert "enum renamed from com.acme.Status to com.acme.State" in findings[0].detail
    assert avro(tmp_path / "2", e("Status"), e("State", ["Status"]))[0] == []


def test_avro_fixed_rename_and_logical_change(tmp_path):
    def f(name, logical=None):
        t = {"type": "fixed", "name": name, "size": 16}
        if logical:
            t["logicalType"] = logical
        return rec([{"name": "h", "type": t}])

    findings, _ = avro(tmp_path, f("Hash"), f("Digest"))
    assert "fixed renamed from com.acme.Hash to com.acme.Digest" in findings[0].detail
    findings, _ = avro(tmp_path / "2", f("Hash"), f("Hash", "decimal"))
    assert [(x.rule, x.severity.name) for x in findings] == [
        ("schemas.logical-type-changed", "MEDIUM")
    ]


def test_avro_field_alias_and_default_make_rename_compatible(tmp_path):
    base = rec([{"name": "id", "type": "string"}])
    head = rec([{"name": "user_id", "type": "string", "aliases": ["id"]}])
    # BACKWARD: new reader finds the old field through its alias
    assert avro(tmp_path, base, head)[0] == []
    # FORWARD: old reader needs `id`, which new data no longer has and has no default
    findings, _ = avro(tmp_path / "2", base, head, "FORWARD")
    assert rules_of(findings) == ["schemas.incompatible-change"] and "User.id" in findings[0].detail


def test_avro_unresolved_named_refs(tmp_path):
    # both sides reference types defined nowhere: same short name is fine, a different one is not
    same = rec([{"name": "a", "type": "com.ext.Address"}])
    assert avro(tmp_path, same, rec([{"name": "a", "type": "org.other.Address"}]))[0] == []
    findings, _ = avro(tmp_path / "2", same, rec([{"name": "a", "type": "com.ext.Location"}]))
    assert rules_of(findings) == ["schemas.incompatible-change"]
    assert "type changed from com.ext.Address to com.ext.Location" in findings[0].detail
    # a named ref replaced by a primitive
    findings, _ = avro(tmp_path / "3", same, rec([{"name": "a", "type": "string"}]))
    assert rules_of(findings) == ["schemas.incompatible-change"]


def test_avro_ref_resolved_by_unique_short_name(tmp_path):
    addr = json.dumps(
        {
            "type": "record",
            "name": "Address",
            "namespace": "com.geo",
            "fields": [{"name": "zip", "type": "string"}],
        }
    )
    addr2 = json.dumps(
        {
            "type": "record",
            "name": "Address",
            "namespace": "com.geo",
            "fields": [{"name": "zip", "type": "int"}],
        }
    )
    # the user schema refers to it by a different namespace: short-name fallback finds it
    user = rec([{"name": "addr", "type": "com.acme.Address"}])
    ws = make_workspace(
        tmp_path, {A: user, "schemas/address.avsc": addr}, {"schemas/address.avsc": addr2}
    )
    findings, _ = run_check(ws, "schemas", "avro")
    assert findings and all(f.rule == "schemas.incompatible-change" for f in findings)
    assert any("zip" in f.detail for f in findings)


def test_avro_many_errors_are_truncated(tmp_path):
    base = rec([{"name": f"f{i}", "type": "string"} for i in range(10)])
    head = rec([{"name": f"f{i}", "type": "int"} for i in range(10)])
    findings, _ = avro(tmp_path, base, head)
    assert len(findings) == 1 and "(+2 more)" in findings[0].detail


def test_avro_reader_union_without_matching_branch(tmp_path):
    findings, _ = avro(
        tmp_path,
        rec([{"name": "v", "type": "boolean"}]),
        rec([{"name": "v", "type": ["null", "string"]}]),
    )
    assert rules_of(findings) == ["schemas.incompatible-change"]
    assert "not in the new schema's union [null, string]" in findings[0].detail


# =========================================================================== Protobuf

P = "proto/order.proto"


def proto(tmp_path, base, head, compat=None):
    ws = make_workspace(tmp_path, {P: base}, {P: head})
    s = {"adapter": "protobuf", **({"compatibility": compat} if compat else {})}
    return run_check(ws, "schemas", s)


def test_proto_tokenizer_and_int_parsing():
    assert tokenize("message /* c */ M { } // tail\n") == ["message", "M", "{", "}"]
    assert tokenize('a = "x;y" ;') == ["a", "=", '"x;y"', ";"]
    assert _int("0x10") == 16 and _int("-1") == -1
    with pytest.raises(SchemaParseError, match="expected a number"):
        _int("abc")


@pytest.mark.xfail(
    strict=True,
    reason="tokenize: the `sym` token group matches '/', so an unterminated '/*' is lexed as "
    "'/' plus the comment's words; the 'unterminated block comment' error is unreachable",
)
def test_proto_unterminated_block_comment_is_an_error():
    with pytest.raises(SchemaParseError, match="unterminated block comment"):
        tokenize("message M { /* never closed")


@pytest.mark.xfail(
    strict=True,
    reason="_int uses int(tok, 0), which rejects proto octal literals such as 010 (valid per "
    "the protobuf language spec)",
)
def test_proto_octal_literals_are_accepted():
    assert _int("010") == 8


@pytest.mark.parametrize(
    "src,msg",
    [
        ("message M { string a = 1; ", "unterminated message"),
        ("message M { string a", "unexpected end of file"),
        ("message M ( }", "expected '{'"),
        ("message M {} message M {}", "defined twice"),
        ("message M { string a = 1; int32 b = 1; }", "field number 1 used twice"),
        ("message M { string a = x; }", "expected a number"),
    ],
)
def test_proto_parser_errors(src, msg):
    with pytest.raises(SchemaParseError, match=msg):
        ProtoParser(src).parse()


def test_proto_parser_skips_noise_and_reads_groups_enums_extends():
    src = """
    edition = "2023";
    option go_package = "x";;
    unknown_top_level thing { nested { } };
    service S { rpc A (M) returns (M); }
    extend Foo { optional int32 bar = 100; }
    message M {
      ;
      option (o) = { a: 1 };
      extensions 100 to max;
      extend Other { optional string q = 101; }
      optional group Result = 2 [deprecated = true] { optional string url = 1; }
      enum Kind {
        option allow_alias = true; reserved 5, 7 to 9; reserved "OLD";
        A = 0; B = 1 [deprecated = true];
      }
      reserved 20 to max;
      int32 hex = 0x3;
    }
    """
    p = ProtoParser(src).parse()
    assert p.syntax == "editions"
    m = p.messages["M"]
    assert set(m.fields) == {2, 3}
    assert m.fields[2].type == "Result" and m.fields[2].name == "result"
    assert "M.Result" in p.messages
    e = p.enums["M.Kind"]
    assert e.values == {"A": 0, "B": 1}
    assert (7, 9) in e.reserved_numbers and "OLD" in e.reserved_names
    assert m.is_reserved(10_000) and not m.is_reserved(19)


def test_proto_enum_type_changes(tmp_path):
    base = (
        'syntax = "proto3"; enum A { A0 = 0; } enum B { B0 = 0; } '
        "message M { A kind = 1; Sub sub = 2; } message Sub {} message Other {}"
    )
    # enum -> different enum: wire compatible (varint)
    f, _ = proto(tmp_path, base, base.replace("A kind = 1;", "B kind = 1;"))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.field-type-changed", "LOW")]
    # enum -> string: incompatible
    f, _ = proto(tmp_path / "2", base, base.replace("A kind = 1;", "string kind = 1;"))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.field-type-changed", "HIGH")]
    # message -> another message: incompatible; fully-qualified same message: unchanged
    f, _ = proto(tmp_path / "3", base, base.replace("Sub sub = 2;", "Other sub = 2;"))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.field-type-changed", "HIGH")]
    assert proto(tmp_path / "4", base, base.replace("Sub sub = 2;", ".Sub sub = 2;"))[0] == []


@pytest.mark.parametrize(
    "old,new,sev",
    [
        ("fixed32", "sfixed32", "LOW"),
        ("fixed64", "sfixed64", "LOW"),
        ("string", "bytes", "LOW"),
        ("uint64", "bool", "LOW"),
        ("fixed32", "int32", "HIGH"),
        ("double", "float", "HIGH"),
        ("sint64", "int64", "HIGH"),
    ],
)
def test_proto_scalar_wire_groups(tmp_path, old, new, sev):
    src = 'syntax = "proto3"; message M { %s v = 1; }'
    f, _ = proto(tmp_path, src % old, src % new)
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.field-type-changed", sev)]


def test_proto_definition_changed_kind(tmp_path):
    f, _ = proto(
        tmp_path,
        'syntax = "proto3"; message Thing { string a = 1; }',
        'syntax = "proto3"; enum Thing { A = 0; }',
    )
    # message:Thing removed, enum:Thing added (different keys) - removal is the breaking part
    assert "schemas.type-removed" in rules_of(f)


def test_proto_new_required_field_and_required_to_optional(tmp_path):
    p2 = 'syntax = "proto2"; message M { required string a = 1; }'
    f, _ = proto(tmp_path, p2, p2.replace("required string a", "optional string a"))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.required-removed", "HIGH")]
    f, _ = proto(tmp_path / "2", p2, p2.replace("}", "required int32 b = 2; }"))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.required-added", "HIGH")]


def test_proto_field_removed_but_name_reserved_still_needs_number(tmp_path):
    base = 'syntax = "proto3"; message M { string a = 1; int32 b = 2; }'
    f, _ = proto(tmp_path, base, base.replace("int32 b = 2;", 'reserved "b";'))
    assert rules_of(f) == ["schemas.field-number-not-reserved"]
    assert "reserved 2;" in f[0].action
    assert proto(tmp_path / "2", base, base.replace("int32 b = 2;", "reserved 2 to max;"))[0] == []


def test_proto_map_to_repeated_is_not_a_label_change(tmp_path):
    base = 'syntax = "proto3"; message M { map<string, int32> m = 1; }'
    f, _ = proto(tmp_path, base, base.replace("map<string, int32> m", "repeated int32 m"))
    # cardinality (repeated) is the same but the element type differs
    assert rules_of(f) == ["schemas.field-type-changed"] and f[0].severity.name == "HIGH"


def test_proto_compatibility_forward_still_checks_message(tmp_path):
    base = 'syntax = "proto3"; message M { int32 a = 1; }'
    f, ctx = proto(tmp_path, base, base.replace("int32 a", "string a"), "FORWARD")
    assert rules_of(f) == ["schemas.field-type-changed"]
    f, ctx = proto(tmp_path / "2", base, base.replace("int32 a", "string a"), "NONE")
    assert f == [] and ctx.summary.endswith("(compatibility: NONE)")


# =========================================================================== JSON Schema

J = "schemas/order.schema.json"


def jrun(tmp_path, base, head, compat="BACKWARD"):
    ws = make_workspace(tmp_path, {J: json.dumps(base)}, {J: json.dumps(head)})
    return run_check(ws, "schemas", {"adapter": "json-schema", "compatibility": compat})


def obj(props, **kw):
    return {"type": "object", "properties": props, **kw}


def test_json_types_helper():
    assert _types({}) is None
    assert _types({"enum": [1]}) is None and _types({"const": 1}) is None
    assert _types({"properties": {}}) == {"object"}
    assert _types({"type": "number"}) == {"number", "integer"}
    assert _types({"type": ["string", "null"]}) == {"string", "null"}


def test_json_load_boolean_and_label():
    a = JsonSchemaAdapter({})
    [d] = a.load("true", J)
    assert d.key == f"file:{J}" and d.value is True
    [d] = a.load(json.dumps({"$id": "urn:order", "type": "object"}), J)
    assert d.label == "urn:order"
    [d] = a.load(json.dumps({"title": "Order", "type": "object"}), J)
    assert d.label == "Order"
    assert a.load("[1, 2]", J) == []


def test_json_boolean_schemas(tmp_path):
    f, _ = jrun(tmp_path, True, False)
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.type-narrowed", "HIGH")]
    f, _ = jrun(tmp_path / "2", False, True, "FORWARD")
    assert rules_of(f) == ["schemas.type-widened"]
    f, _ = jrun(tmp_path / "3", obj({"a": True}), obj({"a": False}))
    assert rules_of(f) == ["schemas.type-narrowed"] and "$.a" in f[0].detail


def test_json_description_only_change_is_ignored(tmp_path):
    f, ctx = jrun(
        tmp_path,
        obj({"a": {"type": "string"}}),
        obj({"a": {"type": "string", "description": "the a"}}, title="T"),
    )
    assert f == []


def test_json_type_widened_is_forward_only(tmp_path):
    base, head = obj({"a": {"type": "string"}}), obj({"a": {"type": ["string", "null"]}})
    assert jrun(tmp_path, base, head)[0] == []
    f, _ = jrun(tmp_path / "2", base, head, "FORWARD")
    assert rules_of(f) == ["schemas.type-widened"] and "null" in f[0].detail
    # removing a type constraint widens to everything
    f, _ = jrun(tmp_path / "3", base, obj({"a": {}}), "FORWARD")
    assert rules_of(f) == ["schemas.type-widened"]


def test_json_enum_and_const_transitions(tmp_path):
    # unconstrained -> enum: narrowing
    f, _ = jrun(
        tmp_path, obj({"s": {"type": "string"}}), obj({"s": {"type": "string", "enum": ["a"]}})
    )
    assert rules_of(f) == ["schemas.enum-narrowed"] and "restricted to" in f[0].detail
    # enum removed: widening (forward only)
    f, _ = jrun(
        tmp_path / "2",
        obj({"s": {"type": "string", "enum": ["a"]}}),
        obj({"s": {"type": "string"}}),
        "FORWARD",
    )
    assert rules_of(f) == ["schemas.enum-widened"] and "restriction removed" in f[0].detail
    # const change: one value removed, one added
    f, _ = jrun(tmp_path / "3", obj({"s": {"const": "x"}}), obj({"s": {"const": "y"}}), "FULL")
    assert rules_of(f) == ["schemas.enum-narrowed", "schemas.enum-widened"]


@pytest.mark.parametrize(
    "old,new,backward,forward",
    [
        ({"maxLength": 10}, {"maxLength": 5}, ["schemas.constraint-tightened"], []),
        ({"maxLength": 5}, {"maxLength": 10}, [], ["schemas.constraint-loosened"]),
        ({"minLength": 5}, {}, [], ["schemas.constraint-loosened"]),
        ({}, {"maxItems": 3}, ["schemas.constraint-tightened"], []),
        ({"minimum": 5}, {"minimum": 1}, [], ["schemas.constraint-loosened"]),
        ({"maximum": 1}, {}, [], ["schemas.constraint-loosened"]),
        ({"minLength": True}, {"minLength": True}, [], []),  # bools are not numbers
    ],
)
def test_json_numeric_constraints(tmp_path, old, new, backward, forward):
    base, head = obj({"v": {"type": "string", **old}}), obj({"v": {"type": "string", **new}})
    assert rules_of(jrun(tmp_path, base, head)[0]) == backward
    assert rules_of(jrun(tmp_path / "f", base, head, "FORWARD")[0]) == forward


def test_json_pattern_changes_are_medium(tmp_path):
    base = obj({"v": {"type": "string", "pattern": "^a"}})
    f, _ = jrun(tmp_path, base, obj({"v": {"type": "string", "pattern": "^b"}}), "FULL")
    assert [(x.rule, x.severity.name) for x in f] == [
        ("schemas.pattern-changed", "MEDIUM"),
        ("schemas.pattern-changed", "MEDIUM"),
    ]
    # pattern removed only breaks forward
    assert jrun(tmp_path / "2", base, obj({"v": {"type": "string"}}))[0] == []
    f, _ = jrun(tmp_path / "3", base, obj({"v": {"type": "string"}}), "FORWARD")
    assert rules_of(f) == ["schemas.pattern-changed"]


def test_json_items_changes(tmp_path):
    def arr(items=None):
        return obj({"l": {"type": "array", **({"items": items} if items else {})}})

    f, _ = jrun(tmp_path, arr({"type": "string"}), arr({"type": "integer"}), "FULL")
    assert rules_of(f) == ["schemas.type-narrowed", "schemas.type-widened"]
    assert "$.l[]" in f[0].detail
    f, _ = jrun(tmp_path / "2", arr(), arr({"type": "string"}))
    assert (
        rules_of(f) == ["schemas.constraint-tightened"] and "items constraint added" in f[0].detail
    )
    f, _ = jrun(tmp_path / "3", arr({"type": "string"}), arr(), "FORWARD")
    assert rules_of(f) == ["schemas.constraint-loosened"]


def test_json_anyof_oneof_branches(tmp_path):
    two = obj({"v": {"anyOf": [{"type": "string"}, {"type": "integer"}]}})
    one = obj({"v": {"anyOf": [{"type": "string"}]}})
    f, _ = jrun(tmp_path, two, one)
    assert rules_of(f) == ["schemas.type-narrowed"] and "branches reduced 2 -> 1" in f[0].detail
    f, _ = jrun(tmp_path / "2", one, two, "FORWARD")
    assert rules_of(f) == ["schemas.type-widened"]
    f, _ = jrun(
        tmp_path / "3",
        obj({"v": {"oneOf": [{"type": "string"}]}}),
        obj({"v": {"oneOf": [{"type": "string", "maxLength": 3}]}}),
    )
    assert rules_of(f) == ["schemas.constraint-tightened"] and "oneOf[0]" in f[0].detail


def test_json_required_removed_and_ap_loosened_are_forward(tmp_path):
    base = obj({"a": {"type": "string"}}, required=["a"], additionalProperties=False)
    head = obj({"a": {"type": "string"}})
    assert jrun(tmp_path, base, head)[0] == []
    f, _ = jrun(tmp_path / "2", base, head, "FORWARD")
    assert rules_of(f) == ["schemas.additional-properties-loosened", "schemas.required-removed"]


def test_json_additional_properties_schema_is_compared(tmp_path):
    f, _ = jrun(
        tmp_path,
        obj({}, additionalProperties={"type": ["string", "integer"]}),
        obj({}, additionalProperties={"type": "string"}),
    )
    assert (
        rules_of(f) == ["schemas.type-narrowed"]
        and "${*}: no longer accepts type(s) integer" in f[0].detail
    )


def test_json_ref_edge_cases():
    root = {
        "$defs": {
            "a~b": {"type": "string"},
            "x/y": {"type": "integer"},
            "list": [{"type": "boolean"}],
        }
    }
    c = Comparer(root, root)
    assert c.deref({"$ref": "#/$defs/a~0b"}, root) == {"type": "string"}
    assert c.deref({"$ref": "#/$defs/x~1y"}, root) == {"type": "integer"}
    assert c.deref({"$ref": "#/$defs/list/0"}, root) == {"type": "boolean"}
    assert c.deref({"$ref": "#/$defs/a~0b", "maxLength": 3}, root) == {
        "type": "string",
        "maxLength": 3,
    }
    ext = {"$ref": "https://example.com/s.json"}
    assert c.deref(ext, root) is ext
    with pytest.raises(SchemaParseError, match="unresolvable"):
        c.deref({"$ref": "#/$defs/list/9"}, root)


def test_json_recursive_ref_terminates(tmp_path):
    node = {"type": "object", "properties": {"child": {"$ref": "#"}, "v": {"type": "string"}}}
    head = json.loads(json.dumps(node))
    head["properties"]["v"] = {"type": "integer"}
    f, _ = jrun(tmp_path, node, head)
    assert rules_of(f) == ["schemas.type-narrowed"]


def test_json_allof_with_non_dict_part_and_merged_keywords(tmp_path):
    base = {"allOf": [{"type": "object", "properties": {"a": {"type": "string"}}}, True]}
    head = {
        "allOf": [
            {"type": "object", "properties": {"a": {"type": "string"}}},
            {"additionalProperties": False},
            True,
        ]
    }
    f, _ = jrun(tmp_path, base, head)
    assert rules_of(f) == ["schemas.additional-properties-tightened"]


def test_avro_changed_record_resolves_refs_into_other_changed_file(tmp_path):
    def addr(t):
        return json.dumps(
            {
                "type": "record",
                "name": "Address",
                "namespace": "com.geo",
                "fields": [{"name": "zip", "type": t}],
            }
        )

    def user(extra):
        return rec([{"name": "addr", "type": "com.geo.Address"}, *extra])

    nullable = [{"name": "n", "type": ["null", "string"], "default": None}]
    ws = make_workspace(
        tmp_path,
        {A: user([]), "schemas/address.avsc": addr("string")},
        {A: user(nullable), "schemas/address.avsc": addr("int")},
    )
    findings, _ = run_check(ws, "schemas", "avro")
    by_subject = {f.subject: f for f in findings}
    assert set(by_subject) == {"User", "Address"}
    # the User comparison follows its named reference into the other file's new definition
    assert "User.addr.zip: type changed from string (old) to int (new)" in by_subject["User"].detail
