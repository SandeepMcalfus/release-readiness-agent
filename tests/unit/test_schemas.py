from __future__ import annotations

import json

import pytest

from src.release_agent.errors import ConfigError
from tests.conftest import make_workspace, rules_of, run_check

A = "schemas/user.avsc"


def rec(fields, name="User", ns="com.acme", **extra):
    return json.dumps({"type": "record", "name": name, "namespace": ns, "fields": fields, **extra})


BASE = [{"name": "id", "type": "string"}, {"name": "age", "type": "int"}]


def high(findings):
    return [f for f in findings if f.severity.name == "HIGH"]


# ----------------------------------------------------------------------------- Avro


def test_avro_skip(tmp_path):
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {"x.txt": "1"})
    findings, ctx = run_check(ws, "schemas", "avro")
    assert findings == [] and ctx.skipped and ctx.summary == "No schema changes"


def test_avro_compatible_change(tmp_path):
    head = BASE + [{"name": "email", "type": ["null", "string"], "default": None}]
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {A: rec(head)})
    findings, ctx = run_check(ws, "schemas", {"adapter": "avro", "compatibility": "FULL"})
    assert findings == []
    assert ctx.summary == "Schema change is compatible"


def test_avro_doc_only_change_is_ignored(tmp_path):
    head = [{**BASE[0], "doc": "the id"}, BASE[1]]
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {A: rec(head)})
    findings, ctx = run_check(ws, "schemas")
    assert findings == []


def test_avro_field_added_without_default_breaks_backward(tmp_path):
    head = BASE + [{"name": "email", "type": "string"}]
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {A: rec(head)})
    findings, _ = run_check(ws, "schemas")
    assert rules_of(findings) == ["schemas.incompatible-change"]
    f = findings[0]
    assert f.severity.name == "HIGH" and f.title == "Avro change may break consumers"
    assert f.action == "Coordinate consumer upgrade or make change compatible"
    assert "User.email" in f.detail and "BACKWARD" in f.detail
    # ... but adding a field is fine FORWARD
    findings, _ = run_check(ws, "schemas", {"compatibility": "FORWARD"})
    assert findings == []


def test_avro_field_removed_without_default_breaks_forward(tmp_path):
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {A: rec(BASE[:1])})
    assert run_check(ws, "schemas", {"compatibility": "BACKWARD"})[0] == []
    findings, _ = run_check(ws, "schemas", {"compatibility": "FORWARD"})
    assert rules_of(findings) == ["schemas.incompatible-change"]
    assert "FORWARD" in findings[0].detail and "User.age" in findings[0].detail
    findings, _ = run_check(ws, "schemas", {"compatibility": "FULL"})
    assert len(high(findings)) == 1


@pytest.mark.parametrize(
    "old,new,ok",
    [
        ("int", "long", True), ("int", "double", True), ("long", "float", True),
        ("float", "double", True), ("string", "bytes", True), ("bytes", "string", True),
        ("long", "int", False), ("double", "float", False), ("string", "int", False),
    ],
)
def test_avro_promotions_backward(tmp_path, old, new, ok):
    ws = make_workspace(tmp_path, {A: rec([{"name": "v", "type": old}])},
                        {A: rec([{"name": "v", "type": new}])})
    findings, _ = run_check(ws, "schemas")
    assert (findings == []) is ok


def test_avro_union_handling(tmp_path):
    # writer union branch not readable by new reader: [null,string,int] -> [null,string]
    ws = make_workspace(tmp_path, {A: rec([{"name": "v", "type": ["null", "string", "int"]}])},
                        {A: rec([{"name": "v", "type": ["null", "string"]}])})
    findings, _ = run_check(ws, "schemas")
    assert "int" in findings[0].detail
    # widening a field into a union is backward compatible
    ws2 = make_workspace(tmp_path / "2", {A: rec([{"name": "v", "type": "string"}])},
                         {A: rec([{"name": "v", "type": ["null", "string"]}])})
    assert run_check(ws2, "schemas")[0] == []


def test_avro_enum_symbol_removed(tmp_path):
    def e(symbols, default=None):
        t = {"type": "enum", "name": "Status", "symbols": symbols}
        if default:
            t["default"] = default
        return rec([{"name": "s", "type": t}])

    ws = make_workspace(tmp_path, {A: e(["A", "B", "C"])}, {A: e(["A", "B"])})
    findings, _ = run_check(ws, "schemas")
    assert "C" in findings[0].detail
    ws2 = make_workspace(tmp_path / "2", {A: e(["A", "B", "C", "UNKNOWN"])},
                         {A: e(["A", "B", "UNKNOWN"], default="UNKNOWN")})
    assert run_check(ws2, "schemas")[0] == []


def test_avro_fixed_size_change(tmp_path):
    f = lambda n: rec([{"name": "h", "type": {"type": "fixed", "name": "Hash", "size": n}}])  # noqa: E731
    ws = make_workspace(tmp_path, {A: f(16)}, {A: f(32)})
    findings, _ = run_check(ws, "schemas")
    assert "fixed size changed from 16 to 32" in findings[0].detail


def test_avro_record_rename_needs_alias(tmp_path):
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {A: rec(BASE, name="Person")})
    findings, _ = run_check(ws, "schemas")
    assert rules_of(findings) == ["schemas.incompatible-change"]
    assert "renamed" in findings[0].detail
    ws2 = make_workspace(tmp_path / "2", {A: rec(BASE)},
                         {A: rec(BASE, name="Person", aliases=["com.acme.User"])})
    assert run_check(ws2, "schemas")[0] == []


def test_avro_nested_array_map(tmp_path):
    def s(t):
        addr = {"type": "record", "name": "Address", "fields": [{"name": "zip", "type": t}]}
        return rec([{"name": "addrs", "type": {"type": "array", "items": addr}},
                    {"name": "tags", "type": {"type": "map", "values": "string"}}])
    ws = make_workspace(tmp_path, {A: s("string")}, {A: s("int")})
    findings, _ = run_check(ws, "schemas")
    assert "User.addrs[].zip" in findings[0].detail


def test_avro_logical_type_change(tmp_path):
    ws = make_workspace(
        tmp_path,
        {A: rec([{"name": "t", "type": {"type": "long", "logicalType": "timestamp-millis"}}])},
        {A: rec([{"name": "t", "type": {"type": "long", "logicalType": "timestamp-micros"}}])},
    )
    findings, _ = run_check(ws, "schemas")
    assert rules_of(findings) == ["schemas.logical-type-changed"]
    assert findings[0].severity.name == "MEDIUM"


def test_avro_recursive_type(tmp_path):
    def node(extra):
        return rec([{"name": "value", "type": "int"},
                    {"name": "next", "type": ["null", "Node"], "default": None}, *extra], name="Node")
    ws = make_workspace(tmp_path, {A: node([])}, {A: node([{"name": "x", "type": "string"}])})
    findings, _ = run_check(ws, "schemas")
    assert len(findings) == 1 and "Node.x" in findings[0].detail


def test_avro_cross_file_reference(tmp_path):
    addr = lambda t: json.dumps({"type": "record", "name": "Address", "namespace": "com.acme",  # noqa: E731
                                 "fields": [{"name": "zip", "type": t}]})
    user = rec([{"name": "addr", "type": "Address"}])
    ws = make_workspace(tmp_path, {A: user, "schemas/address.avsc": addr("string")},
                        {"schemas/address.avsc": addr("int")})
    findings, _ = run_check(ws, "schemas")
    assert findings and "Address.zip" in findings[0].detail


def test_avro_multi_type_file_and_type_removed(tmp_path):
    a = {"type": "record", "name": "A", "fields": [{"name": "x", "type": "int"}]}
    b = {"type": "enum", "name": "B", "symbols": ["X"]}
    c = {"type": "record", "name": "C", "fields": []}
    ws = make_workspace(tmp_path, {A: json.dumps([a, b, c])}, {A: json.dumps([a, b])})
    findings, _ = run_check(ws, "schemas")
    assert rules_of(findings) == ["schemas.type-removed"]
    assert findings[0].severity.name == "HIGH"


def test_avro_deleted_added_and_moved(tmp_path):
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {A: None, "schemas/order.avsc": rec(BASE, name="Order")})
    findings, _ = run_check(ws, "schemas")
    assert rules_of(findings) == ["schemas.schema-added", "schemas.schema-deleted"]
    assert {f.rule: f.severity.name for f in findings} == {
        "schemas.schema-deleted": "HIGH", "schemas.schema-added": "INFO"}
    ws2 = make_workspace(tmp_path / "2", {A: rec(BASE)}, {A: None, "avro/user.avsc": rec(BASE)})
    assert run_check(ws2, "schemas")[0] == []


def test_avro_parse_errors(tmp_path):
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {A: "{not json"})
    findings, _ = run_check(ws, "schemas")
    assert rules_of(findings) == ["schemas.parse-error"]
    ws2 = make_workspace(tmp_path / "2", {A: rec(BASE)}, {A: json.dumps({"type": "record", "name": "X"})})
    assert rules_of(run_check(ws2, "schemas")[0]) == ["schemas.parse-error"]


def test_compatibility_none_and_transitive(tmp_path):
    ws = make_workspace(tmp_path, {A: rec(BASE)}, {A: rec(BASE + [{"name": "e", "type": "string"}])})
    findings, ctx = run_check(ws, "schemas", {"compatibility": "NONE"})
    assert findings == [] and "NONE" in ctx.summary
    findings, ctx = run_check(ws, "schemas", {"compatibility": "backward_transitive"})
    assert len(findings) == 1
    assert any("non-transitive" in n for n in ctx.notes)


def test_invalid_compatibility_rejected():
    from src.release_agent.config import parse_config

    with pytest.raises(ConfigError):
        parse_config({"project": "x", "schemas": {"compatibility": "SIDEWAYS"}})


def test_full_scan_parses_only(tmp_path):
    from src.release_agent.vcs import open_workspace

    (tmp_path / "p/schemas").mkdir(parents=True)
    (tmp_path / "p/schemas/a.avsc").write_text(rec(BASE))
    (tmp_path / "p/schemas/b.avsc").write_text("[")
    findings, ctx = run_check(open_workspace(tmp_path / "p"), "schemas")
    assert rules_of(findings) == ["schemas.parse-error"]
    assert any("No baseline" in n for n in ctx.notes)


# ----------------------------------------------------------------------------- Protobuf

P = "proto/order.proto"
PROTO = """
syntax = "proto3";
package acme.orders;
import "google/protobuf/timestamp.proto";
option java_package = "com.acme";
// comment with { braces }
/* block
   comment */
message Order {
  option (custom.opt) = { a: 1 b: "x;y" };
  string id = 1 [json_name = "orderId"];
  int32 quantity = 2;
  repeated string tags = 3;
  map<string, int64> counts = 4;
  Status status = 5;
  oneof payment { string card = 6; string iban = 7; }
  reserved 10, 12 to 15;
  reserved "legacy";
  message Line { string sku = 1; }
  enum Status { UNKNOWN = 0; OPEN = 1; CLOSED = 2; }
}
service Orders { rpc Get (Order) returns (Order) { option (x) = {}; } }
"""


def proto_rules(tmp_path, head, *, settings=None):
    ws = make_workspace(tmp_path, {P: PROTO}, {P: head})
    findings, ctx = run_check(ws, "schemas", settings or {"adapter": "protobuf"})
    return findings, ctx


def test_proto_compatible_addition(tmp_path):
    findings, ctx = proto_rules(tmp_path, PROTO.replace("int32 quantity = 2;", "int32 quantity = 2; string note = 8;"))
    assert findings == [] and ctx.summary == "Schema change is compatible"


def test_proto_field_removed_not_reserved(tmp_path):
    findings, _ = proto_rules(tmp_path, PROTO.replace("int32 quantity = 2;", ""))
    assert rules_of(findings) == ["schemas.field-number-not-reserved"]
    assert findings[0].severity.name == "MEDIUM"
    findings, _ = proto_rules(tmp_path / "2", PROTO.replace("int32 quantity = 2;", "reserved 2;"))
    assert findings == []


def test_proto_number_reused(tmp_path):
    findings, _ = proto_rules(tmp_path, PROTO.replace("int32 quantity = 2;", "bytes blob = 2;"))
    assert rules_of(findings) == ["schemas.field-number-reused"]


def test_proto_type_changes(tmp_path):
    f, _ = proto_rules(tmp_path, PROTO.replace("int32 quantity = 2;", "int64 quantity = 2;"))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.field-type-changed", "LOW")]
    f, _ = proto_rules(tmp_path / "2", PROTO.replace("int32 quantity = 2;", "sint32 quantity = 2;"))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.field-type-changed", "HIGH")]
    f, _ = proto_rules(tmp_path / "3", PROTO.replace("Status status = 5;", "int32 status = 5;"))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.field-type-changed", "LOW")]


def test_proto_rename_and_label(tmp_path):
    f, _ = proto_rules(tmp_path, PROTO.replace("int32 quantity = 2;", "int32 qty = 2;"))
    assert rules_of(f) == ["schemas.field-renamed"] and f[0].severity.name == "LOW"
    f, _ = proto_rules(tmp_path / "2", PROTO.replace("repeated string tags = 3;", "string tags = 3;"))
    assert rules_of(f) == ["schemas.field-label-changed"] and f[0].severity.name == "HIGH"


def test_proto_reserved_reused_and_oneof(tmp_path):
    f, _ = proto_rules(tmp_path, PROTO.replace("int32 quantity = 2;", "int32 quantity = 2; string x = 12;"))
    assert rules_of(f) == ["schemas.reserved-reused"]
    f, _ = proto_rules(tmp_path / "2", PROTO.replace("int32 quantity = 2;", "int32 quantity = 2; string legacy = 20;"))
    assert rules_of(f) == ["schemas.reserved-reused"]
    f, _ = proto_rules(tmp_path / "3", PROTO.replace("oneof payment { string card = 6; string iban = 7; }",
                                                     "string card = 6; oneof payment { string iban = 7; }"))
    assert rules_of(f) == ["schemas.oneof-changed"]


def test_proto2_required(tmp_path):
    p2 = 'syntax = "proto2"; package a; message M { optional string a = 1; required int32 b = 2; }'
    ws = make_workspace(tmp_path, {P: p2}, {P: p2.replace("optional string a", "required string a")})
    f, _ = run_check(ws, "schemas", "protobuf")
    assert rules_of(f) == ["schemas.required-added"]
    ws = make_workspace(tmp_path / "2", {P: p2}, {P: p2.replace("required int32 b = 2;", "")})
    f, _ = run_check(ws, "schemas", "protobuf")
    assert rules_of(f) == ["schemas.required-removed"]
    ws = make_workspace(tmp_path / "3", {P: p2}, {P: p2.replace("}", "required int64 c = 3; }")})
    f, _ = run_check(ws, "schemas", "protobuf")
    assert rules_of(f) == ["schemas.required-added"]


def test_proto_enum_changes(tmp_path):
    f, _ = proto_rules(tmp_path, PROTO.replace("CLOSED = 2;", ""))
    assert [(x.rule, x.severity.name) for x in f] == [("schemas.enum-value-removed", "MEDIUM")]
    f, _ = proto_rules(tmp_path / "2", PROTO.replace("CLOSED = 2;", "DONE = 2;"))
    assert rules_of(f) == ["schemas.enum-value-renamed"]
    f, _ = proto_rules(tmp_path / "3", PROTO.replace("CLOSED = 2;", "CLOSED = 3;"))
    assert rules_of(f) == ["schemas.enum-value-renumbered"]


def test_proto_message_removed(tmp_path):
    f, _ = proto_rules(tmp_path, PROTO.replace("message Line { string sku = 1; }", ""))
    assert rules_of(f) == ["schemas.type-removed"] and f[0].severity.name == "HIGH"


def test_proto_parse_error_and_none(tmp_path):
    f, _ = proto_rules(tmp_path, "message Broken { string a = ; }")
    assert rules_of(f) == ["schemas.parse-error"]
    f, _ = proto_rules(tmp_path / "2", PROTO.replace("int32 quantity = 2;", "bytes blob = 2;"),
                       settings={"adapter": "protobuf", "compatibility": "NONE"})
    assert f == []


# ----------------------------------------------------------------------------- JSON Schema

J = "schemas/order.schema.json"


def js(**kw):
    base = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {"id": {"type": "string"}, "qty": {"type": "integer", "minimum": 0},
                       "status": {"enum": ["open", "closed"]}},
        "required": ["id"],
    }
    base.update(kw)
    return json.dumps(base)


def jrun(tmp_path, base, head, compat="BACKWARD"):
    ws = make_workspace(tmp_path, {J: base}, {J: head})
    return run_check(ws, "schemas", {"adapter": "json-schema", "compatibility": compat})


def test_json_required_added(tmp_path):
    f, _ = jrun(tmp_path, js(), js(required=["id", "qty"]))
    assert rules_of(f) == ["schemas.required-added"] and f[0].severity.name == "HIGH"
    f, _ = jrun(tmp_path / "2", js(), js(required=["id", "qty"]), "FORWARD")
    assert f == []


def test_json_property_removed_closed(tmp_path):
    props = {"id": {"type": "string"}}
    f, _ = jrun(tmp_path, js(additionalProperties=False), js(additionalProperties=False, properties=props))
    assert "schemas.property-removed" in rules_of(f)
    f, _ = jrun(tmp_path / "2", js(), js(properties=props))
    assert f == []


def test_json_type_and_enum_and_ap(tmp_path):
    f, _ = jrun(tmp_path, js(), js(properties={"id": {"type": "string"}, "qty": {"type": "integer", "minimum": 0},
                                             "status": {"enum": ["open"]}}))
    assert rules_of(f) == ["schemas.enum-narrowed"]
    f, _ = jrun(tmp_path / "2", js(), js(additionalProperties=False))
    assert rules_of(f) == ["schemas.additional-properties-tightened"]
    f, _ = jrun(tmp_path / "3", js(properties={"id": {"type": ["string", "null"]}}),
                js(properties={"id": {"type": "string"}}))
    assert rules_of(f) == ["schemas.type-narrowed"]
    f, _ = jrun(tmp_path / "4", js(), js(properties={"id": {"type": "string"}, "qty": {"type": "integer", "minimum": 5},
                                                   "status": {"enum": ["open", "closed"]}}))
    assert rules_of(f) == ["schemas.constraint-tightened"]


def test_json_forward_widening(tmp_path):
    f, _ = jrun(tmp_path, js(additionalProperties=False),
                js(additionalProperties=False, properties={"id": {"type": "string"}, "qty": {"type": "integer", "minimum": 0},
                                                           "status": {"enum": ["open", "closed", "void"]},
                                                           "new": {"type": "string"}}), "FORWARD")
    assert rules_of(f) == ["schemas.enum-widened", "schemas.property-added-closed"]


def test_json_ref_resolution(tmp_path):
    def s(t):
        return json.dumps({"type": "object", "properties": {"addr": {"$ref": "#/$defs/Address"}},
                           "$defs": {"Address": {"type": "object", "properties": {"zip": {"type": t}}}}})
    f, _ = jrun(tmp_path, s(["string", "integer"]), s("string"))
    assert rules_of(f) == ["schemas.type-narrowed"]
    assert "$.addr.zip" in f[0].detail


def test_json_allof_and_bad_ref(tmp_path):
    base = json.dumps({"allOf": [{"$ref": "#/definitions/B"}], "definitions": {
        "B": {"type": "object", "properties": {"a": {"type": "string"}}}}})
    head = json.dumps({"allOf": [{"$ref": "#/definitions/B"}, {"required": ["a"]}], "definitions": {
        "B": {"type": "object", "properties": {"a": {"type": "string"}}}}})
    f, _ = jrun(tmp_path, base, head)
    assert rules_of(f) == ["schemas.required-added"]
    f, _ = jrun(tmp_path / "2", base, json.dumps({"$ref": "#/definitions/Missing", "type": "object"}))
    assert rules_of(f) == ["schemas.parse-error"]


def test_json_non_schema_ignored_and_parse_error(tmp_path):
    ws = make_workspace(tmp_path, {"schemas/example.json": '{"id": 1}'}, {"schemas/example.json": '{"id": 2}'})
    f, ctx = run_check(ws, "schemas", "json-schema")
    assert f == []
    f, _ = jrun(tmp_path / "2", js(), "{oops")
    assert rules_of(f) == ["schemas.parse-error"]
