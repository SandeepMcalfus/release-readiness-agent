"""util/*: HTTP client (urllib mocked, no network), XML, YAML, text and glob helpers."""

from __future__ import annotations

import io
import json
import urllib.error
import xml.etree.ElementTree as ET
from email.message import Message

import pytest
import yaml

from src.release_agent.errors import BackendError
from src.release_agent.util import http, paths, text, xmlutil, yamlutil

# ============================================================================ http


class _Resp:
    """Stand-in for the object urlopen() returns (a context manager)."""

    def __init__(self, status=200, body=b"", headers=None):
        self.status = status
        self._body = body
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _http_error(code, body=b"", headers=None):
    hdrs = Message()
    for k, v in (headers or {}).items():
        hdrs[k] = v
    return urllib.error.HTTPError("http://x", code, "err", hdrs, io.BytesIO(body))


@pytest.fixture
def fake_net(monkeypatch):
    """Script urlopen() outcomes; record requests and sleeps."""
    state = {"outcomes": [], "requests": [], "timeouts": [], "sleeps": []}

    def urlopen(req, timeout=None):
        state["requests"].append(req)
        state["timeouts"].append(timeout)
        outcome = state["outcomes"].pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(http.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(http.time, "sleep", lambda s: state["sleeps"].append(s))
    return state


def test_get_ok_returns_response_and_default_headers(fake_net):
    fake_net["outcomes"] = [_Resp(200, b'{"a": 1}', {"X-Thing": "v"})]
    r = http.request("get", "https://api.example/x", timeout=5)
    assert r.status == 200 and r.json() == {"a": 1} and r.headers["X-Thing"] == "v"
    req = fake_net["requests"][0]
    assert req.get_method() == "GET" and req.data is None
    assert req.get_header("Accept") == "application/json"
    assert req.get_header("User-agent") == "release-readiness-agent"
    assert fake_net["timeouts"] == [5]
    assert fake_net["sleeps"] == []


def test_params_are_encoded_skipping_none_and_appended(fake_net):
    fake_net["outcomes"] = [_Resp(), _Resp()]
    http.request("GET", "https://h/p", params={"a": "1 2", "b": None, "c": [1, 2]})
    assert fake_net["requests"][0].full_url == "https://h/p?a=1+2&c=1&c=2"
    http.request("GET", "https://h/p?x=1", params={"y": 2})
    assert fake_net["requests"][1].full_url == "https://h/p?x=1&y=2"


def test_empty_params_leave_url_unchanged(fake_net):
    fake_net["outcomes"] = [_Resp()]
    http.request("GET", "https://h/p", params={})
    assert fake_net["requests"][0].full_url == "https://h/p"


def test_json_body_sets_content_type_and_custom_headers_override(fake_net):
    fake_net["outcomes"] = [_Resp(201), _Resp(201)]
    http.request("POST", "https://h/p", json_body={"k": "v"}, headers={"Authorization": "Bearer t"})
    req = fake_net["requests"][0]
    assert req.get_method() == "POST" and json.loads(req.data) == {"k": "v"}
    assert req.get_header("Content-type") == "application/json"
    assert req.get_header("Authorization") == "Bearer t"
    http.request(
        "PUT", "https://h/p", json_body=[1], headers={"Content-Type": "text/plain", "Accept": "*/*"}
    )
    req = fake_net["requests"][1]
    assert req.get_header("Content-type") == "text/plain" and req.get_header("Accept") == "*/*"


def test_raw_data_body_is_sent_and_json_body_wins(fake_net):
    fake_net["outcomes"] = [_Resp(), _Resp()]
    http.request("POST", "https://h", data=b"raw")
    assert fake_net["requests"][0].data == b"raw"
    assert fake_net["requests"][0].get_header("Content-type") is None
    http.request("POST", "https://h", data=b"raw", json_body={"x": 1})
    assert json.loads(fake_net["requests"][1].data) == {"x": 1}


def test_json_body_false_like_values_are_still_sent(fake_net):
    fake_net["outcomes"] = [_Resp(), _Resp()]
    http.request("POST", "https://h", json_body={})
    assert fake_net["requests"][0].data == b"{}"
    http.request("POST", "https://h", json_body=0)
    assert fake_net["requests"][1].data == b"0"


@pytest.mark.parametrize("status", [200, 201, 202, 204])
def test_default_ok_statuses(fake_net, status):
    fake_net["outcomes"] = [_Resp(status)]
    assert http.request("GET", "https://h").status == status


def test_http_error_in_allow_statuses_is_returned(fake_net):
    fake_net["outcomes"] = [_http_error(404, b"missing", {"X": "1"})]
    r = http.request("GET", "https://h", allow_statuses=(404,))
    assert r.status == 404 and r.body == b"missing" and r.headers == {"X": "1"}


def test_custom_ok_statuses_reject_defaults(fake_net):
    fake_net["outcomes"] = [_Resp(200, b"nope")]
    with pytest.raises(BackendError) as ei:
        http.request("GET", "https://h", ok_statuses=(201,))
    assert ei.value.status == 200 and ei.value.retryable is False


def test_non_retryable_error_raises_immediately_with_snippet(fake_net):
    fake_net["outcomes"] = [_http_error(403, b"forbidden " + b"x" * 1000)]
    with pytest.raises(BackendError) as ei:
        http.request("GET", "https://user:pw@h/api?token=secret#frag")
    err = ei.value
    assert err.status == 403 and err.retryable is False and err.exit_code == 3
    msg = str(err)
    assert "HTTP 403" in msg and "forbidden" in msg
    assert "secret" not in msg and "pw" not in msg and "frag" not in msg
    assert "GET https://h/api ->" in msg
    assert len(msg) < 400  # body snippet capped at 300 bytes
    assert len(fake_net["requests"]) == 1 and fake_net["sleeps"] == []


def test_http_error_with_no_headers_or_body(fake_net):
    err = urllib.error.HTTPError("http://x", 418, "teapot", None, io.BytesIO(b""))
    fake_net["outcomes"] = [err]
    r = http.request("GET", "https://h", allow_statuses=(418,))
    assert r.status == 418 and r.headers == {} and r.body == b""


def test_non_utf8_error_body_is_replaced_not_raised(fake_net):
    fake_net["outcomes"] = [_http_error(400, b"\xff\xfebad")]
    with pytest.raises(BackendError, match="HTTP 400"):
        http.request("GET", "https://h")


@pytest.mark.parametrize("status", sorted(http.RETRYABLE))
def test_retryable_status_then_success(fake_net, status):
    fake_net["outcomes"] = [_http_error(status), _Resp(200, b"{}")]
    r = http.request("GET", "https://h", retries=2)
    assert r.status == 200 and len(fake_net["requests"]) == 2
    assert len(fake_net["sleeps"]) == 1


def test_retryable_status_exhausts_retries(fake_net):
    fake_net["outcomes"] = [_http_error(503, b"down")] * 4
    with pytest.raises(BackendError) as ei:
        http.request("GET", "https://h", retries=3)
    assert ei.value.status == 503 and ei.value.retryable is True
    assert len(fake_net["requests"]) == 4 and len(fake_net["sleeps"]) == 3


def test_retries_zero_means_single_attempt(fake_net):
    fake_net["outcomes"] = [_http_error(502)]
    with pytest.raises(BackendError):
        http.request("GET", "https://h", retries=0)
    assert len(fake_net["requests"]) == 1 and fake_net["sleeps"] == []


def test_retry_after_header_is_honoured(fake_net):
    fake_net["outcomes"] = [_http_error(429, headers={"Retry-After": "7"}), _Resp()]
    http.request("GET", "https://h")
    assert fake_net["sleeps"] == [7.0]


def test_lowercase_retry_after_header_is_honoured(fake_net):
    # Headers are copied into a plain (case-sensitive) dict, so the lowercase key is a fallback.
    fake_net["outcomes"] = [_http_error(503, headers={"retry-after": "4"}), _Resp()]
    http.request("GET", "https://h")
    assert fake_net["sleeps"] == [4.0]


@pytest.mark.parametrize(
    "exc",
    [
        urllib.error.URLError("dns failure"),
        TimeoutError("timed out"),
        ConnectionResetError("reset"),
        OSError("network unreachable"),
    ],
)
def test_transport_errors_retry_then_succeed(fake_net, exc):
    fake_net["outcomes"] = [exc, _Resp(200)]
    assert http.request("GET", "https://h", retries=1).status == 200
    assert len(fake_net["sleeps"]) == 1


def test_transport_errors_exhaust_retries_raise_retryable(fake_net):
    fake_net["outcomes"] = [TimeoutError("slow")] * 3
    with pytest.raises(BackendError) as ei:
        http.request("DELETE", "https://u:p@h/x?q=1", retries=2)
    err = ei.value
    assert err.retryable is True and err.status is None
    assert "DELETE https://h/x failed: slow" in str(err)
    assert isinstance(err.__cause__, TimeoutError)
    assert len(fake_net["requests"]) == 3 and len(fake_net["sleeps"]) == 2


def test_new_request_object_per_attempt(fake_net):
    fake_net["outcomes"] = [_http_error(500), _Resp()]
    http.request("POST", "https://h", json_body={"a": 1})
    a, b = fake_net["requests"]
    assert a is not b and a.data == b.data


def test_http_response_json_empty_and_unicode():
    assert http.HttpResponse(204, {}, b"").json() is None
    assert http.HttpResponse(200, {}, '{"n": "é"}'.encode()).json() == {"n": "é"}
    with pytest.raises(json.JSONDecodeError):
        http.HttpResponse(200, {}, b"not json").json()


def test_sleep_exponential_backoff_capped(monkeypatch):
    slept = []
    monkeypatch.setattr(http.time, "sleep", slept.append)
    monkeypatch.setattr(http.random, "random", lambda: 0.0)
    for attempt in (0, 1, 2, 3, 4, 10):
        http._sleep(attempt, None)
    assert slept == [1, 2, 4, 8, 10, 10]


def test_sleep_jitter_bounded(monkeypatch):
    slept = []
    monkeypatch.setattr(http.time, "sleep", slept.append)
    monkeypatch.setattr(http.random, "random", lambda: 1.0)
    http._sleep(0, None)
    assert slept == [pytest.approx(1.3)]


@pytest.mark.parametrize(
    "retry_after, expected",
    [("5", 5.0), ("0.5", 0.5), ("120", 30.0), ("Wed, 21 Oct 2015 07:28:00 GMT", 1.0), ("", 1.0)],
)
def test_sleep_retry_after(monkeypatch, retry_after, expected):
    slept = []
    monkeypatch.setattr(http.time, "sleep", slept.append)
    monkeypatch.setattr(http.random, "random", lambda: 0.0)
    http._sleep(0, retry_after)
    assert slept == [expected]


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://user:pass@host:8443/a/b?token=x#f", "https://host:8443/a/b"),
        ("https://tok@host/a", "https://host/a"),
        ("https://a@b@host/a", "https://host/a"),
        ("http://host/path", "http://host/path"),
        ("https://host", "https://host"),
    ],
)
def test_redact(url, expected):
    assert http._redact(url) == expected


# ============================================================================ xmlutil


def test_parse_basic_and_bom():
    assert xmlutil.parse("<a><b/></a>").tag == "a"
    assert xmlutil.parse("﻿<root/>").tag == "root"


def test_parse_with_encoding_declaration_falls_back_to_bytes():
    root = xmlutil.parse('<?xml version="1.0" encoding="UTF-8"?><r>é</r>')
    assert root.tag == "r" and root.text == "é"


@pytest.mark.parametrize("bad", [None, "", "<a>", "not xml", "<a></b>"])
def test_parse_errors_raise_xmlerror(bad):
    with pytest.raises(xmlutil.XmlError):
        xmlutil.parse(bad)


def test_xmlerror_is_valueerror():
    assert issubclass(xmlutil.XmlError, ValueError)


def test_parse_rejects_entity_declarations():
    evil = (
        '<?xml version="1.0"?><!DOCTYPE lol [<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;">]><r>&lol2;</r>'
    )
    with pytest.raises(Exception):  # XmlError (stdlib path) or defusedxml's EntitiesForbidden
        xmlutil.parse(evil)


def test_parse_allows_plain_doctype():
    assert xmlutil.parse("<!DOCTYPE html><html><body/></html>").tag == "html"


@pytest.mark.parametrize(
    "tag, expected",
    [
        ("{http://ns}item", "item"),
        ("pfx:item", "item"),
        ("item", "item"),
        ("", ""),
        (None, ""),
        (ET.Comment, ""),  # comment nodes have a callable tag
    ],
)
def test_local(tag, expected):
    assert xmlutil.local(tag) == expected


def test_attr_namespace_agnostic():
    root = xmlutil.parse('<r xmlns:x="urn:x" id="1" x:name="nm"/>')
    assert xmlutil.attr(root, "id") == "1"
    assert xmlutil.attr(root, "name") == "nm"
    assert xmlutil.attr(root, "missing") is None
    assert xmlutil.attr(root, "missing", "dflt") == "dflt"


def test_children_iter_local_and_text_of():
    root = xmlutil.parse('<r xmlns="urn:a"><c>one</c><d><c>two<e>!</e></c></d><c/></r>')
    assert [xmlutil.text_of(c) for c in xmlutil.children(root, "c")] == ["one", ""]
    assert len(list(xmlutil.iter_local(root, "c"))) == 3
    assert list(xmlutil.iter_local(root, "r")) == [root]  # includes the element itself
    assert xmlutil.text_of(root.find("{urn:a}d")) == "two!"
    assert xmlutil.text_of(None) == ""
    assert xmlutil.children(root, "zzz") == []


# ============================================================================ yamlutil


def test_load_documents_multi_doc_and_skips_empty():
    docs = yamlutil.load_documents("a: 1\n---\n---\nb: 2\n")
    assert docs == [{"a": 1}, {"b": 2}]
    assert yamlutil.load_documents(None) == []
    assert yamlutil.load_documents("") == []


def test_duplicate_keys_last_wins():
    assert yamlutil.load_one("a: 1\na: 2\n") == {"a": 2}


def test_unhashable_key_does_not_crash():
    data = yamlutil.load_one("? [a, b]\n: v\n")
    assert list(data.values()) == ["v"] and isinstance(next(iter(data)), str)


@pytest.mark.xfail(
    reason="_construct_mapping stringifies a sequence key before PyYAML fills it (deep=False), "
    "so every list key becomes '[]' and distinct keys collide",
    strict=True,
)
def test_unhashable_key_keeps_its_content():
    data = yamlutil.load_one("? [a, b]\n: v1\n? [c]\n: v2\n")
    assert data == {"['a', 'b']": "v1", "['c']": "v2"}


def test_custom_tags_are_stripped():
    data = yamlutil.load_one(
        "a: !Ref Foo\nb: !GetAZs [x, y]\nc: !Sub {k: v}\nd: !!python/name:os.system ''\n"
    )
    assert data["a"] == "Foo" and data["b"] == ["x", "y"] and data["c"] == {"k": "v"}
    assert data["d"] == ""  # unsafe python tags never execute


def test_merge_keys_are_flattened():
    data = yamlutil.load_one("base: &b {x: 1, y: 2}\nchild:\n  <<: *b\n  y: 3\n")
    assert data["child"] == {"x": 1, "y": 3}


def test_templates_are_tolerated():
    text = (
        "{{- if .Values.enabled }}\n"
        "image: {{ .Values.image }}\n"
        "name: app-{{ .Release.Name }}\n"
        "{{- end }}\n"
    )
    data = yamlutil.load_one(text)
    assert data["image"].startswith(yamlutil.TEMPLATE_PLACEHOLDER)
    assert data["name"].startswith("app-" + yamlutil.TEMPLATE_PLACEHOLDER)


def test_templates_not_tolerated_raises():
    with pytest.raises(yaml.YAMLError):
        yamlutil.load_documents("a: {{ .x }}: y\n", tolerate_templates=False)


def test_invalid_yaml_raises():
    with pytest.raises(yaml.YAMLError):
        yamlutil.load_documents("a: [unclosed\n")


def test_load_one_empty_returns_none():
    assert yamlutil.load_one("# only a comment\n") is None


def test_detemplate_mapping_and_control_lines():
    text = "{{- range .Values.x }}\nk: {{ .a }} and {{ .b }}\n{{ end }}\nz: {{ .c }}\n"
    out, mapping = yamlutil.detemplate(text)
    lines = out.splitlines()
    assert lines == ["k: __TPL__0__ and __TPL__1__", "z: __TPL__2__"]
    assert mapping == {"__TPL__0__": "{{ .a }}", "__TPL__1__": "{{ .b }}", "__TPL__2__": "{{ .c }}"}


def test_detemplate_keeps_template_comments_out():
    out, _ = yamlutil.detemplate("{{/* a comment */}}\nk: v\n")
    assert out == "k: v"


def test_flatten():
    data = {"a": {"b": 1, "c": {}}, "l": [1, {"x": 2}], "e": []}
    assert yamlutil.flatten(data) == {"a.b": 1, "a.c": {}, "l": [1, {"x": 2}], "e": []}
    assert yamlutil.flatten(data, list_index=True) == {
        "a.b": 1,
        "a.c": {},
        "l[0]": 1,
        "l[1].x": 2,
        "e": [],
    }
    assert yamlutil.flatten({}) == {}
    assert yamlutil.flatten(5, "k") == {"k": 5}
    assert yamlutil.flatten({1: "int-key"}) == {"1": "int-key"}


@pytest.mark.parametrize(
    "path, expected",
    [
        ("a.b", 1),
        ("l.1.x", 2),
        ("l.5", "D"),
        ("l.x", "D"),
        ("a.zz", "D"),
        ("a.b.c", "D"),
    ],
)
def test_get_path(path, expected):
    data = {"a": {"b": 1}, "l": [0, {"x": 2}]}
    assert yamlutil.get_path(data, path, "D") == expected


def test_deep_merge_helm_semantics():
    base = {"a": {"x": 1, "y": 2}, "b": [1], "c": 3, "keep": True}
    override = {"a": {"y": 20, "z": 30}, "b": [2], "c": None, "new": "n"}
    out = yamlutil.deep_merge(base, override)
    assert out == {"a": {"x": 1, "y": 20, "z": 30}, "b": [2], "keep": True, "new": "n"}
    assert base == {"a": {"x": 1, "y": 2}, "b": [1], "c": 3, "keep": True}  # not mutated
    assert yamlutil.deep_merge({"a": 1}, "scalar") == "scalar"
    assert yamlutil.deep_merge("x", {"a": 1}) == {"a": 1}


def test_dump_keeps_order_and_unicode():
    s = yamlutil.dump({"z": 1, "a": {"é": [1, 2]}})
    assert s.index("z:") < s.index("a:")
    assert "é" in s and "- 1" in s
    assert yamlutil.load_one(s) == {"z": 1, "a": {"é": [1, 2]}}


# ============================================================================ text


@pytest.mark.parametrize(
    "haystack, needle, start, expected",
    [
        ("a\nb\nc", "c", 0, 3),
        ("abc", "a", 0, 1),
        ("x\nx\n", "x", 1, 2),
        ("abc", "zz", 0, None),
        ("", "a", 0, None),
        (None, "a", 0, None),
        ("abc", "", 0, None),
        ("abc", None, 0, None),
    ],
)
def test_find_line(haystack, needle, start, expected):
    assert text.find_line(haystack, needle, start=start) == expected


def test_line_of_offset():
    assert text.line_of_offset("a\nb\nc", 0) == 1
    assert text.line_of_offset("a\nb\nc", 2) == 2
    assert text.line_of_offset("a\nb\nc", 4) == 3
    assert text.line_of_offset("a\nb", -5) == 1


def test_decode_bytes():
    assert text.decode_bytes(b"plain") == "plain"
    assert text.decode_bytes("﻿bom".encode()) == "bom"
    assert text.decode_bytes("é".encode()) == "é"
    assert text.decode_bytes(b"caf\xe9") == "café"  # latin-1 fallback
    assert text.decode_bytes(b"bin\x00ary") is None
    assert text.decode_bytes(b"x" * 9000 + b"\x00") == "x" * 9000 + "\x00"  # NUL past 8 KiB


def test_compile_patterns_and_first_match():
    pats = text.compile_patterns(["Drop", "/^alter\\s+table/", "a.b", "/"])
    assert text.first_match(pats, "DROP TABLE x") == "Drop"
    assert text.first_match(pats, None, "ALTER  TABLE t") == "^alter\\s+table"
    assert text.first_match(pats, "axb") is None  # plain words are escaped
    assert text.first_match(pats, "a.b") == "a\\.b"
    assert text.first_match(pats, "path/x") == "/"  # single "/" is a literal
    assert text.compile_patterns(None) == []
    assert text.compile_patterns([1])[0].search("x1y")
    cs = text.compile_patterns(["abc"], flags=0)
    assert text.first_match(cs, "ABC") is None
    assert text.first_match([], "anything") is None


def test_strip_sql_comments():
    sql = "SELECT 1 -- trailing\n/* block\n comment */ FROM t; -- end"
    out = text.strip_sql_comments(sql)
    assert "trailing" not in out and "block" not in out and "end" not in out
    assert "SELECT 1" in out and "FROM t;" in out


def test_truncate():
    assert text.truncate("  short  ") == "short"
    assert text.truncate("abcdef", 4) == "abc…"
    assert len(text.truncate("x" * 500)) == 200
    assert text.truncate("abcd", 4) == "abcd"


# ============================================================================ paths


@pytest.mark.parametrize(
    "raw, expected",
    [("./a/b", "a/b"), ("././a", "a"), ("/abs/x", "abs/x"), ("a\\b\\c", "a/b/c"), ("a", "a")],
)
def test_normalize(raw, expected):
    assert paths.normalize(raw) == expected


@pytest.mark.parametrize(
    "pattern, path, expected",
    [
        ("*.sql", "db/x/1.sql", True),  # no slash -> any depth
        ("db/*.sql", "db/x/1.sql", False),
        ("db/**/*.sql", "db/x/y/1.sql", True),
        ("db/**/*.sql", "db/1.sql", True),
        ("db/**", "db/a/b", True),
        ("db/?.sql", "db/1.sql", True),
        ("db/?.sql", "db/10.sql", False),
        ("db/[0-9].sql", "db/5.sql", True),
        ("db/[!0-9].sql", "db/5.sql", False),
        ("db/[!0-9].sql", "db/a.sql", True),
        ("db/{a,b}.sql", "db/b.sql", True),
        ("db/{a,b}.sql", "db/c.sql", False),
        ("db/{a,{b,c}*}.sql", "db/cat.sql", True),
        ("db/[abc.sql", "db/[abc.sql", True),  # unbalanced [ is literal
        ("db/{a,b.sql", "db/{a,b.sql", True),  # unbalanced { is literal
        ("db/a+b.sql", "db/a+b.sql", True),  # regex metachars escaped
        ("./db/*.sql", "db\\1.sql", True),
    ],
)
def test_glob_match(pattern, path, expected):
    assert paths.glob_match(pattern, path) is expected


def test_match_any_and_filter_paths():
    assert paths.match_any(["*.yaml", "*.yml"], "a/b.yml")
    assert not paths.match_any(["*.yaml"], "a/b.json")
    assert not paths.match_any([], "anything")
    files = ["./a/x.sql", "a/y.txt", "b/z.sql", "b/skip/w.sql"]
    assert paths.filter_paths(files, ["*.sql"]) == ["a/x.sql", "b/z.sql", "b/skip/w.sql"]
    assert paths.filter_paths(files, ["*.sql"], ["b/skip/**"]) == ["a/x.sql", "b/z.sql"]
    assert paths.filter_paths(files, []) == ["a/x.sql", "a/y.txt", "b/z.sql", "b/skip/w.sql"]
    assert paths.filter_paths(files, [], ["*.txt"]) == ["a/x.sql", "b/z.sql", "b/skip/w.sql"]
