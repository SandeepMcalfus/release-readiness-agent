"""Change mode: error paths and edge cases for templating, template validation, step actions,
per-repo fact detection and the runner."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from src.release_agent.change import (
    ChangeRunner,
    ChangeSettings,
    apply_step,
    detect_facts,
    load_template,
)
from src.release_agent.change import runner as runner_mod
from src.release_agent.change.actions import StepError, _scalar_yaml, safe_path, yaml_set_text
from src.release_agent.change.runner import ChangeSummary, TargetResult, _render_markdown
from src.release_agent.change.template import parse_template
from src.release_agent.change.templating import evaluate, render, render_any, render_str
from src.release_agent.errors import ReleaseAgentError, TemplateError
from src.release_agent.hosts.base import PullRequest
from tests.conftest import RepoBuilder, git

# ---------------------------------------------------------------------------- helpers


def base_tpl(targets, steps, **extra) -> dict:
    return {"id": "TS-1", "title": "Change", "targets": targets, "steps": steps, **extra}


def tpl_from(tmp_path: Path, data: dict):
    p = tmp_path / "tpl" / "change.yaml"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return load_template(p)


def make_repo(tmp_path: Path, name: str, files: dict[str, str]) -> RepoBuilder:
    r = RepoBuilder(tmp_path / name)
    r.commit(files, "init")
    return r


def add_origin(tmp_path: Path, r: RepoBuilder, name: str = "origin.git") -> Path:
    bare = tmp_path / name
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    git(r.root, "remote", "add", "origin", str(bare))
    git(r.root, "push", "-q", "-u", "origin", "main")
    return bare


def settings(tmp_path: Path, **kw) -> ChangeSettings:
    kw.setdefault("workspace_dir", str(tmp_path / "ws"))
    return ChangeSettings(**kw)


def apply(
    tmp_path: Path,
    action: str,
    variables: dict | None = None,
    *,
    allow_commands=True,
    step_extra: dict | None = None,
    **params,
):
    """Parse a one-step template and apply it in tmp_path/'r'."""
    root = tmp_path / "r"
    root.mkdir(exist_ok=True)
    raw = base_tpl(
        [{"path": "."}],
        [{"action": action, **params, **(step_extra or {})}],
        allow_commands=allow_commands,
    )
    tpl = parse_template(raw, base_dir=tmp_path)
    return apply_step(tpl.steps[0], root, variables or {}, tpl), root, tpl


def write(root: Path, rel: str, text: str | bytes) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------- templating


@pytest.mark.parametrize(
    "expr,expected",
    [
        ("missing | default(true)", True),
        ("missing | default(FALSE)", False),
        ("missing | default(none)", ""),
        ("missing | default(null)", ""),
        ("missing | default()", ""),
        ("missing | default(-42)", -42),
        ("missing | default(3.5)", 3.5),
        ('missing | default("dq")', "dq"),
        ("empty | default('x')", "x"),
        ("nothing | default('y')", "y"),
        ("'a|b' | upper", "A|B"),
        ("name | kebab", "order-audit-log"),
        ("name | snake", "order_audit_log"),
        ("name | camel", "orderAuditLog"),
        ("name | pascal", "OrderAuditLog"),
        ("'  pad ' | trim", "pad"),
        ("'hello world' | title", "Hello World"),
        ("'HTTPServer' | kebab", "http-server"),
        ("'' | camel", ""),
        ("n.deep.key", 7),
    ],
)
def test_evaluate_literals_and_filters(expr, expected):
    v = {"name": "OrderAudit log", "empty": "", "nothing": None, "n": {"deep": {"key": 7}}}
    assert evaluate(expr, v) == expected


@pytest.mark.parametrize(
    "expr,needle",
    [
        ("", "empty expression"),
        ("| upper", "empty expression"),
        ("name | 9bad", "invalid filter"),
        ("name | upper(1)", "takes no argument"),
        ("name | default(bare)", "filter argument must be a quoted string or number"),
        ("missing | upper", "undefined variable 'missing'"),
        ("'unterminated", "unterminated string"),
        ("a + b", "unsupported expression"),
    ],
)
def test_evaluate_errors(expr, needle):
    with pytest.raises(TemplateError, match=needle):
        evaluate(expr, {"name": "x", "_private": 1})


def test_undefined_lists_only_public_known_vars():
    with pytest.raises(TemplateError) as e:
        evaluate("nope", {"b": 1, "a": 2, "_hidden": 3})
    assert "Known variables: a, b" in str(e.value)
    with pytest.raises(TemplateError, match=r"Known variables: \(none\)"):
        evaluate("nope", {})


def test_default_argument_validated_even_when_unused():
    with pytest.raises(TemplateError, match="filter argument"):
        evaluate("x | default(oops)", {"x": "set"})


def test_render_type_preservation_and_bools():
    v = {"flag": True, "n": 3, "off": False}
    assert render("{{ flag }}", v) is True
    assert render("{{ n }}", v) == 3
    assert render("on={{ flag }} off={{ off }} n={{ n }}", v) == "on=true off=false n=3"
    assert render(5, v) == 5 and render("plain", v) == "plain"
    assert render_str("{{ flag }}", v) == "true" and render_str("{{ off }}", v) == "false"
    assert render_str(None, v) == "" and render_str("{{ n }}", v) == "3"


def test_render_any_renders_keys_and_nested_values():
    v = {"k": "key", "val": 1}
    assert render_any({"{{ k }}": ["{{ val }}", {"x": "{{ k }}-y"}], "n": None}, v) == {
        "key": [1, {"x": "key-y"}],
        "n": None,
    }
    assert render_any(3.0, v) == 3.0


# ---------------------------------------------------------------------------- template loading


@pytest.mark.parametrize(
    "mutate,needle",
    [
        (lambda d: d.update(title=""), "'title' \\(string\\) is required"),
        (lambda d: d.update(id="  "), "'id' is required"),
        (lambda d: d.update(pr=["x"]), "'pr' must be a mapping"),
        (lambda d: d.update(pr={"titel": "x"}), "did you mean 'title'"),
        (lambda d: d.update(pr={"draft": "yes"}), "'draft' must be true or false"),
        (lambda d: d.update(pr={"labels": {"a": 1}}), "'labels' must be a string or list"),
        (lambda d: d.update(pr={"reviewers": [["x"]]}), "'reviewers' must be a string or list"),
        (lambda d: d.update(host=3), "'host' must be a mapping"),
        (lambda d: d.update(host={"kind": "github", "token": "x"}), "unknown key\\(s\\) 'token'"),
        (lambda d: d.update(variables=["a"]), "'variables' must be a mapping"),
        (lambda d: d.update(commit_no_verify="no"), "'commit_no_verify' must be true or false"),
        (lambda d: d.update(allow_commands=1), "'allow_commands' must be true or false"),
        (lambda d: d.update(targets="repo"), "'targets' must be a list"),
        (lambda d: d.update(targets=[3]), "must be a URL/path string or a mapping"),
        (lambda d: d.update(targets=[{"name": "x"}]), "exactly one of 'repo'"),
        (lambda d: d.update(targets=[{"repo": ["x"]}]), "'repo' must be a string"),
        (lambda d: d.update(targets=[{"path": "a", "name": "-bad"}]), "must be alphanumeric"),
        (lambda d: d.update(targets=[{"path": "a", "vars": ["x"]}]), "'vars' must be a mapping"),
        (lambda d: d.update(targets=[{"path": "a", "branch": "x"}]), "unknown key\\(s\\) 'branch'"),
        (lambda d: d.update(targets_file="nope.txt", targets=None), "targets_file not found"),
        (lambda d: d.update(steps="x"), "'steps' must be a non-empty list"),
        (lambda d: d.update(steps=["create_file"]), "each step needs an 'action'"),
        (lambda d: d.update(steps=[{"action": "zzzzz"}]), "unknown action 'zzzzz'\\. Available"),
        (
            lambda d: d.update(steps=[{"action": "replace", "files": "*"}]),
            "replace needs pattern, replacement",
        ),
        (
            lambda d: d.update(steps=[{"action": "append", "file": "a", "text": "b", "foo": 1}]),
            "unknown key\\(s\\) 'foo'",
        ),
        (
            lambda d: d.update(
                steps=[
                    {
                        "action": "replace",
                        "files": "*",
                        "pattern": "a",
                        "replacement": "b",
                        "count": -1,
                    }
                ]
            ),
            "'count' must be a non-negative integer",
        ),
        (
            lambda d: d.update(
                steps=[
                    {
                        "action": "replace",
                        "files": "*",
                        "pattern": "a",
                        "replacement": "b",
                        "count": "2",
                    }
                ]
            ),
            "'count' must be a non-negative integer",
        ),
        (
            lambda d: d.update(
                steps=[{"action": "run", "command": "x", "timeout": 0}], allow_commands=True
            ),
            "'timeout' must be a positive number",
        ),
        (
            lambda d: d.update(
                steps=[{"action": "run", "command": "x", "timeout": "5"}], allow_commands=True
            ),
            "'timeout' must be a positive number",
        ),
        (
            lambda d: d.update(
                steps=[
                    {
                        "action": "replace",
                        "files": "*",
                        "pattern": "a",
                        "replacement": "b",
                        "flags": ["verbose"],
                    }
                ]
            ),
            "unknown regex flag",
        ),
        (
            lambda d: d.update(
                steps=[{"action": "insert_after", "file": "f", "anchor": "(", "text": "x"}]
            ),
            "invalid anchor regex",
        ),
        (
            lambda d: d.update(
                steps=[{"action": "append", "file": "f", "text": "x", "once": "yes"}]
            ),
            "'once' must be true or false",
        ),
        (
            lambda d: d.update(
                steps=[{"action": "append", "file": "f", "text": "x", "optional": 1}]
            ),
            "'optional' must be true or false",
        ),
        (
            lambda d: d.update(
                steps=[{"action": "append", "file": "f", "text": "x", "unless": {}}]
            ),
            "'unless' must be a non-empty mapping",
        ),
        (lambda d: d.update(detect=["x"]), "'detect' must be a mapping"),
        (
            lambda d: d.update(detect={"1bad": {"files": "*", "regex": "x"}}),
            "fact names must be identifiers",
        ),
        (lambda d: d.update(detect={"v": "x"}), "detect.v: must be a mapping"),
        (
            lambda d: d.update(detect={"v": {"files": "*", "regex": "x", "grp": 1}}),
            "did you mean 'group'",
        ),
        (lambda d: d.update(detect={"v": {"files": "*"}}), "needs 'files' and 'regex'"),
        (lambda d: d.update(detect={"v": {"files": "*", "regex": "("}}), "invalid regex"),
        (
            lambda d: d.update(detect={"v": {"files": "*", "regex": "(a)", "group": 2}}),
            "regex has 1 group\\(s\\); group 2 does not exist",
        ),
        (
            lambda d: d.update(detect={"v": {"files": {"a": 1}, "regex": "a"}}),
            "'files' must be a string or list",
        ),
    ],
)
def test_template_validation_errors(tmp_path, mutate, needle):
    d = base_tpl([{"path": "a"}], [{"action": "create_file", "path": "x", "content": "y"}])
    mutate(d)
    with pytest.raises(TemplateError, match=needle):
        tpl_from(tmp_path, d)


def test_load_template_input_errors(tmp_path):
    with pytest.raises(TemplateError, match="no change template given"):
        load_template()
    with pytest.raises(TemplateError, match="change template not found"):
        load_template(tmp_path / "nope.yaml")
    with pytest.raises(TemplateError, match="^template: invalid YAML"):
        load_template(text="id: [")
    with pytest.raises(TemplateError, match="top level must be a mapping"):
        load_template(text="- a\n")


def test_template_defaults_host_string_and_to_dict(tmp_path):
    tpl = load_template(
        text=yaml.safe_dump(
            base_tpl(
                [
                    "git@github.com:acme/orders.git",
                    "https://gitlab.com/acme/pay.git/",
                    "./local/svc",
                ],
                [
                    {
                        "action": "replace",
                        "files": "*",
                        "pattern": "{{ x }}(",
                        "replacement": "y",
                        "flags": "IgnoreCase",
                    },
                    {"action": "insert_before", "file": "f", "anchor": "{{ a }}", "text": "t"},
                ],
                host="gitlab",
                on_risk="Open-Draft",
                base_branch="develop",
                detect={
                    "jv": {
                        "files": "pom.xml",
                        "regex": "java",
                        "flags": ["ignorecase", "dotall", "x"],
                    }
                },
            )
        ),
        base_dir=tmp_path,
    )
    assert tpl.host_kind == "gitlab" and tpl.host_api_url is None
    assert tpl.on_risk == "open_draft" and tpl.base_branch == "develop"
    assert [t.name for t in tpl.targets] == ["orders", "pay", "svc"]
    assert tpl.targets[0].repo and tpl.targets[2].path == str((tmp_path / "local/svc").resolve())
    assert tpl.steps[0].params["flags"] == ["IgnoreCase"]
    # templated regexes are validated only after rendering
    assert tpl.steps[0].params["pattern"] == "{{ x }}("
    assert tpl.detect[0].group == 0  # no groups -> whole match
    d = tpl.to_dict()
    assert d["id"] == "TS-1" and d["targets"][1] == {
        "name": "pay",
        "source": "https://gitlab.com/acme/pay.git/",
    }
    assert d["steps"][1] == {"action": "insert_before", "name": ""} and d["source"] is None
    assert tpl.steps[1].label == "step 2 (insert_before)"


def test_targets_file_yaml_mapping_and_non_list(tmp_path):
    (tmp_path / "t.yaml").write_text(
        "targets:\n  - repo: https://h/x/a.git\n  - path: b\n    name: bee\n"
    )
    tpl = load_template(
        text=yaml.safe_dump(
            base_tpl(None, [{"action": "append", "file": "f", "text": "x"}], targets_file="t.yaml")
        ),
        base_dir=tmp_path,
    )
    assert [t.name for t in tpl.targets] == ["a", "bee"]
    (tmp_path / "bad.yml").write_text("just: {a: 1}\n")
    (tmp_path / "bad2.yml").write_text("a string\n")
    with pytest.raises(TemplateError, match="no targets"):
        load_template(
            text=yaml.safe_dump(
                base_tpl(
                    None, [{"action": "append", "file": "f", "text": "x"}], targets_file="bad.yml"
                )
            ),
            base_dir=tmp_path,
        )
    with pytest.raises(TemplateError, match="must contain a list of targets"):
        load_template(
            text=yaml.safe_dump(
                base_tpl(
                    None, [{"action": "append", "file": "f", "text": "x"}], targets_file="bad2.yml"
                )
            ),
            base_dir=tmp_path,
        )


def test_target_default_names(tmp_path):
    tpl = load_template(
        text=yaml.safe_dump(
            base_tpl(
                ["ssh://git@h:22/team/.hidden.git", "https://h/x/my repo"],
                [{"action": "append", "file": "f", "text": "x"}],
            )
        ),
        base_dir=tmp_path,
    )
    assert [t.name for t in tpl.targets] == ["hidden", "my-repo"]


# ---------------------------------------------------------------------------- safe_path


def test_safe_path_rejects_empty_and_windows_absolute(tmp_path):
    with pytest.raises(StepError, match="empty path"):
        safe_path(tmp_path, "  ", "w")
    with pytest.raises(StepError, match="absolute paths"):
        safe_path(tmp_path, "C:\\x\\y", "w")
    assert safe_path(tmp_path, "./a/./b", "w") == tmp_path / "a" / "b"
    assert safe_path(tmp_path, ".", "w") == tmp_path


# ---------------------------------------------------------------------------- create_file


def test_create_file_os_error_fails_or_warns(tmp_path):
    root = tmp_path / "r"
    write(root, "blocker", "i am a file\n")
    out, _, _ = apply(tmp_path, "create_file", path="blocker/child.txt", content="x")
    assert out.status == "failed" and out.message.startswith("step 1 (create_file): ")
    out, _, _ = apply(
        tmp_path,
        "create_file",
        path="blocker/child.txt",
        content="x",
        step_extra={"optional": True},
    )
    assert out.status == "warning"


def test_create_file_over_directory_and_missing_content_file(tmp_path):
    root = tmp_path / "r"
    (root / "dir").mkdir(parents=True)
    out, _, _ = apply(tmp_path, "create_file", path="dir", content="x")
    assert out.status == "failed" and "is a directory" in out.message
    out, _, _ = apply(tmp_path, "create_file", path="a.txt", content_file="templates/missing.txt")
    assert out.status == "failed" and "content_file not found" in out.message


def test_create_file_structured_content_and_absolute_content_file(tmp_path):
    out, root, _ = apply(tmp_path, "create_file", path="cfg.yaml", content={"a": {"b": [1, 2]}})
    assert out.status == "applied" and yaml.safe_load((root / "cfg.yaml").read_text()) == {
        "a": {"b": [1, 2]}
    }
    src = write(tmp_path, "abs/body.txt", "hello {{ who }}\n")
    out, root, _ = apply(
        tmp_path, "create_file", {"who": "world"}, path="hi.txt", content_file=str(src)
    )
    assert out.status == "applied" and (root / "hi.txt").read_text() == "hello world\n"


# ---------------------------------------------------------------------------- replace


def test_replace_skips_binary_symlinks_and_vendor_dirs(tmp_path):
    root = tmp_path / "r"
    write(root, "a.txt", "foo\n")
    write(root, "bin.dat", b"\xff\xfefoo\x00")
    write(root, "node_modules/x.txt", "foo\n")
    write(root, "target/y.txt", "foo\n")
    os.symlink(root / "a.txt", root / "link.txt")
    out, _, _ = apply(tmp_path, "replace", files="**", pattern="foo", replacement="bar")
    assert out.status == "applied" and out.files == ["a.txt"] and out.message == "1 match(es)"
    assert (root / "node_modules/x.txt").read_text() == "foo\n"
    assert (root / "bin.dat").read_bytes() == b"\xff\xfefoo\x00"


def test_replace_flags_count_and_no_matches(tmp_path):
    root = tmp_path / "r"
    write(root, "a.txt", "Foo foo FOO\n<a\nb>\n")
    out, _, _ = apply(
        tmp_path,
        "replace",
        files=["a.txt"],
        pattern="foo",
        replacement="x",
        flags=["ignorecase"],
        count=2,
    )
    assert (root / "a.txt").read_text().startswith("x x FOO")
    out, _, _ = apply(
        tmp_path,
        "replace",
        files="a.txt",
        pattern="<a.b>",
        replacement="ab",
        flags=["dotall", "multiline"],
    )
    assert out.status == "applied" and "ab" in (root / "a.txt").read_text()
    out, _, _ = apply(tmp_path, "replace", files="a.txt", pattern="zzz", replacement="y")
    assert out.status == "unchanged" and out.message == "no matches"


def test_replace_rendered_bad_regex_and_bad_replacement(tmp_path):
    root = tmp_path / "r"
    write(root, "a.txt", "foo\n")
    out, _, _ = apply(
        tmp_path, "replace", {"p": "("}, files="a.txt", pattern="{{ p }}", replacement="x"
    )
    assert out.status == "failed" and "invalid regex" in out.message
    out, _, _ = apply(tmp_path, "replace", files="a.txt", pattern="(foo)", replacement="\\9")
    assert out.status == "failed" and "bad replacement" in out.message
    assert (root / "a.txt").read_text() == "foo\n"


def test_replace_matching_but_identical_is_unchanged(tmp_path):
    root = tmp_path / "r"
    write(root, "a.txt", "foo\n")
    out, _, _ = apply(
        tmp_path, "replace", files="a.txt", pattern="foo", replacement="foo", required=True
    )
    assert out.status == "unchanged" and out.message == "1 match(es)"


# ---------------------------------------------------------------------------- insert


def test_insert_multiline_anchor_falls_back_to_whole_text(tmp_path):
    root = tmp_path / "r"
    write(root, "f.txt", "a\nstart\nend\nz")
    out, _, _ = apply(tmp_path, "insert_after", file="f.txt", anchor="start\\nend", text="NEW")
    assert out.status == "applied" and (root / "f.txt").read_text() == "a\nstart\nend\nNEW\nz"
    write(root, "g.txt", "a\nstart\nend\nz\n")
    out, _, _ = apply(tmp_path, "insert_before", file="g.txt", anchor="start\\nend", text="NEW")
    assert (root / "g.txt").read_text() == "a\nNEW\nstart\nend\nz\n"
    # anchor spanning to end of a file without trailing newline
    write(root, "h.txt", "x\ny")
    out, _, _ = apply(tmp_path, "insert_after", file="h.txt", anchor="x\\ny", text="NEW")
    assert (root / "h.txt").read_text() == "x\ny\nNEW\n"


def test_insert_all_anchors_and_last_line_without_newline(tmp_path):
    root = tmp_path / "r"
    write(root, "f.txt", "key: 1\nother\nkey: 2")
    out, _, _ = apply(
        tmp_path, "insert_after", file="f.txt", anchor="^key", text="# c", all=True, once=False
    )
    assert out.message == "inserted at 2 anchor(s)"
    assert (root / "f.txt").read_text() == "key: 1\n# c\nother\nkey: 2\n# c\n"


def test_insert_errors(tmp_path):
    root = tmp_path / "r"
    write(root, "f.txt", "a\n")
    out, _, _ = apply(tmp_path, "insert_after", file="missing.txt", anchor="a", text="x")
    assert out.status == "failed" and "file not found: missing.txt" in out.message
    out, _, _ = apply(tmp_path, "insert_after", file="f.txt", anchor="zzz", text="x")
    assert out.status == "failed" and "anchor 'zzz' not found" in out.message
    out, _, _ = apply(
        tmp_path, "insert_after", file="f.txt", anchor="zzz", text="x", required=False
    )
    assert out.status == "unchanged" and "not required" in out.message
    out, _, _ = apply(
        tmp_path, "insert_after", {"a": "["}, file="f.txt", anchor="{{ a }}", text="x"
    )
    assert out.status == "failed" and "invalid anchor regex" in out.message


# ---------------------------------------------------------------------------- append / prepend


def test_append_create_false_and_no_trailing_newline(tmp_path):
    root = tmp_path / "r"
    out, _, _ = apply(tmp_path, "append", file="new.txt", text="x", create=False)
    assert out.status == "failed" and "file not found" in out.message
    out, _, _ = apply(tmp_path, "prepend", file="new.txt", text="first")
    assert out.message == "created" and (root / "new.txt").read_text() == "first\n"
    write(root, "n.txt", "no newline")
    apply(tmp_path, "append", file="n.txt", text="tail")
    assert (root / "n.txt").read_text() == "no newline\ntail\n"
    write(root, "e.txt", "")
    apply(tmp_path, "append", file="e.txt", text="only")
    assert (root / "e.txt").read_text() == "only\n"


# ---------------------------------------------------------------------------- yaml_set


def test_scalar_yaml():
    assert _scalar_yaml("abc") == "abc"
    assert _scalar_yaml(None) == "null"
    assert _scalar_yaml([1, "a"]) == "[1, a]"
    assert _scalar_yaml({"k": True}) == "{k: true}"
    assert _scalar_yaml("1.0") == "'1.0'"


@pytest.mark.xfail(
    strict=True,
    reason=(
        "BUG: _scalar_yaml strips the YAML document-end marker twice, so a string ending in '...' "
        "loses those dots ('wait...' -> 'wait'); yaml_set_text then writes a truncated value."
    ),
)
def test_scalar_yaml_keeps_trailing_dots():
    assert _scalar_yaml("wait...") == "wait..."
    assert yaml.safe_load(yaml_set_text("k: old\n", "k", "wait...")) == {"k": "wait..."}


def test_yaml_set_value_ending_in_dots_still_correct_via_rewrite(tmp_path):
    """yaml_set verifies the text edit; the truncation above is caught and the file is dumped."""
    root = tmp_path / "r"
    write(root, "c.yaml", "# comment\nk: old\n")
    out, _, _ = apply(tmp_path, "yaml_set", file="c.yaml", key="k", value="wait...")
    assert out.status == "applied" and yaml.safe_load((root / "c.yaml").read_text()) == {
        "k": "wait..."
    }


def test_yaml_set_text_document_markers_quotes_and_comments():
    # '---' resets nesting; a quoted key is addressable
    text = "---\n'q': 1\nx:\n  # c\n  y: 2\n"
    assert yaml_set_text(text, "q", 5) == "---\n'q': 5\nx:\n  # c\n  y: 2\n"
    # rest that is only a comment is treated as a block parent
    text = "a:  # parent\n  b: 1\n"
    assert yaml.safe_load(yaml_set_text(text, "a.c", 2)) == {"a": {"b": 1, "c": 2}}
    # last line without newline
    assert yaml_set_text("a: 1", "b", 2) == "a: 1\nb: 2\n"
    # multiple documents: refuse a top-level insert
    assert yaml_set_text("a: 1\n---\nb: 2\n---\nc: 3\n", "z", 1) is None


def test_yaml_set_text_replaces_block_scalar_and_inline_ancestor():
    text = "a: |\n  line1\n  line2\nb: 1\n"
    assert yaml_set_text(text, "a", "x") == "a: x\nb: 1\n"
    assert yaml_set_text("a: {b: 1}\n", "a.c", 2) is None


def test_yaml_set_errors_and_rewrite(tmp_path):
    root = tmp_path / "r"
    out, _, _ = apply(tmp_path, "yaml_set", file="c.yaml", key="a..b", value=1)
    assert out.status == "failed" and "invalid key" in out.message
    out, _, _ = apply(tmp_path, "yaml_set", file="c.yaml", key="a", value=1, create=False)
    assert out.status == "failed" and "file not found" in out.message
    # inline ancestor -> textual edit impossible -> full rewrite with a note
    write(root, "c.yaml", "# c\na: {b: 1}\n")
    out, _, _ = apply(tmp_path, "yaml_set", file="c.yaml", key="a.c", value=2)
    assert out.status == "applied" and "rewrote file" in out.message
    assert yaml.safe_load((root / "c.yaml").read_text()) == {"a": {"b": 1, "c": 2}}
    # root not a mapping
    write(root, "l.yaml", "- 1\n- 2\n")
    out, _, _ = apply(tmp_path, "yaml_set", file="l.yaml", key="a", value=1)
    assert out.status == "failed" and "document root is not a mapping" in out.message
    # intermediate is a scalar
    write(root, "s.yaml", "a: 1\n")
    out, _, _ = apply(tmp_path, "yaml_set", file="s.yaml", key="a.b", value=1)
    assert out.status == "failed" and "'a' is not a mapping" in out.message
    # type matters for "already set": "1" vs 1
    write(root, "t.yaml", "a: 1\n")
    out, _, _ = apply(
        tmp_path, "yaml_set", file="t.yaml", key="a", value="1", step_extra={"raw": True}
    )
    assert out.status == "applied" and yaml.safe_load((root / "t.yaml").read_text()) == {"a": "1"}


def test_yaml_set_empty_file(tmp_path):
    root = tmp_path / "r"
    write(root, "e.yaml", "")
    out, _, _ = apply(tmp_path, "yaml_set", file="e.yaml", key="a.b", value=True)
    assert out.status == "applied" and yaml.safe_load((root / "e.yaml").read_text()) == {
        "a": {"b": True}
    }


# ---------------------------------------------------------------------------- json_set


def test_json_set_errors_and_formats(tmp_path):
    root = tmp_path / "r"
    out, _, _ = apply(tmp_path, "json_set", file="p.json", key=".a", value=1)
    assert out.status == "failed" and "invalid key" in out.message
    out, _, _ = apply(tmp_path, "json_set", file="p.json", key="a", value=1, create=False)
    assert out.status == "failed" and "file not found" in out.message
    out, _, _ = apply(tmp_path, "json_set", file="p.json", key="a.b", value=1)
    assert out.message == "created" and json.loads((root / "p.json").read_text()) == {"a": {"b": 1}}
    write(root, "bad.json", "{nope")
    out, _, _ = apply(tmp_path, "json_set", file="bad.json", key="a", value=1)
    assert out.status == "failed" and "not valid JSON" in out.message
    # tab indentation and missing trailing newline are kept
    write(root, "tab.json", '{\n\t"a": 1\n}')
    apply(tmp_path, "json_set", file="tab.json", key="b", value=2)
    assert (root / "tab.json").read_text() == '{\n\t"a": 1,\n\t"b": 2\n}'
    # empty file is an empty object
    write(root, "empty.json", "")
    apply(tmp_path, "json_set", file="empty.json", key="k", value="v")
    assert json.loads((root / "empty.json").read_text()) == {"k": "v"}
    # non-ASCII is written as-is
    write(root, "u.json", '{"a": 1}\n')
    apply(tmp_path, "json_set", file="u.json", key="name", value="café")
    assert "café" in (root / "u.json").read_text()


# ---------------------------------------------------------------------------- delete / rename


def test_delete_directory_refused_and_required(tmp_path):
    root = tmp_path / "r"
    (root / "d").mkdir(parents=True)
    out, _, _ = apply(tmp_path, "delete_file", path="d")
    assert out.status == "failed" and "only files can be deleted" in out.message
    out, _, _ = apply(tmp_path, "delete_file", path="gone.txt", required=True)
    assert out.status == "failed" and "file not found" in out.message


def test_rename_overwrite_and_into_new_dir(tmp_path):
    root = tmp_path / "r"
    write(root, "a.txt", "A")
    write(root, "b.txt", "B")
    out, _, _ = apply(
        tmp_path, "rename_file", **{"from": "a.txt", "to": "b.txt", "overwrite": True}
    )
    assert out.status == "applied" and (root / "b.txt").read_text() == "A"
    out, _, _ = apply(tmp_path, "rename_file", **{"from": "b.txt", "to": "sub/dir/c.txt"})
    assert out.files == ["b.txt", "sub/dir/c.txt"] and (root / "sub/dir/c.txt").exists()
    out, _, _ = apply(tmp_path, "rename_file", **{"from": "nope.txt", "to": "also-nope.txt"})
    assert out.status == "failed" and "source not found" in out.message


# ---------------------------------------------------------------------------- liquibase_include


def test_liquibase_include_errors(tmp_path):
    root = tmp_path / "r"
    out, _, _ = apply(tmp_path, "liquibase_include", file="db/x.sql")
    assert out.status == "failed" and "no Liquibase master changelog" in out.message
    out, _, _ = apply(tmp_path, "liquibase_include", file="db/x.sql", master="db/master.xml")
    assert out.status == "failed" and "master changelog not found" in out.message
    write(root, "db/master.xml", "<databaseChangeLog>\n")
    out, _, _ = apply(tmp_path, "liquibase_include", file="db/x.sql", master="db/master.xml")
    assert out.status == "failed" and "no closing databaseChangeLog tag" in out.message
    write(root, "db/master.txt", "x")
    out, _, _ = apply(tmp_path, "liquibase_include", file="db/x.sql", master="db/master.txt")
    assert out.status == "failed" and "unsupported master changelog format '.txt'" in out.message
    write(root, "db/bad.yaml", "databaseChangeLog: [\n")
    out, _, _ = apply(tmp_path, "liquibase_include", file="db/x.sql", master="db/bad.yaml")
    assert out.status == "failed" and "not valid YAML" in out.message
    write(root, "db/nolist.yaml", "databaseChangeLog: {a: 1}\n")
    out, _, _ = apply(tmp_path, "liquibase_include", file="db/x.sql", master="db/nolist.yaml")
    assert out.status == "failed" and "no databaseChangeLog list" in out.message
    write(root, "db/bad.json", "{")
    out, _, _ = apply(tmp_path, "liquibase_include", file="db/x.sql", master="db/bad.json")
    assert out.status == "failed" and "not valid JSON" in out.message
    out, _, _ = apply(tmp_path, "liquibase_include", file="../x.sql", master="db/master.xml")
    assert out.status == "failed" and "escapes the repository" in out.message


def test_liquibase_include_namespaced_xml_and_explicit_path(tmp_path):
    root = tmp_path / "r"
    write(
        root,
        "db/master.xml",
        "<lb:databaseChangeLog xmlns:lb='x'>\n  <lb:include file='a.sql'/>\n"
        "</lb:databaseChangeLog>\n",
    )
    out, _, _ = apply(
        tmp_path,
        "liquibase_include",
        file="db/changes/b.sql",
        master="db/master.xml",
        include_path="classpath:db/changes/b.sql",
    )
    assert out.status == "applied" and out.message == "included classpath:db/changes/b.sql"
    text = (root / "db/master.xml").read_text()
    assert '  <include file="classpath:db/changes/b.sql"/>\n</lb:databaseChangeLog>' in text


def test_liquibase_include_relative_json_and_empty_yaml_list(tmp_path):
    root = tmp_path / "r"
    write(root, "db/master.json", '{"databaseChangeLog": []}')
    out, _, _ = apply(
        tmp_path,
        "liquibase_include",
        file="db/changes/c.sql",
        master="db/master.json",
        relative_to_changelog_file=True,
    )
    data = json.loads((root / "db/master.json").read_text())
    assert data["databaseChangeLog"] == [
        {"include": {"file": "changes/c.sql", "relativeToChangelogFile": True}}
    ]
    write(root, "db/master.yaml", "databaseChangeLog: []\n")
    out, _, _ = apply(
        tmp_path,
        "liquibase_include",
        file="db/changes/c.sql",
        master="db/master.yaml",
        relative_to_changelog_file=True,
    )
    assert out.status == "applied", out.message
    data = yaml.safe_load((root / "db/master.yaml").read_text())
    assert data == {
        "databaseChangeLog": [
            {"include": {"file": "changes/c.sql", "relativeToChangelogFile": True}}
        ]
    }


@pytest.mark.xfail(
    strict=True,
    reason=(
        "BUG: liquibase_include is not idempotent for JSON masters. The 'already included' regex "
        'expects file:/file= but JSON keys are quoted ("file": ...), so every re-run appends a '
        "duplicate include."
    ),
)
def test_liquibase_include_json_is_idempotent(tmp_path):
    root = tmp_path / "r"
    write(root, "db/master.json", '{"databaseChangeLog": []}')
    apply(tmp_path, "liquibase_include", file="db/c.sql", master="db/master.json")
    out, _, _ = apply(tmp_path, "liquibase_include", file="db/c.sql", master="db/master.json")
    assert out.status == "unchanged" and out.message == "already included"
    assert len(json.loads((root / "db/master.json").read_text())["databaseChangeLog"]) == 1


def test_liquibase_include_uses_detected_master_variable(tmp_path):
    root = tmp_path / "r"
    write(root, "src/main/resources/db/m.xml", "<databaseChangeLog>\n</databaseChangeLog>\n")
    out, _, _ = apply(
        tmp_path,
        "liquibase_include",
        {"liquibase_master": "src/main/resources/db/m.xml"},
        file="src/main/resources/db/c/1.sql",
    )
    assert out.status == "applied"
    assert '<include file="db/c/1.sql"/>' in (root / "src/main/resources/db/m.xml").read_text()


# ---------------------------------------------------------------------------- run


def test_run_requires_allow_commands_at_runtime(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    tpl = parse_template(
        base_tpl([{"path": "."}], [{"action": "run", "command": "true"}], allow_commands=True),
        base_dir=tmp_path,
    )
    tpl.allow_commands = False
    out = apply_step(tpl.steps[0], root, {}, tpl)
    assert out.status == "failed" and "require allow_commands" in out.message


def test_run_missing_executable_timeout_env_and_failure(tmp_path):
    out, _, _ = apply(tmp_path, "run", command=["definitely-not-a-binary-xyz"])
    assert out.status == "failed" and "could not run command" in out.message
    out, _, _ = apply(
        tmp_path, "run", command=[sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2
    )
    assert out.status == "failed" and "timed out after 0.2s" in out.message
    out, root, _ = apply(
        tmp_path,
        "run",
        command=[sys.executable, "-c", "import os; open('o.txt','w').write(os.environ['X'])"],
        env={"X": 42},
    )
    assert (
        out.status == "applied"
        and out.files == ["(command)"]
        and (root / "o.txt").read_text() == "42"
    )
    out, _, _ = apply(
        tmp_path,
        "run",
        command=[sys.executable, "-c", "import sys; sys.stderr.write('nope'); sys.exit(3)"],
    )
    assert out.status == "failed" and "command exited 3: nope" in out.message


def test_raw_step_keeps_braces_in_text_but_renders_path(tmp_path):
    out, root, _ = apply(
        tmp_path,
        "append",
        {"f": "x.txt"},
        file="{{ f }}",
        text="{{ literal }}",
        step_extra={"raw": True},
    )
    assert out.status == "applied" and (root / "x.txt").read_text() == "{{ literal }}\n"


# ---------------------------------------------------------------------------- detect_facts


@pytest.mark.parametrize(
    "files,tool",
    [
        ({"build.gradle.kts": ""}, "gradle"),
        ({"package.json": "{}", "pnpm-lock.yaml": ""}, "pnpm"),
        ({"package.json": "{}", "yarn.lock": ""}, "yarn"),
        ({"package.json": "{}"}, "npm"),
        ({"setup.py": ""}, "python"),
        ({"go.mod": "module x"}, "go"),
        ({"README": ""}, "unknown"),
    ],
)
def test_detect_build_tool(tmp_path, files, tool):
    root = tmp_path / "r"
    for k, v in files.items():
        write(root, k, v)
    assert detect_facts(root)["build_tool"] == tool


def test_detect_flyway_root_files_and_dependency_only(tmp_path):
    root = tmp_path / "r"
    write(root, "V1__a.sql", "")
    write(root, "V1_10__b.sql", "")
    write(root, "V1_9__c.sql", "")
    write(root, "R__views.sql", "")
    f = detect_facts(root)
    assert f["migration_tool"] == "flyway" and f["flyway_dir"] == ""
    assert f["flyway_latest_version"] == "1.10"
    assert f["liquibase_master"] is None and f["liquibase_dir"] is None
    root2 = tmp_path / "r2"
    write(root2, "build.gradle", "implementation 'org.flywaydb:flyway-core'\n")
    f = detect_facts(root2)
    assert f["migration_tool"] == "flyway" and f["has_flyway"] and f["flyway_dir"] is None


def test_detect_liquibase_master_from_spring_suffix_and_root_master(tmp_path):
    root = tmp_path / "r"
    write(
        root,
        "svc/src/main/resources/application.properties",
        "spring.liquibase.change-log=classpath:db/main.yaml\n",
    )
    write(root, "svc/src/main/resources/db/main.yaml", "databaseChangeLog: []\n")
    f = detect_facts(root)
    assert f["liquibase_master"] == "svc/src/main/resources/db/main.yaml"
    root2 = tmp_path / "r2"
    write(root2, "changelog.xml", "<databaseChangeLog/>")
    write(root2, "src/test/resources/db.changelog-master.xml", "<databaseChangeLog/>")
    f = detect_facts(root2)
    assert f["liquibase_master"] == "changelog.xml" and f["liquibase_dir"] == ""


def test_detect_spring_ref_unresolved_falls_back_to_conventional(tmp_path):
    root = tmp_path / "r"
    write(root, "application.yml", "spring:\n  liquibase:\n    change-log: classpath:missing.xml\n")
    write(root, "db/db.changelog-master.xml", "<databaseChangeLog/>")
    assert detect_facts(root)["liquibase_master"] == "db/db.changelog-master.xml"


@pytest.mark.parametrize(
    "files,db",
    [
        (
            {
                "src/main/resources/application.yml": (
                    "driver-class-name: com.microsoft.sqlserver.jdbc.SQLServerDriver\n"
                )
            },
            "mssql",
        ),
        (
            {"src/main/resources/application.yml": "driverClassName: org.mariadb.jdbc.Driver\n"},
            "mariadb",
        ),
        ({"settings.py": "DATABASES = {'url': 'mysql+pymysql://u@h/db'}\n"}, "mysql"),
        ({"src/main/resources/application.yml": "url: jdbc:h2:mem:x\n"}, "h2"),
        (
            {
                "src/main/resources/application.yml": "url: jdbc:h2:mem:x\n",
                "pom.xml": "<artifactId>postgresql</artifactId>",
            },
            "postgres",
        ),
        ({"src/test/resources/application.yml": "url: jdbc:oracle:thin:@h\n"}, "unknown"),
        (
            {
                "db/db.changelog-master.xml": (
                    '<databaseChangeLog><changeSet dbms="oracle, !h2"/></databaseChangeLog>'
                )
            },
            "oracle",
        ),
        ({"requirements.txt": "psycopg2-binary==2.9\n"}, "postgres"),
        ({"go.mod": "require github.com/denisenkom/go-mssqldb v1\n"}, "mssql"),
    ],
)
def test_detect_db_more_sources(tmp_path, files, db):
    root = tmp_path / "r"
    for k, v in files.items():
        write(root, k, v)
    assert detect_facts(root)["db"] == db


def test_detect_db_tie_break_is_deterministic(tmp_path):
    root = tmp_path / "r"
    write(
        root,
        "pom.xml",
        "<artifactId>postgresql</artifactId>\n<artifactId>mysql-connector-j</artifactId>\n",
    )
    assert detect_facts(root)["db"] == "postgres"  # equal scores -> DBS order


def test_detect_skips_huge_and_unreadable_files(tmp_path, monkeypatch):
    from src.release_agent.change import detect as cdetect

    orig = cdetect._read
    root = tmp_path / "r"
    write(root, "src/main/resources/application.yml", "url: jdbc:postgresql://h/x\n" + "#" * 200)
    assert detect_facts(root)["db"] == "postgres"
    # files over the size limit are treated as empty
    monkeypatch.setattr(cdetect, "_read", lambda r, rel, limit=0: orig(r, rel, 50))
    assert detect_facts(root)["db"] == "unknown"
    assert orig(root, "does/not/exist") == ""


def test_custom_detector_named_group_fallback_and_default(tmp_path):
    root = tmp_path / "r"
    write(root, "pom.xml", "<java.version>21</java.version>\n")
    tpl = load_template(
        text=yaml.safe_dump(
            base_tpl(
                [{"path": "."}],
                [{"action": "append", "file": "f", "text": "x"}],
                detect={
                    "jv": {
                        "files": "pom.xml",
                        "regex": "<java.version>(?P<v>[^<]+)<",
                        "group": "missing",
                    },
                    "named": {
                        "files": "pom.xml",
                        "regex": "<java.version>(?P<v>[^<]+)<",
                        "group": "v",
                    },
                    "absent": {"files": "*.gradle", "regex": "x", "default": "17"},
                },
            )
        ),
        base_dir=tmp_path,
    )
    f = detect_facts(root, detectors=tpl.detect)
    assert f["jv"] == "<java.version>21<"  # unknown group name -> whole match
    assert f["named"] == "21"
    assert f["absent"] == "17"


# ---------------------------------------------------------------------------- summary rendering


def test_summary_text_and_markdown_escape_and_error():
    s = ChangeSummary(
        "TS-1",
        "T",
        "apply",
        results=[
            TargetResult(
                "a",
                "src",
                status="pr-opened",
                risk={"HIGH": 1, "MEDIUM": 2},
                pr_url="https://x/pr/1",
                message="a <b> | c\nd",
                branch="br",
            ),
            TargetResult("b", "src", status="no-op", notes=["n1", "n2", "n3"]),
        ],
    )
    t = s.to_text()
    assert "risk H1/M2/L0" in t and "https://x/pr/1" in t and s.exit_code == 0
    md = s.to_markdown(include_diffs=False)
    assert "| a | pr-opened | 1/2/0 | br | [link](https://x/pr/1) | a &lt;b&gt; \\| c d |" in md
    assert "| b | no-op | – |  |  | n1; n2 |" in md
    assert s.counts() == {"pr-opened": 1, "no-op": 1}
    err = ChangeSummary("TS-1", "T", "plan", error="boom")
    assert "ERROR: boom" in err.to_text() and err.exit_code == 2
    blocked = ChangeSummary(
        "TS-1", "T", "apply", results=[TargetResult("a", "s", status="applied", gate_blocked=True)]
    )
    assert blocked.exit_code == 1


def test_target_result_to_dict_stringifies_facts():
    r = TargetResult("a", "s", facts={"p": Path("/x"), "n": 1, "none": None})
    assert r.to_dict()["facts"] == {"p": "/x", "n": 1, "none": None}


def test_render_markdown_fallback_when_renderer_fails():
    class F:
        def __init__(self, sev, title):
            from src.release_agent.models import Severity

            self.severity = Severity.parse(sev)
            self.display_check = "chk"
            self.title = title
            self.action = "act"

    class R:  # not a real Report: the real renderer raises, the fallback table is used
        active_findings = [F("MEDIUM", "m"), F("HIGH", "h")]

        def counts(self):
            return {"HIGH": 1, "MEDIUM": 1, "OK": 3}

    md = _render_markdown(R())
    assert md.startswith("**1 HIGH · 1 MEDIUM · 3 OK**")
    assert md.index("| HIGH | chk | h | act |") < md.index("| MEDIUM | chk | m | act |")


# ---------------------------------------------------------------------------- runner


def one_step():
    return [{"action": "append", "file": "a.txt", "text": "y"}]


def test_runner_settings_errors(tmp_path):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    s = ChangeRunner(tpl, settings(tmp_path, parallel=0)).run()
    assert s.exit_code == 2 and "parallel" in s.error
    blocker = tmp_path / "blocker"
    blocker.write_text("file")
    s = ChangeRunner(tpl, settings(tmp_path, workspace_dir=str(blocker / "ws"))).run()
    assert s.exit_code == 2 and "cannot create workspace directory" in s.error
    # open_pr implies push, which needs apply
    s = ChangeRunner(tpl, settings(tmp_path, open_pr=True)).run()
    assert s.exit_code == 2 and "need mode 'apply'" in s.error


def test_runner_only_targets_filters(tmp_path):
    a = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    b = make_repo(tmp_path, "b", {"a.txt": "x\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(a.root)}, {"path": str(b.root)}], one_step()))
    s = ChangeRunner(tpl, settings(tmp_path, only_targets=["b"])).run()
    assert [r.name for r in s.results] == ["b"] and s.results[0].status == "planned"


def test_runner_local_path_not_repo_and_no_commits(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    empty = tmp_path / "empty"
    empty.mkdir()
    git(empty, "init", "-q", "-b", "main")
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(plain)}, {"path": str(empty)}], one_step()))
    res = {r.name: r for r in ChangeRunner(tpl, settings(tmp_path)).run().results}
    assert res["plain"].status == "failed" and "is not a git repository" in res["plain"].message
    assert res["empty"].status == "failed" and "has no commits" in res["empty"].message


def test_runner_base_branch_missing_and_equal_to_change_branch(tmp_path):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root), "base_branch": "nope"}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed" and "base branch 'nope' not found" in res.message
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step(), branch="main"))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed" and "is the base branch" in res.message


def test_runner_no_default_branch(tmp_path, monkeypatch):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    monkeypatch.setattr(runner_mod.GitRepo, "default_branch", lambda self: None)
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed" and "cannot determine the base branch" in res.message


def test_runner_unexpected_exception_is_isolated(tmp_path, monkeypatch):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})

    def boom(*a, **k):
        raise KeyError("surprise")

    monkeypatch.setattr(runner_mod, "detect_facts", boom)
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed" and res.message == "KeyError: 'surprise'"


def test_runner_optional_step_warning_becomes_note(tmp_path):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    steps = [
        {"action": "delete_file", "path": "missing", "required": True, "optional": True},
        *one_step(),
    ]
    res = ChangeRunner(
        tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], steps)), settings(tmp_path)
    ).run()
    res = res.results[0]
    assert res.status == "planned" and any("file not found" in n for n in res.notes)
    assert [s.status for s in res.steps] == ["warning", "applied"]


def test_runner_commit_no_verify_and_failing_hook(tmp_path):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    hook = r.root / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\necho 'hook says no' >&2\nexit 1\n")
    hook.chmod(0o755)
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply")).run().results[0]
    assert res.status == "failed" and "commit failed (pre-commit hook?)" in res.message
    assert "hook says no" in res.message
    tpl = tpl_from(
        tmp_path,
        base_tpl(
            [{"path": str(r.root)}],
            one_step(),
            commit_no_verify=True,
            branch="release-agent/no-verify",
        ),
    )
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply")).run().results[0]
    assert res.status == "applied", res.message


def test_runner_risk_check_cannot_run_with_bad_config(tmp_path):
    r = make_repo(
        tmp_path, "a", {"a.txt": "x\n", "release-agent.yaml": "project: a\nnot_a_key: 1\n"}
    )
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "planned" and any("risk check could not run" in n for n in res.notes)
    assert res.risk == {}


def test_runner_push_without_origin_and_push_failure(tmp_path):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", push=True)).run().results[0]
    assert res.status == "failed" and "no 'origin' remote" in res.message
    r2 = make_repo(tmp_path, "b", {"a.txt": "x\n"})
    bare = add_origin(tmp_path, r2, "b-origin.git")
    hook = bare / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho 'rejected by server' >&2\nexit 1\n")
    hook.chmod(0o755)
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r2.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", push=True)).run().results[0]
    assert res.status == "failed" and res.message.startswith("push failed:")


def test_runner_fetch_failure_is_noted(tmp_path):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    git(r.root, "remote", "add", "origin", str(tmp_path / "no-such-remote.git"))
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "planned", res.message
    assert any("could not fetch origin/main" in n for n in res.notes)


def test_runner_existing_branch_checked_out_elsewhere(tmp_path):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    git(r.root, "branch", "release-agent/ts-1")
    git(r.root, "worktree", "add", "-q", str(tmp_path / "other-wt"), "release-agent/ts-1")
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", reuse_branch=True)).run().results[0]
    assert res.status == "failed" and "cannot check out existing branch" in res.message


def test_runner_reuse_remote_only_branch_plan_and_apply(tmp_path):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    bare = add_origin(tmp_path, r)
    # someone else pushed the change branch; it does not exist locally
    other = tmp_path / "other"
    subprocess.run(["git", "clone", "-q", str(bare), str(other)], check=True)
    git(other, "config", "user.name", "T")
    git(other, "config", "user.email", "t@example.com")
    git(other, "checkout", "-q", "-b", "release-agent/ts-1")
    (other / "a.txt").write_text("x\ny\n")
    git(other, "commit", "-qam", "remote change")
    git(other, "push", "-q", "origin", "release-agent/ts-1")

    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    plan = ChangeRunner(tpl, settings(tmp_path, reuse_branch=True)).run().results[0]
    assert plan.status == "no-op", plan.message  # remote branch already has the change
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", reuse_branch=True)).run().results[0]
    assert res.status == "applied", res.message
    assert any("already contains the change" in n for n in res.notes)
    assert git(r.root, "rev-parse", "release-agent/ts-1") == git(other, "rev-parse", "HEAD")


def test_runner_clone_cache_fetch_failure_and_stale_dir(tmp_path):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n"})
    bare = add_origin(tmp_path, r)
    url = f"file://{bare}"
    tpl = tpl_from(tmp_path, base_tpl([{"repo": url, "name": "svc"}], one_step()))
    first = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert first.status == "planned", first.message
    clones = list((tmp_path / "ws" / "_clones").iterdir())
    assert len(clones) == 1
    # cache exists but the origin is gone -> fetch fails
    moved = tmp_path / "moved.git"
    bare.rename(moved)
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed" and res.message.startswith("fetch failed")
    # a stale non-repo directory where the cache should be is replaced by a fresh clone
    moved.rename(bare)
    import shutil

    shutil.rmtree(clones[0])
    clones[0].mkdir()
    (clones[0] / "junk").write_text("x")
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "planned", res.message


def test_runner_clone_of_empty_repo(tmp_path):
    bare = tmp_path / "empty.git"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    tpl = tpl_from(tmp_path, base_tpl([{"repo": f"file://{bare}", "name": "e"}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed" and "cloned repository is empty" in res.message


def test_runner_stale_worktree_dir_is_cleared(tmp_path, monkeypatch):
    r = make_repo(tmp_path, "a", {"a.txt": "x\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step()))
    res = ChangeRunner(tpl, settings(tmp_path, keep_worktrees=True)).run().results[0]
    wt = Path(next(n for n in res.notes if "worktree kept" in n).split("at ", 1)[1])
    # leave a non-worktree directory with the same name behind
    git(r.root, "worktree", "remove", "--force", str(wt))
    wt.mkdir()
    (wt / "leftover").write_text("x")
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "planned", res.message
    assert not wt.exists()


class _LabelFailHost:
    def __init__(self):
        self.updated = []

    def find_open_pr(self, source, target=None):
        return PullRequest(id=5, url="https://example/pr/5")

    def update_pr(self, pr_id, *, title=None, body=None):
        self.updated.append(pr_id)
        return PullRequest(id=pr_id, url="", title=title or "", notes=["token=abc123 note"])

    def add_labels(self, pr_id, labels):
        raise ReleaseAgentError("labels API down")

    def create_pr(self, *a, **k):  # pragma: no cover - must not be called
        raise AssertionError("should update, not create")


def test_open_pr_update_label_failure_is_noted(tmp_path, monkeypatch):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n"})
    add_origin(tmp_path, r)
    host = _LabelFailHost()
    monkeypatch.setattr(runner_mod, "host_for_remote", lambda *a, **k: host)
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step(), pr={"labels": ["x"]}))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", open_pr=True)).run().results[0]
    assert res.status == "pr-updated", res.message
    assert res.pr_url == "https://example/pr/5"  # falls back to the existing PR's URL
    assert any("could not add labels: labels API down" in n for n in res.notes)
    assert any("note" in n for n in res.notes)
    assert "_Risk check did not run" not in "".join(res.notes)


def test_open_pr_without_report_says_check_did_not_run(tmp_path, monkeypatch):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n"})
    add_origin(tmp_path, r)
    created = {}

    class Host:
        def find_open_pr(self, *a, **k):
            return None

        def create_pr(self, source, target, title, body, **k):
            created.update(body=body, **k)
            return PullRequest(id=1, url="")

    monkeypatch.setattr(runner_mod, "host_for_remote", lambda *a, **k: Host())
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], one_step(), pr={"draft": True}))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", open_pr=True)).run().results[0]
    assert "_Risk check did not run for this repository._" in created["body"]
    assert created["draft"] is True and created["labels"] == []
    assert res.status == "pushed" and res.pr_url == ""  # no URL returned -> stays "pushed"
