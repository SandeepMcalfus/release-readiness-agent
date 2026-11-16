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
    condition_matches,
    detect_facts,
    load_template,
    render,
    render_str,
)
from src.release_agent.change import runner as runner_mod
from src.release_agent.change.actions import yaml_set_text
from src.release_agent.change.template import parse_template
from src.release_agent.checks.base import Adapter, Check, register_check
from src.release_agent.errors import TemplateError
from src.release_agent.hosts.base import PullRequest
from tests.conftest import RepoBuilder, git

# ---------------------------------------------------------------------------- test check

@register_check
class _RiskyCheck(Check):
    name = "risky_test"
    title = "Risky (test)"
    default_adapter = "always"


@_RiskyCheck.adapter("always")
class _Always(Adapter):
    def run(self, ctx):
        return [ctx.finding("boom", "HIGH", "Always high", action="Do something")]


# ---------------------------------------------------------------------------- helpers

def tpl_from(tmp_path: Path, data: dict) -> object:
    p = tmp_path / "tpl" / "change.yaml"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return load_template(p)


def base_tpl(targets, steps, **extra) -> dict:
    return {"id": "TS-4109", "title": "Audit partition", "targets": targets, "steps": steps, **extra}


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


def step_obj(action: str, **params):
    tpl = parse_template(base_tpl([{"path": "."}], [{"action": action, **params}],
                                  allow_commands=True), base_dir=Path.cwd())
    return tpl.steps[0], tpl


def run_step(root: Path, action: str, variables=None, **params):
    s, tpl = step_obj(action, **params)
    return apply_step(s, root, variables or {}, tpl)


LB_MASTER_XML = """<?xml version="1.0" encoding="UTF-8"?>
<databaseChangeLog xmlns="http://www.liquibase.org/xml/ns/dbchangelog">
    <include file="db/changelog/001-init.xml"/>
</databaseChangeLog>
"""
APP_YML_PG = "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/app\n"


# ---------------------------------------------------------------------------- templating

def test_render_basic_and_filters():
    v = {"id": "TS-4109", "name": "AuditLog table", "n": 3, "nested": {"db": "postgres"}}
    assert render_str("{{ id | kebab }}", v) == "ts-4109"
    assert render_str("{{ name | snake }}", v) == "audit_log_table"
    assert render_str("{{ name | camel }}", v) == "auditLogTable"
    assert render_str("{{ name | pascal }}", v) == "AuditLogTable"
    assert render_str("{{name|upper}}-{{ nested.db }}", v) == "AUDITLOG TABLE-postgres"
    assert render_str("{{ missing | default('x') }}", v) == "x"
    assert render_str("{{ 'lit{{' }}", v) == "lit{{"
    assert render("{{ n }}", v) == 3  # type preserved for whole-expression strings
    assert render("no templates", v) == "no templates"


@pytest.mark.parametrize("expr,needle", [
    ("{{ nope }}", "undefined variable 'nope'"),
    ("{{ id | shout }}", "unknown filter"),
    ("{{ __import__('os').system('x') }}", "unsupported expression"),
    ("{{ id | default(x y) }}", "filter argument"),
    ("{{ 'abc }}", "unterminated"),
])
def test_render_errors(expr, needle):
    with pytest.raises(TemplateError) as e:
        render_str(expr, {"id": "x"}, "step 2 (demo)")
    assert needle in str(e.value)


def test_condition_matches():
    v = {"db": "Postgres", "flag": True, "none": None}
    assert condition_matches({"db": ["postgres", "oracle"]}, v)
    assert condition_matches({"db": "POSTGRES", "flag": True}, v)
    assert not condition_matches({"db": "mysql"}, v)
    assert not condition_matches({"missing": "x"}, v)
    assert not condition_matches({"none": "x"}, v)


# ---------------------------------------------------------------------------- template loading

@pytest.mark.parametrize("mutate,needle", [
    (lambda d: d.pop("id"), "'id' is required"),
    (lambda d: d.update(titel="x"), "did you mean 'title'"),
    (lambda d: d.update(steps=[{"action": "creat_file", "path": "x", "content": ""}]), "Did you mean 'create_file'"),
    (lambda d: d.update(steps=[{"action": "run", "command": "ls"}]), "allow_commands"),
    (lambda d: d.update(steps=[{"action": "create_file", "path": "x"}]), "exactly one of"),
    (lambda d: d.update(steps=[{"action": "replace", "files": "*", "pattern": "(", "replacement": ""}]), "invalid regex"),
    (lambda d: d.update(steps=[]), "non-empty"),
    (lambda d: d.update(targets=[{"path": "a"}, {"path": "b/a"}]), "duplicate target name"),
    (lambda d: d.update(targets=[{"path": "a", "repo": "git@x:y/z"}]), "exactly one of"),
    (lambda d: d.update(on_risk="explode"), "on_risk"),
    (lambda d: d.update(targets=[]), "no targets"),
    (lambda d: d.update(steps=[{"action": "create_file", "path": "x", "content": "", "when": "db"}]), "mapping"),
])
def test_template_validation(tmp_path, mutate, needle):
    d = base_tpl([{"path": "a"}], [{"action": "create_file", "path": "x", "content": "y"}])
    mutate(d)
    with pytest.raises(TemplateError) as e:
        tpl_from(tmp_path, d)
    assert needle in str(e.value)


def test_targets_file_txt_and_yaml(tmp_path):
    (tmp_path / "tpl").mkdir()
    (tmp_path / "tpl" / "repos.txt").write_text(
        "# repos\ngit@github.com:acme/orders.git\nhttps://github.com/acme/pay.git  # payments\n../local-svc\n\n")
    tpl = tpl_from(tmp_path, {"id": 1, "title": "t", "targets_file": "repos.txt",
                              "steps": [{"action": "append", "file": "a", "text": "b"}]})
    assert [t.name for t in tpl.targets] == ["orders", "pay", "local-svc"]
    assert tpl.targets[0].repo and tpl.targets[2].path == str((tmp_path / "local-svc").resolve())
    assert tpl.id == "1" and tpl.branch == "release-agent/{{ id | kebab }}"
    (tmp_path / "tpl" / "repos.yaml").write_text(yaml.safe_dump({"targets": [{"repo": "git@x.com:a/b.git",
                                                                               "vars": {"k": 1}}]}))
    tpl = tpl_from(tmp_path, {"id": 1, "title": "t", "targets_file": "repos.yaml",
                              "steps": [{"action": "append", "file": "a", "text": "b"}]})
    assert tpl.targets[0].vars == {"k": 1}


def test_example_template_loads():
    ex = Path(__file__).resolve().parents[2] / "examples" / "change-templates" / "ts-4109-audit-partition.yaml"
    tpl = load_template(ex)
    assert tpl.id == "TS-4109" and len(tpl.steps) >= 3
    for db in ("postgres", "mysql", "oracle"):
        assert (tpl.base_dir / "templates" / f"audit-partition.{db}.xml").is_file()


# ---------------------------------------------------------------------------- actions

def test_create_file_idempotent_and_overwrite(tmp_path):
    out = run_step(tmp_path, "create_file", {"x": "1"}, path="a/b.txt", content="v={{ x }}\n")
    assert out.status == "applied" and (tmp_path / "a/b.txt").read_text() == "v=1\n"
    assert run_step(tmp_path, "create_file", {"x": "1"}, path="a/b.txt", content="v={{ x }}\n").status == "unchanged"
    out = run_step(tmp_path, "create_file", {"x": "2"}, path="a/b.txt", content="v={{ x }}\n")
    assert out.status == "failed" and "overwrite" in out.message
    out = run_step(tmp_path, "create_file", {"x": "2"}, path="a/b.txt", content="v={{ x }}\n", overwrite=True)
    assert out.status == "applied" and (tmp_path / "a/b.txt").read_text() == "v=2\n"


def test_create_file_raw_and_content_file(tmp_path):
    out = run_step(tmp_path, "create_file", path="h.yaml", content="v: {{ .Values.x }}\n", raw=True)
    assert out.status == "applied" and "{{ .Values.x }}" in (tmp_path / "h.yaml").read_text()
    src = tmp_path / "src.sql"
    src.write_text("-- {{ db }}\n")
    out = run_step(tmp_path, "create_file", {"db": "mysql"}, path="o.sql", content_file=str(src))
    assert (tmp_path / "o.sql").read_text() == "-- mysql\n"
    out = run_step(tmp_path, "create_file", {}, path="p.sql", content_file=str(tmp_path / "nope"))
    assert out.status == "failed" and "not found" in out.message


@pytest.mark.parametrize("bad", ["../escape.txt", "/etc/passwd", "a/../../x", ".git/config"])
def test_path_escape_rejected(tmp_path, bad):
    out = run_step(tmp_path, "create_file", path=bad, content="x")
    assert out.status == "failed"


def test_symlink_escape_rejected(tmp_path):
    outside = tmp_path.parent / f"outside-{tmp_path.name}"
    outside.mkdir()
    (tmp_path / "link").symlink_to(outside)
    out = run_step(tmp_path, "create_file", path="link/x.txt", content="x")
    assert out.status == "failed" and "symlink" in out.message
    assert not (outside / "x.txt").exists()


def test_replace(tmp_path):
    (tmp_path / "a.yml").write_text("retention: 30\nother: 30\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.yml").write_text("retention: 7\n")
    out = run_step(tmp_path, "replace", files="**/*.yml", pattern=r"^retention: (\d+)$",
                   replacement=r"retention: \1 # days")
    assert sorted(out.files) == ["a.yml", "sub/b.yml"]
    assert (tmp_path / "a.yml").read_text() == "retention: 30 # days\nother: 30\n"
    out = run_step(tmp_path, "replace", files="a.yml", pattern="nomatch", replacement="x", required=True)
    assert out.status == "failed"
    assert run_step(tmp_path, "replace", files="a.yml", pattern="nomatch", replacement="x").status == "unchanged"
    run_step(tmp_path, "replace", files="a.yml", pattern="30", replacement="31", count=1)
    assert (tmp_path / "a.yml").read_text().count("31") == 1
    out = run_step(tmp_path, "replace", files="a.yml", pattern="other", replacement=r"\9")
    assert out.status == "failed"


def test_insert_after_before_idempotent(tmp_path):
    f = tmp_path / "pom.xml"
    f.write_text("<deps>\n  <dep>a</dep>\n</deps>\n")
    out = run_step(tmp_path, "insert_after", file="pom.xml", anchor="<deps>", text="  <dep>new</dep>")
    assert out.status == "applied"
    assert f.read_text() == "<deps>\n  <dep>new</dep>\n  <dep>a</dep>\n</deps>\n"
    assert run_step(tmp_path, "insert_after", file="pom.xml", anchor="<deps>",
                    text="  <dep>new</dep>").status == "unchanged"
    run_step(tmp_path, "insert_before", file="pom.xml", anchor="</deps>", text="  <dep>z</dep>")
    assert f.read_text().endswith("  <dep>z</dep>\n</deps>\n")
    out = run_step(tmp_path, "insert_after", file="pom.xml", anchor="<nope>", text="x")
    assert out.status == "failed"
    assert run_step(tmp_path, "insert_after", file="pom.xml", anchor="<nope>", text="x",
                    required=False).status == "unchanged"
    out = run_step(tmp_path, "insert_after", file="missing.xml", anchor="a", text="x")
    assert out.status == "failed" and "not found" in out.message


def test_append_prepend(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("a")
    run_step(tmp_path, "append", file="x.txt", text="b")
    assert f.read_text() == "a\nb\n"
    assert run_step(tmp_path, "append", file="x.txt", text="b").status == "unchanged"
    run_step(tmp_path, "prepend", file="x.txt", text="# header")
    assert f.read_text().startswith("# header\na\n")
    run_step(tmp_path, "append", file="new.txt", text="n")
    assert (tmp_path / "new.txt").read_text() == "n\n"
    assert run_step(tmp_path, "append", file="none.txt", text="n", create=False).status == "failed"


def test_crlf_preserved(tmp_path):
    f = tmp_path / "w.txt"
    f.write_bytes(b"a\r\nb\r\n")
    run_step(tmp_path, "append", file="w.txt", text="c")
    assert f.read_bytes() == b"a\r\nb\r\nc\r\n"


def test_yaml_set_preserves_comments(tmp_path):
    f = tmp_path / "values.yaml"
    f.write_text("# top comment\naudit:\n  enabled: false  # keep me\n  partitions: 4\nother: 1\n")
    out = run_step(tmp_path, "yaml_set", file="values.yaml", key="audit.enabled", value=True)
    assert out.status == "applied" and "rewrote" not in out.message
    text = f.read_text()
    assert "# top comment" in text and "enabled: true  # keep me" in text
    run_step(tmp_path, "yaml_set", file="values.yaml", key="audit.partition.strategy", value="monthly")
    data = yaml.safe_load(f.read_text())
    assert data["audit"]["partition"]["strategy"] == "monthly" and data["other"] == 1
    assert "# top comment" in f.read_text()
    run_step(tmp_path, "yaml_set", file="values.yaml", key="newtop.k", value=[1, 2])
    assert yaml.safe_load(f.read_text())["newtop"]["k"] == [1, 2]
    assert run_step(tmp_path, "yaml_set", file="values.yaml", key="audit.enabled",
                    value=True).status == "unchanged"
    # replace a block value with a scalar
    run_step(tmp_path, "yaml_set", file="values.yaml", key="audit.partition", value="none")
    assert yaml.safe_load(f.read_text())["audit"]["partition"] == "none"
    # create when missing
    run_step(tmp_path, "yaml_set", {"x": 5}, file="new.yaml", key="a.b", value="{{ x }}")
    assert yaml.safe_load((tmp_path / "new.yaml").read_text()) == {"a": {"b": 5}}


def test_yaml_set_text_edge_cases():
    assert yaml_set_text("a: 1\n", "a", 2) == "a: 2\n"
    assert yaml.safe_load(yaml_set_text("a:\n  b: |\n    multi\n    line\n", "a.b", "x")) == {"a": {"b": "x"}}
    assert yaml_set_text("a: scalar\n", "a.b", 1) is None  # cannot nest under scalar
    assert yaml.safe_load(yaml_set_text("a:\n    b: 1\n", "a.c", 2)) == {"a": {"b": 1, "c": 2}}


def test_yaml_set_multi_doc_and_invalid(tmp_path):
    (tmp_path / "m.yaml").write_text("a: 1\n---\nb: 2\n")
    assert run_step(tmp_path, "yaml_set", file="m.yaml", key="a", value=3).status == "failed"
    (tmp_path / "bad.yaml").write_text("a: [\n")
    assert run_step(tmp_path, "yaml_set", file="bad.yaml", key="a", value=3).status == "failed"
    (tmp_path / "list.yaml").write_text("- a\n- b\n")
    assert run_step(tmp_path, "yaml_set", file="list.yaml", key="a", value=3).status == "failed"


def test_json_set(tmp_path):
    f = tmp_path / "package.json"
    f.write_text('{\n    "name": "x",\n    "scripts": {}\n}\n')
    run_step(tmp_path, "json_set", file="package.json", key="scripts.audit", value="node audit.js")
    text = f.read_text()
    assert json.loads(text)["scripts"]["audit"] == "node audit.js" and '\n    "name"' in text
    assert run_step(tmp_path, "json_set", file="package.json", key="scripts.audit",
                    value="node audit.js").status == "unchanged"
    (tmp_path / "bad.json").write_text("{")
    assert run_step(tmp_path, "json_set", file="bad.json", key="a", value=1).status == "failed"


def test_delete_and_rename(tmp_path):
    (tmp_path / "old.txt").write_text("x")
    assert run_step(tmp_path, "rename_file", **{"from": "old.txt", "to": "d/new.txt"}).status == "applied"
    assert run_step(tmp_path, "rename_file", **{"from": "old.txt", "to": "d/new.txt"}).status == "unchanged"
    assert run_step(tmp_path, "rename_file", **{"from": "zzz", "to": "yyy"}).status == "failed"
    (tmp_path / "e.txt").write_text("e")
    assert run_step(tmp_path, "rename_file", **{"from": "e.txt", "to": "d/new.txt"}).status == "failed"
    assert run_step(tmp_path, "delete_file", path="d/new.txt").status == "applied"
    assert run_step(tmp_path, "delete_file", path="d/new.txt").status == "unchanged"
    assert run_step(tmp_path, "delete_file", path="d/new.txt", required=True).status == "failed"


def test_liquibase_include_xml(tmp_path):
    master = tmp_path / "src/main/resources/db/changelog/db.changelog-master.xml"
    master.parent.mkdir(parents=True)
    master.write_text(LB_MASTER_XML)
    v = {"liquibase_master": "src/main/resources/db/changelog/db.changelog-master.xml"}
    out = run_step(tmp_path, "liquibase_include", v, file="src/main/resources/db/changelog/ts-4109.xml")
    assert out.status == "applied"
    text = master.read_text()
    assert '    <include file="db/changelog/ts-4109.xml"/>\n</databaseChangeLog>' in text
    assert run_step(tmp_path, "liquibase_include", v,
                    file="src/main/resources/db/changelog/ts-4109.xml").status == "unchanged"
    run_step(tmp_path, "liquibase_include", v, file="src/main/resources/db/changelog/b.xml",
             relative_to_changelog_file=True)
    assert '<include file="b.xml" relativeToChangelogFile="true"/>' in master.read_text()
    out = run_step(tmp_path, "liquibase_include", {}, file="x.xml")
    assert out.status == "failed" and "master" in out.message


def test_liquibase_include_one_line_xml_and_yaml_json(tmp_path):
    (tmp_path / "m.xml").write_text('<databaseChangeLog xmlns="x"></databaseChangeLog>')
    run_step(tmp_path, "liquibase_include", file="c/a.xml", master="m.xml")
    assert '<include file="c/a.xml"/>' in (tmp_path / "m.xml").read_text()
    (tmp_path / "m.yaml").write_text("# master\ndatabaseChangeLog:\n  - include:\n      file: a.yaml\n")
    run_step(tmp_path, "liquibase_include", file="b.yaml", master="m.yaml")
    data = yaml.safe_load((tmp_path / "m.yaml").read_text())
    assert data["databaseChangeLog"][-1] == {"include": {"file": "b.yaml"}}
    assert (tmp_path / "m.yaml").read_text().startswith("# master")
    assert run_step(tmp_path, "liquibase_include", file="b.yaml", master="m.yaml").status == "unchanged"
    (tmp_path / "e.yaml").write_text("databaseChangeLog: []\n")
    run_step(tmp_path, "liquibase_include", file="b.yaml", master="e.yaml")
    assert yaml.safe_load((tmp_path / "e.yaml").read_text())["databaseChangeLog"] == [{"include": {"file": "b.yaml"}}]
    (tmp_path / "m.json").write_text('{"databaseChangeLog": []}')
    run_step(tmp_path, "liquibase_include", file="b.json", master="m.json")
    assert json.loads((tmp_path / "m.json").read_text())["databaseChangeLog"] == [{"include": {"file": "b.json"}}]
    (tmp_path / "m.sql").write_text("--")
    assert run_step(tmp_path, "liquibase_include", file="b", master="m.sql").status == "failed"


def test_run_step(tmp_path):
    out = run_step(tmp_path, "run", command=f"{sys.executable} -c \"open('r.txt','w').write('ok')\"")
    assert out.status == "applied" and (tmp_path / "r.txt").read_text() == "ok"
    out = run_step(tmp_path, "run", command=[sys.executable, "-c", "import sys; sys.exit(3)"])
    assert out.status == "failed" and "exited 3" in out.message
    out = run_step(tmp_path, "run", command=[sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5)
    assert out.status == "failed" and "timed out" in out.message


def test_when_unless_and_optional(tmp_path):
    out = run_step(tmp_path, "create_file", {"db": "mysql"}, path="x", content="x", when={"db": "postgres"})
    assert out.status == "skipped" and not (tmp_path / "x").exists()
    out = run_step(tmp_path, "create_file", {"db": "mysql"}, path="x", content="x", unless={"db": "mysql"})
    assert out.status == "skipped"
    out = run_step(tmp_path, "delete_file", path="nope", required=True, optional=True)
    assert out.status == "warning"


def test_undefined_variable_in_step_raises(tmp_path):
    with pytest.raises(TemplateError) as e:
        run_step(tmp_path, "create_file", {}, path="{{ table }}.sql", content="x")
    assert "table" in str(e.value) and "step 1" in str(e.value)


# ---------------------------------------------------------------------------- detection

@pytest.mark.parametrize("files,db", [
    ({"src/main/resources/application.yml": APP_YML_PG}, "postgres"),
    ({"src/main/resources/application.properties": "spring.datasource.url=jdbc:mysql://h/db\n"}, "mysql"),
    ({"src/main/resources/application-prod.yaml": "url: jdbc:mariadb://h/db"}, "mariadb"),
    ({"src/main/resources/application.yml": "url: jdbc:oracle:thin:@//h:1521/X"}, "oracle"),
    ({"src/main/resources/application.yml": "url: jdbc:sqlserver://h;databaseName=x"}, "mssql"),
    ({"pom.xml": "<project><dependency><artifactId>ojdbc11</artifactId></dependency>"
                 "<dependency><artifactId>h2</artifactId></dependency></project>"}, "oracle"),
    ({"build.gradle.kts": 'runtimeOnly("com.microsoft.sqlserver:mssql-jdbc:12.4.0")'}, "mssql"),
    ({"package.json": '{"dependencies": {"pg": "^8.0.0"}}'}, "postgres"),
    ({"requirements.txt": "PyMySQL==1.1\n"}, "mysql"),
    ({"pom.xml": "<artifactId>h2</artifactId>"}, "h2"),
    ({"README.md": "nothing"}, "unknown"),
    ({"src/test/resources/application.yml": "url: jdbc:h2:mem:x",
      "src/main/resources/application.yml": APP_YML_PG}, "postgres"),
])
def test_detect_db(tmp_path, files, db):
    r = make_repo(tmp_path, "r", files)
    assert detect_facts(r.root)["db"] == db


def test_detect_liquibase_flyway_and_custom(tmp_path):
    r = make_repo(tmp_path, "r", {
        "pom.xml": "<project><artifactId>liquibase-core</artifactId></project>",
        "src/main/resources/application.yml": "spring:\n  liquibase:\n    change-log: classpath:db/changelog/master.xml\n",
        "src/main/resources/db/changelog/master.xml": LB_MASTER_XML,
        "src/main/resources/db/changelog/db.changelog-other.xml": LB_MASTER_XML,
    })
    tpl = parse_template({"id": "x", "title": "t", "targets": [{"path": "."}],
                          "steps": [{"action": "append", "file": "a", "text": "b"}],
                          "detect": {"group_id": {"files": "pom.xml", "regex": "<artifactId>([^<]+)<"},
                                     "java": {"files": "pom.xml", "regex": "<java>(\\d+)<", "default": "17"}}},
                         base_dir=tmp_path)
    f = detect_facts(r.root, detectors=tpl.detect)
    assert f["migration_tool"] == "liquibase" and f["build_tool"] == "maven"
    assert f["liquibase_master"] == "src/main/resources/db/changelog/master.xml"
    assert f["liquibase_dir"] == "src/main/resources/db/changelog"
    assert f["group_id"] == "liquibase-core" and f["java"] == "17"
    r2 = make_repo(tmp_path, "f", {"src/main/resources/db/migration/V1__init.sql": "",
                                   "src/main/resources/db/migration/V1_10__more.sql": "",
                                   "src/main/resources/db/migration/V1_2__x.sql": "", "go.mod": "module x"})
    f2 = detect_facts(r2.root)
    assert f2["migration_tool"] == "flyway" and f2["flyway_dir"] == "src/main/resources/db/migration"
    assert f2["flyway_latest_version"] == "1.10" and f2["build_tool"] == "go"


# ---------------------------------------------------------------------------- runner

AUDIT_STEPS = [
    {"action": "create_file", "path": "{{ liquibase_dir }}/{{ id | lower }}-audit.xml",
     "content": "<!-- {{ db }} {{ table }} -->\n"},
    {"action": "liquibase_include", "file": "{{ liquibase_dir }}/{{ id | lower }}-audit.xml"},
]
JAVA_REPO = {
    "src/main/resources/application.yml": APP_YML_PG,
    "src/main/resources/db/changelog/db.changelog-master.xml": LB_MASTER_XML,
    "README.md": "svc\n",
}


def test_plan_local_repo_does_not_touch_checkout(tmp_path):
    r = make_repo(tmp_path, "svc", JAVA_REPO)
    head_before = git(r.root, "rev-parse", "HEAD")
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root), "vars": {"table": "audit_log"}}], AUDIT_STEPS))
    summary = ChangeRunner(tpl, settings(tmp_path)).run()
    res = summary.results[0]
    assert res.status == "planned", res.message
    assert "ts-4109-audit.xml" in res.diff and "<!-- postgres audit_log -->" in res.diff
    assert res.facts["db"] == "postgres"
    assert summary.exit_code == 0
    # nothing changed in the user's repo: no branch, same HEAD, no new files, worktree removed
    assert git(r.root, "rev-parse", "HEAD") == head_before
    assert "release-agent/ts-4109" not in git(r.root, "branch", "--list")
    assert not (r.root / "src/main/resources/db/changelog/ts-4109-audit.xml").exists()
    assert git(r.root, "worktree", "list").count("\n") == 0
    assert "risk check skipped" in " ".join(res.notes)
    md = summary.to_markdown()
    assert "| svc | planned |" in md and "```diff" in md
    assert summary.to_dict()["results"][0]["status"] == "planned"


def test_apply_commit_then_noop_and_branch_exists(tmp_path):
    r = make_repo(tmp_path, "svc", {**JAVA_REPO, "release-agent.yaml": "project: svc\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root), "vars": {"table": "t"}}], AUDIT_STEPS))
    s1 = ChangeRunner(tpl, settings(tmp_path, mode="apply")).run()
    res = s1.results[0]
    assert res.status == "applied", res.message
    assert res.commit and git(r.root, "log", "-1", "--format=%s", "release-agent/ts-4109") == \
        "TS-4109: Audit partition"
    assert res.risk.get("HIGH") == 0  # check mode ran with the repo's config
    assert git(r.root, "rev-parse", "--abbrev-ref", "HEAD") == "main"
    # second run: branch exists
    s2 = ChangeRunner(tpl, settings(tmp_path, mode="apply")).run()
    assert s2.results[0].status == "failed" and "already exists" in s2.results[0].message
    assert s2.exit_code == 1
    # reuse: idempotent; branch already contains the change -> applied without a new commit
    s3 = ChangeRunner(tpl, settings(tmp_path, mode="apply", reuse_branch=True)).run()
    assert s3.results[0].status == "applied", s3.results[0].message
    assert s3.results[0].commit == res.commit
    # plan with reuse shows nothing left to do
    s4 = ChangeRunner(tpl, settings(tmp_path, reuse_branch=True)).run()
    assert s4.results[0].status == "no-op"


def test_noop_when_already_applied_on_base(tmp_path):
    r = make_repo(tmp_path, "svc", {"a.txt": "line\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], [{"action": "append", "file": "a.txt", "text": "line"}]))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply")).run().results[0]
    assert res.status == "no-op"
    assert "release-agent/ts-4109" in git(r.root, "branch", "--list")  # created, but no commit
    assert git(r.root, "rev-parse", "release-agent/ts-4109") == git(r.root, "rev-parse", "main")


def test_fallback_identity(tmp_path, monkeypatch):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n"})
    git(r.root, "config", "--unset", "user.name")
    git(r.root, "config", "--unset", "user.email")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for k in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "EMAIL"):
        monkeypatch.delenv(k, raising=False)
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], [{"action": "append", "file": "a.txt", "text": "y"}]))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply")).run().results[0]
    assert res.status == "applied", res.message
    assert git(r.root, "log", "-1", "--format=%an", "release-agent/ts-4109") == "release-agent"


def test_dirty_repo_refused_unless_allowed(tmp_path):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n"})
    (r.root / "a.txt").write_text("dirty\n")
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], [{"action": "append", "file": "b.txt", "text": "y"}]))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed" and "uncommitted" in res.message
    res = ChangeRunner(tpl, settings(tmp_path, allow_dirty=True)).run().results[0]
    assert res.status == "planned"
    assert (r.root / "a.txt").read_text() == "dirty\n"  # user's work untouched


def test_one_target_fails_others_succeed_parallel(tmp_path):
    a = make_repo(tmp_path, "a", {"x.txt": "1\n"})
    b = make_repo(tmp_path, "b", {"x.txt": "1\n"})
    c = make_repo(tmp_path, "c", {"y.txt": "no x here\n"})
    targets = [{"path": str(a.root)}, {"path": str(tmp_path / "missing")}, {"path": str(b.root)},
               {"path": str(c.root)}]
    steps = [{"action": "replace", "files": "x.txt", "pattern": "1", "replacement": "2", "required": True}]
    summary = ChangeRunner(tpl_from(tmp_path, base_tpl(targets, steps)), settings(tmp_path, parallel=3)).run()
    st = {r.name: r.status for r in summary.results}
    assert st == {"a": "planned", "missing": "failed", "b": "planned", "c": "failed"}
    assert "does not exist" in summary.results[1].message
    assert "matched nothing" in summary.results[3].message
    assert summary.exit_code == 1
    assert "failed" in summary.to_text()


def test_undefined_var_fails_only_that_target(tmp_path):
    a = make_repo(tmp_path, "a", {"x.txt": "1\n"})
    b = make_repo(tmp_path, "b", {"x.txt": "1\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(a.root), "vars": {"table": "t"}}, {"path": str(b.root)}],
                                      [{"action": "create_file", "path": "{{ table }}.sql", "content": "x"}]))
    st = {r.name: (r.status, r.message) for r in ChangeRunner(tpl, settings(tmp_path)).run().results}
    assert st["a"][0] == "planned"
    assert st["b"][0] == "failed" and "'table'" in st["b"][1]


def test_settings_validation(tmp_path):
    r = make_repo(tmp_path, "a", {"x": "1"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], [{"action": "append", "file": "x", "text": "2"}]))
    s = ChangeRunner(tpl, settings(tmp_path, only_targets=["nope"])).run()
    assert s.exit_code == 2 and "unknown target" in s.error
    s = ChangeRunner(tpl, settings(tmp_path, push=True)).run()
    assert s.exit_code == 2 and "apply" in s.error
    s = ChangeRunner(tpl, settings(tmp_path, mode="yolo")).run()
    assert s.exit_code == 2
    assert "Error" in s.to_markdown()


def test_invalid_branch_name(tmp_path):
    r = make_repo(tmp_path, "a", {"x": "1"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], [{"action": "append", "file": "x", "text": "2"}],
                                      branch="bad..name"))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed" and "invalid branch" in res.message


def test_clone_remote_target_and_push(tmp_path):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n"})
    bare = add_origin(tmp_path, r)
    url = f"file://{bare}"
    tpl = tpl_from(tmp_path, base_tpl([{"repo": url, "name": "svc"}],
                                      [{"action": "append", "file": "a.txt", "text": "pushed"}]))
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", push=True)).run().results[0]
    assert res.status == "pushed", res.message
    out = subprocess.run(["git", "--git-dir", str(bare), "log", "-1", "--format=%s", "release-agent/ts-4109"],
                         capture_output=True, text=True).stdout.strip()
    assert out == "TS-4109: Audit partition"
    # rerun without reuse: branch exists on origin
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", push=True)).run().results[0]
    assert res.status == "failed" and "on origin" in res.message
    # reuse: clone cache is refreshed, change already there -> pushes again (no-op push) with lease
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", push=True, reuse_branch=True)).run().results[0]
    assert res.status == "pushed", res.message


def test_clone_failure_redacts_credentials(tmp_path):
    tpl = tpl_from(tmp_path, base_tpl([{"repo": "https://user:sekret@127.0.0.1:9/x/y.git", "name": "y"}],
                                      [{"action": "append", "file": "a", "text": "b"}]))
    res = ChangeRunner(tpl, settings(tmp_path)).run().results[0]
    assert res.status == "failed"
    assert "sekret" not in res.message and "sekret" not in res.source


class FakeHost:
    def __init__(self, existing=None):
        self.existing = existing
        self.created = []
        self.updated = []
        self.labels = []

    def find_open_pr(self, source, target=None):
        return self.existing

    def create_pr(self, source, target, title, body, *, draft=False, labels=(), reviewers=()):
        self.created.append({"source": source, "target": target, "title": title, "body": body,
                             "draft": draft, "labels": list(labels), "reviewers": list(reviewers)})
        return PullRequest(id=1, url="https://example/pr/1", title=title, draft=draft)

    def update_pr(self, pr_id, *, title=None, body=None):
        self.updated.append({"id": pr_id, "title": title, "body": body})
        return PullRequest(id=pr_id, url="https://example/pr/9", title=title or "")

    def add_labels(self, pr_id, labels):
        self.labels.append(list(labels))


def _pr_setup(tmp_path, monkeypatch, config: str, host: FakeHost, **tpl_extra):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n", "release-agent.yaml": config})
    add_origin(tmp_path, r)
    monkeypatch.setattr(runner_mod, "host_for_remote", lambda *a, **k: host)
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}],
                                      [{"action": "append", "file": "a.txt", "text": "y"}],
                                      pr={"labels": ["audit"], "reviewers": ["bob"],
                                          "body": "Ticket {{ id }} for {{ repo_name }}"}, **tpl_extra))
    return r, tpl


def test_open_pr_create(tmp_path, monkeypatch):
    host = FakeHost()
    r, tpl = _pr_setup(tmp_path, monkeypatch, "project: svc\n", host)
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", open_pr=True)).run().results[0]
    assert res.status == "pr-opened", res.message
    assert res.pr_url == "https://example/pr/1"
    c = host.created[0]
    assert c["source"] == "release-agent/ts-4109" and c["target"] == "main"
    assert c["body"].startswith("<!-- release-agent:change:TS-4109 -->")
    assert "Ticket TS-4109 for svc" in c["body"] and "Release readiness" in c["body"]
    assert c["draft"] is False and c["labels"] == ["audit"] and c["reviewers"] == ["bob"]


def test_open_pr_updates_existing(tmp_path, monkeypatch):
    host = FakeHost(existing=PullRequest(id=9, url="https://example/pr/9"))
    r, tpl = _pr_setup(tmp_path, monkeypatch, "project: svc\n", host)
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", open_pr=True)).run().results[0]
    assert res.status == "pr-updated" and res.pr_url == "https://example/pr/9"
    assert host.updated and not host.created


def test_on_risk_open_draft(tmp_path, monkeypatch):
    host = FakeHost()
    r, tpl = _pr_setup(tmp_path, monkeypatch, "project: svc\nrisky_test: true\n", host)
    res = ChangeRunner(tpl, settings(tmp_path, mode="apply", open_pr=True)).run().results[0]
    assert res.status == "pr-opened" and res.risk_reached and res.risk["HIGH"] == 1
    assert host.created[0]["draft"] is True and "release-risk" in host.created[0]["labels"]
    assert "Always high" in host.created[0]["body"]


def test_on_risk_skip_and_blocking_gate(tmp_path, monkeypatch):
    host = FakeHost()
    r, tpl = _pr_setup(tmp_path, monkeypatch, "project: svc\nrisky_test: true\ngating: {mode: block}\n",
                       host, on_risk="skip")
    summary = ChangeRunner(tpl, settings(tmp_path, mode="apply", open_pr=True)).run()
    res = summary.results[0]
    assert res.status == "skipped-risk" and not host.created and res.gate_blocked
    assert summary.exit_code == 1
    # branch with the commit exists locally but was not pushed
    assert "release-agent/ts-4109" in git(r.root, "branch", "--list")


def test_fallback_config_and_check_disabled(tmp_path):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n"})
    cfg = tmp_path / "fallback.yaml"
    cfg.write_text("project: shared\nrisky_test: true\n")
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], [{"action": "append", "file": "a.txt", "text": "y"}]))
    res = ChangeRunner(tpl, settings(tmp_path, config_path=str(cfg))).run().results[0]
    assert res.status == "planned" and res.risk["HIGH"] == 1
    res = ChangeRunner(tpl, settings(tmp_path, config_path=str(cfg), check=False)).run().results[0]
    assert res.risk == {} and any("skipped" in n for n in res.notes)
    s = ChangeRunner(tpl, settings(tmp_path, config_path=str(tmp_path / "nope.yaml"))).run()
    assert s.exit_code == 2


def test_keep_worktrees(tmp_path):
    r = make_repo(tmp_path, "svc", {"a.txt": "x\n"})
    tpl = tpl_from(tmp_path, base_tpl([{"path": str(r.root)}], [{"action": "append", "file": "a.txt", "text": "y"}]))
    res = ChangeRunner(tpl, settings(tmp_path, keep_worktrees=True)).run().results[0]
    kept = [n for n in res.notes if "worktree kept" in n]
    assert kept and Path(kept[0].split("at ", 1)[1]).is_dir()
    # a second plan run clears the stale worktree and succeeds
    assert ChangeRunner(tpl, settings(tmp_path)).run().results[0].status == "planned"


def test_example_template_end_to_end(tmp_path):
    ex = Path(__file__).resolve().parents[2] / "examples" / "change-templates" / "ts-4109-audit-partition.yaml"
    tpl = load_template(ex)
    repos = {}
    for name, url in (("pg", "jdbc:postgresql://h/x"), ("my", "jdbc:mysql://h/x"), ("ora", "jdbc:oracle:thin:@h:1521/X")):
        repos[name] = make_repo(tmp_path, name, {
            "src/main/resources/application.yml": f"spring:\n  datasource:\n    url: {url}\n",
            "src/main/resources/db/changelog/db.changelog-master.xml": LB_MASTER_XML,
        })
    from src.release_agent.change.template import Target
    tpl.targets = [Target(name=n, path=str(r.root), vars={}) for n, r in repos.items()]
    summary = ChangeRunner(tpl, settings(tmp_path)).run()
    by = {r.name: r for r in summary.results}
    assert all(r.status == "planned" for r in by.values()), [(r.name, r.message) for r in by.values()]
    assert "PARTITION BY RANGE" in by["pg"].diff
    assert "PARTITION BY RANGE COLUMNS" in by["my"].diff or "PARTITION BY RANGE (" in by["my"].diff
    assert "INTERVAL" in by["ora"].diff
    for r in by.values():
        assert "db.changelog-master.xml" in r.diff
