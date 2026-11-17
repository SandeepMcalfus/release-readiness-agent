"""Core: config, globbing, YAML helpers, git workspaces, engine, reports."""

from __future__ import annotations

import json
from datetime import date

import pytest

from src.release_agent.checks.base import Adapter, Check, Opt, register_check
from src.release_agent.config import load_config, parse_config
from src.release_agent.engine import RunOptions, run_checks
from src.release_agent.errors import ConfigError, GitError
from src.release_agent.models import CheckStatus, Severity
from src.release_agent.report import render
from src.release_agent.util.paths import glob_match
from src.release_agent.util.yamlutil import deep_merge, detemplate, flatten, load_documents
from src.release_agent.vcs import open_workspace
from tests.conftest import RepoBuilder, git

# --------------------------------------------------------------------------- test plugin


@register_check
class DemoCheck(Check):
    name = "demo"
    title = "Demo"
    default_adapter = "basic"


@DemoCheck.adapter("basic")
class DemoAdapter(Adapter):
    OPTIONS = {
        "emit": Opt(list, [], "list of severity:title findings to emit"),
        "crash": Opt(bool, False),
        "count": Opt(int, 1),
    }

    def run(self, ctx):
        if self.options["crash"]:
            raise RuntimeError("boom")
        out = []
        for spec in self.options["emit"]:
            sev, title = spec.split(":", 1)
            out.append(ctx.finding(f"demo.{title.lower().replace(' ', '-')}", sev, title,
                                   action="Do something", subject=title))
        if not out:
            ctx.summary = "All good"
        return out


@register_check
class DemoCheck2(Check):
    name = "demo2"
    title = "Demo 2"
    default_adapter = "basic"


@DemoCheck2.adapter("basic")
class Demo2Adapter(Adapter):
    OPTIONS = {}

    def run(self, ctx):
        ctx.summary = "Nothing to do"
        ctx.skipped = True
        return []


# --------------------------------------------------------------------------- globbing


@pytest.mark.parametrize(
    "pattern,path,expected",
    [
        ("**/*.sql", "db/V1__a.sql", True),
        ("**/*.sql", "V1__a.sql", True),
        ("*.sql", "deep/dir/x.sql", True),          # no slash -> basename anywhere
        ("db/*.sql", "db/sub/x.sql", False),
        ("db/**/*.sql", "db/sub/x.sql", True),
        ("db/**/*.sql", "db/x.sql", True),
        ("**/values-{dev,prod}.yaml", "helm/values-prod.yaml", True),
        ("**/values-{dev,prod}.yaml", "helm/values-qa.yaml", False),
        ("src/[ab].txt", "src/a.txt", True),
        ("./src/*.txt", "src/a.txt", True),
        ("**", "anything/at/all", True),
    ],
)
def test_glob(pattern, path, expected):
    assert glob_match(pattern, path) is expected


# --------------------------------------------------------------------------- yaml


def test_yaml_tolerates_helm_templates():
    text = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ include "chart.fullname" . }}
  {{- if .Values.labels }}
  labels: x
  {{- end }}
data:
  key: {{ .Values.foo | quote }}
---
kind: Second
"""
    docs = load_documents(text)
    assert len(docs) == 2
    assert docs[0]["data"]["key"].startswith("__TPL__")
    _, mapping = detemplate(text)
    assert any(".Values.foo" in v for v in mapping.values())


def test_yaml_custom_tags_and_dupes():
    docs = load_documents("a: !Ref foo\nb: 1\nb: 2\n")
    assert docs == [{"a": "foo", "b": 2}]


def test_flatten_and_merge():
    assert flatten({"a": {"b": 1, "c": [1, 2]}, "d": {}}) == {"a.b": 1, "a.c": [1, 2], "d": {}}
    merged = deep_merge({"a": {"b": 1, "c": 2}, "x": 1}, {"a": {"c": 3, "b": None}})
    assert merged == {"a": {"c": 3}, "x": 1}


# --------------------------------------------------------------------------- config


def test_compact_and_explicit_config():
    cfg = parse_config({
        "project": "svc",
        "demo": "basic",
        "checks": {"demo2": {"enabled": False}},
        "environments": ["dev", {"name": "prod", "gcp_project": "p-prod"}],
        "target_environments": ["prod"],
        "rules": {"low_traffic": ["cutover"], "severity": {"demo.x": "low"}},
        "gating": {"mode": "block", "fail_on": "medium"},
    })
    assert cfg.checks["demo"].enabled and cfg.checks["demo"].adapter == "basic"
    assert cfg.checks["demo"].options == {"emit": [], "crash": False, "count": 1}
    assert not cfg.checks["demo2"].enabled
    assert [e.name for e in cfg.targets()] == ["prod"]
    assert cfg.env("prod").expand("{gcp_project}/{env}/{unknown}") == "p-prod/prod/{unknown}"
    assert cfg.low_traffic_patterns == ["cutover"]
    assert cfg.severity_override("demo.x") == Severity.LOW
    assert cfg.gating.mode == "block" and cfg.gating.fail_on == Severity.MEDIUM


@pytest.mark.parametrize(
    "raw,msg",
    [
        ({}, "'project'"),
        ({"project": "x", "demmo": "basic"}, "did you mean 'demo'"),
        ({"project": "x", "demo": "nope"}, "unknown adapter"),
        ({"project": "x", "demo": {"emitt": []}}, "Did you mean 'emit'"),
        ({"project": "x", "demo": {"count": "three"}}, "must be int"),
        ({"project": "x", "demo": {"count": True}}, "must be an integer"),
        ({"project": "x", "version": 9}, "unsupported config version"),
        ({"project": "x", "environments": ["a", "a"]}, "declared twice"),
        ({"project": "x", "target_environments": ["prod"]}, "not declared"),
        ({"project": "x", "gating": {"mode": "explode"}}, "gating.mode"),
        ({"project": "x", "gating": {"fail_on": "catastrophic"}}, "unknown severity"),
        ({"project": "x", "waivers": [{"rule": "a"}]}, "reason"),
        ({"project": "x", "waivers": [{"rule": "a", "reason": "r", "expires": "soon"}]}, "YYYY-MM-DD"),
        ({"project": "x", "demo": "basic", "checks": {"demo": "basic"}}, "configured twice"),
        ({"project": "x", "plugins": ["no.such.module"]}, "could not import plugin"),
        ({"project": "x", "rules": {"severity": {"a": "huge"}}}, "rules.severity.a"),
    ],
)
def test_config_errors(raw, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config(raw)


def test_load_config_from_repo(tmp_path):
    (tmp_path / "release-agent.yaml").write_text("project: from-file\ndemo: true\n")
    cfg = load_config(repo_root=tmp_path)
    assert cfg.project == "from-file" and cfg.source.endswith("release-agent.yaml")
    with pytest.raises(ConfigError, match="release-agent init"):
        load_config(repo_root=tmp_path / "missing")
    (tmp_path / "bad.yaml").write_text("project: [unclosed\n")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(tmp_path / "bad.yaml")
    (tmp_path / "list.yaml").write_text("- a\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(tmp_path / "list.yaml")
    (tmp_path / "empty.yaml").write_text("")
    with pytest.raises(ConfigError, match="project"):
        load_config(tmp_path / "empty.yaml")


# --------------------------------------------------------------------------- vcs


def test_workspace_refs_renames_and_deletes(tmp_path):
    r = RepoBuilder(tmp_path / "r")
    base = r.commit({"a.txt": "a\n" * 20, "b.txt": "b", "c.txt": "c"}, "base")
    git(r.root, "mv", "a.txt", "renamed.txt")
    head = r.commit({"b.txt": "changed", "c.txt": None, "new.txt": "n"}, "head")
    ws = open_workspace(r.root, base=base, head=head)
    by = {c.path: c for c in ws.changes.files}
    assert by["renamed.txt"].status == "R" and by["renamed.txt"].old_path == "a.txt"
    assert by["b.txt"].status == "M" and by["c.txt"].status == "D" and by["new.txt"].status == "A"
    assert ws.base.read_text("b.txt") == "b" and ws.head.read_text("b.txt") == "changed"
    assert ws.head.read_text("c.txt") is None
    # touched() matches old paths of renames too
    assert [c.path for c in ws.changes.touched(["a.txt"])] == ["renamed.txt"]


def test_workspace_worktree_includes_uncommitted_and_untracked(tmp_path):
    r = RepoBuilder(tmp_path / "r")
    r.commit({"a.txt": "a", ".gitignore": "ignored.txt\n"})
    r.write({"a.txt": "dirty", "untracked.txt": "u", "ignored.txt": "i"})
    ws = open_workspace(r.root)
    paths = {c.path: c.status for c in ws.changes.files}
    assert paths == {"a.txt": "M", "untracked.txt": "A"}
    assert ws.head.read_text("a.txt") == "dirty"
    assert "ignored.txt" not in ws.head.list_files()


def test_workspace_merge_base_with_default_branch(tmp_path):
    r = RepoBuilder(tmp_path / "r")
    r.commit({"a.txt": "1"}, "c1")
    r.branch("feature")
    r.commit({"f.txt": "feature"}, "feature work")
    r.checkout("main")
    r.commit({"main-only.txt": "m"}, "main moves on")
    r.checkout("feature")
    ws = open_workspace(r.root, head="feature")
    assert [c.path for c in ws.changes.files] == ["f.txt"]  # main-only.txt is not part of the PR
    assert any("merge-base" in n for n in ws.notes)


def test_workspace_release_uses_previous_tag(tmp_path):
    r = RepoBuilder(tmp_path / "r")
    r.commit({"a.txt": "1"})
    r.tag("v1.0.0")
    r.commit({"b.txt": "2"})
    r.tag("v1.1.0")
    r.commit({"c.txt": "3"})
    ws = open_workspace(r.root, release="v1.1.0")
    assert ws.base_label == "v1.0.0" and ws.head_label == "v1.1.0"
    assert [c.path for c in ws.changes.files] == ["b.txt"]


def test_workspace_errors_and_fallbacks(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "x.txt").write_text("x")
    ws = open_workspace(plain)
    assert ws.changes.full_scan and ws.changes.paths() == ["x.txt"]
    with pytest.raises(GitError, match="not a git repository"):
        open_workspace(plain, base="main")
    with pytest.raises(GitError, match="does not exist"):
        open_workspace(tmp_path / "nope")

    r = RepoBuilder(tmp_path / "r")
    r.write({"a.txt": "a"})
    ws = open_workspace(r.root)  # no commits yet
    assert ws.changes.full_scan and "a.txt" in ws.changes.paths()
    r.commit({"a.txt": "a"})
    with pytest.raises(GitError, match="cannot resolve git ref 'does-not-exist'"):
        open_workspace(r.root, base="does-not-exist")


def test_workspace_subdirectory_uses_toplevel(tmp_path):
    r = RepoBuilder(tmp_path / "r")
    base = r.commit({"sub/a.txt": "1"})
    head = r.commit({"sub/a.txt": "2"})
    ws = open_workspace(r.root / "sub", base=base, head=head)
    assert ws.root == r.root.resolve() and ws.changes.paths() == ["sub/a.txt"]


def test_workspace_base_dir(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "d").mkdir(parents=True)
    (b / "d").mkdir(parents=True)
    (a / "d/x.txt").write_text("1")
    (b / "d/x.txt").write_text("2")
    (b / "d/y.txt").write_text("new")
    ws = open_workspace(b, base_dir=a)
    assert {c.path: c.status for c in ws.changes.files} == {"d/x.txt": "M", "d/y.txt": "A"}


def test_binary_and_path_escape(tmp_path):
    r = RepoBuilder(tmp_path / "r")
    (r.root / "bin.dat").write_bytes(b"\x00\x01\x02")
    r.commit({"a.txt": "a"})
    ws = open_workspace(r.root)
    assert ws.head.read_text("bin.dat") is None
    assert ws.head.read_bytes("../../etc/passwd") is None


# --------------------------------------------------------------------------- engine


def _ws(tmp_path):
    r = RepoBuilder(tmp_path / "r")
    base = r.commit({"a.txt": "1"})
    head = r.commit({"a.txt": "2"})
    return open_workspace(r.root, base=base, head=head)


def test_engine_report_and_gate(tmp_path):
    cfg = parse_config({"project": "svc", "demo": {"emit": ["high:Cutover", "medium:Config", "info:Note"]},
                        "demo2": True, "gating": {"mode": "block"}})
    report = run_checks(cfg, _ws(tmp_path), RunOptions(parallel=1))
    c = report.counts()
    assert (c["HIGH"], c["MEDIUM"], c["INFO"], c["OK"]) == (1, 1, 1, 1)
    assert report.gate.blocked and report.gate.threshold_reached
    demo = next(r for r in report.results if r.check == "demo")
    assert demo.status == CheckStatus.FINDINGS
    skipped = next(r for r in report.results if r.check == "demo2")
    assert skipped.status == CheckStatus.SKIPPED

    warn = run_checks(cfg, _ws(tmp_path / "w"), RunOptions(mode="warn"))
    assert warn.gate.threshold_reached and not warn.gate.blocked


def test_engine_isolates_crashing_check(tmp_path):
    cfg = parse_config({"project": "svc", "demo": {"crash": True}, "demo2": True})
    report = run_checks(cfg, _ws(tmp_path))
    demo = next(r for r in report.results if r.check == "demo")
    assert demo.status == CheckStatus.ERROR and "boom" in demo.error
    assert demo.findings[0].severity == Severity.MEDIUM  # gating.check_errors default
    assert any(r.check == "demo2" for r in report.results)


def test_engine_overrides_disabled_and_waivers(tmp_path):
    cfg = parse_config({
        "project": "svc",
        "demo": {"emit": ["high:Cutover", "high:Secret", "medium:Config", "medium:Dropped"]},
        "rules": {"severity": {"demo.config": "high"}, "disabled": ["demo.dropped"]},
        "waivers": [
            {"rule": "demo.secret", "reason": "created by OPS-1", "expires": "2099-01-01"},
            {"rule": "demo.cutover", "reason": "old", "expires": "2000-01-01"},
        ],
        "gating": {"mode": "block"},
    })
    report = run_checks(cfg, _ws(tmp_path))
    by = {f.rule: f for f in report.findings}
    assert "demo.dropped" not in by
    assert by["demo.config"].severity == Severity.HIGH and by["demo.config"].original_severity == Severity.MEDIUM
    assert by["demo.secret"].waived and "OPS-1" in by["demo.secret"].waiver_reason
    assert not by["demo.cutover"].waived  # expired waiver
    assert any("expired" in n for r in report.results for n in r.notes)
    assert report.counts()["WAIVED"] == 1


def test_engine_only_skip_and_unknown(tmp_path):
    cfg = parse_config({"project": "svc", "demo": True, "demo2": True})
    r = run_checks(cfg, _ws(tmp_path), RunOptions(only=["demo2"]))
    assert [x.check for x in r.results] == ["demo2"]
    r = run_checks(cfg, _ws(tmp_path / "2"), RunOptions(skip=["demo2"]))
    assert [x.check for x in r.results] == ["demo"]
    with pytest.raises(ConfigError, match="unknown check"):
        run_checks(cfg, _ws(tmp_path / "3"), RunOptions(only=["nope"]))
    with pytest.raises(ConfigError, match="unknown environment"):
        run_checks(cfg, _ws(tmp_path / "4"), RunOptions(environments=["prod"]))


def test_waiver_match_regex_env_and_wildcard():
    from src.release_agent.config import Waiver
    from src.release_agent.models import Finding

    f = Finding("secrets", "secrets.missing", Severity.HIGH, "Key missing", subject="db-password",
                environment="prod")
    assert Waiver("secrets.*", "db-.*", "r", None).matches(f)
    assert Waiver("*", None, "r", None).matches(f)
    assert not Waiver("secrets.missing", None, "r", None, environment="dev").matches(f)
    assert not Waiver("secrets.missing", "api-key", "r", None).matches(f)
    assert Waiver("secrets.missing", "[unclosed", "r", None).matches(
        Finding("secrets", "secrets.missing", Severity.HIGH, "x", subject="[unclosed"))
    assert Waiver("a", None, "r", date(2020, 1, 1)).is_expired(date(2020, 1, 2))


# --------------------------------------------------------------------------- reports


def test_renderers(tmp_path):
    cfg = parse_config({"project": "svc", "demo": {"emit": ["high:Cutover | pipe", "low:Minor"]},
                        "demo2": True})
    report = run_checks(cfg, _ws(tmp_path))
    text = render(report, "text")
    assert "Release readiness report: svc" in text and "1 HIGH" in text and "GATE: WARN" in text
    md = render(report, "markdown")
    assert md.startswith("<!-- release-readiness-agent:report -->")
    assert "Cutover \\| pipe" in md and "| 🟢 OK |" in md
    data = json.loads(render(report, "json"))
    assert data["counts"]["HIGH"] == 1 and data["schema_version"] == 1
    sarif = json.loads(render(report, "sarif"))
    assert sarif["runs"][0]["results"][0]["level"] == "error"
    html = render(report, "html")
    assert "<table>" in html and "Cutover | pipe" in html and "<script" not in html
    with pytest.raises(ValueError):
        render(report, "pdf")


def test_html_escapes_untrusted_content(tmp_path):
    cfg = parse_config({"project": "<b>x</b>", "demo": {"emit": ["high:<script>alert(1)</script>"]}})
    report = run_checks(cfg, _ws(tmp_path))
    html = render(report, "html")
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    md = render(report, "markdown")
    assert "<!--" not in md.split("\n", 1)[1]  # only our marker may open an HTML comment


def test_markdown_shows_tag_like_words(tmp_path):
    """GitHub drops unknown HTML tags: '<rollback>' must arrive escaped, code spans literal."""
    cfg = parse_config({"project": "svc", "demo": {"emit": ["low:Add a <rollback> block & List<String> fix"]}})
    report = run_checks(cfg, _ws(tmp_path))
    md = render(report, "markdown")
    assert "Add a &lt;rollback&gt; block &amp; List&lt;String&gt; fix" in md
    assert "<rollback>" not in md
    assert "## Release readiness report: `svc`" in md


def test_all_builtin_checks_load():
    """Load failures are isolated at runtime, but a shipped check must never fail to import."""
    from src.release_agent.checks import LOAD_ERRORS
    from src.release_agent.checks.base import registry

    reg = registry()
    assert LOAD_ERRORS == {}
    assert {"migrations", "workflows", "schemas", "config", "secrets", "messaging"} <= set(reg)


@pytest.mark.parametrize(
    "pattern,path,expected",
    [
        ("**/application{,-*}.yml", "src/application.yml", True),
        ("**/application{,-*}.yml", "src/application-prod.yml", True),
        ("**/application{,-*}.yml", "src/applicationprod.yml", False),
        ("**/*.{y{a,}ml,json}", "a/b.yml", True),
        ("**/*.{y{a,}ml,json}", "a/b.yaml", True),
        ("**/*.{y{a,}ml,json}", "a/b.toml", False),
        ("**/{db,sql}/**/*.sql", "x/db/v/1.sql", True),
        ("unclosed{a", "unclosed{a", True),
    ],
)
def test_glob_braces_with_wildcards(pattern, path, expected):
    assert glob_match(pattern, path) is expected
