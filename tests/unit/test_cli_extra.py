"""CLI paths not covered by test_cli.py: prod-check options, PR comments, CI env detection,
change / init / validate edge cases."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
import yaml

from src.release_agent import cli
from src.release_agent.cli import main
from src.release_agent.hosts.base import CommentResult
from src.release_agent.report import COMMENT_MARKER
from src.release_agent.report.bundle import BUNDLE_COMMENT_MARKER
from tests.conftest import RepoBuilder, git

CI_VARS = (
    "CI_MERGE_REQUEST_IID",
    "BITBUCKET_PR_ID",
    "SYSTEM_PULLREQUEST_PULLREQUESTID",
    "SYSTEM_PULLREQUEST_PULLREQUESTNUMBER",
    "PR_NUMBER",
    "CHANGE_ID",
    "GITHUB_EVENT_PATH",
    "GITHUB_REF",
    "GITHUB_REPOSITORY",
    "GITHUB_SERVER_URL",
    "CI_PROJECT_URL",
    "BITBUCKET_GIT_HTTP_ORIGIN",
    "BUILD_REPOSITORY_URI",
    "GITHUB_STEP_SUMMARY",
    "NO_COLOR",
)

CHECK_CFG = """
project: svc
plugins: [tests.unit.test_core]
demo:
  emit: ["{sev}:Cutover changeset detected"]
gating:
  mode: {mode}
"""


@pytest.fixture(autouse=True)
def clean_ci_env(monkeypatch):
    for k in CI_VARS:
        monkeypatch.delenv(k, raising=False)


class FakeHost:
    """Records upsert_comment calls instead of talking to a git host."""

    def __init__(self):
        self.calls: list[tuple[str, str, str]] = []
        self.factory_args: tuple | None = None

    def factory(self, remote, kind=None, api_url=None, token=None):
        self.factory_args = (remote, kind, api_url)
        return self

    def upsert_comment(self, pr_id, marker, body):
        self.calls.append((pr_id, marker, body))
        return CommentResult(id="1", action="created", url="https://example/c/1")


@pytest.fixture
def fake_host(monkeypatch) -> FakeHost:
    fh = FakeHost()
    monkeypatch.setattr("src.release_agent.hosts.host_for_remote", fh.factory)
    return fh


def check_repo(tmp_path: Path, sev="high", mode="block") -> RepoBuilder:
    r = RepoBuilder(tmp_path / "svc")
    r.commit({"release-agent.yaml": CHECK_CFG.format(sev=sev, mode=mode), "a.txt": "1"})
    r.commit({"a.txt": "2"})
    return r


def configmap(name: str, version: str) -> str:
    return (
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}-config\n"
        f"data:\n  namespace: ts-uat\n  version: {version}\n"
    )


@pytest.fixture
def prod(tmp_path: Path) -> dict:
    """Deploy repo bumping payment-service v1 -> v2 (clean) and ghost (unreachable, HIGH)."""
    p = RepoBuilder(tmp_path / "svc" / "payment-service")
    v1 = p.commit({"release-agent.yaml": "project: payment-service\n", "a.txt": "1"}, "v1")
    v2 = p.commit({"a.txt": "2"}, "PAY-77: fees")
    d = RepoBuilder(tmp_path / "prod")
    d.commit(
        {
            "release-bundle.yaml": f'repo_url: "{tmp_path / "svc"}/{{service}}"\n',
            "services/p.yaml": configmap("payment-service", v1),
        },
        "r1",
    )
    d.commit({"services/p.yaml": configmap("payment-service", v2)}, "r2")
    clean = d.root
    g = RepoBuilder(tmp_path / "prod-ghost")
    g.commit(
        {
            "release-bundle.yaml": f'repo_url: "{tmp_path / "svc"}/{{service}}"\n',
            "services/g.yaml": configmap("ghost", "a" * 40),
        },
        "r1",
    )
    g.commit({"services/g.yaml": configmap("ghost", "b" * 40)}, "r2")
    return {"clean": clean, "ghost": g.root, "tmp": tmp_path}


def pc(repo: Path, *extra: str) -> list[str]:
    return ["prod-check", "--repo", str(repo), "--base", "HEAD~1", "--head", "HEAD", *extra]


# --------------------------------------------------------------------------- prod-check


class TestProdCheck:
    def test_text_output_ready(self, prod, capsys):
        assert main(pc(prod["clean"])) == 0
        out = capsys.readouterr().out
        assert "PRODUCTION RELEASE CHECK: prod" in out
        assert "Ready to deploy" in out and "PAY-77: fees" in out
        assert "\x1b[" not in out  # never coloured when stdout is not a tty

    def test_blocked_exit_1_and_warn_override(self, prod, capsys):
        assert main(pc(prod["ghost"])) == 1
        assert main(pc(prod["ghost"], "--mode", "warn")) == 0
        out = capsys.readouterr().out
        assert "Warning (mode=warn): ghost: HIGH" in out

    def test_fail_on_override(self, prod, capsys):
        # a removed service is MEDIUM: only blocks with --fail-on medium
        d = RepoBuilder(prod["tmp"] / "prod-rm")
        d.commit({"services/x.yaml": configmap("x", "c" * 40)}, "r1")
        d.commit({"services/x.yaml": None}, "r2")
        assert main(pc(d.root)) == 0
        assert main(pc(d.root, "--fail-on", "medium")) == 1
        capsys.readouterr()

    def test_markdown_output_file_and_extra_writes(self, prod, tmp_path, capsys):
        out_md = tmp_path / "out" / "r.md"
        out_json = tmp_path / "more" / "r.json"
        code = main(
            pc(
                prod["clean"],
                "--format",
                "markdown",
                "--details",
                "-o",
                str(out_md),
                "--write",
                f"json={out_json}",
                "--write",
                f" text = {tmp_path / 'r.txt'} ",
            )
        )
        assert code == 0
        assert capsys.readouterr().out == ""
        md = out_md.read_text()
        assert md.startswith(BUNDLE_COMMENT_MARKER)
        assert "First deploy" not in md and "payment-service" in md
        assert json.loads(out_json.read_text())["services"][0]["direction"] == "upgrade"
        assert (tmp_path / "r.txt").read_text().startswith("PRODUCTION RELEASE CHECK")

    def test_bad_write_spec_exit_2(self, prod, capsys):
        assert main(pc(prod["clean"], "--write", "json")) == 2
        assert "--write expects FORMAT=PATH" in capsys.readouterr().err

    @pytest.mark.xfail(
        reason="BUG: --write with an unknown format raises a raw ValueError (traceback) "
        "instead of a usage error with exit code 2",
        raises=ValueError,
        strict=True,
    )
    def test_unknown_write_format_exit_2(self, prod, tmp_path, capsys):
        assert main(pc(prod["clean"], "--write", f"sarif={tmp_path / 'x.sarif'}")) == 2
        assert "unknown bundle report format" in capsys.readouterr().err

    @pytest.mark.xfail(
        reason="BUG: invalid gating.fail_on in release-bundle.yaml crashes with a ValueError "
        "traceback instead of exit 2",
        raises=ValueError,
        strict=True,
    )
    def test_bad_bundle_fail_on_exit_2(self, prod, tmp_path, capsys):
        bad = tmp_path / "bad.yaml"
        bad.write_text("gating:\n  fail_on: severe\n")
        assert main(pc(prod["clean"], "--bundle-config", str(bad))) == 2

    def test_step_summary_is_appended(self, prod, tmp_path, monkeypatch, capsys):
        summary = tmp_path / "summary.md"
        summary.write_text("before\n")
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
        assert main(pc(prod["clean"])) == 0
        text = summary.read_text()
        assert text.startswith("before\n## Production release check")
        assert BUNDLE_COMMENT_MARKER not in text

    def test_unwritable_step_summary_only_warns(self, prod, tmp_path, monkeypatch, caplog):
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path))  # a directory
        with caplog.at_level(logging.WARNING, logger="release_agent"):
            assert main(pc(prod["clean"])) == 0
        assert "could not write GitHub step summary" in caplog.text

    def test_bad_bundle_config_exit_2(self, prod, tmp_path, capsys):
        bad = tmp_path / "bad.yaml"
        bad.write_text("gating:\n  mode: maybe\n")
        assert main(pc(prod["clean"], "--bundle-config", str(bad))) == 2
        assert "gating.mode must be warn or block" in capsys.readouterr().err

    def test_bad_ref_exit_3(self, prod, capsys):
        assert main(["prod-check", "--repo", str(prod["clean"]), "--base", "nope"]) == 3

    def test_cache_dir_and_service_config(self, prod, tmp_path, capsys):
        cache = tmp_path / "cache"
        fallback = tmp_path / "svc.yaml"
        fallback.write_text("project: fallback\n")
        code = main(
            pc(
                prod["clean"],
                "--cache-dir",
                str(cache),
                "--service-config",
                str(fallback),
                "--format",
                "json",
                "--offline",
                "--parallel",
                "0",
            )
        )
        assert code == 0
        data = json.loads(capsys.readouterr().out)
        assert data["services"][0]["report"]["project"] == "payment-service"
        assert not cache.exists()  # local service repos are used in place

    def test_undeclared_env_fails_the_service(self, prod, capsys):
        assert main(pc(prod["clean"], "--env", "prod", "--format", "json")) == 1
        (svc,) = json.loads(capsys.readouterr().out)["services"]
        assert svc["error"].startswith("unknown environment 'prod'")
        assert svc["findings"][0]["rule"] == "release-bundle.check-failed"


class TestProdCheckComment:
    def test_no_remote_and_no_ci_env_exit_2(self, prod, capsys):
        assert main(pc(prod["clean"], "--post-comment")) == 2
        assert "cannot determine the git remote" in capsys.readouterr().err

    def test_no_pr_number_skips(self, prod, fake_host, caplog, capsys):
        git(prod["clean"], "remote", "add", "origin", "https://github.com/acme/prod.git")
        with caplog.at_level(logging.WARNING, logger="release_agent"):
            assert main(pc(prod["clean"], "--post-comment")) == 0
        assert "no PR/MR number" in caplog.text
        assert fake_host.calls == []

    def test_posts_bundle_comment(self, prod, fake_host, capsys):
        git(prod["clean"], "remote", "add", "origin", "https://github.com/acme/prod.git")
        code = main(
            pc(
                prod["clean"],
                "--post-comment",
                "--pr",
                "12",
                "--host",
                "github",
                "--api-url",
                "https://ghe/api",
            )
        )
        assert code == 0
        assert fake_host.factory_args == (
            "https://github.com/acme/prod.git",
            "github",
            "https://ghe/api",
        )
        ((pr, marker, body),) = fake_host.calls
        assert pr == "12" and marker == BUNDLE_COMMENT_MARKER
        assert body.startswith(BUNDLE_COMMENT_MARKER) and "payment-service" in body

    def test_remote_and_pr_from_ci_env(self, prod, fake_host, monkeypatch, capsys):
        monkeypatch.setenv("GITHUB_REPOSITORY", "acme/prod")
        monkeypatch.setenv("PR_NUMBER", "5")
        assert main(pc(prod["ghost"], "--post-comment")) == 1  # still blocked
        assert fake_host.factory_args[0] == "https://github.com/acme/prod.git"
        assert fake_host.calls[0][0] == "5"


# --------------------------------------------------------------------------- check


class TestCheckExtra:
    def test_only_and_skip_accept_commas(self, tmp_path, capsys):
        r = check_repo(tmp_path)
        assert main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--skip", "demo,x"]) == 2
        assert "unknown check 'x'" in capsys.readouterr().err
        assert main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--skip", "x,demo"]) == 2
        assert main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--skip", "demo,"]) == 0
        assert main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--only", " demo , "]) == 1
        capsys.readouterr()

    def test_markdown_details(self, tmp_path, capsys):
        r = check_repo(tmp_path, sev="info", mode="block")
        args = ["check", "--repo", str(r.root), "--base", "HEAD~1", "--format", "markdown"]
        assert main(args) == 0
        assert "Cutover changeset detected" not in capsys.readouterr().out
        assert main([*args, "--details"]) == 0
        assert "Cutover changeset detected" in capsys.readouterr().out

    def test_explicit_config_path(self, tmp_path, capsys):
        r = check_repo(tmp_path)
        cfg = tmp_path / "other.yaml"
        cfg.write_text(CHECK_CFG.format(sev="low", mode="block"))
        assert main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--config", str(cfg)]) == 0
        capsys.readouterr()

    def test_unwritable_step_summary_only_warns(self, tmp_path, monkeypatch, caplog, capsys):
        r = check_repo(tmp_path, mode="warn")
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path))
        with caplog.at_level(logging.WARNING, logger="release_agent"):
            assert main(["check", "--repo", str(r.root), "--base", "HEAD~1"]) == 0
        assert "could not write GitHub step summary" in caplog.text

    def test_post_comment_without_remote_exit_2(self, tmp_path, capsys):
        r = check_repo(tmp_path, mode="warn")
        args = ["check", "--repo", str(r.root), "--base", "HEAD~1", "--post-comment"]
        assert main(args) == 2
        assert "cannot determine the git remote" in capsys.readouterr().err

    def test_post_comment_posts_report(self, tmp_path, fake_host, capsys):
        r = check_repo(tmp_path, mode="block")
        git(r.root, "remote", "add", "origin", "git@gitlab.com:acme/svc.git")
        args = ["check", "--repo", str(r.root), "--base", "HEAD~1", "--post-comment", "--pr", "3"]
        assert main(args) == 1
        ((pr, marker, body),) = fake_host.calls
        assert (pr, marker) == ("3", COMMENT_MARKER)
        assert "Cutover changeset detected" in body
        assert fake_host.factory_args == ("git@gitlab.com:acme/svc.git", None, None)


# --------------------------------------------------------------------------- CI env helpers


class TestCiEnv:
    @pytest.mark.parametrize(
        "key",
        [
            "CI_MERGE_REQUEST_IID",
            "BITBUCKET_PR_ID",
            "SYSTEM_PULLREQUEST_PULLREQUESTID",
            "SYSTEM_PULLREQUEST_PULLREQUESTNUMBER",
            "PR_NUMBER",
            "CHANGE_ID",
        ],
    )
    def test_pr_number_env_vars(self, monkeypatch, key):
        monkeypatch.setenv(key, "77")
        assert cli._ci_pr_number() == "77"

    def test_pr_number_none(self):
        assert cli._ci_pr_number() is None

    def test_event_file_top_level_number(self, monkeypatch, tmp_path):
        ev = tmp_path / "e.json"
        ev.write_text(json.dumps({"number": 8}))
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(ev))
        assert cli._ci_pr_number() == "8"

    def test_bad_event_file_falls_back_to_ref(self, monkeypatch, tmp_path):
        ev = tmp_path / "e.json"
        ev.write_text("{not json")
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(ev))
        assert cli._ci_pr_number() is None
        monkeypatch.setenv("GITHUB_REF", "refs/pull/31/merge")
        assert cli._ci_pr_number() == "31"

    def test_push_event_has_no_pr(self, monkeypatch, tmp_path):
        ev = tmp_path / "e.json"
        ev.write_text(json.dumps({"ref": "refs/heads/main"}))
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(ev))
        monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
        assert cli._ci_pr_number() is None

    def test_missing_event_file_is_ignored(self, monkeypatch, tmp_path):
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(tmp_path / "missing.json"))
        assert cli._ci_pr_number() is None

    @pytest.mark.parametrize(
        "env, expected",
        [
            ({"GITHUB_REPOSITORY": "a/b"}, "https://github.com/a/b.git"),
            (
                {"GITHUB_REPOSITORY": "a/b", "GITHUB_SERVER_URL": "https://ghe.corp"},
                "https://ghe.corp/a/b.git",
            ),
            ({"CI_PROJECT_URL": "https://gitlab.com/g/p"}, "https://gitlab.com/g/p.git"),
            (
                {"BITBUCKET_GIT_HTTP_ORIGIN": "https://bitbucket.org/w/r"},
                "https://bitbucket.org/w/r",
            ),
            (
                {"BUILD_REPOSITORY_URI": "https://dev.azure.com/o/p/_git/r"},
                "https://dev.azure.com/o/p/_git/r",
            ),
            ({}, None),
        ],
    )
    def test_ci_remote(self, monkeypatch, env, expected):
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        assert cli._ci_remote() == expected

    def test_ci_remote_github_wins(self, monkeypatch):
        monkeypatch.setenv("GITHUB_REPOSITORY", "a/b")
        monkeypatch.setenv("CI_PROJECT_URL", "https://gitlab.com/g/p")
        assert cli._ci_remote() == "https://github.com/a/b.git"

    def test_split(self):
        assert cli._split([]) == []
        assert cli._split(["a,b", " c ", ",,", "d, ,e"]) == ["a", "b", "c", "d", "e"]


# --------------------------------------------------------------------------- change


def _change_template(tmp_path: Path, target: Path) -> Path:
    tpl = {
        "id": "TS-1",
        "title": "Add flag file",
        "targets": [{"path": str(target)}],
        "steps": [{"action": "create_file", "path": "flag-{{ who }}.txt", "content": "on\n"}],
        "variables": {"who": "default"},
    }
    p = tmp_path / "tpl" / "change.yaml"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(tpl), encoding="utf-8")
    return p


class TestChange:
    def test_missing_action_exit_2(self, capsys):
        assert main(["change"]) == 2
        assert "usage: release-agent change plan|apply" in capsys.readouterr().err

    def test_bad_var_exit_2(self, tmp_path, capsys):
        r = RepoBuilder(tmp_path / "t")
        r.commit({"README.md": "x"})
        tpl = _change_template(tmp_path, r.root)
        assert main(["change", "plan", str(tpl), "--var", "novalue"]) == 2
        assert "--var expects KEY=VALUE" in capsys.readouterr().err

    def test_missing_template_exit_2(self, tmp_path, capsys):
        assert main(["change", "plan", str(tmp_path / "missing.yaml")]) == 2

    @pytest.mark.parametrize("fmt", ["text", "markdown", "json"])
    def test_plan_formats(self, tmp_path, capsys, fmt):
        r = RepoBuilder(tmp_path / "t")
        r.commit({"README.md": "x"})
        tpl = _change_template(tmp_path, r.root)
        code = main(
            [
                "change",
                "plan",
                str(tpl),
                "--var",
                "who=ops=team",
                "--workspace",
                str(tmp_path / "ws"),
                "--no-check",
                "--format",
                fmt,
            ]
        )
        out = capsys.readouterr().out
        assert code == 0, out
        assert not (r.root / "flag-ops=team.txt").exists()  # plan never touches the repo
        if fmt == "json":
            data = json.loads(out)
            assert data["mode"] == "plan" and data["exit_code"] == 0
            assert data["results"][0]["status"] == "planned"
        elif fmt == "markdown":
            assert out.startswith("## Change TS-1: Add flag file")
            assert "flag-ops=team.txt" in out  # the value keeps everything after the first '='
        else:
            assert out.startswith("Change TS-1: Add flag file [plan]")
            assert "planned" in out

    def test_plan_output_file(self, tmp_path, capsys):
        r = RepoBuilder(tmp_path / "t")
        r.commit({"README.md": "x"})
        tpl = _change_template(tmp_path, r.root)
        out = tmp_path / "o" / "plan.md"
        args = [
            "change",
            "plan",
            str(tpl),
            "--workspace",
            str(tmp_path / "ws"),
            "--no-check",
            "--format",
            "markdown",
            "-o",
            str(out),
        ]
        assert main(args) == 0
        assert capsys.readouterr().out == ""
        assert "flag-default.txt" in out.read_text()

    def test_unknown_target_filter(self, tmp_path, capsys):
        r = RepoBuilder(tmp_path / "t")
        r.commit({"README.md": "x"})
        tpl = _change_template(tmp_path, r.root)
        args = [
            "change",
            "plan",
            str(tpl),
            "--workspace",
            str(tmp_path / "ws"),
            "--target",
            "nope,other",
            "--format",
            "json",
        ]
        code = main(args)
        data = json.loads(capsys.readouterr().out)
        assert code == data["exit_code"] == 2
        assert data["error"]

    def test_apply_commits_on_branch(self, tmp_path, capsys):
        r = RepoBuilder(tmp_path / "t")
        r.commit({"README.md": "x"})
        tpl = _change_template(tmp_path, r.root)
        args = [
            "change",
            "apply",
            str(tpl),
            "--workspace",
            str(tmp_path / "ws"),
            "--no-check",
            "--format",
            "json",
        ]
        assert main(args) == 0
        data = json.loads(capsys.readouterr().out)
        res = data["results"][0]
        assert res["status"] in ("committed", "applied"), res
        assert res["branch"] in git(r.root, "branch", "--list")


# --------------------------------------------------------------------------- init / validate


class TestInitValidate:
    def test_init_not_a_directory(self, tmp_path, capsys):
        assert main(["init", "--repo", str(tmp_path / "missing")]) == 2
        assert "not a directory" in capsys.readouterr().err

    def test_init_stdout_writes_nothing(self, tmp_path, capsys):
        r = RepoBuilder(tmp_path / "svc")
        r.commit({"schemas/order.avsc": "{}"})
        assert main(["init", "--repo", str(r.root), "--stdout"]) == 0
        out = capsys.readouterr().out
        assert "schemas: avro" in out
        assert not (r.root / "release-agent.yaml").exists()

    def test_init_custom_output(self, tmp_path, capsys):
        r = RepoBuilder(tmp_path / "svc")
        r.commit({"schemas/order.avsc": "{}"})
        out = tmp_path / "elsewhere.yaml"
        assert main(["init", "--repo", str(r.root), "-o", str(out)]) == 0
        assert f"wrote {out}" in capsys.readouterr().out
        assert "schemas: avro" in out.read_text()
        assert main(["validate", "--config", str(out)]) == 0
        assert "OK:" in capsys.readouterr().out

    def test_validate_reports_summary(self, tmp_path, capsys):
        cfg = tmp_path / "ra.yaml"
        cfg.write_text(
            "project: shop\nmigrations: liquibase\nenvironments:\n  prod: {}\n"
            "gating:\n  mode: warn\n  fail_on: medium\n"
        )
        assert main(["validate", "--config", str(cfg)]) == 0
        out = capsys.readouterr().out
        assert "project 'shop'" in out and "migrations (liquibase)" in out
        assert "environments: prod" in out and "gating: warn/MEDIUM" in out

    def test_validate_with_template(self, tmp_path, capsys):
        cfg = tmp_path / "ra.yaml"
        cfg.write_text("project: shop\n")
        tpl = _change_template(tmp_path, tmp_path)
        assert main(["validate", "--config", str(cfg), "--template", str(tpl)]) == 0
        out = capsys.readouterr().out
        assert f"OK: template {tpl}: TS-1" in out

    def test_validate_bad_template_exit_2(self, tmp_path, capsys):
        cfg = tmp_path / "ra.yaml"
        cfg.write_text("project: shop\n")
        bad = tmp_path / "bad.yaml"
        bad.write_text("id: X\n")
        assert main(["validate", "--config", str(cfg), "--template", str(bad)]) == 2

    def test_validate_missing_config_exit_2(self, tmp_path, capsys):
        assert main(["validate", "--repo", str(tmp_path)]) == 2


# --------------------------------------------------------------------------- misc


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.startswith("release-agent ")


def test_list_checks_json_is_valid(capsys):
    assert main(["list-checks", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert "migrations" in data
    m = data["migrations"]
    assert m["default_adapter"] in m["adapters"]
    for opts in m["adapters"].values():
        for o in opts.values():
            assert set(o) == {"type", "default", "required", "help"}


def test_emit_creates_parent_dirs(tmp_path):
    target = tmp_path / "a" / "b" / "c.txt"
    cli._emit("hello", str(target))
    assert target.read_text() == "hello"
