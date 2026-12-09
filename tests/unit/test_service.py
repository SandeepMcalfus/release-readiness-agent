"""service.py entry points (plain dicts in, plain dicts out), __main__, and agent gaps."""

from __future__ import annotations

import asyncio
import importlib
import runpy
import sys
import types
from pathlib import Path

import pytest
import yaml

from src.release_agent import __version__, service
from src.release_agent.errors import ConfigError
from tests.conftest import RepoBuilder

# ---------------------------------------------------------------------------- helpers


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, []),
        ("", []),
        ("a, b  c,,d", ["a", "b", "c", "d"]),
        ("a\nb", ["a", "b"]),
        (["x", 1, "y"], ["x", "1", "y"]),
        (("p",), ["p"]),
        ([], []),
    ],
)
def test_as_list(value, expected):
    assert service._as_list(value) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        ("1", True),
        (" TRUE ", True),
        ("yes", True),
        ("y", True),
        ("on", True),
        ("0", False),
        ("false", False),
        ("nope", False),
        ("", False),
        (True, True),
        (False, False),
        (1, True),
        (0, False),
        (None, False),
    ],
)
def test_truthy(value, expected):
    assert service._truthy(value) is expected


def test_safe_wraps_release_agent_errors_and_copies_payload():
    seen = {}

    @service._safe
    def boom(payload):
        """doc"""
        seen["payload"] = payload
        payload["mutated"] = True
        raise ConfigError("bad config")

    original = {"a": 1}
    out = boom(original)
    assert out == {
        "status": "error",
        "error_type": "ConfigError",
        "error": "bad config",
        "exit_code": 2,
        "agent_version": __version__,
    }
    assert "mutated" not in original  # wrapper passes a copy
    assert boom.__name__ == "boom" and boom.__doc__ == "doc"


def test_safe_accepts_none_payload():
    @service._safe
    def echo(payload):
        return {"status": "ok", "payload": payload}

    assert echo(None) == {"status": "ok", "payload": {}}


def test_safe_wraps_unexpected_exceptions():
    @service._safe
    def crash(payload):
        raise RuntimeError("kaboom")

    out = crash({})
    assert out["status"] == "error" and out["error_type"] == "RuntimeError"
    assert out["exit_code"] == 3 and "kaboom" in out["trace"]


# ---------------------------------------------------------------------------- _RepoCheckout


@pytest.mark.parametrize("url", ["https://h/x.git", "http://h/x.git", "git@h:x.git", "ssh://h/x"])
def test_repo_checkout_treats_url_paths_as_urls(url):
    co = service._RepoCheckout({"repo_path": url, "head": "main"})
    assert co.url == url and co.path is None and co.ref == "main"


def test_repo_checkout_defaults_and_checkout_precedence():
    co = service._RepoCheckout({"checkout": "v1", "head": "v2"})
    assert co.path == "." and co.url is None and co.ref == "v1"
    assert service._RepoCheckout({"repo": "some/dir"}).path == "some/dir"


def test_repo_checkout_missing_local_path_raises(tmp_path):
    with pytest.raises(ConfigError, match="repository path not found"):
        with service._RepoCheckout({"repo_path": str(tmp_path / "nope")}):
            pass


def test_repo_checkout_clones_url_and_cleans_up(tmp_path):
    r = RepoBuilder(tmp_path / "origin")
    r.commit({"a.txt": "1"}, "one")
    r.commit({"a.txt": "2"}, "two")
    co = service._RepoCheckout({"repo_url": str(r.root), "head": "main"})
    with co as dest:
        assert (dest / "a.txt").read_text() == "2"
        tmp = co._tmp
        assert tmp and Path(tmp).is_dir()
    assert not Path(tmp).exists()


def test_repo_checkout_clone_defaults_to_head(tmp_path):
    r = RepoBuilder(tmp_path / "origin")
    r.commit({"a.txt": "only"})
    with service._RepoCheckout({"repo_url": str(r.root)}) as dest:
        assert (dest / "a.txt").read_text() == "only"


# ---------------------------------------------------------------------------- release_check


@pytest.fixture
def two_commit_repo(tmp_path) -> RepoBuilder:
    r = RepoBuilder(tmp_path / "svc")
    r.commit({"README.md": "x", "release-agent.yaml": "project: from-repo\n"}, "base")
    r.commit({"README.md": "y"}, "head")
    return r


def test_release_check_ok_with_formats_and_options(two_commit_repo):
    out = service.release_check(
        {
            "repo_path": str(two_commit_repo.root),
            "base": "HEAD~1",
            "head": "HEAD",
            "config_text": "project: svc\n",
            "formats": "markdown, text, json",
            "only": "migrations",
            "skip": ["secrets"],
            "offline": "yes",
            "mode": "block",
            "fail_on": "high",
        }
    )
    assert out["status"] == "ok" and out["exit_code"] == 0
    assert set(out["rendered"]) == {"markdown", "text"}  # json is never pre-rendered
    assert out["agent_version"] == __version__
    assert out["report"]["project"] == "svc"
    assert "gate" in out and isinstance(out["counts"], dict)


def test_release_check_reads_config_from_repo_root(two_commit_repo):
    out = service.release_check(
        {"repo_path": str(two_commit_repo.root), "base": "HEAD~1", "head": "HEAD", "offline": True}
    )
    assert out["status"] == "ok", out
    assert out["report"]["project"] == "from-repo"
    assert list(out["rendered"]) == ["markdown"]  # default format


def test_release_check_explicit_config_path(two_commit_repo, tmp_path):
    cfg = tmp_path / "custom.yaml"
    cfg.write_text("project: from-path\n")
    out = service.release_check(
        {
            "repo_path": str(two_commit_repo.root),
            "base": "HEAD~1",
            "head": "HEAD",
            "config_path": str(cfg),
            "offline": True,
        }
    )
    assert out["status"] == "ok", out
    assert out["report"]["project"] == "from-path"


def test_release_check_from_repo_url_compares_refs(two_commit_repo):
    out = service.release_check(
        {"repo_url": str(two_commit_repo.root), "base": "HEAD~1", "offline": True}
    )
    assert out["status"] == "ok", out
    assert out["report"]["project"] == "from-repo"


def test_release_check_blocked(tmp_path):
    r = RepoBuilder(tmp_path / "svc")
    r.commit({"README.md": "x"}, "base")
    r.commit({"README.md": "y"}, "head")
    # Load a test check that always reports HIGH so the gate blocks.
    from tests.unit import test_change  # noqa: F401  registers `risky_test`

    out = service.release_check(
        {
            "repo_path": str(r.root),
            "base": "HEAD~1",
            "head": "HEAD",
            "config_text": "project: svc\nrisky_test: true\ngating:\n  mode: block\n",
            "offline": True,
        }
    )
    assert out["status"] == "blocked", out
    assert out["exit_code"] == 1 and out["gate"]["blocked"] is True


def test_release_check_bad_fail_on_is_error(two_commit_repo):
    out = service.release_check(
        {"repo_path": str(two_commit_repo.root), "base": "HEAD~1", "fail_on": "catastrophic"}
    )
    assert out["status"] == "error"


# ---------------------------------------------------------------------------- change_*


def _template(target: Path, **extra) -> str:
    return yaml.safe_dump(
        {
            "id": "SVC-1",
            "title": "Append a line",
            "targets": [{"path": str(target)}],
            "steps": [{"action": "append", "file": "a.txt", "text": "added"}],
            **extra,
        }
    )


def test_change_requires_template():
    out = service.change_plan({})
    assert out["status"] == "error" and out["error_type"] == "ConfigError"
    assert "template_path" in out["error"] and out["exit_code"] == 2


def test_change_plan_from_template_text(tmp_path):
    r = RepoBuilder(tmp_path / "t")
    r.commit({"a.txt": "base\n"})
    out = service.change_plan(
        {
            "template_text": _template(r.root),
            "workspace_dir": str(tmp_path / "ws"),
            "no_check": "true",
            "parallel": "2",
        }
    )
    assert out["status"] == "ok", out
    assert out["exit_code"] == 0 and out["summary"]["mode"] == "plan"
    assert "SVC-1" in out["markdown"]
    # plan mode never commits: target repo unchanged
    assert (r.root / "a.txt").read_text() == "base\n"


def test_change_plan_from_template_path(tmp_path):
    r = RepoBuilder(tmp_path / "t")
    r.commit({"a.txt": "base\n"})
    p = tmp_path / "tpl.yaml"
    p.write_text(_template(r.root))
    out = service.change_plan(
        {"template_path": str(p), "workspace_dir": str(tmp_path / "ws"), "no_check": True}
    )
    assert out["status"] == "ok", out
    assert out["summary"]["template"] == "SVC-1"


def test_change_apply_failed_target_reports_failed(tmp_path):
    out = service.change_apply(
        {
            "template_text": _template(tmp_path / "does-not-exist"),
            "workspace_dir": str(tmp_path / "ws"),
            "no_check": True,
        }
    )
    assert out["status"] == "failed", out
    assert out["exit_code"] != 0 and out["summary"]["mode"] == "apply"


def test_change_invalid_template_is_error(tmp_path):
    out = service.change_plan({"template_text": "id: x\n"})
    assert out["status"] == "error" and out["exit_code"] == 2


# ---------------------------------------------------------------------------- detect / validate


def test_detect_stack_local_repo(tmp_path):
    r = RepoBuilder(tmp_path / "svc")
    changelog = "src/main/resources/db/changelog/db.changelog-master.yaml"
    r.commit({changelog: "databaseChangeLog: []\n"})
    out = service.detect_stack({"repo_path": str(r.root)})
    assert out["status"] == "ok"
    assert out["checks"]["migrations"] == "liquibase"
    assert "config_yaml" in out and isinstance(out["evidence"], dict | list)


def test_validate_config_text():
    out = service.validate_config(
        {
            "config_text": (
                "project: p\nenvironments:\n  - name: prod\n"
                "gating:\n  mode: block\n  fail_on: medium\n"
            )
        }
    )
    assert out["status"] == "ok" and out["project"] == "p"
    assert out["environments"] == ["prod"]
    assert out["gating"] == {"mode": "block", "fail_on": "MEDIUM"}
    assert all({"enabled", "adapter"} <= set(v) for v in out["checks"].values())


def test_validate_config_path(tmp_path):
    p = tmp_path / "ra.yaml"
    p.write_text("project: on-disk\n")
    out = service.validate_config({"config_path": str(p)})
    assert out["status"] == "ok" and out["project"] == "on-disk"


def test_validate_config_from_repo_path(tmp_path):
    (tmp_path / "release-agent.yaml").write_text("project: in-repo\n")
    out = service.validate_config({"repo_path": str(tmp_path)})
    assert out["status"] == "ok" and out["project"] == "in-repo"


def test_validate_config_unknown_key_is_error():
    out = service.validate_config({"config_text": "project: x\nbogus: 1\n"})
    assert out["status"] == "error" and "bogus" in out["error"]


# ---------------------------------------------------------------------------- __main__


def test_dunder_main_exits_with_cli_code(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["release-agent", "--version"])
    sys.modules.pop("src.release_agent.__main__", None)
    with pytest.raises(SystemExit) as ei:
        runpy.run_module("src.release_agent", run_name="__main__")
    assert ei.value.code in (0, None)
    out = capsys.readouterr()
    assert __version__ in out.out + out.err


# ---------------------------------------------------------------------------- agent / tools gaps


@pytest.fixture
def fake_agent(monkeypatch):
    """Fake aetherion_sdk whose executor records calls and returns a canned result."""
    calls = []
    sdk = types.ModuleType("aetherion_sdk")
    sdk.tool = lambda: (lambda fn: fn)
    sdk.agent = lambda: (lambda fn: fn)
    result = {"value": {"status": "ok"}}

    class _Executor:
        async def execute(self, name, payload, **kwargs):
            calls.append((name, payload, kwargs))
            return result["value"]

    sdk.toolExecutor = _Executor()
    monkeypatch.setitem(sys.modules, "aetherion_sdk", sdk)
    for mod in ("src.tools.tools", "src.agent.agent"):
        sys.modules.pop(mod, None)
    mod = importlib.import_module("src.agent.agent")
    yield mod, calls, result
    for m in ("src.tools.tools", "src.agent.agent"):
        sys.modules.pop(m, None)


@pytest.mark.parametrize(
    "template, key",
    [
        ("templates/change.yaml", "template_path"),
        ("change.yml", "template_path"),
        ("id: x", "template_text"),
        ("id: x\nsteps: []", "template_text"),
        ("a: b.yaml", "template_path"),  # ends with .yaml -> treated as a path
    ],
)
def test_normalise_template_text_vs_path(fake_agent, template, key):
    mod, _, _ = fake_agent
    p = mod._normalise({"template": template})
    assert p == {key: template}


def test_normalise_aliases_lists_and_bools(fake_agent):
    mod, _, _ = fake_agent
    p = mod._normalise(
        {
            "config": "project: x",
            "format": "markdown\nhtml, sarif",
            "targets": "a,,b",
            "push": "No",
            "allow_dirty": "on",
            "keep_worktrees": True,
            "empty": "",
            "none": None,
        }
    )
    assert p == {
        "config_text": "project: x",
        "formats": ["markdown", "html", "sarif"],
        "targets": ["a", "b"],
        "push": False,
        "allow_dirty": True,
        "keep_worktrees": True,
    }


def test_normalise_explicit_fields_win_over_aliases(fake_agent):
    mod, _, _ = fake_agent
    p = mod._normalise(
        {
            "config": "c",
            "config_text": "t",
            "template": "x",
            "template_path": "p",
            "format": "f",
            "formats": ["g"],
        }
    )
    assert p["config_text"] == "t" and p["config"] == "c"
    assert p["template_path"] == "p" and p["template"] == "x"
    assert p["formats"] == ["g"] and p["format"] == "f"


@pytest.mark.parametrize(
    "mode, tool",
    [
        (None, "release_check"),
        ("CHECK", "release_check"),
        ("change", "change_plan"),
        ("plan", "change_plan"),
        ("change-apply", "change_apply"),
        ("detect", "detect_stack"),
        ("onboard", "detect_stack"),
        ("validate", "validate_config"),
    ],
)
def test_agent_mode_routing(fake_agent, mode, tool):
    mod, calls, _ = fake_agent
    payload = {} if mode is None else {"mode": mode}
    out = asyncio.run(mod.release_readiness_agent(payload))
    assert calls[-1][0] == tool
    assert "mode" not in calls[-1][1]
    assert calls[-1][2]["start_to_close_timeout"] == mod.MODES[out["mode"]][1]


def test_agent_does_not_overwrite_mode_and_passes_non_dict(fake_agent):
    mod, _, result = fake_agent
    result["value"] = {"status": "ok", "mode": "custom"}
    assert asyncio.run(mod.release_readiness_agent({"mode": "check"}))["mode"] == "custom"
    result["value"] = "not-a-dict"
    assert asyncio.run(mod.release_readiness_agent({"mode": "check"})) == "not-a-dict"


def test_agent_open_pr_only_forces_push_for_apply(fake_agent):
    mod, calls, _ = fake_agent
    asyncio.run(mod.release_readiness_agent({"mode": "plan", "open_pr": True}))
    assert "push" not in calls[-1][1]
    asyncio.run(mod.release_readiness_agent({"mode": "apply", "open_pr": "false"}))
    assert calls[-1][1].get("push") is not True


def test_tools_delegate_to_service(fake_agent, monkeypatch):
    tools = importlib.import_module("src.tools.tools")
    seen = []
    for name in ("release_check", "change_plan", "change_apply", "detect_stack", "validate_config"):
        monkeypatch.setattr(
            tools.service, name, lambda p, _n=name: seen.append((_n, p)) or {"tool": _n}
        )
        assert asyncio.run(getattr(tools, name)({"k": name})) == {"tool": name}
    assert [s[0] for s in seen] == [
        "release_check",
        "change_plan",
        "change_apply",
        "detect_stack",
        "validate_config",
    ]
