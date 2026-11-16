"""Aetherion wrappers, exercised against a fake SDK (the real one needs platform access)."""

from __future__ import annotations

import asyncio
import importlib
import sys
import types

import pytest

from tests.conftest import RepoBuilder


@pytest.fixture
def fake_sdk(monkeypatch):
    calls = []
    sdk = types.ModuleType("aetherion_sdk")
    registry = {}

    def tool():
        def deco(fn):
            registry[fn.__name__] = fn
            return fn
        return deco

    def agent():
        return lambda fn: fn

    class _Executor:
        async def execute(self, name, *args, **kwargs):
            calls.append((name, args, kwargs))
            return await registry[name](*args)

    sdk.tool, sdk.agent, sdk.toolExecutor = tool, agent, _Executor()
    monkeypatch.setitem(sys.modules, "aetherion_sdk", sdk)
    for mod in ("src.tools.tools", "src.agent.agent"):
        sys.modules.pop(mod, None)
    importlib.import_module("src.tools.tools")
    agent_mod = importlib.import_module("src.agent.agent")
    yield agent_mod, calls
    for mod in ("src.tools.tools", "src.agent.agent"):
        sys.modules.pop(mod, None)


def test_agent_check_mode_end_to_end(fake_sdk, tmp_path):
    agent_mod, calls = fake_sdk
    r = RepoBuilder(tmp_path / "svc")
    r.commit({"README.md": "x"})
    r.commit({"README.md": "y"})
    result = asyncio.run(agent_mod.release_readiness_agent({
        "mode": "check",
        "repo": str(r.root),
        "base": "HEAD~1",
        "head": "HEAD",
        "config": "project: svc\n",
        "environments": "",
        "offline": "true",
    }))
    assert result["status"] == "ok", result
    assert result["mode"] == "check"
    assert "markdown" in result["rendered"]
    name, args, kwargs = calls[0]
    assert name == "release_check" and "start_to_close_timeout" in kwargs
    assert args[0]["config_text"] == "project: svc\n" and args[0]["offline"] is True


def test_agent_reports_errors_instead_of_raising(fake_sdk, tmp_path):
    agent_mod, _ = fake_sdk
    bad = asyncio.run(agent_mod.release_readiness_agent({"mode": "explode"}))
    assert bad["status"] == "error" and "unknown mode" in bad["error"]
    missing = asyncio.run(agent_mod.release_readiness_agent(
        {"mode": "check", "repo": str(tmp_path / "missing")}))
    assert missing["status"] == "error" and missing["exit_code"] == 2
    cfg = asyncio.run(agent_mod.release_readiness_agent(
        {"mode": "validate", "config": "project: x\nnot_a_key: 1\n"}))
    assert cfg["status"] == "error" and "not_a_key" in cfg["error"]


def test_agent_init_and_validate(fake_sdk, tmp_path):
    agent_mod, _ = fake_sdk
    r = RepoBuilder(tmp_path / "svc")
    r.commit({"src/main/resources/db/changelog/db.changelog-master.yaml": "databaseChangeLog: []\n",
              "helm/values.yaml": "a: 1\n", "helm/values-prod.yaml": "a: 2\n"})
    res = asyncio.run(agent_mod.release_readiness_agent({"mode": "init", "repo": str(r.root)}))
    assert res["status"] == "ok" and res["checks"]["migrations"] == "liquibase"
    v = asyncio.run(agent_mod.release_readiness_agent({"mode": "validate", "config": res["config_yaml"]}))
    assert v["status"] == "ok" and "prod" in v["environments"]


def test_agent_aliases_and_open_pr_implies_push(fake_sdk):
    agent_mod, calls = fake_sdk
    res = asyncio.run(agent_mod.release_readiness_agent(
        {"mode": "apply", "template": "id: x\n", "open_pr": "yes"}))
    name, args, _ = calls[-1]
    assert name == "change_apply" and args[0]["push"] is True and args[0]["template_text"] == "id: x\n"
    assert res["mode"] == "change_apply"
