"""prod-check / bundle mode: service hash bumps in a deploy repo -> per-service checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.release_agent.bundle import parse_bundle_config, run_bundle
from src.release_agent.cli import main
from src.release_agent.errors import ConfigError
from src.release_agent.models import Severity
from src.release_agent.report.bundle import render_bundle
from tests.conftest import RepoBuilder, git

LB_CONFIG = "project: notifications-service\nmigrations:\n  adapter: liquibase\n"
MASTER_1 = "databaseChangeLog:\n  - include: {file: db/changelog/001.sql}\n"
MASTER_2 = MASTER_1 + "  - include: {file: db/changelog/002.sql}\n"
SQL_1 = (
    "--liquibase formatted sql\n--changeset dev:1\n"
    "CREATE TABLE notification (id BIGINT PRIMARY KEY);\n"
)
SQL_2 = (
    "--liquibase formatted sql\n--changeset dev:2\n"
    "ALTER TABLE notification ADD COLUMN status VARCHAR(20) NOT NULL;\n"
)


def configmap(name: str, version: str, dbhost: str = "10.0.0.1") -> str:
    return (
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}-config\n"
        f"data:\n  namespace: ts-uat\n  dbhost: {dbhost}\n  version: {version}\n"
    )


@pytest.fixture
def services(tmp_path: Path) -> dict:
    """Two service repos: notifications (risky migration) and payment (two plain commits)."""
    n = RepoBuilder(tmp_path / "svc" / "notifications-service")
    n_old = n.commit(
        {
            "release-agent.yaml": LB_CONFIG,
            "db/changelog/db.changelog-master.yaml": MASTER_1,
            "db/changelog/001.sql": SQL_1,
        },
        "initial",
    )
    n.commit(
        {"db/changelog/db.changelog-master.yaml": MASTER_2, "db/changelog/002.sql": SQL_2},
        "NOTIF-41: add status",
    )
    n_new = n.commit({"README.md": "x"}, "NOTIF-44: retry")
    p = RepoBuilder(tmp_path / "svc" / "payment-service")
    p_v1 = p.commit({"release-agent.yaml": "project: payment-service\n", "a.txt": "1"}, "v1")
    p_v2 = p.commit({"a.txt": "2"}, "PAY-77: fees")
    return {
        "root": tmp_path / "svc",
        "n_old": n_old,
        "n_new": n_new,
        "p_v1": p_v1,
        "p_v2": p_v2,
        "payment": p,
    }


def deploy_repo(
    tmp_path: Path, svc_root: Path, before: dict, after: dict, bundle_extra: str = ""
) -> Path:
    """Deploy repo with one ConfigMap per service; HEAD~1 = before, HEAD = after."""
    d = RepoBuilder(tmp_path / "prod")
    cfg = f'repo_url: "{svc_root}/{{service}}"\n{bundle_extra}'
    d.commit(
        {"release-bundle.yaml": cfg, **{f"services/{k}.yaml": v for k, v in before.items()}}, "r1"
    )
    d.commit({f"services/{k}.yaml": v for k, v in after.items()}, "r2")
    return d.root


def test_upgrade_lists_commits_and_runs_service_checks(tmp_path, services):
    s = services
    root = deploy_repo(
        tmp_path,
        s["root"],
        {"n": configmap("notifications-service", s["n_old"])},
        {"n": configmap("notifications-service", s["n_new"], dbhost="10.0.0.2")},
    )
    rep = run_bundle(root, base="HEAD~1", head="HEAD")
    (sr,) = rep.services
    assert sr.service == "notifications-service"
    assert sr.direction == "upgrade"
    assert sr.bump.namespace == "ts-uat"
    assert sr.commits_total == 2
    assert [c.subject for c in sr.commits] == ["NOTIF-44: retry", "NOTIF-41: add status"]
    assert ("dbhost", "10.0.0.1", "10.0.0.2") in sr.bump.config_changes
    assert sr.report is not None
    assert any(
        f.severity == Severity.HIGH and f.check == "migrations" for f in sr.report.active_findings
    )
    assert rep.gate.blocked
    md = render_bundle(rep, "markdown")
    assert "notifications-service" in md and "NOTIF-41" in md and "Blocked" in md


def test_rollback_is_flagged_with_removed_commits(tmp_path, services):
    s = services
    root = deploy_repo(
        tmp_path,
        s["root"],
        {"p": configmap("payment-service", s["p_v2"])},
        {"p": configmap("payment-service", s["p_v1"])},
    )
    (sr,) = run_bundle(root, base="HEAD~1", head="HEAD").services
    assert sr.direction == "rollback"
    assert [c.subject for c in sr.dropped] == ["PAY-77: fees"]
    assert any(f.rule == "release-bundle.rollback" for f in sr.findings)


def test_diverged_hash_is_high(tmp_path, services):
    s = services
    p = s["payment"]
    git(p.root, "checkout", "-q", "-b", "hotfix", s["p_v1"])
    hotfix = p.commit({"b.txt": "hf"}, "PAY-80: hotfix")
    root = deploy_repo(
        tmp_path,
        s["root"],
        {"p": configmap("payment-service", s["p_v2"])},
        {"p": configmap("payment-service", hotfix)},
    )
    rep = run_bundle(root, base="HEAD~1", head="HEAD")
    (sr,) = rep.services
    assert sr.direction == "diverged"
    assert [c.subject for c in sr.dropped] == ["PAY-77: fees"]
    assert sr.max_severity() == Severity.HIGH
    assert rep.gate.blocked


def test_new_service_and_config_only_change(tmp_path, services):
    s = services
    root = deploy_repo(
        tmp_path,
        s["root"],
        {"p": configmap("payment-service", s["p_v2"])},
        {
            "p": configmap("payment-service", s["p_v2"], dbhost="10.9.9.9"),
            "n": configmap("notifications-service", s["n_new"]),
        },
    )
    rep = run_bundle(root, base="HEAD~1", head="HEAD")
    assert [sr.service for sr in rep.services] == ["notifications-service"]
    assert rep.services[0].direction == "added"
    assert any("payment-service" in n and "dbhost" in n for n in rep.notes)


def test_unknown_repo_and_missing_hash_block(tmp_path, services):
    s = services
    root = deploy_repo(
        tmp_path,
        s["root"],
        {"x": configmap("ghost-service", "a" * 40)},
        {"x": configmap("ghost-service", "b" * 40)},
    )
    rep = run_bundle(root, base="HEAD~1", head="HEAD")
    (sr,) = rep.services
    assert sr.error
    assert rep.gate.blocked


def test_cli_exit_code_and_json(tmp_path, services, capsys):
    s = services
    root = deploy_repo(
        tmp_path,
        s["root"],
        {"p": configmap("payment-service", s["p_v1"])},
        {"p": configmap("payment-service", s["p_v2"])},
    )
    code = main(
        [
            "prod-check",
            "--repo",
            str(root),
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
            "--format",
            "json",
        ]
    )
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["services"][0]["direction"] == "upgrade"
    assert data["services"][0]["commits"][0]["subject"] == "PAY-77: fees"


def test_bundle_config_validation():
    cfg = parse_bundle_config(
        {
            "repo_url": "git@x:{service}.git",
            "services": {"a": "../a"},
            "gating": {"fail_on": "medium"},
        }
    )
    assert cfg.repo_for("a") == "../a"
    assert cfg.repo_for("b") == "git@x:b.git"
    assert cfg.fail_on == Severity.MEDIUM
    with pytest.raises(ConfigError):
        parse_bundle_config({"repo": "typo"})
    with pytest.raises(ConfigError):
        parse_bundle_config({"services": {"a": {"rpo": "x"}}})
