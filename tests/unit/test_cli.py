"""CLI behaviour and exit codes (uses the demo plugin from test_core via `plugins:`)."""

from __future__ import annotations

import json

from src.release_agent.cli import main
from tests.conftest import RepoBuilder

CFG = """
project: svc
plugins: [tests.unit.test_core]
demo:
  emit: ["{sev}:Cutover changeset detected"]
gating:
  mode: {mode}
"""


def _repo(tmp_path, sev="high", mode="block"):
    r = RepoBuilder(tmp_path / "svc")
    r.commit({"release-agent.yaml": CFG.format(sev=sev, mode=mode), "a.txt": "1"})
    r.commit({"a.txt": "2"})
    return r


def test_check_blocks_with_exit_1(tmp_path, capsys):
    r = _repo(tmp_path)
    code = main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--head", "HEAD"])
    out = capsys.readouterr().out
    assert code == 1 and "GATE: BLOCKED" in out and "Cutover changeset detected" in out


def test_check_warn_mode_and_overrides(tmp_path, capsys):
    r = _repo(tmp_path, mode="warn")
    assert main(["check", "--repo", str(r.root), "--base", "HEAD~1"]) == 0
    assert main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--mode", "block"]) == 1
    r2 = _repo(tmp_path / "b", sev="medium", mode="block")
    assert main(["check", "--repo", str(r2.root), "--base", "HEAD~1"]) == 0
    assert main(["check", "--repo", str(r2.root), "--base", "HEAD~1", "--fail-on", "medium"]) == 1
    capsys.readouterr()


def test_check_writes_multiple_formats(tmp_path, capsys, monkeypatch):
    r = _repo(tmp_path, mode="warn")
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    out_json = tmp_path / "out" / "r.json"
    code = main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--format", "json",
                 "--output", str(out_json), "--write", f"sarif={tmp_path / 'r.sarif'}",
                 "--write", f"html={tmp_path / 'r.html'}"])
    assert code == 0
    data = json.loads(out_json.read_text())
    assert data["counts"]["HIGH"] == 1
    assert json.loads((tmp_path / "r.sarif").read_text())["version"] == "2.1.0"
    assert "<table>" in (tmp_path / "r.html").read_text()
    assert "Release readiness report" in summary.read_text()


def test_check_config_errors_exit_2(tmp_path, capsys):
    r = RepoBuilder(tmp_path / "svc")
    r.commit({"a.txt": "1"})
    assert main(["check", "--repo", str(r.root)]) == 2
    assert "release-agent init" in capsys.readouterr().err
    (r.root / "release-agent.yaml").write_text("project: x\nbogus: 1\n")
    assert main(["check", "--repo", str(r.root)]) == 2
    assert main(["check", "--repo", str(r.root), "--write", "nonsense"]) == 2


def test_check_git_errors_exit_3(tmp_path, capsys):
    r = _repo(tmp_path)
    assert main(["check", "--repo", str(r.root), "--base", "no-such-ref"]) == 3
    assert "cannot resolve git ref" in capsys.readouterr().err


def test_post_comment_without_pr_is_skipped(tmp_path, capsys, monkeypatch):
    for k in ("GITHUB_EVENT_PATH", "GITHUB_REF", "CI_MERGE_REQUEST_IID", "PR_NUMBER", "CHANGE_ID",
              "BITBUCKET_PR_ID", "SYSTEM_PULLREQUEST_PULLREQUESTID", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(k, raising=False)
    r = _repo(tmp_path, mode="warn")
    from tests.conftest import git

    git(r.root, "remote", "add", "origin", "https://github.com/acme/svc.git")
    assert main(["check", "--repo", str(r.root), "--base", "HEAD~1", "--post-comment"]) == 0


def test_ci_pr_detection(monkeypatch, tmp_path):
    from src.release_agent import cli

    for k in ("CI_MERGE_REQUEST_IID", "PR_NUMBER", "CHANGE_ID", "BITBUCKET_PR_ID",
              "SYSTEM_PULLREQUEST_PULLREQUESTID", "SYSTEM_PULLREQUEST_PULLREQUESTNUMBER", "GITHUB_REF"):
        monkeypatch.delenv(k, raising=False)
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"pull_request": {"number": 42}}))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(ev))
    assert cli._ci_pr_number() == "42"
    monkeypatch.delenv("GITHUB_EVENT_PATH")
    monkeypatch.setenv("GITHUB_REF", "refs/pull/7/merge")
    assert cli._ci_pr_number() == "7"
    monkeypatch.setenv("CI_MERGE_REQUEST_IID", "9")
    assert cli._ci_pr_number() == "9"


def test_init_validate_list(tmp_path, capsys):
    r = RepoBuilder(tmp_path / "svc")
    r.commit({
        "db/changelog/db.changelog-master.xml": "<databaseChangeLog/>",
        "processes/order.bpmn": "<definitions/>",
        "schemas/order.avsc": "{}",
        "helm/values.yaml": "a: 1", "helm/values-dev.yaml": "a: 1", "helm/values-prod.yaml": "a: 2",
        "k8s/es.yaml": "kind: ExternalSecret\n",
        "k8s/kafka.yaml": "kind: ConfigMap\n",
    })
    assert main(["init", "--repo", str(r.root)]) == 0
    text = (r.root / "release-agent.yaml").read_text()
    for frag in ("migrations: liquibase", "workflows: bpmn", "schemas: avro", "config: helm-values",
                 "secrets: gcp-secret-manager", "messaging: kafka", "target_environments: [prod]"):
        assert frag in text, frag
    assert main(["init", "--repo", str(r.root)]) == 2          # refuses to overwrite
    assert main(["init", "--repo", str(r.root), "--force"]) == 0
    assert main(["validate", "--repo", str(r.root)]) == 0
    assert main(["list-checks"]) == 0
    assert main(["list-checks", "--json"]) == 0
    out = capsys.readouterr().out
    assert "migrations" in out and "secrets" in out


def test_no_command_prints_help(capsys):
    assert main([]) == 2
