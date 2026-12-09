"""prod-check / bundle mode: config loading, prod-repo parsing, service repo handling,
gating and the bundle renderers (cases not covered by test_bundle.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.release_agent import bundle as bundle_mod
from src.release_agent.bundle import (
    BundleConfig,
    BundleReport,
    Commit,
    ServiceOverride,
    ServiceResult,
    VersionBump,
    _finding,
    check_service,
    find_version_bumps,
    load_bundle_config,
    parse_bundle_config,
    resolve_service_repo,
    run_bundle,
)
from src.release_agent.engine import RunOptions
from src.release_agent.errors import ConfigError
from src.release_agent.models import GateDecision, Severity
from src.release_agent.report.bundle import (
    BUNDLE_COMMENT_MARKER,
    render_bundle,
    render_bundle_json,
    render_bundle_markdown,
    render_bundle_text,
)
from tests.conftest import RepoBuilder, make_workspace

# --------------------------------------------------------------------------- helpers


def configmap(name: str, version: str, dbhost: str = "10.0.0.1", ns: str = "ts-uat") -> str:
    return (
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}-config\n"
        f"data:\n  namespace: {ns}\n  dbhost: {dbhost}\n  version: {version}\n"
    )


@pytest.fixture
def svc(tmp_path: Path) -> dict:
    """One plain service repo with a release-agent.yaml and three linear commits."""
    r = RepoBuilder(tmp_path / "svc" / "payment-service")
    v1 = r.commit({"release-agent.yaml": "project: payment-service\n", "a.txt": "1"}, "v1")
    v2 = r.commit({"a.txt": "2"}, "PAY-1: one")
    v3 = r.commit({"a.txt": "3"}, "PAY-2: two")
    return {"root": tmp_path / "svc", "repo": r, "v1": v1, "v2": v2, "v3": v3}


def deploy(tmp_path: Path, before: dict, after: dict, bundle_cfg: str | None) -> Path:
    """Deploy repo: HEAD~1 has `before` files, HEAD applies `after` (None deletes)."""
    d = RepoBuilder(tmp_path / "prod")
    files = dict(before)
    if bundle_cfg is not None:
        files["release-bundle.yaml"] = bundle_cfg
    d.commit(files, "r1")
    d.commit(after, "r2")
    return d.root


def bump(service="svc", old="a" * 40, new="b" * 40, **kw) -> VersionBump:
    return VersionBump(service=service, file=f"services/{service}.yaml", old=old, new=new, **kw)


def gate(blocked=False, reached=False, mode="block", reasons=None) -> GateDecision:
    return GateDecision(
        mode=mode,
        fail_on=Severity.HIGH,
        blocked=blocked,
        threshold_reached=reached,
        reasons=reasons or [],
    )


# --------------------------------------------------------------------------- config


class TestBundleConfigLoading:
    def test_defaults_when_no_file(self, tmp_path):
        cfg = load_bundle_config(None, tmp_path)
        assert cfg == BundleConfig()
        assert cfg.repo_for("anything") is None
        assert cfg.mode == "block" and cfg.fail_on == Severity.HIGH

    @pytest.mark.parametrize("name", ["release-bundle.yml", ".release-bundle.yaml"])
    def test_alternate_filenames_are_found(self, tmp_path, name):
        (tmp_path / name).write_text("repo_url: git@h:{service}.git\n")
        assert load_bundle_config(None, tmp_path).repo_for("x") == "git@h:x.git"

    def test_explicit_path_missing(self, tmp_path):
        with pytest.raises(ConfigError, match="bundle config not found"):
            load_bundle_config(tmp_path / "nope.yaml", tmp_path)

    def test_invalid_yaml(self, tmp_path):
        p = tmp_path / "release-bundle.yaml"
        p.write_text("files: [unclosed\n")
        with pytest.raises(ConfigError, match="invalid YAML"):
            load_bundle_config(None, tmp_path)

    def test_empty_file_gives_defaults(self, tmp_path):
        p = tmp_path / "b.yaml"
        p.write_text("")
        assert load_bundle_config(p, tmp_path) == BundleConfig()


class TestParseBundleConfig:
    def test_top_level_must_be_mapping(self):
        with pytest.raises(ConfigError, match="top level must be a mapping"):
            parse_bundle_config(["x"])

    def test_string_list_keys_accept_a_single_string(self):
        cfg = parse_bundle_config({"files": "deploy/*.yaml", "version_keys": "spec.tag"})
        assert cfg.files == ["deploy/*.yaml"]
        assert cfg.version_keys == ["spec.tag"]

    @pytest.mark.parametrize("key", ["files", "exclude", "version_keys"])
    def test_string_list_keys_reject_other_types(self, key):
        with pytest.raises(ConfigError, match=f"{key} must be a string or a list of strings"):
            parse_bundle_config({key: [1, 2]})

    @pytest.mark.parametrize("key", ["name_key", "name_suffix", "repo_url", "default_config"])
    def test_string_keys_reject_non_strings(self, key):
        with pytest.raises(ConfigError, match=f"{key} must be a string"):
            parse_bundle_config({key: 5})

    def test_null_string_key_keeps_default(self):
        assert parse_bundle_config({"name_suffix": None}).name_suffix == "-config"

    def test_services_must_be_mapping(self):
        with pytest.raises(ConfigError, match="services must be a mapping"):
            parse_bundle_config({"services": ["a"]})

    def test_service_entry_must_be_url_or_mapping(self):
        with pytest.raises(ConfigError, match="services.a must be a repo URL or a mapping"):
            parse_bundle_config({"services": {"a": 3}})

    def test_service_mapping_fields(self):
        cfg = parse_bundle_config(
            {
                "repo_url": "https://h/{service}.git",
                "services": {"a": {"repo": "/r/a", "config": "a.yaml"}, "b": {"skip": True}},
            }
        )
        assert cfg.override("a") == ServiceOverride(repo="/r/a", config="a.yaml", skip=False)
        assert cfg.override("b").skip is True
        assert cfg.repo_for("b") == "https://h/b.git"  # skip alone does not set a repo
        assert cfg.override("unknown") == ServiceOverride()

    @pytest.mark.parametrize(
        "gating, msg",
        [
            ("block", "gating supports only mode and fail_on"),
            ({"mode": "block", "extra": 1}, "gating supports only mode and fail_on"),
            ({"mode": "strict"}, "gating.mode must be warn or block"),
        ],
    )
    def test_gating_validation(self, gating, msg):
        with pytest.raises(ConfigError, match=msg):
            parse_bundle_config({"gating": gating})

    def test_gating_mode_warn(self):
        assert parse_bundle_config({"gating": {"mode": "warn"}}).mode == "warn"

    @pytest.mark.xfail(
        reason="BUG: bundle gating.fail_on leaks a raw ValueError (release-agent.yaml wraps it "
        "in ConfigError), so the CLI crashes with a traceback instead of exit 2",
        raises=ValueError,
        strict=True,
    )
    def test_bad_fail_on_is_a_config_error(self):
        with pytest.raises(ConfigError, match="fail_on"):
            parse_bundle_config({"gating": {"fail_on": "catastrophic"}})

    def test_error_messages_name_the_source(self):
        with pytest.raises(ConfigError, match=r"^prod/rb\.yaml: unknown key"):
            parse_bundle_config({"nope": 1}, source="prod/rb.yaml")


# --------------------------------------------------------------------------- prod repo diff


class TestFindVersionBumps:
    def test_multi_document_file_yields_each_service(self, tmp_path):
        before = configmap("a", "1" * 40) + "---\n" + configmap("b", "2" * 40)
        after = configmap("a", "3" * 40) + "---\n" + configmap("b", "2" * 40)
        ws = make_workspace(tmp_path, {"all.yaml": before}, {"all.yaml": after})
        bumps, notes = find_version_bumps(ws, BundleConfig())
        assert [(b.service, b.old, b.new) for b in bumps] == [("a", "1" * 40, "3" * 40)]
        assert notes == []

    def test_removed_file_is_a_removed_bump(self, tmp_path):
        ws = make_workspace(
            tmp_path, {"svc/a.yaml": configmap("a", "1" * 40)}, {"svc/a.yaml": None}
        )
        (b,), _ = find_version_bumps(ws, BundleConfig())
        assert (b.service, b.old, b.new, b.kind) == ("a", "1" * 40, None, "removed")
        assert b.config_changes == []

    def test_added_file_is_an_added_bump_with_namespace(self, tmp_path):
        ws = make_workspace(tmp_path, {"x.txt": "x"}, {"a.yaml": configmap("a", "9" * 40, ns="p")})
        (b,), _ = find_version_bumps(ws, BundleConfig())
        assert b.kind == "added" and b.namespace == "p"

    def test_unparsable_and_irrelevant_documents_are_ignored(self, tmp_path):
        head = {
            "broken.yaml": "a: [unclosed\n",
            "list.yaml": "- 1\n- 2\n",
            "noversion.yaml": "metadata:\n  name: x-config\ndata:\n  k: v\n",
            "noname.yaml": "data:\n  version: abc\n",
            "notes.txt": "data:\n  version: abc\n",
        }
        ws = make_workspace(tmp_path, {"README": "x"}, head)
        assert find_version_bumps(ws, BundleConfig()) == ([], [])

    def test_excluded_paths_are_ignored(self, tmp_path):
        cm = configmap("a", "1" * 40)
        head = {
            "release-agent.yaml": cm,
            ".github/workflows/x.yaml": cm,
            "skip/a.yaml": cm,
        }
        ws = make_workspace(tmp_path, {"README": "x"}, head)
        cfg = BundleConfig()
        cfg.exclude.append("skip/*")
        assert find_version_bumps(ws, cfg) == ([], [])

    def test_files_pattern_restricts_scope(self, tmp_path):
        head = {"deploy/a.yaml": configmap("a", "1" * 40), "other/b.yaml": configmap("b", "2" * 40)}
        ws = make_workspace(tmp_path, {"README": "x"}, head)
        bumps, _ = find_version_bumps(ws, parse_bundle_config({"files": ["deploy/*.yaml"]}))
        assert [b.service for b in bumps] == ["a"]

    def test_custom_keys_and_metadata_namespace(self, tmp_path):
        doc = "metadata:\n  name: {n}\n  namespace: prod\nspec:\n  image:\n    tag: {t}\n"
        ws = make_workspace(
            tmp_path,
            {"d.yaml": doc.format(n="orders", t="v1")},
            {"d.yaml": doc.format(n="orders", t="v2")},
        )
        cfg = parse_bundle_config({"version_keys": ["spec.image.tag"], "name_suffix": ""})
        (b,), _ = find_version_bumps(ws, cfg)
        assert (b.service, b.old, b.new, b.namespace) == ("orders", "v1", "v2", "prod")

    def test_first_matching_version_key_wins(self, tmp_path):
        doc = "metadata:\n  name: a-config\ndata:\n  version: {v}\n  tag: {t}\n"
        ws = make_workspace(
            tmp_path, {"a.yaml": doc.format(v="old", t="x")}, {"a.yaml": doc.format(v="new", t="y")}
        )
        cfg = parse_bundle_config({"version_keys": ["data.version", "data.tag"]})
        (b,), _ = find_version_bumps(ws, cfg)
        assert (b.old, b.new) == ("old", "new")
        # every configured version key is excluded from the config-change diff
        assert b.config_changes == []

    def test_name_equal_to_suffix_is_not_stripped(self, tmp_path):
        doc = "metadata:\n  name: -config\ndata:\n  version: {v}\n"
        ws = make_workspace(tmp_path, {"a.yaml": doc.format(v="1")}, {"a.yaml": doc.format(v="2")})
        (b,), _ = find_version_bumps(ws, BundleConfig())
        assert b.service == "-config"

    def test_version_is_stringified_and_stripped(self, tmp_path):
        doc = "metadata:\n  name: a-config\ndata:\n  version: {v}\n"
        ws = make_workspace(tmp_path, {"a.yaml": doc.format(v="1")}, {"a.yaml": doc.format(v="2")})
        (b,), _ = find_version_bumps(ws, BundleConfig())
        assert (b.old, b.new) == ("1", "2")

    def test_config_change_lists_added_and_removed_keys(self, tmp_path):
        before = configmap("a", "1" * 40) + "  gone: yes\n"
        after = configmap("a", "2" * 40, dbhost="h2") + "  fresh: 1\n"
        ws = make_workspace(tmp_path, {"a.yaml": before}, {"a.yaml": after})
        (b,), _ = find_version_bumps(ws, BundleConfig())
        assert b.config_changes == [
            ("dbhost", "10.0.0.1", "h2"),
            ("fresh", None, 1),
            ("gone", True, None),
        ]


# --------------------------------------------------------------------------- check_service


class TestCheckService:
    def test_skipped_service_does_nothing(self, tmp_path):
        cfg = parse_bundle_config({"services": {"svc": {"skip": True, "repo": "/does/not/exist"}}})
        sr = check_service(bump(), cfg, RunOptions(), cache_dir=tmp_path)
        assert sr.skipped and sr.repo is None and sr.findings == [] and sr.report is None

    def test_removed_service_is_medium(self, tmp_path):
        sr = check_service(bump(new=None), BundleConfig(), RunOptions(), cache_dir=tmp_path)
        (f,) = sr.findings
        assert f.rule == "release-bundle.service-removed"
        assert f.severity == Severity.MEDIUM
        assert "aaaaaaaaaaaa" in f.title and f.file == "services/svc.yaml"
        assert sr.direction == "removed" and sr.report is None

    def test_no_repo_configured_is_high(self, tmp_path):
        sr = check_service(bump(), BundleConfig(), RunOptions(), cache_dir=tmp_path)
        assert sr.error == "no repo configured"
        (f,) = sr.findings
        assert f.rule == "release-bundle.repo-unknown" and f.severity == Severity.HIGH
        assert sr.max_severity() == Severity.HIGH

    def test_missing_hash_reports_check_failed(self, tmp_path, svc):
        cfg = parse_bundle_config({"repo_url": f"{svc['root']}/{{service}}"})
        b = bump("payment-service", old=svc["v1"], new="f" * 40)
        sr = check_service(b, cfg, RunOptions(), cache_dir=tmp_path / "cache")
        (f,) = sr.findings
        assert f.rule == "release-bundle.check-failed" and f.severity == Severity.HIGH
        assert "not found in the service repo" in f.detail and "ffffffffffff" in f.detail
        assert sr.error == f.detail
        assert sr.report is None

    def test_local_repo_is_used_in_place(self, tmp_path, svc):
        cache = tmp_path / "cache"
        cfg = parse_bundle_config({"services": {"payment-service": str(svc["repo"].root)}})
        b = bump("payment-service", old=svc["v1"], new=svc["v3"])
        sr = check_service(b, cfg, RunOptions(), cache_dir=cache)
        assert sr.error is None and sr.direction == "upgrade"
        assert sr.commits_total == 2
        assert not cache.exists()  # nothing cloned
        assert sr.report is not None and sr.report.project == "payment-service"

    def test_commit_list_is_capped(self, tmp_path, svc, monkeypatch):
        monkeypatch.setattr(bundle_mod, "MAX_COMMITS", 1)
        cfg = parse_bundle_config({"services": {"payment-service": str(svc["repo"].root)}})
        b = bump("payment-service", old=svc["v1"], new=svc["v3"])
        sr = check_service(b, cfg, RunOptions(), cache_dir=tmp_path)
        assert sr.commits_total == 2
        assert [c.subject for c in sr.commits] == ["PAY-2: two"]
        md = render_bundle_markdown(
            BundleReport("prod", "a", "b", [sr], gate()), marker=False, include_info=True
        )
        assert "**Commits going to prod: 2 (showing 1)**" in md

    def test_commit_fields(self, tmp_path, svc):
        cfg = parse_bundle_config({"services": {"payment-service": str(svc["repo"].root)}})
        sr = check_service(
            bump("payment-service", old=svc["v2"], new=svc["v3"]),
            cfg,
            RunOptions(),
            cache_dir=tmp_path,
        )
        (c,) = sr.commits
        assert c.sha == svc["v3"] and c.author == "Test" and c.subject == "PAY-2: two"
        assert len(c.date) == 10 and c.date[4] == "-"  # --date=short

    def test_added_service_lists_all_commits(self, tmp_path, svc):
        cfg = parse_bundle_config({"services": {"payment-service": str(svc["repo"].root)}})
        sr = check_service(
            bump("payment-service", old=None, new=svc["v2"]), cfg, RunOptions(), cache_dir=tmp_path
        )
        assert sr.direction == "added" and sr.commits_total == 2
        assert any(f.rule == "release-bundle.service-added" for f in sr.findings)
        assert sr.max_severity() == Severity.INFO

    def test_no_service_config_auto_detects(self, tmp_path):
        r = RepoBuilder(tmp_path / "bare-svc")
        v1 = r.commit({"a.txt": "1"}, "v1")
        v2 = r.commit({"a.txt": "2"}, "v2")
        cfg = parse_bundle_config({"services": {"bare-svc": str(r.root)}})
        sr = check_service(bump("bare-svc", old=v1, new=v2), cfg, RunOptions(), cache_dir=tmp_path)
        assert sr.error is None, sr.error
        assert any(f.rule == "release-bundle.no-config" for f in sr.findings)
        assert sr.report is not None

    @pytest.mark.parametrize("where", ["override", "fallback", "default_config"])
    def test_config_fallback_order(self, tmp_path, where):
        r = RepoBuilder(tmp_path / "bare-svc")
        v1 = r.commit({"a.txt": "1"}, "v1")
        v2 = r.commit({"a.txt": "2"}, "v2")
        conf = tmp_path / "fallback.yaml"
        conf.write_text("project: from-file\n")
        raw: dict = {"services": {"bare-svc": {"repo": str(r.root)}}}
        fallback = None
        if where == "override":
            raw["services"]["bare-svc"]["config"] = str(conf)
        elif where == "fallback":
            fallback = str(conf)
        else:
            raw["default_config"] = str(conf)
        sr = check_service(
            bump("bare-svc", old=v1, new=v2),
            parse_bundle_config(raw),
            RunOptions(),
            cache_dir=tmp_path,
            fallback_config=fallback,
        )
        assert sr.error is None, sr.error
        assert not any(f.rule == "release-bundle.no-config" for f in sr.findings)
        assert sr.report is not None

    def test_repo_config_beats_fallback(self, tmp_path, svc, monkeypatch):
        """The service repo's own release-agent.yaml (at the new hash) wins over fallbacks."""
        seen = []
        real = bundle_mod.load_config

        def spy(path=None, **kw):
            seen.append((path, kw.get("text")))
            return real(path, **kw)

        monkeypatch.setattr(bundle_mod, "load_config", spy)
        cfg = parse_bundle_config({"services": {"payment-service": str(svc["repo"].root)}})
        check_service(
            bump("payment-service", old=svc["v1"], new=svc["v2"]),
            cfg,
            RunOptions(),
            cache_dir=tmp_path,
            fallback_config=str(tmp_path / "unused.yaml"),
        )
        assert seen == [(None, "project: payment-service\n")]

    def test_bad_fallback_config_is_reported_not_raised(self, tmp_path):
        r = RepoBuilder(tmp_path / "bare-svc")
        v1 = r.commit({"a.txt": "1"}, "v1")
        v2 = r.commit({"a.txt": "2"}, "v2")
        cfg = parse_bundle_config({"services": {"bare-svc": str(r.root)}})
        sr = check_service(
            bump("bare-svc", old=v1, new=v2),
            cfg,
            RunOptions(),
            cache_dir=tmp_path,
            fallback_config=str(tmp_path / "missing.yaml"),
        )
        assert sr.error
        assert [f.rule for f in sr.findings] == ["release-bundle.check-failed"]


class TestResolveServiceRepo:
    def test_url_is_cloned_then_fetched(self, tmp_path, svc):
        url = svc["repo"].root.as_uri()  # file:// URL: treated like a remote
        cache = tmp_path / "cache"
        g1 = resolve_service_repo(url, "pay/ment service", cache)
        assert g1.root == cache / "pay_ment_service"
        assert (g1.root / ".git").is_dir() or (g1.root / "HEAD").is_file()
        # a commit made upstream after the clone is fetched on the next resolve
        v4 = svc["repo"].commit({"a.txt": "4"}, "PAY-3: three")
        g2 = resolve_service_repo(url, "pay/ment service", cache)
        assert g2.root == g1.root
        assert g2.run("cat-file", "-e", f"{v4}^{{commit}}", check=False).returncode == 0

    def test_local_path_is_not_cloned(self, tmp_path, svc):
        g = resolve_service_repo(str(svc["repo"].root), "payment-service", tmp_path / "cache")
        assert g.root == svc["repo"].root
        assert not (tmp_path / "cache").exists()

    def test_remote_url_service_end_to_end(self, tmp_path, svc):
        url = svc["repo"].root.as_uri()
        root = deploy(
            tmp_path,
            {"p.yaml": configmap("payment-service", svc["v1"])},
            {"p.yaml": configmap("payment-service", svc["v3"])},
            f"services:\n  payment-service: {url}\n",
        )
        rep = run_bundle(
            root, base="HEAD~1", head="HEAD", cache_dir=tmp_path / "c", opts=RunOptions()
        )
        (sr,) = rep.services
        assert sr.error is None, sr.error
        assert sr.repo == url and sr.commits_total == 2
        assert (tmp_path / "c" / "payment-service").is_dir()


# --------------------------------------------------------------------------- run_bundle / gate


class TestRunBundleGate:
    def test_no_bumps_is_ready_with_note(self, tmp_path):
        root = deploy(tmp_path, {"README.md": "x"}, {"README.md": "y"}, None)
        rep = run_bundle(root, base="HEAD~1", head="HEAD")
        assert rep.services == []
        assert "No service version changed in this range." in rep.notes
        assert not rep.gate.blocked and not rep.gate.threshold_reached
        assert rep.counts() == {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        assert rep.project == "prod"
        assert "Ready to deploy" in render_bundle(rep, "markdown")

    def test_warn_mode_from_bundle_config(self, tmp_path):
        root = deploy(
            tmp_path,
            {"g.yaml": configmap("ghost", "a" * 40)},
            {"g.yaml": configmap("ghost", "b" * 40)},
            "gating:\n  mode: warn\n",
        )
        rep = run_bundle(root, base="HEAD~1", head="HEAD")
        assert rep.gate.mode == "warn"
        assert rep.gate.threshold_reached and not rep.gate.blocked
        assert rep.gate.reasons == ["ghost: HIGH"]
        assert "**Warning** (mode=warn): ghost: HIGH" in render_bundle(rep, "markdown")

    def test_mode_and_fail_on_arguments_override_config(self, tmp_path):
        root = deploy(
            tmp_path,
            {"g.yaml": configmap("ghost", "a" * 40)},
            {"g.yaml": None},
            "gating:\n  mode: warn\n",
        )
        rep = run_bundle(root, base="HEAD~1", head="HEAD")
        assert rep.services[0].max_severity() == Severity.MEDIUM
        assert not rep.gate.threshold_reached  # MEDIUM < default HIGH
        rep = run_bundle(root, base="HEAD~1", head="HEAD", mode="block", fail_on=Severity.MEDIUM)
        assert rep.gate.blocked and rep.gate.fail_on == Severity.MEDIUM
        assert rep.gate.reasons == ["ghost: MEDIUM"]

    def test_skipped_service_does_not_block(self, tmp_path):
        root = deploy(
            tmp_path,
            {"g.yaml": configmap("ghost", "a" * 40)},
            {"g.yaml": configmap("ghost", "b" * 40)},
            "services:\n  ghost:\n    skip: true\n",
        )
        rep = run_bundle(root, base="HEAD~1", head="HEAD")
        (sr,) = rep.services
        assert sr.skipped and not rep.gate.blocked

    def test_explicit_bundle_config_path(self, tmp_path):
        root = deploy(
            tmp_path,
            {"g.yaml": configmap("ghost", "a" * 40)},
            {"g.yaml": configmap("ghost", "b" * 40)},
            None,
        )
        alt = tmp_path / "alt.yaml"
        alt.write_text("services:\n  ghost:\n    skip: true\n")
        rep = run_bundle(root, base="HEAD~1", head="HEAD", bundle_config=str(alt))
        assert rep.services[0].skipped

    def test_waived_findings_do_not_count(self):
        f = _finding("s", "x", Severity.HIGH, "t")
        f.waived = True
        sr = ServiceResult(bump=bump("s"), findings=[f])
        assert sr.all_active() == [] and sr.max_severity() == Severity.OK
        rep = BundleReport("p", None, None, [sr], gate())
        assert rep.counts()["HIGH"] == 0


# --------------------------------------------------------------------------- renderers


def _rich_report() -> BundleReport:
    """Hand-built report exercising every branch of the renderers."""
    c1 = Commit("1" * 40, "Ann <a>", "2026-01-02", "FIX: List<String> | pipe")
    c2 = Commit("2" * 40, "Bob", "2026-01-01", "dropped work")
    rb = ServiceResult(
        bump=bump(
            "orders",
            old="o" * 40,
            new="n" * 40,
            namespace="prod-ns",
            config_changes=[("dbhost", "h1", "h2")],
        ),
        repo="git@h:orders.git",
        direction="rollback",
        commits=[c1],
        commits_total=1,
        dropped=[c2],
        findings=[
            _finding(
                "orders",
                "rollback",
                Severity.MEDIUM,
                "Rollback: 1 commit(s)",
                "Check migrations",
                detail="see <details>",
            ),
            _finding("orders", "info", Severity.INFO, "Informational note"),
        ],
    )
    err = ServiceResult(
        bump=bump("broken"),
        repo="git@h:broken.git",
        direction="upgrade",
        error="boom",
        findings=[_finding("broken", "check-failed", Severity.HIGH, "Could not check broken")],
    )
    skip = ServiceResult(bump=bump("quiet", old=None), direction="added", skipped=True)
    return BundleReport(
        project="deploy-repo",
        base=None,
        head=None,
        services=[rb, err, skip],
        gate=gate(blocked=True, reached=True, reasons=["broken: HIGH"]),
        notes=["web (w.yaml): config changed without a version bump: <replicas>"],
    )


class TestRenderMarkdown:
    def test_summary_and_table(self):
        md = render_bundle_markdown(_rich_report())
        assert md.startswith(BUNDLE_COMMENT_MARKER + "\n")
        assert "## Production release check: `deploy-repo`" in md
        assert "**3 service(s) changed** · **1 HIGH** · **1 MEDIUM** · 0 LOW" in md
        assert "⛔ **Blocked**: broken: HIGH" in md
        assert "`no baseline`" in md and "`working tree`" in md
        assert (
            "| **orders**<br><sub>prod-ns</sub> | ⏪ rollback | `oooooooooooo` → `nnnnnnnnnnnn` |"
            in md
        )
        assert "❗ not checked" in md
        assert "| **quiet** | 🆕 new service | `-` → `bbbbbbbbbbbb` | 0 | skipped |" in md

    def test_service_sections(self):
        md = render_bundle_markdown(_rich_report())
        # MEDIUM / error sections open, the skipped one collapsed
        assert "<details open><summary><b>orders</b>" in md
        assert "<details open><summary><b>broken</b>" in md
        assert "<details><summary><b>quiet</b>" in md
        assert "Rollback: 1 commit(s)<br><sub>see &lt;details&gt;</sub> | Check migrations |" in md
        assert "- `dbhost`: `h1` → `h2`" in md
        assert "**Commits going to prod: 1**" in md and "(showing" not in md
        assert "FIX: List&lt;String&gt; \\| pipe" in md
        assert "<sub>Ann &lt;a&gt;, 2026-01-02</sub>" in md
        assert "**Commits currently in prod that this release removes: 1**" in md
        assert "dropped work" in md
        assert "<details><summary>Notes</summary>" in md and "&lt;replicas&gt;" in md

    def test_info_rows_only_with_include_info(self):
        assert "Informational note" not in render_bundle_markdown(_rich_report())
        assert "Informational note" in render_bundle_markdown(_rich_report(), include_info=True)

    def test_no_marker(self):
        assert BUNDLE_COMMENT_MARKER not in render_bundle_markdown(_rich_report(), marker=False)

    def test_md_alias_and_case_insensitive(self):
        rep = _rich_report()
        assert render_bundle(rep, "md") == render_bundle(rep, "MARKDOWN")

    def test_ready_verdict(self):
        rep = BundleReport("p", "a", "b", [], gate())
        md = render_bundle_markdown(rep)
        assert "✅ **Ready to deploy**: nothing at or above HIGH" in md
        assert "| Service |" not in md and "Notes" not in md

    def test_status_badges(self):
        sr = ServiceResult(bump=bump("s"), findings=[_finding("s", "x", Severity.LOW, "low")])
        md = render_bundle_markdown(BundleReport("p", "a", "b", [sr], gate()))
        assert "🔵 LOW" in md
        sr.findings = [_finding("s", "x", Severity.INFO, "info")]
        md = render_bundle_markdown(BundleReport("p", "a", "b", [sr], gate()))
        assert "| 0 | 🟢 OK |" in md


class TestRenderText:
    def test_full_output(self):
        txt = render_bundle_text(_rich_report())
        lines = txt.splitlines()
        assert lines[0] == "PRODUCTION RELEASE CHECK: deploy-repo"
        assert lines[1] == "Deploy repo range: no baseline -> working tree"
        assert lines[2] == "3 service(s) changed | 1 HIGH | 1 MEDIUM | 0 LOW"
        assert lines[3] == "⛔ Blocked: broken: HIGH"
        assert "SERVICE" in lines[5] and "COMMITS  RESULT" in lines[5]
        assert lines[6].startswith("orders ") and lines[6].endswith("1  MEDIUM")
        assert lines[7].endswith("NOT CHECKED")
        assert lines[8].endswith("skipped")
        assert "  [MEDIUM] Rollback: 1 commit(s)" in lines
        assert "         -> Check migrations" in lines
        assert "         see <details>" in lines
        assert "  config dbhost: h1 -> h2" in lines
        assert "  commits (1):" in lines
        assert "  removed from prod (1):" in lines
        assert "    22222222 2026-01-01 Bob: dropped work" in lines
        assert "file: services/broken.yaml   repo: git@h:broken.git" in lines
        assert txt.endswith(
            "note: web (w.yaml): config changed without a version bump: <replicas>\n"
        )

    def test_info_findings_only_when_verbose(self):
        assert "Informational note" not in render_bundle_text(_rich_report())
        assert "  [INFO] Informational note" in render_bundle_text(_rich_report(), verbose=True)

    def test_empty_report_has_no_table(self):
        txt = render_bundle_text(BundleReport("p", "a", "b", [], gate()))
        assert "SERVICE" not in txt
        assert "Ready to deploy: nothing at or above HIGH" in txt

    def test_includes_service_report(self, tmp_path, svc):
        cfg = parse_bundle_config({"services": {"payment-service": str(svc["repo"].root)}})
        sr = check_service(
            bump("payment-service", old=svc["v1"], new=svc["v2"]),
            cfg,
            RunOptions(),
            cache_dir=tmp_path,
        )
        txt = render_bundle_text(BundleReport("p", "a", "b", [sr], gate()))
        assert "GATE:" in txt  # the per-service readiness report is embedded
        md = render_bundle_markdown(BundleReport("p", "a", "b", [sr], gate()))
        assert "## Release readiness report" not in md


class TestRenderJson:
    def test_structure(self):
        data = json.loads(render_bundle_json(_rich_report()))
        assert data["project"] == "deploy-repo" and data["base"] is None
        assert data["counts"] == {"HIGH": 1, "MEDIUM": 1, "LOW": 0, "INFO": 1}
        assert data["gate"]["blocked"] is True and data["gate"]["fail_on"] == "HIGH"
        orders, broken, quiet = data["services"]
        assert orders["namespace"] == "prod-ns" and orders["direction"] == "rollback"
        assert orders["max_severity"] == "MEDIUM"
        assert orders["config_changes"] == [{"key": "dbhost", "old": "h1", "new": "h2"}]
        assert orders["commits"][0]["author"] == "Ann <a>"
        assert orders["dropped_commits"][0]["subject"] == "dropped work"
        assert orders["report"] is None
        assert {f["rule"] for f in orders["findings"]} == {
            "release-bundle.rollback",
            "release-bundle.info",
        }
        assert broken["error"] == "boom" and broken["max_severity"] == "HIGH"
        assert quiet["skipped"] is True and quiet["old"] is None

    def test_unknown_format(self):
        with pytest.raises(ValueError, match="unknown bundle report format 'sarif'"):
            render_bundle(_rich_report(), "sarif")
