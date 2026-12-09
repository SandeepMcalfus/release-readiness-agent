"""Stack detection (`init`), config validation, the check plugin API and engine edge cases."""

from __future__ import annotations

import logging
from datetime import date, datetime
from pathlib import Path

import pytest

from src.release_agent import checks as checks_pkg
from src.release_agent import config as config_mod
from src.release_agent.checks.base import (
    Adapter,
    Check,
    CheckContext,
    Opt,
    register_check,
    validate_options,
)
from src.release_agent.config import (
    EnvironmentConfig,
    find_config,
    load_config,
    parse_config,
)
from src.release_agent.detect import Detection, _secret_backend, _slug, detect
from src.release_agent.engine import RunOptions, run_checks
from src.release_agent.errors import ConfigError
from src.release_agent.models import CheckStatus, Severity
from src.release_agent.vcs import open_workspace
from tests.conftest import RepoBuilder, write_files

# --------------------------------------------------------------------------- test checks


@register_check
class _EngineCovCheck(Check):
    name = "engine_cov"
    title = "Engine coverage"
    default_adapter = "basic"


@_EngineCovCheck.adapter("basic")
class _EngineCovAdapter(Adapter):
    OPTIONS = {
        "unverified": Opt(bool, False),
        "duplicate": Opt(bool, False),
        "skipped_with_findings": Opt(bool, False),
        "info_only": Opt(bool, False),
        "no_adapter": Opt(bool, False),
    }

    def run(self, ctx):
        out = []
        if self.options["unverified"]:
            ctx.unverified = True
            ctx.summary = "could not reach store"
        if self.options["duplicate"]:
            for _ in range(3):
                out.append(ctx.finding("dup", "HIGH", "Same thing", subject="tbl", file="a.sql"))
        if self.options["skipped_with_findings"]:
            ctx.skipped = True
            out.append(ctx.finding("warn", "MEDIUM", "Still reported"))
        if self.options["info_only"]:
            out.append(ctx.finding("note", "INFO", "Just so you know"))
        if self.options["no_adapter"]:
            f = ctx.finding("raw", "LOW", "Adapter unset")
            f.adapter = None
            f.check = "something-else"
            out.append(f)
        return out


@register_check
class _ChoicesCheck(Check):
    name = "choices_cov"
    title = "Choices coverage"
    default_adapter = "a"
    COMMON_OPTIONS = {"shared": Opt(str, "x")}


@_ChoicesCheck.adapter("a")
class _ChoicesAdapter(Adapter):
    OPTIONS = {
        "level": Opt(str, "low", choices=("low", "high")),
        "ratio": Opt(float, 0.5),
        "flag": Opt(bool, False),
        "names": Opt(list, [], item_type=str),
        "meta": Opt(dict, {}),
    }

    def run(self, ctx):
        return []


@_ChoicesCheck.adapter("needs")
class _RequiredAdapter(Adapter):
    OPTIONS = {"token": Opt(str, help="required, no default")}

    def run(self, ctx):
        return []


def _ws(tmp_path: Path):
    r = RepoBuilder(tmp_path / "ws")
    base = r.commit({"a.txt": "1"})
    head = r.commit({"a.txt": "2"})
    return open_workspace(r.root, base=base, head=head)


# --------------------------------------------------------------------------- detect: checks


def _det(tmp_path: Path, files: dict[str, str], name: str = "svc") -> Detection:
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    write_files(root, files)
    return detect(root)


def test_detect_flyway_wins_by_count_and_keeps_only_its_evidence(tmp_path):
    det = _det(
        tmp_path,
        {
            "db/migration/V1__init.sql": "create table a(id int);",
            "db/migration/V2__more.sql": "alter table a add b int;",
            "db/changelog/changelog.xml": "<databaseChangeLog/>",
        },
    )
    assert det.checks["migrations"] == "flyway"
    assert sorted(det.evidence["migrations"]) == [
        "db/migration/V1__init.sql",
        "db/migration/V2__more.sql",
    ]
    # adapter-scoped evidence keys never leak into the result
    assert not any(":" in k for k in det.evidence)


def test_detect_liquibase_formatted_sql_and_ignores_plain_changelog(tmp_path):
    det = _det(
        tmp_path,
        {
            "db/changelog/001.sql": "--liquibase formatted sql\n--changeset a:1\nselect 1;\n",
            "docs/CHANGELOG.md": "# changelog\n",  # wrong extension
            "notes/changelog.yaml": "entries: []\n",  # right name, no databaseChangeLog
        },
    )
    assert det.checks["migrations"] == "liquibase"
    assert det.evidence["migrations"] == ["db/changelog/001.sql"]


@pytest.mark.parametrize(
    "files,adapter",
    [
        ({"proto/order.proto": 'syntax = "proto3";'}, "protobuf"),
        ({"schemas/order.schema.json": "{}"}, "json-schema"),
        ({"a.avsc": "{}", "b.avsc": "{}", "c.proto": ""}, "avro"),
    ],
)
def test_detect_schema_adapters(tmp_path, files, adapter):
    assert _det(tmp_path, files).checks["schemas"] == adapter


@pytest.mark.parametrize(
    "files,adapter",
    [
        (
            {
                "src/main/resources/application.yml": "a: 1",
                "src/main/resources/application-prod.yml": "a: 2",
            },
            "spring",
        ),
        ({".env.example": "A=1\n"}, "dotenv"),
        # helm values weigh double: one values.yaml beats one spring file
        ({"chart/values.yaml": "a: 1", "src/application.yml": "a: 1"}, "helm-values"),
    ],
)
def test_detect_config_adapters(tmp_path, files, adapter):
    assert _det(tmp_path, files).checks["config"] == adapter


def test_detect_messaging_rabbitmq_and_kafka_topic_kind(tmp_path):
    det = _det(tmp_path, {"rabbitmq/definitions.json": "{}"})
    assert det.checks["messaging"] == "rabbitmq"
    det = _det(tmp_path, {"k8s/topics.yaml": "apiVersion: x\nkind: KafkaTopic\n"}, name="k")
    assert det.checks["messaging"] == "kafka"
    # definitions.json outside a rabbit path is not evidence
    det = _det(tmp_path, {"api/definitions.json": "{}"}, name="n")
    assert "messaging" not in det.checks


def test_detect_secrets_ignores_github_workflows_and_reads_project_hint(tmp_path):
    det = _det(
        tmp_path,
        {
            ".github/workflows/es.yaml": "kind: ExternalSecret\nspec: {provider: {vault: {}}}\n",
            "k8s/store.yaml": (
                "kind: SecretStore\nspec:\n  provider:\n    gcpsm:\n      projectID: acme-prod\n"
            ),
        },
    )
    assert det.checks["secrets"] == "gcp-secret-manager"
    assert det.evidence["secrets"] == ["k8s/store.yaml"]
    assert det.gcp_project_hint == "acme-prod"


def test_detect_secrets_templated_project_is_not_a_hint(tmp_path):
    det = _det(
        tmp_path,
        {
            "k8s/store.yaml": (
                "kind: SecretStore\nspec:\n  provider:\n    gcpsm:\n"
                "      projectID: '{{ .Values.p }}'\n"
            ),
        },
    )
    assert det.gcp_project_hint is None


@pytest.mark.parametrize(
    "text,backend",
    [
        (
            "kind: SecretStore\nspec:\n  provider:\n    aws: {service: SecretsManager}\n",
            "aws-secrets-manager",
        ),
        ("kind: SecretStore\nspec:\n  provider:\n    vault: {server: x}\n", "vault"),
        ("kind: SecretStore\nspec:\n  provider:\n    gcpsm: {}\n", "gcp-secret-manager"),
        # provider missing -> keyword fallback
        ("kind: ExternalSecret\nmetadata: {name: aws-creds}\n", "aws-secrets-manager"),
        ("kind: ExternalSecret\n# uses vault\n", "vault"),
        ("kind: ExternalSecret\n# gcpsm store\n", "gcp-secret-manager"),
        ("kind: ExternalSecret\nspec: {}\n", "gcp-secret-manager"),
        # spec is not a mapping; non-dict documents are skipped
        ("kind: ExternalSecret\nspec: [a]\n---\n- x\n", "gcp-secret-manager"),
        # unparsable YAML still falls back to keywords
        ("kind: ExternalSecret\nspec: [unclosed vault\n", "vault"),
    ],
)
def test_secret_backend(text, backend):
    assert _secret_backend(text) == backend


def test_detect_secrets_backend_majority(tmp_path):
    vault = "kind: ExternalSecret\nspec:\n  provider:\n    vault: {}\n"
    det = _det(
        tmp_path,
        {
            "a.yaml": vault,
            "b.yaml": vault,
            "c.yaml": "kind: ExternalSecret\nspec:\n  provider:\n    aws: {}\n",
        },
    )
    assert det.checks["secrets"] == "vault"
    assert sorted(det.evidence["secrets"]) == ["a.yaml", "b.yaml"]


def test_detect_workflows_first_adapter_and_evidence(tmp_path):
    det = _det(tmp_path, {"p/a.bpmn": "<x/>", "p/b.bpmn20.xml": "<x/>"})
    assert det.checks["workflows"] == "bpmn"
    assert sorted(det.evidence["workflows"]) == ["p/a.bpmn", "p/b.bpmn20.xml"]


def test_detect_uses_git_snapshot_and_slugifies_name(tmp_path):
    r = RepoBuilder(tmp_path / "My Service!!")
    r.commit({"values-prod.yaml": "a: 1"})
    det = detect(r.root)
    assert det.project == "my-service"
    assert det.environments == ["prod"]


def test_detect_empty_repo(tmp_path):
    det = _det(tmp_path, {})
    assert det.checks == {} and det.environments == []


# --------------------------------------------------------------------------- detect: envs


def test_environments_inferred_ordered_and_filtered(tmp_path):
    det = _det(
        tmp_path,
        {
            "helm/values-prod.yaml": "",
            "helm/values.staging.yaml": "",
            "helm/values_dev.yaml": "",
            "helm/values-example.yaml": "",
            "helm/values-2.yaml": "",
            "src/application-qa.properties": "",
            "src/application-local.yml": "",
            ".env.uat": "",
            ".env.template": "",
            "overlays/zeta/kustomization.yaml": "",
            "envs/alpha/x.yaml": "",
            "environments/base/x": "",
        },
    )
    # known names in dev -> prod order, unknown names last alphabetically, junk filtered out
    assert det.environments == ["dev", "qa", "uat", "staging", "prod", "alpha", "zeta"]


def test_slug():
    assert _slug("Order Service") == "order-service"
    assert _slug("--$$--") == "my-service"
    assert _slug("a.b_c-d") == "a.b_c-d"


# --------------------------------------------------------------------------- detect: to_yaml


def test_to_yaml_without_environments_and_long_evidence():
    det = Detection(
        project="svc",
        checks={"migrations": "flyway"},
        evidence={"migrations": ["a", "b", "c", "d"]},
    )
    y = det.to_yaml()
    assert "# environments: [dev, staging, prod]" in y
    assert "target_environments" not in y
    assert "# detected from: a, b, c ..." in y
    assert "migrations: flyway" in y
    assert "# secrets: gcp-secret-manager   # not detected" in y
    # the generated file must itself be a valid config
    assert parse_config(__import__("yaml").safe_load(y)).checks["migrations"].adapter == "flyway"


def test_to_yaml_envs_without_prod_have_no_target():
    y = Detection(project="svc", environments=["dev", "qa"]).to_yaml()
    assert "  - name: dev" in y and "  - name: qa" in y
    assert "target_environments" not in y


def test_to_yaml_prefers_first_prod_name():
    y = Detection(project="svc", environments=["dev", "production"]).to_yaml()
    assert "target_environments: [production]" in y


def test_to_yaml_detected_without_evidence():
    y = Detection(project="svc", checks={"workflows": "bpmn"}).to_yaml()
    assert "workflows: bpmn" in y and "# detected from" not in y


# --------------------------------------------------------------------------- config: env


def test_environment_expand_recurses_and_keeps_unknowns():
    e = EnvironmentConfig("prod", {"region": "eu", "n": 3})
    assert e.expand(["{env}-{region}", {"k": "{environment}/{n}"}, 7, None]) == [
        "prod-eu",
        {"k": "prod/3"},
        7,
        None,
    ]
    assert e.expand("{missing} {env}") == "{missing} prod"
    assert e.expand("{1bad}") == "{1bad}"


def test_environments_as_mapping_and_vars_merge():
    cfg = parse_config(
        {
            "project": "x",
            "environments": {
                "dev": None,
                "prod": {"vars": {"a": 1}, "gcp_project": "p"},
                "qa": "ignored",
            },
        }
    )
    assert [e.name for e in cfg.environments] == ["dev", "prod", "qa"]
    assert cfg.env("prod").vars == {"a": 1, "gcp_project": "p"}
    assert cfg.env("qa").vars == {}
    assert cfg.env("nope") is None
    # no target_environments -> every declared environment
    assert [e.name for e in cfg.targets()] == ["dev", "prod", "qa"]
    assert [e.name for e in cfg.targets(["qa"])] == ["qa"]


def test_targets_unknown_override_lists_declared():
    cfg = parse_config({"project": "x"})
    with pytest.raises(ConfigError, match=r"\(none declared\)"):
        cfg.targets(["prod"])
    cfg = parse_config({"project": "x", "environments": ["dev"]})
    with pytest.raises(ConfigError, match="declared environments: dev"):
        cfg.targets(["prod"])


# --------------------------------------------------------------------------- config: rules


def test_rule_patterns_accept_scalars():
    cfg = parse_config(
        {"project": "x", "rules": {"low_traffic": "cutover", "large_tables": ["orders", 42]}}
    )
    assert cfg.low_traffic_patterns == ["cutover"]
    assert cfg.large_table_patterns == ["orders", "42"]
    assert parse_config({"project": "x"}).large_table_patterns == []


def test_severity_override_wildcard_and_rule_disabled():
    cfg = parse_config(
        {
            "project": "x",
            "rules": {
                "severity": {"migrations.*": "low", "migrations.drop": "high"},
                "disabled": ["secrets.*", "config.exact"],
            },
        }
    )
    assert cfg.severity_override("migrations.drop") == Severity.HIGH  # exact beats wildcard
    assert cfg.severity_override("migrations.other") == Severity.LOW
    assert cfg.severity_override("schemas.x") is None
    assert cfg.rule_disabled("secrets.missing") and cfg.rule_disabled("config.exact")
    assert not cfg.rule_disabled("config.exactly")


# --------------------------------------------------------------------------- config: errors


@pytest.mark.parametrize(
    "raw,msg",
    [
        ({"project": "x", "checks": ["a"]}, "'checks' must be a mapping"),
        ({"project": "x", "zzzqqq": 1}, r"unknown top-level key\(s\): 'zzzqqq'$"),
        ({"project": 5}, "'project' \\(string\\) is required"),
        ({"project": "x", "environments": "prod"}, "must be a list or mapping"),
        ({"project": "x", "environments": [{"vars": {}}]}, "needs a 'name'"),
        ({"project": "x", "environments": [3]}, "needs a 'name'"),
        ({"project": "x", "rules": ["a"]}, "'rules' must be a mapping"),
        ({"project": "x", "rules": {"low_traffic": [True]}}, "rules.low_traffic must be a list"),
        ({"project": "x", "rules": {"large_tables": ["  "]}}, "rules.large_tables must be a list"),
        (
            {"project": "x", "rules": {"large_tables": [{"a": 1}]}},
            "rules.large_tables must be a list",
        ),
        ({"project": "x", "rules": {"low_traffic": "/(unclosed/"}}, "invalid regex /\\(unclosed/"),
        ({"project": "x", "checks": {"zzzqqq": True}}, "unknown check 'zzzqqq'\\.$"),
        ({"project": "x", "checks": {"migrtions": True}}, "Did you mean 'migrations'"),
        ({"project": "x", "engine_cov": 3}, "expected an adapter name"),
        ({"project": "x", "engine_cov": {"enabled": "yes"}}, "'enabled' must be true or false"),
        ({"project": "x", "engine_cov": "zzzqqq"}, "Available: basic"),
        ({"project": "x", "gating": "block"}, "'gating' must be a mapping"),
        ({"project": "x", "gating": {"mod": "block"}}, "unknown gating option"),
        ({"project": "x", "gating": {"check_errors": "nope"}}, "gating:"),
        ({"project": "x", "waivers": {"rule": "a"}}, "'waivers' must be a list"),
        ({"project": "x", "waivers": ["a"]}, r"waivers\[0\] needs at least"),
        ({"project": "x", "waivers": [{"rule": "a", "reason": ""}]}, "must give a 'reason'"),
        (
            {"project": "x", "waivers": [{"rule": "a", "reason": "r", "expires": 2025}]},
            "YYYY-MM-DD",
        ),
        ({"project": "x", "owners": {"a": 1}}, "owners must be a string or a list"),
        ({"project": "x", "exclude": [["nested"]]}, "exclude must be a string or a list"),
    ],
)
def test_config_errors_extra(raw, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config(raw)


def test_config_error_uses_source_name():
    with pytest.raises(ConfigError, match=r"^my\.yaml: 'project'"):
        parse_config({}, source="my.yaml")


def test_unavailable_builtin_check_reports_load_error(monkeypatch):
    reg = {k: v for k, v in config_mod.registry().items() if k not in ("migrations", "config")}
    monkeypatch.setattr(config_mod, "registry", lambda: dict(reg))
    monkeypatch.setattr(
        checks_pkg,
        "LOAD_ERRORS",
        {"migrations": "ImportError: no lxml", "configkeys": "SyntaxError: x"},
    )
    with pytest.raises(ConfigError, match="'migrations' is unavailable: ImportError: no lxml"):
        parse_config({"project": "x", "checks": {"migrations": "liquibase"}})
    # `config` check lives in the `configkeys` module
    with pytest.raises(ConfigError, match="'config' is unavailable: SyntaxError"):
        parse_config({"project": "x", "checks": {"config": True}})


def test_config_defaults_and_scalar_normalisation():
    cfg = parse_config(
        {
            "project": "x",
            "owners": "team-a",
            "exclude": ["vendor/**", 1],
            "description": None,
            "engine_cov": None,
            "plugins": [],
            "waivers": [
                {
                    "rule": "a",
                    "reason": "r",
                    "match": 123,
                    "expires": datetime(2030, 1, 2, 3, 4),
                    "environment": "prod",
                    "owner": "me",
                },
                {"rule": "b", "reason": "r", "expires": date(2031, 5, 6)},
            ],
        }
    )
    assert cfg.owners == ["team-a"] and cfg.exclude == ["vendor/**", "1"] and cfg.description == ""
    assert not cfg.checks["engine_cov"].enabled and cfg.checks["engine_cov"].adapter == "basic"
    w = cfg.waivers[0]
    assert (
        w.match == "123"
        and w.expires == date(2030, 1, 2)
        and w.environment == "prod"
        and w.owner == "me"
    )
    assert cfg.waivers[1].expires == date(2031, 5, 6)
    g = cfg.gating
    assert (g.mode, g.fail_on, g.check_errors, g.unverified) == (
        "warn",
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.MEDIUM,
    )
    assert parse_config({"project": "x", "gating": {"mode": "BLOCK"}}).gating.mode == "block"


def test_waiver_without_expiry_never_expires_and_substring_fallback():
    from src.release_agent.config import Waiver
    from src.release_agent.models import Finding

    assert not Waiver("a", None, "r", None).is_expired(date(2999, 1, 1))
    f = Finding("c", "c.r", Severity.HIGH, "Title", detail="contains (paren")
    assert not Waiver("c.r", "(nope", "r", None).matches(f)  # invalid regex, substring miss
    assert Waiver("c.r", "(PAREN", "r", None).matches(f)  # invalid regex, substring hit
    assert not Waiver("d.*", None, "r", None).matches(f)


# --------------------------------------------------------------------------- config: loading


def test_find_config_order_and_alternatives(tmp_path):
    assert find_config(tmp_path) is None
    (tmp_path / ".gitlab").mkdir()
    (tmp_path / ".gitlab" / "release-agent.yaml").write_text("project: gl\n")
    assert find_config(tmp_path).name == "release-agent.yaml"
    (tmp_path / ".release-agent.yml").write_text("project: hidden\n")
    assert find_config(tmp_path).name == ".release-agent.yml"
    (tmp_path / "release-agent.yaml").mkdir()  # a directory with the name is ignored
    assert find_config(tmp_path).name == ".release-agent.yml"


def test_load_config_text_overrides_and_missing(tmp_path):
    cfg = load_config(text="project: a\nengine_cov: true\n", overrides={"project": "b"})
    assert cfg.project == "b" and cfg.source is None and cfg.checks["engine_cov"].enabled
    with pytest.raises(ConfigError, match="no config given"):
        load_config()
    with pytest.raises(ConfigError, match="config file not found"):
        load_config(tmp_path / "nope.yaml")
    with pytest.raises(ConfigError, match="^config: invalid YAML"):
        load_config(text="a: [")
    with pytest.raises(ConfigError, match="^config: top level must be a mapping"):
        load_config(text="just a string")


def test_load_config_rejects_helm_templates(tmp_path):
    # tolerate_templates=False: `{{ }}` is not silently accepted in the agent's own config
    with pytest.raises(ConfigError):
        load_config(text="project: {{ .Values.name }}\n")


# --------------------------------------------------------------------------- checks registry


def test_load_builtin_checks_isolates_failures(monkeypatch, caplog):
    real_import = checks_pkg.importlib.import_module

    def fake_import(name, *a, **k):
        if name.endswith(".workflows"):
            raise ImportError("missing dep")
        return real_import(name, *a, **k)

    class BadEP:
        name = "broken-plugin"

        def load(self):
            raise RuntimeError("plugin exploded")

    class GoodEP:
        name = "ok-plugin"
        loaded = False

        def load(self):
            GoodEP.loaded = True

    errors: dict[str, str] = {}
    monkeypatch.setattr(checks_pkg, "_loaded", False)
    monkeypatch.setattr(checks_pkg, "LOAD_ERRORS", errors)
    monkeypatch.setattr(checks_pkg.importlib, "import_module", fake_import)
    monkeypatch.setattr(checks_pkg.metadata, "entry_points", lambda group: [BadEP(), GoodEP()])
    with caplog.at_level(logging.WARNING, logger="release_agent"):
        checks_pkg.load_builtin_checks()
    assert errors == {"workflows": "ImportError: missing dep"}
    assert GoodEP.loaded
    assert "broken-plugin" in caplog.text and "workflows" in caplog.text
    # second call is a no-op
    GoodEP.loaded = False
    checks_pkg.load_builtin_checks()
    assert not GoodEP.loaded


def test_load_plugin_modules():
    checks_pkg.load_plugin_modules(["json", "os.path"])
    with pytest.raises(ConfigError, match="could not import plugin module 'no_such_mod_xyz'"):
        checks_pkg.load_plugin_modules(["no_such_mod_xyz"])


# --------------------------------------------------------------------------- check base API


def test_register_check_requires_name():
    class Nameless(Check):
        pass

    with pytest.raises(ValueError, match="Nameless must define a name"):
        register_check(Nameless)


def test_each_check_has_its_own_adapter_registry():
    assert set(_ChoicesCheck.adapters()) == {"a", "needs"}
    assert set(_EngineCovCheck.adapters()) == {"basic"}
    assert _ChoicesAdapter.name == "a"
    # adapters() returns a copy
    _ChoicesCheck.adapters().pop("a")
    assert "a" in _ChoicesCheck.adapters()
    assert set(_ChoicesCheck.option_schema("a")) == {
        "shared",
        "level",
        "ratio",
        "flag",
        "names",
        "meta",
    }


def test_option_coercions():
    cfg = parse_config(
        {
            "project": "x",
            "choices_cov": {
                "ratio": 2,
                "flag": "yes",
                "names": "solo",
                "level": "high",
                "shared": "y",
            },
        }
    )
    o = cfg.checks["choices_cov"].options
    assert o == {
        "shared": "y",
        "level": "high",
        "ratio": 2.0,
        "flag": True,
        "names": ["solo"],
        "meta": {},
    }
    assert isinstance(o["ratio"], float)
    assert (
        parse_config({"project": "x", "choices_cov": {"flag": "No"}})
        .checks["choices_cov"]
        .options["flag"]
        is False
    )


@pytest.mark.parametrize(
    "opts,msg",
    [
        ({"level": "medium"}, "must be one of low, high; got 'medium'"),
        ({"names": ["a", 1]}, "every item of 'names' must be str; got 1"),
        ({"ratio": "fast"}, "option 'ratio' must be float, got str"),
        ({"flag": "maybe"}, "option 'flag' must be bool"),
        ({"meta": [1]}, "option 'meta' must be dict, got list"),
        ({"zzz": 1}, r"unknown option 'zzz'\. Valid options"),
    ],
)
def test_option_validation_errors(opts, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config({"project": "x", "choices_cov": opts})


def test_required_option():
    with pytest.raises(ConfigError, match="option 'token' is required"):
        parse_config({"project": "x", "choices_cov": "needs"})
    cfg = parse_config({"project": "x", "choices_cov": {"adapter": "needs", "token": "t"}})
    assert cfg.checks["choices_cov"].options["token"] == "t"
    assert Opt(str).required and not Opt(str, None).required


def test_validate_options_copies_mutable_defaults():
    schema = {"l": Opt(list, ["a"]), "d": Opt(dict, {"k": 1})}
    first = validate_options(schema, {}, "w")
    first["l"].append("b")
    first["d"]["k"] = 2
    assert validate_options(schema, {}, "w") == {"l": ["a"], "d": {"k": 1}}
    with pytest.raises(ConfigError, match=r"Valid options: \(none\)"):
        validate_options({}, {"x": 1}, "w")
    # None passes the type check (explicit null)
    assert validate_options({"s": Opt(str, "x")}, {"s": None}, "w") == {"s": None}


def test_check_context_helpers(tmp_path):
    cfg = parse_config({"project": "x", "rules": {"a": 1}, "exclude": ["vendor/**"]})
    ctx = CheckContext(
        check="mine", adapter="ad", workspace=None, project=cfg, options={}, environments=[]
    )
    f = ctx.finding("mine.already", "low", "t", meta_key="v")
    assert (
        f.rule == "mine.already" and f.severity == Severity.LOW and f.metadata == {"meta_key": "v"}
    )
    assert ctx.finding("short", Severity.HIGH, "t").rule == "mine.short"
    assert ctx.rules == {"a": 1}
    ex = ctx.exclude
    ex.append("more")
    assert ctx.exclude == ["vendor/**"]


# --------------------------------------------------------------------------- engine


def test_engine_unverified_status(tmp_path):
    cfg = parse_config({"project": "x", "engine_cov": {"unverified": True}})
    r = run_checks(cfg, _ws(tmp_path)).results[0]
    assert r.status == CheckStatus.UNVERIFIED and r.summary == "could not reach store"


def test_engine_deduplicates_identical_findings(tmp_path):
    cfg = parse_config({"project": "x", "engine_cov": {"duplicate": True}})
    r = run_checks(cfg, _ws(tmp_path)).results[0]
    assert len(r.findings) == 1 and r.status == CheckStatus.FINDINGS


def test_engine_skipped_with_findings_is_not_skipped(tmp_path):
    cfg = parse_config({"project": "x", "engine_cov": {"skipped_with_findings": True}})
    r = run_checks(cfg, _ws(tmp_path)).results[0]
    assert r.status == CheckStatus.FINDINGS


def test_engine_info_only_passes_and_fixes_check_and_adapter(tmp_path):
    cfg = parse_config({"project": "x", "engine_cov": {"info_only": True, "no_adapter": False}})
    r = run_checks(cfg, _ws(tmp_path)).results[0]
    assert r.status == CheckStatus.PASSED and r.findings[0].severity == Severity.INFO
    cfg = parse_config({"project": "x", "engine_cov": {"no_adapter": True}})
    f = run_checks(cfg, _ws(tmp_path / "2")).results[0].findings[0]
    assert f.check == "engine_cov" and f.adapter == "basic"


def test_engine_skip_disabled_and_none_enabled(tmp_path):
    cfg = parse_config({"project": "x", "engine_cov": True, "choices_cov": {"enabled": False}})
    rep = run_checks(cfg, _ws(tmp_path), RunOptions(skip=["engine_cov"]))
    assert rep.results == []
    assert any("No checks enabled" in n for n in rep.notes)
    with pytest.raises(ConfigError, match="unknown check 'nope'"):
        run_checks(cfg, _ws(tmp_path / "2"), RunOptions(skip=["nope"]))


def test_engine_check_errors_cannot_be_disabled(tmp_path):
    cfg = parse_config(
        {
            "project": "x",
            "engine_cov": True,
            "rules": {"disabled": ["engine_cov.*"]},
            "gating": {"check_errors": "high"},
        }
    )

    class Boom(Adapter):
        def run(self, ctx):
            raise ValueError("kaput")

    orig = _EngineCovCheck._adapters["basic"]
    _EngineCovCheck._adapters["basic"] = Boom
    try:
        rep = run_checks(cfg, _ws(tmp_path), RunOptions(mode="block"))
    finally:
        _EngineCovCheck._adapters["basic"] = orig
    r = rep.results[0]
    assert r.status == CheckStatus.ERROR and r.findings[0].rule == "engine_cov.check-error"
    assert r.findings[0].severity == Severity.HIGH and rep.gate.blocked


def test_engine_fail_on_override_and_parallel(tmp_path):
    cfg = parse_config(
        {"project": "x", "engine_cov": {"skipped_with_findings": True}, "choices_cov": True}
    )
    rep = run_checks(
        cfg, _ws(tmp_path), RunOptions(fail_on=Severity.MEDIUM, mode="block", parallel=4)
    )
    assert rep.gate.blocked and rep.gate.fail_on == Severity.MEDIUM
    assert {r.check for r in rep.results} == {"engine_cov", "choices_cov"}
    assert any("Still reported" in reason for reason in rep.gate.reasons)
