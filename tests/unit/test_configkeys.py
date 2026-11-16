"""Tests for the `config` check (helm-values, spring, dotenv)."""

from __future__ import annotations

from src.release_agent.checks.configkeys.common import iter_placeholders, parse_dotenv
from src.release_agent.checks.configkeys.helm import parse_template_refs
from src.release_agent.checks.configkeys.spring import (
    canon,
    code_refs,
    parse_properties,
    profile_matches,
)
from src.release_agent.models import Severity
from src.release_agent.vcs import open_workspace
from tests.conftest import RepoBuilder, make_workspace, rules_of, run_check

ENVS = ["dev", "prod"]


def by_rule(findings, rule):
    return [f for f in findings if f.rule == rule]


# --------------------------------------------------------------------------- helpers


def test_iter_placeholders_nested_and_defaults():
    got = [(k, d) for k, d, _, _ in iter_placeholders("a ${x.y} b ${z:${w:1}} ${q:}")]
    assert got == [("x.y", None), ("z", "${w:1}"), ("q", "")]


def test_parse_dotenv_variants():
    text = 'export A=1\nB="two words" # c\nC=x # comment\n# skip\nD="multi\nline"\nE=\n'
    d = parse_dotenv(text)
    assert d["A"][0] == "1" and d["B"][0] == "two words" and d["C"][0] == "x"
    assert d["D"][0] == "multi\nline" and d["E"][0] == ""


def test_relaxed_binding_canon():
    assert canon("my-app.someValue") == canon("my_app.somevalue") == "myapp.somevalue"
    assert canon("list[0].x") == "list.0.x"


def test_properties_parser_multidoc_and_continuation():
    docs = parse_properties(
        "a=1\nb: two \\\n  three\n#---\nspring.config.activate.on-profile=prod\nc 3\n"
    )
    assert docs[0] == [("a", "1", 1), ("b", "two three", 2)]
    assert ("c", "3", 6) in docs[1]


def test_profile_expression():
    assert profile_matches("prod | staging", ["staging"])
    assert profile_matches("!dev", ["prod"])
    assert not profile_matches("!dev", ["dev"])
    assert profile_matches("prod & eu", ["prod", "eu"])
    assert not profile_matches("prod & eu", ["prod"])
    assert profile_matches(["a", "b"], ["b"])


def test_template_ref_guards():
    t = (
        "a: {{ .Values.a.b }}\n"
        'b: {{ .Values.c | default "x" }}\n'
        "{{- if .Values.feature }}\nc: {{ .Values.feature.flag }}\n{{- end }}\n"
        'd: {{ required "need" .Values.must }}\n'
    )
    refs = {r.path: r for r in parse_template_refs("t.yaml", t)}
    assert not refs["a.b"].guarded
    assert refs["c"].guarded
    assert refs["feature.flag"].guarded
    assert refs["must"].required and not refs["must"].guarded


# --------------------------------------------------------------------------- environments


def test_no_environments_is_single_clear_finding(tmp_path):
    ws = make_workspace(tmp_path, {"chart/values.yaml": "a: 1\n"}, {"chart/values.yaml": "a: 2\n"})
    findings, ctx = run_check(ws, "config", "helm-values")
    assert rules_of(findings) == ["config.no-environments"]
    assert ctx.unverified


# --------------------------------------------------------------------------- helm


BASE_CHART = {
    "chart/Chart.yaml": "name: svc\n",
    "chart/values.yaml": "image: app\ndb:\n  host: localhost\n",
    "chart/values-dev.yaml": "db:\n  host: dev-db\n",
    "chart/values-prod.yaml": "db:\n  host: prod-db\n",
    "chart/templates/deploy.yaml": "image: {{ .Values.image }}\nhost: {{ .Values.db.host }}\n",
}


def test_helm_placeholder_new_key_missing_in_env(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/values.yaml": "image: app\ndb:\n  host: localhost\n  password: CHANGE_ME\n",
            "chart/values-dev.yaml": "db:\n  host: dev-db\n  password: devpass\n",
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = by_rule(findings, "config.placeholder-not-overridden")
    assert len(f) == 1
    assert f[0].environment == "prod" and f[0].subject == "db.password"
    assert f[0].severity == Severity.MEDIUM
    assert f[0].file == "chart/values.yaml" and f[0].line == 4
    assert "prod" in f[0].action


def test_helm_null_and_empty_placeholders_aggregate_envs(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/values.yaml": 'image: app\ndb:\n  host: localhost\napiKey:\nregion: ""\n',
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = by_rule(findings, "config.placeholder-not-overridden")
    assert sorted(x.subject for x in f) == ["apiKey", "region"]
    assert all(x.environment is None and "dev, prod" in x.title for x in f)


def test_helm_preexisting_placeholder_not_reported(tmp_path):
    base = dict(BASE_CHART)
    base["chart/values.yaml"] = "image: app\ndb:\n  host: localhost\ntoken: TODO\n"
    ws = make_workspace(tmp_path, base, {"chart/values-dev.yaml": "db:\n  host: dev2\n"})
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    assert not by_rule(findings, "config.placeholder-not-overridden")


def test_helm_drift_between_env_files(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/values-dev.yaml": "db:\n  host: dev-db\nfeature:\n  enabled: true\n",
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = by_rule(findings, "config.env-drift")
    assert [x.subject for x in f] == ["feature.enabled"]
    assert f[0].environment == "prod" and f[0].file == "chart/values-dev.yaml"


def test_helm_drift_not_reported_when_in_defaults(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/values.yaml": "image: app\ndb:\n  host: localhost\nfeature:\n  enabled: false\n",
            "chart/values-dev.yaml": "db:\n  host: dev-db\nfeature:\n  enabled: true\n",
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    assert not by_rule(findings, "config.env-drift")


def test_helm_env_file_missing(tmp_path):
    ws = make_workspace(tmp_path, BASE_CHART, {"chart/values-prod.yaml": None})
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = by_rule(findings, "config.env-file-missing")
    assert len(f) == 1 and f[0].environment == "prod"


def test_helm_removed_key_still_referenced_is_high(tmp_path):
    ws = make_workspace(tmp_path, BASE_CHART, {"chart/values.yaml": "db:\n  host: localhost\n"})
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = by_rule(findings, "config.removed-key-referenced")
    assert len(f) == 1 and f[0].severity == Severity.HIGH and f[0].subject == "image"
    assert f[0].file == "chart/templates/deploy.yaml" and f[0].line == 1


def test_helm_removed_key_ok_if_every_env_sets_it(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/values.yaml": "db:\n  host: localhost\n",
            "chart/values-dev.yaml": "image: a\ndb:\n  host: dev-db\n",
            "chart/values-prod.yaml": "image: a\ndb:\n  host: prod-db\n",
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    assert not by_rule(findings, "config.removed-key-referenced")


def test_helm_unresolved_template_value_and_required(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/templates/deploy.yaml": (
                "image: {{ .Values.image }}\nhost: {{ .Values.db.host }}\n"
                "port: {{ .Values.db.port }}\n"
                "t: {{ .Values.timeout | default 30 }}\n"
                "{{- if .Values.extra }}\nx: {{ .Values.extra.value }}\n{{- end }}\n"
                'u: {{ required "user!" .Values.db.user }}\n'
            ),
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = {x.subject: x for x in by_rule(findings, "config.unresolved-template-value")}
    assert set(f) == {"db.port", "db.user"}
    assert f["db.port"].severity == Severity.MEDIUM
    assert f["db.user"].severity == Severity.HIGH


def test_helm_value_set_only_in_one_env(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/values-prod.yaml": "db:\n  host: prod-db\n  port: 5432\n",
            "chart/templates/deploy.yaml": "host: {{ .Values.db.host }}:{{ .Values.db.port }}\nimage: {{ .Values.image }}\n",
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = by_rule(findings, "config.unresolved-template-value")
    assert len(f) == 1 and f[0].environment == "dev"
    drift = by_rule(findings, "config.env-drift")
    assert drift and drift[0].subject == "db.port" and drift[0].environment == "dev"


def test_helm_templated_values_file_parses(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/values-prod.yaml": "db:\n  host: {{ .Values.global.dbHost }}\n  password: CHANGE_ME\n",
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    assert not by_rule(findings, "config.parse-error")
    f = by_rule(findings, "config.placeholder-not-overridden")
    assert f and f[0].environment == "prod"


def test_helm_parse_error_reported(tmp_path):
    ws = make_workspace(
        tmp_path, BASE_CHART, {"chart/values-prod.yaml": "db: [unclosed\n  - x: : :\n"}
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = by_rule(findings, "config.parse-error")
    assert (
        len(f) == 1 and f[0].file == "chart/values-prod.yaml" and f[0].severity == Severity.MEDIUM
    )


def test_helm_multi_chart_scoped_env_files(tmp_path):
    base = {
        "charts-a/values.yaml": "a: 1\n",
        "charts-a/values-dev.yaml": "a: 2\n",
        "charts-a/values-prod.yaml": "a: 3\n",
        "svc-b/values.yaml": "b: 1\n",
        "svc-b/values-dev.yaml": "b: 2\n",
        "svc-b/values-prod.yaml": "b: 3\n",
    }
    ws = make_workspace(
        tmp_path,
        base,
        {
            "svc-b/values.yaml": "b: 1\nsecretRef: CHANGE_ME\n",
            "svc-b/values-prod.yaml": "b: 3\nsecretRef: real\n",
        },
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    f = by_rule(findings, "config.placeholder-not-overridden")
    assert len(f) == 1 and f[0].environment == "dev" and f[0].file == "svc-b/values.yaml"


def test_helm_env_dirs_are_not_charts(tmp_path):
    base = {
        "helm/values.yaml": "a: 1\n",
        "helm/dev/values.yaml": "a: 2\n",
        "helm/prod/values.yaml": "a: 3\n",
    }
    ws = make_workspace(
        tmp_path,
        base,
        {"helm/values.yaml": "a: 1\nb: TODO\n", "helm/dev/values.yaml": "a: 2\nb: ok\n"},
    )
    findings, _ = run_check(
        ws,
        "config",
        {"adapter": "helm-values", "env_files": ["{env}/values.yaml"]},
        environments=ENVS,
    )
    f = by_rule(findings, "config.placeholder-not-overridden")
    assert len(f) == 1 and f[0].environment == "prod"


def test_helm_subchart_gets_parent_overrides(tmp_path):
    base = {
        "umbrella/values.yaml": "api:\n  replicas: 1\n",
        "umbrella/values-dev.yaml": "api:\n  token: d\n",
        "umbrella/values-prod.yaml": "api:\n  token: p\n",
        "umbrella/charts/api/values.yaml": "replicas: 1\n",
    }
    ws = make_workspace(
        tmp_path, base, {"umbrella/charts/api/values.yaml": "replicas: 1\ntoken: CHANGE_ME\n"}
    )
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    assert not by_rule(findings, "config.placeholder-not-overridden")


def test_helm_ignore_keys(tmp_path):
    ws = make_workspace(
        tmp_path,
        BASE_CHART,
        {
            "chart/values.yaml": "image: app\ndb:\n  host: localhost\nresources:\n  limits:\n",
        },
    )
    findings, _ = run_check(
        ws, "config", {"adapter": "helm-values", "ignore_keys": ["resources.*"]}, environments=ENVS
    )
    assert not findings


def test_helm_skipped_when_nothing_relevant_changed(tmp_path):
    ws = make_workspace(tmp_path, BASE_CHART, {"README.md": "hi\n"})
    findings, ctx = run_check(ws, "config", "helm-values", environments=ENVS)
    assert findings == [] and ctx.skipped


def test_helm_clean_summary(tmp_path):
    ws = make_workspace(tmp_path, BASE_CHART, {"chart/values-dev.yaml": "db:\n  host: dev-db-2\n"})
    findings, ctx = run_check(ws, "config", "helm-values", environments=ENVS)
    assert findings == [] and "dev, prod" in ctx.summary


def test_helm_no_charts(tmp_path):
    ws = make_workspace(tmp_path, {"a.txt": "x"}, {"a.txt": "y"})
    findings, ctx = run_check(ws, "config", "helm-values", environments=ENVS)
    assert findings == [] and ctx.skipped


def test_helm_full_scan_without_git(tmp_path):
    root = tmp_path / "plain"
    from tests.conftest import write_files

    write_files(
        root, {**BASE_CHART, "chart/values.yaml": "image: app\ndb:\n  host: x\nkey: CHANGE_ME\n"}
    )
    ws = open_workspace(root)
    findings, _ = run_check(ws, "config", "helm-values", environments=ENVS)
    assert [f.subject for f in by_rule(findings, "config.placeholder-not-overridden")] == ["key"]


# --------------------------------------------------------------------------- spring

SPRING_BASE = {
    "svc/src/main/resources/application.yml": "server:\n  port: 8080\napp:\n  name: svc\n",
    "svc/src/main/resources/application-dev.yml": "app:\n  db-url: jdbc:dev\n",
    "svc/src/main/resources/application-prod.yml": "app:\n  db-url: jdbc:prod\n",
    "svc/src/main/java/App.java": "class App {}\n",
}
RES = "svc/src/main/resources/"


def test_spring_value_annotation_new_key_missing(tmp_path):
    ws = make_workspace(
        tmp_path,
        SPRING_BASE,
        {
            RES + "application-dev.yml": "app:\n  db-url: jdbc:dev\n  feature-flag: true\n",
            "svc/src/main/java/App.java": (
                'class App {\n  @Value("${app.feature-flag}") boolean f;\n'
                '  @Value("${app.timeout:30}") int t;\n  @Value("${app.name}") String n;\n}\n'
            ),
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    f = by_rule(findings, "config.unresolved-placeholder")
    assert len(f) == 1
    assert f[0].subject == "app.feature-flag" and f[0].environment == "prod"
    assert f[0].file == "svc/src/main/java/App.java" and f[0].line == 2


def test_spring_relaxed_binding_and_env_var(tmp_path):
    ws = make_workspace(
        tmp_path,
        {**SPRING_BASE, "deploy/values-prod.yaml": "env:\n  - name: APP_APIKEY\n    value: x\n"},
        {
            RES + "application-dev.yml": "app:\n  db-url: jdbc:dev\n  apiKey: k\n",
            "svc/src/main/java/App.java": 'class App { @Value("${app.api-key}") String k; @Value("${APP_DB_URL}") String u; }\n',
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    f = by_rule(findings, "config.unresolved-placeholder")
    # app.api-key: dev via relaxed binding (apiKey), prod via env var APP_APIKEY.
    # ${APP_DB_URL} is an env-var lookup; app.db-url in YAML does not satisfy it.
    assert [x.subject for x in f] == ["APP_DB_URL"], [x.title for x in f]


def test_spring_kotlin_escaped_value_and_get_property(tmp_path):
    ws = make_workspace(
        tmp_path,
        SPRING_BASE,
        {
            "svc/src/main/kotlin/K.kt": (
                'class K(@Value("\\${app.secret}") val s: String) {\n'
                '  fun x() = env.getProperty("app.optional", "d")\n'
                '  fun y() = env.getRequiredProperty("app.required")\n}\n'
            ),
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    subjects = sorted({f.subject for f in by_rule(findings, "config.unresolved-placeholder")})
    assert subjects == ["app.required", "app.secret"]


def test_spring_placeholder_in_config(tmp_path):
    ws = make_workspace(
        tmp_path,
        SPRING_BASE,
        {
            RES
            + "application.yml": "server:\n  port: 8080\napp:\n  name: svc\n  url: ${PAYMENTS_URL}\n  ok: ${OTHER:x}\n",
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    f = by_rule(findings, "config.unresolved-placeholder")
    assert [x.subject for x in f] == ["PAYMENTS_URL"] and f[0].environment is None
    assert f[0].file == RES + "application.yml"


def test_spring_properties_file_and_profile_group(tmp_path):
    base = {
        RES + "application.properties": "spring.profiles.group.prod=prodeu,secure\napp.name=svc\n",
        RES + "application-dev.properties": "app.mode=dev\n",
        RES + "application-prodeu.properties": "app.mode=eu\n",
    }
    ws = make_workspace(
        tmp_path,
        base,
        {
            RES + "application-prodeu.properties": "app.mode=eu\napp.region=eu-west-1\n",
            "svc/src/main/java/R.java": 'class R { @Value("${app.region}") String r; }\n',
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    f = by_rule(findings, "config.unresolved-placeholder")
    assert len(f) == 1 and f[0].environment == "dev"


def test_spring_multidoc_on_profile(tmp_path):
    base = {
        RES
        + "application.yml": (
            "app:\n  name: svc\n---\nspring:\n  config:\n    activate:\n      on-profile: prod\n"
            "app:\n  cache: big\n"
        ),
        RES + "application-dev.yml": "app:\n  x: 1\n",
    }
    ws = make_workspace(
        tmp_path,
        base,
        {
            "svc/src/main/java/C.java": 'class C { @Value("${app.cache}") String c; }\n',
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    f = by_rule(findings, "config.unresolved-placeholder")
    assert len(f) == 1 and f[0].environment == "dev"


def test_spring_placeholder_value_and_drift(tmp_path):
    ws = make_workspace(
        tmp_path,
        SPRING_BASE,
        {
            RES
            + "application.yml": "server:\n  port: 8080\napp:\n  name: svc\n  token: CHANGE_ME\n",
            RES + "application-dev.yml": "app:\n  db-url: jdbc:dev\n  token: real\n  only-dev: 1\n",
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    ph = by_rule(findings, "config.placeholder-not-overridden")
    assert [(x.subject, x.environment) for x in ph] == [("app.token", "prod")]
    drift = by_rule(findings, "config.env-drift")
    assert [(x.subject, x.environment) for x in drift] == [("app.only-dev", "prod")]


def test_spring_profile_mapping_option(tmp_path):
    ws = make_workspace(
        tmp_path,
        SPRING_BASE,
        {
            "svc/src/main/java/App.java": 'class App { @Value("${app.db-url}") String u; }\n',
        },
    )
    findings, _ = run_check(
        ws, "config", {"adapter": "spring", "profiles": {"prod": ["production"]}}, environments=ENVS
    )
    f = by_rule(findings, "config.unresolved-placeholder")
    assert len(f) == 1 and f[0].environment == "prod"


def test_spring_configuration_properties_prefix(tmp_path):
    ws = make_workspace(
        tmp_path,
        SPRING_BASE,
        {
            "svc/src/main/java/P.java": '@ConfigurationProperties(prefix = "billing")\nclass P {}\n'
            '@ConfigurationProperties("app")\nclass Q {}\n',
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    f = by_rule(findings, "config.properties-prefix-undefined")
    assert [x.subject for x in f] == ["billing"] and f[0].severity == Severity.LOW


def test_spring_code_refs_parser():
    refs = code_refs("A.java", "@Value(\"#{'${list.items}'.split(',')}\") List<String> l;")
    assert [(r.key, r.has_default) for r in refs] == [("list.items", False)]


def test_spring_parse_error_and_tests_excluded(tmp_path):
    ws = make_workspace(
        tmp_path,
        SPRING_BASE,
        {
            RES + "application-prod.yml": "app: [oops\n",
            "svc/src/test/java/T.java": 'class T { @Value("${test.only}") String x; }\n',
        },
    )
    findings, _ = run_check(ws, "config", "spring", environments=ENVS)
    assert rules_of(findings).count("config.parse-error") == 1
    assert not [f for f in findings if f.subject == "test.only"]


def test_spring_skipped(tmp_path):
    ws = make_workspace(tmp_path, SPRING_BASE, {"README.md": "x"})
    findings, ctx = run_check(ws, "config", "spring", environments=ENVS)
    assert findings == [] and ctx.skipped


# --------------------------------------------------------------------------- dotenv

DOTENV_BASE = {
    ".env.example": "DB_URL=\nPORT=8080\n",
    ".env.dev": "DB_URL=postgres://dev\nPORT=8080\n",
    ".env.prod": "DB_URL=postgres://prod\nPORT=80\n",
    "app.py": "import os\n",
}


def test_dotenv_template_key_missing(tmp_path):
    ws = make_workspace(
        tmp_path,
        DOTENV_BASE,
        {
            ".env.example": "DB_URL=\nPORT=8080\nAPI_KEY=\n",
            ".env.dev": "DB_URL=postgres://dev\nPORT=8080\nAPI_KEY=abc\n",
        },
    )
    findings, _ = run_check(ws, "config", "dotenv", environments=ENVS)
    f = by_rule(findings, "config.missing-key")
    assert [(x.subject, x.environment, x.line) for x in f] == [("API_KEY", "prod", 3)]


def test_dotenv_code_refs_all_languages(tmp_path):
    ws = make_workspace(
        tmp_path,
        DOTENV_BASE,
        {
            "app.py": "import os\na = os.environ['PY_REQ']\nb = os.getenv('PY_OPT', 'x')\nc = os.getenv('PY_GETENV')\n"
            "d = os.environ.get('PY_GET')\n",
            "web/index.ts": "const a = process.env.JS_REQ;\nconst b = process.env.JS_OPT || 'x';\n"
            "const c = process.env['JS_BRACKET'] ?? 'y';\n",
            "Main.java": 'String s = System.getenv("JAVA_REQ");\n',
            "main.go": 'x := os.Getenv("GO_REQ")\ny, ok := os.LookupEnv("GO_OPT")\n',
            "app.rb": "a = ENV['RB_REQ']\nb = ENV.fetch('RB_OPT', 'd')\nc = ENV['RB_OR'] || 'x'\n",
            "tests/test_x.py": "os.environ['TEST_ONLY']\n",
        },
    )
    findings, _ = run_check(ws, "config", "dotenv", environments=ENVS)
    subjects = sorted(x.subject for x in by_rule(findings, "config.missing-key"))
    assert subjects == ["GO_REQ", "JAVA_REQ", "JS_REQ", "PY_GETENV", "PY_REQ", "RB_REQ"]
    assert all(x.environment is None for x in findings)  # missing in both -> aggregated


def test_dotenv_existing_ref_not_new(tmp_path):
    base = {**DOTENV_BASE, "app.py": "import os\nos.environ['OLD']\n"}
    ws = make_workspace(tmp_path, base, {"app.py": "import os\nos.environ['OLD']\nprint(1)\n"})
    findings, _ = run_check(ws, "config", "dotenv", environments=ENVS)
    assert findings == []


def test_dotenv_env_file_missing_drift_placeholder(tmp_path):
    ws = make_workspace(
        tmp_path,
        {**DOTENV_BASE, ".env.prod": None, ".env.staging": "DB_URL=x\nPORT=1\n"},
        {
            ".env.dev": "DB_URL=postgres://dev\nPORT=8080\nNEW_FLAG=1\nSECRET=CHANGE_ME\n",
        },
    )
    findings, _ = run_check(ws, "config", "dotenv", environments=["dev", "staging", "prod"])
    assert [f.environment for f in by_rule(findings, "config.env-file-missing")] == ["prod"]
    drift = by_rule(findings, "config.env-drift")
    assert {(f.subject, f.environment) for f in drift} == {
        ("NEW_FLAG", "staging"),
        ("SECRET", "staging"),
    }
    ph = by_rule(findings, "config.placeholder-not-overridden")
    assert [(f.subject, f.environment) for f in ph] == [("SECRET", "dev")]


def test_dotenv_no_env_files_is_note_not_finding(tmp_path):
    ws = make_workspace(tmp_path, {".env.example": "A=\n"}, {".env.example": "A=\nB=\n"})
    findings, ctx = run_check(ws, "config", "dotenv", environments=ENVS)
    assert findings == [] and ctx.notes


def test_dotenv_skipped(tmp_path):
    ws = make_workspace(tmp_path, DOTENV_BASE, {"README.md": "x"})
    findings, ctx = run_check(ws, "config", "dotenv", environments=ENVS)
    assert findings == [] and ctx.skipped


def test_dotenv_env_vars_from_environment_config(tmp_path):
    # environments given as mappings with vars still work
    ws = make_workspace(tmp_path, DOTENV_BASE, {"app.py": "import os\nos.environ['PORT']\n"})
    findings, _ = run_check(
        ws, "config", "dotenv", environments=[{"name": "dev", "region": "eu"}, {"name": "prod"}]
    )
    assert findings == []


def test_unknown_option_rejected():
    import pytest

    from src.release_agent.config import parse_config
    from src.release_agent.errors import ConfigError

    with pytest.raises(ConfigError):
        parse_config({"project": "x", "config": {"adapter": "helm-values", "envfiles": []}})


def test_repo_builder_available(tmp_path):
    # sanity: conftest helper import used for full-scan tests
    r = RepoBuilder(tmp_path / "r")
    assert r.root.exists()
