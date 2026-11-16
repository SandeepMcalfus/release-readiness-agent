"""Tests for the secrets check (ExternalSecret keys vs secret stores)."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import types

import pytest

from src.release_agent.checks.secrets import backends as be
from src.release_agent.checks.secrets.manifests import parse_manifest, render_template
from src.release_agent.config import parse_config
from src.release_agent.engine import RunOptions, run_checks
from src.release_agent.errors import BackendError
from src.release_agent.models import CheckStatus, Severity
from src.release_agent.util import http
from tests.conftest import make_workspace, rules_of, run_check

ENVS = ["dev", "prod"]


def es(
    name="app-secrets",
    keys=("db-password",),
    store="gcp-store",
    kind="SecretStore",
    target=None,
    extra="",
):
    data = "\n".join(
        f"    - secretKey: k{i}\n      remoteRef:\n        key: {k}" for i, k in enumerate(keys)
    )
    tgt = f"\n  target:\n    name: {target}" if target else ""
    return f"""apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: {name}
spec:
  secretStoreRef:
    name: {store}
    kind: {kind}{tgt}
  data:
{data}
{extra}"""


INVENTORY = "dev: [db-password, api-key]\nprod: [api-key]\n"


def inv_settings(**kw):
    return {"adapter": "inventory", "file": "secrets-inventory.yaml", **kw}


# ----------------------------------------------------------------- fakes


def fake_subprocess(run):
    """Replace only the backends module's view of subprocess (git keeps working)."""
    return types.SimpleNamespace(
        run=run,
        TimeoutExpired=subprocess.TimeoutExpired,
        CompletedProcess=subprocess.CompletedProcess,
    )


class FakeHttp:
    """Routes GET urls to (status, json) and counts calls."""

    def __init__(self, routes=None, error=None):
        self.routes = routes or {}
        self.error = error
        self.calls: list[str] = []

    def __call__(self, method, url, *, headers=None, params=None, allow_statuses=(), **kw):
        self.calls.append(url)
        if self.error is not None:
            raise self.error
        for suffix, (status, body) in self.routes.items():
            if url.endswith(suffix):
                if status >= 400 and status not in allow_statuses:
                    raise BackendError(f"HTTP {status}", status=status)
                return http.HttpResponse(status, {}, json.dumps(body).encode())
        if 404 in allow_statuses:
            return http.HttpResponse(404, {}, b"{}")
        raise BackendError("HTTP 404", status=404)


@pytest.fixture
def gcp_token(monkeypatch):
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "test-token")


def gcp_secret(project, name, state="ENABLED", payload=None):
    base = f"/v1/projects/{project}/secrets/{name}"
    routes = {
        base: (200, {"name": name}),
        f"{base}/versions/latest": (200, {"state": state}),
    }
    if payload is not None:
        routes[f"{base}/versions/latest:access"] = (
            200,
            {"payload": {"data": base64.b64encode(json.dumps(payload).encode()).decode()}},
        )
    return routes


# ----------------------------------------------------------------- inventory adapter


def test_missing_key_per_environment(tmp_path):
    ws = make_workspace(
        tmp_path,
        {"secrets-inventory.yaml": INVENTORY},
        {"k8s/es.yaml": es(keys=("db-password", "api-key"))},
    )
    findings, ctx = run_check(ws, "secrets", inv_settings(), environments=ENVS)
    missing = [f for f in findings if f.rule == "secrets.missing"]
    assert len(missing) == 1
    f = missing[0]
    assert f.environment == "prod" and f.subject == "db-password"
    assert f.severity == Severity.HIGH
    assert f.action == "Add the key before deploy"
    assert f.file == "k8s/es.yaml" and f.line
    assert not ctx.unverified


def test_all_present_gives_summary(tmp_path):
    ws = make_workspace(
        tmp_path, {"secrets-inventory.yaml": INVENTORY}, {"k8s/es.yaml": es(keys=("api-key",))}
    )
    findings, ctx = run_check(ws, "secrets", inv_settings(), environments=ENVS)
    assert findings == []
    assert "1 ExternalSecret key(s) present" in ctx.summary


def test_inventory_list_format_and_properties(tmp_path):
    inv = "- db:username\n- db:password\n- plain\n"
    extra = "  dataFrom:\n    - extract:\n        key: plain\n"
    manifest = es(keys=("db",), extra=extra).replace(
        "        key: db", "        key: db\n        property: host"
    )
    ws = make_workspace(tmp_path, {"inv.yaml": inv}, {"es.yaml": manifest})
    findings, _ = run_check(ws, "secrets", {"adapter": "inventory", "file": "inv.yaml"})
    assert rules_of(findings) == ["secrets.property-missing"]
    assert findings[0].environment is None


def test_inventory_missing_env_is_unverified(tmp_path):
    ws = make_workspace(
        tmp_path, {"secrets-inventory.yaml": "dev: [x]\n"}, {"es.yaml": es(keys=("x",))}
    )
    findings, ctx = run_check(ws, "secrets", inv_settings(), environments=ENVS)
    assert ctx.unverified
    unv = [f for f in findings if f.rule == "secrets.unverified"]
    assert [f.environment for f in unv] == ["prod"]
    assert unv[0].severity == Severity.MEDIUM


def test_inventory_file_missing_is_unverified(tmp_path):
    ws = make_workspace(tmp_path, {"a.txt": "x"}, {"es.yaml": es()})
    findings, ctx = run_check(ws, "secrets", inv_settings(file="nope.yaml"))
    assert ctx.unverified and rules_of(findings) == ["secrets.unverified"]
    assert "not found" in findings[0].detail


# ----------------------------------------------------------------- helm templates


CHART_ES = """{{- if .Values.externalSecrets.enabled }}
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: {{ .Release.Name }}-secrets
spec:
  secretStoreRef:
    name: {{ .Values.store | default "gcp-store" }}
  data:
    - secretKey: password
      remoteRef:
        key: {{ .Values.dbSecret | quote }}
    - secretKey: other
      remoteRef:
        key: {{ .Release.Namespace }}-token
{{- end }}
"""


def test_templated_keys_resolved_per_env(tmp_path):
    files = {
        "charts/app/Chart.yaml": "name: app\n",
        "charts/app/values.yaml": "externalSecrets: {enabled: true}\ndbSecret: db-password\n",
        "charts/app/values-prod.yaml": "dbSecret: prod-db-password\n",
        "secrets-inventory.yaml": "dev: [db-password]\nprod: [db-password]\n",
    }
    ws = make_workspace(tmp_path, files, {"charts/app/templates/es.yaml": CHART_ES})
    findings, _ = run_check(ws, "secrets", inv_settings(), environments=ENVS)
    missing = [f for f in findings if f.rule == "secrets.missing"]
    assert [(f.environment, f.subject) for f in missing] == [("prod", "prod-db-password")]
    unresolved = [f for f in findings if f.rule == "secrets.unresolved-key"]
    assert unresolved and all(f.severity == Severity.LOW for f in unresolved)
    assert "Release.Namespace" in unresolved[0].subject


def test_values_change_brings_chart_into_scope(tmp_path):
    base = {
        "charts/app/values.yaml": "externalSecrets: {enabled: true}\ndbSecret: db-password\n",
        "charts/app/templates/es.yaml": CHART_ES,
        "secrets-inventory.yaml": "prod: [db-password]\n",
    }
    ws = make_workspace(tmp_path, base, {"charts/app/values-prod.yaml": "dbSecret: new-one\n"})
    findings, ctx = run_check(ws, "secrets", inv_settings(), environments=["prod"])
    assert ("prod", "new-one") in [
        (f.environment, f.subject) for f in findings if f.rule == "secrets.missing"
    ]
    assert not ctx.skipped


def test_render_template_helpers():
    vals = {"a": {"b": "v"}, "n": 3}
    out = render_template(
        'x: {{ .Values.a.b | upper }}\ny: {{ default "d" .Values.none }}\nz: {{ .Values.n }}\n'
        'w: {{ $.Values.a.b }}\nq: {{ include "x" . }}',
        vals,
    )
    assert "x: V" in out and "y: d" in out and "z: 3" in out and "w: v" in out
    assert '{{ include "x" . }}' in out


# ----------------------------------------------------------------- manifest parsing


def test_datafrom_extract_and_find(tmp_path):
    extra = """  dataFrom:
    - extract:
        key: bundle
    - find:
        name:
          regexp: "^app-.*"
"""
    ws = make_workspace(
        tmp_path, {"secrets-inventory.yaml": "[db-password]"}, {"es.yaml": es(extra=extra)}
    )
    findings, _ = run_check(ws, "secrets", inv_settings())
    assert rules_of(findings) == ["secrets.find-not-verifiable", "secrets.missing"]
    assert [f.subject for f in findings if f.rule == "secrets.missing"] == ["bundle"]
    assert (
        next(f for f in findings if f.rule == "secrets.find-not-verifiable").severity
        == Severity.INFO
    )


def test_cluster_external_secret_and_v1alpha1_datafrom():
    text = """apiVersion: external-secrets.io/v1beta1
kind: ClusterExternalSecret
metadata: {name: ces}
spec:
  externalSecretName: shared
  externalSecretSpec:
    secretStoreRef: {name: s, kind: ClusterSecretStore}
    data:
      - secretKey: a
        remoteRef: {key: shared-key, version: "3"}
---
apiVersion: external-secrets.io/v1alpha1
kind: ExternalSecret
metadata: {name: old}
spec:
  secretStoreRef: {name: s}
  dataFrom:
    - key: legacy-key
  data:
    - secretKey: broken
"""
    pm = parse_manifest("x.yaml", text)
    keys = {(r.key, r.version, r.store_kind) for r in pm.refs}
    assert ("shared-key", "3", "ClusterSecretStore") in keys
    assert ("legacy-key", None, "SecretStore") in keys
    assert "shared" in pm.produced and "old" in pm.produced
    assert pm.problems  # data entry without remoteRef


def test_invalid_manifest_reported(tmp_path):
    bad = "kind: ExternalSecret\nspec: [unclosed\n"
    ws = make_workspace(tmp_path, {"secrets-inventory.yaml": "[]"}, {"es.yaml": bad})
    findings, _ = run_check(ws, "secrets", inv_settings())
    assert rules_of(findings) == ["secrets.invalid-manifest"]


# ----------------------------------------------------------------- GCP backend


def test_gcp_missing_and_present(tmp_path, monkeypatch, gcp_token):
    fake = FakeHttp(gcp_secret("acme-dev", "db-password") | gcp_secret("acme-prod", "other"))
    monkeypatch.setattr(http, "request", fake)
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es()})
    findings, ctx = run_check(ws, "secrets", {"project": "acme-{env}"}, environments=ENVS)
    assert [(f.rule, f.environment) for f in findings] == [("secrets.missing", "prod")]
    assert findings[0].title == "Key missing in GCP Secret Manager"
    assert "acme-prod" in findings[0].detail
    assert all(c.startswith("https://secretmanager.googleapis.com/") for c in fake.calls)


def test_gcp_lookup_cached_across_external_secrets(tmp_path, monkeypatch, gcp_token):
    fake = FakeHttp(gcp_secret("p", "db-password"))
    monkeypatch.setattr(http, "request", fake)
    ws = make_workspace(
        tmp_path,
        {"readme": "x"},
        {
            "a/es.yaml": es(name="one"),
            "b/es.yaml": es(name="two"),
        },
    )
    findings, _ = run_check(ws, "secrets", {"project": "p"})
    assert findings == []
    assert len(fake.calls) == 2  # secret + latest version, once


def test_gcp_disabled_and_version_missing(tmp_path, monkeypatch, gcp_token):
    routes = gcp_secret("p", "db-password", state="DISABLED")
    routes |= {
        "/v1/projects/p/secrets/pinned": (200, {}),
        "/v1/projects/p/secrets/pinned/versions/7": (200, {"state": "DESTROYED"}),
    }
    monkeypatch.setattr(http, "request", FakeHttp(routes))
    manifest = es(keys=("db-password", "pinned")).replace(
        "        key: pinned", '        key: pinned\n        version: "7"'
    )
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": manifest})
    findings, _ = run_check(ws, "secrets", {"project": "p"})
    assert rules_of(findings) == ["secrets.disabled-version", "secrets.version-missing"]


def test_gcp_property_verification_only_when_enabled(tmp_path, monkeypatch, gcp_token):
    fake = FakeHttp(gcp_secret("p", "db-password", payload={"user": "SENSITIVEVAL"}))
    monkeypatch.setattr(http, "request", fake)
    manifest = es().replace(
        "        key: db-password", "        key: db-password\n        property: password"
    )
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": manifest})
    findings, _ = run_check(ws, "secrets", {"project": "p"})
    assert findings == [] and not any(c.endswith(":access") for c in fake.calls)
    findings, _ = run_check(ws, "secrets", {"project": "p", "verify_properties": True})
    assert rules_of(findings) == ["secrets.property-missing"]
    assert "SENSITIVEVAL" not in findings[0].detail  # value never leaked


def test_gcp_permission_denied_is_unverified_and_short_circuits(tmp_path, monkeypatch, gcp_token):
    fake = FakeHttp(error=BackendError("HTTP 403", status=403))
    monkeypatch.setattr(http, "request", fake)
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es(keys=("a", "b", "c"))})
    findings, ctx = run_check(ws, "secrets", {"project": "p", "concurrency": 1})
    assert ctx.unverified
    assert rules_of(findings) == ["secrets.unverified"]
    assert "permission denied" in findings[0].detail
    assert len(fake.calls) == 1


def test_gcp_no_project_is_unverified(tmp_path, monkeypatch, gcp_token):
    monkeypatch.setattr(http, "request", FakeHttp())
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es()})
    findings, ctx = run_check(ws, "secrets", True)
    assert ctx.unverified and "no GCP project" in findings[0].detail


def test_gcp_no_credentials_is_unverified(tmp_path, monkeypatch):
    for v in ("GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setitem(sys.modules, "google", None)
    monkeypatch.setattr(be, "shutil", types.SimpleNamespace(which=lambda name: None))
    monkeypatch.setattr(http, "request", FakeHttp())
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es()})
    findings, ctx = run_check(ws, "secrets", {"project": "p"})
    assert ctx.unverified and "no GCP credentials" in findings[0].detail


def test_gcp_token_from_gcloud(tmp_path, monkeypatch):
    for v in ("GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setitem(sys.modules, "google", None)
    monkeypatch.setattr(be, "shutil", types.SimpleNamespace(which=lambda name: "/usr/bin/gcloud"))
    monkeypatch.setattr(
        be,
        "subprocess",
        fake_subprocess(lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "tok\n", "")),
    )
    seen = {}

    def fake(method, url, *, headers=None, **kw):
        seen["auth"] = headers["Authorization"]
        return http.HttpResponse(200, {}, b'{"state": "ENABLED"}')

    monkeypatch.setattr(http, "request", fake)
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es()})
    findings, _ = run_check(ws, "secrets", {"project": "p"})
    assert findings == [] and seen["auth"] == "Bearer tok"


def test_offline_mode_is_unverified(tmp_path, monkeypatch):
    fake = FakeHttp()
    monkeypatch.setattr(http, "request", fake)
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es()})
    findings, ctx = run_check(ws, "secrets", {"project": "p"}, environments=ENVS, offline=True)
    assert ctx.unverified and not fake.calls
    assert sorted(f.environment for f in findings) == ["dev", "prod"]
    assert all("offline" in f.detail for f in findings)


def test_store_auto_learned_from_manifest(tmp_path, monkeypatch, gcp_token):
    store = """apiVersion: external-secrets.io/v1beta1
kind: ClusterSecretStore
metadata: {name: gcp-store}
spec:
  provider:
    gcpsm:
      projectID: learned-project
"""
    fake = FakeHttp(gcp_secret("learned-project", "db-password"))
    monkeypatch.setattr(http, "request", fake)
    ws = make_workspace(tmp_path, {"k8s/store.yaml": store}, {"k8s/es.yaml": es()})
    findings, _ = run_check(ws, "secrets", {"project": "fallback"})
    assert findings == []
    assert all("learned-project" in c for c in fake.calls)
    # explicit `stores` config wins over the manifest
    fake.calls.clear()
    findings, _ = run_check(ws, "secrets", {"stores": {"gcp-store": {"project": "explicit"}}})
    assert all("explicit" in c for c in fake.calls)
    assert rules_of(findings) == ["secrets.missing"]


def test_store_change_brings_its_external_secrets_into_scope(tmp_path, monkeypatch, gcp_token):
    store = (
        "kind: SecretStore\nmetadata: {name: gcp-store}\n"
        "spec:\n  provider:\n    gcpsm:\n      projectID: %s\n"
    )
    monkeypatch.setattr(http, "request", FakeHttp(gcp_secret("old", "db-password")))
    ws = make_workspace(
        tmp_path, {"store.yaml": store % "old", "es.yaml": es()}, {"store.yaml": store % "new"}
    )
    findings, _ = run_check(ws, "secrets", True)
    assert rules_of(findings) == ["secrets.missing"]


def test_other_provider_store_skipped(tmp_path):
    store = (
        "kind: SecretStore\nmetadata: {name: gcp-store}\nspec:\n  provider:\n    aws: {region: x}\n"
    )
    ws = make_workspace(tmp_path, {"store.yaml": store}, {"es.yaml": es()})
    findings, _ = run_check(ws, "secrets", {"project": "p"})
    assert rules_of(findings) == ["secrets.other-provider"]


# ----------------------------------------------------------------- scope


def test_skipped_when_nothing_relevant_changed(tmp_path):
    ws = make_workspace(
        tmp_path, {"es.yaml": es(), "secrets-inventory.yaml": "[]"}, {"README.md": "docs"}
    )
    findings, ctx = run_check(ws, "secrets", inv_settings())
    assert findings == [] and ctx.skipped
    findings, ctx = run_check(ws, "secrets", inv_settings(scope="all"))
    assert rules_of(findings) == ["secrets.missing"] and not ctx.skipped


def test_deleted_manifest_not_checked(tmp_path):
    ws = make_workspace(
        tmp_path, {"es.yaml": es(), "secrets-inventory.yaml": "[]"}, {"es.yaml": None}
    )
    findings, ctx = run_check(ws, "secrets", inv_settings())
    assert findings == [] and ctx.skipped


# ----------------------------------------------------------------- references & plaintext


DEPLOY = """apiVersion: apps/v1
kind: Deployment
metadata: {name: api}
spec:
  template:
    spec:
      containers:
        - name: api
          env:
            - name: DB
              valueFrom:
                secretKeyRef: {name: %s, key: password}
            - name: OPT
              valueFrom:
                secretKeyRef: {name: optional-secret, key: x, optional: true}
          envFrom:
            - secretRef: {name: from-env}
      volumes:
        - name: certs
          secret: {secretName: tls-certs}
"""


def test_unmanaged_reference(tmp_path):
    ws = make_workspace(
        tmp_path,
        {"secrets-inventory.yaml": "[db-password]", "es.yaml": es(target="app-db")},
        {"deploy.yaml": DEPLOY % "app-db"},
    )
    findings, _ = run_check(ws, "secrets", inv_settings(known_secrets=["tls-*"]))
    refs = [f for f in findings if f.rule == "secrets.unmanaged-reference"]
    assert [f.subject for f in refs] == ["from-env"]
    assert refs[0].severity == Severity.MEDIUM
    findings, _ = run_check(ws, "secrets", inv_settings(check_references=False))
    assert findings == []


def test_cronjob_reference_and_sealed_secret(tmp_path):
    cron = """kind: CronJob
metadata: {name: nightly}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: c
              envFrom: [{secretRef: {name: sealed-one}}, {secretRef: {name: ghost}}]
"""
    sealed = "kind: SealedSecret\nmetadata: {name: sealed-one}\nspec:\n  encryptedData: {a: AgB}\n"
    ws = make_workspace(
        tmp_path, {"secrets-inventory.yaml": "[]"}, {"cron.yaml": cron, "sealed.yaml": sealed}
    )
    findings, _ = run_check(ws, "secrets", inv_settings())
    assert [f.subject for f in findings] == ["ghost"]


def test_plaintext_secret(tmp_path):
    plain = (
        "apiVersion: v1\nkind: Secret\nmetadata: {name: creds}\nstringData:\n  password: hunter2\n"
    )
    templated = (
        "apiVersion: v1\nkind: Secret\nmetadata: {name: t}\ndata:\n"
        "  password: {{ .Values.pw | b64enc }}\n"
    )
    ws = make_workspace(
        tmp_path,
        {"secrets-inventory.yaml": "[]"},
        {"k8s/secret.yaml": plain, "chart/templates/s.yaml": templated},
    )
    findings, _ = run_check(ws, "secrets", inv_settings())
    assert rules_of(findings) == ["secrets.plaintext-secret"]
    assert findings[0].severity == Severity.HIGH and "hunter2" not in findings[0].detail
    findings, _ = run_check(ws, "secrets", inv_settings(check_plaintext=False))
    assert findings == []


# ----------------------------------------------------------------- AWS backend


class _ClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


def _fake_boto3(secrets: dict, calls: list):
    class Client:
        def describe_secret(self, SecretId):
            calls.append(SecretId)
            if SecretId == "denied":
                raise _ClientError("AccessDeniedException")
            if SecretId not in secrets:
                raise _ClientError("ResourceNotFoundException")
            return secrets[SecretId]

        def get_secret_value(self, SecretId, **kw):
            return {"SecretString": json.dumps({"user": "x"})}

    class Session:
        def __init__(self, **kw):
            self.kw = kw

        def client(self, name):
            return Client()

    return types.SimpleNamespace(Session=Session)


def test_aws_boto3(tmp_path, monkeypatch):
    calls: list = []
    secrets = {
        "ok": {"VersionIdsToStages": {"v1": ["AWSCURRENT"]}},
        "deleting": {"DeletedDate": "2026-01-01", "VersionIdsToStages": {"v1": ["AWSCURRENT"]}},
        "pinned": {"VersionIdsToStages": {"v1": ["AWSCURRENT"]}},
    }
    monkeypatch.setitem(sys.modules, "boto3", _fake_boto3(secrets, calls))
    manifest = es(keys=("ok", "deleting", "gone", "pinned"), store="aws").replace(
        "        key: pinned", "        key: pinned\n        version: AWSPREVIOUS"
    )
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": manifest})
    findings, _ = run_check(
        ws, "secrets", {"adapter": "aws-secrets-manager", "region": "eu-west-1"}
    )
    assert rules_of(findings) == [
        "secrets.missing",
        "secrets.scheduled-deletion",
        "secrets.version-missing",
    ]
    assert findings[0].title.endswith("AWS Secrets Manager")


def test_aws_access_denied_unverified(tmp_path, monkeypatch):
    calls: list = []
    monkeypatch.setitem(sys.modules, "boto3", _fake_boto3({}, calls))
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es(keys=("denied",))})
    findings, ctx = run_check(ws, "secrets", {"adapter": "aws-secrets-manager", "region": "r"})
    assert ctx.unverified and "AccessDenied" in findings[0].detail


def test_aws_cli_fallback(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", None)
    monkeypatch.setattr(
        be, "shutil", types.SimpleNamespace(which=lambda n: "/usr/bin/aws" if n == "aws" else None)
    )
    cmds = []

    def fake_run(cmd, **kw):
        cmds.append(cmd)
        sid = cmd[cmd.index("--secret-id") + 1]
        if sid == "present":
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"VersionIdsToStages": {"a": ["AWSCURRENT"]}}), ""
            )
        return subprocess.CompletedProcess(
            cmd, 254, "", "An error occurred (ResourceNotFoundException) when calling ..."
        )

    monkeypatch.setattr(be, "subprocess", fake_subprocess(fake_run))
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es(keys=("present", "absent"))})
    findings, _ = run_check(
        ws, "secrets", {"adapter": "aws-secrets-manager", "region": "r", "profile": "ro"}
    )
    assert [f.subject for f in findings] == ["absent"]
    assert all("--profile" in c and "describe-secret" in c for c in cmds)


def test_aws_no_region_unverified(tmp_path, monkeypatch):
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es()})
    findings, ctx = run_check(ws, "secrets", "aws-secrets-manager")
    assert ctx.unverified and "region" in findings[0].detail


# ----------------------------------------------------------------- Vault backend


def test_vault_kv2(tmp_path, monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "t")
    routes = {
        "/v1/secret/metadata/app/db": (
            200,
            {
                "data": {
                    "current_version": 2,
                    "versions": {
                        "1": {"deletion_time": "", "destroyed": False},
                        "2": {"deletion_time": "", "destroyed": False},
                    },
                }
            },
        ),
        "/v1/secret/metadata/app/old": (
            200,
            {
                "data": {
                    "current_version": 1,
                    "versions": {"1": {"deletion_time": "", "destroyed": True}},
                }
            },
        ),
        "/v1/secret/data/app/db": (200, {"data": {"data": {"password": "x"}}}),
    }
    fake = FakeHttp(routes)
    seen_headers = []
    monkeypatch.setattr(
        http, "request", lambda *a, **k: (seen_headers.append(k["headers"]), fake(*a, **k))[1]
    )
    manifest = es(keys=("app/db", "app/old", "app/none"), store="vault").replace(
        "        key: app/db", "        key: app/db\n        property: password"
    )
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": manifest})
    findings, _ = run_check(
        ws,
        "secrets",
        {
            "adapter": "vault",
            "address": "https://v:8200",
            "mount": "secret",
            "namespace": "team",
            "verify_properties": True,
        },
    )
    assert rules_of(findings) == ["secrets.disabled-version", "secrets.missing"]
    assert all(h["X-Vault-Token"] == "t" and h["X-Vault-Namespace"] == "team" for h in seen_headers)


def test_vault_kv1_and_mount_from_key(tmp_path, monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "t")
    monkeypatch.setenv("VAULT_ADDR", "https://vault")
    fake = FakeHttp({"/v1/kv/app": (200, {"data": {"keys": ["db", "sub/"]}})})
    monkeypatch.setattr(http, "request", fake)
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es(keys=("kv/app/db", "kv/app/nope"))})
    findings, _ = run_check(ws, "secrets", {"adapter": "vault", "kv_version": 1})
    assert [f.subject for f in findings] == ["kv/app/nope"]


def test_vault_no_token(tmp_path, monkeypatch):
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    monkeypatch.setattr(be.Path, "home", staticmethod(lambda: tmp_path))
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es()})
    findings, ctx = run_check(
        ws, "secrets", {"adapter": "vault", "address": "https://v", "mount": "secret"}
    )
    assert ctx.unverified and "no Vault token" in findings[0].detail


# ----------------------------------------------------------------- engine integration


def test_engine_marks_check_unverified(tmp_path):
    ws = make_workspace(tmp_path, {"a": "x"}, {"es.yaml": es()})
    cfg = parse_config(
        {"project": "t", "secrets": {"project": "p"}, "gating": {"unverified": "high"}}
    )
    report = run_checks(cfg, ws, RunOptions(offline=True))
    res = report.results[0]
    assert res.status == CheckStatus.UNVERIFIED
    assert res.findings[0].severity == Severity.HIGH


def test_property_exists_helper():
    assert be.property_exists('{"a": {"b": 1}}', "a.b")[0]
    assert be.property_exists('{"a.b": 1}', "a.b")[0]
    assert not be.property_exists("plain-text", "a")[0]
    assert not be.property_exists('{"a": 1}', "b")[0]
