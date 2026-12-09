"""Unit tests for the secrets backends and manifest parser, driven directly (no engine).

Network, cloud SDKs and CLIs are always faked: http.request, sys.modules["boto3"] /
["google.auth"], and the backends module's view of subprocess / shutil.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import types

import pytest

from src.release_agent.checks.secrets import backends as be
from src.release_agent.checks.secrets import manifests as mf
from src.release_agent.errors import BackendError
from src.release_agent.util import http

# ----------------------------------------------------------------- fakes


def fake_subprocess(run):
    """Replace only the backends module's view of subprocess (git keeps working)."""
    return types.SimpleNamespace(
        run=run,
        TimeoutExpired=subprocess.TimeoutExpired,
        CompletedProcess=subprocess.CompletedProcess,
    )


def no_binaries(monkeypatch, *present: str):
    """shutil.which inside backends finds only the named binaries."""
    monkeypatch.setattr(
        be,
        "shutil",
        types.SimpleNamespace(which=lambda n: f"/usr/bin/{n}" if n in present else None),
    )


class FakeHttp:
    """Routes GET urls (matched by suffix) to (status, json body); records every call."""

    def __init__(self, routes=None, error=None):
        self.routes = routes or {}
        self.error = error
        self.calls: list[dict] = []

    def __call__(self, method, url, *, headers=None, params=None, allow_statuses=(), **kw):
        self.calls.append({"url": url, "headers": headers, "params": params})
        if self.error is not None:
            raise self.error
        for suffix, (status, body) in self.routes.items():
            if url.endswith(suffix):
                if status >= 400 and status not in allow_statuses:
                    raise BackendError(f"HTTP {status}", status=status)
                raw = b"" if body is None else json.dumps(body).encode()
                return http.HttpResponse(status, {}, raw)
        if 404 in allow_statuses:
            return http.HttpResponse(404, {}, b"{}")
        raise BackendError("HTTP 404", status=404)

    @property
    def urls(self) -> list[str]:
        return [c["url"] for c in self.calls]


@pytest.fixture
def clean_env(monkeypatch):
    for var in (
        "GOOGLE_OAUTH_ACCESS_TOKEN",
        "CLOUDSDK_AUTH_ACCESS_TOKEN",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "VAULT_ADDR",
        "VAULT_TOKEN",
        "VAULT_NAMESPACE",
    ):
        monkeypatch.delenv(var, raising=False)


# ----------------------------------------------------------------- shared helpers


def test_property_exists_edge_cases():
    assert be.property_exists(None, "a") == (False, "secret has no value")
    assert be.property_exists({"a": 1}, "a") == (True, "")
    assert be.property_exists(b'{"a": [{"b": 1}]}', "a.0.b") == (True, "")
    ok, why = be.property_exists('{"a": [1]}', "a.5")
    assert not ok and "'a.5'" in why
    assert not be.property_exists(b"\xff\xfe", "a")[0]  # not UTF-8 -> not JSON
    assert not be.property_exists('{"a": "str"}', "a.b")[0]


def test_run_maps_timeout_and_os_error(monkeypatch):
    def timeout(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 3)

    monkeypatch.setattr(be, "subprocess", fake_subprocess(timeout))
    with pytest.raises(be.BackendUnavailable, match="`gcloud` timed out after 3s"):
        be._run(["gcloud", "x"], 3)

    def missing(cmd, **kw):
        raise FileNotFoundError("no such file")

    monkeypatch.setattr(be, "subprocess", fake_subprocess(missing))
    with pytest.raises(be.BackendUnavailable, match="could not run `aws`") as ei:
        be._run(["aws"], 1)
    assert not ei.value.fatal_for_location


def test_run_passes_merged_env(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setenv("KEEP_ME", "1")
    monkeypatch.setattr(be, "subprocess", fake_subprocess(run))
    be._run(["x"], 5, env={"EXTRA": "2"})
    assert seen["env"]["KEEP_ME"] == "1" and seen["env"]["EXTRA"] == "2"
    assert seen["timeout"] == 5 and seen["check"] is False


@pytest.mark.parametrize(
    "status, fatal, text",
    [
        (401, True, "permission denied (HTTP 401)"),
        (403, True, "permission denied (HTTP 403)"),
        (None, True, "cannot reach the service"),
        (500, False, "X: HTTP 500"),
    ],
)
def test_http_unavailable_mapping(status, fatal, text):
    exc = be._http_unavailable(BackendError(f"HTTP {status}", status=status), "X")
    assert exc.fatal_for_location is fatal
    assert text in exc.reason


def test_base_backend_defaults():
    class B(be.Backend):
        label = "Thing"
        LOCATION_KEYS = ("a", "b")

    b = B({})
    loc = b.location({"a": 1}, "dev")
    assert loc == (("a", 1), ("b", None))
    assert b.describe(loc) == "Thing (a 1)"
    assert b.describe((("a", None),)) == "Thing"
    with pytest.raises(NotImplementedError):
        b.lookup(loc, "k", None, None)


def test_backend_registry():
    assert be.BACKENDS == {
        "gcp-secret-manager": be.GcpSecretManager,
        "aws-secrets-manager": be.AwsSecretsManager,
        "vault": be.Vault,
        "inventory": be.Inventory,
    }
    assert {c.provider for c in be.BACKENDS.values()} == {"gcpsm", "aws", "vault", "inventory"}


# ----------------------------------------------------------------- GCP


def gcp_routes(project, name, *, state="ENABLED", version="latest", payload=None):
    base = f"/v1/projects/{project}/secrets/{name}"
    routes = {base: (200, {"name": name}), f"{base}/versions/{version}": (200, {"state": state})}
    if payload is not None:
        data = base64.b64encode(json.dumps(payload).encode()).decode() if payload else None
        routes[f"{base}/versions/{version}:access"] = (200, {"payload": {"data": data}})
    return routes


@pytest.fixture
def gcp(monkeypatch, clean_env):
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "tok")
    return be.GcpSecretManager({})


def test_gcp_location(gcp):
    with pytest.raises(be.BackendUnavailable, match="no GCP project") as ei:
        gcp.location({}, "dev")
    assert ei.value.fatal_for_location
    loc = gcp.location({"project": 123}, "dev")
    assert loc == (("project", "123"),)
    assert gcp.describe(loc) == "GCP Secret Manager (project 123)"


def test_gcp_full_resource_key_overrides_project(gcp, monkeypatch):
    fake = FakeHttp(gcp_routes("other", "db"))
    monkeypatch.setattr(http, "request", fake)
    res = gcp.lookup((("project", "mine"),), "projects/other/secrets/db", None, None)
    assert res.status == be.PRESENT
    assert all("/projects/other/secrets/db" in u for u in fake.urls)
    assert fake.calls[0]["headers"] == {"Authorization": "Bearer tok"}


def test_gcp_endpoint_override_and_quoting(monkeypatch, clean_env):
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "tok")
    fake = FakeHttp()
    monkeypatch.setattr(http, "request", fake)
    g = be.GcpSecretManager({"endpoint": "http://localhost:9000/"})
    res = g.lookup((("project", "p"),), "a/b", None, None)
    assert res.status == be.MISSING and "does not exist in project p" in res.detail
    assert fake.urls == ["http://localhost:9000/v1/projects/p/secrets/a%2Fb"]


def test_gcp_no_versions_vs_pinned_version_missing(gcp, monkeypatch):
    routes = {"/v1/projects/p/secrets/s": (200, {})}
    monkeypatch.setattr(http, "request", FakeHttp(routes))
    loc = (("project", "p"),)
    assert gcp.lookup(loc, "s", None, None).status == be.DISABLED
    res = gcp.lookup(loc, "s", "7", None)
    assert res.status == be.VERSION_MISSING and res.detail == "version 7 does not exist"


def test_gcp_pinned_version_not_enabled(gcp, monkeypatch):
    monkeypatch.setattr(
        http, "request", FakeHttp(gcp_routes("p", "s", state="DESTROYED", version="3"))
    )
    res = gcp.lookup((("project", "p"),), "s", "3", None)
    assert res == be.LookupResult(be.VERSION_MISSING, "version 3 is DESTROYED")


def test_gcp_missing_state_defaults_to_enabled(gcp, monkeypatch):
    routes = {
        "/v1/projects/p/secrets/s": (200, {}),
        "/v1/projects/p/secrets/s/versions/latest": (200, None),  # empty body
    }
    monkeypatch.setattr(http, "request", FakeHttp(routes))
    assert gcp.lookup((("project", "p"),), "s", None, None).status == be.PRESENT


def test_gcp_property_checks(gcp, monkeypatch):
    loc = (("project", "p"),)
    fake = FakeHttp(gcp_routes("p", "s", payload={"user": "s3cr3t-VALUE"}))
    monkeypatch.setattr(http, "request", fake)
    assert gcp.lookup(loc, "s", None, "user").status == be.PRESENT
    assert fake.urls[-1].endswith("/versions/latest:access")
    res = gcp.lookup(loc, "s", None, "password")
    assert res.status == be.PROPERTY_MISSING and "s3cr3t-VALUE" not in res.detail
    # payload with no data at all
    monkeypatch.setattr(http, "request", FakeHttp(gcp_routes("p", "s", payload={})))
    assert gcp.lookup(loc, "s", None, "user") == be.LookupResult(
        be.PROPERTY_MISSING, "secret has no value"
    )


@pytest.mark.parametrize(
    "error, fatal",
    [
        (BackendError("HTTP 403", status=403), True),
        (BackendError("connection refused"), True),
        (BackendError("HTTP 503", status=503), False),
    ],
)
def test_gcp_http_errors_become_unavailable(gcp, monkeypatch, error, fatal):
    monkeypatch.setattr(http, "request", FakeHttp(error=error))
    with pytest.raises(be.BackendUnavailable) as ei:
        gcp.lookup((("project", "p"),), "s", None, None)
    assert ei.value.fatal_for_location is fatal
    assert ei.value.reason.startswith("GCP Secret Manager:")


def test_gcp_token_cached_after_first_success(monkeypatch, clean_env):
    monkeypatch.setenv("CLOUDSDK_AUTH_ACCESS_TOKEN", "sdk-tok")
    g = be.GcpSecretManager({})
    assert g._access_token() == "sdk-tok"
    monkeypatch.delenv("CLOUDSDK_AUTH_ACCESS_TOKEN")
    assert g._access_token() == "sdk-tok"


def test_gcp_token_failure_is_cached(monkeypatch, clean_env):
    monkeypatch.setitem(sys.modules, "google.auth", None)  # google-auth not installed
    no_binaries(monkeypatch)
    g = be.GcpSecretManager({})
    with pytest.raises(be.BackendUnavailable, match="no GCP credentials") as ei:
        g._access_token()
    assert ei.value.fatal_for_location
    assert ";" not in ei.value.reason  # no per-source errors to append
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "late")
    with pytest.raises(be.BackendUnavailable, match="no GCP credentials"):
        g._access_token()


def _fake_google_auth(monkeypatch, *, token=None, error=None):
    class Creds:
        token = None

        def refresh(self, request):
            self.token = globals_token

    globals_token = token

    def default(scopes):
        if error is not None:
            raise error
        assert scopes == ["https://www.googleapis.com/auth/cloud-platform"]
        return Creds(), "proj"

    requests_mod = types.ModuleType("google.auth.transport.requests")
    requests_mod.Request = lambda: object()
    transport = types.ModuleType("google.auth.transport")
    transport.requests = requests_mod
    auth = types.ModuleType("google.auth")
    auth.default = default
    auth.transport = transport
    google = types.ModuleType("google")
    google.auth = auth
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.auth", auth)
    monkeypatch.setitem(sys.modules, "google.auth.transport", transport)
    monkeypatch.setitem(sys.modules, "google.auth.transport.requests", requests_mod)


def test_gcp_token_from_google_auth_adc(monkeypatch, clean_env):
    _fake_google_auth(monkeypatch, token="adc-tok")
    no_binaries(monkeypatch, "gcloud")  # must not be reached
    monkeypatch.setattr(be, "subprocess", fake_subprocess(lambda *a, **k: pytest.fail("ran")))
    assert be.GcpSecretManager({})._access_token() == "adc-tok"


def test_gcp_google_auth_error_then_gcloud_error_reported(monkeypatch, clean_env):
    class DefaultCredentialsError(Exception):
        pass

    _fake_google_auth(monkeypatch, error=DefaultCredentialsError("nope"))
    no_binaries(monkeypatch, "gcloud")
    monkeypatch.setattr(
        be,
        "subprocess",
        fake_subprocess(
            lambda cmd, **k: subprocess.CompletedProcess(
                cmd, 1, "", "WARNING: x\nERROR: You do not currently have an active account"
            )
        ),
    )
    with pytest.raises(be.BackendUnavailable) as ei:
        be.GcpSecretManager({})._access_token()
    reason = ei.value.reason
    assert "google-auth: DefaultCredentialsError" in reason
    assert "gcloud: ERROR: You do not currently have an active account" in reason
    assert "WARNING" not in reason


def test_gcp_gcloud_failure_without_stderr(monkeypatch, clean_env):
    monkeypatch.setitem(sys.modules, "google.auth", None)
    no_binaries(monkeypatch, "gcloud")
    monkeypatch.setattr(
        be,
        "subprocess",
        fake_subprocess(lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "   \n", "")),
    )
    with pytest.raises(be.BackendUnavailable, match="gcloud: failed"):
        be.GcpSecretManager({})._access_token()


# ----------------------------------------------------------------- AWS


class _ClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeBoto3:
    """Minimal boto3: Session -> client('secretsmanager' | 'sts'); records constructor kwargs."""

    def __init__(self, secrets: dict, values: dict | None = None, value_error=None):
        self.secrets = secrets
        self.values = values or {}
        self.value_error = value_error
        self.sessions: list[dict] = []
        self.value_calls: list[dict] = []
        outer = self

        class Client:
            def describe_secret(self, SecretId):
                if SecretId not in outer.secrets:
                    raise _ClientError("ResourceNotFoundException")
                meta = outer.secrets[SecretId]
                if isinstance(meta, Exception):
                    raise meta
                return meta

            def get_secret_value(self, SecretId, **kw):
                outer.value_calls.append({"SecretId": SecretId, **kw})
                if outer.value_error:
                    raise outer.value_error
                return {"SecretString": outer.values.get(SecretId)}

            def assume_role(self, RoleArn, RoleSessionName):
                outer.assumed = (RoleArn, RoleSessionName)
                return {
                    "Credentials": {
                        "AccessKeyId": "AK",
                        "SecretAccessKey": "SK",
                        "SessionToken": "ST",
                    }
                }

        class Session:
            def __init__(self, **kw):
                outer.sessions.append(kw)

            def client(self, name):
                return Client()

        self.Session = Session


CURRENT = {"VersionIdsToStages": {"v1": ["AWSCURRENT"], "v0": ["AWSPREVIOUS"]}}


@pytest.fixture
def aws(clean_env):
    return be.AwsSecretsManager({})


def test_aws_location_region_fallbacks(aws, monkeypatch):
    with pytest.raises(be.BackendUnavailable, match="no AWS region") as ei:
        aws.location({}, "dev")
    assert ei.value.fatal_for_location
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    assert dict(aws.location({}, "dev"))["region"] == "us-west-2"
    monkeypatch.setenv("AWS_REGION", "eu-central-1")
    loc = aws.location({"profile": "ro", "role_arn": "arn:r"}, "dev")
    assert loc == (("region", "eu-central-1"), ("profile", "ro"), ("role_arn", "arn:r"))
    assert dict(aws.location({"region": "ap-south-1"}, "dev"))["region"] == "ap-south-1"


def test_aws_boto3_absent_returns_none(monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", None)
    assert be.AwsSecretsManager._boto3() is None


def test_aws_neither_boto3_nor_cli(aws, monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", None)
    no_binaries(monkeypatch)
    with pytest.raises(be.BackendUnavailable, match="neither boto3 nor the aws CLI") as ei:
        aws.lookup((("region", "r"),), "k", None, None)
    assert ei.value.fatal_for_location


@pytest.mark.parametrize(
    "meta, version, expected",
    [
        ({"DeletedDate": "x"}, None, be.SCHEDULED_DELETION),
        (CURRENT, "uuid/v1", None),
        (CURRENT, "uuid/v9", be.VERSION_MISSING),
        (CURRENT, "AWSPREVIOUS", None),
        (CURRENT, "AWSPENDING", be.VERSION_MISSING),
        ({"VersionIdsToStages": {"v1": ["AWSPREVIOUS"]}}, None, be.DISABLED),
        ({}, None, None),  # no stage info at all: trust it
        (CURRENT, None, None),
    ],
)
def test_aws_evaluate(meta, version, expected):
    res = be.AwsSecretsManager._evaluate(meta, "k", version)
    assert (res.status if res else None) == expected


def test_aws_value_args():
    assert be.AwsSecretsManager._value_args(None) == {}
    assert be.AwsSecretsManager._value_args("uuid/abc") == {"VersionId": "abc"}
    assert be.AwsSecretsManager._value_args("AWSPREVIOUS") == {"VersionStage": "AWSPREVIOUS"}


def test_aws_client_assumes_role_and_is_cached(aws, monkeypatch):
    fake = FakeBoto3({"k": CURRENT})
    monkeypatch.setitem(sys.modules, "boto3", fake)
    loc = (("region", "eu-west-1"), ("profile", "p"), ("role_arn", "arn:aws:iam::1:role/ro"))
    c1 = aws._client(loc)
    c2 = aws._client(loc)
    assert c1 is c2
    assert fake.assumed == ("arn:aws:iam::1:role/ro", "release-readiness-agent")
    assert fake.sessions == [
        {"profile_name": "p", "region_name": "eu-west-1"},
        {
            "aws_access_key_id": "AK",
            "aws_secret_access_key": "SK",
            "aws_session_token": "ST",
            "region_name": "eu-west-1",
        },
    ]


def test_aws_boto3_property_checks(aws, monkeypatch):
    fake = FakeBoto3({"k": CURRENT}, values={"k": json.dumps({"user": "u"})})
    monkeypatch.setitem(sys.modules, "boto3", fake)
    loc = (("region", "r"), ("profile", None), ("role_arn", None))
    assert aws.lookup(loc, "k", None, "user").status == be.PRESENT
    assert aws.lookup(loc, "k", "uuid/v1", "pass").status == be.PROPERTY_MISSING
    assert fake.value_calls == [{"SecretId": "k"}, {"SecretId": "k", "VersionId": "v1"}]
    # no property -> value never read
    assert aws.lookup(loc, "k", None, None).status == be.PRESENT
    assert len(fake.value_calls) == 2


def test_aws_boto3_get_value_denied(aws, monkeypatch):
    fake = FakeBoto3({"k": CURRENT}, value_error=_ClientError("AccessDeniedException"))
    monkeypatch.setitem(sys.modules, "boto3", fake)
    with pytest.raises(be.BackendUnavailable) as ei:
        aws.lookup((("region", "r"),), "k", None, "user")
    assert ei.value.fatal_for_location
    assert ei.value.reason == "AWS Secrets Manager: AccessDeniedException"


def test_aws_boto3_non_client_error_is_not_fatal(aws, monkeypatch):
    fake = FakeBoto3({"k": RuntimeError("throttled")})
    monkeypatch.setitem(sys.modules, "boto3", fake)
    with pytest.raises(be.BackendUnavailable) as ei:
        aws.lookup((("region", "r"),), "k", None, None)
    assert ei.value.reason == "AWS Secrets Manager: RuntimeError"
    assert not ei.value.fatal_for_location


def test_aws_boto3_credentials_error_is_fatal(aws, monkeypatch):
    class NoCredentialsError(Exception):
        pass

    monkeypatch.setitem(sys.modules, "boto3", FakeBoto3({"k": NoCredentialsError()}))
    with pytest.raises(be.BackendUnavailable) as ei:
        aws.lookup((("region", "r"),), "k", None, None)
    assert ei.value.fatal_for_location  # "credentials" in the class name


def test_aws_error_code_helpers():
    assert be._aws_error_code(_ClientError("ExpiredTokenException")) == "ExpiredTokenException"
    assert be._aws_error_code(ValueError("x")) == "ValueError"
    exc = types.SimpleNamespace(response={"Error": {}})
    assert be._aws_error_code(exc) == ""
    assert be._aws_unavailable("", ValueError()).reason == "AWS Secrets Manager: ValueError"
    for text in ("AccessDenied", "could not connect to the endpoint URL", "ExpiredToken"):
        assert be._looks_like_auth(text)
    assert not be._looks_like_auth("ThrottlingException")


@pytest.fixture
def aws_cli(aws, monkeypatch):
    """AWS backend forced onto the CLI path. Returns (backend, commands, set_responder)."""
    monkeypatch.setitem(sys.modules, "boto3", None)
    no_binaries(monkeypatch, "aws")
    cmds: list[list[str]] = []
    state = {"respond": None}

    def run(cmd, **kw):
        cmds.append(cmd)
        return state["respond"](cmd)

    monkeypatch.setattr(be, "subprocess", fake_subprocess(run))
    return aws, cmds, lambda fn: state.__setitem__("respond", fn)


def ok(cmd, payload):
    return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")


def test_aws_cli_role_arn_unsupported(aws_cli):
    aws, cmds, respond = aws_cli
    with pytest.raises(be.BackendUnavailable, match="role_arn needs boto3") as ei:
        aws.lookup((("region", "r"), ("profile", None), ("role_arn", "arn")), "k", None, None)
    assert ei.value.fatal_for_location and cmds == []


@pytest.mark.parametrize(
    "stderr, fatal, reason",
    [
        ("An error occurred (AccessDeniedException) ...", True, "(AccessDeniedException)"),
        ("Unable to locate credentials.", True, "Unable to locate credentials."),
        ("line1\nAn error occurred (ThrottlingException)", False, "(ThrottlingException)"),
        ("", False, "aws CLI failed"),
    ],
)
def test_aws_cli_describe_errors(aws_cli, stderr, fatal, reason):
    aws, _, respond = aws_cli
    respond(lambda cmd: subprocess.CompletedProcess(cmd, 255, "", stderr))
    with pytest.raises(be.BackendUnavailable) as ei:
        aws.lookup((("region", "r"),), "k", None, None)
    assert ei.value.fatal_for_location is fatal
    assert ei.value.reason.startswith("AWS Secrets Manager: ") and reason in ei.value.reason


def test_aws_cli_invalid_json(aws_cli):
    aws, _, respond = aws_cli
    respond(lambda cmd: subprocess.CompletedProcess(cmd, 0, "not json", ""))
    with pytest.raises(be.BackendUnavailable, match="invalid JSON"):
        aws.lookup((("region", "r"),), "k", None, None)


def test_aws_cli_evaluates_metadata(aws_cli):
    aws, _, respond = aws_cli
    respond(lambda cmd: ok(cmd, {"DeletedDate": 1}))
    assert aws.lookup((("region", "r"),), "k", None, None).status == be.SCHEDULED_DELETION
    respond(lambda cmd: subprocess.CompletedProcess(cmd, 0, "", ""))  # empty stdout -> {}
    assert aws.lookup((("region", "r"),), "k", None, None).status == be.PRESENT


def test_aws_cli_property_flow(aws_cli):
    aws, cmds, respond = aws_cli

    def responder(cmd):
        if "describe-secret" in cmd:
            return ok(cmd, CURRENT)
        return ok(cmd, {"SecretString": json.dumps({"user": "u"})})

    respond(responder)
    loc = (("region", "r"), ("profile", None), ("role_arn", None))
    assert aws.lookup(loc, "k", "uuid/v1", "user").status == be.PRESENT
    assert cmds[-1][-2:] == ["--version-id", "v1"]
    assert "--profile" not in cmds[-1]
    res = aws.lookup(loc, "k", "AWSCURRENT", "missing")
    assert res.status == be.PROPERTY_MISSING
    assert cmds[-1][-2:] == ["--version-stage", "AWSCURRENT"]


def test_aws_cli_property_value_unreadable(aws_cli):
    aws, _, respond = aws_cli
    respond(
        lambda cmd: (
            ok(cmd, CURRENT)
            if "describe-secret" in cmd
            else subprocess.CompletedProcess(cmd, 255, "", "AccessDenied")
        )
    )
    with pytest.raises(be.BackendUnavailable, match="could not read secret to verify property"):
        aws.lookup((("region", "r"),), "k", None, "user")

    respond(
        lambda cmd: (
            ok(cmd, CURRENT)
            if "describe-secret" in cmd
            else subprocess.CompletedProcess(cmd, 0, "garbage", "")
        )
    )
    res = aws.lookup((("region", "r"),), "k", None, "user")
    assert res == be.LookupResult(be.PROPERTY_MISSING, "secret has no value")


# ----------------------------------------------------------------- Vault


@pytest.fixture
def vault(monkeypatch, clean_env):
    monkeypatch.setenv("VAULT_TOKEN", "vt")
    return be.Vault({})


def vloc(mount="secret", kv=2, ns=None, addr="https://v"):
    return (("address", addr), ("mount", mount), ("kv_version", kv), ("namespace", ns))


def test_vault_location(vault, monkeypatch):
    with pytest.raises(be.BackendUnavailable, match="no Vault address") as ei:
        vault.location({}, "dev")
    assert ei.value.fatal_for_location
    monkeypatch.setenv("VAULT_ADDR", "https://env-vault:8200/")
    monkeypatch.setenv("VAULT_NAMESPACE", "admin")
    assert vault.location({"mount": "/kv/"}, "dev") == vloc(
        mount="kv", ns="admin", addr="https://env-vault:8200"
    )
    loc = vault.location({"address": "https://cfg", "kv_version": "1", "namespace": "t"}, "dev")
    assert loc == vloc(mount=None, kv=1, ns="t", addr="https://cfg")


def test_vault_token_from_home_file(monkeypatch, clean_env, tmp_path):
    monkeypatch.setattr(be.Path, "home", staticmethod(lambda: tmp_path))
    (tmp_path / ".vault-token").write_text("  file-token\n")
    assert be.Vault({})._token() == "file-token"
    (tmp_path / ".vault-token").write_text("   ")
    with pytest.raises(be.BackendUnavailable, match="no Vault token"):
        be.Vault({})._token()


def test_vault_split():
    split = be.Vault._split
    assert split(dict(vloc(mount="secret")), "/app/db/") == ("secret", "app/db")
    assert split(dict(vloc(mount=None)), "kv/data/app") == ("kv", "app")
    assert split(dict(vloc(mount=None, kv=1)), "kv/data/app") == ("kv", "data/app")
    with pytest.raises(be.BackendUnavailable, match="cannot tell the KV mount"):
        split(dict(vloc(mount=None)), "lonely")


def kv2_meta(current=1, **versions):
    return {"data": {"current_version": current, "versions": versions}}


LIVE = {"deletion_time": "", "destroyed": False}


def test_vault_kv2_version_states(vault, monkeypatch):
    routes = {
        "/v1/secret/metadata/a": (200, kv2_meta(2, **{"1": {**LIVE, "deletion_time": "t"}})),
        "/v1/secret/metadata/b": (200, {"data": {}}),
    }
    monkeypatch.setattr(http, "request", FakeHttp(routes))
    assert vault.lookup(vloc(), "a", "3", None).status == be.VERSION_MISSING
    assert vault.lookup(vloc(), "a", None, None).status == be.DISABLED  # current=2 not listed
    res = vault.lookup(vloc(), "a", "1", None)
    assert res == be.LookupResult(be.VERSION_MISSING, "version 1 is deleted or destroyed")
    res = vault.lookup(vloc(), "b", None, None)
    assert res == be.LookupResult(be.DISABLED, "secret has no current version")


def test_vault_kv2_property_with_pinned_version(vault, monkeypatch):
    routes = {
        "/v1/secret/metadata/app": (200, kv2_meta(2, **{"1": LIVE, "2": LIVE})),
        "/v1/secret/data/app": (200, {"data": {"data": {"user": "u"}}}),
    }
    fake = FakeHttp(routes)
    monkeypatch.setattr(http, "request", fake)
    assert vault.lookup(vloc(ns="team"), "app", "1", "user").status == be.PRESENT
    assert fake.calls[-1]["params"] == {"version": "1"}
    assert fake.calls[-1]["headers"] == {"X-Vault-Token": "vt", "X-Vault-Namespace": "team"}
    assert vault.lookup(vloc(), "app", None, "pass").status == be.PROPERTY_MISSING
    assert fake.calls[-1]["params"] is None
    assert "X-Vault-Namespace" not in fake.calls[-1]["headers"]


def test_vault_kv2_property_data_gone(vault, monkeypatch):
    routes = {"/v1/secret/metadata/app": (200, kv2_meta(1, **{"1": LIVE}))}
    monkeypatch.setattr(http, "request", FakeHttp(routes))  # data path -> 404
    assert vault.lookup(vloc(), "app", None, "user") == be.LookupResult(
        be.PROPERTY_MISSING, "secret has no value"
    )


def test_vault_kv1_top_level_and_missing_parent(vault, monkeypatch):
    fake = FakeHttp({"/v1/kv": (200, {"data": {"keys": ["db"]}})})
    monkeypatch.setattr(http, "request", fake)
    assert vault.lookup(vloc(mount="kv", kv=1), "db", None, None).status == be.PRESENT
    assert fake.calls[-1]["url"] == "https://v/v1/kv"
    assert fake.calls[-1]["params"] == {"list": "true"}
    res = vault.lookup(vloc(mount="kv", kv=1), "nested/db", None, None)  # parent 404s
    assert res == be.LookupResult(be.MISSING, "kv/nested/db does not exist")


def test_vault_kv1_property(vault, monkeypatch):
    routes = {
        "/v1/kv/app": (200, {"data": {"keys": ["db"]}}),
        "/v1/kv/app/db": (200, {"data": {"user": "u"}}),
    }
    monkeypatch.setattr(http, "request", FakeHttp(routes))
    assert vault.lookup(vloc(mount="kv", kv=1), "app/db", None, "user").status == be.PRESENT
    res = vault.lookup(vloc(mount="kv", kv=1), "app/db", None, "pass")
    assert res.status == be.PROPERTY_MISSING


def test_vault_permission_denied(vault, monkeypatch):
    monkeypatch.setattr(http, "request", FakeHttp(error=BackendError("HTTP 403", status=403)))
    with pytest.raises(be.BackendUnavailable, match="Vault: permission denied") as ei:
        vault.lookup(vloc(), "app", None, None)
    assert ei.value.fatal_for_location


# ----------------------------------------------------------------- Inventory


def inventory(tmp_path, text, name="inv.yaml"):
    p = tmp_path / name
    p.write_text(text)
    return be.Inventory({"file": str(p)})


def test_inventory_describe_and_location():
    inv = be.Inventory({"file": "x"})
    assert inv.location({}, "prod") == (("env", "prod"),)
    assert inv.describe((("env", "prod"),)) == "secret inventory (prod)"
    assert inv.describe((("env", None),)) == "secret inventory"


def test_inventory_missing_file_error_is_cached(tmp_path):
    inv = be.Inventory({"file": str(tmp_path / "later.yaml")})
    with pytest.raises(be.BackendUnavailable, match="not found") as ei:
        inv.lookup((("env", "dev"),), "k", None, None)
    assert ei.value.fatal_for_location
    (tmp_path / "later.yaml").write_text("[k]")
    with pytest.raises(be.BackendUnavailable, match="not found"):
        inv.lookup((("env", "dev"),), "k", None, None)


@pytest.mark.parametrize(
    "text, match",
    [("a: [b\n", "not valid YAML/JSON"), ("just-a-string\n", "must be a list or a mapping")],
)
def test_inventory_bad_contents(tmp_path, text, match):
    with pytest.raises(be.BackendUnavailable, match=match):
        inventory(tmp_path, text).lookup((("env", "dev"),), "k", None, None)


@pytest.mark.parametrize("fallback", ["*", "default", "all"])
def test_inventory_env_fallback_keys(tmp_path, fallback):
    inv = inventory(tmp_path, f'dev: [a]\n"{fallback}": [b]\n')
    assert inv.lookup((("env", "dev"),), "b", None, None).status == be.MISSING
    assert inv.lookup((("env", "prod"),), "b", None, None).status == be.PRESENT


def test_inventory_mapping_without_env_or_fallback(tmp_path):
    inv = inventory(tmp_path, "dev: [a]\n")
    with pytest.raises(be.BackendUnavailable, match="no entry for environment 'prod'"):
        inv.lookup((("env", "prod"),), "a", None, None)
    with pytest.raises(be.BackendUnavailable, match="no entry for environment None"):
        inv.lookup((("env", None),), "a", None, None)


def test_inventory_json_list_with_properties(tmp_path):
    inv = inventory(tmp_path, json.dumps(["db:user", " db : pass ", "plain", 42]), "i.json")
    loc = (("env", None),)
    assert inv.lookup(loc, "db", None, "user").status == be.PRESENT
    assert inv.lookup(loc, "db", None, "pass").status == be.PRESENT
    assert inv.lookup(loc, "db", None, "host") == be.LookupResult(
        be.PROPERTY_MISSING, "property 'host' not listed for 'db'"
    )
    assert inv.lookup(loc, "plain", None, "anything").status == be.PRESENT  # no props listed
    assert inv.lookup(loc, "42", None, None).status == be.PRESENT
    assert inv.lookup(loc, "nope", None, None).status == be.MISSING


def test_inventory_relative_path_falls_back_to_workspace_root(tmp_path):
    (tmp_path / "untracked-inv.yaml").write_text("[k]")
    ws = types.SimpleNamespace(
        root=str(tmp_path), head=types.SimpleNamespace(read_text=lambda p: None)
    )
    inv = be.Inventory({"file": "untracked-inv.yaml"}, workspace=ws)
    assert inv.lookup((("env", "dev"),), "k", None, None).status == be.PRESENT


def test_inventory_prefers_head_tree(tmp_path):
    (tmp_path / "inv.yaml").write_text("[on-disk]")
    ws = types.SimpleNamespace(
        root=str(tmp_path), head=types.SimpleNamespace(read_text=lambda p: "[committed]")
    )
    inv = be.Inventory({"file": "inv.yaml"}, workspace=ws)
    assert inv.lookup((("env", "dev"),), "committed", None, None).status == be.PRESENT
    assert inv.lookup((("env", "dev"),), "on-disk", None, None).status == be.MISSING


@pytest.mark.xfail(
    strict=True,
    reason="BUG: an inventory entry written as YAML `- db: password` parses to a dict and is "
    "stringified to key \"{'db'\", so `db` is reported missing (a false HIGH finding).",
)
def test_inventory_yaml_mapping_entry_is_key_property(tmp_path):
    inv = inventory(tmp_path, "prod:\n  - db: password\n")
    assert inv.lookup((("env", "prod"),), "db", None, "password").status == be.PRESENT


# ----------------------------------------------------------------- manifests: helm rendering


@pytest.mark.parametrize(
    "tmpl, expected",
    [
        ('{{ "a\\tb" }}', "a\tb"),
        ('{{ "bad\\q" }}', "bad\\q"),  # invalid JSON escape: keep raw text
        ("{{ `raw` }}", "raw"),
        ("{{ 'single' }}", "single"),
        ("{{ -3 }}", "-3"),
        ("{{ true }}", "true"),
        ("{{ .Values.flag }}", "false"),
        ("{{- $.Values.name -}}", "app"),
        ("{{ .Values.name | upper }}", "APP"),
        ("{{ .Values.loud | lower }}", "shout"),
        ("{{ .Values.pad | trim }}", "x"),
        ("{{ .Values.n | toString }}", "5"),
        ('{{ required "need it" .Values.name }}', "app"),
        ("{{ .Values.name | b64enc }}", base64.b64encode(b"app").decode()),
        ("{{ .Values.name | squote }}", '"app"'),
        ('{{ printf "%s-%d" .Values.name .Values.n }}', "app-5"),
        ('{{ printf "%v" .Values.name }}', "app"),
        ('{{ .Values.empty | default "dflt" }}', "dflt"),
        ('{{ default "dflt" .Values.missing }}', "dflt"),
        ('{{ default "dflt" .Values.empty }}', "dflt"),
        ('{{ default "dflt" .Values.name }}', "app"),
    ],
)
def test_render_template_functions(tmpl, expected):
    values = {"name": "app", "loud": "SHOUT", "pad": "  x ", "n": 5, "flag": False, "empty": ""}
    assert mf.render_template(tmpl, values) == expected


@pytest.mark.parametrize(
    "tmpl",
    [
        "{{ /* comment */ }}",
        "{{ $x }}",
        '{{ include "x" . }}',
        "{{ .Values.missing }}",
        "{{ .Values.nothing }}",  # null value
        "{{ .Values.map }}",  # non-scalar result
        "{{ .Values.name extra }}",
        '{{ "a" | .Values.name }}',
        "{{ .Values.name | }}",
        "{{ .Values.name | sha256sum }}",
        '{{ printf "%s %s" .Values.name }}',  # too few args
        '{{ default "only" }}',
        "{{ .Values.missing | upper }}",
        "{{ }}",
    ],
)
def test_render_template_leaves_unresolvable_text(tmpl):
    values = {"name": "app", "nothing": None, "map": {"a": 1}}
    assert mf.render_template(tmpl, values) == tmpl


@pytest.mark.xfail(
    strict=True,
    raises=IndexError,
    reason="BUG: functions called with no arguments (e.g. `{{ lower }}`, `{{ printf }}`) raise "
    "IndexError in manifests._apply instead of staying unresolved; render_template is called "
    "for every chart template, so one such file aborts the whole secrets check.",
)
@pytest.mark.parametrize("tmpl", ["{{ lower }}", "{{ printf }}"])
def test_render_template_argless_function_does_not_crash(tmpl):
    assert mf.render_template(tmpl, {}) == tmpl


@pytest.mark.xfail(
    strict=True,
    reason='BUG: piped `{{ .Values.x | default "d" }}` stays unresolved when x is missing '
    "(eval_expression returns as soon as a stage is unresolved, before `default` runs), "
    'while the prefix form `{{ default "d" .Values.x }}` correctly yields "d".',
)
def test_render_template_piped_default_on_missing_value():
    assert mf.render_template('{{ .Values.missing | default "dflt" }}', {}) == "dflt"


def test_is_placeholder():
    assert mf.is_placeholder(f"x-{mf.TEMPLATE_PLACEHOLDER}0")
    assert not mf.is_placeholder("plain")
    assert not mf.is_placeholder(3)


@pytest.mark.parametrize(
    "path, root",
    [
        ("charts/app/templates/es.yaml", "charts/app"),
        ("templates/es.yaml", ""),
        ("a/templates/sub/es.yaml", "a"),
        ("x/templates/y/templates/es.yaml", "x/templates/y"),
        ("k8s/es.yaml", None),
        ("charts/templates", None),  # the file itself is called templates
    ],
)
def test_chart_root(path, root):
    assert mf.chart_root(path) == root


class FakeSnapshot:
    def __init__(self, files):
        self.files = files
        self.reads: list[str] = []

    def read_text(self, path):
        self.reads.append(path)
        return self.files.get(path)


def test_load_values_merges_and_skips_bad_files():
    snap = FakeSnapshot(
        {
            "chart/values.yaml": "db: {key: base, user: u}\n",
            "chart/values-bad.yaml": "db: [unclosed\n",
            "chart/values-list.yaml": "- a\n",
            "chart/values-prod.yaml": "db: {key: prod}\n",
        }
    )
    files = [
        "values.yaml",
        "values-bad.yaml",
        "values-missing.yaml",
        "values-list.yaml",
        "values-prod.yaml",
    ]
    values, used = mf.load_values(snap, "chart", files)
    assert values == {"db": {"key": "prod", "user": "u"}}
    assert used == ["chart/values.yaml", "chart/values-prod.yaml"]
    assert snap.reads[2] == "chart/values-missing.yaml"


def test_load_values_root_chart():
    values, used = mf.load_values(FakeSnapshot({"values.yaml": "a: 1\n"}), "", ["values.yaml"])
    assert values == {"a": 1} and used == ["values.yaml"]


# ----------------------------------------------------------------- manifests: parsing


def test_parse_list_kind_and_non_mapping_docs():
    text = """apiVersion: v1
kind: List
items:
  - kind: Secret
    metadata: {name: from-list}
    data: {}
  - just-a-string
---
- a
- b
---
kind: SealedSecret
metadata: {name: sealed}
spec:
  template:
    metadata: {name: real-target}
---
kind: SealedSecret
metadata: {name: sealed-default}
"""
    pm = mf.parse_manifest("m.yaml", text)
    assert pm.produced == {"from-list", "real-target", "sealed-default"}
    assert pm.plain_secrets == [] and pm.problems == []


def test_parse_plain_secret_rules():
    text = """kind: Secret
metadata: {name: empty}
data: {a: "", b: null}
---
kind: Secret
metadata: {name: templated}
stringData:
  pw: {{ .Values.pw }}
---
kind: Secret
metadata: {name: committed}
stringData:
  pw: hunter2
---
kind: Secret
data: {x: eA==}
"""
    pm = mf.parse_manifest("s.yaml", text)
    assert pm.produced == {"empty", "templated", "committed", "(unnamed)"}
    assert [(p.name, p.line) for p in pm.plain_secrets] == [("committed", 11), ("(unnamed)", None)]


def test_parse_external_secret_entry_variants():
    text = """apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: app
spec:
  secretStoreRef: {name: main, kind: ClusterSecretStore}
  target:
    name: {{ .Values.target }}
  data:
    - not-a-mapping
    - secretKey: gen
      sourceRef:
        generatorRef: {kind: Password, name: pw}
    - secretKey: broken
    - secretKey: nokey
      remoteRef: {property: x}
    - secretKey: other
      sourceRef:
        storeRef: {name: alt, kind: SecretStore}
      remoteRef:
        key: alt-key
        property: {{ .Values.prop }}
        version: "3"
    - secretKey: main
      remoteRef:
        key: main-key
        property: user
        version: {{ .Values.ver }}
  dataFrom:
    - 7
    - sourceRef:
        generatorRef: {kind: ECRAuthorizationToken, name: ecr}
    - find:
        name: {regexp: "^app-"}
        tags: {team: a}
        conversionStrategy: Default
    - extract: {key: bundle}
"""
    pm = mf.parse_manifest("es.yaml", text)
    assert pm.external_secret_count == 1
    assert pm.produced == set()  # templated target is not a known Secret name
    assert pm.store_names_used == {"main", "alt"}
    refs = {r.key: r for r in pm.refs}
    assert set(refs) == {"alt-key", "main-key", "bundle"}
    alt, main, bundle = refs["alt-key"], refs["main-key"], refs["bundle"]
    assert (alt.store, alt.store_kind, alt.property, alt.version) == (
        "alt",
        "SecretStore",
        None,
        "3",
    )
    assert (main.store, main.store_kind, main.property, main.version) == (
        "main",
        "ClusterSecretStore",
        "user",
        None,
    )
    assert bundle.source == "dataFrom.extract" and bundle.store == "main"
    assert all(r.es_name == "app" and r.file == "es.yaml" for r in pm.refs)
    assert pm.finds == [("app", '{"name": {"regexp": "^app-"}, "tags": {"team": "a"}}', 4)]
    assert [m for m, _ in pm.problems] == [
        "ExternalSecret app: data entry without remoteRef",
        "ExternalSecret app: data entry without remoteRef.key",
    ]
    assert all(line == 4 for _, line in pm.problems)


def test_parse_external_secret_templated_store_and_item_store():
    text = """kind: ExternalSecret
metadata: {name: es}
spec:
  secretStoreRef:
    name: {{ .Values.store }}
  data:
    - secretKey: a
      remoteRef: {key: a}
    - secretKey: b
      sourceRef:
        storeRef:
          name: {{ .Values.other }}
      remoteRef: {key: b}
"""
    pm = mf.parse_manifest("es.yaml", text)
    assert pm.store_names_used == set()
    assert [(r.key, r.store, r.store_kind) for r in pm.refs] == [
        ("a", None, "SecretStore"),
        ("b", None, "SecretStore"),
    ]
    assert pm.produced == {"es"}  # target defaults to the ES name


def test_parse_cluster_external_secret_defaults():
    text = """kind: ClusterExternalSecret
metadata: {name: ces}
spec:
  externalSecretSpec: not-a-mapping
---
kind: ExternalSecret
metadata: {name: nospec}
spec: []
"""
    pm = mf.parse_manifest("c.yaml", text)
    assert pm.external_secret_count == 2
    assert pm.refs == [] and pm.problems == []
    assert pm.produced == {"ces", "nospec"}


def _store(provider_yaml: str):
    text = f"kind: SecretStore\nmetadata: {{name: s}}\nspec:\n  provider:\n{provider_yaml}"
    (info,) = mf.parse_manifest("store.yaml", text).stores
    return info


@pytest.mark.parametrize(
    "provider_yaml, provider, settings",
    [
        ("    {}\n", None, {}),
        ("    gcpsm: {projectId: alt-id}\n", "gcpsm", {"project": "alt-id"}),
        ("    gcpsm: not-a-mapping\n", "gcpsm", {}),
        (
            "    aws: {service: ParameterStore, region: eu-west-1, role: arn:r}\n",
            "aws-ps",
            {"region": "eu-west-1", "role_arn": "arn:r"},
        ),
        (
            "    vault:\n      server: https://v\n      path: kv\n"
            "      namespace: ns\n      version: v1\n",
            "vault",
            {"address": "https://v", "mount": "kv", "namespace": "ns", "kv_version": 1},
        ),
        ("    vault: {server: '{{ .Values.addr }}'}\n", "vault", {"kv_version": 2}),
        ("    vault: {version: v3}\n", "vault", {}),
        ("    azurekv: {vaultUrl: https://x}\n", "other:azurekv", {}),
    ],
)
def test_parse_store_providers(provider_yaml, provider, settings):
    info = _store(provider_yaml)
    assert (info.name, info.kind, info.file) == ("s", "SecretStore", "store.yaml")
    assert info.provider == provider
    assert info.settings == settings


def test_parse_store_without_spec():
    pm = mf.parse_manifest("s.yaml", "kind: ClusterSecretStore\nmetadata: {name: c}\n")
    assert [(s.name, s.kind, s.provider) for s in pm.stores] == [("c", "ClusterSecretStore", None)]


def test_parse_workload_references():
    text = """kind: Pod
metadata: {name: p}
spec:
  initContainers:
    - name: init
      env:
        - name: A
          valueFrom:
            secretKeyRef: {name: init-secret, key: a}
        - name: B
          value: plain
        - not-a-mapping
  containers:
    - name: c
      envFrom:
        - secretRef: {name: env-from}
        - secretRef: {name: optional-one, optional: true}
        - configMapRef: {name: cm}
    - not-a-container
  ephemeralContainers:
    - name: debug
      env:
        - name: C
          valueFrom:
            secretKeyRef: {name: {{ .Values.dyn }}, key: c}
  volumes:
    - just-a-string
    - name: v
      secret: {secretName: vol-secret}
    - name: proj
      projected:
        sources:
          - secret: {name: proj-secret}
          - secret: {name: proj-optional, optional: true}
          - configMap: {name: cm}
          - nope
---
kind: Deployment
metadata: {name: no-template}
spec: {replicas: 1}
---
kind: StatefulSet
metadata: {name: sts}
spec:
  template:
    spec:
      containers:
        - name: c
          env:
            - name: X
              valueFrom:
                secretKeyRef: {name: sts-secret, key: x}
"""
    pm = mf.parse_manifest("w.yaml", text)
    got = [(r.secret, r.workload, r.how) for r in pm.workload_refs]
    assert got == [  # containers, then initContainers, then ephemeral; then volumes
        ("env-from", "Pod/p", "envFrom"),
        ("init-secret", "Pod/p", "secretKeyRef"),
        ("vol-secret", "Pod/p", "volume"),
        ("proj-secret", "Pod/p", "projected"),
        ("sts-secret", "StatefulSet/sts", "secretKeyRef"),
    ]
    assert all(r.file == "w.yaml" and r.line for r in pm.workload_refs)


def test_parse_invalid_yaml_without_mark():
    pm = mf.parse_manifest("x.yaml", "a: b\n  c: d\n")
    ((msg, line),) = pm.problems
    assert msg.startswith("invalid YAML:") and line == 2
