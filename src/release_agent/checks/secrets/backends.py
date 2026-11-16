"""Secret-store backends. Read-only, metadata-only unless verify_properties is on.

Each backend answers one question: does key K (optionally version V / property P) exist at
location L? Credential, permission and network problems raise BackendUnavailable so the
check reports "unverified" instead of passing silently. Secret values are never logged,
returned or stored; when a property must be verified the payload is parsed in memory and
dropped immediately.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from ...errors import BackendError
from ...util import http
from ...util.yamlutil import load_one

PRESENT = "present"
MISSING = "missing"
DISABLED = "disabled"  # latest version disabled / destroyed / no enabled version
VERSION_MISSING = "version-missing"
PROPERTY_MISSING = "property-missing"
SCHEDULED_DELETION = "scheduled-deletion"


class BackendUnavailable(Exception):
    """The backend could not answer (no credentials, permission denied, network...)."""

    def __init__(self, reason: str, *, fatal_for_location: bool = False):
        super().__init__(reason)
        self.reason = reason
        # True when every other lookup at the same location will fail the same way
        self.fatal_for_location = fatal_for_location


@dataclass
class LookupResult:
    status: str
    detail: str = ""


def property_exists(payload: bytes | str | dict | None, prop: str) -> tuple[bool, str]:
    """gjson-style dotted lookup in a JSON payload. Never returns the value."""
    if payload is None:
        return False, "secret has no value"
    if isinstance(payload, dict):
        data: Any = payload
    else:
        try:
            data = json.loads(payload)
        except (ValueError, UnicodeDecodeError):
            return False, "secret value is not JSON, so it has no properties"
    if isinstance(data, dict) and prop in data:
        return True, ""
    cur = data
    for part in prop.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, f"property {prop!r} not found in the secret's JSON value"
    return True, ""


def _run(
    cmd: list[str], timeout: float, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, **(env or {})},
        )
    except subprocess.TimeoutExpired as exc:
        raise BackendUnavailable(f"`{cmd[0]}` timed out after {timeout:.0f}s") from exc
    except OSError as exc:
        raise BackendUnavailable(f"could not run `{cmd[0]}`: {exc}") from exc


def _http_unavailable(exc: BackendError, what: str) -> BackendUnavailable:
    if exc.status in (401, 403):
        return BackendUnavailable(
            f"{what}: permission denied (HTTP {exc.status}); grant read access to secret metadata",
            fatal_for_location=True,
        )
    if exc.status is None:
        return BackendUnavailable(
            f"{what}: cannot reach the service ({exc})", fatal_for_location=True
        )
    return BackendUnavailable(f"{what}: {exc}")


class Backend:
    provider: str = ""  # matches StoreInfo.provider
    label: str = ""
    LOCATION_KEYS: tuple[str, ...] = ()

    def __init__(self, options: dict[str, Any], *, timeout: float = 20.0, workspace=None):
        self.options = options
        self.timeout = timeout
        self.workspace = workspace

    def location(self, settings: dict[str, Any], env_name: str | None) -> tuple:
        """Hashable location from merged store settings; raises BackendUnavailable if incomplete."""
        return tuple((k, settings.get(k)) for k in self.LOCATION_KEYS)

    def describe(self, loc: tuple) -> str:
        parts = [f"{k} {v}" for k, v in loc if v not in (None, "")]
        return f"{self.label} ({', '.join(parts)})" if parts else self.label

    def lookup(self, loc: tuple, key: str, version: str | None, prop: str | None) -> LookupResult:
        raise NotImplementedError


# --------------------------------------------------------------------------- GCP


class GcpSecretManager(Backend):
    provider = "gcpsm"
    label = "GCP Secret Manager"
    LOCATION_KEYS = ("project",)

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._token: str | None = None
        self._token_error: str | None = None
        self._lock = threading.Lock()

    def location(self, settings, env_name):
        if not settings.get("project"):
            raise BackendUnavailable(
                "no GCP project configured (set `project`, `stores.<name>.project`, "
                "or projectID in the SecretStore manifest)",
                fatal_for_location=True,
            )
        return (("project", str(settings["project"])),)

    def _access_token(self) -> str:
        with self._lock:
            if self._token:
                return self._token
            if self._token_error:
                raise BackendUnavailable(self._token_error, fatal_for_location=True)
            token = os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN") or os.environ.get(
                "CLOUDSDK_AUTH_ACCESS_TOKEN"
            )
            errors = []
            if not token:
                try:
                    import google.auth  # type: ignore
                    import google.auth.transport.requests  # type: ignore

                    creds, _ = google.auth.default(
                        scopes=["https://www.googleapis.com/auth/cloud-platform"]
                    )
                    creds.refresh(google.auth.transport.requests.Request())
                    token = creds.token
                except ImportError:
                    pass
                except Exception as exc:  # DefaultCredentialsError, RefreshError...
                    errors.append(f"google-auth: {type(exc).__name__}")
            if not token and shutil.which("gcloud"):
                proc = _run(["gcloud", "auth", "print-access-token", "--quiet"], self.timeout)
                if proc.returncode == 0 and proc.stdout.strip():
                    token = proc.stdout.strip().splitlines()[-1]
                else:
                    errors.append("gcloud: " + (proc.stderr.strip().splitlines() or ["failed"])[-1])
            if not token:
                self._token_error = (
                    "no GCP credentials (set GOOGLE_OAUTH_ACCESS_TOKEN, configure "
                    "Application Default Credentials, or log in with gcloud)"
                    + (f"; {'; '.join(errors)}" if errors else "")
                )
                raise BackendUnavailable(self._token_error, fatal_for_location=True)
            self._token = token
            return token

    def _get(self, url: str) -> http.HttpResponse:
        headers = {"Authorization": f"Bearer {self._access_token()}"}
        try:
            return http.request(
                "GET", url, headers=headers, timeout=self.timeout, retries=2, allow_statuses=(404,)
            )
        except BackendError as exc:
            raise _http_unavailable(exc, self.label) from exc

    def lookup(self, loc, key, version, prop):
        project = dict(loc)["project"]
        name = key
        if key.startswith("projects/"):
            parts = key.split("/")
            if len(parts) >= 4:
                project, name = parts[1], parts[3]
        endpoint = (self.options.get("endpoint") or "https://secretmanager.googleapis.com").rstrip(
            "/"
        )
        base = f"{endpoint}/v1/projects/{quote(project, safe='')}/secrets/{quote(name, safe='')}"
        r = self._get(base)
        if r.status == 404:
            return LookupResult(MISSING, f"secret {name!r} does not exist in project {project}")
        ver = version or "latest"
        r = self._get(f"{base}/versions/{quote(ver, safe='')}")
        if r.status == 404:
            if ver == "latest":
                return LookupResult(DISABLED, "secret exists but has no versions")
            return LookupResult(VERSION_MISSING, f"version {ver} does not exist")
        state = (r.json() or {}).get("state", "ENABLED")
        if state != "ENABLED":
            if ver == "latest":
                return LookupResult(DISABLED, f"latest version is {state}")
            return LookupResult(VERSION_MISSING, f"version {ver} is {state}")
        if prop:
            r = self._get(f"{base}/versions/{quote(ver, safe='')}:access")
            data = ((r.json() or {}).get("payload") or {}).get("data")
            raw = base64.b64decode(data) if data else None
            ok, why = property_exists(raw, prop)
            del raw, data
            if not ok:
                return LookupResult(PROPERTY_MISSING, why)
        return LookupResult(PRESENT)


# --------------------------------------------------------------------------- AWS


class AwsSecretsManager(Backend):
    provider = "aws"
    label = "AWS Secrets Manager"
    LOCATION_KEYS = ("region", "profile", "role_arn")

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._clients: dict[tuple, Any] = {}
        self._lock = threading.Lock()

    def location(self, settings, env_name):
        region = (
            settings.get("region")
            or os.environ.get("AWS_REGION")
            or os.environ.get("AWS_DEFAULT_REGION")
        )
        if not region:
            raise BackendUnavailable(
                "no AWS region configured (set `region` or AWS_REGION)", fatal_for_location=True
            )
        return (
            ("region", str(region)),
            ("profile", settings.get("profile")),
            ("role_arn", settings.get("role_arn")),
        )

    @staticmethod
    def _boto3():
        try:
            import boto3  # type: ignore

            return boto3
        except ImportError:
            return None

    def _client(self, loc):
        with self._lock:
            if loc in self._clients:
                return self._clients[loc]
            boto3 = self._boto3()
            d = dict(loc)
            session = boto3.Session(profile_name=d.get("profile"), region_name=d["region"])
            if d.get("role_arn"):
                creds = session.client("sts").assume_role(
                    RoleArn=d["role_arn"], RoleSessionName="release-readiness-agent"
                )["Credentials"]
                session = boto3.Session(
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                    region_name=d["region"],
                )
            client = session.client("secretsmanager")
            self._clients[loc] = client
            return client

    def lookup(self, loc, key, version, prop):
        if self._boto3() is not None:
            return self._lookup_boto3(loc, key, version, prop)
        if shutil.which("aws"):
            return self._lookup_cli(loc, key, version, prop)
        raise BackendUnavailable(
            "neither boto3 nor the aws CLI is available", fatal_for_location=True
        )

    @staticmethod
    def _evaluate(meta: dict, key: str, version: str | None) -> LookupResult | None:
        if meta.get("DeletedDate"):
            return LookupResult(SCHEDULED_DELETION, f"secret {key!r} is scheduled for deletion")
        stages = meta.get("VersionIdsToStages") or {}
        if version:
            if version.startswith("uuid/"):
                if version[5:] not in stages:
                    return LookupResult(VERSION_MISSING, f"version id {version[5:]} not found")
            elif not any(version in s for s in stages.values()):
                return LookupResult(VERSION_MISSING, f"no version has stage {version}")
        elif stages and not any("AWSCURRENT" in s for s in stages.values()):
            return LookupResult(DISABLED, "no version is labelled AWSCURRENT")
        return None

    @staticmethod
    def _value_args(version: str | None) -> dict[str, str]:
        if not version:
            return {}
        if version.startswith("uuid/"):
            return {"VersionId": version[5:]}
        return {"VersionStage": version}

    def _lookup_boto3(self, loc, key, version, prop):
        try:
            client = self._client(loc)
            meta = client.describe_secret(SecretId=key)
        except Exception as exc:
            code = _aws_error_code(exc)
            if code == "ResourceNotFoundException":
                return LookupResult(MISSING, f"secret {key!r} does not exist")
            raise _aws_unavailable(code, exc) from exc
        res = self._evaluate(meta, key, version)
        if res:
            return res
        if prop:
            try:
                val = client.get_secret_value(SecretId=key, **self._value_args(version))
            except Exception as exc:
                raise _aws_unavailable(_aws_error_code(exc), exc) from exc
            ok, why = property_exists(val.get("SecretString"), prop)
            del val
            if not ok:
                return LookupResult(PROPERTY_MISSING, why)
        return LookupResult(PRESENT)

    def _cli_base(self, loc) -> list[str]:
        d = dict(loc)
        if d.get("role_arn"):
            raise BackendUnavailable(
                "role_arn needs boto3 (pip install boto3); the aws CLI path cannot assume roles",
                fatal_for_location=True,
            )
        cmd = ["aws", "--output", "json", "--region", d["region"]]
        if d.get("profile"):
            cmd += ["--profile", d["profile"]]
        return cmd

    def _lookup_cli(self, loc, key, version, prop):
        proc = _run(
            [*self._cli_base(loc), "secretsmanager", "describe-secret", "--secret-id", key],
            self.timeout,
        )
        if proc.returncode != 0:
            err = proc.stderr or ""
            if "ResourceNotFoundException" in err:
                return LookupResult(MISSING, f"secret {key!r} does not exist")
            first = (err.strip().splitlines() or ["aws CLI failed"])[-1]
            raise BackendUnavailable(
                f"{self.label}: {first}", fatal_for_location=_looks_like_auth(err)
            )
        try:
            meta = json.loads(proc.stdout or "{}")
        except ValueError as exc:
            raise BackendUnavailable("aws CLI returned invalid JSON") from exc
        res = self._evaluate(meta, key, version)
        if res:
            return res
        if prop:
            cmd = [*self._cli_base(loc), "secretsmanager", "get-secret-value", "--secret-id", key]
            for k, v in self._value_args(version).items():
                cmd += ["--version-id" if k == "VersionId" else "--version-stage", v]
            proc = _run(cmd, self.timeout)
            if proc.returncode != 0:
                raise BackendUnavailable(f"{self.label}: could not read secret to verify property")
            try:
                secret_string = json.loads(proc.stdout).get("SecretString")
            except ValueError:
                secret_string = None
            ok, why = property_exists(secret_string, prop)
            del proc, secret_string
            if not ok:
                return LookupResult(PROPERTY_MISSING, why)
        return LookupResult(PRESENT)


def _aws_error_code(exc: Exception) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        return str((resp.get("Error") or {}).get("Code") or "")
    return type(exc).__name__


def _looks_like_auth(text: str) -> bool:
    t = text.lower()
    return any(
        s in t
        for s in (
            "accessdenied",
            "unrecognizedclient",
            "expiredtoken",
            "credentials",
            "not authorized",
            "invalidclienttokenid",
            "could not connect",
        )
    )


def _aws_unavailable(code: str, exc: Exception) -> BackendUnavailable:
    return BackendUnavailable(
        f"AWS Secrets Manager: {code or type(exc).__name__}",
        fatal_for_location=_looks_like_auth(code + " " + type(exc).__name__),
    )


# --------------------------------------------------------------------------- Vault


class Vault(Backend):
    provider = "vault"
    label = "Vault"
    LOCATION_KEYS = ("address", "mount", "kv_version", "namespace")

    def location(self, settings, env_name):
        addr = settings.get("address") or os.environ.get("VAULT_ADDR")
        if not addr:
            raise BackendUnavailable(
                "no Vault address configured (set `address` or VAULT_ADDR)", fatal_for_location=True
            )
        kv = int(settings.get("kv_version") or 2)
        ns = settings.get("namespace") or os.environ.get("VAULT_NAMESPACE")
        mount = settings.get("mount")
        return (
            ("address", str(addr).rstrip("/")),
            ("mount", str(mount).strip("/") if mount else None),
            ("kv_version", kv),
            ("namespace", ns),
        )

    def _token(self) -> str:
        tok = os.environ.get("VAULT_TOKEN")
        if not tok:
            p = Path.home() / ".vault-token"
            if p.is_file():
                tok = p.read_text().strip()
        if not tok:
            raise BackendUnavailable(
                "no Vault token (set VAULT_TOKEN or log in with `vault login`)",
                fatal_for_location=True,
            )
        return tok

    def _get(self, d: dict, path: str, params: dict | None = None) -> http.HttpResponse:
        headers = {"X-Vault-Token": self._token()}
        if d.get("namespace"):
            headers["X-Vault-Namespace"] = d["namespace"]
        url = f"{d['address']}/v1/{path}"
        try:
            return http.request(
                "GET",
                url,
                headers=headers,
                params=params,
                timeout=self.timeout,
                retries=2,
                allow_statuses=(404,),
            )
        except BackendError as exc:
            raise _http_unavailable(exc, self.label) from exc

    @staticmethod
    def _split(d: dict, key: str) -> tuple[str, str]:
        key = key.strip("/")
        mount = d.get("mount")
        if not mount:
            if "/" not in key:
                raise BackendUnavailable(f"cannot tell the KV mount for key {key!r} (set `mount`)")
            mount, key = key.split("/", 1)
            if d["kv_version"] == 2 and key.startswith("data/"):
                key = key[5:]
        return mount, key

    def lookup(self, loc, key, version, prop):
        d = dict(loc)
        mount, path = self._split(d, key)
        qp = quote(path)
        if d["kv_version"] == 2:
            r = self._get(d, f"{mount}/metadata/{qp}")
            if r.status == 404:
                return LookupResult(MISSING, f"{mount}/{path} does not exist")
            meta = (r.json() or {}).get("data") or {}
            versions = meta.get("versions") or {}
            ver = str(version) if version else str(meta.get("current_version") or "")
            info = versions.get(ver)
            if info is None:
                if version:
                    return LookupResult(VERSION_MISSING, f"version {version} does not exist")
                return LookupResult(DISABLED, "secret has no current version")
            if info.get("destroyed") or info.get("deletion_time"):
                status = VERSION_MISSING if version else DISABLED
                return LookupResult(status, f"version {ver} is deleted or destroyed")
            if prop:
                r = self._get(d, f"{mount}/data/{qp}", {"version": version} if version else None)
                data = ((r.json() or {}).get("data") or {}).get("data") if r.status != 404 else None
                ok, why = property_exists(data if isinstance(data, dict) else None, prop)
                del data
                if not ok:
                    return LookupResult(PROPERTY_MISSING, why)
            return LookupResult(PRESENT)
        # KV v1: list the parent to stay metadata-only
        parent, _, leaf = path.rpartition("/")
        r = self._get(d, f"{mount}/{quote(parent)}" if parent else mount, {"list": "true"})
        keys = ((r.json() or {}).get("data") or {}).get("keys") or [] if r.status != 404 else []
        if leaf not in keys:
            return LookupResult(MISSING, f"{mount}/{path} does not exist")
        if prop:
            r = self._get(d, f"{mount}/{qp}")
            data = (r.json() or {}).get("data") if r.status != 404 else None
            ok, why = property_exists(data if isinstance(data, dict) else None, prop)
            del data
            if not ok:
                return LookupResult(PROPERTY_MISSING, why)
        return LookupResult(PRESENT)


# --------------------------------------------------------------------------- Inventory


class Inventory(Backend):
    """Static list of keys known to exist, per environment. Works offline."""

    provider = "inventory"
    label = "secret inventory"
    LOCATION_KEYS = ("env",)

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._data: Any = None
        self._error: str | None = None
        self._lock = threading.Lock()

    def _load(self) -> Any:
        with self._lock:
            if self._data is not None or self._error:
                if self._error:
                    raise BackendUnavailable(self._error, fatal_for_location=True)
                return self._data
            path = str(self.options.get("file") or "")
            text = None
            if self.workspace is not None and not os.path.isabs(path):
                text = self.workspace.head.read_text(path)
                if text is None and (Path(self.workspace.root) / path).is_file():
                    text = (Path(self.workspace.root) / path).read_text(encoding="utf-8")
            if text is None and Path(path).is_file():
                text = Path(path).read_text(encoding="utf-8")
            if text is None:
                self._error = f"secret inventory file {path!r} not found"
                raise BackendUnavailable(self._error, fatal_for_location=True)
            try:
                data = load_one(text, tolerate_templates=False)
            except yaml.YAMLError as exc:
                self._error = f"secret inventory {path!r} is not valid YAML/JSON: {exc}"
                raise BackendUnavailable(self._error, fatal_for_location=True) from exc
            if not isinstance(data, list | dict):
                self._error = (
                    f"secret inventory {path!r} must be a list or a mapping of env -> list"
                )
                raise BackendUnavailable(self._error, fatal_for_location=True)
            self._data = data
            return data

    def location(self, settings, env_name):
        return (("env", env_name),)

    def describe(self, loc):
        env = dict(loc).get("env")
        return f"secret inventory ({env})" if env else "secret inventory"

    def _entries(self, env: str | None) -> dict[str, set[str]]:
        data = self._load()
        if isinstance(data, dict):
            items = None
            for k in (env, "*", "default", "all"):
                if k is not None and k in data:
                    items = data[k]
                    break
            if items is None:
                raise BackendUnavailable(
                    f"secret inventory has no entry for environment {env!r}",
                    fatal_for_location=True,
                )
        else:
            items = data
        out: dict[str, set[str]] = {}
        for item in items or []:
            s = str(item)
            key, _, prop = s.partition(":")
            out.setdefault(key.strip(), set())
            if prop.strip():
                out[key.strip()].add(prop.strip())
        return out

    def lookup(self, loc, key, version, prop):
        entries = self._entries(dict(loc).get("env"))
        if key not in entries:
            return LookupResult(MISSING, f"{key!r} is not listed in the secret inventory")
        props = entries[key]
        if prop and props and prop not in props:
            return LookupResult(PROPERTY_MISSING, f"property {prop!r} not listed for {key!r}")
        return LookupResult(PRESENT)


BACKENDS: dict[str, type[Backend]] = {
    "gcp-secret-manager": GcpSecretManager,
    "aws-secrets-manager": AwsSecretsManager,
    "vault": Vault,
    "inventory": Inventory,
}
