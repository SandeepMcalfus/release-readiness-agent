"""Secrets check: every key an ExternalSecret pulls must exist in the target secret store.

Slide: "ExternalSecret — Key missing in GCP Secret Manager — Add the key before deploy".

Flow per run:
  1. Parse every secret-related manifest in the head tree (cheap text prefilter first).
     Helm templates are rendered per target environment with values.yaml + values-{env}.yaml.
  2. Pick the ExternalSecrets in scope (changed files, charts whose values changed, or
     manifests using a SecretStore that changed; or everything with scope: all).
  3. Resolve each ref's backend location: top-level options < SecretStore manifest < `stores`.
  4. Look every unique (env, location, key, version, property) up once, in parallel.
  5. Report missing / disabled / unverifiable keys, plus plaintext Secrets and workload
     references to Secrets nothing creates.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from ...config import EnvironmentConfig
from ...models import Finding
from ...util.paths import match_any
from ..base import Adapter, Check, CheckContext, Opt, register_check
from .backends import (
    BACKENDS,
    DISABLED,
    MISSING,
    PRESENT,
    PROPERTY_MISSING,
    SCHEDULED_DELETION,
    VERSION_MISSING,
    Backend,
    BackendUnavailable,
    LookupResult,
)
from .manifests import (
    RELEVANT_TEXT,
    ParsedManifest,
    SecretRef,
    StoreInfo,
    chart_root,
    load_values,
    parse_manifest,
    render_template,
)

BACKEND_PROVIDER = {
    "gcp-secret-manager": "gcpsm",
    "aws-secrets-manager": "aws",
    "vault": "vault",
    "inventory": None,  # inventory accepts refs from any store
}


PLAINTEXT_ACTION = (
    "Move the values to the secret store, use an ExternalSecret, and rotate the exposed values"
)
UNRESOLVED_ACTION = "Make the value resolvable from values files, or verify by hand"


@register_check
class SecretsCheck(Check):
    """Check that every key an ExternalSecret references exists in the target secret store."""

    name = "secrets"
    title = "Secrets"
    description = "ExternalSecret keys must exist in the target environment's secret store."
    default_adapter = "gcp-secret-manager"
    COMMON_OPTIONS = {
        "paths": Opt(list, ["**/*.yaml", "**/*.yml"], "Manifest globs to scan", item_type=str),
        "scope": Opt(
            str,
            "changed",
            "changed: only manifests touched by the diff; all: every one",
            choices=("changed", "all"),
        ),
        "stores": Opt(dict, {}, "SecretStore name -> backend settings (env-expanded)"),
        "values_files": Opt(
            list,
            ["values.yaml", "values-{env}.yaml"],
            "Helm values files relative to the chart root, merged in order",
            item_type=str,
        ),
        "verify_properties": Opt(
            bool, False, "Read secret payloads to verify remoteRef.property exists"
        ),
        "check_references": Opt(
            bool, True, "Flag workload references to Secrets nothing in the repo creates"
        ),
        "known_secrets": Opt(
            list, [], "Secret names (globs) created outside this repo", item_type=str
        ),
        "check_plaintext": Opt(bool, True, "Flag plain Secret manifests with committed data"),
        "concurrency": Opt(int, 8, "Parallel backend lookups"),
        "timeout": Opt((int, float), 20.0, "Per-request timeout in seconds"),
    }


class _BaseSecretsAdapter(Adapter):
    """Shared adapter that runs the secrets check against the backend named by backend_name."""

    backend_name = ""
    # adapter options that act as top-level store defaults
    DEFAULT_KEYS: tuple[str, ...] = ()

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Run the secrets check with this adapter's backend and return its findings."""
        return _SecretsRun(ctx, self.backend_name, self.DEFAULT_KEYS).run()


@SecretsCheck.adapter("gcp-secret-manager")
class GcpAdapter(_BaseSecretsAdapter):
    """Verify ExternalSecret keys against GCP Secret Manager."""

    backend_name = "gcp-secret-manager"
    DEFAULT_KEYS = ("project",)
    OPTIONS = {
        "project": Opt(str, None, "GCP project id, e.g. 'acme-{env}'"),
        "endpoint": Opt(str, None, "Secret Manager API endpoint override"),
    }


@SecretsCheck.adapter("aws-secrets-manager")
class AwsAdapter(_BaseSecretsAdapter):
    """Verify ExternalSecret keys against AWS Secrets Manager."""

    backend_name = "aws-secrets-manager"
    DEFAULT_KEYS = ("region", "profile", "role_arn")
    OPTIONS = {
        "region": Opt(str, None, "AWS region, e.g. 'eu-west-1'"),
        "profile": Opt(str, None, "AWS CLI/SDK profile"),
        "role_arn": Opt(str, None, "Role to assume for read access (boto3 only)"),
    }


@SecretsCheck.adapter("vault")
class VaultAdapter(_BaseSecretsAdapter):
    """Verify ExternalSecret keys against a HashiCorp Vault KV engine."""

    backend_name = "vault"
    DEFAULT_KEYS = ("address", "mount", "kv_version", "namespace")
    OPTIONS = {
        "address": Opt(str, None, "Vault address (default: VAULT_ADDR)"),
        "mount": Opt(str, None, "KV mount path, e.g. 'secret'"),
        "kv_version": Opt(int, 2, "KV engine version", choices=(1, 2)),
        "namespace": Opt(str, None, "Vault Enterprise namespace (default: VAULT_NAMESPACE)"),
    }


@SecretsCheck.adapter("inventory")
class InventoryAdapter(_BaseSecretsAdapter):
    """Verify ExternalSecret keys against a static inventory file (works offline)."""

    backend_name = "inventory"
    OPTIONS = {
        "file": Opt(
            str, help="YAML/JSON file: {env: [keys]} or [keys]; entries may be 'key:property'"
        ),
    }


# --------------------------------------------------------------------------- run


@dataclass
class _Target:
    """One ref resolved for one env."""

    env: EnvironmentConfig
    env_label: str | None
    ref: SecretRef
    backend_loc: tuple | None
    unavailable: str | None = None


@dataclass
class _EnvState:
    """Parsed manifests for one env, plus the SecretStores they define (by name)."""

    manifests: list[ParsedManifest] = field(default_factory=list)
    stores: dict[str, StoreInfo] = field(default_factory=dict)


class _SecretsRun:
    """State and logic for a single secrets-check run against one backend."""

    def __init__(self, ctx: CheckContext, backend_name: str, default_keys: tuple[str, ...]):
        """Build the backend and environment list; with no envs, use a pseudo 'default' env."""
        self.ctx = ctx
        self.opts = ctx.options
        self.backend_name = backend_name
        self.default_keys = default_keys
        self.backend: Backend = BACKENDS[backend_name](
            self.opts, timeout=float(self.opts.get("timeout") or 20.0), workspace=ctx.workspace
        )
        self.findings: list[Finding] = []
        envs = list(ctx.environments)
        self.pseudo_env = not envs
        self.envs = envs or [EnvironmentConfig("default")]

    # -- file discovery -------------------------------------------------------

    def _relevant_files(self) -> dict[str, str]:
        """Head-tree files matching `paths` whose text passes the RELEVANT_TEXT prefilter."""
        head = self.ctx.workspace.head
        out = {}
        for path in head.glob(self.opts["paths"], self.ctx.exclude):
            text = head.read_text(path)
            if text and RELEVANT_TEXT.search(text):
                out[path] = text
        return out

    def _parse_for_env(
        self, files: dict[str, str], env: EnvironmentConfig, cache: dict[str, ParsedManifest]
    ) -> tuple[list[ParsedManifest], set[tuple[str, str]]]:
        """Parse every file for one env. Returns (manifests, values files used)."""
        head = self.ctx.workspace.head
        values_used: set[tuple[str, str]] = set()
        values_cache: dict[str, dict] = {}
        out = []
        for path, text in files.items():
            root = chart_root(path) if "{{" in text else None
            if root is None:
                if path not in cache:
                    cache[path] = parse_manifest(path, text)
                out.append(cache[path])
                continue
            if root not in values_cache:
                vfiles = [env.expand(v) for v in self.opts["values_files"]]
                values, used = load_values(head, root, vfiles)
                values_cache[root] = values
                values_used.update((root, u) for u in used)
            out.append(parse_manifest(path, render_template(text, values_cache[root])))
        return out, values_used

    # -- main -----------------------------------------------------------------

    def run(self) -> list[Finding]:
        """Parse, scope, resolve and look up every ref, then return all findings.

        Also reports manifest problems, plaintext Secrets, dataFrom.find and unresolved keys
        once each, and sets the check summary or marks it skipped.
        """
        ctx = self.ctx
        files = self._relevant_files()
        changes = ctx.workspace.changes
        changed = {c.path for c in changes.files if not c.is_deleted}
        scope_all = self.opts["scope"] == "all" or changes.full_scan

        static_cache: dict[str, ParsedManifest] = {}
        per_env: dict[str, _EnvState] = {}
        chart_values_changed: set[str] = set()  # chart roots whose values files changed
        for env in self.envs:
            manifests, values_used = self._parse_for_env(files, env, static_cache)
            state = _EnvState(manifests)
            for pm in manifests:
                for s in pm.stores:
                    state.stores.setdefault(s.name, s)
            per_env[env.name] = state
            for root, vf in values_used:
                if vf in changed:
                    chart_values_changed.add(root)

        changed_stores = {
            s.name
            for st in per_env.values()
            for pm in st.manifests
            if pm.path in changed
            for s in pm.stores
        }

        def in_scope(pm: ParsedManifest) -> bool:
            """True for scope all, or if the manifest, its chart values or a used store changed."""
            if scope_all or pm.path in changed:
                return True
            root = chart_root(pm.path)
            if root is not None and root in chart_values_changed:
                return True
            return bool(pm.store_names_used & changed_stores)

        # Problems / plaintext / unresolved / finds: report once (first env that has them)
        reported: set[tuple] = set()
        targets: list[_Target] = []
        scoped_es = 0
        for env in self.envs:
            env_label = None if self.pseudo_env else env.name
            state = per_env[env.name]
            for pm in state.manifests:
                if not in_scope(pm):
                    continue
                scoped_es += pm.external_secret_count
                for msg, line in pm.problems:
                    self._once(
                        reported,
                        ("problem", pm.path, msg),
                        lambda m=msg, ln=line, p=pm.path: ctx.finding(
                            "invalid-manifest",
                            "LOW",
                            "Could not read secret manifest",
                            action="Fix the manifest so it can be validated",
                            detail=m,
                            file=p,
                            line=ln,
                        ),
                    )
                if self.opts["check_plaintext"]:
                    for ps in pm.plain_secrets:
                        self._once(
                            reported,
                            ("plain", ps.file, ps.name),
                            lambda s=ps: ctx.finding(
                                "plaintext-secret",
                                "HIGH",
                                "Secret with data committed to git",
                                action=PLAINTEXT_ACTION,
                                detail=f"Secret {s.name!r} has data/stringData in the repository.",
                                file=s.file,
                                line=s.line,
                                subject=s.name,
                            ),
                        )
                for es_name, desc, line in pm.finds:
                    self._once(
                        reported,
                        ("find", pm.path, es_name),
                        lambda e=es_name, d=desc, ln=line, p=pm.path: ctx.finding(
                            "find-not-verifiable",
                            "INFO",
                            "dataFrom.find cannot be verified",
                            detail=f"ExternalSecret {e} selects secrets by {d}; "
                            "matching keys cannot be checked ahead of deploy.",
                            file=p,
                            line=ln,
                            subject=e,
                        ),
                    )
                for ref in pm.refs:
                    if ref.unresolved:
                        self._once(
                            reported,
                            ("unresolved", ref.file, ref.unresolved, env_label),
                            lambda r=ref, el=env_label: ctx.finding(
                                "unresolved-key",
                                "LOW",
                                "Templated key cannot be verified",
                                action=UNRESOLVED_ACTION,
                                detail=f"ExternalSecret {r.es_name}: key {r.unresolved!r} "
                                "could not be resolved from the chart values.",
                                file=r.file,
                                line=r.line,
                                subject=r.unresolved,
                                environment=el,
                            ),
                        )
                        continue
                    targets.append(self._resolve(env, env_label, ref, state))

        self._lookup_all(targets)

        if self.opts["check_references"]:
            self._check_references(per_env, in_scope)

        if not targets and not self.findings:
            if not scope_all and scoped_es == 0:
                ctx.skipped = True
                ctx.summary = "No secret-related manifests changed"
            else:
                ctx.summary = "No ExternalSecret keys to verify"
        elif not any(f.severity.name in ("HIGH", "MEDIUM", "LOW") for f in self.findings):
            keys = {t.ref.key for t in targets}
            where = ", ".join(sorted({e.name for e in self.envs})) if not self.pseudo_env else ""
            ctx.summary = f"{len(keys)} ExternalSecret key(s) present in {self.backend.label}" + (
                f" for {where}" if where else ""
            )
        return self.findings

    def _once(self, seen: set, key: tuple, make) -> None:
        """Append make() to the findings unless key is already in seen (dedupe helper)."""
        if key in seen:
            return
        seen.add(key)
        self.findings.append(make())

    # -- location resolution --------------------------------------------------

    def _resolve(
        self, env: EnvironmentConfig, env_label: str | None, ref: SecretRef, state: _EnvState
    ) -> _Target:
        """Resolve a ref's backend location for one env.

        Settings merge adapter defaults < SecretStore manifest < `stores` option. The target is
        marked unavailable if the store uses another provider or the location is incomplete.
        """
        settings: dict[str, Any] = {}
        for k in self.default_keys:
            v = self.opts.get(k)
            if v not in (None, ""):
                settings[k] = env.expand(v)
        learned = state.stores.get(ref.store) if ref.store else None
        wanted = BACKEND_PROVIDER[self.backend_name]
        if learned is not None and learned.provider and wanted and learned.provider != wanted:
            return _Target(
                env, env_label, ref, None, unavailable=f"other-provider:{learned.provider}"
            )
        if learned is not None:
            settings.update(learned.settings)
        explicit = (self.opts.get("stores") or {}).get(ref.store or "", None)
        if explicit is None:
            explicit = (self.opts.get("stores") or {}).get("*")
        if isinstance(explicit, dict):
            settings.update({k: env.expand(v) for k, v in explicit.items() if v is not None})
        try:
            loc = self.backend.location(settings, env.name if not self.pseudo_env else None)
        except BackendUnavailable as exc:
            store = f"store {ref.store!r}: " if ref.store else ""
            return _Target(env, env_label, ref, None, unavailable=store + exc.reason)
        return _Target(env, env_label, ref, loc)

    # -- lookups ----------------------------------------------------------------

    def _lookup_all(self, targets: list[_Target]) -> None:
        """Look up each unique target once (in parallel) and record the resulting findings.

        Emits grouped key findings for non-present keys, other-provider INFO findings, and one
        "unverified" finding per env for keys that could not be checked.
        """
        ctx = self.ctx
        offline = ctx.offline and self.backend_name != "inventory"
        check_props = self.opts["verify_properties"] or self.backend_name == "inventory"

        def lookup_key(t: _Target) -> tuple:
            """Dedupe key (location, key, version, property-if-checked) for a target."""
            prop = t.ref.property if check_props else None
            return (t.backend_loc, t.ref.key, t.ref.version, prop)

        unique: dict[tuple, _Target] = {}
        for t in targets:
            if t.unavailable or offline:
                continue
            unique.setdefault(lookup_key(t), t)

        results: dict[tuple, LookupResult | BackendUnavailable] = {}
        dead: dict[tuple, BackendUnavailable] = {}

        def work(item: tuple[tuple, _Target]) -> None:
            """Run one backend lookup, storing the result or the error in results.

            Skips locations already marked dead and converts unexpected errors to
            BackendUnavailable.
            """
            k, t = item
            if t.backend_loc in dead:
                results[k] = dead[t.backend_loc]
                return
            try:
                results[k] = self.backend.lookup(t.backend_loc, k[1], k[2], k[3])
            except BackendUnavailable as exc:
                if exc.fatal_for_location:
                    dead[t.backend_loc] = exc
                results[k] = exc
            except Exception as exc:  # never let one lookup crash the check
                results[k] = BackendUnavailable(f"{type(exc).__name__}: {exc}")

        workers = max(1, int(self.opts.get("concurrency") or 1))
        items = list(unique.items())
        if workers == 1 or len(items) <= 1:
            for it in items:
                work(it)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(work, items))

        # Aggregate per (env, location, key, outcome)
        unverified: dict[str | None, list[tuple[str, str]]] = {}
        groups: dict[tuple, list[_Target]] = {}
        outcome: dict[tuple, LookupResult] = {}
        other_seen: set[tuple] = set()
        for t in targets:
            if offline:
                unverified.setdefault(t.env_label, []).append(
                    (t.ref.key, "offline mode: secret store lookups are disabled")
                )
                continue
            if t.unavailable:
                if t.unavailable.startswith("other-provider:"):
                    prov = t.unavailable.split(":", 1)[1]
                    self._once(
                        other_seen,
                        (t.env_label, t.ref.file, t.ref.key, t.ref.store),
                        lambda tt=t, p=prov: ctx.finding(
                            "other-provider",
                            "INFO",
                            "Store uses a different provider",
                            detail=f"ExternalSecret {tt.ref.es_name} uses store {tt.ref.store!r} "
                            f"({p}); this check is configured for {self.backend.label}.",
                            file=tt.ref.file,
                            line=tt.ref.line,
                            subject=tt.ref.key,
                            environment=tt.env_label,
                        ),
                    )
                    continue
                unverified.setdefault(t.env_label, []).append((t.ref.key, t.unavailable))
                continue
            res = results.get(lookup_key(t))
            if isinstance(res, BackendUnavailable) or res is None:
                reason = (
                    res.reason if isinstance(res, BackendUnavailable) else "lookup not performed"
                )
                unverified.setdefault(t.env_label, []).append((t.ref.key, reason))
                continue
            if res.status == PRESENT:
                continue
            gk = (t.env_label, t.backend_loc, t.ref.key, t.ref.version, t.ref.property, res.status)
            groups.setdefault(gk, []).append(t)
            outcome[gk] = res

        for gk, ts in groups.items():
            self.findings.append(self._key_finding(ts, outcome[gk]))

        for env_label, items in unverified.items():
            reasons = sorted({r for _, r in items})
            keys = sorted({k for k, _ in items})
            self.ctx.unverified = True
            self.findings.append(
                ctx.finding(
                    "unverified",
                    ctx.project.gating.unverified,
                    "Could not verify keys in the secret store",
                    action="Verify these keys by hand, or give the agent read access to "
                    "secret metadata",
                    detail=(
                        f"{len(keys)} key(s) not verified: {', '.join(keys[:20])}"
                        + (" …" if len(keys) > 20 else "")
                        + ". Reason: "
                        + "; ".join(reasons)
                    ),
                    environment=env_label,
                    subject=self.backend.label,
                )
            )

    def _key_finding(self, ts: list[_Target], res: LookupResult) -> Finding:
        """HIGH finding for a group of targets with the same failed lookup outcome.

        Rule depends on status: missing, disabled-version, scheduled-deletion,
        version-missing or property-missing.
        """
        t = ts[0]
        where = self.backend.describe(t.backend_loc)
        es_names = sorted({x.ref.es_name for x in ts})
        files = sorted({x.ref.file for x in ts})
        subject = t.ref.key + (f" ({t.ref.property})" if res.status == PROPERTY_MISSING else "")
        common = dict(file=t.ref.file, line=t.ref.line, subject=subject, environment=t.env_label)
        detail = (
            f"{res.detail}. Referenced by ExternalSecret {', '.join(es_names)} in "
            f"{', '.join(files)}"
            + (f" via store {t.ref.store!r}" if t.ref.store else "")
            + f"; looked up in {where}."
        )
        label = self.backend.label
        if res.status == MISSING:
            return self.ctx.finding(
                "missing",
                "HIGH",
                f"Key missing in {label}",
                action="Add the key before deploy",
                detail=detail,
                **common,
            )
        if res.status == DISABLED:
            return self.ctx.finding(
                "disabled-version",
                "HIGH",
                f"Key has no enabled version in {label}",
                action="Add or re-enable a secret version before deploy",
                detail=detail,
                **common,
            )
        if res.status == SCHEDULED_DELETION:
            return self.ctx.finding(
                "scheduled-deletion",
                "HIGH",
                f"Key is scheduled for deletion in {label}",
                action="Restore the secret before deploy",
                detail=detail,
                **common,
            )
        if res.status == VERSION_MISSING:
            return self.ctx.finding(
                "version-missing",
                "HIGH",
                f"Pinned version {t.ref.version} not available in {label}",
                action="Create the version or update remoteRef.version",
                detail=detail,
                **common,
            )
        return self.ctx.finding(
            "property-missing",
            "HIGH",
            f"Property {t.ref.property!r} missing from secret",
            action="Add the property to the secret value before deploy",
            detail=detail,
            **common,
        )

    # -- workload references -----------------------------------------------------

    def _check_references(self, per_env: dict[str, _EnvState], in_scope) -> None:
        """Flag in-scope workloads that use a Secret nothing in the repo creates.

        Produces "unmanaged-reference" (MEDIUM) unless the name matches known_secrets.
        """
        produced: set[str] = set()
        for st in per_env.values():
            for pm in st.manifests:
                produced |= pm.produced
        known = list(self.opts["known_secrets"])
        seen: set[tuple] = set()
        for st in per_env.values():
            for pm in st.manifests:
                if not in_scope(pm):
                    continue
                for wr in pm.workload_refs:
                    if wr.secret in produced or match_any(known, wr.secret):
                        continue
                    self._once(
                        seen,
                        (wr.file, wr.workload, wr.secret),
                        lambda w=wr: self.ctx.finding(
                            "unmanaged-reference",
                            "MEDIUM",
                            "Workload references a Secret nothing creates",
                            action="Add an ExternalSecret for it, or list it under known_secrets",
                            detail=f"{w.workload} uses Secret {w.secret!r} ({w.how}) but no "
                            "ExternalSecret, SealedSecret or Secret in the repository produces it.",
                            file=w.file,
                            line=w.line,
                            subject=w.secret,
                        ),
                    )
