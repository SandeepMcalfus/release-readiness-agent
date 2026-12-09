"""BUNDLE mode: check a production deploy that bumps service commit hashes.

The prod (deploy) repo holds one YAML file per service, e.g.

    kind: ConfigMap
    metadata:
      name: notifications-service-config
    data:
      namespace: ts-uat
      version: c888986c7ae60da14ca5504798e8585c15b22e07

A prod deploy PR changes `data.version` from the previous release hash to the new one.
For every service whose hash moved this module:

1. reads the old and new hash from the prod repo diff,
2. clones (or fetches) that service's own repo,
3. lists the commits between the two hashes and spots rollbacks / dropped commits,
4. runs the normal readiness checks on the service repo for old -> new,
5. folds everything into one BundleReport with one gate for the whole release.

Optional settings live in `release-bundle.yaml` at the prod repo root (see BundleConfig).
"""

from __future__ import annotations

import fnmatch
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .config import CONFIG_FILENAMES, load_config
from .errors import ConfigError, GitError, ReleaseAgentError
from .models import Finding, GateDecision, Report, Severity
from .util.yamlutil import flatten, load_documents
from .vcs import GitRefSnapshot, GitRepo, Workspace, open_workspace

log = logging.getLogger(__name__)

BUNDLE_CONFIG_FILENAMES = ("release-bundle.yaml", "release-bundle.yml", ".release-bundle.yaml")
CHECK = "release-bundle"
MAX_COMMITS = 100


# --------------------------------------------------------------------------- config


@dataclass
class ServiceOverride:
    """Per-service settings from release-bundle.yaml `services:`."""

    repo: str | None = None  # git URL or local path of the service repo
    config: str | None = None  # release-agent.yaml to use if the repo has none
    skip: bool = False  # never check this service


@dataclass
class BundleConfig:
    """How to read the prod repo and find each service's repo."""

    files: list[str] = field(default_factory=lambda: ["**/*.yaml", "**/*.yml"])
    exclude: list[str] = field(
        default_factory=lambda: list(BUNDLE_CONFIG_FILENAMES)
        + ["release-agent.yaml", "release-agent.yml", ".github/**"]
    )
    version_keys: list[str] = field(default_factory=lambda: ["data.version"])
    name_key: str = "metadata.name"
    name_suffix: str = "-config"
    repo_url: str | None = None  # template, e.g. https://github.com/acme/{service}.git
    default_config: str | None = None
    services: dict[str, ServiceOverride] = field(default_factory=dict)
    mode: str = "block"
    fail_on: Severity = Severity.HIGH

    def override(self, service: str) -> ServiceOverride:
        """Settings for one service (empty defaults when not listed)."""
        return self.services.get(service) or ServiceOverride()

    def repo_for(self, service: str) -> str | None:
        """Git URL / path for a service: explicit override, else the repo_url template."""
        ov = self.override(service)
        if ov.repo:
            return ov.repo
        if self.repo_url:
            return self.repo_url.replace("{service}", service)
        return None


_BUNDLE_KEYS = {
    "files",
    "exclude",
    "version_keys",
    "name_key",
    "name_suffix",
    "repo_url",
    "default_config",
    "services",
    "gating",
}


def load_bundle_config(path: str | os.PathLike[str] | None, prod_root: Path) -> BundleConfig:
    """Load release-bundle.yaml from `path` or the prod repo root; defaults if there is none."""
    if path is None:
        for name in BUNDLE_CONFIG_FILENAMES:
            if (prod_root / name).is_file():
                path = prod_root / name
                break
    if path is None:
        return BundleConfig()
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"bundle config not found: {p}")
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{p}: invalid YAML: {exc}") from exc
    return parse_bundle_config(raw, source=str(p))


def parse_bundle_config(raw: Any, *, source: str = "release-bundle.yaml") -> BundleConfig:
    """Validate a release-bundle.yaml mapping into a BundleConfig (ConfigError on bad input)."""
    if not isinstance(raw, dict):
        raise ConfigError(f"{source}: top level must be a mapping")
    unknown = set(raw) - _BUNDLE_KEYS
    if unknown:
        raise ConfigError(
            f"{source}: unknown key(s): {', '.join(sorted(unknown))}; "
            f"allowed: {', '.join(sorted(_BUNDLE_KEYS))}"
        )
    cfg = BundleConfig()
    for key in ("files", "exclude", "version_keys"):
        if key in raw:
            v = raw[key]
            v = [v] if isinstance(v, str) else v
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ConfigError(f"{source}: {key} must be a string or a list of strings")
            setattr(cfg, key, list(v))
    for key in ("name_key", "name_suffix", "repo_url", "default_config"):
        if key in raw and raw[key] is not None:
            if not isinstance(raw[key], str):
                raise ConfigError(f"{source}: {key} must be a string")
            setattr(cfg, key, raw[key])
    services = raw.get("services") or {}
    if not isinstance(services, dict):
        raise ConfigError(f"{source}: services must be a mapping of service name -> settings")
    for name, val in services.items():
        if isinstance(val, str):
            cfg.services[str(name)] = ServiceOverride(repo=val)
            continue
        if not isinstance(val, dict):
            raise ConfigError(f"{source}: services.{name} must be a repo URL or a mapping")
        extra = set(val) - {"repo", "config", "skip"}
        if extra:
            raise ConfigError(
                f"{source}: services.{name}: unknown key(s): {', '.join(sorted(extra))}"
            )
        cfg.services[str(name)] = ServiceOverride(
            repo=val.get("repo"), config=val.get("config"), skip=bool(val.get("skip", False))
        )
    gating = raw.get("gating") or {}
    if not isinstance(gating, dict) or set(gating) - {"mode", "fail_on"}:
        raise ConfigError(f"{source}: gating supports only mode and fail_on")
    if "mode" in gating:
        if gating["mode"] not in ("warn", "block"):
            raise ConfigError(f"{source}: gating.mode must be warn or block")
        cfg.mode = gating["mode"]
    if "fail_on" in gating:
        cfg.fail_on = Severity.parse(gating["fail_on"])
    return cfg


# --------------------------------------------------------------------------- prod repo diff


@dataclass
class VersionBump:
    """One service whose deployed hash changed in the prod repo."""

    service: str
    file: str
    old: str | None  # None = service is new in this release
    new: str | None  # None = service was removed from the prod repo
    namespace: str | None = None
    config_changes: list[tuple[str, Any, Any]] = field(default_factory=list)  # (key, old, new)

    @property
    def kind(self) -> str:
        """added / removed / upgrade (refined later to rollback / diverged by git ancestry)."""
        if self.old is None:
            return "added"
        if self.new is None:
            return "removed"
        return "upgrade"


@dataclass
class _ServiceDoc:
    """A service entry parsed from one YAML document of the prod repo."""

    service: str
    version: str | None
    namespace: str | None
    data: dict[str, Any]


def _get(data: Any, dotted: str) -> Any:
    """Look up a dotted key (`data.version`) in nested mappings; None if absent."""
    cur = data
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _service_docs(text: str | None, cfg: BundleConfig) -> dict[str, _ServiceDoc]:
    """All service entries in one prod-repo YAML file, keyed by service name."""
    if not text:
        return {}
    try:
        docs = load_documents(text)
    except yaml.YAMLError as exc:
        log.warning("skipping unparsable YAML: %s", exc)
        return {}
    out: dict[str, _ServiceDoc] = {}
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        version = None
        for key in cfg.version_keys:
            v = _get(doc, key)
            if v is not None:
                version = str(v).strip()
                break
        if version is None:
            continue
        name = _get(doc, cfg.name_key)
        if not name:
            continue
        name = str(name)
        if cfg.name_suffix and name.endswith(cfg.name_suffix) and len(name) > len(cfg.name_suffix):
            name = name[: -len(cfg.name_suffix)]
        data = _get(doc, "data")
        ns = _get(doc, "data.namespace") or _get(doc, "metadata.namespace")
        out[name] = _ServiceDoc(
            name, version, str(ns) if ns else None, data if isinstance(data, dict) else {}
        )
    return out


def _matches(path: str, patterns: list[str]) -> bool:
    """fnmatch with `**/` also matching files at the repo root."""
    for pat in patterns:
        if fnmatch.fnmatch(path, pat):
            return True
        if pat.startswith("**/") and fnmatch.fnmatch(path, pat[3:]):
            return True
    return False


def find_version_bumps(
    workspace: Workspace, cfg: BundleConfig
) -> tuple[list[VersionBump], list[str]]:
    """Service hash changes in the prod repo diff, plus notes about config-only edits."""
    bumps: list[VersionBump] = []
    notes: list[str] = []
    for ch in workspace.changes.files:
        if not _matches(ch.path, cfg.files) or _matches(ch.path, cfg.exclude):
            continue
        before = (
            {}
            if ch.is_added
            else _service_docs(workspace.base.read_text(ch.old_path or ch.path), cfg)
        )
        after = {} if ch.is_deleted else _service_docs(workspace.head.read_text(ch.path), cfg)
        for name in sorted(set(before) | set(after)):
            b, a = before.get(name), after.get(name)
            old = b.version if b else None
            new = a.version if a else None
            ver_keys = {k.split(".", 1)[1] for k in cfg.version_keys if k.startswith("data.")}
            fb = {k: v for k, v in flatten(b.data).items() if k not in ver_keys} if b else {}
            fa = {k: v for k, v in flatten(a.data).items() if k not in ver_keys} if a else {}
            cfg_changes = (
                [
                    (k, fb.get(k), fa.get(k))
                    for k in sorted(set(fb) | set(fa))
                    if fb.get(k) != fa.get(k)
                ]
                if (b and a)
                else []
            )
            if old == new:
                if cfg_changes:
                    keys = ", ".join(k for k, _, _ in cfg_changes)
                    notes.append(
                        f"{name} ({ch.path}): config changed without a version bump: {keys}"
                    )
                continue
            ns = (a or b).namespace if (a or b) else None
            bumps.append(VersionBump(name, ch.path, old, new, ns, cfg_changes))
    return bumps, notes


# --------------------------------------------------------------------------- service repos


@dataclass
class Commit:
    """One commit in a service's old..new range."""

    sha: str
    author: str
    date: str
    subject: str


@dataclass
class ServiceResult:
    """Everything the bundle report shows for one service."""

    bump: VersionBump
    repo: str | None = None
    direction: str = ""  # upgrade | rollback | diverged | added | removed
    commits: list[Commit] = field(default_factory=list)
    commits_total: int = 0
    dropped: list[Commit] = field(default_factory=list)  # in old but not in new
    findings: list[Finding] = field(default_factory=list)  # bundle-level findings
    report: Report | None = None
    error: str | None = None
    skipped: bool = False

    @property
    def service(self) -> str:
        """Service name."""
        return self.bump.service

    def all_active(self) -> list[Finding]:
        """Bundle findings plus the service report's non-waived findings."""
        out = [f for f in self.findings if not f.waived]
        if self.report:
            out.extend(self.report.active_findings)
        return out

    def max_severity(self) -> Severity:
        """Worst active severity for this service (OK if none)."""
        return max((f.severity for f in self.all_active()), default=Severity.OK)

    @property
    def blocked(self) -> bool:
        """True if this service's own gate blocked."""
        return bool(self.report and self.report.gate.blocked)


def _finding(
    service: str,
    rule: str,
    sev: Severity,
    title: str,
    action: str = "",
    detail: str = "",
    file: str | None = None,
) -> Finding:
    """A bundle-level finding (rollback, dropped commits, repo not reachable, ...)."""
    return Finding(
        check=CHECK,
        rule=f"{CHECK}.{rule}",
        severity=sev,
        title=title,
        action=action,
        detail=detail,
        file=file,
        subject=service,
        adapter="release",
    )


def _is_local_repo(spec: str) -> bool:
    """True if a repo spec is an existing local directory (no clone needed)."""
    return "://" not in spec and not spec.startswith("git@") and Path(spec).expanduser().is_dir()


def resolve_service_repo(spec: str, service: str, cache_dir: Path) -> GitRepo:
    """A GitRepo for a service: the local path itself, or a cached clone of the URL (fetched)."""
    if _is_local_repo(spec):
        return GitRepo(Path(spec).expanduser())
    dest = cache_dir / re.sub(r"[^A-Za-z0-9_.-]", "_", service)
    if (dest / ".git").is_dir() or (dest / "HEAD").is_file():
        git = GitRepo(dest)
        git.run(
            "fetch",
            "--quiet",
            "--prune",
            "--tags",
            "origin",
            "+refs/heads/*:refs/remotes/origin/*",
            timeout=600,
        )
        return git
    dest.parent.mkdir(parents=True, exist_ok=True)
    GitRepo(dest.parent).run("clone", "--quiet", "--no-checkout", spec, str(dest), timeout=900)
    return GitRepo(dest)


def _ensure_commit(git: GitRepo, sha: str) -> bool:
    """True if `sha` is a commit in the repo, fetching it by id as a last resort."""
    probe = ("cat-file", "-e", f"{sha}^{{commit}}")
    if git.run(*probe, check=False).returncode == 0:
        return True
    git.run("fetch", "--quiet", "origin", sha, check=False, timeout=300)
    return git.run(*probe, check=False).returncode == 0


def _commits(git: GitRepo, rng: str) -> tuple[list[Commit], int]:
    """Commits in a range (newest first, capped at MAX_COMMITS) and the total count."""
    total = int(git.out("rev-list", "--count", rng) or 0)
    raw = git.out(
        "log",
        f"--max-count={MAX_COMMITS}",
        "--no-merges",
        "--format=%H%x1f%an%x1f%ad%x1f%s",
        "--date=short",
        rng,
    )
    out = []
    for line in raw.splitlines():
        parts = line.split("\x1f")
        if len(parts) == 4:
            out.append(Commit(*parts))
    return out, total


def _service_config(
    sr: ServiceResult, git: GitRepo, ws: Workspace, cfg: BundleConfig, fallback: str | None
):
    """Service release-agent.yaml: the one at the new hash, else an override, else auto-detect."""
    for name in CONFIG_FILENAMES:
        text = ws.head.read_text(name)
        if text is not None:
            return load_config(text=text)
    for path in (cfg.override(sr.service).config, fallback, cfg.default_config):
        if path:
            return load_config(path)
    from .detect import detect

    sr.findings.append(
        _finding(
            sr.service,
            "no-config",
            Severity.INFO,
            "No release-agent.yaml in the service repo",
            "Checks were auto-detected; commit a release-agent.yaml to tune them.",
        )
    )
    return load_config(text=detect(git.root, snapshot=ws.head).to_yaml())


def check_service(
    bump: VersionBump,
    cfg: BundleConfig,
    opts,
    *,
    cache_dir: Path,  # noqa: ANN001
    fallback_config: str | None = None,
) -> ServiceResult:
    """Clone the service repo, classify the hash move, list commits, run the checks old -> new."""
    from .engine import run_checks

    sr = ServiceResult(bump=bump, direction=bump.kind)
    ov = cfg.override(bump.service)
    if ov.skip:
        sr.skipped = True
        return sr
    if bump.new is None:
        sr.findings.append(
            _finding(
                bump.service,
                "service-removed",
                Severity.MEDIUM,
                f"{bump.service} removed from the deploy repo "
                f"(was {bump.old[:12] if bump.old else '?'})",
                "Confirm the service is meant to be undeployed and nothing still calls it.",
                file=bump.file,
            )
        )
        return sr
    sr.repo = cfg.repo_for(bump.service)
    if not sr.repo:
        sr.error = "no repo configured"
        sr.findings.append(
            _finding(
                bump.service,
                "repo-unknown",
                Severity.HIGH,
                f"Cannot check {bump.service}: no repository configured",
                "Set repo_url (or services.<name>.repo) in release-bundle.yaml.",
                file=bump.file,
            )
        )
        return sr
    try:
        git = resolve_service_repo(sr.repo, bump.service, cache_dir)
        missing = [s for s in (bump.old, bump.new) if s and not _ensure_commit(git, s)]
        if missing:
            raise GitError(
                "commit(s) not found in the service repo: " + ", ".join(m[:12] for m in missing)
            )

        if bump.old:
            fwd = (
                git.run("merge-base", "--is-ancestor", bump.old, bump.new, check=False).returncode
                == 0
            )
            back = (
                git.run("merge-base", "--is-ancestor", bump.new, bump.old, check=False).returncode
                == 0
            )
            sr.direction = "upgrade" if fwd else "rollback" if back else "diverged"
            sr.commits, sr.commits_total = _commits(git, f"{bump.old}..{bump.new}")
            if not fwd:
                sr.dropped, n_dropped = _commits(git, f"{bump.new}..{bump.old}")
                if sr.direction == "rollback":
                    sr.findings.append(
                        _finding(
                            bump.service,
                            "rollback",
                            Severity.MEDIUM,
                            f"Rollback: {n_dropped} commit(s) currently in prod will be removed",
                            "Make sure DB migrations/config from the removed commits "
                            "still work with the older code.",
                            file=bump.file,
                        )
                    )
                else:
                    sr.findings.append(
                        _finding(
                            bump.service,
                            "diverged",
                            Severity.HIGH,
                            f"New hash is not built on the current prod hash: "
                            f"{n_dropped} commit(s) in prod are missing",
                            "Rebase/merge so the release includes what is live, "
                            "or confirm those commits can be dropped.",
                            file=bump.file,
                        )
                    )
            ws = open_workspace(git.root, base=bump.old, head=bump.new, auto_base=False)
        else:
            sr.commits, sr.commits_total = _commits(git, bump.new)
            sr.findings.append(
                _finding(
                    bump.service,
                    "service-added",
                    Severity.INFO,
                    f"First deploy of {bump.service}: full scan of {bump.new[:12]}",
                    file=bump.file,
                )
            )
            ws = open_workspace(git.root, head=bump.new, auto_base=False)
        if not isinstance(ws.head, GitRefSnapshot):
            raise GitError("could not read the service repo at the new hash")
        scfg = _service_config(sr, git, ws, cfg, fallback_config)
        sr.report = run_checks(scfg, ws, opts)
        sr.report.project = bump.service
    except (ReleaseAgentError, OSError) as exc:
        sr.error = str(exc)
        sr.findings.append(
            _finding(
                bump.service,
                "check-failed",
                Severity.HIGH,
                f"Could not check {bump.service}",
                "Fix access to the service repo (token / URL / hash) and re-run.",
                detail=str(exc),
                file=bump.file,
            )
        )
    return sr


# --------------------------------------------------------------------------- bundle


@dataclass
class BundleReport:
    """Result of a bundle (prod deploy) check across all bumped services."""

    project: str
    base: str | None
    head: str | None
    services: list[ServiceResult]
    gate: GateDecision
    notes: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        """Active findings per severity across all services."""
        c = {s.name: 0 for s in (Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)}
        for sr in self.services:
            for f in sr.all_active():
                if f.severity.name in c:
                    c[f.severity.name] += 1
        return c


def run_bundle(
    prod_root: str | os.PathLike[str],
    *,
    base: str | None = None,
    head: str | None = None,
    bundle_config: str | None = None,
    fallback_config: str | None = None,
    cache_dir: str | os.PathLike[str] | None = None,
    opts=None,  # noqa: ANN001
    mode: str | None = None,
    fail_on: Severity | None = None,
) -> BundleReport:
    """Find the service hash bumps in the prod repo and check every bumped service."""
    from .engine import RunOptions

    opts = opts or RunOptions()
    ws = open_workspace(prod_root, base=base, head=head)
    cfg = load_bundle_config(bundle_config, ws.root)
    bumps, notes = find_version_bumps(ws, cfg)
    notes = [*ws.notes, *notes]
    cache = Path(cache_dir) if cache_dir else ws.root / ".release-agent" / "services"
    if not bumps:
        notes.append("No service version changed in this range.")

    results = [
        check_service(b, cfg, opts, cache_dir=cache, fallback_config=fallback_config) for b in bumps
    ]

    mode = mode or cfg.mode
    fail_on = fail_on or cfg.fail_on
    reasons = []
    for sr in results:
        worst = sr.max_severity()
        if sr.blocked or worst >= fail_on:
            reasons.append(f"{sr.service}: {worst.name}")
    reached = bool(reasons)
    gate = GateDecision(
        mode=mode,
        fail_on=fail_on,
        blocked=reached and mode == "block",
        threshold_reached=reached,
        reasons=reasons,
    )
    return BundleReport(
        project=ws.root.name,
        base=ws.base_label,
        head=ws.head_label,
        services=results,
        gate=gate,
        notes=notes,
    )
