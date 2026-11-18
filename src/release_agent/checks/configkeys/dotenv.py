"""dotenv adapter: .env.example/.env.template keys and env vars read in code vs .env.<env> files."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ...models import Finding, Severity
from ..base import Adapter, CheckContext, Opt
from .check import ConfigCheck
from .common import (
    PLACEHOLDERS,
    TEST_EXCLUDES,
    Issue,
    PlaceholderMatcher,
    belongs_to_other_env,
    changed_paths,
    dirname,
    emit,
    files_for_env,
    key_ignored,
    no_environments,
    parse_dotenv,
)


@dataclass
class EnvRef:
    """An environment variable read in source code, and whether the read has a default."""

    name: str
    has_default: bool
    file: str
    line: int


# (regex, group index of the name, how to decide "has default")
#   "comma"  : a following comma inside the call means a default argument
#   "after"  : a default operator follows (|| ?? ?: orElse)
#   True/False: fixed
_PATTERNS: list[tuple[re.Pattern[str], object]] = [
    # Python
    (re.compile(r"os\.getenv\(\s*['\"]([A-Za-z_]\w*)['\"]\s*(,)?"), "comma"),
    (re.compile(r"os\.environ\.get\(\s*['\"]([A-Za-z_]\w*)['\"]"), True),
    (re.compile(r"os\.environ\[\s*['\"]([A-Za-z_]\w*)['\"]\s*\]"), "after"),
    # JavaScript / TypeScript
    (re.compile(r"process\.env\.([A-Za-z_]\w*)"), "after"),
    (re.compile(r"process\.env\[\s*['\"`]([A-Za-z_]\w*)['\"`]\s*\]"), "after"),
    (re.compile(r"import\.meta\.env\.([A-Za-z_]\w*)"), "after"),
    # Java / Kotlin / Scala
    (re.compile(r"System\.getenv\(\s*\"([A-Za-z_]\w*)\"\s*\)"), "after"),
    # Go
    (re.compile(r"os\.Getenv\(\s*\"([A-Za-z_]\w*)\"\s*\)"), "after"),
    (re.compile(r"os\.LookupEnv\(\s*\"([A-Za-z_]\w*)\"\s*\)"), True),
    # Ruby
    (re.compile(r"ENV\.fetch\(\s*['\"]([A-Za-z_]\w*)['\"]\s*(,|\)\s*\{|\)\s*do\b)?"), "comma"),
    (re.compile(r"(?<![\w.])ENV\[\s*['\"]([A-Za-z_]\w*)['\"]\s*\]"), "after"),
]
_DEFAULT_AFTER = re.compile(
    r"^\s*(?:\)\s*)?(?:\|\||\?\?|\?:|\bor\b|\)?\s*\.orElse|\.getOrElse|\.unwrap_or)"
)


def env_refs(path: str, text: str | None) -> list[EnvRef]:
    """Env var reads in a source file (Python, JS/TS, JVM, Go, Ruby), one per name and line.

    Each read is tagged with whether it supplies a default (argument or fallback operator).
    """
    if not text:
        return []
    out: list[EnvRef] = []
    seen: set[tuple[str, int]] = set()
    for rx, mode in _PATTERNS:
        for m in rx.finditer(text):
            name = m.group(1)
            if mode == "comma":
                has_default = bool(m.lastindex and m.lastindex >= 2 and m.group(2))
            elif mode == "after":
                has_default = bool(_DEFAULT_AFTER.match(text[m.end() : m.end() + 40]))
            else:
                has_default = bool(mode)
            line = text.count("\n", 0, m.start()) + 1
            if (name, line) in seen:
                continue
            seen.add((name, line))
            out.append(EnvRef(name, has_default, path, line))
    return out


@ConfigCheck.adapter("dotenv")
class DotenvAdapter(Adapter):
    """`dotenv` adapter: .env templates and env vars read in code vs per-environment env files."""

    OPTIONS = {
        "templates": Opt(
            list,
            [
                "**/.env.example",
                "**/.env.template",
                "**/.env.sample",
                "**/.env.dist",
                "**/env.example",
            ],
            "files listing every key the app needs",
            item_type=str,
        ),
        "env_files": Opt(
            list,
            [".env.{env}", "{env}.env", "env/{env}.env", "config/{env}.env", ".env.{env}.local"],
            "per-environment env files, relative to the template dir ('/...' = repo root)",
            item_type=str,
        ),
        "code_paths": Opt(
            list,
            [
                "**/*.py",
                "**/*.js",
                "**/*.mjs",
                "**/*.cjs",
                "**/*.ts",
                "**/*.tsx",
                "**/*.jsx",
                "**/*.java",
                "**/*.kt",
                "**/*.scala",
                "**/*.go",
                "**/*.rb",
            ],
            "source files scanned for environment variable reads",
            item_type=str,
        ),
        "check_code": Opt(bool, True, "check env vars newly read in code"),
        "placeholders": Opt(
            list, PLACEHOLDERS, "values meaning 'must be overridden'", item_type=str
        ),
        "ignore_keys": Opt(
            list,
            [
                "PATH",
                "HOME",
                "HOSTNAME",
                "PWD",
                "USER",
                "SHELL",
                "TERM",
                "LANG",
                "TZ",
                "CI",
                "NODE_ENV",
                "DEBUG",
            ],
            "variable name globs to ignore",
            item_type=str,
        ),
        "report_drift": Opt(
            bool, True, "report keys added for one environment but missing in another"
        ),
        "exclude": Opt(list, TEST_EXCLUDES, "path globs to ignore", item_type=str),
    }

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Compare env files per environment, grouped by template directory.

        Reports env-file-missing, missing-key (new template keys or new defaultless reads
        in code), placeholder-not-overridden and env-drift; skips when nothing relevant changed.
        """
        o = self.options
        if not ctx.environments:
            return no_environments(ctx)
        ws = ctx.workspace
        excl = [*ctx.exclude, *o["exclude"]]
        ignore = o["ignore_keys"]
        is_ph = PlaceholderMatcher(o["placeholders"], True)
        envs = [e.name for e in ctx.environments]
        all_env_names = [e.name for e in ctx.project.environments] or envs
        head_files = ws.head.list_files()
        base_files = ws.base.list_files()
        changed = changed_paths(ctx)

        templates = ws.head.glob(o["templates"], [*ctx.exclude])
        group_dirs: list[str] = []
        for t in templates:
            if dirname(t) not in group_dirs:
                group_dirs.append(dirname(t))
        # Env files without a template still form a group (repo root by default).
        for env in ctx.environments:
            for f in files_for_env(head_files, "", o["env_files"], env):
                if "" not in group_dirs:
                    group_dirs.append("")
                break

        def env_files(files: list[str], gdir: str, env) -> list[str]:  # noqa: ANN001
            """Env files for env under gdir, excluding templates and other envs' files."""
            return [
                f
                for f in files_for_env(files, gdir, o["env_files"], env)
                if f not in templates and not belongs_to_other_env(f, env.name, all_env_names)
            ]

        groups = {
            g: {
                "templates": [t for t in templates if dirname(t) == g],
                "head": {e.name: env_files(head_files, g, e) for e in ctx.environments},
                "base": {e.name: env_files(base_files, g, e) for e in ctx.environments},
            }
            for g in group_dirs
        }
        code_changes = []
        if o["check_code"]:
            code_changes = [
                c for c in ws.changes.touched(o["code_paths"], excl) if not c.is_deleted
            ]

        relevant_files = set(templates)
        for g in groups.values():
            for fl in (*g["head"].values(), *g["base"].values()):
                relevant_files.update(fl)
        if not (relevant_files & changed) and not code_changes:
            ctx.skipped = True
            ctx.summary = "No env file or env var changes" if groups else "No .env files found"
            return []
        if not groups:
            ctx.skipped = True
            ctx.summary = "No .env templates or environment files found"
            return []

        def load(snapshot, files: list[str]) -> dict[str, tuple[str, int, str]]:  # noqa: ANN001
            """KEY -> (value, line, file) across files; later files override earlier ones."""
            out: dict[str, tuple[str, int, str]] = {}
            for f in files:
                for k, (v, ln) in parse_dotenv(snapshot.read_text(f)).items():
                    out[k] = (v, ln, f)
            return out

        issues: list[Issue] = []
        env_union: dict[str, dict] = {e: {} for e in envs}
        envs_with_any: set[str] = set()
        for gdir, g in groups.items():
            head_env = {e: load(ws.head, g["head"][e]) for e in envs}
            base_env = {e: load(ws.base, g["base"][e]) for e in envs}
            for e in envs:
                env_union[e].update(head_env[e])
                if g["head"][e]:
                    envs_with_any.add(e)
            with_files = [e for e in envs if g["head"][e]]
            if not with_files:
                if g["templates"]:
                    ctx.notes.append(
                        f"{g['templates'][0]}: no env files for {', '.join(envs)}; "
                        "keys are assumed to be injected by the platform."
                    )
                continue
            for e in envs:
                if not g["head"][e]:
                    issues.append(
                        Issue(
                            "env-file-missing",
                            Severity.MEDIUM,
                            "No env file for {envs}",
                            action=f"Add {o['env_files'][0].replace('{env}', e)} in {gdir or 'the repo root'}",
                            detail=f"Other environments have one: {', '.join(with_files)}",
                            file=g["templates"][0] if g["templates"] else None,
                            subject=gdir or ".",
                            env=e,
                        )
                    )

            # template keys newly added -> must be in every env file
            for t in g["templates"]:
                head_keys = parse_dotenv(ws.head.read_text(t))
                base_keys = parse_dotenv(ws.base.read_text(t))
                for key, (_, ln) in head_keys.items():
                    if key in base_keys or key_ignored(key, ignore):
                        continue
                    for e in with_files:
                        if key not in head_env[e]:
                            issues.append(
                                Issue(
                                    "missing-key",
                                    Severity.MEDIUM,
                                    f"New key {key} missing in {{envs}}",
                                    action="Add key to environment config ({envs})",
                                    file=t,
                                    line=ln,
                                    subject=key,
                                    env=e,
                                )
                            )

            # new keys in an env file: placeholder values, drift
            template_keys: set[str] = set()
            for t in g["templates"]:
                template_keys.update(parse_dotenv(ws.head.read_text(t)))
            for a in with_files:
                for key, (val, ln, f) in head_env[a].items():
                    if key in base_env[a] or key_ignored(key, ignore):
                        continue
                    if is_ph(val):
                        issues.append(
                            Issue(
                                "placeholder-not-overridden",
                                Severity.MEDIUM,
                                f"New key {key} missing in {{envs}}",
                                action=f"Set a real value in {f}",
                                detail=f"Value is a placeholder ({val!r}).",
                                file=f,
                                line=ln,
                                subject=key,
                                env=a,
                            )
                        )
                    if o["report_drift"] and key not in template_keys:
                        for b in with_files:
                            if b != a and key not in head_env[b]:
                                issues.append(
                                    Issue(
                                        "env-drift",
                                        Severity.MEDIUM,
                                        f"Key {key} added for {a} but missing in {{envs}}",
                                        action="Add key to environment config ({envs}) or to the template",
                                        file=f,
                                        line=ln,
                                        subject=key,
                                        env=b,
                                    )
                                )

        # env vars newly read in code
        for ch in code_changes:
            head_refs = env_refs(ch.path, ws.head.read_text(ch.path))
            old = ch.old_path or ch.path
            base_names = {
                r.name for r in env_refs(old, ws.base.read_text(old)) if not r.has_default
            }
            for r in head_refs:
                if r.has_default or r.name in base_names or key_ignored(r.name, ignore):
                    continue
                for e in envs:
                    if e in envs_with_any and r.name not in env_union[e]:
                        issues.append(
                            Issue(
                                "missing-key",
                                Severity.MEDIUM,
                                f"New key {r.name} missing in {{envs}}",
                                action="Add key to environment config ({envs}) or give it a default",
                                detail="Read in code without a default.",
                                file=r.file,
                                line=r.line,
                                subject=r.name,
                                env=e,
                            )
                        )

        findings = emit(ctx, issues)
        if not findings:
            ctx.summary = f"Env files complete for {', '.join(envs)}"
        return findings
