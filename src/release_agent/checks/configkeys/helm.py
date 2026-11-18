"""helm-values adapter: chart defaults (values.yaml) vs per-environment values files."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from ...models import Finding, Severity
from ...util.yamlutil import deep_merge, flatten
from ..base import Adapter, CheckContext, Opt
from .check import ConfigCheck
from .common import (
    PLACEHOLDERS_WITH_ENV_REF,
    Issue,
    PlaceholderMatcher,
    changed_paths,
    dirname,
    emit,
    files_for_env,
    key_ignored,
    load_yaml_mapping,
    match_rel,
    no_environments,
    path_exists,
    present,
    yaml_key_line,
)

_ACTION = re.compile(r"\{\{-?(.*?)-?\}\}", re.S)
_VALUES_REF = re.compile(r"\$?\.Values((?:\.[A-Za-z_][A-Za-z0-9_]*)+)")
_CONTROL = re.compile(r"^\s*-?\s*(?:if|else\s+if|with|range)\b")
_LOCAL_GUARD = re.compile(r"\b(?:default|coalesce|hasKey|dig|empty|ternary)\b")
_REQUIRED = re.compile(r"\brequired\b")


@dataclass
class TemplateRef:
    """A `.Values.x.y` reference in a chart template, with its guard/`required` status."""

    path: str  # dotted, without leading "Values."
    file: str
    line: int
    guarded: bool
    required: bool


@dataclass
class Chart:
    """A chart dir with its default and per-environment values at base and head."""

    dir: str
    defaults_file: str
    head_defaults: dict = field(default_factory=dict)
    base_defaults: dict = field(default_factory=dict)
    head_env: dict[str, dict] = field(default_factory=dict)
    base_env: dict[str, dict] = field(default_factory=dict)
    head_env_files: dict[str, list[str]] = field(default_factory=dict)
    related: set[str] = field(default_factory=set)  # parent chart files (for sub-charts)


def parse_template_refs(path: str, text: str) -> list[TemplateRef]:
    """All `.Values` references in a template, one per action and path.

    A ref is guarded when its action uses default/coalesce/... or is (under) an
    if/with/range condition; `required` refs are never treated as guarded.
    """
    raw: list[tuple[str, int, bool, bool]] = []
    guard_prefixes: set[str] = set()
    for m in _ACTION.finditer(text):
        body = m.group(1)
        refs = [r.lstrip(".") for r in _VALUES_REF.findall(body)]
        if not refs:
            continue
        line = text.count("\n", 0, m.start()) + 1
        ctrl = bool(_CONTROL.match(body))
        if ctrl:
            guard_prefixes.update(refs)
        local = bool(_LOCAL_GUARD.search(body)) or ctrl
        req = bool(_REQUIRED.search(body))
        for r in refs:
            raw.append((r, line, local, req))
    out = []
    for r, line, local, req in raw:
        guarded = local or any(r == p or r.startswith(p + ".") for p in guard_prefixes)
        out.append(TemplateRef(r, path, line, guarded and not req, req))
    return out


@ConfigCheck.adapter("helm-values")
class HelmValuesAdapter(Adapter):
    """`helm-values` adapter: chart values.yaml defaults vs per-environment values files."""

    OPTIONS = {
        "defaults": Opt(
            list, ["**/values.yaml", "**/values.yml"], "chart default values files", item_type=str
        ),
        "env_files": Opt(
            list,
            ["values-{env}.yaml", "values-{env}.yml", "values.{env}.yaml", "values.{env}.yml"],
            "per-environment values files, relative to the chart dir ('/...' = repo root)",
            item_type=str,
        ),
        "templates": Opt(
            list,
            [
                "templates/**/*.yaml",
                "templates/**/*.yml",
                "templates/**/*.tpl",
                "templates/**/*.json",
                "templates/**/*.txt",
            ],
            "chart templates, relative to the chart dir",
            item_type=str,
        ),
        "placeholders": Opt(
            list, PLACEHOLDERS_WITH_ENV_REF, "values meaning 'must be overridden'", item_type=str
        ),
        "null_is_placeholder": Opt(bool, True, "treat null / empty values as placeholders"),
        "ignore_keys": Opt(list, [], "dotted key globs to ignore", item_type=str),
        "check_templates": Opt(bool, True, "check .Values references in templates"),
        "report_drift": Opt(
            bool, True, "report keys added for one environment but missing in another"
        ),
        "exclude": Opt(list, [], "extra path globs to ignore", item_type=str),
    }

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Load every chart's values per environment and check charts touched by the change.

        Sub-charts inherit their parent's `<name>` and `global` values. Unparseable files
        become parse-error findings; skips when no chart was touched.
        """
        o = self.options
        if not ctx.environments:
            return no_environments(ctx)
        ws = ctx.workspace
        excl = [*ctx.exclude, *o["exclude"]]
        all_env_names = {e.name for e in ctx.project.environments} | {
            e.name for e in ctx.environments
        }
        is_placeholder = PlaceholderMatcher(o["placeholders"], o["null_is_placeholder"])
        ignore = o["ignore_keys"]

        head_files = ws.head.list_files()
        base_files = ws.base.list_files()
        charts_files = [
            f
            for f in ws.head.glob(o["defaults"], excl)
            if "/templates/" not in f"/{f}" and posixpath.basename(dirname(f)) not in all_env_names
        ]
        if not charts_files:
            ctx.skipped = True
            ctx.summary = "No Helm values files found"
            return []

        changed = changed_paths(ctx)
        issues: list[Issue] = []
        charts: dict[str, Chart] = {}
        parse_errors: set[str] = set()

        def load(snapshot, path: str, report: bool) -> dict:
            """Values mapping of a file, or {} on bad YAML (with a parse-error if report)."""
            try:
                return load_yaml_mapping(snapshot.read_text(path))
            except ValueError as exc:
                if report and path not in parse_errors:
                    parse_errors.add(path)
                    issues.append(
                        Issue(
                            "parse-error",
                            Severity.MEDIUM,
                            "Values file could not be parsed",
                            action="Fix the YAML syntax",
                            detail=str(exc),
                            file=path,
                        )
                    )
                return {}

        for f in charts_files:
            cdir = dirname(f)
            ch = Chart(cdir, f)
            ch.head_defaults = load(ws.head, f, True)
            ch.base_defaults = load(ws.base, f, False)
            for env in ctx.environments:
                hf = [p for p in files_for_env(head_files, cdir, o["env_files"], env) if p != f]
                bf = [p for p in files_for_env(base_files, cdir, o["env_files"], env) if p != f]
                ch.head_env_files[env.name] = hf
                hv: dict = {}
                for p in hf:
                    hv = deep_merge(hv, load(ws.head, p, True))
                bv: dict = {}
                for p in bf:
                    bv = deep_merge(bv, load(ws.base, p, False))
                ch.head_env[env.name] = hv
                ch.base_env[env.name] = bv
            charts[cdir] = ch

        # Sub-charts: parent values under <subchart-name> (and `global`) flow down.
        for cdir, ch in charts.items():
            parts = cdir.split("/")
            if len(parts) >= 2 and parts[-2] == "charts":
                parent = charts.get("/".join(parts[:-2]))
                if parent is None:
                    continue
                sub = parts[-1]
                ch.related = {parent.defaults_file} | {
                    p for fl in parent.head_env_files.values() for p in fl
                }

                def overlay(vals: dict, pvals: dict) -> dict:
                    """Merge the parent's `<sub>` section and `global` values over vals."""
                    extra = {}
                    if isinstance(pvals.get(sub), dict):
                        extra = dict(pvals[sub])
                    if isinstance(pvals.get("global"), dict):
                        extra["global"] = deep_merge(vals.get("global") or {}, pvals["global"])
                    return deep_merge(vals, extra) if extra else vals

                ch.head_defaults = overlay(ch.head_defaults, parent.head_defaults)
                ch.base_defaults = overlay(ch.base_defaults, parent.base_defaults)
                for env in ctx.environments:
                    ch.head_env[env.name] = overlay(
                        ch.head_env[env.name], parent.head_env[env.name]
                    )
                    ch.base_env[env.name] = overlay(
                        ch.base_env[env.name], parent.base_env[env.name]
                    )
                    if not ch.head_env_files[env.name]:
                        ch.head_env_files[env.name] = parent.head_env_files[env.name]

        relevant = 0
        for cdir, ch in charts.items():
            prefix = f"{cdir}/" if cdir else ""
            env_file_set = {p for fl in ch.head_env_files.values() for p in fl} | ch.related
            if cdir:
                touched = any(
                    (p.startswith(prefix) and "/charts/" not in "/" + p[len(prefix) :])
                    or p in env_file_set
                    for p in changed
                )
            else:
                # Root chart: only paths that belong to it (not nested charts).
                touched = any(
                    p in env_file_set
                    or p == ch.defaults_file
                    or any(match_rel(t, p) for t in o["templates"])
                    for p in changed
                )
            if not touched:
                continue
            relevant += 1
            issues.extend(self._check_chart(ctx, ch, is_placeholder, ignore, changed))

        if not relevant and not issues:
            ctx.skipped = True
            ctx.summary = "No Helm values or template changes"
            return []
        findings = emit(ctx, issues)
        if not findings:
            envs = ", ".join(e.name for e in ctx.environments)
            ctx.summary = f"Values complete for {envs} ({relevant} chart(s))"
        return findings

    # ------------------------------------------------------------------ per chart

    def _check_chart(
        self, ctx, ch: Chart, is_placeholder, ignore, changed
    ) -> list[Issue]:  # noqa: ANN001
        """Issues for one chart: env-file-missing, placeholder-not-overridden, env-drift.

        Also runs the template reference checks when `check_templates` is on.
        """
        o = self.options
        ws = ctx.workspace
        envs = [e.name for e in ctx.environments]
        issues: list[Issue] = []
        head_text_cache: dict[str, str | None] = {}

        def text(path: str) -> str | None:
            """Head content of path, cached per chart."""
            if path not in head_text_cache:
                head_text_cache[path] = ws.head.read_text(path)
            return head_text_cache[path]

        # 1. env file missing for some target environments
        with_files = [e for e in envs if ch.head_env_files[e]]
        if with_files and len(with_files) < len(envs):
            for e in envs:
                if not ch.head_env_files[e]:
                    issues.append(
                        Issue(
                            "env-file-missing",
                            Severity.MEDIUM,
                            f"No values file for {{envs}} in chart {ch.dir or '.'}",
                            action="Add a values file for the environment (or remove it from target_environments)",
                            detail=f"Other environments have one: {', '.join(with_files)}",
                            file=ch.defaults_file,
                            subject=ch.dir or ".",
                            env=e,
                        )
                    )

        flat_head_defaults = flatten(ch.head_defaults)
        merged_head = {e: deep_merge(ch.head_defaults, ch.head_env[e]) for e in envs}
        merged_base = {e: deep_merge(ch.base_defaults, ch.base_env[e]) for e in envs}

        # 2. new keys that are still placeholders for an environment
        for e in envs:
            fh, fb = flatten(merged_head[e]), flatten(merged_base[e])
            for key, val in fh.items():
                if not key or key_ignored(key, ignore) or not is_placeholder(val):
                    continue
                if key in fb and is_placeholder(fb[key]):
                    continue  # already a placeholder before this change
                src = (
                    ch.defaults_file
                    if key in flat_head_defaults
                    else (ch.head_env_files[e][0] if ch.head_env_files[e] else ch.defaults_file)
                )
                issues.append(
                    Issue(
                        "placeholder-not-overridden",
                        Severity.MEDIUM,
                        f"New key {key} missing in {{envs}}",
                        action="Add key to environment config (values for {envs})",
                        detail=f"Value is a placeholder ({val!r}) and no environment value overrides it.",
                        file=src,
                        line=yaml_key_line(text(src), key),
                        subject=key,
                        env=e,
                    )
                )

        # 3. drift: key added for one environment but missing for another
        if o["report_drift"]:
            for a in envs:
                new_keys = set(flatten(ch.head_env[a])) - set(flatten(ch.base_env[a]))
                if not new_keys or not ch.head_env_files[a]:
                    continue
                a_file = ch.head_env_files[a][0]
                for key in sorted(new_keys):
                    if not key or key_ignored(key, ignore) or present(key, flat_head_defaults):
                        continue
                    for b in envs:
                        if b == a or not ch.head_env_files[b]:
                            continue
                        if not present(key, flatten(ch.head_env[b])):
                            issues.append(
                                Issue(
                                    "env-drift",
                                    Severity.MEDIUM,
                                    f"Key {key} added for {a} but missing in {{envs}}",
                                    action=f"Add key to environment config ({ch.head_env_files[b][0]}) "
                                    "or to the chart defaults",
                                    file=a_file,
                                    line=yaml_key_line(text(a_file), key),
                                    subject=key,
                                    env=b,
                                )
                            )

        # 4/5. template references
        if o["check_templates"]:
            issues.extend(self._check_templates(ctx, ch, merged_head, changed, text))
        return issues

    def _check_templates(
        self, ctx, ch: Chart, merged_head, changed, text
    ) -> list[Issue]:  # noqa: ANN001
        """Unguarded `.Values` refs in the chart's templates that some environment lacks.

        Yields removed-key-referenced (HIGH) when the key was dropped from values.yaml,
        else unresolved-template-value for changed templates (HIGH if `required`).
        """
        o = self.options
        ws = ctx.workspace
        envs = [e.name for e in ctx.environments]
        prefix = f"{ch.dir}/" if ch.dir else ""
        templates = [
            p
            for p in ws.head.list_files()
            if p.startswith(prefix)
            and "/charts/" not in "/" + p[len(prefix) :]
            and any(match_rel(t, p[len(prefix) :]) for t in o["templates"])
        ]
        values_changed = (
            any(
                p == ch.defaults_file or p in {x for fl in ch.head_env_files.values() for x in fl}
                for p in changed
            )
            or ws.changes.full_scan
        )
        issues: list[Issue] = []
        for tpath in templates:
            t = text(tpath)
            if not t:
                continue
            tchanged = tpath in changed or ws.changes.full_scan
            if not (tchanged or values_changed):
                continue
            for ref in parse_template_refs(tpath, t):
                if ref.guarded or key_ignored(ref.path, o["ignore_keys"]):
                    continue
                in_head_defaults = path_exists(ch.head_defaults, ref.path)
                removed = not in_head_defaults and path_exists(ch.base_defaults, ref.path)
                missing = [e for e in envs if not path_exists(merged_head[e], ref.path)]
                if not missing:
                    continue
                if ref.path.startswith("global.") and "/charts/" in f"/{ch.dir}/":
                    continue  # globals of a sub-chart come from the umbrella chart at deploy time
                if removed:
                    for e in missing:
                        issues.append(
                            Issue(
                                "removed-key-referenced",
                                Severity.HIGH,
                                f"Removed key {ref.path} still referenced by templates",
                                action="Restore the key in values.yaml or remove the template reference",
                                detail=f"Removed from {ch.defaults_file}; not set for {{envs}}.",
                                file=ref.file,
                                line=ref.line,
                                subject=ref.path,
                                env=e,
                            )
                        )
                elif tchanged:
                    sev = Severity.HIGH if ref.required else Severity.MEDIUM
                    note = (
                        " `required` will fail the helm render."
                        if ref.required
                        else " The template renders an empty value."
                    )
                    for e in missing:
                        issues.append(
                            Issue(
                                "unresolved-template-value",
                                sev,
                                f"Template value .Values.{ref.path} not set for {{envs}}",
                                action="Add key to environment config or give it a `default`",
                                detail="No value in chart defaults or environment values." + note,
                                file=ref.file,
                                line=ref.line,
                                subject=ref.path,
                                env=e,
                            )
                        )
        return issues
