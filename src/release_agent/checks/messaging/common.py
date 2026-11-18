"""Shared engine for broker adapters: declared resources vs. resources referenced in code."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, ClassVar

from ...models import Finding, Severity
from ...util.yamlutil import TEMPLATE_PLACEHOLDER, detemplate, load_documents
from ..base import Adapter, CheckContext, Opt
from ..configkeys.common import (
    TEST_EXCLUDES,
    Issue,
    belongs_to_other_env,
    changed_paths,
    emit,
)
from ..configkeys.spring import (
    DEFAULT_CONFIG_FILES,
    Prop,
    SpringLoader,
    canon,
    discover_modules,
    parse_spring_file,
    resolve_value,
)

# --------------------------------------------------------------------------- data


@dataclass
class Ref:
    """A topic/queue/exchange name referenced in code or config, with its source location."""

    kind: str  # topic | queue | exchange
    raw: str  # as written (may contain placeholders)
    file: str
    line: int
    pattern: bool = False  # a regex subscription (topicPattern)
    declares: bool = False  # code creates the resource itself (NewTopic, queue_declare, ...)


@dataclass
class Declarations:
    """Resources declared in broker files.

    Holds names by kind (first file/line wins), names that could not be resolved, RabbitMQ
    bindings, and the declaration files that were parsed.
    """

    names: dict[str, dict[str, tuple[str, int | None]]] = field(default_factory=dict)
    unresolved: list[tuple[str, str, str, int | None]] = field(default_factory=list)
    bindings: list[dict[str, Any]] = field(default_factory=list)
    files: list[str] = field(default_factory=list)

    def add(self, kind: str, name: str, file: str, line: int | None) -> None:
        """Record a declared name of `kind`, keeping the first location if already present."""
        self.names.setdefault(kind, {}).setdefault(name, (file, line))

    def of(self, kind: str) -> dict[str, tuple[str, int | None]]:
        """Declared names of `kind` mapped to their (file, line); empty if none."""
        return self.names.get(kind, {})


# --------------------------------------------------------------------------- text helpers


def load_docs_keep_templates(text: str) -> list[Any]:
    """Load YAML documents; `{{ ... }}` expressions are kept verbatim inside string values."""
    if "{{" not in text:
        return load_documents(text)
    cleaned, mapping = detemplate(text)
    docs = load_documents(cleaned)
    rx = re.compile(re.escape(TEMPLATE_PLACEHOLDER) + r"\d+__")

    def restore(v: Any) -> Any:
        """Recursively put the original `{{ ... }}` text back in place of placeholders."""
        if isinstance(v, str):
            return rx.sub(lambda m: mapping.get(m.group(0), m.group(0)), v)
        if isinstance(v, list):
            return [restore(x) for x in v]
        if isinstance(v, dict):
            return {restore(k): restore(x) for k, x in v.items()}
        return v

    return [restore(d) for d in docs]


_STR = r"""(?:[rRbBuUfF]{0,2})("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`[^`]*`)"""
_LITERAL = re.compile(r"^\s*" + _STR + r"\s*$", re.S)
_OPEN = {"(": ")", "[": "]", "{": "}"}


def balanced(text: str, open_idx: int) -> str:
    """Content between text[open_idx] (a bracket) and its matching closer."""
    if open_idx >= len(text) or text[open_idx] not in _OPEN:
        return ""
    stack = [_OPEN[text[open_idx]]]
    i = open_idx + 1
    quote = None
    while i < len(text) and stack:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in _OPEN:
            stack.append(_OPEN[c])
        elif c == stack[-1]:
            stack.pop()
            if not stack:
                return text[open_idx + 1 : i]
        i += 1
    return text[open_idx + 1 : i]


def split_args(s: str) -> list[str]:
    """Split an argument list on top-level commas, respecting quotes and nested brackets."""
    out, depth, quote, cur = [], 0, None, []
    i = 0
    while i < len(s):
        c = s[i]
        if quote:
            cur.append(c)
            if c == "\\" and i + 1 < len(s):
                cur.append(s[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            depth -= 1
            cur.append(c)
        elif c == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def literal(tok: str | None) -> str | None:
    """Unquoted, unescaped value of a single string-literal token; None if not a literal."""
    if tok is None:
        return None
    m = _LITERAL.match(tok)
    if not m:
        return None
    body = m.group(1)[1:-1]
    return re.sub(r"\\(.)", r"\1", body)


def kwarg(args: list[str], name: str) -> str | None:
    """Value of the `name=...` / `name: ...` argument in `args`, or None if absent."""
    for a in args:
        m = re.match(rf"^\s*{re.escape(name)}\s*[=:]\s*(?!=)(.*)$", a, re.S)
        if m:
            return m.group(1).strip()
    return None


def positional(args: list[str]) -> list[str]:
    """Arguments that are not `identifier=value` keyword arguments."""
    return [a for a in args if not re.match(r"^\s*[A-Za-z_]\w*\s*=(?!=)", a)]


def collection_items(tok: str) -> list[str]:
    """Items of a literal collection: {"a","b"}, ["a"], arrayOf("a"), listOf(...), or a single token."""
    t = tok.strip()
    m = re.match(r"^(?:arrayOf|listOf|setOf|List\.of|Set\.of|Arrays\.asList)\s*(\()", t)
    if m:
        return split_args(balanced(t, m.start(1)))
    if t[:1] in "[{(":
        return split_args(balanced(t, 0))
    return [t]


def line_at(text: str, offset: int) -> int:
    """1-based line number of character `offset` in `text`."""
    return text.count("\n", 0, offset) + 1


_CONST_JVM = re.compile(
    r"""(?:static\s+final\s+String|final\s+String|const\s+val|val|String)\s+([A-Za-z_]\w*)\s*(?::\s*String\s*)?=\s*"([^"\n]*)\""""
)
_CONST_PY = re.compile(r"""^\s*([A-Za-z_]\w*)\s*(?::\s*str\s*)?=\s*['"]([^'"\n]+)['"]\s*$""", re.M)
_CONST_GO = re.compile(r"""\b([A-Za-z_]\w*)\s*(?:string\s*)?=\s*"([^"\n]+)\"""")
_CONST_JS = re.compile(r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*['"`]([^'"`\n]+)['"`]""")


def constants(path: str, text: str) -> dict[str, str]:
    """String constants defined in a source file (name -> value), using a per-language regex."""
    if path.endswith((".java", ".kt", ".scala", ".groovy", ".kts")):
        rx = _CONST_JVM
    elif path.endswith(".py"):
        rx = _CONST_PY
    elif path.endswith(".go"):
        rx = _CONST_GO
    else:
        rx = _CONST_JS
    return {k: v for k, v in rx.findall(text)}


def resolve_token(tok: str | None, consts: dict[str, str]) -> str | None:
    """Name a code token stands for: a string literal's value or a known constant's value.

    Dotted identifiers are looked up by their last segment; anything else gives None.
    """
    if tok is None:
        return None
    lit = literal(tok)
    if lit is not None:
        return lit
    t = tok.strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", t):
        return consts.get(t.rsplit(".", 1)[-1])
    return None


# --------------------------------------------------------------------------- env names

_ENV_KEYS = ("ENV", "ENVIRONMENT", "APP_ENV", "DEPLOY_ENV", "STAGE", "SPRING_PROFILES_ACTIVE")
_HELM_ENV = re.compile(r"\{\{-?\s*\.Values\.(?:global\.)?(?:env|environment|stage)\s*-?\}\}")
_JS_ENV = re.compile(r"\$\{\s*process\.env\.(\w+)\s*\}")
_LEFTOVER = re.compile(r"\$\{|\{\{|\{[A-Za-z_][\w.-]*\}|%\(\w+\)s|%s")


def normalize_name(raw: str, env, props: dict[str, Prop]) -> str | None:  # noqa: ANN001
    """Resolve env templating and ${property} references; None when unresolvable."""
    s = raw
    env_map: dict[str, str] = {}
    if env is not None:
        s = env.expand(s)
        s = _HELM_ENV.sub(env.name, s)
        for k in _ENV_KEYS:
            env_map[k] = env.name
            env_map[k.lower()] = env.name
        for k, v in env.vars.items():
            if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                env_map[str(k)] = str(v)
                env_map[str(k).upper()] = str(v)
    s = _JS_ENV.sub(lambda m: "${" + m.group(1) + "}", s)
    if "${" in s:
        r = resolve_value(s, props, env_map)
        if r is None:
            return None
        s = r
    if _LEFTOVER.search(s):
        return None
    s = s.strip()
    return s or None


# --------------------------------------------------------------------------- engine


class BrokerAdapter(Adapter):
    """Base for kafka / rabbitmq. Subclasses supply parsing and code extraction."""

    KINDS: ClassVar[tuple[str, ...]] = ()
    DECL_OPTION: ClassVar[str] = ""
    LABEL: ClassVar[str] = ""
    KEYWORDS: ClassVar[tuple[str, ...]] = ()
    DEFAULT_DECLS: ClassVar[list[str]] = []
    DEFAULT_IGNORE: ClassVar[list[str]] = []
    COMMON = {
        "code_paths": Opt(
            list,
            [
                "**/*.java",
                "**/*.kt",
                "**/*.scala",
                "**/*.groovy",
                "**/*.py",
                "**/*.js",
                "**/*.mjs",
                "**/*.cjs",
                "**/*.ts",
                "**/*.tsx",
                "**/*.go",
            ],
            "source files scanned for broker usage",
            item_type=str,
        ),
        "code_patterns": Opt(
            list, [], "extra regexes (one capture group = resource name)", item_type=str
        ),
        "config_files": Opt(
            list,
            DEFAULT_CONFIG_FILES,
            "Spring config used to resolve ${...} names and stream bindings",
            item_type=str,
        ),
        "report_unused": Opt(bool, True, "report declared resources nothing references"),
        "exclude_tests": Opt(bool, True, "ignore test sources"),
        "exclude": Opt(list, [], "extra path globs to ignore", item_type=str),
    }

    # -- hooks ---------------------------------------------------------------
    def parse_declarations(self, path: str, text: str, decl: Declarations) -> None:
        """Add the resources declared in one declaration file to `decl` (subclass hook)."""
        raise NotImplementedError

    def code_refs(self, path: str, text: str) -> list[Ref]:
        """Resource references found in one source file (subclass hook)."""
        raise NotImplementedError

    def config_refs(self, ckey: str, value: Any) -> list[tuple[str, str]]:
        """(kind, name) pairs referenced by one canonical Spring config key; none by default."""
        return []

    def validate_name(self, kind: str, name: str) -> str | None:
        """Why `name` is not a valid broker name, or None if valid (no rules by default)."""
        return None

    def extra_issues(
        self, ctx, env, head: Declarations, base: Declarations, names
    ) -> list[Issue]:  # noqa: ANN001
        """Adapter-specific issues for one environment; none by default."""
        return []

    def custom_kind(self) -> str:
        """Kind assigned to names captured by user `code_patterns` (the first of KINDS)."""
        return self.KINDS[0]

    # -- run -----------------------------------------------------------------
    def run(self, ctx: CheckContext) -> list[Finding]:
        """Compare declared resources with code/config references per environment.

        Reports parse errors, missing declarations, unresolved/invalid/undeclared names,
        declared resources removed while still used, and new declarations that are unused,
        invalid or colliding, plus adapter-specific issues; skips when nothing relevant changed.
        """
        o = self.options
        ws = ctx.workspace
        envs = list(ctx.environments) or [None]
        all_env_names = [e.name for e in ctx.project.environments]
        decl_excl = [*ctx.exclude, *o["exclude"]]
        code_excl = [*decl_excl, *(TEST_EXCLUDES if o["exclude_tests"] else [])]
        decl_globs = o[self.DECL_OPTION]
        code_globs = o["code_paths"]
        cfg_globs = o["config_files"]

        def decl_patterns(env) -> list[str]:  # noqa: ANN001
            """Declaration globs with {env} expanded for `env`, or replaced by `*` without one."""
            return [env.expand(p) if env else p.replace("{env}", "*") for p in decl_globs]

        all_decl_patterns = sorted({p for e in envs for p in decl_patterns(e)})
        touched = ws.changes.touched([*all_decl_patterns, *code_globs, *cfg_globs], decl_excl)
        if not touched and not ws.changes.full_scan:
            ctx.skipped = True
            ctx.summary = "No messaging changes"
            return []

        issues: list[Issue] = []
        parse_errors: set[str] = set()
        custom = [re.compile(p) for p in o["code_patterns"]]
        changed = changed_paths(ctx)

        # ---- Spring properties per environment (for ${...} resolution)
        def props_for(snapshot, env) -> dict[str, Prop]:  # noqa: ANN001
            """Merged Spring properties of all modules in `snapshot` for `env`'s profile."""
            loader = SpringLoader(snapshot, {})
            mods = discover_modules(snapshot.glob(cfg_globs, code_excl))
            out: dict[str, Prop] = {}
            for m in mods.values():
                out.update(loader.load(m, [env.name] if env else []).props)
            return out

        head_props = {e.name if e else None: props_for(ws.head, e) for e in envs}

        # ---- declarations
        def declarations(snapshot, env, report: bool) -> Declarations:  # noqa: ANN001
            """Parse `env`'s declaration files in `snapshot` and normalize their names.

            Unresolvable names go to `unresolved`; when `report` is set, files that fail to
            parse add a `parse-error` issue (once per file).
            """
            d = Declarations()
            files = snapshot.glob(decl_patterns(env), decl_excl)
            if env is not None:
                files = [f for f in files if not belongs_to_other_env(f, env.name, all_env_names)]
            props = head_props[env.name if env else None]
            for f in files:
                text = snapshot.read_text(f)
                if text is None:
                    continue
                raw = Declarations()
                try:
                    self.parse_declarations(f, text, raw)
                except Exception as exc:  # parse errors never abort the check
                    if report and f not in parse_errors:
                        parse_errors.add(f)
                        msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
                        issues.append(
                            Issue(
                                "parse-error",
                                Severity.MEDIUM,
                                f"{self.LABEL} could not be parsed",
                                action="Fix the file syntax",
                                detail=msg,
                                file=f,
                            )
                        )
                    continue
                d.files.append(f)
                for kind, names in raw.names.items():
                    for rawname, (file, line) in names.items():
                        n = normalize_name(rawname, env, props)
                        if n is None:
                            d.unresolved.append((kind, rawname, file, line))
                        else:
                            d.add(kind, n, file, line)
                for b in raw.bindings:
                    d.bindings.append(b)
            return d

        head_decl = {e.name if e else None: declarations(ws.head, e, True) for e in envs}
        base_decl = {e.name if e else None: declarations(ws.base, e, False) for e in envs}

        # ---- code references
        def refs_in(snapshot, path: str) -> list[Ref]:  # noqa: ANN001
            """References in one file: Spring config keys or code, plus custom pattern hits."""
            text = snapshot.read_text(path)
            if not text:
                return []
            out: list[Ref] = []
            if any(_glob(path, g) for g in cfg_globs):
                out.extend(self._config_file_refs(path, text))
            elif any(_glob(path, g) for g in code_globs):
                try:
                    out.extend(self.code_refs(path, text))
                except Exception as exc:  # never let one odd file break the check
                    ctx.log.debug("could not scan %s: %s", path, exc)
            for rx in custom:
                for m in rx.finditer(text):
                    if m.groups() and m.group(1):
                        out.append(
                            Ref(self.custom_kind(), m.group(1), path, line_at(text, m.start()))
                        )
            return out

        scan_files = candidate_files(
            ws.head,
            ws.head.glob([*code_globs, *cfg_globs], code_excl),
            self.KEYWORDS,
            [*o["code_patterns"]],
        )
        all_refs: list[Ref] = []
        for f in scan_files:
            all_refs.extend(refs_in(ws.head, f))

        new_refs: list[Ref] = []
        if ws.changes.full_scan:
            new_refs = list(all_refs)
        else:
            for c in ws.changes.touched([*code_globs, *cfg_globs], code_excl):
                if c.is_deleted:
                    continue
                head = (
                    [r for r in all_refs if r.file == c.path]
                    if c.path in scan_files
                    else refs_in(ws.head, c.path)
                )
                old = c.old_path or c.path
                base_keys = {(r.kind, r.raw, r.pattern, r.declares) for r in refs_in(ws.base, old)}
                new_refs.extend(
                    r for r in head if (r.kind, r.raw, r.pattern, r.declares) not in base_keys
                )

        any_decl_files = any(d.files for d in head_decl.values())
        decl_changed = any(
            p in changed for d in (*head_decl.values(), *base_decl.values()) for p in d.files
        )
        if not any_decl_files:
            usage = [r for r in new_refs if not r.declares]
            if usage:
                first = usage[0]
                issues.append(
                    Issue(
                        "no-declarations",
                        Severity.MEDIUM,
                        f"No {self.LABEL} declarations found",
                        action=f"Declare the {'/'.join(self.KINDS)}s in {self.LABEL} "
                        f"(searched: {', '.join(decl_globs)})",
                        detail=f"{len(usage)} new reference(s) in code, e.g. {first.raw!r}.",
                        file=first.file,
                        line=first.line,
                    )
                )
            findings = emit(ctx, issues)
            if not findings:
                ctx.skipped = not all_refs
                ctx.summary = f"No {self.LABEL} declarations found"
            return findings

        ignore = [*self.DEFAULT_IGNORE, *o["ignore"]]

        def ignored(name: str) -> bool:
            """True if `name` matches a default or configured ignore glob."""
            return any(fnmatch.fnmatchcase(name, p) for p in ignore)

        for env in envs:
            ename = env.name if env else None
            props = head_props[ename]
            hd, bd = head_decl[ename], base_decl[ename]

            def resolve(r: Ref) -> str | None:
                """Reference name resolved for the current environment, or None."""
                return normalize_name(r.raw, env, props)

            code_declared: dict[str, set[str]] = {}
            used: dict[str, dict[str, Ref]] = {}
            patterns: list[tuple[re.Pattern[str], Ref]] = []
            for r in all_refs:
                if r.pattern:
                    try:
                        patterns.append((re.compile(r.raw), r))
                    except re.error:
                        pass
                    continue
                n = resolve(r)
                if n is None:
                    continue
                if r.declares:
                    code_declared.setdefault(r.kind, set()).add(n)
                else:
                    used.setdefault(r.kind, {}).setdefault(n, r)

            def declared(kind: str, name: str) -> bool:
                """True if `name` is declared in head declaration files or created by code."""
                return name in hd.of(kind) or name in code_declared.get(kind, set())

            if not hd.files:
                if any(not r.declares for r in new_refs):
                    issues.append(
                        Issue(
                            "no-declarations",
                            Severity.MEDIUM,
                            f"No {self.LABEL} for {{envs}}",
                            action=f"Add {self.LABEL} for the environment",
                            detail="Other environments have declarations.",
                            env=ename,
                        )
                    )
                continue

            # unresolved names in declarations
            for kind, rawname, file, line in hd.unresolved:
                issues.append(
                    Issue(
                        f"unresolved-{kind}",
                        Severity.INFO,
                        f"Cannot resolve {kind} name {rawname!r}",
                        action="Check the name renders correctly for the environment",
                        file=file,
                        line=line,
                        subject=rawname,
                        env=ename,
                    )
                )

            # new references in code
            for r in new_refs:
                if r.pattern:
                    try:
                        rx = re.compile(r.raw)
                        matches = [n for n in hd.of(r.kind) if rx.fullmatch(n)]
                    except re.error:
                        matches = []
                    issues.append(
                        Issue(
                            f"{r.kind}-pattern",
                            Severity.INFO,
                            f"Subscribes by pattern {r.raw!r}",
                            action=(
                                "None"
                                if matches
                                else f"Check a declared {r.kind} matches the pattern"
                            ),
                            detail=f"Matches {len(matches)} declared {r.kind}(s)"
                            + (f": {', '.join(sorted(matches)[:10])}" if matches else ""),
                            file=r.file,
                            line=r.line,
                            subject=r.raw,
                            env=ename,
                        )
                    )
                    continue
                n = resolve(r)
                if n is None:
                    issues.append(
                        Issue(
                            f"unresolved-{r.kind}",
                            Severity.INFO,
                            f"Cannot resolve {r.kind} name {r.raw!r}",
                            action=f"Verify the {r.kind} exists in {self.LABEL} for {{envs}}",
                            detail="The name uses a placeholder or variable the agent could not resolve.",
                            file=r.file,
                            line=r.line,
                            subject=r.raw,
                            env=ename,
                        )
                    )
                    continue
                if ignored(n):
                    continue
                err = self.validate_name(r.kind, n)
                if err:
                    issues.append(
                        Issue(
                            f"invalid-{r.kind}-name",
                            Severity.MEDIUM,
                            f"Invalid {r.kind} name {n!r}",
                            action=f"Rename the {r.kind}",
                            detail=err,
                            file=r.file,
                            line=r.line,
                            subject=n,
                            env=ename,
                        )
                    )
                    continue
                if r.declares or declared(r.kind, n):
                    continue
                sev = self.undeclared_severity(r.kind)
                issues.append(
                    Issue(
                        f"undeclared-{r.kind}",
                        sev,
                        f"{r.kind.capitalize()} {n} missing from {self.LABEL}",
                        action=f"Add {r.kind} {n} to {self.LABEL} for {{envs}}",
                        detail=f"Used in code but not declared in {', '.join(hd.files)}.",
                        file=r.file,
                        line=r.line,
                        subject=n,
                        env=ename,
                    )
                )

            # declared resources removed while still in use
            for kind in self.KINDS:
                removed = set(bd.of(kind)) - set(hd.of(kind)) - code_declared.get(kind, set())
                for n in sorted(removed):
                    ref = used.get(kind, {}).get(n)
                    pat = next((p for p, _ in patterns if p.fullmatch(n)), None)
                    if ref is None and pat is None:
                        continue
                    where = ref or next(r for p, r in patterns if p is pat)
                    issues.append(
                        Issue(
                            f"removed-{kind}-in-use",
                            Severity.HIGH,
                            f"{kind.capitalize()} {n} removed from {self.LABEL} but still used",
                            action=f"Keep {kind} {n} declared until no code uses it",
                            detail=f"Removed from {bd.of(kind)[n][0]}; referenced at {where.file}:{where.line}.",
                            file=where.file,
                            line=where.line,
                            subject=n,
                            env=ename,
                        )
                    )

            # newly declared but unused / invalid / colliding
            for kind in self.KINDS:
                new_decl = set(hd.of(kind)) - (set() if ws.changes.full_scan else set(bd.of(kind)))
                for n in sorted(new_decl):
                    file, line = hd.of(kind)[n]
                    if ignored(n):
                        continue
                    err = self.validate_name(kind, n)
                    if err:
                        issues.append(
                            Issue(
                                f"invalid-{kind}-name",
                                Severity.MEDIUM,
                                f"Invalid {kind} name {n!r}",
                                action=f"Rename the {kind}",
                                detail=err,
                                file=file,
                                line=line,
                                subject=n,
                                env=ename,
                            )
                        )
                    coll = self.collision(kind, n, set(hd.of(kind)))
                    if coll:
                        issues.append(
                            Issue(
                                f"{kind}-name-collision",
                                Severity.MEDIUM,
                                f"{kind.capitalize()} {n} collides with {coll}",
                                action=f"Use either '.' or '_' consistently in {kind} names",
                                detail="Kafka metric names treat '.' and '_' the same; the topics collide.",
                                file=file,
                                line=line,
                                subject=n,
                                env=ename,
                            )
                        )
                    if (
                        o["report_unused"]
                        and n not in used.get(kind, {})
                        and not any(p.fullmatch(n) for p, _ in patterns)
                    ):
                        unresolved_refs = sum(
                            1 for r in all_refs if r.kind == kind and resolve(r) is None
                        )
                        issues.append(
                            Issue(
                                f"unused-{kind}",
                                Severity.LOW,
                                f"{kind.capitalize()} {n} declared but unused",
                                action=f"Remove {kind} {n} from {self.LABEL} if nothing uses it",
                                detail=(
                                    f"{unresolved_refs} reference(s) could not be resolved and may use it."
                                    if unresolved_refs
                                    else ""
                                ),
                                file=file,
                                line=line,
                                subject=n,
                                env=ename,
                            )
                        )

            issues.extend(
                self.extra_issues(
                    ctx,
                    env,
                    hd,
                    bd,
                    {k: set(hd.of(k)) | code_declared.get(k, set()) for k in self.KINDS},
                )
            )

        findings = emit(ctx, issues)
        if not any(f.severity > Severity.INFO for f in findings):
            label = self.LABEL
            files = sorted({f for d in head_decl.values() for f in d.files})
            if len(files) == 1:
                label = files[0].rsplit("/", 1)[-1]
            ctx.summary = self.ok_summary(label)
        if not decl_changed and not new_refs and not findings:
            ctx.summary = ctx.summary or "No messaging changes"
        return findings

    def undeclared_severity(self, kind: str) -> Severity:
        """Severity of an `undeclared-<kind>` finding (HIGH by default)."""
        return Severity.HIGH

    def collision(self, kind: str, name: str, names: set[str]) -> str | None:
        """Another declared name that `name` collides with, or None (no rule by default)."""
        return None

    def ok_summary(self, label: str) -> str:
        """Check summary when nothing above INFO was found."""
        return f"Names match {label}"

    def _config_file_refs(self, path: str, text: str) -> list[Ref]:
        """References from a Spring config file via `config_refs`; empty if it fails to parse."""
        out: list[Ref] = []
        try:
            docs = parse_spring_file(path, text)
        except ValueError:
            return out
        for d in docs:
            for k, v, line in d.props:
                for kind, raw in self.config_refs(canon(k), v):
                    out.append(Ref(kind, raw, path, line or 1))
        return out


def _glob(path: str, pattern: str) -> bool:
    """True if `path` matches the glob `pattern`."""
    from ...util.paths import glob_match

    return glob_match(pattern, path)


def candidate_files(
    snapshot, files: list[str], keywords: tuple[str, ...], extra: list[str]
) -> list[str]:  # noqa: ANN001
    """Narrow files to those mentioning a keyword (uses `git grep` for committed snapshots)."""
    if not files or not keywords or extra:
        return files
    git, sha = getattr(snapshot, "git", None), getattr(snapshot, "sha", None)
    if git is None or sha is None:
        return files
    args = ["grep", "-l", "-I", "-i", "-F"]
    for k in keywords:
        args += ["-e", k]
    args += [sha, "--"]
    try:
        proc = git.run(*args, check=False)
    except Exception:
        return files
    if proc.returncode not in (0, 1):
        return files
    hits = set()
    prefix = f"{sha}:"
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        hits.add(line[len(prefix) :] if line.startswith(prefix) else line)
    return [f for f in files if f in hits]
