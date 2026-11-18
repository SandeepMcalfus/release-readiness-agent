"""spring adapter: application[-profile].{yml,yaml,properties} + ${...} references.

Also exports the Spring property loader used by the messaging check to resolve
`${kafka.topics.orders}`-style topic names.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

from ...models import Finding, Severity
from ...util.yamlutil import flatten, load_documents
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
    env_var_names_from_yaml,
    iter_placeholders,
    key_ignored,
    no_environments,
    parse_dotenv,
    yaml_key_line,
)

SPRING_BASE_NAMES = ("application", "bootstrap")
SPRING_EXTS = (".yml", ".yaml", ".properties")
DEFAULT_CONFIG_FILES = [
    f"**/{b}{suffix}{e}" for b in SPRING_BASE_NAMES for suffix in ("", "-*") for e in SPRING_EXTS
]
BUILTIN_IGNORES = [
    "random.*",
    "java.*",
    "user.*",
    "os.*",
    "file.separator",
    "line.separator",
    "path.separator",
    "hostname",
    "home",
    "path",
    "pwd",
    "local.*",
]


# --------------------------------------------------------------------------- parsing


def canon(key: str) -> str:
    """Spring relaxed-binding canonical form: lower-case, no '-'/'_', [n] -> .n"""
    k = re.sub(r"\[(\d+)\]", r".\1", key.strip().lower())
    return k.replace("-", "").replace("_", "")


def env_var_to_canon(name: str) -> str:
    """Canonical property key an env var binds to (MY_APP_URL -> my.app.url)."""
    return canon(name.lower().replace("_", "."))


def canon_to_env_var(key: str) -> str:
    """Env var name that would set a property (my-app.urls[0] -> MYAPP_URLS_0)."""
    return re.sub(r"[.\[\]]+", "_", key.replace("-", "")).strip("_").upper()


@dataclass
class SpringDoc:
    """One document of a Spring config file: its properties and profile activation, if any."""

    file: str
    props: list[tuple[str, Any, int | None]]  # key, value, line
    activation: Any = None


@dataclass
class Prop:
    """A resolved property: original key, value and where it was defined."""

    key: str
    value: Any
    file: str
    line: int | None


@dataclass
class Placeholder:
    """A `${key:default}` reference found in a property value."""

    key: str
    default: str | None
    file: str
    line: int | None
    owner: str  # property the placeholder appears in


@dataclass
class SpringModule:
    """A directory's application/bootstrap config files: base files and per-profile files."""

    dir: str
    base: list[str] = field(default_factory=list)  # application.yml, ...
    profiles: dict[str, list[str]] = field(default_factory=dict)  # profile -> files


def _ordered(files: list[str]) -> list[str]:
    """Sort config files in load order, so later files override earlier ones."""
    # yml before properties so properties win (Spring precedence); bootstrap before application.
    def key(f: str) -> tuple[int, int]:
        """Sort key: bootstrap first, then YAML before .properties."""
        b = posixpath.basename(f)
        return (0 if b.startswith("bootstrap") else 1, 1 if f.endswith(".properties") else 0)

    return sorted(files, key=key)


def discover_modules(files: list[str]) -> dict[str, SpringModule]:
    """Group application/bootstrap[-profile] config files into modules keyed by directory."""
    mods: dict[str, SpringModule] = {}
    for f in files:
        base = posixpath.basename(f)
        stem, ext = posixpath.splitext(base)
        if ext not in SPRING_EXTS:
            continue
        for b in SPRING_BASE_NAMES:
            if stem == b:
                mods.setdefault(dirname(f), SpringModule(dirname(f))).base.append(f)
            elif stem.startswith(b + "-") and len(stem) > len(b) + 1:
                prof = stem[len(b) + 1 :]
                m = mods.setdefault(dirname(f), SpringModule(dirname(f)))
                m.profiles.setdefault(prof, []).append(f)
    for m in mods.values():
        m.base = _ordered(m.base)
        for p in m.profiles:
            m.profiles[p] = _ordered(m.profiles[p])
    return mods


def parse_properties(text: str) -> list[list[tuple[str, str, int]]]:
    """Parse a .properties file into documents of (key, value, line).

    Handles `#---`/`!---` document separators, comments, line continuations and escapes.
    """
    docs: list[list[tuple[str, str, int]]] = [[]]
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        line = lines[i]
        i += 1
        stripped = line.strip()
        if stripped in ("#---", "!---"):
            docs.append([])
            continue
        if not stripped or stripped[0] in "#!":
            continue
        logical = stripped
        while _continues(logical) and i < len(lines):
            logical = logical[:-1] + lines[i].lstrip()
            i += 1
        m = re.match(r"((?:\\.|[^=:\s\\])+)\s*(?:[=:]\s*|\s+|$)(.*)$", logical)
        if not m:
            continue
        key = re.sub(r"\\(.)", r"\1", m.group(1))
        val = m.group(2).strip()
        docs[-1].append((key, val, start + 1))
    return docs


def _continues(s: str) -> bool:
    """True if the line ends in an odd number of backslashes (a line continuation)."""
    n = len(s) - len(s.rstrip("\\"))
    return n % 2 == 1


def parse_spring_file(path: str, text: str) -> list[SpringDoc]:
    """Raises ValueError on unparseable content."""
    out: list[SpringDoc] = []
    if path.endswith(".properties"):
        for doc in parse_properties(text):
            props = [(k, v, ln) for k, v, ln in doc]
            out.append(SpringDoc(path, props, _activation({canon(k): v for k, v, _ in props})))
        return out
    try:
        docs = load_documents(text)
    except Exception as exc:
        raise ValueError(str(exc).splitlines()[0] if str(exc) else type(exc).__name__) from exc
    for d in docs:
        if not isinstance(d, dict):
            raise ValueError(f"expected a mapping, got {type(d).__name__}")
        flat = flatten(d, list_index=True)
        props = [(k, v, yaml_key_line(text, k)) for k, v in flat.items() if k]
        out.append(SpringDoc(path, props, _activation({canon(k): v for k, v, _ in props}, d)))
    return out


def _activation(cflat: dict[str, Any], raw: dict | None = None) -> Any:
    """Profile expression a document is activated on, or None if it always applies.

    Reads spring.config.activate.on-profile, falling back to legacy `spring.profiles`.
    """
    if "spring.config.activate.onprofile" in cflat:
        return cflat["spring.config.activate.onprofile"]
    # legacy `spring.profiles: prod` (but not the spring.profiles.* sub-keys)
    if raw is not None:
        sp = raw.get("spring")
        if isinstance(sp, dict) and isinstance(sp.get("profiles"), (str, list)):
            return sp["profiles"]
        if isinstance(raw.get("spring.profiles"), (str, list)):
            return raw["spring.profiles"]
    elif "spring.profiles" in cflat:
        return cflat["spring.profiles"]
    return None


def profile_matches(expr: Any, active: list[str]) -> bool:
    """True if a profile expression (a list, `|`/`,` alternatives, `&`, `!`) matches active."""
    if expr is None:
        return True
    if isinstance(expr, list):
        return any(profile_matches(x, active) for x in expr)
    s = str(expr).strip().strip("()")
    for alt in re.split(r"\s*[|,]\s*", s):
        parts = [p.strip().strip("()") for p in alt.split("&") if p.strip()]
        ok = True
        for p in parts:
            if p.startswith("!"):
                ok = ok and p[1:].strip() not in active
            else:
                ok = ok and p in active
        if parts and ok:
            return True
    return False


def _as_list(v: Any) -> list[str]:
    """Non-empty stripped strings from a list or a comma-separated value."""
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v).split(",") if x.strip()]


@dataclass
class LoadedConfig:
    """Effective config of a module for a profile list: properties and ${...} references."""

    props: dict[str, Prop] = field(default_factory=dict)  # canonical -> Prop
    placeholders: dict[str, Placeholder] = field(default_factory=dict)  # key -> first occurrence
    profiles: list[str] = field(default_factory=list)
    profile_files: list[str] = field(default_factory=list)


class SpringLoader:
    """Caches parsed files per snapshot; resolves active config per profile list."""

    def __init__(self, snapshot, errors: dict[str, str] | None = None):  # noqa: ANN001
        """Read from snapshot; parse errors are recorded into errors (path -> message)."""
        self.snapshot = snapshot
        self.errors = errors if errors is not None else {}
        self._docs: dict[str, list[SpringDoc]] = {}

    def docs(self, path: str) -> list[SpringDoc]:
        """Parsed documents of a file (cached); [] if it is missing or fails to parse."""
        if path not in self._docs:
            text = self.snapshot.read_text(path)
            if text is None:
                self._docs[path] = []
            else:
                try:
                    self._docs[path] = parse_spring_file(path, text)
                except ValueError as exc:
                    self.errors.setdefault(path, str(exc))
                    self._docs[path] = []
        return self._docs[path]

    def active_profiles(self, mod: SpringModule, profiles: list[str]) -> list[str]:
        """Expand profiles with spring.profiles.include and spring.profiles.group.* entries.

        Only unconditional documents of the module's base files are consulted.
        """
        groups: dict[str, list[str]] = {}
        includes: list[str] = []
        for f in mod.base:
            for d in self.docs(f):
                if d.activation is not None:
                    continue
                for k, v, _ in d.props:
                    ck = canon(k)
                    if ck.startswith("spring.profiles.group."):
                        g = ck[len("spring.profiles.group.") :]
                        g = re.sub(r"\.\d+$", "", g)
                        groups.setdefault(g, []).extend(_as_list(v))
                    elif re.fullmatch(r"spring\.profiles\.include(\.\d+)?", ck):
                        includes.extend(_as_list(v))
        out: list[str] = []

        def add(p: str, depth: int = 0) -> None:
            """Append profile p once, then recursively the members of its group."""
            if p in out or depth > 10:
                return
            out.append(p)
            for g_name, members in groups.items():
                if canon(g_name) == canon(p):
                    for mbr in members:
                        add(mbr, depth + 1)

        for p in [*includes, *profiles]:
            add(p)
        return out

    def load(self, mod: SpringModule, profiles: list[str]) -> LoadedConfig:
        """Effective config for the profiles: base then profile files, later keys winning.

        Documents whose activation does not match are skipped; ${...} refs are recorded.
        """
        active = self.active_profiles(mod, profiles)
        lc = LoadedConfig(profiles=active)
        files = list(mod.base)
        for p in active:
            pf = mod.profiles.get(p, [])
            files.extend(pf)
            lc.profile_files.extend(pf)
        for f in files:
            for d in self.docs(f):
                if not profile_matches(d.activation, active):
                    continue
                for k, v, line in d.props:
                    lc.props[canon(k)] = Prop(k, v, f, line)
                    if isinstance(v, str):
                        for key, default, _, _ in iter_placeholders(v):
                            lc.placeholders.setdefault(
                                key if default is None else f"{key}:{default}",
                                Placeholder(key, default, f, line, k),
                            )
        return lc


def is_defined(key: str, props: dict[str, Prop], env_vars: set[str]) -> bool:
    """True if a key is set by an env var, a property (relaxed binding) or a child property."""
    ck = canon(key)
    if key.upper() in env_vars or canon_to_env_var(key) in env_vars:
        return True
    if ck in props or env_var_to_canon(key) in props:
        return True
    pref = ck + "."
    return any(k.startswith(pref) for k in props)


def resolve_value(
    value: Any, props: dict[str, Prop], env_vars: dict[str, str] | None = None, depth: int = 0
) -> str | None:
    """Resolve ${...} placeholders. Returns None when something cannot be resolved."""
    if value is None:
        return None
    s = str(value)
    if depth > 10:
        return None
    out, last = [], 0
    for key, default, start, end in iter_placeholders(s):
        out.append(s[last:start])
        last = end
        rep: str | None = None
        if env_vars and key in env_vars:
            rep = env_vars[key]
        elif canon(key) in props:
            rep = resolve_value(props[canon(key)].value, props, env_vars, depth + 1)
        if rep is None and default is not None:
            rep = resolve_value(default, props, env_vars, depth + 1)
        if rep is None:
            return None
        out.append(rep)
    out.append(s[last:])
    return "".join(out)


# --------------------------------------------------------------------------- code refs

_VALUE_ANN = re.compile(
    r'@(?:field:|get:|set:|param:)?Value\(\s*(?:value\s*=\s*)?"((?:[^"\\]|\\.)*)"'
)
_GET_PROP = re.compile(r'\.\s*get(Required)?Property\(\s*"([^"]+)"\s*(,)?')
_CONF_PROPS = re.compile(r'@ConfigurationProperties\(\s*(?:(?:prefix|value)\s*=\s*)?"([^"]+)"')


@dataclass
class CodeRef:
    """A property key read in code; kind "prefix" is a @ConfigurationProperties prefix."""

    key: str
    has_default: bool
    file: str
    line: int
    kind: str = "value"  # value | prefix


def code_refs(path: str, text: str | None) -> list[CodeRef]:
    """Property keys read via @Value, get[Required]Property and @ConfigurationProperties.

    getProperty with a second argument counts as having a default; getRequiredProperty never.
    """
    if not text:
        return []
    out: list[CodeRef] = []
    for m in _VALUE_ANN.finditer(text):
        s = m.group(1).replace("\\$", "$")
        line = text.count("\n", 0, m.start()) + 1
        for key, default, _, _ in iter_placeholders(s):
            out.append(CodeRef(key, default is not None, path, line))
    for m in _GET_PROP.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(CodeRef(m.group(2), bool(m.group(3)) and not m.group(1), path, line))
    for m in _CONF_PROPS.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(CodeRef(m.group(1), False, path, line, "prefix"))
    return out


def collect_env_vars(snapshot, files: list[str]) -> set[str]:  # noqa: ANN001
    """Upper-cased env var names declared in YAML/JSON manifests or dotenv files."""
    out: set[str] = set()
    for f in files:
        t = snapshot.read_text(f)
        if not t:
            continue
        if f.endswith((".yaml", ".yml", ".json")):
            try:
                for d in load_documents(t):
                    env_var_names_from_yaml(d, out)
            except Exception:
                continue
        else:
            out.update(parse_dotenv(t))
    return {x.upper() for x in out}


# --------------------------------------------------------------------------- adapter


@ConfigCheck.adapter("spring")
class SpringAdapter(Adapter):
    """`spring` adapter: Spring Boot config per environment's profiles plus code references."""

    OPTIONS = {
        "config_files": Opt(
            list, DEFAULT_CONFIG_FILES, "Spring config files (base + profile)", item_type=str
        ),
        "profiles": Opt(
            dict, {}, "environment -> list of active Spring profiles (default: [env name])"
        ),
        "code_paths": Opt(
            list,
            ["**/*.java", "**/*.kt", "**/*.groovy", "**/*.scala"],
            "source files scanned for @Value / getProperty / @ConfigurationProperties",
            item_type=str,
        ),
        "env_var_sources": Opt(
            list,
            [
                "**/values.yaml",
                "**/values-{env}.yaml",
                "**/values.{env}.yaml",
                "**/*deployment*.yaml",
                "**/*deployment*.yml",
                "**/*configmap*.yaml",
                "**/*configmap*.yml",
                "**/.env",
                "**/.env.{env}",
            ],
            "files declaring environment variables per environment ({env} expanded)",
            item_type=str,
        ),
        "placeholders": Opt(
            list, PLACEHOLDERS, "values meaning 'must be overridden'", item_type=str
        ),
        "null_is_placeholder": Opt(bool, True, "treat empty values as placeholders"),
        "ignore_keys": Opt(list, [], "key globs to ignore (case-insensitive)", item_type=str),
        "report_drift": Opt(
            bool, True, "report keys added for one profile but missing for another"
        ),
        "exclude": Opt(
            list, ["**/src/test/**", "**/src/it/**"], "path globs to ignore", item_type=str
        ),
    }

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Load each module's config per environment and compare head against base.

        Reports unresolved-placeholder, placeholder-not-overridden, env-file-missing,
        env-drift, properties-prefix-undefined and parse-error; env vars count as defined.
        """
        o = self.options
        if not ctx.environments:
            return no_environments(ctx)
        ws = ctx.workspace
        excl = [*ctx.exclude, *o["exclude"]]
        ignore = [*BUILTIN_IGNORES, *o["ignore_keys"]]
        is_ph = PlaceholderMatcher(o["placeholders"], o["null_is_placeholder"])
        all_env_names = [e.name for e in ctx.project.environments] or [
            e.name for e in ctx.environments
        ]

        head_cfg_files = ws.head.glob(o["config_files"], excl)
        base_cfg_files = ws.base.glob(o["config_files"], excl)
        mods_head = discover_modules(head_cfg_files)
        mods_base = discover_modules(base_cfg_files)
        if not mods_head:
            ctx.skipped = True
            ctx.summary = "No Spring config files found"
            return []

        changed = changed_paths(ctx)
        code_changes = [
            c
            for c in ws.changes.touched(o["code_paths"], [*excl, *TEST_EXCLUDES])
            if not c.is_deleted
        ]
        cfg_changed = any(p in set(head_cfg_files) | set(base_cfg_files) for p in changed)
        env_src_patterns = [env.expand(p) for env in ctx.environments for p in o["env_var_sources"]]
        env_src_changed = bool(ws.changes.touched(env_src_patterns, excl))
        if not (cfg_changed or code_changes or env_src_changed):
            ctx.skipped = True
            ctx.summary = "No Spring config or code changes"
            return []

        head_errors: dict[str, str] = {}
        head_loader = SpringLoader(ws.head, head_errors)
        base_loader = SpringLoader(ws.base, {})
        issues: list[Issue] = []

        env_vars: dict[str, set[str]] = {}
        for env in ctx.environments:
            files = [
                f
                for f in ws.head.glob([env.expand(p) for p in o["env_var_sources"]], excl)
                if not belongs_to_other_env(f, env.name, all_env_names)
            ]
            env_vars[env.name] = collect_env_vars(ws.head, files)

        def profiles_for(env) -> list[str]:  # noqa: ANN001
            """Spring profiles for env: `profiles` option, then env var `profiles`, else name."""
            p = o["profiles"].get(env.name)
            if p is None:
                p = env.vars.get("profiles")
            return _as_list(p) if p is not None else [env.name]

        loaded_head: dict[tuple[str, str], LoadedConfig] = {}
        for mdir, mod in mods_head.items():
            bmod = mods_base.get(mdir, SpringModule(mdir))
            mod_relevant = (
                any(
                    p in changed
                    for p in [
                        *mod.base,
                        *bmod.base,
                        *[f for fl in mod.profiles.values() for f in fl],
                        *[f for fl in bmod.profiles.values() for f in fl],
                    ]
                )
                or env_src_changed
            )
            for env in ctx.environments:
                prof = profiles_for(env)
                lh = head_loader.load(mod, prof)
                loaded_head[(mdir, env.name)] = lh
                if not mod_relevant:
                    continue
                lb = base_loader.load(bmod, prof)
                # unresolved ${...} placeholders newly introduced into active config
                for pkey, ph in lh.placeholders.items():
                    if ph.default is not None or key_ignored(ph.key, ignore):
                        continue
                    if is_defined(ph.key, lh.props, env_vars[env.name]):
                        continue
                    if pkey in lb.placeholders and not is_defined(
                        ph.key, lb.props, env_vars[env.name]
                    ):
                        continue  # was already unresolved before this change
                    issues.append(
                        Issue(
                            "unresolved-placeholder",
                            Severity.MEDIUM,
                            f"New key {ph.key} missing in {{envs}}",
                            action=f"Add key to environment config (property or env var {canon_to_env_var(ph.key)})",
                            detail=f"${{{ph.key}}} is used by {ph.owner} without a default and is not "
                            "defined for the environment.",
                            file=ph.file,
                            line=ph.line,
                            subject=ph.key,
                            env=env.name,
                        )
                    )
                # new keys whose value is a placeholder (CHANGE_ME, empty, ...)
                for ck, prop in lh.props.items():
                    if key_ignored(prop.key, ignore) or not is_ph(prop.value):
                        continue
                    if isinstance(prop.value, str) and "${" in prop.value:
                        continue
                    old = lb.props.get(ck)
                    if old is not None and is_ph(old.value):
                        continue
                    if canon_to_env_var(prop.key) in env_vars[env.name]:
                        continue  # overridden by an environment variable
                    issues.append(
                        Issue(
                            "placeholder-not-overridden",
                            Severity.MEDIUM,
                            f"New key {prop.key} missing in {{envs}}",
                            action=f"Add key to environment config (application-{prof[0]} or env var "
                            f"{canon_to_env_var(prop.key)})",
                            detail=f"Value is a placeholder ({prop.value!r}).",
                            file=prop.file,
                            line=prop.line,
                            subject=prop.key,
                            env=env.name,
                        )
                    )

            if not mod_relevant:
                continue
            # profile file missing for some environments
            have = [
                e.name
                for e in ctx.environments
                if any(mod.profiles.get(p) for p in profiles_for(e))
            ]
            if have and len(have) < len(ctx.environments):
                for e in ctx.environments:
                    if e.name not in have:
                        issues.append(
                            Issue(
                                "env-file-missing",
                                Severity.LOW,
                                f"No Spring profile config for {{envs}} in {mdir or '.'}",
                                action=f"Add application-{profiles_for(e)[0]}.yml if the environment "
                                "needs overrides",
                                detail=f"Other environments have one: {', '.join(have)}",
                                file=mod.base[0] if mod.base else None,
                                subject=mdir or ".",
                                env=e.name,
                            )
                        )
            # drift: key added to one environment's profile config only
            if o["report_drift"]:
                base_only = head_loader.load(SpringModule(mdir, mod.base, {}), [])
                for a in ctx.environments:
                    la = loaded_head[(mdir, a.name)]
                    lba = base_loader.load(bmod, profiles_for(a))
                    for ck, prop in la.props.items():
                        if ck in lba.props or ck in base_only.props or prop.file in mod.base:
                            continue
                        if key_ignored(prop.key, ignore) or ck.startswith("spring.config.activate"):
                            continue
                        for b in ctx.environments:
                            if b.name == a.name or b.name not in have:
                                continue
                            lb_ = loaded_head[(mdir, b.name)]
                            if is_defined(prop.key, lb_.props, env_vars[b.name]):
                                continue
                            issues.append(
                                Issue(
                                    "env-drift",
                                    Severity.MEDIUM,
                                    f"Key {prop.key} added for {a.name} but missing in {{envs}}",
                                    action="Add key to environment config for the listed environments "
                                    "or to the base application config",
                                    file=prop.file,
                                    line=prop.line,
                                    subject=prop.key,
                                    env=b.name,
                                )
                            )

        # code references
        for ch in code_changes:
            head_refs = code_refs(ch.path, ws.head.read_text(ch.path))
            base_refs = {
                (r.key, r.kind)
                for r in code_refs(
                    ch.old_path or ch.path, ws.base.read_text(ch.old_path or ch.path)
                )
            }
            mdir = _module_for(ch.path, list(mods_head))
            for r in head_refs:
                if (r.key, r.kind) in base_refs or r.has_default or key_ignored(r.key, ignore):
                    continue
                for env in ctx.environments:
                    if mdir is not None:
                        props = loaded_head[(mdir, env.name)].props
                    else:
                        props = {}
                        for md in mods_head:
                            props.update(loaded_head[(md, env.name)].props)
                    if r.kind == "prefix":
                        pref = canon(r.key) + "."
                        evp = canon_to_env_var(r.key) + "_"
                        if any(k.startswith(pref) for k in props) or any(
                            v.startswith(evp) for v in env_vars[env.name]
                        ):
                            continue
                        issues.append(
                            Issue(
                                "properties-prefix-undefined",
                                Severity.LOW,
                                f"No properties under {r.key} for {{envs}}",
                                action=f"Add {r.key}.* keys to environment config if the bean needs them",
                                file=r.file,
                                line=r.line,
                                subject=r.key,
                                env=env.name,
                            )
                        )
                    elif not is_defined(r.key, props, env_vars[env.name]):
                        issues.append(
                            Issue(
                                "unresolved-placeholder",
                                Severity.MEDIUM,
                                f"New key {r.key} missing in {{envs}}",
                                action=f"Add key to environment config (property or env var "
                                f"{canon_to_env_var(r.key)}) or give it a default",
                                detail="Referenced in code without a default; startup fails if unresolved.",
                                file=r.file,
                                line=r.line,
                                subject=r.key,
                                env=env.name,
                            )
                        )

        for path, err in sorted(head_errors.items()):
            issues.append(
                Issue(
                    "parse-error",
                    Severity.MEDIUM,
                    "Spring config file could not be parsed",
                    action="Fix the file syntax",
                    detail=err,
                    file=path,
                )
            )
        findings = emit(ctx, issues)
        if not findings:
            ctx.summary = (
                f"Spring config complete for {', '.join(e.name for e in ctx.environments)}"
            )
        return findings


def _module_for(path: str, mod_dirs: list[str]) -> str | None:
    """Pick the Spring module whose project root contains the source file."""
    best, best_len = None, -1
    for d in mod_dirs:
        root = re.sub(r"(^|/)src/main/resources(/config)?$", "", d)
        root = re.sub(r"(^|/)(resources|config)$", "", root)
        if root == "" or path.startswith(root + "/"):
            if len(root) > best_len:
                best, best_len = d, len(root)
    return best
