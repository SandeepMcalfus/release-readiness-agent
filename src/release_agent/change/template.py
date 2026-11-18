"""Change template loading and validation.

Template schema (YAML)::

    id: TS-4109                          # required; used for branch / commit / PR defaults
    title: Partition audit tables        # required
    description: |                       # optional; default PR body
      Why this change exists.
    branch: "release-agent/{{ id | kebab }}"      # default shown; templated per repo
    base_branch: main                    # default: each repo's default branch
    commit_message: "{{ id }}: {{ title }}"       # default shown
    commit_no_verify: false              # pass --no-verify to git commit (skips hooks)
    pr:
      title: "{{ id }}: {{ title }}"
      body: "{{ description }}"
      labels: [release-agent]
      draft: false
      reviewers: [alice, org/team]
    host: {kind: github, api_url: https://ghe.example.com/api/v3}   # optional override
    variables: {ticket: TS-4109}         # global variables
    targets:                             # or targets_file: repos.txt (one URL/path per line) / repos.yaml
      - repo: git@github.com:acme/orders.git
        vars: {table: order_audit}
      - path: ../payments                # local clone; relative to this template file
        name: payments
        base_branch: develop
    detect:                              # extra per-repo facts (builtins: db, migration_tool, ...)
      java_version: {files: "pom.xml", regex: "<java.version>([^<]+)<", group: 1, default: "17"}
    on_risk: open_draft                  # open_draft | open | skip — when check mode hits the gate
    allow_commands: false                # must be true for `run` steps
    steps:
      - action: create_file
        path: "{{ liquibase_dir }}/{{ id | lower }}-audit-partition.xml"
        content_file: templates/audit-partition.{{ db }}.xml   # relative to this template
        when: {db: [postgres, mysql, oracle]}
      - action: liquibase_include
        file: "{{ liquibase_dir }}/{{ id | lower }}-audit-partition.xml"

Step actions and their parameters (every step also accepts `name`, `when`, `unless`,
`optional` (failure is a warning) and `raw` (do not template content/text)):

    create_file      path, content | content_file, overwrite=false
    replace          files (glob or list), pattern (regex), replacement, count=0 (all),
                     required=false, flags=[ignorecase, dotall] (multiline is always on)
    insert_after     file, anchor (regex), text, once=true, all=false, required=true
    insert_before    file, anchor (regex), text, once=true, all=false, required=true
    append           file, text, once=true, create=true
    prepend          file, text, once=true, create=true
    yaml_set         file, key (dotted), value, create=true
    json_set         file, key (dotted), value, create=true
    delete_file      path, required=false
    rename_file      from, to, overwrite=false
    liquibase_include file, master (default: detected master changelog),
                     include_path (exact value written), relative_to_changelog_file=false
    run              command (string or list), timeout=300, env={}  (needs allow_commands: true)

`when` / `unless` take a mapping of variable -> value or list of values; all keys must match.
"""

from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..errors import TemplateError

COMMON_STEP_KEYS = {"action", "name", "when", "unless", "optional", "raw"}
ACTIONS: dict[str, tuple[set[str], set[str]]] = {
    # action: (required keys, optional keys)
    "create_file": ({"path"}, {"content", "content_file", "overwrite"}),
    "replace": ({"files", "pattern", "replacement"}, {"count", "required", "flags"}),
    "insert_after": ({"file", "anchor", "text"}, {"once", "all", "required"}),
    "insert_before": ({"file", "anchor", "text"}, {"once", "all", "required"}),
    "append": ({"file", "text"}, {"once", "create"}),
    "prepend": ({"file", "text"}, {"once", "create"}),
    "yaml_set": ({"file", "key", "value"}, {"create"}),
    "json_set": ({"file", "key", "value"}, {"create"}),
    "delete_file": ({"path"}, {"required"}),
    "rename_file": ({"from", "to"}, {"overwrite"}),
    "liquibase_include": ({"file"}, {"master", "include_path", "relative_to_changelog_file"}),
    "run": ({"command"}, {"timeout", "env"}),
}
TOP_KEYS = {
    "id", "title", "description", "branch", "base_branch", "commit_message", "commit_no_verify",
    "pr", "host", "variables", "targets", "targets_file", "detect", "on_risk", "allow_commands",
    "steps",
}
PR_KEYS = {"title", "body", "labels", "draft", "reviewers"}
TARGET_KEYS = {"repo", "path", "name", "base_branch", "vars"}
DETECT_KEYS = {"files", "regex", "group", "default", "flags"}
ON_RISK = ("open_draft", "open", "skip")


@dataclass
class Step:
    """One validated template step: action, its parameters and common step options."""

    index: int
    action: str
    params: dict[str, Any]
    name: str = ""
    when: dict[str, Any] = field(default_factory=dict)
    unless: dict[str, Any] = field(default_factory=dict)
    optional: bool = False
    raw: bool = False

    @property
    def label(self) -> str:
        """Human-readable step reference for messages, e.g. "step 2 (create_file)"."""
        return f"step {self.index + 1} ({self.name or self.action})"


@dataclass
class Target:
    """A repo the change is applied to: a remote clone URL or a local path, plus overrides."""

    name: str
    repo: str | None = None   # clone URL
    path: str | None = None   # local directory (absolute after loading)
    base_branch: str | None = None
    vars: dict[str, Any] = field(default_factory=dict)

    @property
    def source(self) -> str:
        """The clone URL or local path this target refers to."""
        return self.repo or self.path or ""


@dataclass
class Detector:
    """A custom fact: regex group searched in files matching the globs, with a default."""

    name: str
    files: list[str]
    regex: re.Pattern[str]
    group: int | str = 1
    default: Any = None


@dataclass
class PrSpec:
    """Pull request settings: templated title and body, labels, draft flag and reviewers."""

    title: str = "{{ id }}: {{ title }}"
    body: str = "{{ description | default('') }}"
    labels: list[str] = field(default_factory=list)
    draft: bool = False
    reviewers: list[str] = field(default_factory=list)


@dataclass
class ChangeTemplate:
    """A parsed and validated change template (see the module docstring for the schema)."""

    id: str
    title: str
    steps: list[Step]
    targets: list[Target]
    description: str = ""
    branch: str = "release-agent/{{ id | kebab }}"
    base_branch: str | None = None
    commit_message: str = "{{ id }}: {{ title }}"
    commit_no_verify: bool = False
    pr: PrSpec = field(default_factory=PrSpec)
    host_kind: str | None = None
    host_api_url: str | None = None
    variables: dict[str, Any] = field(default_factory=dict)
    detect: list[Detector] = field(default_factory=list)
    on_risk: str = "open_draft"
    allow_commands: bool = False
    base_dir: Path = field(default_factory=Path.cwd)
    source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Short JSON-serialisable overview: id, title, branches, target and step names."""
        return {
            "id": self.id, "title": self.title, "description": self.description,
            "branch": self.branch, "base_branch": self.base_branch,
            "targets": [{"name": t.name, "source": t.source} for t in self.targets],
            "steps": [{"action": s.action, "name": s.name} for s in self.steps],
            "on_risk": self.on_risk, "source": self.source,
        }


def _err(where: str, msg: str) -> TemplateError:
    """TemplateError prefixed with the location in the template."""
    return TemplateError(f"{where}: {msg}")


def _unknown(keys: set[str], allowed: set[str], where: str) -> None:
    """Raise TemplateError for keys not in `allowed`, with "did you mean" suggestions."""
    extra = sorted(keys - allowed)
    if extra:
        parts = []
        for k in extra:
            close = difflib.get_close_matches(k, sorted(allowed), n=1)
            parts.append(repr(k) + (f" (did you mean {close[0]!r}?)" if close else ""))
        raise _err(where, f"unknown key(s) {', '.join(parts)}; allowed: {', '.join(sorted(allowed))}")


def _bool(v: Any, where: str, key: str) -> bool:
    """Return `v` if it is a real bool, else raise TemplateError (no truthy coercion)."""
    if isinstance(v, bool):
        return v
    raise _err(where, f"{key!r} must be true or false")


def _str_list(v: Any, where: str, key: str) -> list[str]:
    """Accept None, a string/int or a list of them and return a list of strings."""
    if v is None:
        return []
    if isinstance(v, (str, int)):
        return [str(v)]
    if isinstance(v, list) and all(isinstance(x, (str, int)) for x in v):
        return [str(x) for x in v]
    raise _err(where, f"{key!r} must be a string or list of strings")


def _cond(v: Any, where: str, key: str) -> dict[str, Any]:
    """Validate a `when`/`unless` condition: None gives {}, else a non-empty mapping."""
    if v is None:
        return {}
    if not isinstance(v, dict) or not v:
        raise _err(where, f"{key!r} must be a non-empty mapping of variable -> value or list")
    return {str(k): val for k, val in v.items()}


def load_template(path: str | os.PathLike[str] | None = None, *, text: str | None = None,
                  base_dir: str | os.PathLike[str] | None = None) -> ChangeTemplate:
    """Load a change template from a YAML file or from `text`, and validate it.

    Relative paths in the template resolve against `base_dir`, which defaults to the
    template file's directory (or the current directory for `text`).
    """
    source = None
    if text is None:
        if path is None:
            raise TemplateError("no change template given")
        p = Path(path)
        if not p.is_file():
            raise TemplateError(f"change template not found: {p}")
        text = p.read_text(encoding="utf-8")
        source = str(p)
        base = Path(base_dir) if base_dir else p.resolve().parent
    else:
        base = Path(base_dir) if base_dir else Path.cwd()
    where = source or "template"
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise _err(where, f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise _err(where, "top level must be a mapping")
    return parse_template(raw, base_dir=base.resolve(), source=source)


def parse_template(raw: dict[str, Any], *, base_dir: Path, source: str | None = None) -> ChangeTemplate:
    """Validate an already-loaded template mapping and build a ChangeTemplate.

    Raises TemplateError on unknown keys, missing id/title or invalid pr/host/targets/steps.
    """
    where = source or "template"
    _unknown(set(raw), TOP_KEYS, where)
    tid = raw.get("id")
    if tid is None or str(tid).strip() == "":
        raise _err(where, "'id' is required (e.g. a ticket key like TS-4109)")
    title = raw.get("title")
    if not title or not isinstance(title, str):
        raise _err(where, "'title' (string) is required")

    on_risk = str(raw.get("on_risk", "open_draft")).lower().replace("-", "_")
    if on_risk not in ON_RISK:
        raise _err(where, f"'on_risk' must be one of {', '.join(ON_RISK)}")

    pr_raw = raw.get("pr") or {}
    if not isinstance(pr_raw, dict):
        raise _err(where, "'pr' must be a mapping")
    _unknown(set(pr_raw), PR_KEYS, f"{where}: pr")
    pr = PrSpec()
    if "title" in pr_raw:
        pr.title = str(pr_raw["title"])
    if "body" in pr_raw:
        pr.body = str(pr_raw["body"] or "")
    pr.labels = _str_list(pr_raw.get("labels"), f"{where}: pr", "labels")
    pr.reviewers = _str_list(pr_raw.get("reviewers"), f"{where}: pr", "reviewers")
    if "draft" in pr_raw:
        pr.draft = _bool(pr_raw["draft"], f"{where}: pr", "draft")

    host = raw.get("host") or {}
    if isinstance(host, str):
        host = {"kind": host}
    if not isinstance(host, dict):
        raise _err(where, "'host' must be a mapping with kind/api_url")
    _unknown(set(host), {"kind", "api_url"}, f"{where}: host")

    variables = raw.get("variables") or {}
    if not isinstance(variables, dict):
        raise _err(where, "'variables' must be a mapping")

    targets = _parse_targets(raw, base_dir, where)
    steps = _parse_steps(raw.get("steps"), where, bool(raw.get("allow_commands", False)))
    detect = _parse_detect(raw.get("detect"), where)

    tpl = ChangeTemplate(
        id=str(tid).strip(), title=title.strip(), steps=steps, targets=targets,
        description=str(raw.get("description") or ""),
        branch=str(raw.get("branch") or ChangeTemplate.branch),
        base_branch=str(raw["base_branch"]) if raw.get("base_branch") else None,
        commit_message=str(raw.get("commit_message") or ChangeTemplate.commit_message),
        commit_no_verify=_bool(raw.get("commit_no_verify", False), where, "commit_no_verify"),
        pr=pr, host_kind=host.get("kind"), host_api_url=host.get("api_url"),
        variables=dict(variables), detect=detect, on_risk=on_risk,
        allow_commands=_bool(raw.get("allow_commands", False), where, "allow_commands"),
        base_dir=base_dir, source=source,
    )
    return tpl


def _looks_remote(s: str) -> bool:
    """True if a target string looks like a git URL (scheme:// or scp-style user@host:path)."""
    return bool(re.match(r"^[A-Za-z][\w.+-]*://", s)) or bool(
        re.match(r"^[^@/\s]+@[^:/\s]+:", s))


def _parse_targets(raw: dict[str, Any], base_dir: Path, where: str) -> list[Target]:
    """Build targets from `targets` and/or `targets_file` (YAML list or one URL/path per line).

    Local paths become absolute; names default from the URL/path and must be unique.
    """
    items: list[Any] = []
    if raw.get("targets") is not None:
        if not isinstance(raw["targets"], list):
            raise _err(where, "'targets' must be a list")
        items.extend(raw["targets"])
    if raw.get("targets_file"):
        tf = (base_dir / str(raw["targets_file"])).resolve()
        if not tf.is_file():
            raise _err(where, f"targets_file not found: {tf}")
        content = tf.read_text(encoding="utf-8")
        if tf.suffix.lower() in (".yaml", ".yml"):
            data = yaml.safe_load(content) or []
            if isinstance(data, dict):
                data = data.get("targets") or []
            if not isinstance(data, list):
                raise _err(str(tf), "must contain a list of targets")
            items.extend(data)
        else:
            for line in content.splitlines():
                line = re.sub(r"(^|\s)#.*$", "", line).strip()
                if line:
                    items.append(line)
    if not items:
        raise _err(where, "no targets: add 'targets' or 'targets_file'")

    out: list[Target] = []
    names: dict[str, str] = {}
    for i, item in enumerate(items):
        w = f"{where}: targets[{i}]"
        if isinstance(item, str):
            item = {"repo": item} if _looks_remote(item) else {"path": item}
        if not isinstance(item, dict):
            raise _err(w, "must be a URL/path string or a mapping with 'repo' or 'path'")
        _unknown(set(item), TARGET_KEYS, w)
        repo, path = item.get("repo"), item.get("path")
        if bool(repo) == bool(path):
            raise _err(w, "give exactly one of 'repo' (git URL) or 'path' (local directory)")
        if repo is not None and not isinstance(repo, str):
            raise _err(w, "'repo' must be a string")
        if path is not None:
            path = str((base_dir / os.path.expanduser(str(path))).resolve())
        src = repo or path
        name = str(item.get("name") or _default_name(src))
        if not re.fullmatch(r"[A-Za-z0-9][\w.-]*", name):
            raise _err(w, f"target name {name!r} must be alphanumeric with . _ -")
        if name in names:
            raise _err(w, f"duplicate target name {name!r} (also used by {names[name]}); "
                          "give each target a unique 'name'")
        names[name] = src
        vars_ = item.get("vars") or {}
        if not isinstance(vars_, dict):
            raise _err(w, "'vars' must be a mapping")
        out.append(Target(name=name, repo=repo, path=path,
                          base_branch=str(item["base_branch"]) if item.get("base_branch") else None,
                          vars=dict(vars_)))
    return out


def _default_name(src: str) -> str:
    """Target name derived from the last URL/path component, without `.git`, sanitised."""
    s = src.rstrip("/").rstrip("\\")
    if s.endswith(".git"):
        s = s[:-4]
    s = re.split(r"[/:\\]", s)[-1] or "repo"
    return re.sub(r"[^\w.-]", "-", s).lstrip(".-_") or "repo"


def _parse_steps(value: Any, where: str, allow_commands: bool) -> list[Step]:
    """Validate the `steps` list and build Step objects.

    Checks the action and its keys, boolean/count/timeout types and static regexes, and
    rejects `run` steps unless `allow_commands` is set.
    """
    if not isinstance(value, list) or not value:
        raise _err(where, "'steps' must be a non-empty list")
    steps = []
    for i, s in enumerate(value):
        w = f"{where}: steps[{i}]"
        if not isinstance(s, dict) or "action" not in s:
            raise _err(w, "each step needs an 'action'")
        action = str(s["action"])
        if action not in ACTIONS:
            close = difflib.get_close_matches(action, list(ACTIONS), n=1)
            hint = f" Did you mean {close[0]!r}?" if close else ""
            raise _err(w, f"unknown action {action!r}.{hint} Available: {', '.join(ACTIONS)}")
        required, optional = ACTIONS[action]
        _unknown(set(s), required | optional | COMMON_STEP_KEYS, f"{w} ({action})")
        missing = required - set(s)
        if missing:
            raise _err(w, f"{action} needs {', '.join(sorted(missing))}")
        if action == "create_file" and ("content" in s) == ("content_file" in s):
            raise _err(w, "create_file needs exactly one of 'content' or 'content_file'")
        if action == "run" and not allow_commands:
            raise _err(w, "'run' steps execute shell commands; set allow_commands: true to permit them")
        params = {k: v for k, v in s.items() if k not in COMMON_STEP_KEYS}
        for k in ("overwrite", "required", "once", "all", "create", "relative_to_changelog_file"):
            if k in params:
                params[k] = _bool(params[k], w, k)
        if "count" in params and (not isinstance(params["count"], int) or params["count"] < 0):
            raise _err(w, "'count' must be a non-negative integer (0 = all)")
        if "timeout" in params and (not isinstance(params["timeout"], (int, float)) or params["timeout"] <= 0):
            raise _err(w, "'timeout' must be a positive number of seconds")
        if action == "replace":
            flags = _str_list(params.get("flags"), w, "flags")
            bad = [f for f in flags if f.lower() not in ("ignorecase", "dotall", "multiline")]
            if bad:
                raise _err(w, f"unknown regex flag(s) {bad}; use ignorecase, dotall")
            params["flags"] = flags
            if "{{" not in str(params["pattern"]):
                try:
                    re.compile(str(params["pattern"]))
                except re.error as exc:
                    raise _err(w, f"invalid regex pattern: {exc}") from exc
        if action in ("insert_after", "insert_before") and "{{" not in str(params["anchor"]):
            try:
                re.compile(str(params["anchor"]))
            except re.error as exc:
                raise _err(w, f"invalid anchor regex: {exc}") from exc
        steps.append(Step(
            index=i, action=action, params=params, name=str(s.get("name") or ""),
            when=_cond(s.get("when"), w, "when"), unless=_cond(s.get("unless"), w, "unless"),
            optional=_bool(s.get("optional", False), w, "optional"),
            raw=_bool(s.get("raw", False), w, "raw"),
        ))
    return steps


def _parse_detect(value: Any, where: str) -> list[Detector]:
    """Build custom fact detectors from the `detect` mapping, compiling and checking regexes."""
    if value is None:
        return []
    if not isinstance(value, dict):
        raise _err(where, "'detect' must be a mapping of fact name -> {files, regex, group, default}")
    out = []
    for name, spec in value.items():
        w = f"{where}: detect.{name}"
        if not re.fullmatch(r"[A-Za-z_]\w*", str(name)):
            raise _err(w, "fact names must be identifiers")
        if not isinstance(spec, dict):
            raise _err(w, "must be a mapping")
        _unknown(set(spec), DETECT_KEYS, w)
        if "files" not in spec or "regex" not in spec:
            raise _err(w, "needs 'files' and 'regex'")
        flags = re.MULTILINE
        for f in _str_list(spec.get("flags"), w, "flags"):
            flags |= {"ignorecase": re.IGNORECASE, "dotall": re.DOTALL}.get(f.lower(), 0)
        try:
            rx = re.compile(str(spec["regex"]), flags)
        except re.error as exc:
            raise _err(w, f"invalid regex: {exc}") from exc
        group = spec.get("group", 1 if rx.groups else 0)
        if isinstance(group, int) and group > rx.groups:
            raise _err(w, f"regex has {rx.groups} group(s); group {group} does not exist")
        out.append(Detector(str(name), _str_list(spec["files"], w, "files"), rx, group, spec.get("default")))
    return out
