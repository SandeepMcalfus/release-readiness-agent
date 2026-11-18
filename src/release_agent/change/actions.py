"""Step actions applied inside a target repo's worktree. Every action is idempotent:
re-running a template on an already-changed repo produces no further diff."""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..errors import TemplateError
from ..util.paths import filter_paths, normalize
from .template import ChangeTemplate, Step
from .templating import render_any, render_str


class StepError(Exception):
    """A step could not be applied; reported as a failed (or, if optional, warning) outcome."""

    pass


@dataclass
class StepOutcome:
    """Result of applying one template step: its status, a message and the files it changed."""

    index: int
    action: str
    name: str
    status: str            # applied | unchanged | skipped | failed | warning
    message: str = ""
    files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable form of the outcome."""
        return {"index": self.index, "action": self.action, "name": self.name,
                "status": self.status, "message": self.message, "files": list(self.files)}


# --------------------------------------------------------------------------- helpers


def condition_matches(cond: dict[str, Any], variables: dict[str, Any]) -> bool:
    """True if every key in a `when`/`unless` mapping matches the variables.

    Each expected value may be a single value or a list of allowed values; comparison is
    case-insensitive on normalised strings. A missing or None variable never matches.
    """
    for key, expected in cond.items():
        if key not in variables or variables[key] is None:
            return False
        actual = _norm(variables[key])
        options = expected if isinstance(expected, list) else [expected]
        if actual not in {_norm(o) for o in options}:
            return False
    return True


def _norm(v: Any) -> str:
    """Normalise a value for condition matching: stripped lowercase string, bools as true/false."""
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v).strip().lower()


def safe_path(root: Path, rel: str, where: str) -> Path:
    """Resolve a repo-relative path under `root`, refusing anything that could escape it.

    Rejects empty or absolute paths, `..` components, paths into `.git`, and paths whose
    existing part resolves outside the repo through a symlink. Raises StepError on violation.
    """
    if not rel or not str(rel).strip():
        raise StepError(f"{where}: empty path")
    rel = str(rel).strip()
    if os.path.isabs(rel) or re.match(r"^[A-Za-z]:[\\/]", rel):
        raise StepError(f"{where}: absolute paths are not allowed ({rel})")
    n = normalize(rel)
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise StepError(f"{where}: path escapes the repository ({rel})")
    if parts and parts[0] == ".git":
        raise StepError(f"{where}: refusing to modify .git ({rel})")
    target = root.joinpath(*parts)
    # Resolve symlinks of the existing part of the path and make sure we stay inside.
    resolved = target.resolve()
    root_r = root.resolve()
    if resolved != root_r and root_r not in resolved.parents:
        raise StepError(f"{where}: path resolves outside the repository via a symlink ({rel})")
    return target


def _read(p: Path) -> str:
    """Read a file as UTF-8 text."""
    return p.read_text(encoding="utf-8")


def _write(p: Path, text: str) -> None:
    """Write UTF-8 text, creating parent dirs and keeping CRLF endings if the file used them."""
    p.parent.mkdir(parents=True, exist_ok=True)
    # keep the file's existing line endings
    if p.exists():
        old = p.read_bytes()
        if b"\r\n" in old and "\r\n" not in text:
            text = text.replace("\n", "\r\n")
    p.write_bytes(text.encode("utf-8"))


def _text(text: str) -> str:
    """The text with a trailing newline added if it lacks one."""
    return text if text.endswith("\n") else text + "\n"


def _rel(root: Path, p: Path) -> str:
    """Path of `p` relative to `root`, normalised to forward slashes for reporting."""
    return normalize(str(p.relative_to(root)))


# --------------------------------------------------------------------------- dispatcher


def apply_step(step: Step, root: Path, variables: dict[str, Any], tpl: ChangeTemplate,
               *, dry_commands: bool = False) -> StepOutcome:
    """Apply one template step in the worktree at `root` and return its outcome.

    Skips the step if `when`/`unless` say so, renders its params with the variables (content
    keys stay literal for `raw` steps), then runs the action. StepError/OSError become a
    "failed" outcome, or "warning" for optional steps; no changed files means "unchanged".
    """
    where = step.label
    out = StepOutcome(step.index, step.action, step.name, "applied")
    if step.when and not condition_matches(step.when, variables):
        out.status, out.message = "skipped", f"when {step.when} not met"
        return out
    if step.unless and condition_matches(step.unless, variables):
        out.status, out.message = "skipped", f"unless {step.unless} met"
        return out

    content_keys = {"content", "text", "replacement", "value"}
    params: dict[str, Any] = {}
    try:
        for k, v in step.params.items():
            if step.raw and k in content_keys:
                params[k] = v
            elif k == "value":
                params[k] = render_any(v, variables, where)
            elif isinstance(v, (str, list, dict)):
                params[k] = render_any(v, variables, where)
            else:
                params[k] = v
    except TemplateError:
        raise
    fn = _ACTIONS[step.action]
    try:
        changed_files, message = fn(params, root, variables, tpl, where, step)
    except StepError as exc:
        out.status, out.message = ("warning" if step.optional else "failed"), str(exc)
        return out
    except OSError as exc:
        out.status, out.message = ("warning" if step.optional else "failed"), f"{where}: {exc}"
        return out
    out.files = changed_files
    if not changed_files:
        out.status = "unchanged"
    out.message = message
    return out


# --------------------------------------------------------------------------- actions


def _create_file(p, root, variables, tpl, where, step):
    """create_file: write `content` (or a rendered `content_file`) to `path`.

    No-op if the file already has that content; refuses to replace different content
    unless `overwrite` is set.
    """
    path = safe_path(root, render_str(p["path"], variables, where), where)
    if "content_file" in p:
        src = Path(str(p["content_file"]))
        src = src if src.is_absolute() else (tpl.base_dir / src)
        if not src.is_file():
            raise StepError(f"{where}: content_file not found: {src}")
        content = src.read_text(encoding="utf-8")
        if not step.raw:
            content = render_str(content, variables, f"{where} [{src.name}]")
    else:
        content = p["content"] if isinstance(p["content"], str) else yaml.safe_dump(p["content"])
    if path.exists():
        if path.is_dir():
            raise StepError(f"{where}: {_rel(root, path)} is a directory")
        if _read(path) == content:
            return [], "already present"
        if not p.get("overwrite", False):
            raise StepError(f"{where}: {_rel(root, path)} already exists with different content "
                            "(set overwrite: true to replace it)")
    _write(path, content)
    return [_rel(root, path)], ""


def _repo_files(root: Path, patterns: list[str]) -> list[str]:
    """Sorted repo-relative files matching the glob patterns.

    Skips symlinks and common VCS/dependency/build directories (.git, node_modules, target...).
    """
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".venv", "target",
                                                         "build", "__pycache__")]
        for fn in filenames:
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            files.append(normalize(str(full.relative_to(root))))
    return sorted(filter_paths(files, patterns))


def _replace(p, root, variables, tpl, where, step):
    """replace: regex substitution across all files matching `files`.

    Skips non-UTF-8 files; fails if `required` and the pattern matched nothing.
    """
    patterns = p["files"] if isinstance(p["files"], list) else [p["files"]]
    flags = re.MULTILINE
    for f in p.get("flags") or []:
        flags |= {"ignorecase": re.IGNORECASE, "dotall": re.DOTALL, "multiline": 0}[f.lower()]
    try:
        rx = re.compile(str(p["pattern"]), flags)
    except re.error as exc:
        raise StepError(f"{where}: invalid regex: {exc}") from exc
    repl = str(p["replacement"])
    count = int(p.get("count", 0))
    files = _repo_files(root, [str(x) for x in patterns])
    changed, matched = [], 0
    for rel in files:
        path = safe_path(root, rel, where)
        try:
            text = _read(path)
        except UnicodeDecodeError:
            continue
        try:
            new, n = rx.subn(repl, text, count=count)
        except (re.error, IndexError) as exc:
            raise StepError(f"{where}: bad replacement {repl!r}: {exc}") from exc
        matched += n
        if n and new != text:
            _write(path, new)
            changed.append(rel)
    if p.get("required", False) and matched == 0:
        raise StepError(f"{where}: pattern {p['pattern']!r} matched nothing in {patterns}")
    return changed, f"{matched} match(es)" if matched else "no matches"


def _insert(p, root, variables, tpl, where, step, *, after: bool):
    """insert_after / insert_before: add `text` next to the line(s) matching `anchor`.

    Skips if the text is already present (`once`). Matches line by line first (first hit, or
    all with `all`), then falls back to a whole-text match for anchors spanning lines.
    """
    path = safe_path(root, render_str(p["file"], variables, where), where)
    if not path.is_file():
        raise StepError(f"{where}: file not found: {_rel(root, path)}")
    text = _read(path)
    block = _text(str(p["text"]))
    if p.get("once", True) and block.strip() and block.strip() in text:
        return [], "text already present"
    try:
        rx = re.compile(str(p["anchor"]), re.MULTILINE)
    except re.error as exc:
        raise StepError(f"{where}: invalid anchor regex: {exc}") from exc
    lines = text.splitlines(keepends=True)
    out, hits = [], 0
    for line in lines:
        is_hit = bool(rx.search(line.rstrip("\r\n"))) and (p.get("all", False) or hits == 0)
        if is_hit:
            hits += 1
            if after:
                out.append(line if line.endswith("\n") else line + "\n")
                out.append(block)
            else:
                out.append(block)
                out.append(line)
        else:
            out.append(line)
    if hits == 0:
        # anchors spanning lines: fall back to whole-text match
        m = rx.search(text)
        if m:
            idx = m.end() if after else m.start()
            if after:
                nl = text.find("\n", idx)
                idx = len(text) if nl < 0 else nl + 1
                prefix = text[:idx] if text[:idx].endswith("\n") or not text[:idx] else text[:idx] + "\n"
                new = prefix + block + text[idx:]
            else:
                ls = text.rfind("\n", 0, idx) + 1
                new = text[:ls] + block + text[ls:]
            _write(path, new)
            return [_rel(root, path)], ""
        if p.get("required", True):
            raise StepError(f"{where}: anchor {p['anchor']!r} not found in {_rel(root, path)}")
        return [], "anchor not found (not required)"
    new = "".join(out)
    if new == text:
        return [], ""
    _write(path, new)
    return [_rel(root, path)], f"inserted at {hits} anchor(s)"


def _append(p, root, variables, tpl, where, step, *, prepend: bool = False):
    """append / prepend: add `text` at the end (or start) of a file.

    Creates the file if missing (unless `create` is false); skips if already present (`once`).
    """
    path = safe_path(root, render_str(p["file"], variables, where), where)
    block = _text(str(p["text"]))
    if not path.exists():
        if not p.get("create", True):
            raise StepError(f"{where}: file not found: {_rel(root, path)}")
        _write(path, block)
        return [_rel(root, path)], "created"
    text = _read(path)
    if p.get("once", True) and block.strip() and block.strip() in text:
        return [], "text already present"
    if prepend:
        new = block + text
    else:
        new = (text if text.endswith("\n") or not text else text + "\n") + block
    _write(path, new)
    return [_rel(root, path)], ""


# ---- yaml_set ---------------------------------------------------------------------------

_KEY_LINE = re.compile(r"""^(?P<indent>[ ]*)(?P<key>"[^"]*"|'[^']*'|[^\s#'"\-][^:#]*?|-(?=\S)[^:#]*?)\s*:(?:\s+(?P<rest>.*?))?\s*$""")


def _scalar_yaml(value: Any) -> str:
    """A value as single-line flow-style YAML, without the `...` document-end marker."""
    s = yaml.safe_dump(value, default_flow_style=True, allow_unicode=True, width=10_000).strip()
    if s.endswith("\n..."):
        s = s[:-4].strip()
    if s.endswith("..."):
        s = s[:-3].strip()
    return s


def _entries(lines: list[str]) -> list[tuple[int, int, tuple[str, ...], str | None]]:
    """(line index, indent, path, inline value or None) for block-mapping keys."""
    out = []
    stack: list[tuple[int, str]] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            if stripped == "---":
                stack = []
            continue
        indent = len(line) - len(line.lstrip(" "))
        if stripped.startswith("- "):
            # sequence item: entries below are not addressable by dotted key
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, "\x00seq"))
            continue
        m = _KEY_LINE.match(line.rstrip("\r\n"))
        if not m:
            continue
        key = m.group("key").strip()
        if key[:1] in "'\"":
            key = key[1:-1]
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = tuple(k for _, k in stack) + (key,)
        stack.append((indent, key))
        rest = m.group("rest")
        if rest is not None and rest.startswith("#"):
            rest = None
        out.append((i, indent, path, rest))
    return out


def _block_end(lines: list[str], start: int, indent: int) -> int:
    """Index after the last line belonging to the entry at `start` (with `indent`)."""
    end = start + 1
    last = start + 1
    while end < len(lines):
        s = lines[end].strip()
        if s and not s.startswith("#"):
            ind = len(lines[end]) - len(lines[end].lstrip(" "))
            if ind <= indent:
                break
            last = end + 1
        end += 1
    return last


def yaml_set_text(text: str, key: str, value: Any) -> str | None:
    """Targeted text edit preserving comments. Returns None if not possible."""
    parts = tuple(key.split("."))
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    ents = [e for e in _entries(lines) if "\x00seq" not in e[2]]
    by_path = {e[2]: e for e in ents}
    val = _scalar_yaml(value)

    if parts in by_path:
        i, indent, _, rest = by_path[parts]
        line = lines[i]
        m = _KEY_LINE.match(line.rstrip("\r\n"))
        assert m
        comment = ""
        if rest:
            if rest[:1] in "|>":
                end = _block_end(lines, i, indent)
                lines[i:end] = [f"{line[:m.end('key')]}: {val}\n"]
                return "".join(lines)
            cm = re.search(r"\s+#.*$", rest) if rest[:1] not in "'\"" else re.search(r"(?<=['\"])\s+#.*$", rest)
            comment = cm.group(0) if cm else ""
            lines[i] = f"{line[:m.end('key')]}: {val}{comment}\n"
            return "".join(lines)
        # block value (children) -> replace whole block with inline value
        end = _block_end(lines, i, indent)
        lines[i:end] = [f"{line[:m.end('key')]}: {val}\n"]
        return "".join(lines)

    # find deepest existing ancestor
    k = len(parts) - 1
    while k > 0 and parts[:k] not in by_path:
        k -= 1
    if k > 0:
        i, indent, _, rest = by_path[parts[:k]]
        if rest not in (None, "") and not rest.startswith(("&", "!")):
            return None  # ancestor is a scalar/inline mapping: cannot nest under it textually
        end = _block_end(lines, i, indent)
        child_ind = [e[1] for e in ents if e[2][:k] == parts[:k] and len(e[2]) == k + 1]
        cind = child_ind[0] if child_ind else indent + 2
        insert_at = end
    else:
        top = [e[1] for e in ents if len(e[2]) == 1]
        cind = top[0] if top else 0
        insert_at = len(lines)
        # a document separator at the end, or multiple documents: refuse
        if sum(1 for ln in lines if ln.strip() == "---") > 1:
            return None
    new_lines = []
    for depth, part in enumerate(parts[k:]):
        pad = " " * (cind + 2 * depth)
        if depth == len(parts[k:]) - 1:
            new_lines.append(f"{pad}{part}: {val}\n")
        else:
            new_lines.append(f"{pad}{part}:\n")
    lines[insert_at:insert_at] = new_lines
    return "".join(lines)


def _set_path(data: Any, parts: list[str], value: Any, where: str) -> Any:
    """Set a nested key in a dict, creating intermediate mappings; returns the root.

    Raises StepError if the root or an intermediate value is not a mapping.
    """
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise StepError(f"{where}: document root is not a mapping")
    cur = data
    for part in parts[:-1]:
        nxt = cur.get(part)
        if nxt is None:
            nxt = cur[part] = {}
        if not isinstance(nxt, dict):
            raise StepError(f"{where}: cannot set {'.'.join(parts)}: {part!r} is not a mapping")
        cur = nxt
    cur[parts[-1]] = value
    return data


def _get_path(data: Any, parts: list[str]) -> Any:
    """Value at a nested key path, or the `_MISSING` sentinel if any part is absent."""
    cur = data
    for part in parts:
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


_MISSING = object()


def _yaml_set(p, root, variables, tpl, where, step):
    """yaml_set: set a dotted `key` to `value` in a single-document YAML file.

    Tries a comment-preserving text edit first and verifies it; otherwise rewrites the file
    with a YAML dump. Creates the file if missing (unless `create` is false).
    """
    path = safe_path(root, render_str(p["file"], variables, where), where)
    key = str(p["key"]).strip()
    if not key or any(not x for x in key.split(".")):
        raise StepError(f"{where}: invalid key {key!r}")
    parts = key.split(".")
    value = p["value"]
    if not path.exists():
        if not p.get("create", True):
            raise StepError(f"{where}: file not found: {_rel(root, path)}")
        _write(path, yaml.safe_dump(_set_path({}, parts, value, where), sort_keys=False))
        return [_rel(root, path)], "created"
    text = _read(path)
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise StepError(f"{where}: {_rel(root, path)} is not valid YAML: {exc}") from exc
    docs = [d for d in docs if d is not None] or [None]
    if len(docs) > 1:
        raise StepError(f"{where}: {_rel(root, path)} has multiple YAML documents; yaml_set supports one")
    current = _get_path(docs[0], parts)
    if current is not _MISSING and current == value and type(current) is type(value):
        return [], "already set"
    new = yaml_set_text(text, key, value)
    if new is not None:
        try:
            ok = _get_path(yaml.safe_load(new), parts) == value
        except yaml.YAMLError:
            ok = False
        if ok:
            _write(path, new)
            return [_rel(root, path)], ""
    data = _set_path(docs[0], parts, value, where)
    _write(path, yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
    return [_rel(root, path)], "rewrote file with a YAML dump (comments and formatting not preserved)"


def _json_set(p, root, variables, tpl, where, step):
    """json_set: set a dotted `key` to `value` in a JSON file.

    Re-serialises with the file's detected indentation and trailing newline; creates the file
    if missing (unless `create` is false).
    """
    path = safe_path(root, render_str(p["file"], variables, where), where)
    key = str(p["key"]).strip()
    if not key or any(not x for x in key.split(".")):
        raise StepError(f"{where}: invalid key {key!r}")
    parts = key.split(".")
    if not path.exists():
        if not p.get("create", True):
            raise StepError(f"{where}: file not found: {_rel(root, path)}")
        _write(path, json.dumps(_set_path({}, parts, p["value"], where), indent=2) + "\n")
        return [_rel(root, path)], "created"
    text = _read(path)
    try:
        data = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError as exc:
        raise StepError(f"{where}: {_rel(root, path)} is not valid JSON: {exc}") from exc
    if _get_path(data, parts) == p["value"]:
        return [], "already set"
    m = re.search(r"\n([ \t]+)\S", text)
    indent: Any = m.group(1) if m else 2
    if isinstance(indent, str) and set(indent) == {" "}:
        indent = len(indent)
    data = _set_path(data, parts, p["value"], where)
    out = json.dumps(data, indent=indent, ensure_ascii=False)
    _write(path, out + ("\n" if text.endswith("\n") or not text else ""))
    return [_rel(root, path)], ""


def _delete_file(p, root, variables, tpl, where, step):
    """delete_file: remove a file; already-absent is fine unless `required`. Refuses directories."""
    path = safe_path(root, render_str(p["path"], variables, where), where)
    if not path.exists():
        if p.get("required", False):
            raise StepError(f"{where}: file not found: {_rel(root, path)}")
        return [], "already absent"
    if path.is_dir():
        raise StepError(f"{where}: {_rel(root, path)} is a directory; only files can be deleted")
    path.unlink()
    return [_rel(root, path)], ""


def _rename_file(p, root, variables, tpl, where, step):
    """rename_file: move `from` to `to`.

    Treated as done if only the destination exists; an existing destination is only
    replaced with `overwrite`.
    """
    src = safe_path(root, render_str(p["from"], variables, where), where)
    dst = safe_path(root, render_str(p["to"], variables, where), where)
    if not src.exists():
        if dst.exists():
            return [], "already renamed"
        raise StepError(f"{where}: source not found: {_rel(root, src)}")
    if dst.exists() and not p.get("overwrite", False):
        raise StepError(f"{where}: destination exists: {_rel(root, dst)} (set overwrite: true)")
    dst.parent.mkdir(parents=True, exist_ok=True)
    os.replace(src, dst)
    return [_rel(root, src), _rel(root, dst)], ""


def _liquibase_include(p, root, variables, tpl, where, step):
    """liquibase_include: add an include for `file` to the master changelog (XML, YAML or JSON).

    Uses `master` or the detected master; the include path is `include_path`, relative to the
    changelog, or the path below src/main/resources/. Skips if it is already included.
    """
    master_rel = p.get("master") or variables.get("liquibase_master")
    if not master_rel:
        raise StepError(f"{where}: no Liquibase master changelog found in this repo; "
                        "set 'master' on the step")
    master = safe_path(root, str(master_rel), where)
    if not master.is_file():
        raise StepError(f"{where}: master changelog not found: {master_rel}")
    file_rel = normalize(str(p["file"]))
    safe_path(root, file_rel, where)
    rel_to_cl = bool(p.get("relative_to_changelog_file", False))
    if p.get("include_path"):
        inc = str(p["include_path"])
    elif rel_to_cl:
        inc = normalize(os.path.relpath(root / file_rel, master.parent))
    else:
        marker = "src/main/resources/"
        inc = file_rel.split(marker, 1)[1] if marker in file_rel else file_rel
    text = _read(master)
    suffix = master.suffix.lower()
    if re.search(r"""(?:file|path)\s*[=:]\s*["']?(?:classpath:)?/?""" + re.escape(inc) + r"""["'\s,}]""",
                 text + "\n"):
        return [], "already included"
    if suffix == ".xml":
        close = text.rfind("</databaseChangeLog>")
        if close < 0:
            m = re.search(r"</[\w:]*databaseChangeLog>", text)
            if not m:
                raise StepError(f"{where}: {master_rel} has no closing databaseChangeLog tag")
            close = text.rfind(m.group(0))
        inds = re.findall(r"^([ \t]*)<(?:[\w]+:)?include(?:All)?\b", text, re.M)
        pad = inds[-1] if inds else "    "
        attr = ' relativeToChangelogFile="true"' if rel_to_cl else ""
        line = f'{pad}<include file="{inc}"{attr}/>\n'
        ls = text.rfind("\n", 0, close) + 1
        if text[ls:close].strip():  # closing tag shares a line with other content
            new = text[:close] + "\n" + line + text[close:]
        else:
            new = text[:ls] + line + text[ls:]
    elif suffix in (".yaml", ".yml"):
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            raise StepError(f"{where}: {master_rel} is not valid YAML: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("databaseChangeLog", []), (list, type(None))):
            raise StepError(f"{where}: {master_rel} has no databaseChangeLog list")
        items = re.findall(r"^([ \t]*)-[ \t]+(?:include|includeAll|changeSet)\s*:", text, re.M)
        pad = items[-1] if items else "  "
        extra = f"\n{pad}    relativeToChangelogFile: true" if rel_to_cl else ""
        entry = f"{pad}- include:\n{pad}    file: {inc}{extra}\n"
        if re.search(r"^databaseChangeLog:\s*\[\s*\]\s*$", text, re.M):
            text = re.sub(r"^databaseChangeLog:\s*\[\s*\]\s*$", "databaseChangeLog:", text, flags=re.M)
        new = (text if text.endswith("\n") else text + "\n") + entry
        try:
            check = yaml.safe_load(new)
            assert any(isinstance(x, dict) and (x.get("include") or {}).get("file") == inc
                       for x in check["databaseChangeLog"])
        except Exception as exc:  # noqa: BLE001
            raise StepError(f"{where}: could not add include to {master_rel} safely: {exc}") from exc
    elif suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise StepError(f"{where}: {master_rel} is not valid JSON: {exc}") from exc
        entry: dict[str, Any] = {"file": inc}
        if rel_to_cl:
            entry["relativeToChangelogFile"] = True
        data.setdefault("databaseChangeLog", []).append({"include": entry})
        new = json.dumps(data, indent=2) + "\n"
    else:
        raise StepError(f"{where}: unsupported master changelog format {suffix!r} (xml, yaml, json)")
    _write(master, new)
    return [_rel(root, master)], f"included {inc}"


def _run(p, root, variables, tpl, where, step):
    """run: execute a shell command in the worktree (only if the template allows commands).

    Fails on timeout or non-zero exit; returns a "(command)" placeholder since the real
    changed files are found from git status afterwards.
    """
    if not tpl.allow_commands:
        raise StepError(f"{where}: run steps require allow_commands: true")
    cmd = p["command"]
    env = {**os.environ, **{str(k): str(v) for k, v in (p.get("env") or {}).items()}}
    try:
        proc = subprocess.run(cmd, cwd=root, shell=isinstance(cmd, str), capture_output=True,
                              text=True, timeout=float(p.get("timeout", 300)), env=env, check=False)
    except subprocess.TimeoutExpired as exc:
        raise StepError(f"{where}: command timed out after {p.get('timeout', 300)}s") from exc
    except OSError as exc:
        raise StepError(f"{where}: could not run command: {exc}") from exc
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip()[-500:]
        raise StepError(f"{where}: command exited {proc.returncode}: {tail}")
    # Changed files are discovered by git status afterwards.
    return ["(command)"], (proc.stdout or "").strip()[-300:]


_ACTIONS = {
    "create_file": _create_file,
    "replace": _replace,
    "insert_after": lambda *a: _insert(*a, after=True),
    "insert_before": lambda *a: _insert(*a, after=False),
    "append": _append,
    "prepend": lambda *a: _append(*a, prepend=True),
    "yaml_set": _yaml_set,
    "json_set": _json_set,
    "delete_file": _delete_file,
    "rename_file": _rename_file,
    "liquibase_include": _liquibase_include,
    "run": _run,
}
