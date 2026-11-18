"""Liquibase adapter: XML / YAML / JSON / formatted-SQL changelogs."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

import yaml

from ...models import Finding, Severity
from ...util import xmlutil
from ...util.paths import filter_paths, match_any, normalize
from ...util.text import find_line
from ...util.yamlutil import load_one
from ..base import Adapter, CheckContext, Opt
from .common import low_traffic_finding, low_traffic_patterns, risks_to_findings
from .sql import (
    DIALECTS,
    SqlRisk,
    analyze_sql,
    detect_dialect,
    normalize_dialect,
    uses_concurrently,
)

CHANGELOG_EXTS = (".xml", ".yaml", ".yml", ".json", ".sql")
DEFAULT_PATHS = [
    "**/db/changelog/**",
    "**/changelog/**",
    "**/changelogs/**",
    "**/liquibase/**",
    "**/db.changelog*",
    "**/changelog*.{xml,yaml,yml,json,sql}",
]
DEFAULT_EXCLUDE = ["**/src/test/**", "**/test/resources/**"]
MASTER_NAME_GLOBS = [
    "**/db.changelog-master.*",
    "**/changelog-master.*",
    "**/db.changelog-main.*",
    "**/db.changelog.{xml,yaml,yml,json}",
    "**/changelog/master.{xml,yaml,yml,json}",
    "**/changelog/changelog.{xml,yaml,yml,json}",
]
_SPRING_CHANGELOG = re.compile(
    r"(?:change-log|changeLog|change_log|changelog-file|changeLogFile)\s*[:=]\s*[\"']?([^\s\"'#,}]+)"
)
_SPRING_FILES = [
    "**/application*.yml",
    "**/application*.yaml",
    "**/application*.properties",
    "**/bootstrap*.yml",
    "**/liquibase.properties",
]

# Change types Liquibase can roll back automatically.
AUTO_ROLLBACK = {
    "createTable",
    "addColumn",
    "createIndex",
    "createView",
    "createSequence",
    "renameColumn",
    "renameTable",
    "renameView",
    "renameSequence",
    "addForeignKeyConstraint",
    "addUniqueConstraint",
    "addPrimaryKey",
    "addNotNullConstraint",
    "addDefaultValue",
    "addLookupTable",
    "tagDatabase",
    "createSynonym",
    "addAutoIncrement",
    "dropNotNullConstraint",
    "createProcedure",
    "renameTrigger",
    "enableTrigger",
    "disableTrigger",
    "empty",
    "output",
}
SQL_TYPES = {
    "sql",
    "createProcedure",
    "createView",
    "createFunction",
    "createTrigger",
    "createPackage",
    "createPackageBody",
}
NON_CHANGE_TAGS = {
    "comment",
    "rollback",
    "preConditions",
    "precondition",
    "validCheckSum",
    "modifySql",
    "property",
    "meta",
}


# --------------------------------------------------------------------------- model


@dataclass
class Change:
    """One change inside a changeset (e.g. createTable, sql) with its attrs, columns and SQL.

    `canonical` is a whitespace-normalized form of the change used for checksum comparison.
    """

    type: str
    attrs: dict[str, str] = field(default_factory=dict)
    columns: list[dict[str, str]] = field(default_factory=list)
    where: str | None = None
    sql: str | None = None
    canonical: str = ""
    line: int | None = None  # line where `sql` starts in the changelog, when known


@dataclass
class LBChangeSet:
    """A Liquibase changeset parsed from any changelog format, plus its run attributes."""

    file: str
    author: str
    id: str
    logical_path: str | None = None
    changes: list[Change] = field(default_factory=list)
    labels: str = ""
    context: str = ""
    comment: str = ""
    dbms: str = ""
    run_on_change: bool = False
    run_always: bool = False
    run_in_transaction: bool = True
    has_rollback: bool = False
    valid_checksums: list[str] = field(default_factory=list)
    line: int | None = None
    raw: bool = False  # pseudo changeset for an included plain .sql file
    extra_canonical: str = ""  # resolved sqlFile contents

    @property
    def identity_path(self) -> str:
        """Path Liquibase records for the changeset: logicalFilePath if set, else the file."""
        return self.logical_path or self.file

    @property
    def key(self) -> tuple[str, str, str]:
        """(identity_path, author, id): the changeset's identity in DATABASECHANGELOG."""
        return (self.identity_path, self.author, self.id)

    @property
    def checksum(self) -> str:
        """SHA-256 of the canonical changes plus referenced file contents (not Liquibase's own).

        Used only to detect edits between base and head.
        """
        body = "\n".join(c.canonical for c in self.changes) + self.extra_canonical
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    @property
    def label(self) -> str:
        """Display name for findings: the changeset id."""
        return self.id


@dataclass
class Include:
    """An include (one file) or includeAll (a directory) reference in a changelog."""

    ref: str
    relative: bool
    kind: str  # "file" | "all"
    line: int | None = None
    optional: bool = False


@dataclass
class ChangelogFile:
    """Parse result for one file: its changesets and includes, or a parse error.

    is_changelog is False for files that aren't Liquibase changelogs (e.g. plain .sql).
    """

    path: str
    fmt: str
    is_changelog: bool = False
    changesets: list[LBChangeSet] = field(default_factory=list)
    includes: list[Include] = field(default_factory=list)
    logical_path: str | None = None
    error: str | None = None
    raw_sql: str | None = None  # plain (non-formatted) .sql content


@dataclass
class Model:
    """All changelogs parsed at one ref, the master changelogs and what they reach."""

    files: dict[str, ChangelogFile] = field(default_factory=dict)
    masters: list[str] = field(default_factory=list)
    reachable: set[str] | None = None
    missing_includes: list[tuple[str, Include]] = field(default_factory=list)
    raw_included: set[str] = field(default_factory=set)

    def changesets(self) -> list[LBChangeSet]:
        """Every parsed changeset, plus a pseudo changeset per included plain .sql file."""
        out: list[LBChangeSet] = []
        for f in self.files.values():
            out.extend(f.changesets)
            if f.path in self.raw_included and f.raw_sql is not None and not f.changesets:
                out.append(_raw_changeset(f))
        return out


def _ws(s: str | None) -> str:
    """Collapse runs of whitespace to single spaces; None becomes ""."""
    return " ".join((s or "").split())


def _bool(v: Any, default: bool) -> bool:
    """Read a changelog boolean ("true"/"yes"/"1"); `default` when the attribute is absent."""
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "yes", "1")


def _raw_changeset(f: ChangelogFile) -> LBChangeSet:
    """Pseudo changeset (id "raw") wrapping a plain .sql file pulled in by an include."""
    ch = Change("sql", sql=f.raw_sql, canonical="sql|" + _ws(f.raw_sql))
    return LBChangeSet(
        file=f.path,
        author="includeAll",
        id="raw",
        changes=[ch],
        line=1,
        raw=True,
        has_rollback=False,
    )


# --------------------------------------------------------------------------- parsing


def parse_changelog(path: str, text: str) -> ChangelogFile:
    """Parse a changelog by extension (XML, YAML/JSON, SQL).

    Parser exceptions become a ChangelogFile with `error` set instead of propagating.
    """
    ext = posixpath.splitext(path)[1].lower()
    try:
        if ext == ".xml":
            return _parse_xml(path, text)
        if ext in (".yaml", ".yml", ".json"):
            return _parse_structured(path, text, ext)
        if ext == ".sql":
            return _parse_sql(path, text)
    except Exception as exc:  # parser bugs must never crash the check
        return ChangelogFile(path, ext.lstrip("."), True, error=f"{type(exc).__name__}: {exc}")
    return ChangelogFile(path, ext.lstrip("."))


# -- XML


def _xml_canonical(el) -> str:  # noqa: ANN001
    """Namespace-free, whitespace-normalized serialization of an element and its children."""
    tag = xmlutil.local(el.tag)
    attrs = ",".join(f"{xmlutil.local(k)}={_ws(v)}" for k, v in sorted(el.attrib.items()))
    text = _ws(el.text)
    kids = "".join(_xml_canonical(c) for c in el if isinstance(c.tag, str))
    return f"<{tag} {attrs}>{text}{kids}</{tag}>"


def _xml_change(el) -> Change:  # noqa: ANN001
    """Build a Change from an XML change element: attrs, columns (with constraints), where, SQL."""
    ctype = xmlutil.local(el.tag)
    attrs = {xmlutil.local(k): v for k, v in el.attrib.items()}
    columns = []
    for col in xmlutil.iter_local(el, "column"):
        c = {xmlutil.local(k): v for k, v in col.attrib.items()}
        for cons in xmlutil.children(col, "constraints"):
            for k, v in cons.attrib.items():
                c[f"constraints.{xmlutil.local(k)}"] = v
        columns.append(c)
    where_el = next(iter(xmlutil.children(el, "where")), None)
    where = xmlutil.text_of(where_el) if where_el is not None else attrs.get("where")
    sql = None
    if ctype in SQL_TYPES:
        sql = "".join(
            t for t in [el.text or ""] + [(c.tail or "") for c in el]
        ).strip() or xmlutil.text_of(el)
    return Change(ctype, attrs, columns, where, sql, _xml_canonical(el))


def _parse_xml(path: str, text: str) -> ChangelogFile:
    """Parse an XML changelog: changesets (with line numbers) and include/includeAll entries.

    Non-changelog XML yields is_changelog=False; a syntax error is reported only if the text
    mentions databaseChangeLog.
    """
    try:
        root = xmlutil.parse(text)
    except xmlutil.XmlError as exc:
        looks = "databaseChangeLog" in text
        return ChangelogFile(path, "xml", looks, error=str(exc) if looks else None)
    if xmlutil.local(root.tag) != "databaseChangeLog":
        return ChangelogFile(path, "xml")
    cf = ChangelogFile(path, "xml", True, logical_path=xmlutil.attr(root, "logicalFilePath"))
    search_from = 0
    for el in root:
        if not isinstance(el.tag, str):
            continue
        t = xmlutil.local(el.tag)
        if t == "changeSet":
            cs = LBChangeSet(
                file=path,
                author=str(xmlutil.attr(el, "author", "") or ""),
                id=str(xmlutil.attr(el, "id", "") or ""),
                logical_path=xmlutil.attr(el, "logicalFilePath") or cf.logical_path,
                labels=xmlutil.attr(el, "labels", "") or "",
                context=xmlutil.attr(el, "context") or xmlutil.attr(el, "contextFilter") or "",
                dbms=xmlutil.attr(el, "dbms", "") or "",
                run_on_change=_bool(xmlutil.attr(el, "runOnChange"), False),
                run_always=_bool(xmlutil.attr(el, "runAlways"), False),
                run_in_transaction=_bool(xmlutil.attr(el, "runInTransaction"), True),
            )
            for child in el:
                if not isinstance(child.tag, str):
                    continue
                ct = xmlutil.local(child.tag)
                if ct == "comment":
                    cs.comment = xmlutil.text_of(child)
                elif ct == "rollback":
                    cs.has_rollback = True
                elif ct == "validCheckSum":
                    cs.valid_checksums.append(xmlutil.text_of(child))
                elif ct in NON_CHANGE_TAGS:
                    continue
                else:
                    cs.changes.append(_xml_change(child))
            m = re.compile(
                r"<(?:\w+:)?changeSet\b[^>]*\bid\s*=\s*[\"']" + re.escape(cs.id) + r"[\"']", re.S
            ).search(text, search_from)
            if m:
                cs.line = text.count("\n", 0, m.start()) + 1
                search_from = m.end()
            cf.changesets.append(cs)
        elif t in ("include", "includeAll"):
            ref = xmlutil.attr(el, "file") if t == "include" else xmlutil.attr(el, "path")
            if ref:
                cf.includes.append(
                    Include(
                        ref,
                        _bool(xmlutil.attr(el, "relativeToChangelogFile"), False),
                        "file" if t == "include" else "all",
                        find_line(text, ref),
                        optional=not _bool(xmlutil.attr(el, "errorIfMissing"), True)
                        or not _bool(xmlutil.attr(el, "errorIfMissingOrEmpty"), True),
                    )
                )
    return cf


# -- YAML / JSON


def _canon_obj(obj: Any) -> Any:
    """Copy of a YAML/JSON value with string keys and whitespace-normalized strings."""
    if isinstance(obj, dict):
        return {str(k): _canon_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_canon_obj(v) for v in obj]
    if isinstance(obj, str):
        return _ws(obj)
    return obj


def _struct_change(item: Any) -> Change | None:
    """Build a Change from a YAML/JSON `{changeType: body}` entry; None if malformed."""
    if not isinstance(item, dict) or len(item) != 1:
        return None
    ctype, body = next(iter(item.items()))
    ctype = str(ctype)
    canonical = ctype + "|" + json.dumps(_canon_obj(body), sort_keys=True, default=str)
    if not isinstance(body, dict):
        sql = str(body) if ctype in SQL_TYPES and body is not None else None
        return Change(ctype, {}, [], None, sql, canonical)
    attrs = {str(k): str(v) for k, v in body.items() if not isinstance(v, (dict, list))}
    columns = []
    for c in body.get("columns") or []:
        col = c.get("column") if isinstance(c, dict) and "column" in c else c
        if not isinstance(col, dict):
            continue
        merged = {str(k): str(v) for k, v in col.items() if not isinstance(v, (dict, list))}
        cons = col.get("constraints")
        if isinstance(cons, dict):
            for k, v in cons.items():
                merged[f"constraints.{k}"] = str(v)
        columns.append(merged)
    where = body.get("where")
    sql = None
    if ctype in SQL_TYPES:
        sql = (
            body.get("sql")
            or body.get("procedureBody")
            or body.get("selectQuery")
            or body.get("functionBody")
            or body.get("triggerBody")
            or body.get("packageText")
        )
        sql = str(sql) if sql is not None else None
    return Change(ctype, attrs, columns, str(where) if where is not None else None, sql, canonical)


def _parse_structured(path: str, text: str, ext: str) -> ChangelogFile:
    """Parse a YAML or JSON changelog: changesets (lines found by id search) and includes."""
    fmt = "json" if ext == ".json" else "yaml"
    try:
        data = json.loads(text) if fmt == "json" else load_one(text, tolerate_templates=False)
    except (ValueError, yaml.YAMLError) as exc:
        looks = "databaseChangeLog" in text
        return ChangelogFile(path, fmt, looks, error=str(exc).splitlines()[0] if looks else None)
    if not isinstance(data, dict) or "databaseChangeLog" not in data:
        return ChangelogFile(path, fmt)
    cf = ChangelogFile(path, fmt, True, logical_path=data.get("logicalFilePath"))
    items = data.get("databaseChangeLog") or []
    if not isinstance(items, list):
        cf.error = "databaseChangeLog must be a list"
        return cf
    id_search_from = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        if "logicalFilePath" in item and isinstance(item["logicalFilePath"], str):
            cf.logical_path = item["logicalFilePath"]
        if "include" in item and isinstance(item["include"], dict):
            inc = item["include"]
            ref = inc.get("file")
            if ref:
                cf.includes.append(
                    Include(
                        str(ref),
                        _bool(inc.get("relativeToChangelogFile"), False),
                        "file",
                        find_line(text, str(ref)),
                        optional=not _bool(inc.get("errorIfMissing"), True),
                    )
                )
        if "includeAll" in item and isinstance(item["includeAll"], dict):
            inc = item["includeAll"]
            ref = inc.get("path")
            if ref:
                cf.includes.append(
                    Include(
                        str(ref),
                        _bool(inc.get("relativeToChangelogFile"), False),
                        "all",
                        find_line(text, str(ref)),
                        optional=not _bool(inc.get("errorIfMissingOrEmpty"), True),
                    )
                )
        body = item.get("changeSet")
        if not isinstance(body, dict):
            continue
        labels = body.get("labels") or ""
        if isinstance(labels, list):
            labels = ",".join(map(str, labels))
        ctxv = body.get("context") or body.get("contexts") or body.get("contextFilter") or ""
        if isinstance(ctxv, list):
            ctxv = ",".join(map(str, ctxv))
        vcs = body.get("validCheckSum") or []
        if not isinstance(vcs, list):
            vcs = [vcs]
        cs = LBChangeSet(
            file=path,
            author=str(body.get("author") or ""),
            id=str(body.get("id") if body.get("id") is not None else ""),
            logical_path=body.get("logicalFilePath") or cf.logical_path,
            labels=str(labels),
            context=str(ctxv),
            comment=str(body.get("comment") or ""),
            dbms=str(body.get("dbms") or ""),
            run_on_change=_bool(body.get("runOnChange"), False),
            run_always=_bool(body.get("runAlways"), False),
            run_in_transaction=_bool(body.get("runInTransaction"), True),
            has_rollback="rollback" in body,
            valid_checksums=[str(v) for v in vcs],
        )
        for ch in body.get("changes") or []:
            c = _struct_change(ch)
            if c is not None:
                cs.changes.append(c)
        if fmt == "json":
            pat = re.compile(r"\"id\"\s*:\s*\"?" + re.escape(cs.id) + r"\"?\s*[,}\n]")
        else:
            pat = re.compile(
                r"^\s*-?\s*id\s*:\s*[\"']?" + re.escape(cs.id) + r"[\"']?\s*(#.*)?$", re.M
            )
        m = pat.search(text, id_search_from)
        if m:
            cs.line = text.count("\n", 0, m.start()) + 1
            id_search_from = m.end()
        cf.changesets.append(cs)
    return cf


# -- formatted SQL

_FORMATTED_HEADER = re.compile(r"^\s*--\s*liquibase\s+formatted\s+sql\b", re.I)
_CHANGESET_LINE = re.compile(
    r"^\s*--\s*changeset\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s:]+)):(\"[^\"]+\"|\S+)(.*)$", re.I
)
_KV = re.compile(r"([A-Za-z]+):(\"[^\"]*\"|'[^']*'|\S+)")


def _parse_sql(path: str, text: str) -> ChangelogFile:
    """Parse a formatted-SQL changelog into one sql Change per `--changeset` block.

    Rollback, comment, validCheckSum and precondition lines are blanked out of the body.
    Without the `--liquibase formatted sql` header the file is kept as raw_sql.
    """
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    if not _FORMATTED_HEADER.match(first):
        return ChangelogFile(path, "sql", False, raw_sql=text)
    cf = ChangelogFile(path, "sql", True)
    current: LBChangeSet | None = None
    body: list[str] = []
    in_block_rollback = False

    def finish() -> None:
        """Close the current changeset: store its collected body as a sql Change."""
        if current is None:
            return
        sql = "\n".join(body).rstrip()  # keep leading blank lines so offsets stay exact
        current.changes = [
            Change("sql", sql=sql, canonical="sql|" + _ws(sql), line=(current.line or 0) + 1)
        ]
        cf.changesets.append(current)

    for idx, line in enumerate(text.splitlines(), start=1):
        if in_block_rollback:
            if "*/" in line:
                in_block_rollback = False
            if current is not None:
                body.append("")
            continue
        m = _CHANGESET_LINE.match(line)
        if m:
            finish()
            body = []
            author = m.group(1) or m.group(2) or m.group(3)
            cid = m.group(4).strip('"')
            kv = {k.lower(): v.strip("\"'") for k, v in _KV.findall(m.group(5) or "")}
            current = LBChangeSet(
                file=path,
                author=author,
                id=cid,
                logical_path=kv.get("logicalfilepath"),
                labels=kv.get("labels", ""),
                context=kv.get("context") or kv.get("contextfilter") or "",
                dbms=kv.get("dbms", ""),
                run_on_change=_bool(kv.get("runonchange"), False),
                run_always=_bool(kv.get("runalways"), False),
                run_in_transaction=_bool(kv.get("runintransaction"), True),
                line=idx,
            )
            continue
        if current is None:
            continue
        stripped = line.strip()
        if re.match(r"^--\s*rollback\b", stripped, re.I):
            current.has_rollback = True
            body.append("")
            continue
        if re.match(r"^/\*\s*liquibase\s+rollback", stripped, re.I):
            current.has_rollback = True
            in_block_rollback = "*/" not in stripped
            body.append("")
            continue
        mc = re.match(r"^--\s*comment\s*:?\s*(.*)$", stripped, re.I)
        if mc:
            current.comment = (current.comment + " " + mc.group(1)).strip()
            body.append("")
            continue
        mv = re.match(r"^--\s*validCheckSum\s*:?\s*(\S+)", stripped, re.I)
        if mv:
            current.valid_checksums.append(mv.group(1))
            body.append("")
            continue
        if re.match(r"^--\s*(preconditions?|precondition-\S+)", stripped, re.I):
            body.append("")
            continue
        body.append(line)
    finish()
    return cf


# --------------------------------------------------------------------------- graph


def _clean_ref(ref: str) -> str:
    """Normalized include path with any classpath*:, classpath: or file: prefix removed."""
    r = ref.strip()
    for p in ("classpath*:", "classpath:", "file:"):
        if r.startswith(p):
            r = r[len(p) :]
    return normalize(r)


def resolve_file(ref: str, from_file: str, relative: bool, files: set[str]) -> str | None:
    """Repo path an include/file reference points to, or None if not found.

    Tries relative-to-includer and repo-root paths, then any file ending in the reference
    (classpath style), preferring the one closest to `from_file`.
    """
    r = _clean_ref(ref)
    if not r:
        return None
    here = posixpath.dirname(from_file)
    rel = (
        normalize(posixpath.normpath(posixpath.join(here, r)))
        if here
        else normalize(posixpath.normpath(r))
    )
    if relative and rel in files:
        return rel
    if r in files:
        return r
    if rel in files:
        return rel
    cands = [f for f in files if f.endswith("/" + r)]
    if not cands:
        return None
    # Prefer the candidate sharing the longest directory prefix with the including file.
    return max(cands, key=lambda c: (len(posixpath.commonprefix([c, from_file])), -len(c)))


def resolve_dir(ref: str, from_file: str, relative: bool, files: set[str]) -> list[str]:
    """Sorted changelog files an includeAll directory reference expands to.

    Falls back to any directory ending in the reference, keeping the root nearest `from_file`.
    """
    r = _clean_ref(ref).rstrip("/")
    here = posixpath.dirname(from_file)
    rel = normalize(posixpath.normpath(posixpath.join(here, r))) if here else r
    candidates_dirs = [rel, r] if relative else [r, rel]
    for d in candidates_dirs:
        hits = sorted(
            f for f in files if f.startswith(d + "/") and f.lower().endswith(CHANGELOG_EXTS)
        )
        if hits:
            return hits
    # classpath-style: any directory ending with r
    hits = sorted(
        f for f in files if ("/" + r + "/") in ("/" + f) and f.lower().endswith(CHANGELOG_EXTS)
    )
    if hits:
        # Keep only the first matching directory root to avoid crossing modules.
        roots = sorted({f[: ("/" + f).index("/" + r + "/") + len(r)] for f in hits})
        root = max(roots, key=lambda d: len(posixpath.commonprefix([d, from_file])))
        return [
            f for f in hits if f.startswith(root + "/") or (root == r and f.startswith(r + "/"))
        ]
    return []


class _Collector:
    """Builds the changelog Model for one snapshot (git ref)."""

    def __init__(self, snapshot, include: list[str], exclude: list[str], master_opt: list[str]):  # noqa: ANN001
        """Store the snapshot, path filters and configured master changelogs."""
        self.snap = snapshot
        self.include = include
        self.exclude = exclude
        self.master_opt = master_opt
        self.all_files = set(snapshot.list_files())
        self.model = Model()
        self.master_configured_missing: list[str] = []

    def parse(self, path: str) -> ChangelogFile | None:
        """Parse and cache a changelog-extension file; None if not one or unreadable."""
        if path in self.model.files:
            return self.model.files[path]
        if not path.lower().endswith(CHANGELOG_EXTS):
            return None
        text = self.snap.read_text(path)
        if text is None:
            return None
        cf = parse_changelog(path, text)
        self.model.files[path] = cf
        return cf

    def find_masters(self) -> list[str]:
        """Master changelog paths: configured ones, else Spring config, else name globs.

        Configured paths that don't resolve are recorded in master_configured_missing.
        """
        if self.master_opt:
            out = []
            for m in self.master_opt:
                if any(ch in m for ch in "*?[{"):
                    out.extend(filter_paths(self.all_files, [m], self.exclude))
                else:
                    hit = resolve_file(m, "", False, self.all_files)
                    if hit:
                        out.append(hit)
                    else:
                        self.master_configured_missing.append(m)
            return sorted(set(out))
        found: list[str] = []
        for cfg in filter_paths(self.all_files, _SPRING_FILES, self.exclude):
            text = self.snap.read_text(cfg) or ""
            for m in _SPRING_CHANGELOG.finditer(text):
                ref = m.group(1)
                if "${" in ref:
                    continue
                hit = resolve_file(ref, cfg, False, self.all_files)
                if hit:
                    found.append(hit)
        if not found:
            found = filter_paths(self.all_files, MASTER_NAME_GLOBS, self.exclude)
            found = [f for f in found if f.lower().endswith(CHANGELOG_EXTS)]
        return sorted(set(found))

    def build(self, track_missing: bool) -> Model:
        """Parse all changelogs, walk includes from the masters and resolve referenced files.

        With track_missing, unresolved non-optional includes are recorded as missing.
        """
        for p in filter_paths(self.all_files, self.include, self.exclude):
            self.parse(p)
        masters = self.find_masters()
        self.model.masters = masters
        if masters:
            reachable: set[str] = set()
            queue = list(masters)
            while queue:
                p = queue.pop()
                if p in reachable:
                    continue
                reachable.add(p)
                cf = self.parse(p)
                if cf is None:
                    continue
                for inc in cf.includes:
                    if inc.kind == "file":
                        target = resolve_file(inc.ref, p, inc.relative, self.all_files)
                        targets = [target] if target else []
                    else:
                        targets = resolve_dir(inc.ref, p, inc.relative, self.all_files)
                    if not targets:
                        if track_missing and not inc.optional:
                            self.model.missing_includes.append((p, inc))
                        continue
                    for t in targets:
                        tcf = self.parse(t)
                        if tcf is not None and not tcf.is_changelog and tcf.raw_sql is not None:
                            self.model.raw_included.add(t)
                        queue.append(t)
            self.model.reachable = reachable
        # Includes in changelogs not reached from a master are still validated.
        if track_missing:
            reached = self.model.reachable or set()
            for p, cf in list(self.model.files.items()):
                if p in reached:
                    continue
                for inc in cf.includes:
                    if inc.optional:
                        continue
                    if inc.kind == "file":
                        ok = resolve_file(inc.ref, p, inc.relative, self.all_files) is not None
                    else:
                        ok = bool(resolve_dir(inc.ref, p, inc.relative, self.all_files))
                    if not ok:
                        self.model.missing_includes.append((p, inc))
        self._resolve_sql_files()
        return self.model

    def _resolve_sql_files(self) -> None:
        """Resolve files changesets read; their content is part of the changeset checksum."""
        for cf in self.model.files.values():
            for cs in cf.changesets:
                extra = []
                for ch in cs.changes:
                    attr = _FILE_ATTR.get(ch.type)
                    if attr is None:
                        continue
                    ref = ch.attrs.get(attr)
                    if not ref:
                        continue
                    target = resolve_file(
                        ref,
                        cf.path,
                        _bool(ch.attrs.get("relativeToChangelogFile"), False),
                        self.all_files,
                    )
                    if target:
                        content = self.snap.read_text(target) or ""
                        if ch.type in _SQL_FILE_TYPES:
                            ch.sql = content
                        ch.attrs["_resolved"] = target
                        extra.append(_ws(content))
                    else:
                        ch.attrs["_missing"] = "true"
                cs.extra_canonical = "\n".join(extra)


# Change types that read a file, and the attribute naming it.
_FILE_ATTR = {
    "sqlFile": "path",
    "createProcedure": "path",
    "loadData": "file",
    "loadUpdateData": "file",
}
_SQL_FILE_TYPES = ("sqlFile", "createProcedure")


# --------------------------------------------------------------------------- dbms


def dbms_applies(dbms: str, dialect: str | None) -> bool:
    """Whether a changeset's dbms attribute (e.g. "postgresql,!h2", all, none) covers dialect.

    True when either is unknown/empty.
    """
    if not dbms or dialect is None:
        return True
    items = [normalize_dialect(x.strip().lstrip("!")) or "" for x in dbms.split(",") if x.strip()]
    negs = [x.strip().startswith("!") for x in dbms.split(",") if x.strip()]
    if "none" in items:
        return False
    if "all" in items:
        return True
    pos = [i for i, n in zip(items, negs, strict=False) if not n]
    neg = [i for i, n in zip(items, negs, strict=False) if n]
    if dialect in neg:
        return False
    return not pos or dialect in pos


# --------------------------------------------------------------------------- change-type risks


def _truthy(v: str | None) -> bool:
    """True for "true"/"1"/"yes" (any case); False for None or anything else."""
    return str(v).strip().lower() in ("true", "1", "yes") if v is not None else False


def changeset_created_tables(changesets: list[LBChangeSet]) -> set[str]:
    """Tables created (createTable or CREATE TABLE in sql) by these changesets."""
    from .sql import created_tables, normalize_table

    out: set[str] = set()
    for cs in changesets:
        for ch in cs.changes:
            if ch.type == "createTable":
                name = ch.attrs.get("tableName")
                if ch.attrs.get("schemaName") and name:
                    name = f"{ch.attrs['schemaName']}.{name}"
                if t := normalize_table(name):
                    out.add(t)
                    out.add(t.rsplit(".", 1)[-1])
            if ch.sql:
                for t in created_tables(ch.sql):
                    out.update((t, t.rsplit(".", 1)[-1]))
    return out


def change_risks(cs: LBChangeSet, dialect: str | None) -> list[SqlRisk]:
    """Deploy risks of a changeset from its change types and any SQL it runs.

    Flags drops, renames, unbounded delete/update, type changes, NOT NULL without default,
    unique/index locking, opaque or missing-file changes; SQL goes through analyze_sql.
    """
    out: list[SqlRisk] = []
    line = cs.line or 0

    from .sql import ACTION_DESTRUCTIVE, ACTION_LOCK, ACTION_RENAME, normalize_table, unique_risk

    def add(rule: str, sev: Severity, op: str, msg: str, action: str, *, scans: bool = False) -> None:
        """Append a risk for the current change, taking its table from the change attrs."""
        tbl = normalize_table(a.get("tableName") or a.get("baseTableName"))
        if tbl and a.get("schemaName"):
            tbl = normalize_table(f"{a.get('schemaName')}.{tbl}")
        out.append(SqlRisk(rule, sev, op, msg, action, "", line, tbl, scans))

    for ch in cs.changes:
        t, a = ch.type, ch.attrs
        table = a.get("tableName") or a.get("oldTableName") or a.get("viewName") or "?"
        if t == "dropTable":
            add(
                "destructive",
                Severity.HIGH,
                f"dropTable {table}",
                f"Drops table {table}",
                ACTION_DESTRUCTIVE,
            )
        elif t == "dropColumn":
            cols = [c.get("name") for c in ch.columns if c.get("name")] or [
                a.get("columnName", "?")
            ]
            for col in cols:
                add(
                    "destructive",
                    Severity.HIGH,
                    f"dropColumn {table}.{col}",
                    f"Drops column {table}.{col}",
                    ACTION_DESTRUCTIVE,
                )
        elif t == "mergeColumns":
            add(
                "destructive",
                Severity.HIGH,
                f"mergeColumns {table}",
                f"Merges (drops) columns of {table}",
                ACTION_DESTRUCTIVE,
            )
        elif t == "delete" and not (ch.where or "").strip():
            add(
                "destructive",
                Severity.HIGH,
                f"delete {table}",
                f"Deletes every row of {table}",
                ACTION_DESTRUCTIVE,
            )
        elif t == "update" and not (ch.where or "").strip():
            add(
                "destructive",
                Severity.HIGH,
                f"update {table}",
                f"Updates every row of {table}",
                "Confirm the full-table update is intended, batch it, and schedule a low-traffic window",
            )
        elif t in ("renameTable", "renameColumn", "renameView", "renameSequence"):
            what = (
                a.get("newTableName")
                or a.get("newColumnName")
                or a.get("newViewName")
                or a.get("newSequenceName")
                or ""
            )
            old = (
                a.get("oldColumnName")
                or a.get("oldTableName")
                or a.get("oldViewName")
                or a.get("oldSequenceName")
                or ""
            )
            add(
                "rename",
                Severity.HIGH,
                f"{t} {old}->{what}",
                f"Renames {old or table} to {what}" if what else f"{t} on {table}",
                ACTION_RENAME,
            )
        elif t == "modifyDataType":
            col = a.get("columnName", "?")
            add(
                "schema-change",
                Severity.MEDIUM,
                f"modifyDataType {table}.{col}",
                f"Changes the type of {table}.{col} to {a.get('newDataType', '?')}",
                "Verify the conversion is lossless and compatible with the running version; "
                "schedule a low-traffic window for large tables",
                scans=True,
            )
        elif t == "addNotNullConstraint":
            col = a.get("columnName", "?")
            if not a.get("defaultNullValue"):
                add(
                    "not-null-without-default",
                    Severity.HIGH,
                    f"addNotNullConstraint {table}.{col}",
                    f"Adds NOT NULL to {table}.{col} without defaultNullValue",
                    "Set defaultNullValue (or backfill NULLs first); fails if any NULLs exist",
                )
            else:
                add(
                    "schema-change",
                    Severity.MEDIUM,
                    f"addNotNullConstraint {table}.{col}",
                    f"Adds NOT NULL to {table}.{col} (updates NULL rows, scans the table)",
                    "Make sure the running version never writes NULL to this column",
                    scans=True,
                )
        elif t == "addColumn":
            for c in ch.columns:
                nullable = c.get("constraints.nullable")
                has_default = any(
                    k.startswith("defaultValue") or k == "valueComputed" for k in c
                ) or _truthy(c.get("autoIncrement"))
                if nullable is not None and not _truthy(nullable) and not has_default:
                    add(
                        "not-null-without-default",
                        Severity.HIGH,
                        f"addColumn {table}.{c.get('name', '?')} NOT NULL",
                        f"Adds NOT NULL column {table}.{c.get('name', '?')} without a default",
                        "Add a defaultValue (or add nullable, backfill, then add the constraint)",
                    )
        elif t in (
            "dropForeignKeyConstraint",
            "dropUniqueConstraint",
            "dropPrimaryKey",
            "dropAllForeignKeyConstraints",
            "dropView",
            "dropSequence",
            "dropProcedure",
            "dropFunction",
            "dropTrigger",
            "dropSynonym",
            "dropPackage",
        ):
            add(
                "schema-change",
                Severity.MEDIUM,
                f"{t} {table}",
                f"{t} on {a.get('baseTableName') or table}",
                "Confirm no running version or job depends on it",
            )
        elif t == "dropIndex":
            add(
                "schema-change",
                Severity.LOW,
                f"dropIndex {a.get('indexName', '?')}",
                f"Drops index {a.get('indexName', '?')}",
                "Check query plans that depend on it",
            )
        elif t in ("createIndex", "addUniqueConstraint", "addPrimaryKey"):
            if t != "createIndex" or _truthy(a.get("unique")):
                tbl = normalize_table(a.get("tableName"))
                if tbl and a.get("schemaName"):
                    tbl = normalize_table(f"{a.get('schemaName')}.{tbl}")
                ur = unique_risk(tbl, f"{t} on {table}")
                ur.line = line
                out.append(ur)
            if dialect == "mysql":
                continue  # InnoDB builds secondary indexes online
            sev = Severity.MEDIUM if dialect in ("postgresql", "oracle") else Severity.LOW
            add(
                "locking-ddl",
                sev,
                f"{t} on {table}",
                f"{t} on {table} locks writes while it builds"
                + ("" if dialect else " (dialect unknown)"),
                ACTION_LOCK + " (on PostgreSQL use a sql change with CREATE INDEX CONCURRENTLY "
                "and runInTransaction=false)",
            )
        elif t == "addForeignKeyConstraint":
            validate = a.get("validate")
            if dialect in (None, "postgresql") and (validate is None or _truthy(validate)):
                add(
                    "locking-ddl",
                    Severity.LOW,
                    f"addForeignKeyConstraint {a.get('baseTableName', '?')}",
                    f"Adding a foreign key validates every row of {a.get('baseTableName', '?')}",
                    "Add it with validate=false, then validate separately",
                )
        elif t in ("customChange", "executeCommand", "loadData", "loadUpdateData", "output"):
            if t in ("customChange", "executeCommand"):
                add(
                    "opaque-change",
                    Severity.LOW,
                    t,
                    f"{t} cannot be analysed statically",
                    "Review what it does before deploying",
                )
        if t in _FILE_ATTR and ch.attrs.get("_missing"):
            ref = a.get(_FILE_ATTR[t])
            add(
                "opaque-change",
                Severity.MEDIUM,
                f"{t} {ref}",
                f"{t} {ref} not found in the repository",
                "Fix the path; Liquibase will fail at startup",
            )
        if ch.sql:
            sql_risks = analyze_sql(ch.sql, dialect=dialect, base_line=ch.line or line or 1)
            if ch.type in _SQL_FILE_TYPES:  # lines refer to another file; point at the changeset
                for r in sql_risks:
                    r.line = line
            out.extend(sql_risks)
    return out


def needs_rollback(cs: LBChangeSet) -> bool:
    """True if the changeset has no rollback and a change Liquibase can't auto-roll back."""
    if cs.has_rollback:
        return False
    return any(ch.type not in AUTO_ROLLBACK for ch in cs.changes)


# --------------------------------------------------------------------------- adapter


def _as_list(v: Any) -> list[str]:
    """Option value as a list: None -> [], a string -> [string], else list(v)."""
    if v is None:
        return []
    return [v] if isinstance(v, str) else list(v)


# Extensions of files Liquibase reads: changelogs (xml/yaml/json/sql) and files changesets
# reference (sqlFile, createProcedure path, loadData/loadUpdateData csv).
_CHANGELOG_RELATED_EXTS = (
    ".xml", ".yaml", ".yml", ".json", ".sql", ".ddl", ".csv", ".tsv",
    ".pls", ".pkb", ".pks", ".prc", ".fnc", ".trg", ".vw", ".plsql", ".psql",
)


def _may_affect_changelogs(changes, include: list[str]) -> bool:  # noqa: ANN001
    """Whether any changed path could be a changelog or a file a changeset reads."""
    for c in changes:
        for p in (c.path, c.old_path):
            if p and (p.lower().endswith(_CHANGELOG_RELATED_EXTS) or match_any(include, p)):
                return True
    return False


class LiquibaseAdapter(Adapter):
    """Migrations adapter for Liquibase changelogs (XML, YAML, JSON, formatted SQL)."""

    OPTIONS = {
        "paths": Opt(list, DEFAULT_PATHS, "Globs of changelog files", item_type=str),
        "exclude": Opt(list, DEFAULT_EXCLUDE, "Globs to ignore", item_type=str),
        "master_changelog": Opt(
            (str, list), None, "Master changelog path(s)/glob(s); auto-detected when unset"
        ),
        "dialect": Opt(str, "auto", "Database dialect", choices=DIALECTS),
        "require_rollback": Opt(bool, True, "Flag new changesets that cannot be rolled back"),
    }

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Compare base and head changelog models and report structural and risk findings.

        Covers parse errors, duplicates, missing includes/masters, edited/deleted changesets,
        unincluded changelogs, and low-traffic, DDL and rollback risks of new changesets.
        """
        o = self.options
        ws = ctx.workspace
        include = list(o["paths"])
        exclude = [*o["exclude"], *ctx.exclude]
        masters_opt = _as_list(o.get("master_changelog"))
        full = ws.changes.full_scan

        # Fast path: nothing changed that could be a changelog or a file a changeset reads
        # (sqlFile, loadData csv, ...). Avoids parsing every changelog for code-only PRs.
        if not full and not _may_affect_changelogs(ws.changes.files, include):
            ctx.skipped = True
            ctx.summary = "No migration changes"
            return []

        head_collector = _Collector(ws.head, include, exclude, masters_opt)
        head = head_collector.build(track_missing=True)
        base = Model() if full else _Collector(ws.base, include, exclude, masters_opt).build(False)

        relevant = set(head.files) | set(base.files)
        for m in (head, base):
            for cf in m.files.values():
                for cs in cf.changesets:
                    for ch in cs.changes:
                        if ch.attrs.get("_resolved"):
                            relevant.add(ch.attrs["_resolved"])
        touched = [
            c
            for c in ws.changes.files
            if c.path in relevant or (c.old_path and c.old_path in relevant)
        ]
        if not full and not touched:
            ctx.skipped = True
            ctx.summary = "No migration changes"
            return []
        touched_paths = {c.path for c in touched} | {c.old_path for c in touched if c.old_path}

        o_dialect = normalize_dialect(o["dialect"])
        dialect = detect_dialect(ws.head, exclude) if o_dialect == "auto" else o_dialect
        findings: list[Finding] = []

        # -- structural problems (also reported in full-scan mode)
        for path, cf in sorted(head.files.items()):
            if cf.error and (full or path in touched_paths):
                findings.append(
                    ctx.finding(
                        "parse-error",
                        Severity.MEDIUM,
                        f"Changelog could not be parsed: {posixpath.basename(path)}",
                        action="Fix the changelog syntax; Liquibase will fail at startup",
                        detail=cf.error,
                        file=path,
                        subject=path,
                    )
                )
        for path, cf in base.files.items():
            if cf.error:
                ctx.notes.append(f"Base version of {path} could not be parsed; comparison skipped.")

        head_sets = head.changesets()
        counts = Counter(cs.key for cs in head_sets)
        for key, n in counts.items():
            if n > 1:
                first = next(cs for cs in head_sets if cs.key == key)
                findings.append(
                    ctx.finding(
                        "duplicate-changeset",
                        Severity.HIGH,
                        f"Duplicate changeset {key[2]} (author {key[1]})",
                        action="Give each changeset a unique id/author pair",
                        detail=f"{n} changesets share identity {key[0]}::{key[2]}::{key[1]}; "
                        "Liquibase refuses to run the changelog.",
                        file=first.file,
                        line=first.line,
                        subject=f"{key[1]}:{key[2]}",
                    )
                )

        for src, inc in head.missing_includes:
            if full or src in touched_paths:
                findings.append(
                    ctx.finding(
                        "include-missing",
                        Severity.HIGH,
                        f"Included changelog not found: {inc.ref}",
                        action="Fix the include path; Liquibase will fail at startup",
                        detail=f"{src} includes {inc.ref!r} ({'includeAll' if inc.kind == 'all' else 'include'}), "
                        "which does not resolve to any file in the repository.",
                        file=src,
                        line=inc.line,
                        subject=inc.ref,
                    )
                )

        if full:
            ctx.notes.append(
                "No baseline: only structural problems (parse errors, duplicates, broken includes) "
                "are reported; historical changesets are not treated as new."
            )
            ctx.summary = f"{len(head_sets)} changesets scanned (no baseline)"
            return findings

        # -- base vs head
        renames = {c.path: c.old_path for c in ws.changes.files if c.status == "R" and c.old_path}
        base_sets = base.changesets()
        base_by_key = {cs.key: cs for cs in base_sets}
        base_by_file = {(cs.file, cs.author, cs.id): cs for cs in base_sets}
        matched: set[tuple[str, str, str]] = set()
        new_sets: list[LBChangeSet] = []
        pairs: list[tuple[LBChangeSet, LBChangeSet]] = []
        identity_changes: dict[str, list[LBChangeSet]] = defaultdict(list)

        for cs in head_sets:
            b = base_by_key.get(cs.key)
            if b is not None:
                matched.add(b.key)
                pairs.append((b, cs))
                continue
            old_file = renames.get(cs.file, cs.file)
            b = base_by_file.get((old_file, cs.author, cs.id))
            if b is not None and b.key not in matched:
                matched.add(b.key)
                pairs.append((b, cs))
                identity_changes[cs.file].append(cs)
                continue
            new_sets.append(cs)

        for file, sets in identity_changes.items():
            old = renames.get(file, file)
            b0 = base_by_file.get((old, sets[0].author, sets[0].id))
            why = (
                f"moved from {old} to {file} without logicalFilePath"
                if old != file
                else f"logicalFilePath changed from {b0.identity_path if b0 else '?'} "
                f"to {sets[0].identity_path}"
            )
            findings.append(
                ctx.finding(
                    "changelog-renamed",
                    Severity.HIGH,
                    f"Changelog identity changed: {len(sets)} released changeset(s) will re-run",
                    action="Set logicalFilePath to the old path (or revert the move) so Liquibase "
                    "recognises the applied changesets",
                    detail=f"Changelog {why}. Liquibase identifies changesets by path+id+author, so the "
                    "already-applied changesets look new and will execute again.",
                    file=file,
                    subject=file,
                )
            )

        modified = 0
        analysed: list[LBChangeSet] = list(new_sets)
        for b, h in pairs:
            if b.checksum == h.checksum:
                continue
            modified += 1
            if h.run_on_change or h.run_always:
                findings.append(
                    ctx.finding(
                        "run-on-change",
                        Severity.INFO,
                        f"Changeset {h.id} changed and will re-run",
                        action="None (runOnChange/runAlways)",
                        file=h.file,
                        line=h.line,
                        subject=h.id,
                    )
                )
                analysed.append(h)
            elif h.valid_checksums:
                findings.append(
                    ctx.finding(
                        "checksum-acknowledged",
                        Severity.LOW,
                        f"Released changeset {h.id} modified (validCheckSum set)",
                        action="Confirm databases that already ran the old version are in the intended state",
                        file=h.file,
                        line=h.line,
                        subject=h.id,
                    )
                )
            else:
                findings.append(
                    ctx.finding(
                        "modified-changeset",
                        Severity.HIGH,
                        f"Released changeset {h.id} was modified",
                        action="Revert the edit and add a new changeset (checksum validation will fail "
                        "on every database that already ran it)",
                        detail=f"{h.file}: changeset {h.author}:{h.id} differs from {b.file} at the base "
                        "ref. Liquibase stores checksums and refuses to start on mismatch.",
                        file=h.file,
                        line=h.line,
                        subject=h.id,
                    )
                )

        for b in base_sets:
            if b.key in matched:
                continue
            if b.raw:
                continue
            findings.append(
                ctx.finding(
                    "deleted-changeset",
                    Severity.MEDIUM,
                    f"Released changeset {b.id} was removed",
                    action="Keep applied changesets in the changelog; removing one does not undo it "
                    "and breaks rollback/history",
                    detail=f"{b.author}:{b.id} existed in {b.file} at the base ref.",
                    file=b.file if ws.head.exists(b.file) else None,
                    subject=b.id,
                    deleted_from=b.file,
                )
            )

        # -- changelogs not reachable from the master
        if head.reachable is not None:
            for c in ws.changes.files:
                if c.status not in ("A", "R", "C"):
                    continue
                cf = head.files.get(c.path)
                if cf is None or not cf.is_changelog or not cf.changesets:
                    continue
                if c.path in head.reachable:
                    continue
                if (
                    c.status == "R"
                    and c.old_path
                    and base.reachable is not None
                    and c.old_path not in base.reachable
                ):
                    continue
                findings.append(
                    ctx.finding(
                        "changelog-not-included",
                        Severity.HIGH,
                        f"New changelog is not included from the master changelog: {posixpath.basename(c.path)}",
                        action="Add an include (or move it under an includeAll directory); otherwise "
                        "its changesets never run",
                        detail=f"Master changelog(s): {', '.join(head.masters)}",
                        file=c.path,
                        subject=c.path,
                    )
                )
        else:
            ctx.notes.append(
                "No master changelog found (set master_changelog); include reachability not checked."
            )
        for m in head_collector.master_configured_missing:
            findings.append(
                ctx.finding(
                    "master-missing",
                    Severity.MEDIUM,
                    f"Configured master changelog not found: {m}",
                    action="Fix migrations.master_changelog in release-agent.yaml",
                    subject=m,
                )
            )

        # -- risk analysis of new / re-running changesets
        patterns = low_traffic_patterns(ctx)
        new_tables = changeset_created_tables(analysed)
        risky = 0
        for cs in analysed:
            cs_dialect = dialect
            if cs.dbms:
                if not dbms_applies(cs.dbms, dialect):
                    continue
                single = [
                    normalize_dialect(x)
                    for x in cs.dbms.split(",")
                    if x.strip() and not x.strip().startswith("!")
                ]
                if dialect is None and len(single) == 1 and single[0] in DIALECTS:
                    cs_dialect = single[0]
            before = len(findings)
            lt = low_traffic_finding(
                ctx,
                patterns,
                unit=cs.id,
                kind="changeset",
                values=[cs.id, cs.labels, cs.context, cs.comment, posixpath.basename(cs.file)],
                file=cs.file,
                line=cs.line,
            )
            if lt:
                findings.append(lt)
            risks = change_risks(cs, cs_dialect)
            if (
                cs.run_in_transaction
                and any(ch.sql and uses_concurrently(ch.sql) for ch in cs.changes)
                and cs_dialect in (None, "postgresql")
            ):
                findings.append(
                    ctx.finding(
                        "concurrently-in-transaction",
                        Severity.HIGH,
                        f"Changeset {cs.id} uses CONCURRENTLY inside a transaction",
                        action='Set runInTransaction="false" on the changeset; PostgreSQL rejects '
                        "CREATE/DROP INDEX CONCURRENTLY in a transaction block",
                        file=cs.file,
                        line=cs.line,
                        subject=cs.id,
                    )
                )
            findings.extend(
                risks_to_findings(
                    ctx, risks, unit=cs.id, file=cs.file, line=cs.line, new_tables=new_tables
                )
            )
            if cs.run_always and cs in new_sets:
                findings.append(
                    ctx.finding(
                        "run-always",
                        Severity.INFO,
                        f"Changeset {cs.id} runs on every deploy",
                        action="None",
                        file=cs.file,
                        line=cs.line,
                        subject=cs.id,
                    )
                )
            if o["require_rollback"] and cs in new_sets and not cs.raw and needs_rollback(cs):
                types = sorted({ch.type for ch in cs.changes if ch.type not in AUTO_ROLLBACK})
                findings.append(
                    ctx.finding(
                        "missing-rollback",
                        Severity.LOW,
                        f"Changeset {cs.id} has no rollback",
                        action="Add a <rollback> block (or an explicit empty rollback if none is possible)",
                        detail=f"Change types without automatic rollback: {', '.join(types)}",
                        file=cs.file,
                        line=cs.line,
                        subject=cs.id,
                    )
                )
            if any(f.severity >= Severity.MEDIUM for f in findings[before:]):
                risky += 1

        parts = [f"{len(new_sets)} new changeset(s)"]
        if modified:
            parts.append(f"{modified} modified")
        ctx.summary = ", ".join(parts) + (f"; {risky} need attention" if risky else ", none risky")
        if dialect is None and o_dialect == "auto":
            ctx.notes.append(
                "Database dialect not detected; set migrations.dialect for precise locking advice."
            )
        return findings


__all__ = ["LiquibaseAdapter", "parse_changelog"]
