"""Flyway adapter: versioned (V), undo (U), repeatable (R) SQL and Java migrations."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass

from ...models import Finding, Severity
from ...util.paths import filter_paths
from ..base import Adapter, CheckContext, Opt
from .common import low_traffic_finding, low_traffic_patterns, risks_to_findings
from .sql import (
    DIALECTS,
    analyze_sql,
    created_tables,
    detect_dialect,
    normalize_dialect,
    sql_comments,
)

DEFAULT_LOCATIONS = ["**/db/migration/**", "**/db/migrations/**", "**/flyway/**"]
DEFAULT_EXCLUDE = ["**/src/test/**", "**/test/resources/**"]
JAVA_SUFFIXES = (".java", ".kt")
VENDOR_DIRS = {
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "oracle",
    "h2",
    "hsqldb",
    "sqlserver",
    "mssql",
    "db2",
    "sqlite",
    "derby",
    "cockroachdb",
    "redshift",
    "snowflake",
    "sybase",
    "informix",
    "firebird",
    "saphana",
    "hana",
    "bigquery",
    "spanner",
    "yugabytedb",
    "tidb",
}
_CALLBACK = re.compile(r"^(before|after)[A-Z]\w*?(__.*)?$")
_VERSION = re.compile(r"^\d+(?:[._]\d+)*$")


@dataclass
class Migration:
    """A Flyway migration file parsed from its name: kind, version, description, group."""

    path: str
    kind: str  # "V" | "U" | "R"
    version: tuple[int, ...] | None
    version_str: str
    description: str
    is_java: bool
    group: str

    @property
    def label(self) -> str:
        """Short display name: "R__<description>" for repeatables, else "<kind><version>"."""
        if self.kind == "R":
            return f"R__{self.description}"
        return f"{self.kind}{self.version_str}"


def normalize_version(raw: str) -> tuple[int, ...]:
    """Parse "1_2_0" / "1.2.0" into an int tuple, dropping trailing zeros (so 1.2 == 1.2.0)."""
    parts = [int(p) for p in re.split(r"[._]", raw)]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def version_display(v: tuple[int, ...]) -> str:
    """Dotted string form of a normalized version tuple."""
    return ".".join(map(str, v))


def location_globs(locations: list[str]) -> list[str]:
    """Turn Flyway locations into include globs; globs pass through unchanged.

    "classpath:x" matches x anywhere ("**/x/**"); "filesystem:x" and plain paths match "x/**".
    """
    out = []
    for loc in locations:
        loc = str(loc).strip()
        if any(c in loc for c in "*?[{"):
            out.append(loc)
            continue
        cp = False
        for p in ("classpath:", "filesystem:"):
            if loc.startswith(p):
                cp = p == "classpath:"
                loc = loc[len(p) :]
        loc = loc.strip("/")
        out.append(f"**/{loc}/**" if cp else f"{loc}/**")
    return out


def group_key(path: str) -> str:
    """Migrations only conflict within one module and one vendor directory.

    Module = path prefix before '/src/' (Maven/Gradle layout); vendor = a known database
    directory name (Flyway `{vendor}` locations)."""
    p = "/" + path
    idx = p.find("/src/")
    module = p[1:idx] if idx > 0 else ""
    vendor = ""
    for part in path.split("/")[:-1]:
        if part.lower() in VENDOR_DIRS:
            vendor = part.lower()
    return f"{module}|{vendor}"


class FlywayAdapter(Adapter):
    """Migrations adapter for Flyway: file naming, versions and history edits between refs."""

    OPTIONS = {
        "locations": Opt(
            list,
            DEFAULT_LOCATIONS,
            "Migration locations (globs, plain paths, or classpath:db/migration)",
            item_type=str,
        ),
        "exclude": Opt(list, DEFAULT_EXCLUDE, "Globs to ignore", item_type=str),
        "sql_migration_prefix": Opt(str, "V"),
        "undo_sql_migration_prefix": Opt(str, "U"),
        "repeatable_sql_migration_prefix": Opt(str, "R"),
        "sql_migration_separator": Opt(str, "__"),
        "sql_migration_suffixes": Opt(list, [".sql"], item_type=str),
        "java_migrations": Opt(bool, True, "Also track V<version>__Name.java/.kt migrations"),
        "out_of_order": Opt(bool, False, "Flyway outOfOrder is enabled"),
        "dialect": Opt(str, "auto", "Database dialect", choices=DIALECTS),
    }

    # -- parsing ---------------------------------------------------------------

    def _parse_name(self, path: str) -> Migration | str | None:
        """Migration, 'callback', 'invalid', or None when not a migration candidate."""
        o = self.options
        name = posixpath.basename(path)
        suffixes = tuple(s.lower() for s in o["sql_migration_suffixes"])
        is_java = name.lower().endswith(JAVA_SUFFIXES)
        if is_java and not o["java_migrations"]:
            return None
        if not (name.lower().endswith(suffixes) or is_java):
            return None
        stem = name
        for suf in (*o["sql_migration_suffixes"], *JAVA_SUFFIXES):
            if name.lower().endswith(suf.lower()):
                stem = name[: -len(suf)]
                break
        if _CALLBACK.match(stem):
            return "callback"
        sep = o["sql_migration_separator"]
        group = group_key(path)
        rp = o["repeatable_sql_migration_prefix"]
        if stem.startswith(rp + sep):
            desc = stem[len(rp + sep) :]
            if desc:
                return Migration(path, "R", None, "", desc, is_java, group)
            return None if is_java else "invalid"
        for kind, prefix in (
            ("V", o["sql_migration_prefix"]),
            ("U", o["undo_sql_migration_prefix"]),
        ):
            if stem.startswith(prefix) and sep in stem[len(prefix) :]:
                ver, desc = stem[len(prefix) :].split(sep, 1)
                if _VERSION.match(ver):
                    v = normalize_version(ver)
                    return Migration(path, kind, v, version_display(v), desc, is_java, group)
        # Java helper classes in a migration package are normal; only SQL names are validated.
        return None if is_java else "invalid"

    def _collect(self, snapshot, include, exclude):  # noqa: ANN001
        """Parsed migrations and the paths with invalid migration names in a snapshot."""
        migrations: list[Migration] = []
        invalid: list[str] = []
        for p in filter_paths(snapshot.list_files(), include, exclude):
            r = self._parse_name(p)
            if isinstance(r, Migration):
                migrations.append(r)
            elif r == "invalid":
                invalid.append(p)
        return migrations, invalid

    # -- run -------------------------------------------------------------------

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Compare base and head migrations and report naming, history and SQL risk findings.

        Covers invalid names, duplicates, out-of-order, modified/renamed/deleted migrations,
        orphan undo files, low-traffic matches and risky DDL in new or changed migrations.
        """
        o = self.options
        ws = ctx.workspace
        include = location_globs(o["locations"])
        exclude = [*o["exclude"], *ctx.exclude]
        full = ws.changes.full_scan

        touched = ws.changes.touched(include, exclude)
        touched = [
            c
            for c in touched
            if self._parse_name(c.path) is not None
            or (c.old_path and self._parse_name(c.old_path) is not None)
        ]
        if not full and not touched:
            ctx.skipped = True
            ctx.summary = "No migration changes"
            return []
        touched_paths = {c.path for c in touched} | {c.old_path for c in touched if c.old_path}

        head_migs, head_invalid = self._collect(ws.head, include, exclude)
        base_migs, _ = ([], []) if full else self._collect(ws.base, include, exclude)
        findings: list[Finding] = []

        sep = o["sql_migration_separator"]
        for p in head_invalid:
            if full or p in touched_paths:
                findings.append(
                    ctx.finding(
                        "invalid-name",
                        Severity.MEDIUM,
                        f"Migration file name not recognised by Flyway: {posixpath.basename(p)}",
                        action=f"Rename to {o['sql_migration_prefix']}<version>{sep}<description>.sql "
                        f"(or {o['repeatable_sql_migration_prefix']}{sep}<description>.sql); "
                        "Flyway skips or rejects it",
                        file=p,
                        subject=p,
                    )
                )

        # duplicates (per module/vendor group)
        def index(migs: list[Migration]):
            """Group migrations by (group, kind, version) and repeatables by (group, desc)."""
            ver: dict[tuple[str, str, tuple[int, ...]], list[Migration]] = defaultdict(list)
            rep: dict[tuple[str, str], list[Migration]] = defaultdict(list)
            for m in migs:
                if m.kind == "R":
                    rep[(m.group, m.description)].append(m)
                elif m.version is not None:
                    ver[(m.group, m.kind, m.version)].append(m)
            return ver, rep

        hv, hr = index(head_migs)
        bv, br = index(base_migs)
        for (_g, kind, v), items in sorted(hv.items(), key=lambda kv: kv[0][2]):
            if len(items) > 1:
                findings.append(
                    ctx.finding(
                        "duplicate-version",
                        Severity.HIGH,
                        f"Duplicate migration version {kind}{version_display(v)}",
                        action="Give each migration a unique version; Flyway refuses to migrate",
                        detail="Files: " + ", ".join(m.path for m in items),
                        file=items[-1].path,
                        subject=f"{kind}{version_display(v)}",
                    )
                )
        for (_g, desc), items in hr.items():
            if len(items) > 1:
                findings.append(
                    ctx.finding(
                        "duplicate-repeatable",
                        Severity.HIGH,
                        f"Duplicate repeatable migration R{sep}{desc}",
                        action="Give each repeatable migration a unique description",
                        detail="Files: " + ", ".join(m.path for m in items),
                        file=items[-1].path,
                        subject=f"R{sep}{desc}",
                    )
                )

        if full:
            ctx.notes.append(
                "No baseline: only structural problems (naming, duplicates) are reported; "
                "historical migrations are not treated as new."
            )
            ctx.summary = f"{len(head_migs)} migrations scanned (no baseline)"
            return findings

        o_dialect = normalize_dialect(o["dialect"])
        dialect = detect_dialect(ws.head, exclude) if o_dialect == "auto" else o_dialect
        patterns = low_traffic_patterns(ctx)

        def content(snap, path: str) -> str:  # noqa: ANN001
            """File text with BOM stripped and line endings normalized, for comparison."""
            t = snap.read_text(path) or ""
            return t.lstrip("﻿").replace("\r\n", "\n").replace("\r", "\n")

        max_base: dict[str, tuple[int, ...]] = {}
        for g, kind, v in bv:
            if kind == "V" and (g not in max_base or v > max_base[g]):
                max_base[g] = v

        to_analyse: list[Migration] = []
        new_count = modified = 0

        # versioned
        for key, items in hv.items():
            g, kind, v = key
            if kind != "V":
                continue
            h = items[0]
            b = bv.get(key, [None])[0]
            if b is None:
                new_count += 1
                to_analyse.append(h)
                if g in max_base and v < max_base[g]:
                    if o["out_of_order"]:
                        findings.append(
                            ctx.finding(
                                "out-of-order",
                                Severity.INFO,
                                f"{h.label} is older than released {version_display(max_base[g])}; "
                                "applied out of order",
                                action="None (outOfOrder enabled)",
                                file=h.path,
                                subject=h.label,
                            )
                        )
                    else:
                        findings.append(
                            ctx.finding(
                                "out-of-order",
                                Severity.HIGH,
                                f"New migration {h.label} is older than released {version_display(max_base[g])}",
                                action="Renumber it above the latest released version (Flyway ignores or "
                                "rejects it unless outOfOrder is enabled)",
                                file=h.path,
                                subject=h.label,
                            )
                        )
                continue
            if content(ws.base, b.path) != content(ws.head, h.path):
                modified += 1
                if h.is_java:
                    findings.append(
                        ctx.finding(
                            "modified-migration",
                            Severity.MEDIUM,
                            f"Released Java migration {h.label} was modified",
                            action="Java migrations are not re-run; add a new migration for the change",
                            file=h.path,
                            subject=h.label,
                        )
                    )
                else:
                    findings.append(
                        ctx.finding(
                            "modified-migration",
                            Severity.HIGH,
                            f"Released migration {h.label} was modified",
                            action="Revert the edit and add a new migration (checksum validation fails on "
                            "every database that already applied it)",
                            file=h.path,
                            subject=h.label,
                        )
                    )
            if b.description != h.description:
                findings.append(
                    ctx.finding(
                        "description-changed",
                        Severity.MEDIUM,
                        f"Released migration {h.label} was renamed ({b.description} -> {h.description})",
                        action="Restore the original description or run flyway repair; validate fails "
                        "on description mismatch",
                        file=h.path,
                        subject=h.label,
                    )
                )

        # deleted (versioned and repeatable)
        for key, items in bv.items():
            if key[1] != "V" or key in hv:
                continue
            b = items[0]
            findings.append(
                ctx.finding(
                    "deleted-migration",
                    Severity.MEDIUM,
                    f"Released migration {b.label} was removed",
                    action="Keep applied migrations (or configure ignoreMigrationPatterns '*:missing'); "
                    "validate fails on missing applied migrations",
                    detail=f"Was {b.path} at the base ref.",
                    subject=b.label,
                )
            )
        for key, items in br.items():
            if key in hr:
                continue
            b = items[0]
            findings.append(
                ctx.finding(
                    "deleted-migration",
                    Severity.MEDIUM,
                    f"Repeatable migration {b.label} was removed",
                    action="Keep it or configure ignoreMigrationPatterns '*:missing'; drop its objects "
                    "explicitly if intended",
                    detail=f"Was {b.path} at the base ref.",
                    subject=b.label,
                )
            )

        # repeatables
        for key, items in hr.items():
            h = items[0]
            b = br.get(key, [None])[0]
            if b is None:
                new_count += 1
                to_analyse.append(h)
            elif content(ws.base, b.path) != content(ws.head, h.path):
                modified += 1
                findings.append(
                    ctx.finding(
                        "repeatable-changed",
                        Severity.INFO,
                        f"Repeatable migration {h.label} changed and will re-run",
                        action="None",
                        file=h.path,
                        subject=h.label,
                    )
                )
                to_analyse.append(h)

        # undo without a matching versioned migration
        for (g, kind, v), items in hv.items():
            if kind == "U" and (g, "V", v) not in hv and items[0].path in touched_paths:
                findings.append(
                    ctx.finding(
                        "undo-without-migration",
                        Severity.LOW,
                        f"Undo migration {items[0].label} has no matching V{version_display(v)}",
                        action="Check the version number",
                        file=items[0].path,
                        subject=items[0].label,
                    )
                )

        risky = 0
        texts = {m.path: ("" if m.is_java else content(ws.head, m.path)) for m in to_analyse}
        new_tables: set[str] = set()
        for t in (x for m in to_analyse for x in created_tables(texts[m.path], dialect=dialect)):
            new_tables.update((t, t.rsplit(".", 1)[-1]))
        for m in to_analyse:
            before = len(findings)
            text = texts[m.path]
            lt = low_traffic_finding(
                ctx,
                patterns,
                unit=m.label,
                kind="migration",
                values=[
                    posixpath.basename(m.path),
                    m.description.replace("_", " "),
                    sql_comments(text) if text else None,
                ],
                file=m.path,
                line=1,
            )
            if lt:
                findings.append(lt)
            if m.is_java:
                findings.append(
                    ctx.finding(
                        "opaque-change",
                        Severity.LOW,
                        f"Java migration {m.label} cannot be analysed",
                        action="Review what it does before deploying",
                        file=m.path,
                        subject=m.label,
                    )
                )
            else:
                risks = analyze_sql(text, dialect=dialect)
                findings.extend(
                    risks_to_findings(
                        ctx, risks, unit=m.label, file=m.path, line=1, new_tables=new_tables
                    )
                )
            if any(f.severity >= Severity.MEDIUM for f in findings[before:]):
                risky += 1

        parts = [f"{new_count} new migration(s)"]
        if modified:
            parts.append(f"{modified} modified")
        ctx.summary = ", ".join(parts) + (f"; {risky} need attention" if risky else ", none risky")
        if dialect is None and o_dialect == "auto":
            ctx.notes.append(
                "Database dialect not detected; set migrations.dialect for precise locking advice."
            )
        return findings
