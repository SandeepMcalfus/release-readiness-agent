"""SQL risk analyser shared by the Liquibase and Flyway adapters.

Works on raw SQL text: comments and string literals are masked (so keywords inside
them never match), the script is split into statements, and each statement is
classified against a list of destructive / locking patterns. Dialect-aware where it
matters (CREATE INDEX CONCURRENTLY on PostgreSQL, ONLINE on Oracle).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ...models import Severity
from ...util.text import line_of_offset, strip_sql_comments, truncate

DIALECT_ALIASES = {
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "pg": "postgresql",
    "mysql": "mysql",
    "mariadb": "mysql",
    "oracle": "oracle",
    "mssql": "mssql",
    "sqlserver": "mssql",
    "sql-server": "mssql",
    "auto": "auto",
}
DIALECTS = ("auto", "postgresql", "mysql", "oracle", "mssql")


def normalize_dialect(value: str | None) -> str | None:
    """Canonical dialect name via DIALECT_ALIASES (e.g. "pg" -> "postgresql"); None if empty."""
    if not value:
        return None
    return DIALECT_ALIASES.get(str(value).strip().lower(), str(value).strip().lower())


@dataclass
class SqlStatement:
    """One statement split from a SQL script, with its masked form and position."""

    text: str  # original text (stripped)
    masked: str  # comments/literals blanked, whitespace collapsed, upper-cased
    offset: int  # offset of the statement in the script
    line: int  # 1-based line in the script


@dataclass
class SqlRisk:
    """A deploy risk found in a SQL statement; turned into a finding by risks_to_findings."""

    rule: str  # rule suffix, e.g. "destructive"
    severity: Severity
    op: str  # short operation label, e.g. "DROP TABLE orders"
    message: str  # title-ready message
    action: str
    statement: str
    line: int
    table: str | None = None  # target table (normalised), when known
    scans: bool = False  # cost grows with table size (rewrite / full scan / lock while building)


# --------------------------------------------------------------------------- lexing


def mask_sql(sql: str, *, backslash_escapes: bool = False) -> str:
    """Return sql with comments and string-literal contents replaced by spaces.

    Length and newlines are preserved so offsets/line numbers stay valid.
    Handles '--' and '/* */' comments, '' escapes, PostgreSQL dollar quoting,
    and double-quoted / backtick identifiers (kept, but ';' inside them is ignored).
    """
    out = list(sql)
    n = len(sql)

    def blank(a: int, b: int) -> None:
        """Replace out[a:b] with spaces, keeping newlines."""
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    dollar = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")
    while i < n:
        c = sql[i]
        if c == "-" and sql.startswith("--", i):
            j = sql.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif c == "/" and sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif c == "'":
            j = i + 1
            while j < n:
                if backslash_escapes and sql[j] == "\\":
                    j += 2
                    continue
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            blank(i + 1, j)
            i = j + 1
        elif c in ('"', "`"):
            j = sql.find(c, i + 1)
            j = n if j < 0 else j
            for k in range(i + 1, j):  # ';' inside identifiers must not split
                if out[k] == ";":
                    out[k] = " "
            i = j + 1
        elif c == "$":
            m = dollar.match(sql, i)
            if m and (i == 0 or not (sql[i - 1].isalnum() or sql[i - 1] == "_")):
                tag = m.group(0)
                j = sql.find(tag, m.end())
                j = n if j < 0 else j
                blank(m.end(), j)
                i = j + len(tag)
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


_TERMINATOR_LINE = re.compile(r"^[ \t]*(/|GO)[ \t]*$", re.M | re.I)


def split_statements(sql: str, *, dialect: str | None = None) -> list[SqlStatement]:
    """Split a script into statements on ';' outside comments, literals and identifiers.

    A line holding only '/' (Oracle) or 'GO' (SQL Server) also ends a statement.
    """
    if not sql:
        return []
    masked = mask_sql(sql, backslash_escapes=(dialect == "mysql"))
    # Oracle '/' and SQL Server 'GO' on their own line terminate a batch.
    masked = _TERMINATOR_LINE.sub(lambda m: ";" + " " * (len(m.group(0)) - 1), masked)
    out: list[SqlStatement] = []
    start = 0
    for idx, ch in enumerate(masked + ";"):
        if ch != ";":
            continue
        seg_masked = masked[start:idx]
        if seg_masked.strip():
            lead = len(seg_masked) - len(seg_masked.lstrip())
            off = start + lead
            out.append(
                SqlStatement(
                    text=sql[off:idx].strip(),
                    masked=" ".join(seg_masked.split()).upper(),
                    offset=off,
                    line=line_of_offset(sql, off),
                )
            )
        start = idx + 1
    return out


def sql_comments(sql: str) -> str:
    """All comment text in a script (used for low-traffic label matching)."""
    parts = re.findall(r"--([^\n]*)", sql) + re.findall(r"/\*(.*?)\*/", sql, flags=re.S)
    return " ".join(p.strip() for p in parts)


def _split_top_level(s: str, sep: str = ",") -> list[str]:
    """Split on `sep` outside parentheses, stripping each part (e.g. ALTER TABLE actions)."""
    parts, depth, cur = [], 0, []
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


# --------------------------------------------------------------------------- classification

_IDENT = r'(?:"[^"]*"|`[^`]*`|\[[^\]]*\]|[\w$#.]+)'
_ALTER_TABLE = re.compile(
    rf"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?({_IDENT}(?:\.{_IDENT})?)\s+(.*)$", re.S
)
_NOT_COLUMN_AFTER_DROP = (
    "CONSTRAINT",
    "INDEX",
    "KEY",
    "PRIMARY",
    "FOREIGN",
    "PARTITION",
    "CHECK",
    "DEFAULT",
    "PERIOD",
    "SYSTEM",
    "UNIQUE",
    "TRIGGER",
    "NOT",
    "IDENTITY",
    "EXPRESSION",
)

ACTION_DESTRUCTIVE = (
    "Confirm no running version still uses it (expand/contract), back up the data, "
    "and schedule a low-traffic window"
)
ACTION_RENAME = (
    "Use expand/contract (add new, migrate, drop old in a later release) so the running "
    "version keeps working during the rollout"
)
ACTION_LOCK = "Schedule a low-traffic window or use an online variant"


def analyze_sql(sql: str, *, dialect: str | None = None, base_line: int = 1) -> list[SqlRisk]:
    """Classify every statement of a script. base_line shifts reported line numbers."""
    dialect = normalize_dialect(dialect)
    if dialect == "auto":
        dialect = None
    risks: list[SqlRisk] = []
    for st in split_statements(sql, dialect=dialect):
        line = base_line + st.line - 1
        table = statement_table(st.text)
        for r in _classify(st.masked, dialect):
            r.statement = truncate(st.text, 300)
            r.line = line
            # the original text keeps quoted identifiers that `masked` blanks out
            if table and r.table != table:
                if r.rule == "unique-on-existing-data":
                    r = unique_risk(table, r.op.rsplit(" on ", 1)[0] + f" on {table}")
                    r.statement, r.line = truncate(st.text, 300), line
                r.table = table
            risks.append(r)
    return risks


def normalize_table(name: str | None) -> str | None:
    """'"Public"."Orders"' -> 'public.orders'; None/'?'/'' -> None."""
    if not name:
        return None
    parts = [p.strip().strip('"`[]').lower() for p in str(name).split(".")]
    parts = [p for p in parts if p]
    if not parts or parts == ["?"]:
        return None
    return ".".join(parts)


_PART = r'(?:"[^"]*"|`[^`]*`|\[[^\]]*\]|[\w$#]+)'
_TBL = rf"({_PART}(?:\s*\.\s*{_PART}){{0,2}})"  # [db.][schema.]table, each part maybe quoted
_STATEMENT_TABLE = [
    re.compile(flags=re.I, pattern=rf"^CREATE\s+(?:UNIQUE\s+)?(?:CLUSTERED\s+|NONCLUSTERED\s+|BITMAP\s+)?INDEX\b.*?"
               rf"\bON\s+(?:ONLY\s+)?{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^LOCK\s+TABLES?\s+(?:ONLY\s+)?{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^VACUUM\s+FULL\s+(?:VERBOSE\s+|ANALYZE\s+)*{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^CLUSTER\s+(?:VERBOSE\s+)?{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^REINDEX\s+(?:\([^)]*\)\s+)?TABLE\s+(?:CONCURRENTLY\s+)?{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^DELETE\s+(?:FROM\s+)?(?:ONLY\s+)?{_TBL}"),
    re.compile(flags=re.I, pattern=rf"^UPDATE\s+(?:ONLY\s+)?{_TBL}"),
]
_CREATE_TABLE = re.compile(
    flags=re.I,
    pattern=rf"^CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL\s+|LOCAL\s+)?(?:TEMPORARY|TEMP)\s+|UNLOGGED\s+)?"
    rf"TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{_TBL}",
)


def _clean(text: str) -> str:
    """Comments removed, whitespace collapsed; quoted identifiers kept (unlike `masked`)."""
    return re.sub(r"\s+", " ", strip_sql_comments(text or "")).strip()


def statement_table(text: str) -> str | None:
    """Target table of one SQL statement, when it has one."""
    clean = _clean(text)
    for rx in _STATEMENT_TABLE:
        m = rx.match(clean)
        if m:
            return normalize_table(m.group(1))
    return None


def created_tables(sql: str, *, dialect: str | None = None) -> set[str]:
    """Tables created by CREATE TABLE statements in a script."""
    out: set[str] = set()
    for st in split_statements(sql or "", dialect=dialect):
        m = _CREATE_TABLE.match(_clean(st.text))
        if m and (t := normalize_table(m.group(1))):
            out.add(t)
    return out


ACTION_UNIQUE = (
    "Check existing rows for duplicates first (SELECT <cols>, COUNT(*) ... GROUP BY <cols> "
    "HAVING COUNT(*) > 1); the migration fails on deploy if any exist"
)


def unique_risk(table: str | None, op: str) -> SqlRisk:
    """A unique index/constraint on an existing table fails if the data already has duplicates."""
    t = normalize_table(table)
    return SqlRisk(
        "unique-on-existing-data",
        Severity.MEDIUM,
        op,
        f"Unique index/constraint on existing table {t or '?'} fails if duplicates exist",
        ACTION_UNIQUE,
        "",
        0,
        table=t,
        scans=True,
    )


def uses_concurrently(sql: str) -> bool:
    """True if any statement uses the CONCURRENTLY keyword outside comments and literals."""
    return any(re.search(r"\bCONCURRENTLY\b", st.masked) for st in split_statements(sql or ""))


def _risk(
    rule: str,
    sev: Severity,
    op: str,
    message: str,
    action: str,
    *,
    table: str | None = None,
    scans: bool = False,
) -> SqlRisk:
    """SqlRisk with no statement/line yet (filled in by the caller) and a normalized table."""
    return SqlRisk(rule, sev, op, message, action, "", 0, normalize_table(table), scans)


def _name(raw: str) -> str:
    """Identifier without surrounding quotes/backticks/brackets, lower-cased."""
    return raw.strip().strip('"`[]').lower()


def _classify(m: str, dialect: str | None) -> list[SqlRisk]:
    """Risks for one masked statement: drops, truncates, unbounded DML, renames, index/lock DDL.

    ALTER TABLE is delegated to _alter_table_risks and CREATE INDEX to _index_risk.
    """
    out: list[SqlRisk] = []
    # m is upper-cased, whitespace-collapsed, comments/literals masked
    if re.match(r"^DROP\s+TABLE\b", m):
        tbl = re.sub(r"^DROP\s+TABLE\s+(IF\s+EXISTS\s+)?", "", m).split(" ")[0]
        out.append(
            _risk(
                "destructive",
                Severity.HIGH,
                f"DROP TABLE {_name(tbl)}",
                f"Drops table {_name(tbl)}",
                ACTION_DESTRUCTIVE,
            )
        )
    elif re.match(r"^DROP\s+(SCHEMA|DATABASE|USER|ROLE)\b", m):
        kind = m.split(" ")[1]
        out.append(
            _risk(
                "destructive",
                Severity.HIGH,
                f"DROP {kind}",
                f"Drops a {kind.lower()}",
                ACTION_DESTRUCTIVE,
            )
        )
    elif re.match(r"^TRUNCATE\b", m):
        tbl = re.sub(r"^TRUNCATE\s+(TABLE\s+)?(ONLY\s+)?", "", m).split(" ")[0]
        out.append(
            _risk(
                "destructive",
                Severity.HIGH,
                f"TRUNCATE {_name(tbl)}",
                f"Truncates table {_name(tbl)}",
                ACTION_DESTRUCTIVE,
            )
        )
    elif re.match(r"^DELETE\b", m):
        if not re.search(r"\bWHERE\b", m):
            tbl = re.sub(r"^DELETE\s+(FROM\s+)?", "", m).split(" ")[0]
            out.append(
                _risk(
                    "destructive",
                    Severity.HIGH,
                    f"DELETE without WHERE on {_name(tbl)}",
                    f"Deletes every row of {_name(tbl)}",
                    ACTION_DESTRUCTIVE,
                )
            )
    elif re.match(r"^UPDATE\b", m):
        if not re.search(r"\bWHERE\b", m):
            tbl = re.sub(r"^UPDATE\s+(ONLY\s+)?", "", m).split(" ")[0]
            out.append(
                _risk(
                    "destructive",
                    Severity.HIGH,
                    f"UPDATE without WHERE on {_name(tbl)}",
                    f"Updates every row of {_name(tbl)}",
                    "Confirm the full-table update is intended, batch it, and schedule "
                    "a low-traffic window",
                )
            )
    elif re.match(r"^RENAME\s+TABLE\b", m) or re.search(r"\bSP_RENAME\b", m):
        out.append(
            _risk("rename", Severity.HIGH, "RENAME", "Renames a table/column", ACTION_RENAME)
        )
    elif re.match(
        r"^DROP\s+(MATERIALIZED\s+VIEW|VIEW|SEQUENCE|FUNCTION|PROCEDURE|TRIGGER|TYPE|SYNONYM|PACKAGE)\b",
        m,
    ):
        kind = re.match(
            r"^DROP\s+(MATERIALIZED\s+VIEW|VIEW|SEQUENCE|FUNCTION|PROCEDURE|TRIGGER|TYPE|SYNONYM|PACKAGE)",
            m,
        ).group(1)
        out.append(
            _risk(
                "schema-change",
                Severity.MEDIUM,
                f"DROP {kind}",
                f"Drops a {kind.lower()}",
                "Confirm no running version or job still depends on it",
            )
        )
    elif re.match(r"^DROP\s+INDEX\b", m):
        sev = Severity.LOW
        out.append(
            _risk(
                "schema-change",
                sev,
                "DROP INDEX",
                "Drops an index",
                "Check query plans that depend on it"
                + (" (use DROP INDEX CONCURRENTLY)" if dialect == "postgresql" else ""),
            )
        )
    elif re.match(r"^CREATE\s+(UNIQUE\s+)?(CLUSTERED\s+|NONCLUSTERED\s+|BITMAP\s+)?INDEX\b", m):
        out.extend(_index_risk(m, dialect))
        if re.match(r"^CREATE\s+UNIQUE\b", m):
            tbl = statement_table(m)  # refined from the original text in analyze_sql
            out.append(unique_risk(tbl, f"CREATE UNIQUE INDEX on {tbl or '?'}"))
    elif re.match(r"^LOCK\s+TABLES?\b", m):
        out.append(
            _risk("locking-ddl", Severity.MEDIUM, "LOCK TABLE", "Explicit table lock", ACTION_LOCK)
        )
    elif re.match(r"^(VACUUM\s+FULL|CLUSTER)\b", m) or (
        re.match(r"^REINDEX\b", m) and "CONCURRENTLY" not in m
    ):
        out.append(
            _risk(
                "locking-ddl",
                Severity.MEDIUM,
                m.split(" ")[0],
                "Rewrites/locks the table",
                ACTION_LOCK,
            )
        )
    elif re.match(r"^ALTER\s+TABLE\b", m):
        out.extend(_alter_table_risks(m, dialect))
    return out


def _index_risk(m: str, dialect: str | None) -> list[SqlRisk]:
    """locking-ddl risk for a CREATE INDEX that isn't CONCURRENTLY/ONLINE.

    MEDIUM on PostgreSQL and Oracle, none on MySQL (online by default), LOW if dialect unknown.
    """
    online = "CONCURRENTLY" in m or re.search(r"\bONLINE\b", m)
    if online:
        return []
    if dialect == "postgresql":
        return [
            _risk(
                "locking-ddl",
                Severity.MEDIUM,
                "CREATE INDEX",
                "CREATE INDEX without CONCURRENTLY blocks writes",
                "Use CREATE INDEX CONCURRENTLY (outside a transaction) or schedule a "
                "low-traffic window",
            )
        ]
    if dialect == "oracle":
        return [
            _risk(
                "locking-ddl",
                Severity.MEDIUM,
                "CREATE INDEX",
                "CREATE INDEX without ONLINE blocks DML",
                "Use CREATE INDEX ... ONLINE or schedule a low-traffic window",
            )
        ]
    if dialect in ("mysql",):
        return []  # InnoDB builds secondary indexes online by default
    return [
        _risk(
            "locking-ddl",
            Severity.LOW,
            "CREATE INDEX",
            "Index build may lock the table (dialect unknown)",
            "Check the build is online for your database (e.g. CONCURRENTLY on PostgreSQL)",
        )
    ]


def _alter_table_risks(m: str, dialect: str | None) -> list[SqlRisk]:
    """Risks for each comma-separated action of a masked ALTER TABLE statement.

    Covers dropped columns/constraints, renames, type changes, SET NOT NULL, repartitioning,
    new foreign/unique/primary keys and NOT NULL columns added without a default.
    """
    mt = _ALTER_TABLE.match(m)
    if not mt:
        return []
    table = _name(mt.group(1))
    out: list[SqlRisk] = []
    for action in _split_top_level(mt.group(2)):
        a = action.strip()
        if re.match(r"^DROP\b", a):
            rest = re.sub(r"^DROP\s+", "", a)
            if re.match(r"^COLUMN\b", rest) or (
                rest
                and rest.split(" ")[0] not in _NOT_COLUMN_AFTER_DROP
                and not rest.startswith("IF EXISTS " + "CONSTRAINT")
            ):
                col = re.sub(r"^(COLUMN\s+)?(IF\s+EXISTS\s+)?", "", rest).split(" ")[0]
                if col in _NOT_COLUMN_AFTER_DROP:
                    continue
                out.append(
                    _risk(
                        "destructive",
                        Severity.HIGH,
                        f"DROP COLUMN {table}.{_name(col)}",
                        f"Drops column {table}.{_name(col)}",
                        ACTION_DESTRUCTIVE,
                    )
                )
            elif re.match(
                r"^(CONSTRAINT|FOREIGN\s+KEY|PRIMARY\s+KEY|UNIQUE|CHECK|INDEX|KEY)\b", rest
            ):
                kind = rest.split(" ")[0]
                out.append(
                    _risk(
                        "schema-change",
                        Severity.MEDIUM,
                        f"DROP {kind} on {table}",
                        f"Drops a {kind.lower()} on {table}",
                        "Confirm data integrity no longer depends on it",
                    )
                )
        elif re.match(r"^RENAME\b", a):
            out.append(
                _risk(
                    "rename",
                    Severity.HIGH,
                    f"RENAME on {table}",
                    f"Renames {table} or one of its columns",
                    ACTION_RENAME,
                )
            )
        elif re.match(r"^CHANGE\s+(COLUMN\s+)?", a):  # MySQL CHANGE old new type
            parts = re.sub(r"^CHANGE\s+(COLUMN\s+)?", "", a).split(" ")
            if len(parts) >= 2 and _name(parts[0]) != _name(parts[1]):
                out.append(
                    _risk(
                        "rename",
                        Severity.HIGH,
                        f"CHANGE COLUMN {table}.{_name(parts[0])}",
                        f"Renames column {table}.{_name(parts[0])}",
                        ACTION_RENAME,
                    )
                )
            else:
                out.append(_type_change(table, parts[0] if parts else "?"))
        elif re.match(r"^MODIFY\s+PARTITION\s+BY\b", a, re.I):
            # Oracle 12.2+: convert a table to partitioned. Rewrites all data.
            online = bool(re.search(r"\bONLINE\b", a, re.I))
            out.append(
                _risk(
                    "locking-ddl",
                    Severity.LOW if online else Severity.MEDIUM,
                    f"MODIFY PARTITION BY on {table}",
                    f"Repartitions {table} (rewrites the whole table"
                    + (", online)" if online else "; blocks DML without ONLINE)"),
                    "Run in a low-traffic window; prefer the ONLINE clause",
                )
            )
        elif re.match(r"^MODIFY\s+(SUB)?PARTITION\b|^MODIFY\s+(LOB|DEFAULT\s+ATTRIBUTES|CONSTRAINT|"
                      r"NESTED\s+TABLE|VARRAY)\b", a, re.I):
            pass  # table-level storage/constraint clause, not a column type change
        elif re.match(r"^MODIFY\b", a):
            col = re.sub(r"^MODIFY\s+(COLUMN\s+)?\(?", "", a).split(" ")[0]
            out.append(_type_change(table, col))
        elif re.match(r"^ALTER\s+(COLUMN\s+)?\S+\s+(SET\s+DATA\s+)?TYPE\b", a):
            col = re.sub(r"^ALTER\s+(COLUMN\s+)?", "", a).split(" ")[0]
            out.append(_type_change(table, col))
        elif re.match(r"^ALTER\s+(COLUMN\s+)?\S+\s+SET\s+NOT\s+NULL\b", a):
            col = re.sub(r"^ALTER\s+(COLUMN\s+)?", "", a).split(" ")[0]
            out.append(
                _risk(
                    "schema-change",
                    Severity.MEDIUM,
                    f"SET NOT NULL {table}.{_name(col)}",
                    f"Adds NOT NULL to {table}.{_name(col)} (full scan; fails if NULLs exist)",
                    "Backfill NULLs first and make sure the running version never writes NULL",
                    scans=True,
                )
            )
        elif dialect == "mssql" and re.match(r"^ALTER\s+COLUMN\s+\S+\s+\S+", a):
            col = re.sub(r"^ALTER\s+COLUMN\s+", "", a).split(" ")[0]
            out.append(_type_change(table, col))
        elif re.match(r"^ADD\b", a):
            rest = re.sub(r"^ADD\s+", "", a)
            if re.match(r"^(CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY\b", rest):
                if dialect in (None, "postgresql") and "NOT VALID" not in rest:
                    out.append(
                        _risk(
                            "locking-ddl",
                            Severity.LOW,
                            f"ADD FOREIGN KEY on {table}",
                            f"Adding a foreign key validates every row of {table}",
                            "Add it NOT VALID, then VALIDATE CONSTRAINT separately",
                        )
                    )
            elif re.match(r"^(CONSTRAINT\s+\S+\s+)?(PRIMARY\s+KEY|UNIQUE)\b", rest):
                out.append(
                    _risk(
                        "locking-ddl",
                        Severity.LOW,
                        f"ADD UNIQUE/PK on {table}",
                        f"Builds an index on {table} while locking it",
                        "Build the index concurrently first, then attach the constraint",
                    )
                )
                if "USING INDEX" not in rest:  # USING INDEX attaches an already-built index
                    out.append(unique_risk(table, f"ADD UNIQUE/PK on {table}"))
            elif re.match(r"^(CONSTRAINT|CHECK|INDEX|KEY|PARTITION|PERIOD)\b", rest):
                continue
            else:
                col_def = re.sub(r"^(COLUMN\s+)?(IF\s+NOT\s+EXISTS\s+)?", "", rest).strip("( )")
                for coldef in _split_top_level(col_def):
                    if re.search(r"\bNOT\s+NULL\b", coldef) and not re.search(
                        r"\b(DEFAULT|GENERATED|IDENTITY|AUTO_INCREMENT)\b", coldef
                    ):
                        col = coldef.split(" ")[0]
                        out.append(
                            _risk(
                                "not-null-without-default",
                                Severity.HIGH,
                                f"ADD COLUMN {table}.{_name(col)} NOT NULL",
                                f"Adds NOT NULL column {table}.{_name(col)} without a default",
                                "Add a DEFAULT (or add nullable, backfill, then set NOT NULL); "
                                "fails on non-empty tables and breaks inserts from the running version",
                            )
                        )
    return out


def _type_change(table: str, col: str) -> SqlRisk:
    """MEDIUM schema-change risk for a column type change (may rewrite/lock, may truncate)."""
    return _risk(
        "schema-change",
        Severity.MEDIUM,
        f"ALTER TYPE {table}.{_name(col)}",
        f"Changes the type of {table}.{_name(col)} (may rewrite/lock the table, may truncate data)",
        "Verify the conversion is lossless and compatible with the running version; "
        "schedule a low-traffic window for large tables",
        table=table,
        scans=True,
    )


# --------------------------------------------------------------------------- dialect detection

_DIALECT_HINTS = (
    (
        "postgresql",
        re.compile(r"jdbc:postgresql|org\.postgresql|postgresql:|psycopg|\bpostgres(ql)?\b", re.I),
    ),
    (
        "mysql",
        re.compile(r"jdbc:mysql|jdbc:mariadb|mysql-connector|mariadb-java-client|\bmysql\b", re.I),
    ),
    ("oracle", re.compile(r"jdbc:oracle|ojdbc\d*|com\.oracle\.database", re.I)),
    ("mssql", re.compile(r"jdbc:sqlserver|mssql-jdbc|com\.microsoft\.sqlserver", re.I)),
)
_DIALECT_FILES = (
    "**/application*.yml",
    "**/application*.yaml",
    "**/application*.properties",
    "**/bootstrap*.yml",
    "**/liquibase.properties",
    "**/flyway.conf",
    "**/flyway.toml",
    "pom.xml",
    "**/pom.xml",
    "build.gradle",
    "**/build.gradle",
    "**/build.gradle.kts",
    "**/values*.yaml",
    "docker-compose*.yml",
    "**/docker-compose*.yml",
)


def detect_dialect(snapshot, exclude: list[str] | None = None) -> str | None:  # noqa: ANN001
    """Best-effort database detection from build files and app config. None if ambiguous."""
    found: set[str] = set()
    try:
        files = snapshot.glob(_DIALECT_FILES, ["**/src/test/**", *(exclude or [])])
    except Exception:  # pragma: no cover
        return None
    for path in files[:200]:
        text = snapshot.read_text(path) or ""
        for name, pat in _DIALECT_HINTS:
            if pat.search(text):
                found.add(name)
    return found.pop() if len(found) == 1 else None
