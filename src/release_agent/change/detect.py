"""Per-repo fact detection used by the "Adapt" step (e.g. which database a repo targets)."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from ..util.paths import filter_paths, glob_match
from ..vcs import DEFAULT_EXCLUDES, DirectorySnapshot, GitRepo
from .template import Detector

DBS = ("postgres", "mysql", "mariadb", "oracle", "mssql", "h2")

_JDBC = re.compile(r"\b(?:jdbc|r2dbc)(?::tc)?:(postgresql|postgres|pgsql|mysql|mariadb|oracle|sqlserver|h2)\b",
                   re.I)
_URL = re.compile(r"\b(postgres(?:ql)?|mysql|mariadb|oracle|mssql|sqlserver)(?:\+\w+)?://", re.I)
_DRIVER_CLASS = re.compile(
    r"(org\.postgresql\.Driver|com\.mysql\.c?j?\.?jdbc\.Driver|org\.mariadb\.jdbc\.Driver|"
    r"oracle\.jdbc(?:\.driver)?\.OracleDriver|com\.microsoft\.sqlserver\.jdbc\.SQLServerDriver|org\.h2\.Driver)")
_DBMS_ATTR = re.compile(r"""\bdbms\s*[=:]\s*["']?([\w,!\s-]+?)["']?(?:[\s>/,}]|$)""", re.I)

_DEP_PATTERNS: dict[str, list[str]] = {
    "postgres": [r"<artifactId>\s*postgresql\s*</artifactId>", r"org\.postgresql:postgresql",
                 r"""["'](pg|postgres|pg-promise)["']\s*:""", r"^\s*(psycopg2?(-binary)?|psycopg\[?|asyncpg)",
                 r"jackc/pgx", r"lib/pq"],
    "mysql": [r"<artifactId>\s*mysql-connector(-j|-java)?\s*</artifactId>", r"mysql:mysql-connector",
              r"com\.mysql:mysql-connector", r"""["'](mysql2?)["']\s*:""",
              r"^\s*(pymysql|mysqlclient|mysql-connector-python|aiomysql)", r"go-sql-driver/mysql"],
    "mariadb": [r"<artifactId>\s*mariadb-java-client\s*</artifactId>", r"org\.mariadb\.jdbc:mariadb-java-client",
                r"""["']mariadb["']\s*:""", r"^\s*mariadb\b"],
    "oracle": [r"<artifactId>\s*ojdbc\d*\s*</artifactId>", r"com\.oracle\.database\.jdbc:ojdbc",
               r"""["']oracledb["']\s*:""", r"^\s*(cx[_-]oracle|oracledb)\b", r"godror"],
    "mssql": [r"<artifactId>\s*mssql-jdbc\s*</artifactId>", r"com\.microsoft\.sqlserver:mssql-jdbc",
              r"""["'](mssql|tedious)["']\s*:""", r"^\s*(pyodbc|pymssql)\b", r"denisenkom/go-mssqldb",
              r"microsoft/go-mssqldb"],
    "h2": [r"<artifactId>\s*h2\s*</artifactId>", r"com\.h2database:h2"],
}
_DEP_RX = {db: [re.compile(p, re.I | re.M) for p in pats] for db, pats in _DEP_PATTERNS.items()}

_NORMAL = {"postgresql": "postgres", "postgres": "postgres", "pgsql": "postgres", "mysql": "mysql",
           "mariadb": "mariadb", "oracle": "oracle", "sqlserver": "mssql", "mssql": "mssql", "h2": "h2"}
_DRIVER_DB = {"postgresql": "postgres", "mysql": "mysql", "mariadb": "mariadb", "oracle": "oracle",
              "sqlserver": "mssql", "h2": "h2"}

CONFIG_GLOBS = ("**/application*.yml", "**/application*.yaml", "**/application*.properties",
                "**/bootstrap*.yml", "**/bootstrap*.yaml", "**/liquibase.properties", "**/flyway.conf",
                "**/*.env", "**/.env*", "**/docker-compose*.yml", "**/docker-compose*.yaml",
                "**/values*.yaml", "**/values*.yml", "**/settings.py", "**/config/*.json",
                "**/appsettings*.json")
DEP_GLOBS = ("**/pom.xml", "**/build.gradle", "**/build.gradle.kts", "**/package.json",
             "**/requirements*.txt", "**/pyproject.toml", "**/Pipfile", "**/go.mod", "**/*.csproj",
             "**/libs.versions.toml")
LIQUIBASE_MASTER_GLOBS = ("**/db.changelog-master.*", "**/changelog-master.*", "**/db.changelog.*",
                          "**/master.xml", "**/master.yaml", "**/master.yml", "**/changelog.xml",
                          "**/changelog.yaml", "**/changelog.yml")
_LB_SPRING = re.compile(r"(?:change-log|changeLog|changelog-file|changeLogFile)\s*[:=]\s*[\"']?(?:classpath:)?/?([^\s\"']+)")
MAX_SCAN = 2000
_FLYWAY_NAME = re.compile(r"^(?:[VU]\d[\w.]*|R)__.+\.sql$", re.I)


def _read(root: Path, rel: str, limit: int = 1_000_000) -> str:
    """File text (undecodable bytes replaced), or "" if unreadable or larger than `limit` bytes."""
    try:
        p = root / rel
        if p.stat().st_size > limit:
            return ""
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def detect_facts(root: str | Path, *, detectors: list[Detector] | None = None,
                 git: GitRepo | None = None) -> dict[str, Any]:
    """Detect per-repo facts used as template variables.

    Builtins: build_tool, migration_tool, has_liquibase/has_flyway, liquibase_master/_dir,
    flyway_dir, flyway_latest_version and db; plus one fact per custom detector.
    """
    root = Path(root).resolve()
    snap = DirectorySnapshot(root, git if git is not None else (GitRepo(root) if GitRepo.is_repo(root) else None))
    files = filter_paths(snap.list_files(), ["**"], DEFAULT_EXCLUDES)[:20000]
    facts: dict[str, Any] = {}

    # build tool
    names = {f.rsplit("/", 1)[-1] for f in files}
    if "pom.xml" in names:
        facts["build_tool"] = "maven"
    elif names & {"build.gradle", "build.gradle.kts"}:
        facts["build_tool"] = "gradle"
    elif "package.json" in names:
        facts["build_tool"] = "pnpm" if "pnpm-lock.yaml" in names else "yarn" if "yarn.lock" in names else "npm"
    elif names & {"pyproject.toml", "requirements.txt", "setup.py", "Pipfile"}:
        facts["build_tool"] = "python"
    elif "go.mod" in names:
        facts["build_tool"] = "go"
    else:
        facts["build_tool"] = "unknown"

    # migration tool + liquibase master
    lb_master = _find_liquibase_master(root, files)
    flyway_files = [f for f in files if _FLYWAY_NAME.match(f.rsplit("/", 1)[-1])]
    deps_text = "\n".join(_read(root, f) for f in filter_paths(files, DEP_GLOBS)[:MAX_SCAN])
    if lb_master or re.search(r"liquibase", deps_text, re.I):
        facts["migration_tool"] = "liquibase"
    elif flyway_files or re.search(r"flyway", deps_text, re.I):
        facts["migration_tool"] = "flyway"
    else:
        facts["migration_tool"] = "none"
    facts["has_liquibase"] = facts["migration_tool"] == "liquibase" or bool(lb_master)
    facts["has_flyway"] = bool(flyway_files) or bool(re.search(r"flyway", deps_text, re.I))
    facts["liquibase_master"] = lb_master
    facts["liquibase_dir"] = lb_master.rsplit("/", 1)[0] if lb_master and "/" in lb_master else (
        "" if lb_master else None)
    if flyway_files:
        facts["flyway_dir"] = sorted({f.rsplit("/", 1)[0] for f in flyway_files if "/" in f})[0] \
            if any("/" in f for f in flyway_files) else ""
        versions = []
        for f in flyway_files:
            m = re.match(r"V([\d._]+)__", f.rsplit("/", 1)[-1])
            if m:
                versions.append(m.group(1).replace("_", "."))
        if versions:
            facts["flyway_latest_version"] = max(
                versions, key=lambda v: [int(x) if x.isdigit() else 0 for x in v.split(".") if x])
    else:
        facts["flyway_dir"] = None

    facts["db"] = _detect_db(root, files, deps_text, lb_master)

    for d in detectors or []:
        facts[d.name] = _run_detector(root, files, d)
    return facts


def _find_liquibase_master(root: Path, files: list[str]) -> str | None:
    """Repo-relative path of the Liquibase master changelog, or None.

    Prefers a changelog configured in Spring/liquibase.properties, else the best-ranked
    conventionally named non-test file that contains `databaseChangeLog`.
    """
    # 1. explicit Spring / liquibase.properties setting
    for f in filter_paths(files, ("**/application*.yml", "**/application*.yaml",
                                  "**/application*.properties", "**/liquibase.properties")):
        m = _LB_SPRING.search(_read(root, f))
        if m:
            ref = m.group(1)
            for cand in (ref, f"src/main/resources/{ref}"):
                if cand in files:
                    return cand
            hits = [x for x in files if x.endswith("/" + ref)]
            if hits:
                return sorted(hits, key=len)[0]
    # 2. conventional names, preferring src/main
    cands = [f for f in filter_paths(files, LIQUIBASE_MASTER_GLOBS) if "/test/" not in f]
    cands = [f for f in cands if "databaseChangeLog" in _read(root, f, 2_000_000)]
    if not cands:
        return None

    def rank(f: str) -> tuple[int, int, int, str]:
        """Sort key: names containing "master" first, then src/main paths, then shortest."""
        n = f.rsplit("/", 1)[-1]
        return (0 if "master" in n else 1, 0 if "src/main" in f else 1, len(f), f)

    return sorted(cands, key=rank)[0]


def _detect_db(root: Path, files: list[str], deps_text: str, lb_master: str | None) -> str:
    """Most likely database the repo targets, by weighted evidence.

    Scores JDBC/URLs/driver classes in non-test config, dependencies and Liquibase `dbms`
    attributes. H2 only wins when nothing else is found; "unknown" if there is no evidence.
    """
    score: Counter[str] = Counter()
    for f in filter_paths(files, CONFIG_GLOBS)[:MAX_SCAN]:
        if "/test/" in f or "/tests/" in f:
            continue
        text = _read(root, f)
        for m in _JDBC.finditer(text):
            score[_NORMAL[m.group(1).lower()]] += 5
        for m in _URL.finditer(text):
            score[_NORMAL[m.group(1).lower()]] += 3
        for m in _DRIVER_CLASS.finditer(text):
            cls = m.group(1).lower()
            for key, db in _DRIVER_DB.items():
                if key in cls:
                    score[db] += 4
                    break
    for db, rxs in _DEP_RX.items():
        if any(rx.search(deps_text) for rx in rxs):
            score[db] += 3
    if lb_master:
        for f in [lb_master, *[x for x in files if x.startswith(lb_master.rsplit("/", 1)[0])][:200]]:
            for m in _DBMS_ATTR.finditer(_read(root, f)):
                for part in re.split(r"[,\s]+", m.group(1)):
                    part = part.strip().lower()
                    if part and not part.startswith("!") and part in _NORMAL:
                        score[_NORMAL[part]] += 1
    if not score:
        return "unknown"
    real = {db: s for db, s in score.items() if db != "h2"}
    if real:
        # deterministic tie-break by DBS order
        return max(real, key=lambda d: (real[d], -DBS.index(d)))
    return "h2"


def _run_detector(root: Path, files: list[str], d: Detector) -> Any:
    """First regex match (the configured group) in the detector's files, else its default."""
    matched = sorted(f for f in files if any(glob_match(g, f) for g in d.files))
    for f in matched[:MAX_SCAN]:
        m = d.regex.search(_read(root, f))
        if m:
            try:
                return m.group(d.group)
            except IndexError:
                return m.group(0)
    return d.default
