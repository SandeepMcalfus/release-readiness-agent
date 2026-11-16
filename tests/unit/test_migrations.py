"""Tests for the migrations check (Liquibase + Flyway + SQL risk analyser)."""

from __future__ import annotations

import pytest

from src.release_agent.checks.migrations.flyway import group_key, location_globs, normalize_version
from src.release_agent.checks.migrations.liquibase import dbms_applies, parse_changelog
from src.release_agent.checks.migrations.sql import analyze_sql, mask_sql, split_statements
from src.release_agent.models import Severity
from src.release_agent.vcs import open_workspace
from tests.conftest import RepoBuilder, make_workspace, rules_of, run_check

LB = "src/main/resources/db/changelog"
MASTER_XML = f"{LB}/db.changelog-master.xml"


def xml_changelog(body: str, attrs: str = "") -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<databaseChangeLog xmlns="http://www.liquibase.org/xml/ns/dbchangelog" '
        f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"{attrs}>\n{body}\n</databaseChangeLog>\n'
    )


def master(*includes: str) -> str:
    return xml_changelog(
        "\n".join(f'  <include file="{i}" relativeToChangelogFile="true"/>' for i in includes)
    )


BASE_001 = xml_changelog(
    """  <changeSet id="001" author="alice">
    <createTable tableName="orders">
      <column name="id" type="bigint"><constraints primaryKey="true"/></column>
    </createTable>
  </changeSet>"""
)


def base_files() -> dict[str, str]:
    return {MASTER_XML: master("changes/001.xml"), f"{LB}/changes/001.xml": BASE_001}


def lb(tmp_path, head, *, base=None, rules=None, settings=None):
    ws = make_workspace(tmp_path, base if base is not None else base_files(), head)
    return run_check(
        ws, "migrations", settings if settings is not None else "liquibase", rules=rules
    )


# --------------------------------------------------------------------------- SQL analyser


class TestSqlAnalyser:
    def test_mask_hides_literals_and_comments(self):
        sql = "INSERT INTO t VALUES ('DROP TABLE x;'); -- DROP TABLE y\n/* TRUNCATE z */ SELECT 1;"
        masked = mask_sql(sql)
        assert "DROP" not in masked and "TRUNCATE" not in masked
        assert len(masked) == len(sql)
        assert len(split_statements(sql)) == 2
        assert analyze_sql(sql) == []

    def test_dollar_quoted_function_body_not_split(self):
        sql = (
            "CREATE FUNCTION f() RETURNS void AS $$ BEGIN DELETE FROM t; DROP TABLE x; END; $$ "
            "LANGUAGE plpgsql;\nSELECT 1;"
        )
        assert len(split_statements(sql)) == 2
        assert analyze_sql(sql) == []

    @pytest.mark.parametrize(
        "sql,rule,sev",
        [
            ("DROP TABLE orders", "destructive", Severity.HIGH),
            ("drop table if exists orders", "destructive", Severity.HIGH),
            ("TRUNCATE TABLE orders", "destructive", Severity.HIGH),
            ("ALTER TABLE orders DROP COLUMN legacy", "destructive", Severity.HIGH),
            ("ALTER TABLE orders DROP legacy", "destructive", Severity.HIGH),
            ("DELETE FROM orders", "destructive", Severity.HIGH),
            ("UPDATE orders SET x = 1", "destructive", Severity.HIGH),
            ("ALTER TABLE orders RENAME COLUMN a TO b", "rename", Severity.HIGH),
            ("ALTER TABLE orders RENAME TO orders_v2", "rename", Severity.HIGH),
            ("RENAME TABLE a TO b", "rename", Severity.HIGH),
            ("EXEC sp_rename 'a.b', 'c', 'COLUMN'", "rename", Severity.HIGH),
            (
                "ALTER TABLE orders ALTER COLUMN amount TYPE numeric(12,2)",
                "schema-change",
                Severity.MEDIUM,
            ),
            ("ALTER TABLE orders MODIFY amount DECIMAL(12,2)", "schema-change", Severity.MEDIUM),
            ("ALTER TABLE orders ALTER COLUMN a SET NOT NULL", "schema-change", Severity.MEDIUM),
            ("ALTER TABLE orders DROP CONSTRAINT fk_x", "schema-change", Severity.MEDIUM),
            ("DROP VIEW v_orders", "schema-change", Severity.MEDIUM),
            (
                "ALTER TABLE orders ADD COLUMN status varchar(10) NOT NULL",
                "not-null-without-default",
                Severity.HIGH,
            ),
            ("LOCK TABLE orders IN EXCLUSIVE MODE", "locking-ddl", Severity.MEDIUM),
        ],
    )
    def test_classification(self, sql, rule, sev):
        risks = analyze_sql(sql)
        assert [(r.rule, r.severity) for r in risks] == [(rule, sev)], risks

    @pytest.mark.parametrize(
        "sql",
        [
            "DELETE FROM orders WHERE id = 1",
            "UPDATE orders SET x = 1 WHERE id = 2",
            "ALTER TABLE orders ADD COLUMN status varchar(10) NOT NULL DEFAULT 'new'",
            "ALTER TABLE orders ADD COLUMN note text",
            "ALTER TABLE orders ALTER COLUMN a DROP DEFAULT",
            "ALTER TABLE orders ALTER COLUMN a DROP NOT NULL",
            "CREATE INDEX CONCURRENTLY idx ON orders(a)",
            "CREATE TABLE x (id int)",
            "INSERT INTO x VALUES (1)",
        ],
    )
    def test_safe_statements(self, sql):
        assert analyze_sql(sql, dialect="postgresql") == []

    def test_create_index_dialects(self):
        assert (
            analyze_sql("CREATE INDEX i ON t(a)", dialect="postgresql")[0].severity
            == Severity.MEDIUM
        )
        assert (
            analyze_sql("CREATE INDEX i ON t(a)", dialect="oracle")[0].severity == Severity.MEDIUM
        )
        assert analyze_sql("CREATE INDEX i ON t(a) ONLINE", dialect="oracle") == []
        assert analyze_sql("CREATE INDEX i ON t(a)", dialect="mysql") == []
        assert analyze_sql("CREATE INDEX i ON t(a)")[0].severity == Severity.LOW

    def test_multiple_alter_actions_and_line_numbers(self):
        sql = "SELECT 1;\n\nALTER TABLE t DROP COLUMN a, DROP COLUMN b, ADD COLUMN c int;"
        risks = analyze_sql(sql, base_line=10)
        assert len(risks) == 2
        assert all(r.line == 12 for r in risks)

    def test_oracle_slash_and_go_terminators(self):
        assert len(split_statements("DROP TABLE a\n/\nDROP TABLE b\n/\n")) == 2
        assert len(split_statements("DROP TABLE a\nGO\nDROP TABLE b\nGO\n")) == 2


# --------------------------------------------------------------------------- Liquibase parsing


class TestLiquibaseParsing:
    def test_xml(self):
        cf = parse_changelog(
            "a.xml",
            xml_changelog(
                """  <changeSet id="1" author="a" labels="cutover" context="prod" runOnChange="true">
    <comment>hello</comment>
    <dropColumn tableName="t" columnName="c"/>
    <rollback><addColumn tableName="t"><column name="c" type="int"/></addColumn></rollback>
  </changeSet>""",
                ' logicalFilePath="db/a.xml"',
            ),
        )
        assert cf.is_changelog and not cf.error
        cs = cf.changesets[0]
        assert (cs.id, cs.author, cs.labels, cs.context, cs.comment) == (
            "1",
            "a",
            "cutover",
            "prod",
            "hello",
        )
        assert cs.run_on_change and cs.has_rollback and cs.logical_path == "db/a.xml"
        assert [c.type for c in cs.changes] == ["dropColumn"]
        assert cs.line == 3

    def test_yaml_and_json_equivalent(self):
        yml = """databaseChangeLog:
  - changeSet:
      id: 7
      author: bob
      labels: [cutover, big]
      changes:
        - addColumn:
            tableName: t
            columns:
              - column: {name: c, type: int, constraints: {nullable: false}}
"""
        js = (
            '{"databaseChangeLog": [{"changeSet": {"id": "7", "author": "bob", "changes": '
            '[{"addColumn": {"tableName": "t", "columns": [{"column": {"name": "c", "type": "int", '
            '"constraints": {"nullable": false}}}]}}]}}]}'
        )
        y = parse_changelog("a.yaml", yml).changesets[0]
        j = parse_changelog("a.json", js).changesets[0]
        assert y.id == j.id == "7"
        assert y.labels == "cutover,big"
        assert y.changes[0].columns[0]["constraints.nullable"] == "False"
        assert y.line == 3

    def test_formatted_sql(self):
        sql = """--liquibase formatted sql

--changeset "Jane Doe":DO-2731 labels:cutover context:prod runInTransaction:false
--comment: big move
CREATE INDEX CONCURRENTLY i ON t(a);
--rollback DROP INDEX i;

--changeset bob:2
/* liquibase rollback
DROP TABLE x;
*/
CREATE TABLE x (id int);
"""
        cf = parse_changelog("x.sql", sql)
        a, b = cf.changesets
        assert (a.author, a.id, a.labels, a.context) == ("Jane Doe", "DO-2731", "cutover", "prod")
        assert a.run_in_transaction is False and a.has_rollback and a.comment == "big move"
        assert "DROP INDEX" not in a.changes[0].sql
        assert b.has_rollback and "DROP TABLE" not in b.changes[0].sql
        assert a.line == 3

    def test_plain_sql_is_not_a_changelog(self):
        cf = parse_changelog("x.sql", "CREATE TABLE x (id int);")
        assert not cf.is_changelog and cf.raw_sql

    def test_non_changelog_xml_ignored(self):
        assert not parse_changelog("pom.xml", "<project/>").is_changelog

    def test_whitespace_only_change_keeps_checksum(self):
        a = parse_changelog("a.xml", BASE_001).changesets[0]
        b = parse_changelog(
            "a.xml", BASE_001.replace('tableName="orders">', 'tableName="orders"  >\n')
        ).changesets[0]
        assert a.checksum == b.checksum

    def test_dbms_applies(self):
        assert dbms_applies("postgresql", "postgresql")
        assert not dbms_applies("oracle", "postgresql")
        assert not dbms_applies("!postgresql", "postgresql")
        assert dbms_applies("!h2", "postgresql")
        assert dbms_applies("oracle", None)
        assert not dbms_applies("none", "mysql")


# --------------------------------------------------------------------------- Liquibase check


class TestLiquibaseCheck:
    def test_skipped_when_nothing_relevant_changed(self, tmp_path):
        findings, ctx = lb(tmp_path, {"README.md": "hi"})
        assert findings == [] and ctx.skipped and ctx.summary == "No migration changes"

    def test_clean_new_changeset(self, tmp_path):
        new = xml_changelog("""  <changeSet id="002" author="alice">
    <createTable tableName="items"><column name="id" type="bigint"/></createTable>
  </changeSet>""")
        findings, ctx = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": new,
            },
        )
        assert findings == []
        assert "1 new changeset" in ctx.summary and "none risky" in ctx.summary

    def test_low_traffic_cutover(self, tmp_path):
        new = xml_changelog("""  <changeSet id="DO-2731" author="ops" labels="cutover">
    <createTable tableName="items"><column name="id" type="bigint"/></createTable>
  </changeSet>""")
        findings, _ = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": new,
            },
            rules={"low_traffic": ["cutover"]},
        )
        lt = [f for f in findings if f.rule == "migrations.low-traffic"]
        assert len(lt) == 1
        assert lt[0].title == "DO-2731 cutover changeset detected"
        assert lt[0].severity == Severity.HIGH
        assert lt[0].action == "Schedule a low-traffic window"
        assert lt[0].line == 3

    def test_low_traffic_regex_on_filename(self, tmp_path):
        new = xml_changelog("""  <changeSet id="9" author="ops">
    <createTable tableName="items"><column name="id" type="bigint"/></createTable>
  </changeSet>""")
        findings, _ = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/big-cutover.xml"),
                f"{LB}/changes/big-cutover.xml": new,
            },
            rules={"low_traffic": ["/cut-?over/"]},
        )
        assert "migrations.low-traffic" in rules_of(findings)

    def test_modified_released_changeset(self, tmp_path):
        findings, _ = lb(tmp_path, {f"{LB}/changes/001.xml": BASE_001.replace("bigint", "int")})
        f = [x for x in findings if x.rule == "migrations.modified-changeset"]
        assert len(f) == 1 and f[0].severity == Severity.HIGH and f[0].subject == "001"

    def test_modified_with_run_on_change_is_info(self, tmp_path):
        base = {
            MASTER_XML: master("changes/001.xml"),
            f"{LB}/changes/001.xml": BASE_001.replace(
                'author="alice"', 'author="alice" runOnChange="true"'
            ),
        }
        head = {f"{LB}/changes/001.xml": base[f"{LB}/changes/001.xml"].replace("bigint", "int")}
        findings, _ = lb(tmp_path, head, base=base)
        assert rules_of(findings) == ["migrations.run-on-change"]
        assert findings[0].severity == Severity.INFO

    def test_modified_with_valid_checksum(self, tmp_path):
        head = BASE_001.replace("bigint", "int").replace(
            "<createTable", "<validCheckSum>ANY</validCheckSum>\n    <createTable"
        )
        findings, _ = lb(tmp_path, {f"{LB}/changes/001.xml": head})
        assert rules_of(findings) == ["migrations.checksum-acknowledged"]

    def test_comment_or_label_change_is_not_a_modification(self, tmp_path):
        head = BASE_001.replace(
            'author="alice">', 'author="alice" labels="x">\n    <comment>c</comment>'
        )
        findings, _ = lb(tmp_path, {f"{LB}/changes/001.xml": head})
        assert findings == []

    def test_deleted_changeset(self, tmp_path):
        findings, _ = lb(tmp_path, {f"{LB}/changes/001.xml": xml_changelog("")})
        assert rules_of(findings) == ["migrations.deleted-changeset"]
        assert findings[0].severity == Severity.MEDIUM

    def test_duplicate_changeset(self, tmp_path):
        dup = xml_changelog("""  <changeSet id="001" author="alice"><createTable tableName="a"><column name="id" type="int"/></createTable></changeSet>
  <changeSet id="002" author="alice"><createTable tableName="b"><column name="id" type="int"/></createTable></changeSet>
  <changeSet id="002" author="alice"><createTable tableName="c"><column name="id" type="int"/></createTable></changeSet>""")
        findings, _ = lb(tmp_path, {f"{LB}/changes/001.xml": dup})
        assert "migrations.duplicate-changeset" in rules_of(findings)

    def test_destructive_and_rename_and_not_null(self, tmp_path):
        new = xml_changelog("""  <changeSet id="002" author="a">
    <dropColumn tableName="orders" columnName="legacy"/>
    <dropTable tableName="old_orders"/>
    <rollback/>
  </changeSet>
  <changeSet id="003" author="a">
    <renameColumn tableName="orders" oldColumnName="a" newColumnName="b"/>
  </changeSet>
  <changeSet id="004" author="a">
    <addColumn tableName="orders"><column name="status" type="varchar(10)"><constraints nullable="false"/></column></addColumn>
    <addNotNullConstraint tableName="orders" columnName="x"/>
  </changeSet>""")
        findings, _ = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": new,
            },
        )
        by_rule = {f.rule: f for f in findings}
        d = by_rule["migrations.destructive"]
        assert d.severity == Severity.HIGH and "(+1 more)" in d.title and d.subject == "002"
        assert by_rule["migrations.rename"].severity == Severity.HIGH
        nn = [f for f in findings if f.rule == "migrations.not-null-without-default"]
        assert len(nn) == 1 and "(+1 more)" in nn[0].title
        # 002 has an explicit (empty) rollback -> no missing-rollback; 003/004 auto-rollback
        assert "migrations.missing-rollback" not in rules_of(findings)

    def test_missing_rollback_and_raw_sql(self, tmp_path):
        new = xml_changelog("""  <changeSet id="002" author="a">
    <sql>UPDATE orders SET status = 'x'</sql>
  </changeSet>""")
        findings, _ = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": new,
            },
        )
        rules = rules_of(findings)
        assert "migrations.missing-rollback" in rules
        assert "migrations.destructive" in rules  # UPDATE without WHERE

    def test_require_rollback_off(self, tmp_path):
        new = xml_changelog("""  <changeSet id="002" author="a"><sql>SELECT 1</sql></changeSet>""")
        findings, _ = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": new,
            },
            settings={"adapter": "liquibase", "require_rollback": False},
        )
        assert findings == []

    def test_create_index_postgres_and_concurrently_in_transaction(self, tmp_path):
        new = xml_changelog("""  <changeSet id="002" author="a">
    <createIndex tableName="orders" indexName="i1"><column name="a"/></createIndex>
  </changeSet>
  <changeSet id="003" author="a">
    <sql>CREATE INDEX CONCURRENTLY i2 ON orders(b)</sql>
    <rollback>DROP INDEX i2</rollback>
  </changeSet>
  <changeSet id="004" author="a" runInTransaction="false">
    <sql>CREATE INDEX CONCURRENTLY i3 ON orders(c)</sql>
    <rollback>DROP INDEX i3</rollback>
  </changeSet>""")
        findings, _ = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": new,
            },
            settings={"adapter": "liquibase", "dialect": "postgresql"},
        )
        lock = [f for f in findings if f.rule == "migrations.locking-ddl"]
        assert len(lock) == 1 and lock[0].severity == Severity.MEDIUM and lock[0].subject == "002"
        conc = [f for f in findings if f.rule == "migrations.concurrently-in-transaction"]
        assert [f.subject for f in conc] == ["003"]

    def test_dialect_autodetected_from_app_config(self, tmp_path):
        base = {
            **base_files(),
            "src/main/resources/application.yml": "spring:\n  datasource:\n    url: jdbc:postgresql://db/app\n",
        }
        new = xml_changelog("""  <changeSet id="002" author="a">
    <createIndex tableName="orders" indexName="i1"><column name="a"/></createIndex>
  </changeSet>""")
        findings, _ = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": new,
            },
            base=base,
        )
        lock = [f for f in findings if f.rule == "migrations.locking-ddl"]
        assert lock and lock[0].severity == Severity.MEDIUM

    def test_dbms_excluded_changeset_not_analysed(self, tmp_path):
        new = xml_changelog("""  <changeSet id="002" author="a" dbms="oracle">
    <dropTable tableName="x"/>
  </changeSet>""")
        findings, _ = lb(
            tmp_path,
            {
                MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": new,
            },
            settings={"adapter": "liquibase", "dialect": "postgresql"},
        )
        assert findings == []

    def test_changelog_not_included(self, tmp_path):
        new = xml_changelog("""  <changeSet id="002" author="a">
    <createTable tableName="items"><column name="id" type="bigint"/></createTable>
  </changeSet>""")
        findings, _ = lb(tmp_path, {f"{LB}/changes/002.xml": new})
        f = [x for x in findings if x.rule == "migrations.changelog-not-included"]
        assert len(f) == 1 and f[0].severity == Severity.HIGH

    def test_include_all_directory_counts_as_included(self, tmp_path):
        base = {
            MASTER_XML: xml_changelog(
                '  <includeAll path="changes/" relativeToChangelogFile="true"/>'
            ),
            f"{LB}/changes/001.xml": BASE_001,
        }
        new = xml_changelog("""  <changeSet id="002" author="a">
    <createTable tableName="items"><column name="id" type="bigint"/></createTable>
  </changeSet>""")
        findings, _ = lb(tmp_path, {f"{LB}/changes/002.xml": new}, base=base)
        assert findings == []

    def test_include_missing(self, tmp_path):
        findings, _ = lb(tmp_path, {MASTER_XML: master("changes/001.xml", "changes/nope.xml")})
        f = [x for x in findings if x.rule == "migrations.include-missing"]
        assert len(f) == 1 and f[0].subject == "changes/nope.xml"

    def test_master_from_spring_config_classpath(self, tmp_path):
        base = {
            "src/main/resources/application.yml": "spring:\n  liquibase:\n    change-log: classpath:/db/changelog/main.yaml\n",
            f"{LB}/main.yaml": "databaseChangeLog:\n  - include:\n      file: db/changelog/changes/001.xml\n",
            f"{LB}/changes/001.xml": BASE_001,
        }
        new = xml_changelog("""  <changeSet id="002" author="a">
    <createTable tableName="items"><column name="id" type="bigint"/></createTable>
  </changeSet>""")
        findings, _ = lb(tmp_path, {f"{LB}/changes/002.xml": new}, base=base)
        assert "migrations.changelog-not-included" in rules_of(findings)
        findings2, _ = lb(
            tmp_path / "b",
            {
                f"{LB}/changes/002.xml": new,
                f"{LB}/main.yaml": "databaseChangeLog:\n  - include:\n      file: db/changelog/changes/001.xml\n"
                "  - include:\n      file: db/changelog/changes/002.xml\n",
            },
            base=base,
        )
        assert findings2 == []

    def test_configured_master_missing(self, tmp_path):
        findings, _ = lb(
            tmp_path,
            {f"{LB}/changes/001.xml": BASE_001 + "\n"},
            settings={"adapter": "liquibase", "master_changelog": "db/nope.xml"},
        )
        assert "migrations.master-missing" in rules_of(findings)

    def test_renamed_changelog_without_logical_path(self, tmp_path):
        r = RepoBuilder(tmp_path / "r")
        b = r.commit(base_files(), "base")
        from tests.conftest import git

        git(r.root, "mv", f"{LB}/changes/001.xml", f"{LB}/changes/0001-orders.xml")
        r.write({MASTER_XML: master("changes/0001-orders.xml")})
        h = r.commit({}, "move")
        ws = open_workspace(r.root, base=b, head=h)
        findings, _ = run_check(ws, "migrations", "liquibase")
        assert rules_of(findings) == ["migrations.changelog-renamed"]
        assert findings[0].severity == Severity.HIGH

    def test_renamed_changelog_with_logical_path_is_fine(self, tmp_path):
        base_cl = BASE_001.replace(
            "<databaseChangeLog ", '<databaseChangeLog logicalFilePath="orders.xml" '
        )
        r = RepoBuilder(tmp_path / "r")
        b = r.commit(
            {MASTER_XML: master("changes/001.xml"), f"{LB}/changes/001.xml": base_cl}, "base"
        )
        from tests.conftest import git

        git(r.root, "mv", f"{LB}/changes/001.xml", f"{LB}/changes/0001.xml")
        r.write({MASTER_XML: master("changes/0001.xml")})
        h = r.commit({}, "move")
        findings, _ = run_check(open_workspace(r.root, base=b, head=h), "migrations", "liquibase")
        assert findings == []

    def test_logical_path_changed(self, tmp_path):
        base = {
            MASTER_XML: master("changes/001.xml"),
            f"{LB}/changes/001.xml": BASE_001.replace(
                "<databaseChangeLog ", '<databaseChangeLog logicalFilePath="a.xml" '
            ),
        }
        head = {
            f"{LB}/changes/001.xml": BASE_001.replace(
                "<databaseChangeLog ", '<databaseChangeLog logicalFilePath="b.xml" '
            )
        }
        findings, _ = lb(tmp_path, head, base=base)
        assert rules_of(findings) == ["migrations.changelog-renamed"]

    def test_parse_error(self, tmp_path):
        findings, _ = lb(
            tmp_path, {f"{LB}/changes/001.xml": "<databaseChangeLog><changeSet id='1'"}
        )
        assert "migrations.parse-error" in rules_of(findings)
        assert all(f.severity <= Severity.HIGH for f in findings)

    def test_yaml_changelog_flow(self, tmp_path):
        base = {
            f"{LB}/db.changelog-master.yaml": "databaseChangeLog:\n  - includeAll:\n      path: changes/\n      relativeToChangelogFile: true\n",
            f"{LB}/changes/001.yaml": "databaseChangeLog:\n  - changeSet:\n      id: 1\n      author: a\n"
            "      changes:\n        - createTable:\n            tableName: t\n",
        }
        head = {
            f"{LB}/changes/002.yaml": "databaseChangeLog:\n  - changeSet:\n      id: DO-2731\n      author: a\n      labels: cutover\n"
            "      changes:\n        - dropTable:\n            tableName: t\n"
        }
        findings, _ = lb(tmp_path, head, base=base, rules={"low_traffic": ["cutover"]})
        assert {
            "migrations.low-traffic",
            "migrations.destructive",
            "migrations.missing-rollback",
        } <= set(rules_of(findings))

    def test_formatted_sql_changelog_flow(self, tmp_path):
        base = {
            f"{LB}/db.changelog-master.xml": master("changes/001.sql"),
            f"{LB}/changes/001.sql": "--liquibase formatted sql\n--changeset a:1\nCREATE TABLE t (id int);\n"
            "--rollback DROP TABLE t;\n",
        }
        head = {
            f"{LB}/changes/001.sql": base[f"{LB}/changes/001.sql"]
            + "\n--changeset a:2\nALTER TABLE t DROP COLUMN x;\n--rollback select 1;\n"
        }
        findings, _ = lb(tmp_path, head, base=base)
        assert rules_of(findings) == ["migrations.destructive"]
        assert findings[0].line == 7

    def test_sql_file_change_modifies_referencing_changeset(self, tmp_path):
        base = {
            MASTER_XML: master("changes/001.xml"),
            f"{LB}/changes/001.xml": xml_changelog(
                '  <changeSet id="1" author="a"><sqlFile path="sql/one.sql" relativeToChangelogFile="true"/>'
                "<rollback/></changeSet>"
            ),
            f"{LB}/changes/sql/one.sql": "CREATE TABLE t (id int);",
        }
        findings, _ = lb(
            tmp_path, {f"{LB}/changes/sql/one.sql": "CREATE TABLE t (id bigint);"}, base=base
        )
        assert rules_of(findings) == ["migrations.modified-changeset"]

    def test_raw_sql_include(self, tmp_path):
        base = {MASTER_XML: master("changes/001.xml"), f"{LB}/changes/001.xml": BASE_001}
        head = {
            MASTER_XML: master("changes/001.xml", "changes/002.sql"),
            f"{LB}/changes/002.sql": "DROP TABLE legacy;",
        }
        findings, _ = lb(tmp_path, head, base=base)
        assert "migrations.destructive" in rules_of(findings)
        assert "migrations.changelog-not-included" not in rules_of(findings)

    def test_full_scan_reports_only_structural(self, tmp_path):
        d = tmp_path / "plain"
        from tests.conftest import write_files

        dup = xml_changelog("""  <changeSet id="1" author="a"><dropTable tableName="x"/></changeSet>
  <changeSet id="1" author="a"><dropTable tableName="y"/></changeSet>""")
        write_files(d, {MASTER_XML: master("changes/001.xml"), f"{LB}/changes/001.xml": dup})
        ws = open_workspace(d)
        assert ws.changes.full_scan
        findings, ctx = run_check(ws, "migrations", "liquibase", rules={"low_traffic": ["x"]})
        assert rules_of(findings) == ["migrations.duplicate-changeset"]
        assert any("No baseline" in n for n in ctx.notes)

    def test_test_resources_excluded(self, tmp_path):
        findings, ctx = lb(
            tmp_path,
            {
                "src/test/resources/db/changelog/x.xml": xml_changelog(
                    '<changeSet id="1" author="a"><dropTable tableName="x"/></changeSet>'
                )
            },
        )
        assert findings == [] and ctx.skipped


# --------------------------------------------------------------------------- Flyway

FW = "src/main/resources/db/migration"


def fw(tmp_path, head, *, base=None, rules=None, settings=None):
    if base is None:
        base = {
            f"{FW}/V1__init.sql": "CREATE TABLE orders (id int);",
            f"{FW}/V2__items.sql": "CREATE TABLE items (id int);",
            f"{FW}/R__views.sql": "CREATE OR REPLACE VIEW v AS SELECT 1;",
        }
    ws = make_workspace(tmp_path, base, head)
    return run_check(ws, "migrations", settings or "flyway", rules=rules)


class TestFlyway:
    def test_version_normalisation(self):
        assert normalize_version("1.1") == normalize_version("1_1") == normalize_version("1.01")
        assert normalize_version("1.0") == normalize_version("1")
        assert normalize_version("2.10") > normalize_version("2.9")

    def test_location_globs(self):
        assert location_globs(["classpath:db/migration"]) == ["**/db/migration/**"]
        assert location_globs(["filesystem:sql"]) == ["sql/**"]
        assert location_globs(["db/**/*.sql"]) == ["db/**/*.sql"]

    def test_group_key(self):
        assert group_key("svc-a/src/main/resources/db/migration/V1__x.sql") == "svc-a|"
        assert group_key("db/migration/postgres/V1__x.sql") == "|postgres"

    def test_skipped(self, tmp_path):
        findings, ctx = fw(tmp_path, {"README.md": "x"})
        assert findings == [] and ctx.skipped

    def test_clean_new(self, tmp_path):
        findings, ctx = fw(tmp_path, {f"{FW}/V3__more.sql": "CREATE TABLE more (id int);"})
        assert findings == [] and "1 new migration" in ctx.summary

    def test_modified_deleted_renamed(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {f"{FW}/V1__init.sql": "CREATE TABLE orders (id bigint);", f"{FW}/V2__items.sql": None},
        )
        assert rules_of(findings) == [
            "migrations.deleted-migration",
            "migrations.modified-migration",
        ]
        sev = {f.rule: f.severity for f in findings}
        assert sev["migrations.modified-migration"] == Severity.HIGH
        assert sev["migrations.deleted-migration"] == Severity.MEDIUM

    def test_crlf_only_change_is_not_modification(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {f"{FW}/V1__init.sql": "CREATE TABLE orders (id int);\r\n"},
            base={f"{FW}/V1__init.sql": "CREATE TABLE orders (id int);\n"},
        )
        assert findings == []

    def test_description_changed(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {
                f"{FW}/V2__items.sql": None,
                f"{FW}/V2__create_items.sql": "CREATE TABLE items (id int);",
            },
        )
        assert rules_of(findings) == ["migrations.description-changed"]

    def test_duplicate_versions(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {
                f"{FW}/V2_0__dup.sql": "SELECT 1;",
                f"{FW}/V3__a.sql": "SELECT 1;",
                f"{FW}/V3.00__b.sql": "SELECT 1;",
            },
        )
        dups = [f for f in findings if f.rule == "migrations.duplicate-version"]
        assert {f.subject for f in dups} == {"V2", "V3"}

    def test_vendor_and_module_dirs_do_not_conflict(self, tmp_path):
        base = {
            "db/migration/postgres/V1__a.sql": "SELECT 1;",
            "db/migration/mysql/V1__a.sql": "SELECT 1;",
            "svc-a/src/main/resources/db/migration/V1__a.sql": "SELECT 1;",
            "svc-b/src/main/resources/db/migration/V1__a.sql": "SELECT 1;",
        }
        head = {
            "db/migration/postgres/V2__b.sql": "SELECT 1;",
            "svc-b/src/main/resources/db/migration/V2__b.sql": "SELECT 1;",
        }
        findings, _ = fw(tmp_path, head, base=base)
        assert findings == []

    def test_duplicate_repeatable(self, tmp_path):
        findings, _ = fw(tmp_path, {f"{FW}/sub/R__views.sql": "SELECT 2;"})
        assert "migrations.duplicate-repeatable" in rules_of(findings)

    def test_out_of_order(self, tmp_path):
        base = {f"{FW}/V1__a.sql": "SELECT 1;", f"{FW}/V3__c.sql": "SELECT 1;"}
        findings, _ = fw(tmp_path, {f"{FW}/V2__b.sql": "SELECT 1;"}, base=base)
        assert rules_of(findings) == ["migrations.out-of-order"]
        assert findings[0].severity == Severity.HIGH
        findings, _ = fw(
            tmp_path / "ooo",
            {f"{FW}/V2__b.sql": "SELECT 1;"},
            base=base,
            settings={"adapter": "flyway", "out_of_order": True},
        )
        assert [f.severity for f in findings] == [Severity.INFO]

    def test_invalid_names(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {
                f"{FW}/V4_add.sql": "SELECT 1;",
                f"{FW}/v5__lower.sql": "SELECT 1;",
                f"{FW}/afterMigrate.sql": "SELECT 1;",
                f"{FW}/README.md": "docs",
            },
        )
        inv = [f for f in findings if f.rule == "migrations.invalid-name"]
        assert sorted(f.file.rsplit("/", 1)[1] for f in inv) == ["V4_add.sql", "v5__lower.sql"]

    def test_repeatable_changed_and_risky(self, tmp_path):
        findings, _ = fw(
            tmp_path, {f"{FW}/R__views.sql": "DROP VIEW v; CREATE VIEW v AS SELECT 2;"}
        )
        assert rules_of(findings) == ["migrations.repeatable-changed", "migrations.schema-change"]

    def test_destructive_sql_and_low_traffic(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {
                f"{FW}/V3__orders_cutover.sql": "-- move data\nALTER TABLE orders DROP COLUMN legacy;\n"
            },
            rules={"low_traffic": ["cutover"]},
        )
        assert rules_of(findings) == ["migrations.destructive", "migrations.low-traffic"]
        lt = next(f for f in findings if f.rule == "migrations.low-traffic")
        assert lt.title == "V3 cutover migration detected"
        d = next(f for f in findings if f.rule == "migrations.destructive")
        assert d.line == 2

    def test_low_traffic_from_sql_comment(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {f"{FW}/V3__x.sql": "-- labels: cutover\nSELECT 1;"},
            rules={"low_traffic": ["cutover"]},
        )
        assert rules_of(findings) == ["migrations.low-traffic"]

    def test_java_migrations(self, tmp_path):
        base = {
            f"{FW}/V1__init.sql": "SELECT 1;",
            "src/main/java/db/migration/V2__Backfill.java": "class V2__Backfill {}",
            "src/main/java/db/migration/Helper.java": "class Helper {}",
        }
        head = {
            "src/main/java/db/migration/V2__Backfill.java": "class V2__Backfill { int x; }",
            "src/main/java/db/migration/V3__More.java": "class V3__More {}",
            "src/main/java/db/migration/Helper2.java": "class Helper2 {}",
        }
        findings, _ = fw(
            tmp_path,
            head,
            base=base,
            settings={"adapter": "flyway", "locations": ["**/db/migration/**"]},
        )
        sev = {f.rule: f.severity for f in findings}
        assert sev == {
            "migrations.modified-migration": Severity.MEDIUM,
            "migrations.opaque-change": Severity.LOW,
        }

    def test_undo_without_migration(self, tmp_path):
        findings, _ = fw(tmp_path, {f"{FW}/U9__undo.sql": "SELECT 1;"})
        assert rules_of(findings) == ["migrations.undo-without-migration"]

    def test_full_scan(self, tmp_path):
        from tests.conftest import write_files

        d = tmp_path / "plain"
        write_files(
            d,
            {
                f"{FW}/V1__a.sql": "DROP TABLE x;",
                f"{FW}/V1_0__b.sql": "SELECT 1;",
                f"{FW}/bad.sql": "SELECT 1;",
            },
        )
        findings, ctx = run_check(open_workspace(d), "migrations", "flyway")
        assert rules_of(findings) == ["migrations.duplicate-version", "migrations.invalid-name"]
        assert any("No baseline" in n for n in ctx.notes)

    def test_custom_prefix_separator(self, tmp_path):
        base = {"sql/M1-init.sql": "SELECT 1;"}
        findings, _ = fw(
            tmp_path,
            {"sql/M2-x.sql": "DROP TABLE t;"},
            base=base,
            settings={
                "adapter": "flyway",
                "locations": ["filesystem:sql"],
                "sql_migration_prefix": "M",
                "sql_migration_separator": "-",
            },
        )
        assert rules_of(findings) == ["migrations.destructive"]


# --------------------------------------------------------------------------- engine integration


def test_engine_runs_migrations_check(tmp_path):
    from src.release_agent.config import parse_config
    from src.release_agent.engine import RunOptions, run_checks

    new = xml_changelog("""  <changeSet id="DO-2731" author="ops" labels="cutover">
    <createTable tableName="items"><column name="id" type="bigint"/></createTable>
  </changeSet>""")
    ws = make_workspace(
        tmp_path,
        base_files(),
        {MASTER_XML: master("changes/001.xml", "changes/002.xml"), f"{LB}/changes/002.xml": new},
    )
    cfg = parse_config(
        {
            "project": "p",
            "migrations": "liquibase",
            "rules": {"low_traffic": ["cutover"]},
            "gating": {"mode": "block"},
        }
    )
    report = run_checks(cfg, ws, RunOptions(parallel=1))
    assert report.gate.blocked
    assert report.counts()["HIGH"] == 1


# --- regression: Oracle table-level MODIFY clauses are not column type changes ---------------


def test_oracle_modify_partition_by_is_repartition_not_type_change():
    from src.release_agent.checks.migrations.sql import analyze_sql

    sql = ("ALTER TABLE audit_log MODIFY PARTITION BY RANGE (created_at) "
           "INTERVAL (NUMTOYMINTERVAL(1,'MONTH')) (PARTITION p0 VALUES LESS THAN (DATE '2020-01-01'))")
    risks = analyze_sql(sql, dialect="oracle")
    assert [r.rule for r in risks] == ["locking-ddl"]
    assert risks[0].severity.name == "MEDIUM" and "Repartitions audit_log" in risks[0].message
    online = analyze_sql(sql + " ONLINE", dialect="oracle")
    assert online[0].severity.name == "LOW"


def test_oracle_modify_storage_clauses_ignored_but_column_modify_flagged():
    from src.release_agent.checks.migrations.sql import analyze_sql

    for clause in ("MODIFY PARTITION p1 UNUSABLE LOCAL INDEXES", "MODIFY LOB (doc) (CACHE)",
                   "MODIFY DEFAULT ATTRIBUTES TABLESPACE t2", "MODIFY CONSTRAINT fk_a ENABLE NOVALIDATE"):
        assert analyze_sql(f"ALTER TABLE t {clause}", dialect="oracle") == [], clause
    col = analyze_sql("ALTER TABLE t MODIFY amount NUMBER(14,2)", dialect="oracle")
    assert [r.rule for r in col] == ["schema-change"]
