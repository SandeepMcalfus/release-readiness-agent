"""rules.large_tables escalation and the unique-on-existing-data rule."""

from __future__ import annotations

import pytest

from src.release_agent.checks.migrations.sql import (
    analyze_sql,
    created_tables,
    normalize_table,
    statement_table,
)
from src.release_agent.config import parse_config
from src.release_agent.errors import ConfigError
from src.release_agent.models import Severity
from tests.unit.test_migrations import FW, LB, MASTER_XML, fw, lb, master, xml_changelog

PG_LB = {"adapter": "liquibase", "dialect": "postgresql"}
PG_FW = {"adapter": "flyway", "dialect": "postgresql"}


def by_rule(findings, rule):
    return [f for f in findings if f.rule == f"migrations.{rule}"]


def lb_change(tmp_path, body, *, rules=None, settings=PG_LB):
    head = {
        MASTER_XML: master("changes/001.xml", "changes/002.xml"),
        f"{LB}/changes/002.xml": xml_changelog(
            f'  <changeSet id="002-idx" author="bob">\n{body}\n  </changeSet>'
        ),
    }
    return lb(tmp_path, head, rules=rules, settings=settings)


# --------------------------------------------------------------------------- table extraction


class TestTableExtraction:
    @pytest.mark.parametrize(
        "sql,table",
        [
            ("CREATE INDEX i ON orders (x)", "orders"),
            ('CREATE INDEX i ON public."Orders" (x)', "public.orders"),
            ("CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS u ON ONLY orders(x)", "orders"),
            ("create index idx_on_x on orders using btree (x)", "orders"),
            ("CREATE UNIQUE INDEX u ON [dbo].[Orders](x)", "dbo.orders"),
            ("ALTER TABLE `shop`.`orders` ADD INDEX i (x)", "shop.orders"),
            ("ALTER TABLE IF EXISTS ONLY orders ALTER COLUMN x TYPE bigint", "orders"),
            ("/* c */ -- c\nLOCK TABLE audit_log IN EXCLUSIVE MODE", "audit_log"),
            ("VACUUM FULL VERBOSE orders", "orders"),
            ("REINDEX (VERBOSE) TABLE orders", "orders"),
            ("UPDATE orders SET a = 1", "orders"),
            ("SELECT 1", None),
        ],
    )
    def test_statement_table(self, sql, table):
        assert statement_table(sql) == table

    def test_normalize_table(self):
        assert normalize_table('"Public" . "Orders"') == "public.orders"
        assert normalize_table("?") is None
        assert normalize_table("") is None

    def test_created_tables(self):
        sql = (
            'CREATE TABLE IF NOT EXISTS app."Orders_V2" (id int);\n'
            "create temp table t (x int);\n"
            "CREATE UNLOGGED TABLE staging (x int);\n"
            "-- CREATE TABLE commented (x int);\n"
            "CREATE INDEX i ON orders (x);"
        )
        assert created_tables(sql) == {"app.orders_v2", "t", "staging"}


# --------------------------------------------------------------------------- SQL analyser


class TestUniqueRisk:
    def test_unique_index_flagged_even_when_concurrent(self):
        risks = analyze_sql("CREATE UNIQUE INDEX CONCURRENTLY u ON orders (email)", dialect="postgresql")
        assert [(r.rule, r.severity, r.table) for r in risks] == [
            ("unique-on-existing-data", Severity.MEDIUM, "orders")
        ]

    def test_plain_index_has_no_unique_risk(self):
        risks = analyze_sql("CREATE INDEX CONCURRENTLY i ON orders (email)", dialect="postgresql")
        assert risks == []

    def test_add_unique_constraint(self):
        rules = {r.rule for r in analyze_sql("ALTER TABLE orders ADD CONSTRAINT u UNIQUE (email)")}
        assert "unique-on-existing-data" in rules

    def test_using_index_is_not_flagged(self):
        sql = "ALTER TABLE orders ADD CONSTRAINT u UNIQUE USING INDEX orders_email_idx"
        assert "unique-on-existing-data" not in {r.rule for r in analyze_sql(sql)}

    def test_mysql_unique_still_flagged(self):
        risks = analyze_sql("CREATE UNIQUE INDEX u ON orders (email)", dialect="mysql")
        assert [r.rule for r in risks] == ["unique-on-existing-data"]

    def test_quoted_table_in_unique_message(self):
        (r,) = analyze_sql('CREATE UNIQUE INDEX CONCURRENTLY u ON "Orders" (email)', dialect="postgresql")
        assert r.table == "orders" and "orders" in r.message


# --------------------------------------------------------------------------- Liquibase


class TestLiquibaseLargeTables:
    INDEX = """    <createIndex tableName="orders" indexName="idx_orders_customer">
      <column name="customer_id"/>
    </createIndex>"""

    def test_index_without_large_tables_is_medium(self, tmp_path):
        findings, _ = lb_change(tmp_path, self.INDEX)
        (f,) = by_rule(findings, "locking-ddl")
        assert f.severity == Severity.MEDIUM
        assert "large table" not in f.title

    def test_index_on_large_table_is_high(self, tmp_path):
        findings, _ = lb_change(tmp_path, self.INDEX, rules={"large_tables": ["orders"]})
        (f,) = by_rule(findings, "locking-ddl")
        assert f.severity == Severity.HIGH
        assert f.title.endswith("(large table)")
        assert "low-traffic" in f.action.lower()
        assert "rules.large_tables 'orders'" in f.detail
        assert f.metadata["tables"] == ["orders"]

    def test_other_tables_unaffected(self, tmp_path):
        findings, _ = lb_change(tmp_path, self.INDEX, rules={"large_tables": ["payments", "orders_archive"]})
        assert by_rule(findings, "locking-ddl")[0].severity == Severity.MEDIUM

    @pytest.mark.parametrize("pattern", ["ORDERS", "public.orders", "/ord.*/", "/(orders|payments)/"])
    def test_pattern_forms(self, tmp_path, pattern):
        body = self.INDEX.replace('tableName="orders"', 'schemaName="public" tableName="orders"')
        findings, _ = lb_change(tmp_path, body, rules={"large_tables": [pattern]})
        assert by_rule(findings, "locking-ddl")[0].severity == Severity.HIGH

    def test_regex_must_match_whole_name(self, tmp_path):
        findings, _ = lb_change(tmp_path, self.INDEX, rules={"large_tables": ["/ord/"]})
        assert by_rule(findings, "locking-ddl")[0].severity == Severity.MEDIUM

    def test_schema_qualified_pattern_needs_same_schema(self, tmp_path):
        findings, _ = lb_change(tmp_path, self.INDEX, rules={"large_tables": ["audit.orders"]})
        assert by_rule(findings, "locking-ddl")[0].severity == Severity.MEDIUM

    def test_unique_index_on_existing_large_table(self, tmp_path):
        body = self.INDEX.replace("<createIndex ", '<createIndex unique="true" ')
        findings, _ = lb_change(tmp_path, body, rules={"large_tables": ["orders"]})
        (u,) = by_rule(findings, "unique-on-existing-data")
        assert u.severity == Severity.HIGH
        assert "duplicates" in u.action

    def test_unique_index_small_table_is_medium(self, tmp_path):
        body = self.INDEX.replace("<createIndex ", '<createIndex unique="true" ')
        findings, _ = lb_change(tmp_path, body)
        assert by_rule(findings, "unique-on-existing-data")[0].severity == Severity.MEDIUM

    def test_unique_on_mysql_without_lock_finding(self, tmp_path):
        body = self.INDEX.replace("<createIndex ", '<createIndex unique="true" ')
        settings = {"adapter": "liquibase", "dialect": "mysql"}
        findings, _ = lb_change(tmp_path, body, rules={"large_tables": ["orders"]}, settings=settings)
        assert by_rule(findings, "locking-ddl") == []
        assert by_rule(findings, "unique-on-existing-data")[0].severity == Severity.HIGH

    def test_add_unique_constraint_and_pk(self, tmp_path):
        body = """    <addUniqueConstraint tableName="orders" columnNames="email" constraintName="u"/>
    <addPrimaryKey tableName="orders" columnNames="id"/>"""
        findings, _ = lb_change(tmp_path, body)
        assert len(by_rule(findings, "unique-on-existing-data")) == 1  # grouped per changeset
        assert "(+1 more)" in by_rule(findings, "unique-on-existing-data")[0].title

    def test_unique_on_table_created_in_same_release_is_ignored(self, tmp_path):
        body = """    <createTable tableName="customers"><column name="email" type="text"/></createTable>
    <createIndex tableName="customers" indexName="u" unique="true"><column name="email"/></createIndex>"""
        findings, _ = lb_change(tmp_path, body, rules={"large_tables": ["customers"]})
        assert by_rule(findings, "unique-on-existing-data") == []
        # the lock on a brand-new (empty) table is not escalated either
        assert by_rule(findings, "locking-ddl")[0].severity == Severity.MEDIUM

    def test_new_table_in_earlier_changeset_of_same_release(self, tmp_path):
        head = {
            MASTER_XML: master("changes/001.xml", "changes/002.xml", "changes/003.xml"),
            f"{LB}/changes/002.xml": xml_changelog(
                '  <changeSet id="002" author="b"><sql>CREATE TABLE customers (email text);</sql></changeSet>'
            ),
            f"{LB}/changes/003.xml": xml_changelog(
                '  <changeSet id="003" author="b">\n'
                '    <createIndex tableName="customers" indexName="u" unique="true"><column name="email"/></createIndex>\n'
                "  </changeSet>"
            ),
        }
        findings, _ = lb(tmp_path, head, settings=PG_LB)
        assert by_rule(findings, "unique-on-existing-data") == []

    def test_modify_data_type_on_large_table(self, tmp_path):
        body = '    <modifyDataType tableName="orders" columnName="total" newDataType="numeric(19,4)"/>'
        findings, _ = lb_change(tmp_path, body, rules={"large_tables": ["orders"]})
        assert by_rule(findings, "schema-change")[0].severity == Severity.HIGH

    def test_drop_index_not_escalated(self, tmp_path):
        body = '    <dropIndex tableName="orders" indexName="old"/>'
        findings, _ = lb_change(tmp_path, body, rules={"large_tables": ["orders"]})
        assert by_rule(findings, "schema-change")[0].severity == Severity.LOW

    def test_concurrent_sql_index_on_large_table_is_clean(self, tmp_path):
        body = """    <sql>CREATE INDEX CONCURRENTLY idx_orders_customer ON orders (customer_id);</sql>"""
        head = {
            MASTER_XML: master("changes/001.xml", "changes/002.xml"),
            f"{LB}/changes/002.xml": xml_changelog(
                f'  <changeSet id="002-idx" author="bob" runInTransaction="false">\n{body}\n'
                '    <rollback>DROP INDEX CONCURRENTLY idx_orders_customer;</rollback>\n  </changeSet>'
            ),
        }
        findings, _ = lb(tmp_path, head, rules={"large_tables": ["orders"]}, settings=PG_LB)
        assert findings == []


# --------------------------------------------------------------------------- Flyway


class TestFlywayLargeTables:
    def test_create_index_on_large_table(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {f"{FW}/V3__idx.sql": "CREATE INDEX idx_orders_c ON orders (customer_id);"},
            rules={"large_tables": ["orders"]},
            settings=PG_FW,
        )
        (f,) = by_rule(findings, "locking-ddl")
        assert f.severity == Severity.HIGH and f.line == 1

    def test_set_not_null_on_large_table(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {f"{FW}/V3__nn.sql": "ALTER TABLE orders ALTER COLUMN status SET NOT NULL;"},
            rules={"large_tables": ["orders"]},
            settings=PG_FW,
        )
        assert by_rule(findings, "schema-change")[0].severity == Severity.HIGH

    def test_drop_constraint_not_escalated(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {f"{FW}/V3__dc.sql": "ALTER TABLE orders DROP CONSTRAINT fk_x;"},
            rules={"large_tables": ["orders"]},
            settings=PG_FW,
        )
        assert by_rule(findings, "schema-change")[0].severity == Severity.MEDIUM

    def test_unique_on_table_created_in_other_new_migration(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {
                f"{FW}/V3__customers.sql": "CREATE TABLE customers (email text);",
                f"{FW}/V4__uniq.sql": "CREATE UNIQUE INDEX CONCURRENTLY u ON customers (email);",
            },
            settings=PG_FW,
        )
        assert by_rule(findings, "unique-on-existing-data") == []

    def test_unique_on_existing_table(self, tmp_path):
        findings, _ = fw(
            tmp_path,
            {f"{FW}/V3__uniq.sql": "CREATE UNIQUE INDEX CONCURRENTLY u ON orders (email);"},
            settings=PG_FW,
        )
        assert by_rule(findings, "unique-on-existing-data")[0].severity == Severity.MEDIUM


# --------------------------------------------------------------------------- config


class TestConfig:
    def test_scalar_allowed(self):
        cfg = parse_config({"project": "p", "rules": {"large_tables": "orders"}})
        assert cfg.large_table_patterns == ["orders"]

    @pytest.mark.parametrize("bad", [[""], [True], [{"a": 1}], ["/(unclosed/"]])
    def test_invalid(self, bad):
        with pytest.raises(ConfigError, match="rules.large_tables"):
            parse_config({"project": "p", "rules": {"large_tables": bad}})

    def test_low_traffic_validated_too(self):
        with pytest.raises(ConfigError, match="rules.low_traffic"):
            parse_config({"project": "p", "rules": {"low_traffic": ["/[/"]}})
