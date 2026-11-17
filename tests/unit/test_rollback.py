"""Rollback rules across every changelog format: migrations.missing-rollback (Liquibase) and
migrations.undo-without-migration (Flyway)."""

from __future__ import annotations

import pytest

from src.release_agent.models import Severity
from tests.conftest import make_workspace, run_check

LB = "src/main/resources/db/changelog"
BASE = {
    f"{LB}/db.changelog-master.yaml": "databaseChangeLog:\n  - includeAll:\n      path: changes/\n"
    "      relativeToChangelogFile: true\n",
    f"{LB}/changes/001-init.yaml": "databaseChangeLog:\n  - changeSet:\n      id: '001'\n      author: a\n"
    "      changes:\n        - createTable:\n            tableName: orders\n            columns:\n"
    "              - column: {name: id, type: bigint}\n",
}
UPDATE = "        - sql:\n            sql: UPDATE orders SET status = 'NEW' WHERE status IS NULL\n"
UNDO = "        - sql:\n            sql: UPDATE orders SET status = NULL WHERE status = 'NEW'\n"
CREATE_T2 = ("        - createTable:\n            tableName: t2\n            columns:\n"
             "              - column: {name: id, type: int}\n")


def yaml_cs(changes: str, rollback: str | None = None, cid: str = "002") -> str:
    s = f"databaseChangeLog:\n  - changeSet:\n      id: '{cid}'\n      author: a\n      changes:\n{changes}"
    return s + (f"      rollback:\n{rollback}" if rollback is not None else "")


def xml_cs(body: str) -> str:
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<databaseChangeLog xmlns="http://www.liquibase.org/xml/ns/dbchangelog">\n'
            f'  <changeSet id="002" author="a">\n{body}\n  </changeSet>\n</databaseChangeLog>\n')


def formatted_sql(body: str) -> str:
    return f"--liquibase formatted sql\n--changeset a:002\n{body}"


def missing_rollback(head, base=None, settings="liquibase", tmp_path=None):
    findings, _ = run_check(make_workspace(tmp_path, base or BASE, head), "migrations", settings)
    return [f for f in findings if f.rule == "migrations.missing-rollback"], findings


CASES = {
    "yaml-auto-rollback": ({f"{LB}/changes/002.yaml": yaml_cs(CREATE_T2)}, False),
    "yaml-sql-no-rollback": ({f"{LB}/changes/002.yaml": yaml_cs(UPDATE)}, True),
    "yaml-sql-with-rollback": ({f"{LB}/changes/002.yaml": yaml_cs(UPDATE, UNDO)}, False),
    "yaml-explicit-empty": ({f"{LB}/changes/002.yaml": yaml_cs(UPDATE, "        - empty: {}\n")}, False),
    "yaml-rollback-string": ({f"{LB}/changes/002.yaml": yaml_cs(UPDATE)
                              + "      rollback: UPDATE orders SET status = NULL WHERE status = 'NEW'\n"}, False),
    "yaml-drop-column": ({f"{LB}/changes/002.yaml": yaml_cs(
        "        - dropColumn:\n            tableName: orders\n            columnName: legacy\n")}, True),
    "yaml-mixed-auto-and-insert": ({f"{LB}/changes/002.yaml": yaml_cs(
        CREATE_T2 + "        - insert:\n            tableName: t2\n            columns:\n"
        "              - column: {name: id, value: 1}\n")}, True),
    "xml-sql-no-rollback": ({f"{LB}/changes/002.xml": xml_cs("    <sql>UPDATE orders SET s=1 WHERE id=1</sql>")}, True),
    "xml-sql-with-rollback": ({f"{LB}/changes/002.xml": xml_cs(
        "    <sql>UPDATE orders SET s=1 WHERE id=1</sql>\n"
        "    <rollback><sql>UPDATE orders SET s=0 WHERE id=1</sql></rollback>")}, False),
    "xml-empty-rollback": ({f"{LB}/changes/002.xml": xml_cs(
        "    <sql>UPDATE orders SET s=1 WHERE id=1</sql>\n    <rollback/>")}, False),
    "xml-rollback-to-other-changeset": ({f"{LB}/changes/002.xml": xml_cs(
        "    <sql>UPDATE orders SET s=1 WHERE id=1</sql>\n"
        '    <rollback changeSetId="001" changeSetAuthor="a"/>')}, False),
    "json-no-rollback": ({f"{LB}/changes/002.json": '{"databaseChangeLog":[{"changeSet":{"id":"002","author":"a",'
                          '"changes":[{"sql":{"sql":"UPDATE orders SET x=1 WHERE id=1"}}]}}]}'}, True),
    "json-with-rollback": ({f"{LB}/changes/002.json": '{"databaseChangeLog":[{"changeSet":{"id":"002","author":"a",'
                            '"changes":[{"sql":{"sql":"UPDATE orders SET x=1 WHERE id=1"}}],'
                            '"rollback":[{"sql":{"sql":"UPDATE orders SET x=0 WHERE id=1"}}]}}]}'}, False),
    "sql-no-rollback": ({f"{LB}/changes/002.sql": formatted_sql("UPDATE orders SET x=1 WHERE id=1;\n")}, True),
    "sql-rollback-line": ({f"{LB}/changes/002.sql": formatted_sql(
        "UPDATE orders SET x=1 WHERE id=1;\n--rollback UPDATE orders SET x=0 WHERE id=1;\n")}, False),
    "sql-rollback-block": ({f"{LB}/changes/002.sql": formatted_sql(
        "UPDATE orders SET x=1 WHERE id=1;\n/* liquibase rollback\nUPDATE orders SET x=0 WHERE id=1;\n*/\n")}, False),
}


@pytest.mark.parametrize("case", list(CASES))
def test_missing_rollback_formats(tmp_path, case):
    head, expected = CASES[case]
    rb, _ = missing_rollback(head, tmp_path=tmp_path)
    assert bool(rb) is expected
    if rb:
        assert rb[0].severity == Severity.LOW
        assert rb[0].detail.startswith("Change types without automatic rollback:")


def test_rollback_credited_to_the_right_changeset(tmp_path):
    two = ("--liquibase formatted sql\n--changeset a:002\nUPDATE orders SET x=1 WHERE id=1;\n"
           "--rollback UPDATE orders SET x=0 WHERE id=1;\n"
           "--changeset a:003\nUPDATE orders SET y=1 WHERE id=1;\n")
    rb, _ = missing_rollback({f"{LB}/changes/002.sql": two}, tmp_path=tmp_path)
    assert [f.subject for f in rb] == ["003"]


def test_require_rollback_off(tmp_path):
    rb, _ = missing_rollback({f"{LB}/changes/002.yaml": yaml_cs(UPDATE)}, tmp_path=tmp_path,
                             settings={"adapter": "liquibase", "require_rollback": False})
    assert rb == []


def test_only_new_changesets_are_judged(tmp_path):
    base = {**BASE, f"{LB}/changes/002.yaml": yaml_cs(UPDATE)}
    rb, _ = missing_rollback({f"{LB}/changes/003.yaml": yaml_cs(CREATE_T2, cid="003")}, base=base,
                             tmp_path=tmp_path)
    assert rb == []


@pytest.mark.parametrize("before,after", [
    (xml_cs("    <sql>UPDATE orders SET s=1 WHERE id=1</sql>"),
     xml_cs("    <sql>UPDATE orders SET s=1 WHERE id=1</sql>\n"
            "    <rollback><sql>UPDATE orders SET s=0 WHERE id=1</sql></rollback>")),
    (yaml_cs(UPDATE), yaml_cs(UPDATE, UNDO)),
    (formatted_sql("UPDATE orders SET x=1 WHERE id=1;\n"),
     formatted_sql("UPDATE orders SET x=1 WHERE id=1;\n--rollback UPDATE orders SET x=0 WHERE id=1;\n")),
], ids=["xml", "yaml", "sql"])
def test_adding_rollback_to_released_changeset_is_not_a_modification(tmp_path, before, after):
    """Liquibase leaves rollback out of the checksum, so this edit is safe and must stay quiet."""
    ext = "xml" if before.startswith("<?xml") else "sql" if before.startswith("--") else "yaml"
    path = f"{LB}/changes/002.{ext}"
    _, findings = missing_rollback({path: after}, base={**BASE, path: before}, tmp_path=tmp_path)
    assert findings == []


FW = "src/main/resources/db/migration"
FW_BASE = {f"{FW}/V1__init.sql": "CREATE TABLE orders (id int);",
           f"{FW}/V2__status.sql": "ALTER TABLE orders ADD status text;"}


@pytest.mark.parametrize("head,expected", [
    ({f"{FW}/U2__status.sql": "ALTER TABLE orders DROP COLUMN status;"}, False),
    ({f"{FW}/U3__ghost.sql": "DROP TABLE ghost;"}, True),
    ({f"{FW}/V3__x.sql": "CREATE TABLE x (id int);", f"{FW}/U3__x.sql": "DROP TABLE x;"}, False),
], ids=["undo-for-existing", "undo-without-version", "version-and-undo-together"])
def test_flyway_undo(tmp_path, head, expected):
    findings, _ = run_check(make_workspace(tmp_path, FW_BASE, head), "migrations", "flyway")
    assert any(f.rule == "migrations.undo-without-migration" for f in findings) is expected
