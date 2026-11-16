from __future__ import annotations

from tests.conftest import make_workspace, rules_of, run_check

NS = (
    'xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" '
    'xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" '
    'xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" '
    'xmlns:camunda="http://camunda.org/schema/1.0/bpmn" '
    'xmlns:zeebe="http://camunda.org/schema/zeebe/1.0"'
)


def bpmn(body: str, *, pid: str = "order", extra: str = "", di: str = "", attrs: str = "") -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions {NS} id="defs" {attrs}>
  {extra}
  <bpmn:process id="{pid}" name="Order" isExecutable="true">
    {body}
  </bpmn:process>
  <bpmndi:BPMNDiagram id="d1"><bpmndi:BPMNPlane id="p1" bpmnElement="{pid}">
    <bpmndi:BPMNShape id="s1" bpmnElement="approve"><dc:Bounds x="{di or '100'}" y="80" width="100" height="80"/></bpmndi:BPMNShape>
  </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
</bpmn:definitions>
"""


BASE_BODY = """
    <bpmn:startEvent id="start"/>
    <bpmn:sequenceFlow id="f1" sourceRef="start" targetRef="approve"/>
    <bpmn:userTask id="approve" name="Approve order"/>
    <bpmn:sequenceFlow id="f2" sourceRef="approve" targetRef="ship"/>
    <bpmn:serviceTask id="ship" name="Ship" camunda:class="com.acme.Ship"/>
    <bpmn:sequenceFlow id="f3" sourceRef="ship" targetRef="end"/>
    <bpmn:endEvent id="end"/>
"""
F = "src/main/resources/order.bpmn"


def test_skip_when_no_bpmn_changes(tmp_path):
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {"README.md": "x"})
    findings, ctx = run_check(ws, "workflows", "bpmn")
    assert findings == []
    assert ctx.skipped and ctx.summary == "No workflow changes"


def test_cosmetic_change_is_info(tmp_path):
    head = bpmn(BASE_BODY.replace("Approve order", "Approve the order"), di="300")
    head = head.replace('<bpmn:userTask id="approve"', '<bpmn:userTask id="approve"', 1)
    head = head.replace("</bpmn:process>", "<bpmn:documentation>docs</bpmn:documentation></bpmn:process>")
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {F: head})
    findings, ctx = run_check(ws, "workflows")
    assert rules_of(findings) == ["workflows.cosmetic-change"]
    assert findings[0].severity.name == "INFO"
    assert "cosmetic" in ctx.summary


def test_definition_changed_and_wait_state_removed(tmp_path):
    head_body = BASE_BODY.replace(
        '<bpmn:userTask id="approve" name="Approve order"/>',
        '<bpmn:userTask id="approve2" name="Approve order"/>',
    ).replace('targetRef="approve"', 'targetRef="approve2"').replace('sourceRef="approve"', 'sourceRef="approve2"')
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {F: bpmn(head_body)})
    findings, _ = run_check(ws, "workflows")
    rules = rules_of(findings)
    assert "workflows.definition-changed" in rules
    assert "workflows.wait-state-removed" in rules
    dc = next(f for f in findings if f.rule == "workflows.definition-changed")
    assert dc.severity.name == "MEDIUM"
    assert dc.action == "Write in-flight migration plan"
    ws_f = next(f for f in findings if f.rule == "workflows.wait-state-removed")
    assert "renamed to 'approve2'" in ws_f.detail


def test_non_wait_state_change_only_definition_changed(tmp_path):
    head_body = BASE_BODY.replace('<bpmn:endEvent id="end"/>', '<bpmn:endEvent id="end"/><bpmn:endEvent id="end2"/>')
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {F: bpmn(head_body)})
    findings, _ = run_check(ws, "workflows")
    assert rules_of(findings) == ["workflows.definition-changed"]
    assert "added: endEvent end2" in findings[0].detail


def test_async_service_task_is_wait_state(tmp_path):
    base_body = BASE_BODY.replace('camunda:class="com.acme.Ship"', 'camunda:class="com.acme.Ship" camunda:asyncBefore="true"')
    head_body = base_body.replace(
        '<bpmn:serviceTask id="ship" name="Ship" camunda:class="com.acme.Ship" camunda:asyncBefore="true"/>', ""
    ).replace('targetRef="ship"', 'targetRef="end"')
    ws = make_workspace(tmp_path, {F: bpmn(base_body)}, {F: bpmn(head_body)})
    findings, _ = run_check(ws, "workflows")
    assert any(f.rule == "workflows.wait-state-removed" and "ship" in f.subject for f in findings)


def test_process_deleted_is_high(tmp_path):
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY), "other.bpmn": bpmn(BASE_BODY, pid="refund")},
                        {F: None})
    findings, _ = run_check(ws, "workflows")
    assert rules_of(findings) == ["workflows.process-deleted"]
    assert findings[0].severity.name == "HIGH"
    assert findings[0].subject == "order"


def test_process_moved_between_files_is_not_deleted(tmp_path):
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {F: None, "moved/order.bpmn": bpmn(BASE_BODY)})
    findings, _ = run_check(ws, "workflows")
    assert [f for f in findings if f.severity.name not in ("INFO", "OK")] == []


def test_process_id_renamed_is_high(tmp_path):
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {F: bpmn(BASE_BODY, pid="order_v2")})
    findings, _ = run_check(ws, "workflows")
    assert rules_of(findings) == ["workflows.process-renamed"]
    assert findings[0].severity.name == "HIGH"
    assert "'order' became 'order_v2'" in findings[0].detail


def test_new_process_is_info(tmp_path):
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {"refund.bpmn": bpmn(BASE_BODY, pid="refund")})
    findings, ctx = run_check(ws, "workflows")
    assert rules_of(findings) == ["workflows.process-added"]
    assert findings[0].severity.name == "INFO"


def test_message_name_change(tmp_path):
    body = BASE_BODY.replace(
        '<bpmn:userTask id="approve" name="Approve order"/>',
        '<bpmn:intermediateCatchEvent id="approve"><bpmn:messageEventDefinition id="med" messageRef="m1"/></bpmn:intermediateCatchEvent>',
    )
    base = bpmn(body, extra='<bpmn:message id="m1" name="PaymentReceived"/>')
    head = bpmn(body, extra='<bpmn:message id="m1" name="PaymentConfirmed"/>')
    ws = make_workspace(tmp_path, {F: base}, {F: head})
    findings, _ = run_check(ws, "workflows")
    msg = [f for f in findings if f.rule == "workflows.message-changed"]
    assert msg and msg[0].severity.name == "MEDIUM"
    assert "PaymentReceived" in msg[0].detail


def test_zeebe_job_type_changed(tmp_path):
    def body(job):
        return BASE_BODY.replace(
            '<bpmn:serviceTask id="ship" name="Ship" camunda:class="com.acme.Ship"/>',
            f'<bpmn:serviceTask id="ship" name="Ship"><bpmn:extensionElements>'
            f'<zeebe:taskDefinition type="{job}"/></bpmn:extensionElements></bpmn:serviceTask>',
        )
    ws = make_workspace(tmp_path, {F: bpmn(body("ship-v1"))}, {F: bpmn(body("ship-v2"))})
    findings, _ = run_check(ws, "workflows")
    tc = [f for f in findings if f.rule == "workflows.task-type-changed"]
    assert tc and "job=ship-v1 -> job=ship-v2" in tc[0].detail


def test_migration_plan_downgrades_to_info(tmp_path):
    head_body = BASE_BODY.replace('<bpmn:userTask id="approve" name="Approve order"/>', "").replace(
        'targetRef="approve"', 'targetRef="ship"')
    ws = make_workspace(
        tmp_path, {F: bpmn(BASE_BODY)},
        {F: bpmn(head_body), "docs/migration-plans/2026-11-order.md": "Process `order`: move tokens from approve to ship"},
    )
    findings, ctx = run_check(ws, "workflows")
    assert findings
    assert all(f.severity.name == "INFO" for f in findings)
    assert all("migration plan found" in f.title for f in findings)
    assert findings[0].original_severity.name == "MEDIUM"
    assert "migration plan" in ctx.summary


def test_plan_for_other_process_does_not_downgrade(tmp_path):
    head_body = BASE_BODY.replace('<bpmn:endEvent id="end"/>', '<bpmn:endEvent id="end"/><bpmn:endEvent id="x"/>')
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)},
                        {F: bpmn(head_body), "docs/migration-plans/p.md": "refund only"})
    findings, _ = run_check(ws, "workflows")
    assert findings[0].severity.name == "MEDIUM"


def test_require_version_tag(tmp_path):
    head_body = BASE_BODY.replace('<bpmn:endEvent id="end"/>', '<bpmn:endEvent id="end"/><bpmn:endEvent id="x"/>')
    base = bpmn(BASE_BODY).replace('name="Order"', 'name="Order" camunda:versionTag="1"')
    head = bpmn(head_body).replace('name="Order"', 'name="Order" camunda:versionTag="1"')
    ws = make_workspace(tmp_path, {F: base}, {F: head})
    findings, _ = run_check(ws, "workflows", {"require_version_tag": True})
    assert "workflows.version-tag-unchanged" in rules_of(findings)


def test_parse_error(tmp_path):
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {F: "<bpmn:definitions><broken"})
    findings, _ = run_check(ws, "workflows")
    assert rules_of(findings) == ["workflows.parse-error"]
    assert findings[0].severity.name == "MEDIUM"


def test_entity_declarations_rejected(tmp_path):
    evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><definitions><process id="p"/></definitions>'
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {F: evil})
    findings, _ = run_check(ws, "workflows")
    assert rules_of(findings) == ["workflows.parse-error"]


def test_duplicate_process_ids(tmp_path):
    ws = make_workspace(tmp_path, {F: bpmn(BASE_BODY)}, {"copy.bpmn": bpmn(BASE_BODY)})
    findings, _ = run_check(ws, "workflows")
    assert "workflows.duplicate-process-id" in rules_of(findings)


def test_full_scan_only_structural(tmp_path):
    from src.release_agent.vcs import open_workspace

    root = tmp_path / "plain"
    (root / "src").mkdir(parents=True)
    (root / "src/a.bpmn").write_text(bpmn(BASE_BODY))
    (root / "src/b.bpmn").write_text("<not-xml")
    ws = open_workspace(root)
    findings, ctx = run_check(ws, "workflows")
    assert rules_of(findings) == ["workflows.parse-error"]
    assert any("No baseline" in n for n in ctx.notes)


def test_flowable_bpmn20_and_custom_wait_state(tmp_path):
    f = "processes/order.bpmn20.xml"
    base_body = BASE_BODY.replace('<bpmn:endEvent id="end"/>', '<bpmn:scriptTask id="calc"/><bpmn:endEvent id="end"/>')
    ws = make_workspace(tmp_path, {f: bpmn(base_body)}, {f: bpmn(BASE_BODY)})
    findings, _ = run_check(ws, "workflows", {"wait_states": ["calc"]})
    assert any(f.rule == "workflows.wait-state-removed" and f.subject == "order:calc" for f in findings)
