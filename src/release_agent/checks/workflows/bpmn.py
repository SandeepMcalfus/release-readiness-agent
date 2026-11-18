"""BPMN adapter (Camunda 7, Camunda 8/Zeebe, Flowable, Activiti - matched by local names).

Severity rationale
------------------
Camunda/Flowable keep running instances on the *old* definition version when a new version
is deployed, so a changed definition does not break in-flight instances by itself. What
breaks them is (a) migrating them to the new version without a plan, and (b) the old
version's dependencies disappearing (job types / delegates / message names). We therefore
flag a changed definition and removed wait states as MEDIUM ("write an in-flight migration
plan"), and reserve HIGH for changes where the old version can no longer be started or
correlated by key at all: the process was deleted or its id was renamed (callers starting
or correlating by process key break immediately).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from ...models import Severity
from ...util.paths import filter_paths
from ...util.text import find_line
from ...util.xmlutil import XmlError, attr, iter_local, local, parse
from ..base import Adapter, CheckContext, Opt
from . import WorkflowsCheck

DEFAULT_PATHS = ["**/*.bpmn", "**/*.bpmn20.xml", "**/*.bpmn2"]
DEFAULT_PLANS = [
    "**/migration-plans/**",
    "**/migration-plan*",
    "**/*migration-plan*",
    "docs/**/*migration*",
]

# Elements where a token can rest (i.e. where in-flight instances can be waiting).
WAIT_STATE_TYPES = {
    "userTask",
    "receiveTask",
    "manualTask",
    "intermediateCatchEvent",
    "eventBasedGateway",
    "callActivity",
    "subProcess",
    "transaction",
    "adHocSubProcess",
    "boundaryEvent",
}
# Job-based tasks: wait states on Zeebe (always) or when async on Camunda 7 / Flowable.
JOB_TASK_TYPES = {"serviceTask", "sendTask", "businessRuleTask", "scriptTask"}
JOIN_GATEWAYS = {"parallelGateway", "inclusiveGateway", "complexGateway"}
# Elements whose changes are cosmetic for execution.
COSMETIC_TAGS = {"documentation", "textAnnotation", "association", "group", "category"}
COSMETIC_ATTRS = {"name"}
NON_NODE_TAGS = {
    "sequenceFlow", "laneSet", "lane", "flowNodeRef", "documentation", "extensionElements",
    "incoming", "outgoing", "dataObject", "dataObjectReference", "dataStoreReference",
    "property", "ioSpecification", "dataInput", "dataOutput", "inputSet", "outputSet",
    "dataInputAssociation", "dataOutputAssociation", "textAnnotation", "association",
    "conditionExpression", "multiInstanceLoopCharacteristics", "standardLoopCharacteristics",
}
EVENT_DEFS = {
    "messageEventDefinition": "message",
    "timerEventDefinition": "timer",
    "signalEventDefinition": "signal",
    "conditionalEventDefinition": "conditional",
    "errorEventDefinition": "error",
    "escalationEventDefinition": "escalation",
    "compensateEventDefinition": "compensate",
    "linkEventDefinition": "link",
}


@dataclass
class Node:
    """A flow node of a process: type, label, wait-state flag, event kinds and implementation."""

    id: str
    type: str
    name: str | None
    wait_state: bool
    events: list[str] = field(default_factory=list)
    task_impl: str | None = None  # job type / delegate / class / topic


@dataclass
class Process:
    """A parsed process definition: canonical structure, nodes, message/signal names, location."""

    id: str
    name: str | None
    file: str
    version_tag: str | None
    canonical: str
    nodes: dict[str, Node]
    messages: set[str]
    signals: set[str]
    line: int | None = None


def _canonical(el: ET.Element) -> str:
    """Execution-relevant structure of an element, ignoring labels/documentation/whitespace."""
    tag = local(el.tag)
    if tag in COSMETIC_TAGS:
        return ""
    attrs = sorted(
        (local(k), v) for k, v in el.attrib.items() if local(k) not in COSMETIC_ATTRS
    )
    text = (el.text or "").strip()
    kids = [c for c in (_canonical(k) for k in el) if c]
    return f"<{tag} {attrs!r} {text!r}>{''.join(kids)}</{tag}>"


def _strip_id(canonical: str, pid: str) -> str:
    """Canonical form with the process id masked, so a renamed process compares equal."""
    return canonical.replace(repr(("id", pid)), "('id', '*')", 1)


def _is_zeebe(root: ET.Element) -> bool:
    """True for Camunda 8/Zeebe models (by executionPlatform or any taskDefinition element)."""
    platform = (attr(root, "executionPlatform") or "").lower()
    if "cloud" in platform or "zeebe" in platform or "camunda 8" in platform:
        return True
    return any(local(el.tag) == "taskDefinition" for el in root.iter())


def _task_impl(el: ET.Element) -> str | None:
    """Task implementation as `key=value`: class/delegate/expression, external topic or job type."""
    for k in ("class", "delegateExpression", "expression"):
        v = attr(el, k)
        if v:
            return f"{k}={v}"
    if attr(el, "topic"):
        return f"topic={attr(el, 'topic')}"
    for ext in el:
        if local(ext.tag) != "extensionElements":
            continue
        for td in ext:
            if local(td.tag) == "taskDefinition" and attr(td, "type"):
                return f"job={attr(td, 'type')}"
    return None


def _collect_nodes(proc_el: ET.Element, zeebe: bool, extra_wait: set[str]) -> dict[str, Node]:
    """Flow nodes of a process by id, each flagged as a wait state or not.

    Wait states: WAIT_STATE_TYPES, configured extras, job tasks on Zeebe/async/external,
    async elements, and join gateways with more than one incoming flow.
    """
    incoming: dict[str, int] = {}
    for sf in iter_local(proc_el, "sequenceFlow"):
        tgt = attr(sf, "targetRef")
        if tgt:
            incoming[tgt] = incoming.get(tgt, 0) + 1
    nodes: dict[str, Node] = {}
    for el in proc_el.iter():
        if el is proc_el:
            continue
        tag = local(el.tag)
        nid = attr(el, "id")
        if not nid or tag in NON_NODE_TAGS or tag.endswith("EventDefinition"):
            continue
        async_ = any(
            (attr(el, a) or "").lower() == "true" for a in ("asyncBefore", "asyncAfter", "async")
        )
        events = [EVENT_DEFS[local(c.tag)] for c in el if local(c.tag) in EVENT_DEFS]
        wait = (
            tag in WAIT_STATE_TYPES
            or tag in extra_wait
            or nid in extra_wait
            or (tag in JOB_TASK_TYPES and (zeebe or async_ or attr(el, "type") == "external"))
            or (tag in JOIN_GATEWAYS and incoming.get(nid, 0) > 1)
            or async_
        )
        nodes[nid] = Node(nid, tag, attr(el, "name"), wait, events, _task_impl(el))
    return nodes


def parse_bpmn(text: str, path: str, extra_wait: set[str]) -> list[Process]:
    """Parse a BPMN file into its processes; raises XmlError on a bad root or id-less process.

    Message names include Zeebe correlation keys, since those are part of the message contract.
    """
    root = parse(text)
    if local(root.tag) not in ("definitions", "process"):
        raise XmlError(f"root element is <{local(root.tag)}>, expected <definitions>")
    zeebe = _is_zeebe(root)
    msg_names = {attr(m, "id"): attr(m, "name") or attr(m, "id") for m in iter_local(root, "message")}
    sig_names = {attr(s, "id"): attr(s, "name") or attr(s, "id") for s in iter_local(root, "signal")}
    out = []
    procs = [root] if local(root.tag) == "process" else [c for c in root if local(c.tag) == "process"]
    for p in procs:
        pid = attr(p, "id")
        if not pid:
            raise XmlError("<process> without id")
        messages: set[str] = set()
        signals: set[str] = set()
        for el in p.iter():
            mref = attr(el, "messageRef")
            if mref:
                messages.add(msg_names.get(mref) or mref)
            sref = attr(el, "signalRef")
            if sref:
                signals.add(sig_names.get(sref) or sref)
        # Zeebe correlation keys are part of the message contract
        for m in iter_local(root, "message"):
            if (attr(m, "name") or attr(m, "id")) in messages:
                for sub in iter_local(m, "subscription"):
                    ck = attr(sub, "correlationKey")
                    if ck:
                        messages.add(f"{attr(m, 'name') or attr(m, 'id')} [correlationKey {ck}]")
        out.append(
            Process(
                id=pid,
                name=attr(p, "name"),
                file=path,
                version_tag=attr(p, "versionTag"),
                canonical=_canonical(p),
                nodes=_collect_nodes(p, zeebe, extra_wait),
                messages=messages,
                signals=signals,
                line=find_line(text, f'id="{pid}"'),
            )
        )
    return out


@WorkflowsCheck.adapter("bpmn")
class BpmnAdapter(Adapter):
    """Compares BPMN process definitions between base and head for in-flight instance impact."""

    OPTIONS = {
        "paths": Opt(list, list(DEFAULT_PATHS), "Globs for BPMN files", item_type=str),
        "migration_plans": Opt(
            list, list(DEFAULT_PLANS),
            "Globs for migration-plan documents; a changed plan mentioning the process id "
            "downgrades that process's findings to INFO", item_type=str,
        ),
        "wait_states": Opt(
            list, [], "Extra element types or element ids to treat as wait states", item_type=str
        ),
        "require_version_tag": Opt(
            bool, False, "Require the Camunda versionTag to change when a definition changes"
        ),
    }

    def run(self, ctx: CheckContext) -> list:
        """Findings for BPMN files touched by the change.

        Reports parse errors, duplicate ids, renamed/deleted/added processes, per-process
        changes (see `_compare`) and cosmetic-only edits; a matching migration plan downgrades
        a process's findings to INFO. Without a baseline only structural problems are checked.
        """
        o = self.options
        paths = o["paths"]
        exclude = [*ctx.exclude, *(ctx.options.get("exclude") or [])]
        ws = ctx.workspace
        extra_wait = set(o["wait_states"])
        changes = ws.changes
        touched = changes.touched(paths, exclude)
        if not touched:
            ctx.skipped = True
            ctx.summary = "No workflow changes"
            return []

        findings = []
        touched_head = {c.path for c in touched if not c.is_deleted}
        touched_base = {c.old_path or c.path for c in touched if not c.is_added}

        failed_head: set[str] = set()

        def load(snapshot, files, report_errors: bool) -> dict[str, list[Process]]:
            """Parse `files` from `snapshot` into processes per file.

            With `report_errors`, failures are remembered and touched ones get a `parse-error`.
            """
            out: dict[str, list[Process]] = {}
            for f in files:
                text = snapshot.read_text(f)
                if text is None:
                    continue
                try:
                    out[f] = parse_bpmn(text, f, extra_wait)
                except XmlError as exc:
                    if report_errors:
                        failed_head.add(f)
                    if report_errors and f in touched_head:
                        findings.append(ctx.finding(
                            "parse-error", "MEDIUM", "BPMN file could not be parsed",
                            action="Fix the BPMN XML before deploying",
                            detail=str(exc), file=f, subject=f,
                        ))
            return out

        head_files = ws.head.glob(paths, exclude)
        head = load(ws.head, head_files, True)
        head_procs: dict[str, list[Process]] = {}
        for plist in head.values():
            for p in plist:
                head_procs.setdefault(p.id, []).append(p)

        # Duplicate process ids (structural; the engine deploys only one of them).
        for pid, plist in sorted(head_procs.items()):
            files = sorted({p.file for p in plist})
            if len(plist) > 1 and (changes.full_scan or set(files) & touched_head):
                findings.append(ctx.finding(
                    "duplicate-process-id", "MEDIUM", "Process id defined more than once",
                    action="Give every process a unique id",
                    detail=f"Process {pid!r} is defined in: {', '.join(files)}",
                    file=plist[0].file, line=plist[0].line, subject=pid,
                ))

        if changes.full_scan:
            ctx.notes.append(
                "No baseline: BPMN files were only parsed for structural problems, "
                "not compared for in-flight impact."
            )
            ctx.summary = f"{sum(len(v) for v in head.values())} process definition(s) parsed"
            return findings

        base = load(ws.base, ws.base.glob(paths, exclude), False)
        base_procs: dict[str, Process] = {}
        for plist in base.values():
            for p in plist:
                base_procs.setdefault(p.id, p)
        head_first = {pid: plist[0] for pid, plist in head_procs.items()}

        # Only processes that live in a touched file (either side) are in scope.
        # A head file that failed to parse is reported as parse-error, not as deletions.
        rename_map = {c.old_path: c.path for c in touched if c.old_path}
        in_scope_base = {
            p.id for f in touched_base if rename_map.get(f, f) not in failed_head
            for p in base.get(f, [])
        }
        in_scope_head = {p.id for f in touched_head for p in head.get(f, [])}

        plans = self._plans(ctx, exclude)
        proc_findings: dict[str, list] = {}

        def add(pid: str, f) -> None:  # noqa: ANN001
            """Collect finding `f` under process `pid` (for later migration-plan downgrade)."""
            proc_findings.setdefault(pid, []).append(f)

        removed = sorted(in_scope_base - set(head_first))
        added = sorted(in_scope_head - set(base_procs))

        # Rename detection: same file, one process disappeared and another appeared.
        renamed: dict[str, str] = {}
        for old in removed:
            bp = base_procs[old]
            cands = [n for n in added if head_first[n].file == bp.file and n not in renamed.values()]
            if len(cands) == 1:
                renamed[old] = cands[0]
        for old, new in renamed.items():
            hp = head_first[new]
            add(new, ctx.finding(
                "process-renamed", "HIGH", "Process id renamed",
                action="Keep the old process id, or plan migration of in-flight instances "
                       "and update every caller that starts/correlates by key",
                detail=f"Process {old!r} became {new!r} in {hp.file}. Instances of {old!r} "
                       "cannot be migrated automatically and callers using the old key break.",
                file=hp.file, line=hp.line, subject=old,
            ))
        for pid in removed:
            if pid in renamed:
                continue
            bp = base_procs[pid]
            add(pid, ctx.finding(
                "process-deleted", "HIGH", "Process definition deleted",
                action="Confirm no instances are running and nothing starts this process; "
                       "write an in-flight migration plan",
                detail=f"Process {pid!r} existed in {bp.file} and is gone in this release.",
                file=bp.file, subject=pid,
            ))
        for pid in added:
            if pid in renamed.values():
                continue
            hp = head_first[pid]
            add(pid, ctx.finding(
                "process-added", "INFO", "New process definition",
                detail=f"New process {pid!r} in {hp.file}; no in-flight instances exist yet.",
                file=hp.file, line=hp.line, subject=pid,
            ))

        compared = 0
        pairs = [(pid, pid) for pid in sorted((in_scope_base | in_scope_head) & set(base_procs)
                                              & set(head_first))]
        pairs += sorted(renamed.items())
        for old_id, new_id in pairs:
            bp, hp = base_procs[old_id], head_first[new_id]
            compared += 1
            for f in self._compare(ctx, bp, hp, renamed=old_id != new_id):
                add(new_id, f)

        # Migration plans downgrade a process's findings.
        for pid, flist in proc_findings.items():
            ids = {pid} | {o for o, n in renamed.items() if n == pid}
            plan = next((pf for pf, txt in plans.items() if any(i in txt for i in ids)), None)
            for f in flist:
                if plan and f.severity.name not in ("INFO", "OK"):
                    f.original_severity = f.severity
                    f.severity = Severity.INFO
                    f.title = f"{f.title} (migration plan found: {plan})"
                    f.metadata["migration_plan"] = plan
                findings.append(f)

        reported_files = {f.file for fl in proc_findings.values() for f in fl}
        for c in touched:
            if c.status in ("M", "R") and c.path in head and c.path not in reported_files:
                if any(f.file == c.path and f.rule.endswith("parse-error") for f in findings):
                    continue
                findings.append(ctx.finding(
                    "cosmetic-change", "INFO", "Cosmetic BPMN change only",
                    detail="Only diagram layout, labels or documentation changed; "
                           "no in-flight migration plan needed.",
                    file=c.path, subject=c.path,
                ))

        if not any(f.severity.name not in ("INFO", "OK") for f in findings):
            ctx.summary = (
                "Process changes are cosmetic or covered by a migration plan"
                if compared or proc_findings else "No workflow changes"
            )
        return findings

    # ------------------------------------------------------------------ helpers

    def _plans(self, ctx: CheckContext, exclude: list[str]) -> dict[str, str]:
        """Text of migration-plan documents changed in this release, keyed by path."""
        globs = self.options["migration_plans"]
        out = {}
        if not globs:
            return out
        for c in ctx.workspace.changes.files:
            if c.is_deleted:
                continue
            if filter_paths([c.path], globs, exclude):
                txt = ctx.workspace.head.read_text(c.path)
                if txt:
                    out[c.path] = txt
        return out

    def _compare(self, ctx: CheckContext, bp: Process, hp: Process, *, renamed: bool) -> list:
        """Findings for one process between base (`bp`) and head (`hp`); none if cosmetic only.

        Rules: definition-changed, wait-state-removed, task-type-changed, message-changed and,
        when required, version-tag-unchanged.
        """
        out = []
        # canonical ignores DI, labels and documentation: equal means cosmetic only.
        structural = _strip_id(bp.canonical, bp.id) != _strip_id(hp.canonical, hp.id)
        if not structural and bp.messages == hp.messages and bp.signals == hp.signals:
            return out
        pid = hp.id
        changes: list[str] = []
        removed_wait = [n for nid, n in bp.nodes.items() if n.wait_state and nid not in hp.nodes]
        added_nodes = [n for nid, n in hp.nodes.items() if nid not in bp.nodes]
        removed_nodes = [n for nid, n in bp.nodes.items() if nid not in hp.nodes]
        if added_nodes:
            changes.append("added: " + ", ".join(f"{n.type} {n.id}" for n in added_nodes[:10]))
        if removed_nodes:
            changes.append("removed: " + ", ".join(f"{n.type} {n.id}" for n in removed_nodes[:10]))
        type_changed = [
            (bp.nodes[i], hp.nodes[i]) for i in bp.nodes
            if i in hp.nodes and bp.nodes[i].type != hp.nodes[i].type
        ]
        if type_changed:
            changes.append("type changed: " + ", ".join(
                f"{a.id} {a.type}->{b.type}" for a, b in type_changed[:10]))

        if structural:
            out.append(ctx.finding(
                "definition-changed", "MEDIUM", "Process definition changed",
                action="Write in-flight migration plan",
                detail=(f"Process {pid!r} ({hp.file}) changed in ways that affect execution. "
                        + ("; ".join(changes) if changes
                           else "Gateways, flows or task configuration changed.")
                        + " Running instances stay on the old version unless migrated."),
                file=hp.file, line=hp.line, subject=pid,
            ))

        for n in removed_wait:
            same_name = [
                m for m in hp.nodes.values()
                if m.wait_state and n.name and m.name == n.name and m.id not in bp.nodes
            ]
            how = (f"renamed to {same_name[0].id!r}" if same_name else "removed")
            out.append(ctx.finding(
                "wait-state-removed", "MEDIUM", "Wait state removed or renamed",
                action="Map in-flight tokens at this activity in the migration plan",
                detail=(f"{n.type} {n.id!r}" + (f" ({n.name})" if n.name else "")
                        + f" in process {pid!r} was {how}. Instances waiting there cannot be "
                        "migrated without an explicit instruction."),
                file=hp.file, line=hp.line, subject=f"{pid}:{n.id}",
            ))
        for a, b in type_changed:
            if a.wait_state and a.id not in [n.id for n in removed_wait]:
                out.append(ctx.finding(
                    "wait-state-removed", "MEDIUM", "Wait state changed type",
                    action="Map in-flight tokens at this activity in the migration plan",
                    detail=f"{a.id!r} in process {pid!r} changed from {a.type} to {b.type}.",
                    file=hp.file, line=hp.line, subject=f"{pid}:{a.id}",
                ))

        for nid, a in bp.nodes.items():
            b = hp.nodes.get(nid)
            if b and a.task_impl and b.task_impl and a.task_impl != b.task_impl:
                out.append(ctx.finding(
                    "task-type-changed", "MEDIUM", "Task implementation changed",
                    action="Keep workers/delegates for the old implementation until old "
                           "instances drain, or migrate them",
                    detail=f"{a.type} {nid!r} in process {pid!r}: {a.task_impl} -> {b.task_impl}. "
                           "Instances on the old version still use the old implementation.",
                    file=hp.file, line=hp.line, subject=f"{pid}:{nid}",
                ))

        lost_msgs = sorted(bp.messages - hp.messages)
        lost_sigs = sorted(bp.signals - hp.signals)
        if lost_msgs or lost_sigs:
            gained = sorted((hp.messages - bp.messages) | (hp.signals - bp.signals))
            out.append(ctx.finding(
                "message-changed", "MEDIUM", "Message/signal names changed",
                action="Update every publisher/correlator, or keep the old names until "
                       "in-flight instances complete",
                detail=(f"Process {pid!r} no longer uses: {', '.join(lost_msgs + lost_sigs)}"
                        + (f"; now uses: {', '.join(gained)}" if gained else "")
                        + ". Correlation of in-flight instances by the old names will fail."),
                file=hp.file, line=hp.line, subject=pid,
            ))

        if self.options["require_version_tag"] and bp.version_tag == hp.version_tag:
            out.append(ctx.finding(
                "version-tag-unchanged", "LOW", "versionTag not bumped",
                action="Bump the process versionTag",
                detail=f"Process {pid!r} changed but versionTag is still {hp.version_tag!r}.",
                file=hp.file, line=hp.line, subject=pid,
            ))
        return out
