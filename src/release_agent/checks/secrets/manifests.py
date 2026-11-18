"""Kubernetes manifest parsing for the secrets check.

Understands ExternalSecret / ClusterExternalSecret, SecretStore / ClusterSecretStore,
plain Secrets and workloads that reference Secrets. Helm templates are rendered with a
tiny `.Values` evaluator so that keys like `{{ .Values.db.secretKey }}` can be checked
per environment; anything we cannot evaluate is reported as "unresolved".
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from ...util.text import find_line
from ...util.yamlutil import TEMPLATE_PLACEHOLDER, deep_merge, detemplate, get_path, load_documents

ES_KINDS = {"ExternalSecret", "ClusterExternalSecret"}
STORE_KINDS = {"SecretStore", "ClusterSecretStore"}
WORKLOAD_KINDS = {
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "CronJob",
    "Pod",
    "ReplicaSet",
    "ReplicationController",
    "Rollout",
}

# Cheap text prefilter so we only YAML-parse files that can matter.
RELEVANT_TEXT = re.compile(
    r"ExternalSecret|SecretStore|SealedSecret|kind:\s*[\"']?Secret\b|secretKeyRef|secretRef|secretName"
)


def is_placeholder(value: Any) -> bool:
    """True if value is a string containing a detemplated `{{ ... }}` placeholder."""
    return isinstance(value, str) and TEMPLATE_PLACEHOLDER in value


# --------------------------------------------------------------------------- data model


@dataclass
class SecretRef:
    """One remoteRef from an ExternalSecret: the store key to look up and where it came from."""

    key: str
    property: str | None
    version: str | None
    store: str | None
    store_kind: str
    es_name: str
    file: str
    line: int | None
    source: str  # "data" | "dataFrom.extract"
    unresolved: str | None = None  # original template text when the key is templated


@dataclass
class StoreInfo:
    """A SecretStore / ClusterSecretStore: its provider and backend settings learned from it."""

    name: str
    kind: str
    provider: str | None  # gcpsm | aws | aws-ps | vault | other:<name>
    settings: dict[str, Any] = field(default_factory=dict)
    file: str = ""


@dataclass
class WorkloadRef:
    """A workload's reference to a Kubernetes Secret by name, and how it is consumed."""

    secret: str
    workload: str
    file: str
    line: int | None
    how: str  # secretKeyRef | envFrom | volume | projected


@dataclass
class PlainSecret:
    """A plain Secret manifest with non-empty data/stringData committed to the repo."""

    name: str
    file: str
    line: int | None


@dataclass
class ParsedManifest:
    """Everything the secrets check extracted from one manifest file."""

    path: str
    refs: list[SecretRef] = field(default_factory=list)
    finds: list[tuple[str, str, int | None]] = field(default_factory=list)  # (es, desc, line)
    stores: list[StoreInfo] = field(default_factory=list)
    workload_refs: list[WorkloadRef] = field(default_factory=list)
    plain_secrets: list[PlainSecret] = field(default_factory=list)
    produced: set[str] = field(default_factory=set)  # Secret names created
    store_names_used: set[str] = field(default_factory=set)
    problems: list[tuple[str, int | None]] = field(default_factory=list)  # (message, line)
    external_secret_count: int = 0


# --------------------------------------------------------------------------- helm rendering

_EXPR = re.compile(r"\{\{-?\s*(.*?)\s*-?\}\}", re.S)
_UNRESOLVED = object()
_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|`[^`]*`|\'[^\']*\'|\S+')


def _literal(tok: str) -> Any:
    """Parse a template literal (quoted string, int, bool); _UNRESOLVED if it is not one."""
    if (tok.startswith('"') and tok.endswith('"')) or (tok.startswith("`") and tok.endswith("`")):
        try:
            return json.loads(tok) if tok.startswith('"') else tok[1:-1]
        except ValueError:
            return tok[1:-1]
    if tok.startswith("'") and tok.endswith("'"):
        return tok[1:-1]
    if re.fullmatch(r"-?\d+", tok):
        return int(tok)
    if tok in ("true", "false"):
        return tok == "true"
    return _UNRESOLVED


def _operand(tok: str, values: dict[str, Any]) -> Any:
    """Value of a `.Values.x` / `$.Values.x` path or a literal; _UNRESOLVED if unknown."""
    for prefix in (".Values.", "$.Values."):
        if tok.startswith(prefix):
            v = get_path(values, tok[len(prefix) :], _UNRESOLVED)
            return _UNRESOLVED if v is None else v
    return _literal(tok)


def _apply(fn: str, args: list[Any], piped: Any) -> Any:
    """Evaluate a template function. piped is the pipeline input (or _NOPIPE)."""
    vals = list(args) + ([] if piped is _NOPIPE else [piped])
    if fn == "default":
        if len(vals) < 2:
            return _UNRESOLVED
        dflt, val = vals[0], vals[-1]
        if val is _UNRESOLVED or val in ("", None, [], {}):
            return dflt
        return val
    if any(v is _UNRESOLVED for v in vals):
        return _UNRESOLVED
    if fn in ("quote", "squote"):
        return _Quoted(str(vals[-1]) if vals else "")
    if fn in ("toString", "trim", "required"):
        return str(vals[-1]).strip() if fn == "trim" else vals[-1]
    if fn == "lower":
        return str(vals[-1]).lower()
    if fn == "upper":
        return str(vals[-1]).upper()
    if fn == "b64enc":
        return base64.b64encode(str(vals[-1]).encode()).decode()
    if fn == "printf":
        fmt, rest = vals[0], vals[1:]
        try:
            return str(fmt).replace("%v", "%s").replace("%d", "%s") % tuple(str(r) for r in rest)
        except (TypeError, ValueError):
            return _UNRESOLVED
    return _UNRESOLVED


class _Quoted(str):
    """String produced by quote/squote; rendered as a JSON-quoted string."""

    pass


_NOPIPE = object()
_CONTROL_WORDS = {
    "if",
    "else",
    "end",
    "range",
    "with",
    "define",
    "template",
    "include",
    "block",
    "tpl",
    "toYaml",
    "nindent",
    "indent",
    "toJson",
    "fail",
}


def eval_expression(expr: str, values: dict[str, Any]) -> Any:
    """Evaluate a simple `{{ ... }}` pipeline of .Values paths, literals and functions.

    Returns _UNRESOLVED for comments, variables, control words, unknown functions or
    non-scalar results.
    """
    expr = expr.strip()
    if not expr or expr.startswith("/*"):
        return _UNRESOLVED
    if expr.startswith("$") and not expr.startswith("$.Values."):
        return _UNRESOLVED  # template variables ($x) are not tracked
    if expr.split()[0] in _CONTROL_WORDS:
        return _UNRESOLVED
    result: Any = _NOPIPE
    for stage in expr.split("|"):
        toks = _TOKEN.findall(stage.strip())
        if not toks:
            return _UNRESOLVED
        head, args = toks[0], toks[1:]
        if head.startswith((".", "$.")) or _literal(head) is not _UNRESOLVED:
            if args or result is not _NOPIPE:
                return _UNRESOLVED
            result = _operand(head, values)
        else:
            result = _apply(head, [_operand(a, values) for a in args], result)
        if result is _UNRESOLVED:
            return _UNRESOLVED
    if result is _NOPIPE or isinstance(result, dict | list):
        return _UNRESOLVED
    return result


def render_template(text: str, values: dict[str, Any]) -> str:
    """Substitute every evaluable {{ ... }} with its value; leave the rest untouched."""

    def repl(m: re.Match[str]) -> str:
        """Rendered text for one `{{ ... }}` match, or the original text if unresolved."""
        val = eval_expression(m.group(1), values)
        if val is _UNRESOLVED:
            return m.group(0)
        if isinstance(val, _Quoted):
            return json.dumps(str(val))
        if isinstance(val, bool):
            return "true" if val else "false"
        return str(val)

    return _EXPR.sub(repl, text)


def chart_root(path: str) -> str | None:
    """'charts/app/templates/es.yaml' -> 'charts/app'; None if not in a templates/ dir."""
    parts = path.split("/")
    if "templates" not in parts[:-1]:
        return None
    idx = len(parts) - 2 - parts[:-1][::-1].index("templates")
    return "/".join(parts[:idx])


def load_values(snapshot, root: str, files: list[str]) -> tuple[dict[str, Any], list[str]]:
    """Merge chart values files (missing files skipped). Returns (values, files used)."""
    merged: dict[str, Any] = {}
    used = []
    for rel in files:
        p = f"{root}/{rel}" if root else rel
        text = snapshot.read_text(p)
        if text is None:
            continue
        try:
            docs = load_documents(text, tolerate_templates=False)
        except yaml.YAMLError:
            continue
        if docs and isinstance(docs[0], dict):
            merged = deep_merge(merged, docs[0])
            used.append(p)
    return merged, used


# --------------------------------------------------------------------------- parsing


def _str(v: Any) -> str | None:
    """str(v), keeping None as None."""
    if v is None:
        return None
    return str(v)


def _unresolved_text(value: str, mapping: dict[str, str]) -> str:
    """Put the original template text back in place of detemplate placeholders."""
    out = value
    for k, orig in mapping.items():
        out = out.replace(k, orig)
    return out


def parse_manifest(path: str, text: str) -> ParsedManifest:
    """Parse a (possibly multi-doc or List) manifest into a ParsedManifest.

    Collects ExternalSecret refs, stores, produced Secret names, plaintext Secrets and
    workload references; invalid YAML is recorded in problems.
    """
    pm = ParsedManifest(path)
    # Unrendered `{{ ... }}` can parse as a YAML flow mapping, so always detemplate first.
    cleaned, mapping = detemplate(text) if "{{" in text else (text, {})
    try:
        docs = load_documents(cleaned, tolerate_templates=False)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        pm.problems.append(
            (
                f"invalid YAML: {getattr(exc, 'problem', None) or exc}",
                (mark.line + 1) if mark else None,
            )
        )
        return pm

    queue = list(docs)
    while queue:
        doc = queue.pop(0)
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        if kind == "List" and isinstance(doc.get("items"), list):
            queue.extend(doc["items"])
            continue
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = _str(meta.get("name")) or "(unnamed)"
        if kind in ES_KINDS:
            _parse_external_secret(pm, doc, kind, name, text, mapping)
        elif kind in STORE_KINDS:
            pm.stores.append(_parse_store(doc, kind, name, path))
        elif kind == "Secret":
            pm.produced.add(name)
            data = {}
            for key in ("data", "stringData"):
                if isinstance(doc.get(key), dict):
                    data.update(doc[key])
            committed = [v for v in data.values() if v not in (None, "") and not is_placeholder(v)]
            if committed:
                pm.plain_secrets.append(PlainSecret(name, path, find_line(text, f"name: {name}")))
        elif kind == "SealedSecret":
            target = get_path(doc, "spec.template.metadata.name") or name
            pm.produced.add(str(target))
        elif kind in WORKLOAD_KINDS:
            _parse_workload(pm, doc, kind, name, text)
    return pm


def _parse_external_secret(
    pm: ParsedManifest, doc: dict, kind: str, name: str, text: str, mapping: dict[str, str]
) -> None:
    """Add an (Cluster)ExternalSecret's data / dataFrom refs, finds and target to pm.

    Entries without a remoteRef key are recorded as problems; generator refs are skipped.
    """
    pm.external_secret_count += 1
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    es_name = name
    if kind == "ClusterExternalSecret":
        es_name = _str(spec.get("externalSecretName")) or name
        spec = (
            spec.get("externalSecretSpec")
            if isinstance(spec.get("externalSecretSpec"), dict)
            else {}
        )
    target = get_path(spec, "target.name") or es_name
    if not is_placeholder(target):
        pm.produced.add(str(target))
    ssr = spec.get("secretStoreRef") if isinstance(spec.get("secretStoreRef"), dict) else {}
    store = _str(ssr.get("name"))
    store_kind = _str(ssr.get("kind")) or "SecretStore"
    if store and is_placeholder(store):
        store = None
    if store:
        pm.store_names_used.add(store)
    es_line = find_line(text, f"name: {name}")

    def add_ref(rr: dict, source: str, item_store: str | None, item_kind: str) -> None:
        """Append a SecretRef for remoteRef rr, noting templated keys as unresolved."""
        key = rr.get("key")
        if key in (None, ""):
            pm.problems.append((f"{kind} {es_name}: {source} entry without remoteRef.key", es_line))
            return
        key = str(key)
        unresolved = _unresolved_text(key, mapping) if is_placeholder(key) else None
        line = find_line(text, key) if not unresolved else find_line(text, unresolved) or es_line
        prop = rr.get("property")
        version = rr.get("version")
        pm.refs.append(
            SecretRef(
                key=key,
                property=None if prop in (None, "") or is_placeholder(prop) else str(prop),
                version=None if version in (None, "") or is_placeholder(version) else str(version),
                store=item_store,
                store_kind=item_kind,
                es_name=es_name,
                file=pm.path,
                line=line,
                source=source,
                unresolved=unresolved,
            )
        )

    def item_store(item: dict) -> tuple[str | None, str]:
        """(store name, kind) for an item: its sourceRef.storeRef, else the spec's store."""
        sr = get_path(item, "sourceRef.storeRef")
        if isinstance(sr, dict) and sr.get("name") and not is_placeholder(sr.get("name")):
            pm.store_names_used.add(str(sr["name"]))
            return str(sr["name"]), _str(sr.get("kind")) or "SecretStore"
        return store, store_kind

    for item in spec.get("data") or []:
        if not isinstance(item, dict):
            continue
        rr = item.get("remoteRef")
        if not isinstance(rr, dict):
            if get_path(item, "sourceRef.generatorRef"):
                continue  # generated value, nothing to look up
            pm.problems.append((f"{kind} {es_name}: data entry without remoteRef", es_line))
            continue
        s, k = item_store(item)
        add_ref(rr, "data", s, k)

    for item in spec.get("dataFrom") or []:
        if not isinstance(item, dict):
            continue
        s, k = item_store(item)
        if isinstance(item.get("extract"), dict):
            add_ref(item["extract"], "dataFrom.extract", s, k)
        elif isinstance(item.get("find"), dict):
            f = item["find"]
            desc = json.dumps(
                {k2: f[k2] for k2 in ("name", "tags", "path") if k2 in f}, default=str
            )
            pm.finds.append((es_name, desc, es_line))
        elif "key" in item:  # v1alpha1: dataFrom: [{key: ...}]
            add_ref(item, "dataFrom.extract", s, k)
        elif get_path(item, "sourceRef.generatorRef"):
            continue


def _parse_store(doc: dict, kind: str, name: str, path: str) -> StoreInfo:
    """StoreInfo for a SecretStore, with settings for the gcpsm, aws and vault providers."""
    provider = get_path(doc, "spec.provider")
    info = StoreInfo(name=name, kind=kind, provider=None, file=path)
    if not isinstance(provider, dict) or not provider:
        return info
    pname, pconf = next(iter(provider.items()))
    pconf = pconf if isinstance(pconf, dict) else {}

    def put(key: str, value: Any) -> None:
        """Set info.settings[key] unless value is empty or templated."""
        if value not in (None, "") and not is_placeholder(value):
            info.settings[key] = str(value) if not isinstance(value, int) else value

    if pname == "gcpsm":
        info.provider = "gcpsm"
        put("project", pconf.get("projectID") or pconf.get("projectId"))
    elif pname == "aws":
        service = str(pconf.get("service") or "SecretsManager")
        info.provider = "aws" if service == "SecretsManager" else "aws-ps"
        put("region", pconf.get("region"))
        put("role_arn", pconf.get("role"))
    elif pname == "vault":
        info.provider = "vault"
        put("address", pconf.get("server"))
        put("mount", pconf.get("path"))
        put("namespace", pconf.get("namespace"))
        ver = str(pconf.get("version") or "v2").lower().lstrip("v")
        if ver in ("1", "2"):
            info.settings["kv_version"] = int(ver)
    else:
        info.provider = f"other:{pname}"
    return info


def _pod_spec(doc: dict, kind: str) -> dict | None:
    """The pod spec of a workload (Pod, CronJob or template-based), or None."""
    if kind == "Pod":
        spec = doc.get("spec")
    elif kind == "CronJob":
        spec = get_path(doc, "spec.jobTemplate.spec.template.spec")
    else:
        spec = get_path(doc, "spec.template.spec")
    return spec if isinstance(spec, dict) else None


def _parse_workload(pm: ParsedManifest, doc: dict, kind: str, name: str, text: str) -> None:
    """Record Secret references from container env/envFrom and secret/projected volumes."""
    spec = _pod_spec(doc, kind)
    if not spec:
        return
    workload = f"{kind}/{name}"

    def add(secret: Any, how: str, optional: Any) -> None:
        """Add a WorkloadRef unless the name is empty, templated or marked optional."""
        if not secret or is_placeholder(secret) or optional is True:
            return
        s = str(secret)
        pm.workload_refs.append(WorkloadRef(s, workload, pm.path, find_line(text, s), how))

    containers = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        if isinstance(spec.get(key), list):
            containers.extend(c for c in spec[key] if isinstance(c, dict))
    for c in containers:
        for env in c.get("env") or []:
            if isinstance(env, dict):
                ref = get_path(env, "valueFrom.secretKeyRef")
                if isinstance(ref, dict):
                    add(ref.get("name"), "secretKeyRef", ref.get("optional"))
        for ef in c.get("envFrom") or []:
            if isinstance(ef, dict) and isinstance(ef.get("secretRef"), dict):
                add(ef["secretRef"].get("name"), "envFrom", ef["secretRef"].get("optional"))
    for vol in spec.get("volumes") or []:
        if not isinstance(vol, dict):
            continue
        if isinstance(vol.get("secret"), dict):
            add(vol["secret"].get("secretName"), "volume", vol["secret"].get("optional"))
        for src in get_path(vol, "projected.sources") or []:
            if isinstance(src, dict) and isinstance(src.get("secret"), dict):
                add(src["secret"].get("name"), "projected", src["secret"].get("optional"))
