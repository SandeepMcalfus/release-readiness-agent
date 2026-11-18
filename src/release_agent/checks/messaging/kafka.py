"""kafka adapter: kafka.yaml ConfigMaps / Strimzi KafkaTopic CRs vs. topics used in code."""

from __future__ import annotations

import json
import re
from typing import Any

from ...models import Severity
from ...util.text import find_line
from ..base import Opt
from .check import MessagingCheck
from .common import (
    BrokerAdapter,
    Declarations,
    Ref,
    balanced,
    collection_items,
    constants,
    kwarg,
    line_at,
    literal,
    load_docs_keep_templates,
    positional,
    resolve_token,
    split_args,
)

_NAME_KEYS = ("topicName", "topic_name", "topic", "name")
_TOKEN = re.compile(r"[A-Za-z0-9._\-${}:]+")
_VALID = re.compile(r"[A-Za-z0-9._\-]+")
MAX_TOPIC_LEN = 249


def _names_from_collection(v: Any) -> list[str]:
    """Topic names from a topic-list value.

    Accepts a comma/space-separated string, a list of names or topic dicts, or a dict keyed by
    topic name (or of name-keyed entries); empty names are dropped.
    """
    out: list[str] = []
    if isinstance(v, str):
        out.extend(t for t in re.split(r"[,\s]+", v.strip()) if t)
    elif isinstance(v, list):
        for item in v:
            if isinstance(item, str):
                out.append(item.strip())
            elif isinstance(item, dict):
                for k in _NAME_KEYS:
                    if isinstance(item.get(k), str):
                        out.append(item[k].strip())
                        break
                else:
                    if len(item) == 1:
                        ((k, val),) = item.items()
                        if isinstance(val, (dict, type(None))):
                            out.append(str(k))
    elif isinstance(v, dict):
        if any(isinstance(v.get(k), str) for k in _NAME_KEYS):
            out.extend(_names_from_collection([v]))
        elif v and all(isinstance(x, str) for x in v.values()):
            out.extend(x.strip() for x in v.values())
        else:
            for k, val in v.items():
                if isinstance(val, dict) and any(isinstance(val.get(n), str) for n in _NAME_KEYS):
                    out.extend(_names_from_collection([val]))
                else:
                    out.append(str(k))
    return [x for x in out if x]


def _topic_container(obj: Any, key: str, top: bool, depth: int = 0) -> list[str]:
    """Topic names under the first `key` found in each branch of a nested structure.

    A top-level list is read as the topic list itself; recursion stops after 8 levels.
    """
    if depth > 8:
        return []
    if isinstance(obj, dict):
        if key in obj:
            return _names_from_collection(obj[key])
        out: list[str] = []
        for v in obj.values():
            if isinstance(v, (dict, list)):
                out.extend(_topic_container(v, key, False, depth + 1))
        return out
    if isinstance(obj, list):
        if top:
            return _names_from_collection(obj)
        out = []
        for v in obj:
            if isinstance(v, (dict, list)):
                out.extend(_topic_container(v, key, False, depth + 1))
        return out
    return []


def extract_topics(doc: Any, topic_key: str) -> list[str]:
    """Topic names declared by one YAML/JSON document.

    Handles Strimzi KafkaTopic CRs, `kind: List`, ConfigMaps (embedded JSON/YAML or
    topic-named keys) and plain documents holding a `topic_key` list.
    """
    if not isinstance(doc, (dict, list)):
        return []
    if isinstance(doc, dict):
        kind = doc.get("kind")
        if kind == "KafkaTopic":
            spec = doc.get("spec") or {}
            meta = doc.get("metadata") or {}
            name = spec.get("topicName") or meta.get("name")
            return [str(name)] if name else []
        if kind == "List" and isinstance(doc.get("items"), list):
            return [n for item in doc["items"] for n in extract_topics(item, topic_key)]
        if kind == "ConfigMap":
            out: list[str] = []
            for k, v in (doc.get("data") or {}).items():
                if not isinstance(v, str):
                    continue
                parsed = None
                if "\n" in v.strip() or v.strip()[:1] in ("[", "{"):
                    try:
                        parsed = json.loads(v)
                    except ValueError:
                        try:
                            docs = load_docs_keep_templates(v)
                            parsed = docs[0] if len(docs) == 1 else docs
                        except Exception:
                            parsed = None
                if isinstance(parsed, (dict, list)):
                    out.extend(_topic_container(parsed, topic_key, True))
                elif k == topic_key or "topic" in k.lower():
                    out.extend(t for t in re.split(r"[,\s]+", v.strip()) if t)
            return out
    return _topic_container(doc, topic_key, True)


@MessagingCheck.adapter("kafka")
class KafkaAdapter(BrokerAdapter):
    """Kafka topics declared in kafka.yaml / KafkaTopic CRs vs. topics used in code and config."""

    KINDS = ("topic",)
    DECL_OPTION = "topics"
    LABEL = "kafka.yaml"
    KEYWORDS = ("kafka", "topic", "producer", "consumer", "subscribe", "produce", "destination")
    DEFAULT_IGNORE = ["__*", "_schemas", "_confluent*", "connect-*"]
    OPTIONS = {
        "topics": Opt(
            list,
            ["**/kafka.yaml", "**/kafka.yml"],
            "topic declaration files ({env} expanded per environment)",
            item_type=str,
        ),
        "topic_key": Opt(
            str, "topics", "key holding the topic list in plain YAML / ConfigMap data"
        ),
        "auto_create_topics": Opt(
            bool, False, "broker auto-creates topics: undeclared topics are LOW"
        ),
        "ignore": Opt(list, [], "topic name globs to ignore", item_type=str),
        **BrokerAdapter.COMMON,
    }

    def parse_declarations(self, path: str, text: str, decl: Declarations) -> None:
        """Add every topic declared in a JSON or (templated) YAML file to `decl`."""
        if path.endswith(".json"):
            docs = [json.loads(text)]
        else:
            docs = load_docs_keep_templates(text)
        for d in docs:
            for name in extract_topics(d, self.options["topic_key"]):
                decl.add("topic", name, path, find_line(text, name))

    def validate_name(self, kind: str, name: str) -> str | None:
        """Kafka topic naming rules: not '.'/'..', at most 249 chars, only [A-Za-z0-9._-]."""
        if name in (".", ".."):
            return "'.' and '..' are not allowed as topic names"
        if len(name) > MAX_TOPIC_LEN:
            return f"topic names are limited to {MAX_TOPIC_LEN} characters ({len(name)} given)"
        if not _VALID.fullmatch(name):
            bad = sorted({c for c in name if not _VALID.fullmatch(c)})
            return (
                f"only ASCII letters, digits, '.', '_' and '-' are allowed (found {''.join(bad)!r})"
            )
        return None

    def collision(self, kind: str, name: str, names: set[str]) -> str | None:
        """Another topic that equals `name` once '.' and '_' are treated alike, or None."""
        key = name.replace(".", "_")
        for other in sorted(names):
            if other != name and other.replace(".", "_") == key:
                return other
        return None

    def undeclared_severity(self, kind: str) -> Severity:
        """LOW when the broker auto-creates topics, otherwise HIGH."""
        return Severity.LOW if self.options["auto_create_topics"] else Severity.HIGH

    def ok_summary(self, label: str) -> str:
        """Check summary when nothing above INFO was found."""
        return f"Topics match {label}"

    def config_refs(self, ckey: str, value: Any) -> list[tuple[str, str]]:
        """Topics from Spring Cloud Stream binding destinations and the default template topic."""
        if value is None or isinstance(value, (dict, list)):
            return []
        if re.fullmatch(r"spring\.cloud\.stream\.bindings\.[^.]+\.destination", ckey) or ckey in (
            "spring.kafka.template.defaulttopic",
        ):
            return [("topic", t.strip()) for t in str(value).split(",") if t.strip()]
        return []

    # ------------------------------------------------------------------ code
    def code_refs(self, path: str, text: str) -> list[Ref]:
        """Topic references in JVM, Python, JS/TS and Go source.

        Covers listeners, producer sends, consumers/subscriptions and topic creation
        (NewTopic, TopicBuilder, createTopics), the latter marked as `declares`.
        """
        consts = constants(path, text)
        out: list[Ref] = []

        def add(
            tok: str | None, offset: int, *, declares: bool = False, pattern: bool = False
        ) -> None:
            """Resolve `tok` and, if it yields a name, record a topic Ref at `offset`."""
            name = resolve_token(tok, consts)
            if name:
                out.append(
                    Ref(
                        "topic",
                        name,
                        path,
                        line_at(text, offset),
                        pattern=pattern,
                        declares=declares,
                    )
                )

        def first_arg(m: re.Match[str], kw: str | None = None) -> str | None:
            """Keyword `kw` (if given and present) or else the first positional arg of the call."""
            args = split_args(balanced(text, m.end() - 1))
            if kw:
                v = kwarg(args, kw)
                if v is not None:
                    return v
            pos = positional(args)
            return pos[0] if pos else None

        if path.endswith((".java", ".kt", ".kts", ".scala", ".groovy")):
            for m in re.finditer(r"@KafkaListener\s*\(", text):
                body = balanced(text, m.end() - 1)
                tm = re.search(r"\btopics\s*=\s*", body)
                if tm:
                    rest = body[tm.end() :]
                    if rest[:1] in "{[" or re.match(r"(?:arrayOf|listOf)\s*\(", rest):
                        tok = rest
                    else:
                        tok = split_args(rest)[0] if split_args(rest) else rest
                    for item in collection_items(tok):
                        add(item, m.start())
                pm = re.search(r"\btopicPattern\s*=\s*(" + r'"(?:[^"\\]|\\.)*"' + r")", body)
                if pm:
                    add(pm.group(1), m.start(), pattern=True)
                for tp in re.finditer(r"@TopicPartition\s*\(\s*topic\s*=\s*([^,)]+)", body):
                    add(tp.group(1), m.start())
            for m in re.finditer(
                r"\b\w*(?:[Tt]emplate|[Pp]roducer|[Kk]afka\w*)\s*\.\s*send\s*\(", text
            ):
                add(first_arg(m), m.start())
            for m in re.finditer(r"\bProducerRecord\s*(?:<[^()]*?>)?\s*\(", text):
                add(first_arg(m), m.start())
            for m in re.finditer(r"\bNewTopic\s*\(", text):
                add(first_arg(m), m.start(), declares=True)
            for m in re.finditer(r"\bTopicBuilder\s*\.\s*name\s*\(", text):
                add(first_arg(m), m.start(), declares=True)
        elif path.endswith(".py"):
            for m in re.finditer(
                r"\b\w*producer\w*\s*\.\s*(?:send|send_and_wait)\s*\(", text, re.I
            ):
                add(first_arg(m, "topic"), m.start())
            for m in re.finditer(r"\.\s*produce\s*\(", text):
                add(first_arg(m, "topic"), m.start())
            for m in re.finditer(r"\.\s*subscribe\s*\(", text):
                tok = first_arg(m, "topics")
                if tok:
                    for item in collection_items(tok):
                        add(item, m.start())
            for m in re.finditer(r"\bKafkaConsumer\s*\(", text):
                for a in positional(split_args(balanced(text, m.end() - 1))):
                    if literal(a) is None and a.strip() not in consts:
                        break
                    add(a, m.start())
            for m in re.finditer(r"\bapp\s*\.\s*topic\s*\(", text):
                add(first_arg(m), m.start())
            for m in re.finditer(r"\bNewTopic\s*\(", text):
                add(first_arg(m, "name"), m.start(), declares=True)
        elif path.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
            for m in re.finditer(
                r"\btopic\s*:\s*(['\"`](?:[^'\"`\\\n]|\\.)*['\"`]|[A-Za-z_$][\w$.]*)", text
            ):
                declares = "createTopics" in text[max(0, m.start() - 300) : m.start()]
                add(m.group(1), m.start(), declares=declares)
            for m in re.finditer(r"\btopics\s*:\s*\[", text):
                body = balanced(text, m.end() - 1)
                for item in split_args(body):
                    if item.strip().startswith("{"):
                        continue  # objects handled by the `topic:` rule
                    add(item, m.start())
        elif path.endswith(".go"):
            for m in re.finditer(
                r"\b(?:Topic|GroupTopic)\s*:\s*(\"(?:[^\"\\\n]|\\.)*\"|[A-Za-z_][\w.]*)", text
            ):
                add(m.group(1), m.start())
            for m in re.finditer(r"\b(?:Topics|GroupTopics)\s*:\s*\[\]string\s*\{", text):
                for item in split_args(balanced(text, m.end() - 1)):
                    add(item, m.start())
        return out
