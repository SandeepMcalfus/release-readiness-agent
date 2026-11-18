"""rabbitmq adapter: definitions.json (queues/exchanges/bindings) vs. queues/exchanges used in code."""

from __future__ import annotations

import json
import re
from typing import Any

from ...models import Severity
from ...util.text import find_line
from ..base import Opt
from ..configkeys.common import Issue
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


def _names(v: Any) -> list[str]:
    """Names from a queues/exchanges value: comma string, list of names/dicts, or keyed dict."""
    out = []
    if isinstance(v, str):
        out.extend(x.strip() for x in v.split(",") if x.strip())
    elif isinstance(v, list):
        for item in v:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                out.append(item["name"])
    elif isinstance(v, dict):
        for k, val in v.items():
            out.append(
                val["name"]
                if isinstance(val, dict) and isinstance(val.get("name"), str)
                else str(k)
            )
    return out


def _walk(obj: Any, decl: Declarations, path: str, text: str, depth: int = 0) -> None:
    """Recursively add queues, exchanges and bindings found in a definitions document to `decl`.

    ConfigMap data values holding JSON or YAML are parsed and walked; stops after 8 levels.
    """
    if depth > 8:
        return
    if isinstance(obj, dict):
        if obj.get("kind") == "ConfigMap" and isinstance(obj.get("data"), dict):
            for v in obj["data"].values():
                if isinstance(v, str) and v.strip()[:1] in ("{", "["):
                    try:
                        _walk(json.loads(v), decl, path, text, depth + 1)
                    except ValueError:
                        continue
                elif isinstance(v, str) and "\n" in v:
                    try:
                        for d in load_docs_keep_templates(v):
                            _walk(d, decl, path, text, depth + 1)
                    except Exception:
                        continue
            return
        for kind, key in (("queue", "queues"), ("exchange", "exchanges")):
            if key in obj:
                for n in _names(obj[key]):
                    decl.add(kind, n, path, find_line(text, f'"{n}"') or find_line(text, n))
        if isinstance(obj.get("bindings"), list):
            for b in obj["bindings"]:
                if isinstance(b, dict) and ("source" in b or "destination" in b):
                    decl.bindings.append(
                        {
                            "source": str(b.get("source", "")),
                            "destination": str(b.get("destination", "")),
                            "destination_type": str(b.get("destination_type", "queue")),
                            "file": path,
                            "line": find_line(text, f'"{b.get("destination", "")}"'),
                        }
                    )
        for k, v in obj.items():
            if k not in ("queues", "exchanges", "bindings") and isinstance(v, (dict, list)):
                _walk(v, decl, path, text, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _walk(v, decl, path, text, depth + 1)


@MessagingCheck.adapter("rabbitmq")
class RabbitMQAdapter(BrokerAdapter):
    """RabbitMQ queues/exchanges in broker definitions vs. those used in code and config."""

    KINDS = ("queue", "exchange")
    DECL_OPTION = "definitions"
    LABEL = "RabbitMQ definitions"
    KEYWORDS = (
        "rabbit",
        "queue",
        "exchange",
        "amqp",
        "convertAndSend",
        "publish",
        "consume",
        "destination",
    )
    DEFAULT_IGNORE = ["amq.*", ""]
    OPTIONS = {
        "definitions": Opt(
            list,
            [
                "**/definitions.json",
                "**/*rabbitmq*.json",
                "**/*rabbitmq*.yaml",
                "**/*rabbitmq*.yml",
            ],
            "broker definition files ({env} expanded per environment)",
            item_type=str,
        ),
        "ignore": Opt(list, [], "queue/exchange name globs to ignore", item_type=str),
        **BrokerAdapter.COMMON,
    }

    def parse_declarations(self, path: str, text: str, decl: Declarations) -> None:
        """Add queues, exchanges and bindings from a JSON or (templated) YAML file to `decl`."""
        if path.endswith(".json"):
            docs = [json.loads(text)]
        else:
            docs = load_docs_keep_templates(text)
        for d in docs:
            _walk(d, decl, path, text)

    def ok_summary(self, label: str) -> str:
        """Check summary when nothing above INFO was found."""
        return f"Queues and exchanges match {label}"

    def custom_kind(self) -> str:
        """Names captured by user `code_patterns` are treated as queues."""
        return "queue"

    def config_refs(self, ckey: str, value: Any) -> list[tuple[str, str]]:
        """Exchanges from stream binding destinations and the template exchange.

        Also the template default receive queue as a queue (the routing key yields nothing).
        """
        if value is None or isinstance(value, (dict, list)):
            return []
        v = str(value).strip()
        if re.fullmatch(r"spring\.cloud\.stream\.bindings\.[^.]+\.destination", ckey):
            return [("exchange", t.strip()) for t in v.split(",") if t.strip()]
        if ckey == "spring.rabbitmq.template.exchange" and v:
            return [("exchange", v)]
        if (
            ckey
            in (
                "spring.rabbitmq.template.defaultreceivequeue",
                "spring.rabbitmq.template.routingkey",
            )
            and v
        ):
            return [("queue", v)] if ckey.endswith("queue") else []
        return []

    def extra_issues(
        self, ctx, env, head: Declarations, base: Declarations, names
    ) -> list[Issue]:  # noqa: ANN001
        """`dangling-binding` (MEDIUM) for new bindings whose source or destination is undeclared.

        Unchanged bindings are skipped unless this is a full scan; `amq.*` sources are exempt.
        """
        out: list[Issue] = []
        base_keys = {(b["source"], b["destination"], b["destination_type"]) for b in base.bindings}
        for b in head.bindings:
            key = (b["source"], b["destination"], b["destination_type"])
            if key in base_keys and not ctx.workspace.changes.full_scan:
                continue
            problems = []
            if (
                b["source"]
                and not b["source"].startswith("amq.")
                and b["source"] not in names["exchange"]
            ):
                problems.append(f"exchange {b['source']!r}")
            dkind = "exchange" if b["destination_type"] == "exchange" else "queue"
            if b["destination"] and b["destination"] not in names[dkind]:
                problems.append(f"{dkind} {b['destination']!r}")
            if problems:
                out.append(
                    Issue(
                        "dangling-binding",
                        Severity.MEDIUM,
                        f"Binding {b['source']} -> {b['destination']} references undeclared "
                        + " and ".join(problems),
                        action="Declare the missing queue/exchange or remove the binding",
                        file=b["file"],
                        line=b["line"],
                        subject=f"{b['source']}->{b['destination']}",
                        env=env.name if env else None,
                    )
                )
        return out

    # ------------------------------------------------------------------ code
    def code_refs(self, path: str, text: str) -> list[Ref]:
        """Queue/exchange references in JVM, Python and JS/TS source.

        Covers listeners, sends/publishes, consumes and bindings; declarations in code
        (Queue/Exchange builders, queue_declare, assertQueue, ...) are marked as `declares`.
        """
        consts = constants(path, text)
        out: list[Ref] = []

        def add(kind: str, tok: str | None, offset: int, *, declares: bool = False) -> None:
            """Resolve `tok` and, if it yields a non-empty name, record a Ref at `offset`."""
            name = resolve_token(tok, consts)
            if name is not None and name != "":
                out.append(Ref(kind, name, path, line_at(text, offset), declares=declares))

        def args_of(m: re.Match[str]) -> list[str]:
            """Arguments of the call whose opening parenthesis ends match `m`."""
            return split_args(balanced(text, m.end() - 1))

        def first(m: re.Match[str], kw: str | None = None) -> str | None:
            """Keyword `kw` (if given and present) or else the first positional arg of the call."""
            a = args_of(m)
            if kw:
                v = kwarg(a, kw)
                if v is not None:
                    return v
            p = positional(a)
            return p[0] if p else None

        def publish(m: re.Match[str], ex_kw: str, rk_kw: str, min_args: int) -> None:
            """Record a publish call's target exchange.

            On the default exchange ("") the routing key is recorded as the queue instead.
            """
            a = args_of(m)
            p = positional(a)
            ex = kwarg(a, ex_kw) or (p[0] if len(p) >= min_args else None)
            rk = kwarg(a, rk_kw) or (p[1] if len(p) >= min_args and len(p) > 1 else None)
            exv = resolve_token(ex, consts) if ex is not None else None
            if ex is not None and exv == "":
                add("queue", rk, m.start())  # default exchange: routing key is the queue
            elif exv:
                add("exchange", ex, m.start())

        if path.endswith((".java", ".kt", ".kts", ".scala", ".groovy")):
            for m in re.finditer(r"@RabbitListener\s*\(", text):
                body = balanced(text, m.end() - 1)
                qm = re.search(r"\bqueues\s*=\s*", body)
                if qm:
                    rest = body[qm.end() :]
                    tok = (
                        rest
                        if rest[:1] in "{[" or re.match(r"(?:arrayOf|listOf)\s*\(", rest)
                        else (split_args(rest)[0] if split_args(rest) else rest)
                    )
                    for item in collection_items(tok):
                        add("queue", item, m.start())
                for qd in re.finditer(r"@Queue\s*\(\s*(?:(?:value|name)\s*=\s*)?([^,)]+)", body):
                    add("queue", qd.group(1), m.start(), declares=True)
                for ed in re.finditer(r"@Exchange\s*\(\s*(?:(?:value|name)\s*=\s*)?([^,)]+)", body):
                    add("exchange", ed.group(1), m.start(), declares=True)
            for m in re.finditer(r"\.\s*(?:convertAndSend|convertSendAndReceive\w*)\s*\(", text):
                p = positional(args_of(m))
                if len(p) >= 3:
                    exv = resolve_token(p[0], consts)
                    if exv == "":
                        add("queue", p[1], m.start())
                    elif exv:
                        add("exchange", p[0], m.start())
                elif len(p) == 2 and literal(p[1]) is None:
                    add("queue", p[0], m.start())  # (routingKey, message) on the default exchange
            for m in re.finditer(r"(?<![\w.@])(?:new\s+)?(?:Queue|AnonymousQueue)\s*\(", text):
                add("queue", first(m), m.start(), declares=True)
            for m in re.finditer(r"\bQueueBuilder\s*\.\s*(?:durable|nonDurable)\s*\(", text):
                add("queue", first(m), m.start(), declares=True)
            for m in re.finditer(
                r"(?<![\w.@])(?:new\s+)?(?:Topic|Direct|Fanout|Headers)Exchange\s*\(", text
            ):
                add("exchange", first(m), m.start(), declares=True)
            for m in re.finditer(r"\bExchangeBuilder\s*\.\s*\w+Exchange\s*\(", text):
                add("exchange", first(m), m.start(), declares=True)
        elif path.endswith(".py"):
            for m in re.finditer(r"\.\s*queue_declare\s*\(", text):
                add("queue", first(m, "queue"), m.start(), declares=True)
            for m in re.finditer(r"\.\s*exchange_declare\s*\(", text):
                add("exchange", first(m, "exchange"), m.start(), declares=True)
            for m in re.finditer(r"\.\s*basic_publish\s*\(", text):
                publish(m, "exchange", "routing_key", 2)
            for m in re.finditer(r"\.\s*basic_consume\s*\(", text):
                add("queue", first(m, "queue"), m.start())
        elif path.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
            for m in re.finditer(r"\.\s*assertQueue\s*\(", text):
                add("queue", first(m), m.start(), declares=True)
            for m in re.finditer(r"\.\s*assertExchange\s*\(", text):
                add("exchange", first(m), m.start(), declares=True)
            for m in re.finditer(r"\.\s*sendToQueue\s*\(", text):
                add("queue", first(m), m.start())
            for m in re.finditer(r"\.\s*consume\s*\(", text):
                add("queue", first(m), m.start())
            for m in re.finditer(r"\.\s*publish\s*\(", text):
                publish(m, "exchange", "routingKey", 2)
            for m in re.finditer(r"\.\s*bindQueue\s*\(", text):
                p = positional(args_of(m))
                if len(p) >= 2:
                    add("queue", p[0], m.start())
                    add("exchange", p[1], m.start())
        return out
