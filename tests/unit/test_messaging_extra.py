"""Extra coverage for the `messaging` check: declaration parsing, code/config extraction and
drift rules of the rabbitmq and kafka adapters, plus the shared helpers in common.py."""

from __future__ import annotations

import json

import pytest

from src.release_agent.checks.messaging.common import (
    BrokerAdapter,
    Declarations,
    balanced,
    candidate_files,
    collection_items,
    literal,
    load_docs_keep_templates,
    resolve_token,
)
from src.release_agent.checks.messaging.kafka import (
    KafkaAdapter,
    _names_from_collection,
    _topic_container,
    extract_topics,
)
from src.release_agent.checks.messaging.rabbitmq import RabbitMQAdapter, _names, _walk
from src.release_agent.models import Severity
from tests.conftest import make_workspace, run_check

ENVS = ["dev", "prod"]


def by_rule(findings, rule):
    return [f for f in findings if f.rule == rule]


def subjects(findings, rule):
    return sorted(f.subject for f in by_rule(findings, rule))


def rabbit():
    return RabbitMQAdapter({})


def kafka(**opts):
    return KafkaAdapter({"topic_key": "topics", "auto_create_topics": False, **opts})


def refs(adapter, path, text):
    """{(kind, resolved name, declares)} for every code reference in `text`."""
    return {(r.kind, r.raw, r.declares) for r in adapter.code_refs(path, text)}


# =========================================================================== common helpers


def test_balanced_edge_cases():
    assert balanced("abc", 0) == ""  # not a bracket
    assert balanced("(", 5) == ""  # out of range
    assert balanced("f(a, (b", 1) == "a, (b"  # unterminated: rest of text
    assert balanced('f("a)\\"b", c)', 1) == '"a)\\"b", c'  # escaped quote inside string


def test_literal_and_resolve_token():
    assert literal(None) is None
    assert literal("not_a_literal") is None
    assert literal("'a\\'b'") == "a'b"
    assert literal('r"raw"') == "raw"
    assert literal("`tmpl`") == "tmpl"
    consts = {"TOPIC": "orders"}
    assert resolve_token(None, consts) is None
    assert resolve_token("Topics.TOPIC", consts) == "orders"
    assert resolve_token("UNKNOWN", consts) is None
    assert resolve_token("a + b", consts) is None


def test_collection_items_forms():
    assert collection_items('arrayOf("a", "b")') == ['"a"', '"b"']
    assert collection_items('List.of("x")') == ['"x"']
    assert collection_items('{"a", "b"}') == ['"a"', '"b"']
    assert collection_items('["a"]') == ['"a"']
    assert collection_items(' "solo" ') == ['"solo"']


def test_load_docs_keep_templates_restores_lists_and_keys():
    docs = load_docs_keep_templates("queues:\n  - {{ .Values.q }}\n  - plain\n{{ .Values.k }}: v\n")
    assert docs[0]["queues"] == ["{{ .Values.q }}", "plain"]
    assert docs[0]["{{ .Values.k }}"] == "v"


def test_broker_adapter_hooks_are_abstract():
    a = BrokerAdapter({})
    with pytest.raises(NotImplementedError):
        a.parse_declarations("x", "", Declarations())
    with pytest.raises(NotImplementedError):
        a.code_refs("x", "")
    assert a.config_refs("spring.foo", "bar") == []
    assert a.validate_name("topic", "anything") is None
    assert a.collision("topic", "a", {"a", "b"}) is None
    assert a.undeclared_severity("topic") == Severity.HIGH
    assert a.ok_summary("defs") == "Names match defs"


def test_config_file_refs_unparseable_yaml_yields_nothing():
    assert rabbit()._config_file_refs("application.yml", "a: [unclosed\n  b: :\n") == []


class _FakeGit:
    def __init__(self, rc=0, out=b"", exc=None):
        self.rc, self.out, self.exc = rc, out, exc

    def run(self, *args, check=False):  # noqa: ARG002
        if self.exc:
            raise self.exc

        class P:
            pass

        p = P()
        p.returncode, p.stdout = self.rc, self.out
        return p


class _Snap:
    def __init__(self, git, sha="abc"):
        self.git, self.sha = git, sha


def test_candidate_files_fallbacks():
    files = ["a.py", "b.py"]
    # nothing to narrow / custom patterns force a full scan
    assert candidate_files(_Snap(_FakeGit()), [], ("rabbit",), []) == []
    assert candidate_files(_Snap(_FakeGit()), files, ("rabbit",), ["x(.*)"]) == files
    # working-tree snapshot (no git/sha): unchanged
    assert candidate_files(object(), files, ("rabbit",), []) == files
    # git errors fall back to every file
    assert candidate_files(_Snap(_FakeGit(exc=OSError("boom"))), files, ("k",), []) == files
    assert candidate_files(_Snap(_FakeGit(rc=2)), files, ("k",), []) == files
    # hits are reported as "<sha>:<path>" and narrow the list
    assert candidate_files(_Snap(_FakeGit(out=b"abc:b.py\n")), files, ("k",), []) == ["b.py"]


# =========================================================================== rabbitmq: parsing


def test_rabbit_names_shapes():
    assert _names("a, b ,,c") == ["a", "b", "c"]
    assert _names(["a", {"name": "b"}, {"durable": True}, 3]) == ["a", "b"]
    assert _names({"k1": {"name": "real.k1"}, "k2": {}, "k3": None}) == ["real.k1", "k2", "k3"]
    assert _names(42) == []


def test_rabbit_walk_nested_configmap_and_depth_limit():
    decl = Declarations()
    doc = {
        "kind": "ConfigMap",
        "data": {
            "defs.json": '{"queues": [{"name": "json.q"}]}',
            "bad.json": "{not json",
            "defs.yaml": "exchanges:\n  - name: yaml.x\nqueues: yq\n",
            "bad.yaml": "a: [\n  b\n:",
            "plain": "single-line value",
        },
    }
    _walk(doc, decl, "cm.yaml", "")
    assert set(decl.of("queue")) == {"json.q", "yq"}
    assert set(decl.of("exchange")) == {"yaml.x"}

    deep: dict = {"queues": ["too.deep"]}
    for _ in range(10):
        deep = {"wrap": deep}
    decl2 = Declarations()
    _walk(deep, decl2, "f", "")
    assert decl2.of("queue") == {}

    nested = {
        "rabbitmq": {
            "definitions": [
                {
                    "queues": ["n.q"],
                    "bindings": [{"source": "x", "destination": "n.q"}, {"unrelated": 1}, "junk"],
                }
            ]
        }
    }
    decl3 = Declarations()
    _walk(nested, decl3, "f", '"n.q"')
    assert set(decl3.of("queue")) == {"n.q"}
    assert decl3.bindings == [
        {"source": "x", "destination": "n.q", "destination_type": "queue", "file": "f", "line": 1}
    ]


def test_rabbit_parse_declarations_yaml_with_templates():
    decl = Declarations()
    rabbit().parse_declarations(
        "k8s/rabbitmq.yaml", "queues:\n  - name: orders.{{ .Values.env }}\n", decl
    )
    assert list(decl.of("queue")) == ["orders.{{ .Values.env }}"]


def test_rabbit_config_refs():
    a = rabbit()
    assert a.config_refs("spring.cloud.stream.bindings.out-0.destination", "a.x, b.x") == [
        ("exchange", "a.x"),
        ("exchange", "b.x"),
    ]
    assert a.config_refs("spring.rabbitmq.template.exchange", "tmpl.x") == [("exchange", "tmpl.x")]
    assert a.config_refs("spring.rabbitmq.template.exchange", "") == []
    assert a.config_refs("spring.rabbitmq.template.defaultreceivequeue", "rq") == [("queue", "rq")]
    assert a.config_refs("spring.rabbitmq.template.routingkey", "rk") == []
    assert a.config_refs("spring.rabbitmq.host", "h") == []
    assert a.config_refs("spring.cloud.stream.bindings.x.destination", None) == []
    assert a.config_refs("spring.cloud.stream.bindings.x.destination", {"a": 1}) == []


# =========================================================================== rabbitmq: code


def test_rabbit_jvm_code_refs():
    text = (
        'static final String EX = "const.x";\n'
        '@RabbitListener(bindings = @QueueBinding(value = @Queue(value = "bound.q"),\n'
        '    exchange = @Exchange(name = "bound.x")))\nvoid a() {}\n'
        '@RabbitListener(queues = arrayOf("k1.q", "k2.q"))\nfun b() {}\n'
        'Queue q = QueueBuilder.durable("qb.q").build();\n'
        'Exchange x = ExchangeBuilder.topicExchange("eb.x").build();\n'
        'new FanoutExchange("fan.x");\n'
        "new AnonymousQueue();\n"
        'template.convertSendAndReceive(EX, "rk", msg);\n'
        'template.convertAndSend("", "dflt.q", msg);\n'
        'template.convertAndSend("lit.q", "payload-is-literal");\n'
        'template.convertAndSend(unknownVar, "rk", msg);\n'
    )
    got = refs(rabbit(), "src/A.kt", text)
    assert ("queue", "bound.q", True) in got
    assert ("exchange", "bound.x", True) in got
    assert ("queue", "k1.q", False) in got and ("queue", "k2.q", False) in got
    assert ("queue", "qb.q", True) in got
    assert ("exchange", "eb.x", True) in got
    assert ("exchange", "fan.x", True) in got
    assert ("exchange", "const.x", False) in got
    assert ("queue", "dflt.q", False) in got
    # two literal args = (exchange-less?) ambiguous: not recorded as a queue
    assert not any(n == "lit.q" for _, n, _ in got)
    # AnonymousQueue() with no name / unresolved exchange variable: nothing recorded
    assert all(n for _, n, _ in got)


def test_rabbit_python_and_js_extra_refs():
    py = (
        "ch.exchange_declare(exchange='py.x', exchange_type='topic')\n"
        "ch.basic_publish('', 'pos.q', body)\n"
        "ch.basic_publish('pos.x', 'rk', body)\n"
    )
    got = refs(rabbit(), "w.py", py)
    assert got == {
        ("exchange", "py.x", True),
        ("queue", "pos.q", False),
        ("exchange", "pos.x", False),
    }
    js = (
        "await ch.assertExchange('js.x', 'topic')\n"
        "await ch.bindQueue('js.q', 'js.x', 'rk')\n"
        "ch.bindQueue(onlyOne)\n"
        "ch.publish('', 'js.default.q', buf)\n"
    )
    got = refs(rabbit(), "w.ts", js)
    assert got == {
        ("exchange", "js.x", True),
        ("queue", "js.q", False),
        ("exchange", "js.x", False),
        ("queue", "js.default.q", False),
    }
    assert rabbit().code_refs("README.md", "ch.publish('x', 'y')") == []


# =========================================================================== rabbitmq: rules

DEFS = {
    "queues": [{"name": "orders.q"}],
    "exchanges": [{"name": "orders.x"}],
    "bindings": [{"source": "orders.x", "destination": "orders.q", "destination_type": "queue"}],
}
CODE = (
    '@RabbitListener(queues = "orders.q")\nvoid on() {}\n'
    'void a() { rabbitTemplate.convertAndSend("orders.x", "rk", m); }\n'
)


def rbase(defs=None):
    return {
        "rabbit/definitions.json": json.dumps(defs or DEFS, indent=1),
        "src/main/java/L.java": CODE,
    }


def test_rabbit_exchange_to_exchange_binding_and_amq_exempt(tmp_path):
    defs = {
        **DEFS,
        "bindings": DEFS["bindings"]
        + [
            {"source": "orders.x", "destination": "ghost.x", "destination_type": "exchange"},
            {"source": "amq.topic", "destination": "orders.q"},
        ],
    }
    ws = make_workspace(tmp_path, rbase(), {"rabbit/definitions.json": json.dumps(defs, indent=1)})
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    d = by_rule(findings, "messaging.dangling-binding")
    assert [f.subject for f in d] == ["orders.x->ghost.x"]
    assert "exchange 'ghost.x'" in d[0].title and d[0].severity == Severity.MEDIUM
    assert d[0].action == "Declare the missing queue/exchange or remove the binding"


def test_rabbit_preexisting_dangling_binding_not_reported(tmp_path):
    defs = {
        **DEFS,
        "bindings": DEFS["bindings"] + [{"source": "ghost.x", "destination": "orders.q"}],
    }
    ws = make_workspace(tmp_path, rbase(defs), {"src/main/java/L.java": CODE + "// touch\n"})
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    assert not by_rule(findings, "messaging.dangling-binding")


def test_rabbit_removed_exchange_in_use(tmp_path):
    defs = {"queues": DEFS["queues"], "exchanges": [], "bindings": []}
    ws = make_workspace(tmp_path, rbase(), {"rabbit/definitions.json": json.dumps(defs)})
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    f = by_rule(findings, "messaging.removed-exchange-in-use")
    assert [x.subject for x in f] == ["orders.x"]
    assert f[0].severity == Severity.HIGH and f[0].file == "src/main/java/L.java"


def test_rabbit_spring_stream_destination_undeclared(tmp_path):
    ws = make_workspace(
        tmp_path,
        rbase(),
        {
            "src/main/resources/application.yml": (
                "spring:\n  cloud:\n    stream:\n      bindings:\n        out-0:\n"
                "          destination: orders.x,stream.x\n"
                "  rabbitmq:\n    template:\n      default-receive-queue: rq.q\n"
            )
        },
    )
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    assert subjects(findings, "messaging.undeclared-exchange") == ["stream.x"]
    assert subjects(findings, "messaging.undeclared-queue") == ["rq.q"]


def test_rabbit_ignore_option_and_amq_default(tmp_path):
    ws = make_workspace(
        tmp_path,
        rbase(),
        {
            "w.py": "ch.basic_consume(queue='tmp.reply.1', on_message_callback=f)\n"
            "ch.basic_publish(exchange='amq.direct', routing_key='k', body=b'')\n"
        },
    )
    findings, _ = run_check(
        ws, "messaging", {"adapter": "rabbitmq", "ignore": ["tmp.*"]}, environments=ENVS
    )
    # amq.* is ignored by default; tmp.* by option
    assert not by_rule(findings, "messaging.undeclared-exchange")
    assert not by_rule(findings, "messaging.undeclared-queue")


def test_rabbit_custom_code_pattern_counts_as_queue(tmp_path):
    ws = make_workspace(tmp_path, rbase(), {"src/Q.java": 'listen("custom.q");\n'})
    findings, _ = run_check(
        ws,
        "messaging",
        {"adapter": "rabbitmq", "code_patterns": [r'listen\("([^"]+)"\)']},
        environments=ENVS,
    )
    assert subjects(findings, "messaging.undeclared-queue") == ["custom.q"]


def test_rabbit_unresolved_declared_name_is_info(tmp_path):
    defs = {**DEFS, "queues": DEFS["queues"] + [{"name": "${UNKNOWN_PLACEHOLDER}.q"}]}
    ws = make_workspace(tmp_path, rbase(), {"rabbit/definitions.json": json.dumps(defs)})
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    u = by_rule(findings, "messaging.unresolved-queue")
    assert u and all(f.severity == Severity.INFO for f in u)
    assert {f.subject for f in u} == {"${UNKNOWN_PLACEHOLDER}.q"}


def test_rabbit_unreadable_source_does_not_break_check(tmp_path, monkeypatch):
    def boom(self, path, text):  # noqa: ARG001
        raise ValueError("odd file")

    monkeypatch.setattr(RabbitMQAdapter, "code_refs", boom)
    ws = make_workspace(tmp_path, rbase(), {"src/main/java/L.java": CODE + "//\n"})
    findings, ctx = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    # nothing is referenced any more, so orders.* simply count as declared, no crash
    assert not by_rule(findings, "messaging.parse-error")
    assert ctx.summary


# =========================================================================== kafka: parsing


def test_kafka_names_from_collection_shapes():
    assert _names_from_collection(" a,b  c ") == ["a", "b", "c"]
    assert _names_from_collection(
        ["  x ", {"topicName": "y"}, {"z": None}, {"w": 3}, {"a": 1, "b": 2}]
    ) == ["x", "y", "z"]
    assert _names_from_collection({"name": "single"}) == ["single"]
    assert _names_from_collection({"k1": {"name": "n1"}, "k2": {"partitions": 3}}) == ["n1", "k2"]
    assert _names_from_collection({}) == []
    assert _names_from_collection(5) == []


def test_kafka_topic_container_nested_lists_and_depth():
    doc = {"spec": [{"inner": {"topics": ["deep.a"]}}, "scalar"]}
    assert _topic_container(doc, "topics", True) == ["deep.a"]
    deep: dict = {"topics": ["too.deep"]}
    for _ in range(10):
        deep = {"w": deep}
    assert _topic_container(deep, "topics", True) == []
    assert _topic_container("scalar", "topics", True) == []


def test_extract_topics_more_formats():
    assert extract_topics("just text", "topics") == []
    assert extract_topics({"kind": "KafkaTopic", "metadata": {}}, "topics") == []
    lst = {
        "kind": "List",
        "items": [
            {"kind": "KafkaTopic", "metadata": {"name": "l1"}},
            {"kind": "KafkaTopic", "metadata": {"name": "x"}, "spec": {"topicName": "l2"}},
        ],
    }
    assert extract_topics(lst, "topics") == ["l1", "l2"]
    cm = {
        "kind": "ConfigMap",
        "data": {
            "cfg.yaml": "kafka:\n  topics:\n    - y1\n    - y2\n",
            "broken": "x: [\n :y",
            "count": 3,
            "orders-topic": "solo",
        },
    }
    assert extract_topics(cm, "topics") == ["y1", "y2", "solo"]


@pytest.mark.xfail(
    strict=True,
    reason="extract_topics passes a multi-document ConfigMap value to _topic_container with "
    "top=True, so the list of documents is read as the topic list itself and every topic "
    "declared in it is dropped",
)
def test_extract_topics_configmap_multi_document_yaml():
    cm_multi = {"kind": "ConfigMap", "data": {"m.yaml": "topics: [a]\n---\ntopics: [b]\n"}}
    assert extract_topics(cm_multi, "topics") == ["a", "b"]


def test_kafka_parse_declarations_json_and_custom_key():
    decl = Declarations()
    kafka(topic_key="streams").parse_declarations(
        "kafka/topics.json", '{"streams": ["j.a", {"name": "j.b"}]}', decl
    )
    assert list(decl.of("topic")) == ["j.a", "j.b"]


def test_kafka_validate_name_reports_bad_chars_and_collision():
    a = kafka()
    assert "found ' '" in a.validate_name("topic", "has space")
    assert "found '#'" in a.validate_name("topic", "a#b")
    assert a.validate_name("topic", ".") is not None
    assert a.collision("topic", "a.b", {"a.b", "a_b"}) == "a_b"
    assert a.collision("topic", "a.b", {"a.b", "c"}) is None


def test_kafka_config_refs():
    a = kafka()
    assert a.config_refs("spring.kafka.template.defaulttopic", "t1, t2") == [
        ("topic", "t1"),
        ("topic", "t2"),
    ]
    assert a.config_refs("spring.cloud.stream.bindings.in-0.destination", "s1") == [("topic", "s1")]
    assert a.config_refs("spring.kafka.bootstrap-servers", "h:9092") == []
    assert a.config_refs("spring.kafka.template.defaulttopic", None) == []
    assert a.config_refs("spring.kafka.template.defaulttopic", ["x"]) == []


# =========================================================================== kafka: code


def lit_refs(adapter, path, text):
    return sorted((r.raw, r.declares, r.pattern) for r in adapter.code_refs(path, text))


def test_kafka_jvm_extra_refs():
    text = (
        '@KafkaListener(topicPartitions = @TopicPartition(topic = "tp.t", partitions = "0"))\n'
        "void a() {}\n"
        '@KafkaListener(topics = arrayOf("k.a", "k.b"))\nfun b() {}\n'
        '@KafkaListener(topicPattern = "evt\\\\..*")\nvoid c() {}\n'
        'NewTopic t = new NewTopic("nt.t", 3, (short) 1);\n'
        'TopicBuilder.name("tb.t").partitions(3).build();\n'
    )
    got = lit_refs(kafka(), "src/K.kt", text)
    assert ("tp.t", False, False) in got
    assert ("k.a", False, False) in got and ("k.b", False, False) in got
    assert ("nt.t", True, False) in got and ("tb.t", True, False) in got
    assert any(p for _, _, p in got)


def test_kafka_python_extra_refs():
    text = (
        "TOPIC = 'const.t'\n"
        "p.produce(topic='prod.t', value=b'x')\n"
        "c.subscribe(['sub.a', TOPIC])\n"
        "KafkaConsumer('kc.a', 'kc.b', bootstrap_servers='h')\n"
        "KafkaConsumer(dynamic_name, 'never')\n"
        "app.topic('faust.t')\n"
        "NewTopic(name='new.t', num_partitions=1)\n"
    )
    got = {(r.raw, r.declares) for r in kafka().code_refs("svc.py", text)}
    assert {
        ("prod.t", False),
        ("sub.a", False),
        ("const.t", False),
        ("kc.a", False),
        ("kc.b", False),
        ("faust.t", False),
        ("new.t", True),
    } <= got
    assert ("never", False) not in got  # scanning stops at the first non-literal positional


def test_kafka_js_and_go_extra_refs():
    js = (
        "await admin.createTopics({ topics: [{ topic: 'created.t', numPartitions: 1 }] })\n"
        "await consumer.subscribe({ topics: ['arr.a', 'arr.b', { topic: 'obj.t' }] })\n"
    )
    got = lit_refs(kafka(), "c.ts", js)
    assert ("created.t", True, False) in got
    assert ("arr.a", False, False) in got and ("arr.b", False, False) in got
    go = 'r := kafka.NewReader(kafka.ReaderConfig{GroupTopics: []string{"g.a", "g.b"}})\n'
    assert [x[0] for x in lit_refs(kafka(), "main.go", go)] == ["g.a", "g.b"]


# =========================================================================== kafka: rules

KYAML = "topics:\n  - orders.v1\n  - payments.v1\n"
KCODE = (
    'class O {\n  @KafkaListener(topics = "orders.v1")\n  void on(String m) {}\n'
    '  void pay() { kafkaTemplate.send("payments.v1", "x"); }\n}\n'
)


def kbase():
    return {"deploy/kafka.yaml": KYAML, "src/main/java/O.java": KCODE}


def test_kafka_declarations_in_json_file(tmp_path):
    ws = make_workspace(
        tmp_path,
        {"deploy/kafka.json": '{"topics": ["orders.v1"]}', "src/main/java/O.java": KCODE},
        {"deploy/kafka.json": '{"topics": ["orders.v1", "extra.v1"]}'},
    )
    findings, _ = run_check(
        ws, "messaging", {"adapter": "kafka", "topics": ["**/kafka.json"]}, environments=ENVS
    )
    assert subjects(findings, "messaging.unused-topic") == ["extra.v1"]


def test_kafka_removed_topic_used_only_via_pattern(tmp_path):
    base = {
        "deploy/kafka.yaml": "topics:\n  - evt.a\n  - other\n",
        "src/main/java/P.java": '@KafkaListener(topicPattern = "evt\\\\..*")\nvoid c() {}\n',
    }
    ws = make_workspace(tmp_path, base, {"deploy/kafka.yaml": "topics:\n  - other\n"})
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    f = by_rule(findings, "messaging.removed-topic-in-use")
    assert [x.subject for x in f] == ["evt.a"]
    assert f[0].file == "src/main/java/P.java" and f[0].severity == Severity.HIGH


def test_kafka_bad_regex_pattern_is_tolerated(tmp_path):
    ws = make_workspace(
        tmp_path,
        kbase(),
        {"src/main/java/P.java": '@KafkaListener(topicPattern = "evt[")\nvoid c() {}\n'},
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    p = by_rule(findings, "messaging.topic-pattern")
    assert p and all(f.severity == Severity.INFO for f in p)


def test_kafka_spring_default_topic_undeclared(tmp_path):
    ws = make_workspace(
        tmp_path,
        kbase(),
        {
            "src/main/resources/application.properties": (
                "spring.kafka.template.default-topic=dt.v1\n"
            )
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert subjects(findings, "messaging.undeclared-topic") == ["dt.v1"]


def test_kafka_report_unused_disabled_and_full_scan_validation(tmp_path):
    from src.release_agent.vcs import open_workspace

    (tmp_path / "p/deploy").mkdir(parents=True)
    (tmp_path / "p/deploy/kafka.yaml").write_text("topics:\n  - ok.t\n  - bad topic\n")
    findings, _ = run_check(
        open_workspace(tmp_path / "p"),
        "messaging",
        {"adapter": "kafka", "report_unused": False},
        environments=ENVS,
    )
    assert not by_rule(findings, "messaging.unused-topic")
    assert by_rule(findings, "messaging.invalid-topic-name")


def test_kafka_removed_unused_topic_and_ignored_new_topic_are_silent(tmp_path):
    base = {"deploy/kafka.yaml": KYAML + "  - legacy.v1\n", "src/main/java/O.java": KCODE}
    ws = make_workspace(tmp_path, base, {"deploy/kafka.yaml": KYAML + "  - __internal.v1\n"})
    findings, ctx = run_check(
        ws, "messaging", {"adapter": "kafka", "ignore": ["__*"]}, environments=ENVS
    )
    # legacy.v1 removed but nothing uses it; __internal.v1 is new but ignored
    assert findings == []
    assert ctx.summary == "Topics match kafka.yaml"


def test_kafka_no_declarations_and_no_new_refs_is_skipped(tmp_path):
    # a source file changed, but there are no declaration files and no broker usage at all
    ws = make_workspace(tmp_path, {"app.py": "x = 1\n"}, {"app.py": "x = 2\n"})
    findings, ctx = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert findings == []
    assert ctx.skipped and ctx.summary == "No kafka.yaml declarations found"


def test_kafka_deleted_source_file_is_not_scanned(tmp_path):
    base = {
        **kbase(),
        "src/main/java/Old.java": 'class Old { void a() { producer.send("gone.v1"); } }\n',
    }
    ws = make_workspace(tmp_path, base, {"src/main/java/Old.java": None})
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert not by_rule(findings, "messaging.undeclared-topic")
