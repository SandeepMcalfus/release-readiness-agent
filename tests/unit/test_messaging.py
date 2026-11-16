"""Tests for the `messaging` (topic drift) check: kafka and rabbitmq adapters."""

from __future__ import annotations

from src.release_agent.checks.messaging.common import balanced, normalize_name, split_args
from src.release_agent.checks.messaging.kafka import KafkaAdapter, extract_topics
from src.release_agent.config import EnvironmentConfig
from src.release_agent.models import Severity
from src.release_agent.util.yamlutil import load_documents
from tests.conftest import make_workspace, rules_of, run_check

ENVS = ["dev", "prod"]

KAFKA_YAML = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: kafka-topics
data:
  topics.yaml: |
    topics:
      - name: orders.v1
        partitions: 3
      - name: payments.v1
"""

BASE = {
    "deploy/kafka.yaml": KAFKA_YAML,
    "src/main/java/Orders.java": (
        "class Orders {\n"
        '  @KafkaListener(topics = "orders.v1")\n  void on(String m) {}\n'
        '  void pay() { kafkaTemplate.send("payments.v1", "x"); }\n}\n'
    ),
}


def by_rule(findings, rule):
    return [f for f in findings if f.rule == rule]


def ws_with(tmp_path, head, base=None):
    return make_workspace(tmp_path, base if base is not None else BASE, head)


# --------------------------------------------------------------------------- helpers


def test_balanced_and_split_args():
    text = 'f(a, "x,y", g(1, 2), [3, 4])'
    body = balanced(text, 1)
    assert body == 'a, "x,y", g(1, 2), [3, 4]'
    assert split_args(body) == ["a", '"x,y"', "g(1, 2)", "[3, 4]"]


def test_normalize_name_env_templating():
    prod = EnvironmentConfig("prod", {"region": "eu"})
    assert normalize_name("orders.{env}", prod, {}) == "orders.prod"
    assert normalize_name("${ENV}-orders", prod, {}) == "prod-orders"
    assert normalize_name("{{ .Values.env }}.orders", prod, {}) == "prod.orders"
    assert normalize_name("orders.{region}", prod, {}) == "orders.eu"
    assert normalize_name("${UNKNOWN}.orders", prod, {}) is None
    assert normalize_name("${UNKNOWN:fallback}", prod, {}) == "fallback"
    assert normalize_name("orders.{env}", None, {}) is None


def test_extract_topics_formats():
    strimzi = load_documents(
        "kind: KafkaTopic\nmetadata:\n  name: a\nspec:\n  topicName: real-a\n"
    )[0]
    assert extract_topics(strimzi, "topics") == ["real-a"]
    plain = load_documents("topics:\n  - x\n  - name: y\n  - z: {partitions: 1}\n")[0]
    assert extract_topics(plain, "topics") == ["x", "y", "z"]
    as_map = load_documents("kafka:\n  topics:\n    orders: {partitions: 3}\n    refunds:\n")[0]
    assert extract_topics(as_map, "topics") == ["orders", "refunds"]
    alias = load_documents("topics:\n  orders: orders.v2\n")[0]
    assert extract_topics(alias, "topics") == ["orders.v2"]
    cm_list = load_documents(
        "kind: ConfigMap\ndata:\n  topics: a, b\n  ORDERS_TOPIC: c\n  other: no\n"
    )[0]
    assert extract_topics(cm_list, "topics") == ["a", "b", "c"]
    cm_json = load_documents('kind: ConfigMap\ndata:\n  t.json: \'{"topics": ["j1", "j2"]}\'\n')[0]
    assert extract_topics(cm_json, "topics") == ["j1", "j2"]
    assert extract_topics(["l1", "l2"], "topics") == ["l1", "l2"]


def test_kafka_name_validation():
    a = KafkaAdapter({})
    assert a.validate_name("topic", "ok.name-1_x") is None
    assert a.validate_name("topic", "bad name")
    assert a.validate_name("topic", "x" * 250)
    assert a.validate_name("topic", "..")


# --------------------------------------------------------------------------- kafka rules


def test_kafka_clean_summary(tmp_path):
    ws = ws_with(
        tmp_path, {"src/main/java/Orders.java": BASE["src/main/java/Orders.java"] + "// touch\n"}
    )
    findings, ctx = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert findings == []
    assert ctx.summary == "Topics match kafka.yaml"


def test_kafka_undeclared_topic_java(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "src/main/java/Refunds.java": (
                'class Refunds {\n  static final String TOPIC = "refunds.v1";\n'
                "  void a() { kafkaTemplate.send(TOPIC, x); }\n"
                '  void b() { producer.send(new ProducerRecord<String, String>("audit.v1", k, v)); }\n'
                '  @KafkaListener(topics = {"orders.v1", Topics.REFUNDS})\n  void c() {}\n}\n'
            )
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    f = by_rule(findings, "messaging.undeclared-topic")
    assert sorted(x.subject for x in f) == ["audit.v1", "refunds.v1"]
    assert all(x.severity == Severity.HIGH and x.environment is None for x in f)
    assert {x.line for x in f} == {3, 4}
    assert all(x.title.endswith("missing from kafka.yaml") for x in f)


def test_kafka_auto_create_downgrades(tmp_path):
    ws = ws_with(tmp_path, {"app.py": "producer.send('new.topic', b'x')\n"})
    findings, _ = run_check(
        ws, "messaging", {"adapter": "kafka", "auto_create_topics": True}, environments=ENVS
    )
    f = by_rule(findings, "messaging.undeclared-topic")
    assert len(f) == 1 and f[0].severity == Severity.LOW


def test_kafka_python_patterns(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "svc/app.py": (
                "TOPIC = 'py.const'\n"
                "producer.send('py.send', b'x')\n"
                "p.produce(topic='py.produce', value=b'x')\n"
                "consumer.subscribe(['py.sub1', TOPIC])\n"
                "c = KafkaConsumer('py.kc1', 'py.kc2', group_id='g')\n"
                "t = app.topic('py.faust')\n"
            )
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    got = sorted(x.subject for x in by_rule(findings, "messaging.undeclared-topic"))
    assert got == ["py.const", "py.faust", "py.kc1", "py.kc2", "py.produce", "py.send", "py.sub1"]


def test_kafka_js_and_go_patterns(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "web/producer.ts": "await producer.send({ topic: 'js.send', messages: [] })\n"
            "await consumer.subscribe({ topics: ['js.a', 'js.b'] })\n",
            "go/main.go": 'w := kafka.Writer{Topic: "go.topic"}\nr := Config{GroupTopics: []string{"go.g1", "go.g2"}}\n',
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    got = sorted(x.subject for x in by_rule(findings, "messaging.undeclared-topic"))
    assert got == ["go.g1", "go.g2", "go.topic", "js.a", "js.b", "js.send"]


def test_kafka_spring_placeholder_and_stream_binding(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "src/main/resources/application.yml": (
                "kafka:\n  topics:\n    invoices: invoices.v1\n"
                "spring:\n  cloud:\n    stream:\n      bindings:\n        out-0:\n          destination: stream.v1\n"
            ),
            "src/main/java/Inv.java": (
                '@KafkaListener(topics = "${kafka.topics.invoices}")\nvoid a() {}\n'
                '@KafkaListener(topics = "${kafka.topics.missing:fallback.v1}")\nvoid b() {}\n'
                '@KafkaListener(topics = "${kafka.topics.nope}")\nvoid c() {}\n'
            ),
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    und = sorted(x.subject for x in by_rule(findings, "messaging.undeclared-topic"))
    assert und == ["fallback.v1", "invoices.v1", "stream.v1"]
    unres = by_rule(findings, "messaging.unresolved-topic")
    assert [x.subject for x in unres] == ["${kafka.topics.nope}"]
    assert unres[0].severity == Severity.INFO


def test_kafka_kotlin_escaped_placeholder(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "src/main/resources/application-prod.yml": "topics:\n  orders: orders.v1\n",
            "src/main/resources/application-dev.yml": "topics:\n  orders: orders.dev\n",
            "src/main/kotlin/L.kt": '@KafkaListener(topics = ["\\${topics.orders}"])\nfun on() {}\n',
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    f = by_rule(findings, "messaging.undeclared-topic")
    assert [(x.subject, x.environment) for x in f] == [("orders.dev", "dev")]


def test_kafka_removed_topic_in_use(tmp_path):
    ws = ws_with(
        tmp_path, {"deploy/kafka.yaml": KAFKA_YAML.replace("      - name: payments.v1\n", "")}
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    f = by_rule(findings, "messaging.removed-topic-in-use")
    assert len(f) == 1 and f[0].subject == "payments.v1" and f[0].severity == Severity.HIGH
    assert f[0].file == "src/main/java/Orders.java"


def test_kafka_unused_new_topic_and_report_unused_off(tmp_path):
    head = {"deploy/kafka.yaml": KAFKA_YAML + "      - name: lonely.v1\n"}
    findings, _ = run_check(ws_with(tmp_path / "a", head), "messaging", "kafka", environments=ENVS)
    f = by_rule(findings, "messaging.unused-topic")
    assert [x.subject for x in f] == ["lonely.v1"] and f[0].severity == Severity.LOW
    assert f[0].file == "deploy/kafka.yaml" and f[0].line == 11
    findings, _ = run_check(
        ws_with(tmp_path / "b", head),
        "messaging",
        {"adapter": "kafka", "report_unused": False},
        environments=ENVS,
    )
    assert not by_rule(findings, "messaging.unused-topic")


def test_kafka_topic_pattern_info_and_counts_as_usage(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "deploy/kafka.yaml": KAFKA_YAML + "      - name: audit.a\n      - name: audit.b\n",
            "src/main/java/Audit.java": '@KafkaListener(topicPattern = "audit\\\\..*")\nvoid a() {}\n',
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert not by_rule(findings, "messaging.unused-topic")
    p = by_rule(findings, "messaging.topic-pattern")
    assert len(p) == 1 and p[0].severity == Severity.INFO and "2 declared" in p[0].detail


def test_kafka_invalid_and_colliding_names(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "deploy/kafka.yaml": KAFKA_YAML
            + '      - name: orders_v1\n      - name: "bad topic"\n',
            "app.py": "producer.send('orders_v1')\nproducer.send('bad topic')\n",
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert [x.subject for x in by_rule(findings, "messaging.topic-name-collision")] == ["orders_v1"]
    assert {x.subject for x in by_rule(findings, "messaging.invalid-topic-name")} == {"bad topic"}


def test_kafka_per_env_declaration_files(tmp_path):
    base = {
        "deploy/dev/kafka.yaml": "topics:\n  - orders.dev\n",
        "deploy/prod/kafka.yaml": "topics:\n  - orders.prod\n",
    }
    ws = make_workspace(
        tmp_path,
        base,
        {
            "app.py": "producer.send('orders.{env}')\nproducer.send(f'refunds.{env}')\n",
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    f = by_rule(findings, "messaging.undeclared-topic")
    assert sorted((x.subject, x.environment) for x in f) == [
        ("refunds.dev", "dev"),
        ("refunds.prod", "prod"),
    ]


def test_kafka_strimzi_templated_topics(tmp_path):
    base = {
        "k8s/kafka.yaml": (
            "apiVersion: kafka.strimzi.io/v1beta2\nkind: KafkaTopic\nmetadata:\n  name: orders-{{ .Values.env }}\n"
            "spec:\n  partitions: 3\n"
        )
    }
    ws = make_workspace(
        tmp_path, base, {"app.js": "producer.send({ topic: `orders-${process.env.ENV}` })\n"}
    )
    findings, ctx = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert findings == [], [f.title for f in findings]
    assert ctx.summary == "Topics match kafka.yaml"


def test_kafka_no_declarations(tmp_path):
    ws = make_workspace(tmp_path, {"README.md": "x"}, {"app.py": "producer.send('t1')\n"})
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert rules_of(findings) == ["messaging.no-declarations"]
    assert findings[0].severity == Severity.MEDIUM


def test_kafka_missing_env_declarations(tmp_path):
    base = {"deploy/dev/kafka.yaml": "topics: [a]\n"}
    ws = make_workspace(tmp_path, base, {"app.py": "producer.send('a')\n"})
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    f = by_rule(findings, "messaging.no-declarations")
    assert len(f) == 1 and f[0].environment == "prod"


def test_kafka_parse_error(tmp_path):
    ws = ws_with(tmp_path, {"deploy/kafka.yaml": "topics: [unclosed\n  - : :\n"})
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    f = by_rule(findings, "messaging.parse-error")
    assert len(f) == 1 and f[0].severity == Severity.MEDIUM


def test_kafka_custom_patterns_and_test_exclusion(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "src/main/java/Custom.java": 'bus.publishTo("custom.topic");\n',
            "src/test/java/T.java": 'kafkaTemplate.send("test.only", x);\n',
        },
    )
    findings, _ = run_check(
        ws,
        "messaging",
        {"adapter": "kafka", "code_patterns": [r'publishTo\("([^"]+)"']},
        environments=ENVS,
    )
    assert [x.subject for x in by_rule(findings, "messaging.undeclared-topic")] == ["custom.topic"]


def test_kafka_code_declared_topic_is_not_undeclared(tmp_path):
    ws = ws_with(
        tmp_path,
        {
            "src/main/java/Cfg.java": '@Bean NewTopic t() { return TopicBuilder.name("built.v1").build(); }\n',
            "src/main/java/P.java": 'kafkaTemplate.send("built.v1", x);\n',
        },
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert not by_rule(findings, "messaging.undeclared-topic")


def test_kafka_ignore_internal_topics(tmp_path):
    ws = ws_with(tmp_path, {"app.py": "producer.send('__consumer_offsets')\n"})
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert findings == []


def test_kafka_skipped(tmp_path):
    ws = ws_with(tmp_path, {"README.md": "docs"})
    findings, ctx = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert findings == [] and ctx.skipped


def test_kafka_without_environments(tmp_path):
    ws = ws_with(tmp_path, {"app.py": "producer.send('nope')\n"})
    findings, _ = run_check(ws, "messaging", {"adapter": "kafka", "topics": "deploy/kafka.yaml"})
    assert [x.subject for x in by_rule(findings, "messaging.undeclared-topic")] == ["nope"]


def test_kafka_existing_refs_not_rechecked(tmp_path):
    base = {**BASE, "app.py": "producer.send('legacy.undeclared')\n"}
    ws = make_workspace(
        tmp_path, base, {"app.py": "producer.send('legacy.undeclared')\nprint(1)\n"}
    )
    findings, _ = run_check(ws, "messaging", "kafka", environments=ENVS)
    assert not by_rule(findings, "messaging.undeclared-topic")


# --------------------------------------------------------------------------- rabbitmq

DEFS = """{
  "queues": [{"name": "orders.q", "durable": true}, {"name": "audit.q"}],
  "exchanges": [{"name": "orders.x", "type": "topic"}],
  "bindings": [{"source": "orders.x", "destination": "orders.q", "destination_type": "queue"}]
}
"""
RBASE = {
    "rabbit/definitions.json": DEFS,
    "src/main/java/L.java": '@RabbitListener(queues = "orders.q")\nvoid on() {}\n'
    'void a() { rabbitTemplate.convertAndSend("orders.x", "rk", msg); }\n'
    '@RabbitListener(queues = "audit.q")\nvoid b() {}\n',
}


def test_rabbit_clean(tmp_path):
    ws = make_workspace(
        tmp_path, RBASE, {"src/main/java/L.java": RBASE["src/main/java/L.java"] + "//\n"}
    )
    findings, ctx = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    assert findings == []
    assert ctx.summary == "Queues and exchanges match definitions.json"


def test_rabbit_undeclared_java(tmp_path):
    ws = make_workspace(
        tmp_path,
        RBASE,
        {
            "src/main/java/N.java": (
                '@RabbitListener(queues = {"new.q", "orders.q"})\nvoid on() {}\n'
                'void a() { rabbitTemplate.convertAndSend("new.x", "rk", msg); }\n'
                'void b() { rabbitTemplate.convertAndSend("direct.q", msg); }\n'
                'void c() { rabbitTemplate.convertAndSend("", "default.q", msg); }\n'
            )
        },
    )
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    q = sorted(x.subject for x in by_rule(findings, "messaging.undeclared-queue"))
    x = [f.subject for f in by_rule(findings, "messaging.undeclared-exchange")]
    assert q == ["default.q", "direct.q", "new.q"] and x == ["new.x"]


def test_rabbit_code_declared(tmp_path):
    ws = make_workspace(
        tmp_path,
        RBASE,
        {
            "src/main/java/C.java": '@Bean Queue q() { return new Queue("bean.q"); }\n'
            '@Bean TopicExchange x() { return new TopicExchange("bean.x"); }\n'
            '@RabbitListener(queues = "bean.q")\nvoid on() {}\n'
            'void a() { rabbitTemplate.convertAndSend("bean.x", "k", m); }\n'
            '@RabbitListener(queuesToDeclare = @Queue("decl.q"))\nvoid z() {}\n',
        },
    )
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    assert not by_rule(findings, "messaging.undeclared-queue")
    assert not by_rule(findings, "messaging.undeclared-exchange")


def test_rabbit_python_and_js(tmp_path):
    ws = make_workspace(
        tmp_path,
        RBASE,
        {
            "worker.py": "ch.queue_declare(queue='py.decl')\n"
            "ch.basic_publish(exchange='', routing_key='py.default', body=b'x')\n"
            "ch.basic_publish(exchange='py.x', routing_key='k', body=b'x')\n"
            "ch.basic_consume(queue='py.decl', on_message_callback=cb)\n"
            "ch.basic_consume(queue='py.consume', on_message_callback=cb)\n",
            "svc.js": "await ch.assertQueue('js.decl')\nch.sendToQueue('js.send', buf)\n"
            "ch.publish('js.x', 'rk', buf)\nch.consume('js.decl', fn)\n",
        },
    )
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    q = sorted(x.subject for x in by_rule(findings, "messaging.undeclared-queue"))
    x = sorted(f.subject for f in by_rule(findings, "messaging.undeclared-exchange"))
    assert q == ["js.send", "py.consume", "py.default"]
    assert x == ["js.x", "py.x"]


def test_rabbit_removed_in_use_unused_and_dangling(tmp_path):
    defs = """{
  "queues": [{"name": "orders.q"}, {"name": "new.unused.q"}],
  "exchanges": [{"name": "orders.x"}],
  "bindings": [{"source": "orders.x", "destination": "orders.q", "destination_type": "queue"},
               {"source": "ghost.x", "destination": "orders.q", "destination_type": "queue"}]
}
"""
    ws = make_workspace(tmp_path, RBASE, {"rabbit/definitions.json": defs})
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    assert [x.subject for x in by_rule(findings, "messaging.removed-queue-in-use")] == ["audit.q"]
    assert [x.subject for x in by_rule(findings, "messaging.unused-queue")] == ["new.unused.q"]
    d = by_rule(findings, "messaging.dangling-binding")
    assert len(d) == 1 and "ghost.x" in d[0].title and d[0].severity == Severity.MEDIUM


def test_rabbit_definitions_in_configmap_yaml(tmp_path):
    base = {
        "k8s/rabbitmq-defs.yaml": (
            'kind: ConfigMap\ndata:\n  definitions.json: |\n    {"queues": [{"name": "cm.q"}], "exchanges": []}\n'
        )
    }
    ws = make_workspace(
        tmp_path,
        base,
        {
            "w.py": "ch.basic_consume(queue='cm.q', on_message_callback=f)\n"
            "ch.basic_consume(queue='other.q', on_message_callback=f)\n"
        },
    )
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    assert [x.subject for x in by_rule(findings, "messaging.undeclared-queue")] == ["other.q"]


def test_rabbit_parse_error(tmp_path):
    ws = make_workspace(tmp_path, RBASE, {"rabbit/definitions.json": "{not json"})
    findings, _ = run_check(ws, "messaging", "rabbitmq", environments=ENVS)
    assert by_rule(findings, "messaging.parse-error")
