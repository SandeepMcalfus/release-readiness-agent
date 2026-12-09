"""Report renderers (text, markdown, html, sarif) driven by hand-built Report objects."""

from __future__ import annotations

import json
import re

import pytest

from src.release_agent import __version__
from src.release_agent.models import (
    CheckResult,
    CheckStatus,
    Finding,
    GateDecision,
    Report,
    Severity,
)
from src.release_agent.report import COMMENT_MARKER, FORMATS, render
from src.release_agent.report.html import render_html
from src.release_agent.report.markdown import _code, _esc, render_markdown
from src.release_agent.report.sarif import render_sarif
from src.release_agent.report.text import render_text

ANSI = re.compile(r"\033\[[0-9;]*m")


def gate(
    *, blocked: bool = False, reached: bool = False, fail_on: Severity = Severity.HIGH
) -> GateDecision:
    mode = "block" if blocked else "warn"
    return GateDecision(mode, fail_on, blocked, reached or blocked)


def finding(sev: Severity = Severity.HIGH, title: str = "Risky thing", **kw) -> Finding:
    kw.setdefault("check", "migrations")
    kw.setdefault("rule", "migrations.risky")
    return Finding(severity=sev, title=title, **kw)


def result(
    *findings: Finding,
    check: str = "migrations",
    title: str = "DB migrations",
    status: CheckStatus = CheckStatus.FINDINGS,
    **kw,
) -> CheckResult:
    return CheckResult(check, title, status, list(findings), **kw)


def clean(check: str = "schemas", adapter: str | None = "avro", summary: str = "") -> CheckResult:
    return CheckResult(
        check, check.title(), CheckStatus.PASSED, [], adapter=adapter, summary=summary
    )


def make_report(*results: CheckResult, g: GateDecision | None = None, **kw) -> Report:
    kw.setdefault("project", "svc")
    kw.setdefault("base", "abc123")
    kw.setdefault("head", "def456")
    kw.setdefault("environments", ["dev", "prod"])
    kw.setdefault("generated_at", "2026-12-09T00:00:00+00:00")
    kw.setdefault("agent_version", "9.9.9")
    return Report(results=list(results), gate=g or gate(), **kw)


@pytest.fixture
def mixed() -> Report:
    """One finding at every severity, a waived one, a clean check, an errored check."""
    r = result(
        finding(Severity.LOW, "Low thing", file="db/a.sql", line=3),
        finding(Severity.HIGH, "High thing", file="db/b.sql", line=7, subject="cs-1"),
        finding(Severity.INFO, "Info thing", detail="info detail"),
        finding(Severity.MEDIUM, "Medium thing", environment="prod", detail="why it matters"),
        finding(Severity.HIGH, "Waived thing", waived=True, waiver_reason="ticket OPS-1"),
        adapter="liquibase",
        notes=["note A", "note A"],
    )
    err = CheckResult(
        "secrets", "Secrets", CheckStatus.ERROR, [], error="boom: backend down", notes=["note B"]
    )
    return make_report(
        r, clean(summary="3 schemas compatible"), err, g=gate(reached=True), notes=["note A"]
    )


# --------------------------------------------------------------------------- dispatch


def test_render_dispatch_is_case_insensitive_and_md_alias():
    rep = make_report(clean())
    assert render(rep, "MarkDown") == render(rep, "md") == render_markdown(rep)
    assert set(FORMATS) >= {"text", "markdown", "md", "json", "html", "sarif"}


def test_render_unknown_format_lists_choices():
    with pytest.raises(ValueError, match=r"unknown report format 'pdf'.*html.*sarif"):
        render(make_report(), "pdf")


def test_render_passes_keywords_through():
    rep = make_report(clean())
    assert not render(rep, "markdown", marker=False).startswith(COMMENT_MARKER)


# --------------------------------------------------------------------------- text


def test_text_header_badges_and_range(mixed):
    out = render_text(mixed, width=120)
    lines = out.splitlines()
    assert lines[0] == "Release readiness report: svc"
    assert lines[1] == "=" * len(lines[0])
    assert "Range: abc123 -> def456" in out
    assert "Environments: dev, prod" in out
    assert "2 HIGH" not in out  # the waived HIGH is not counted
    assert "1 HIGH   1 MEDIUM   1 LOW   1 OK   1 waived" in out


def test_text_defaults_when_no_baseline_or_env():
    out = render_text(make_report(clean(), base=None, head=None, environments=[]), width=120)
    assert "Range: (no baseline) -> working tree" in out
    assert "Environments: -" in out
    assert "waived" not in out


def test_text_rows_sorted_by_severity_then_ok(mixed):
    out = render_text(mixed, width=160)
    order = [out.index(s) for s in ("High thing", "Medium thing", "Low thing", "3 schemas")]
    assert order == sorted(order)


def test_text_info_rows_and_details_only_when_verbose(mixed):
    quiet = render_text(mixed, width=160)
    assert "Info thing" not in quiet and "Details:" not in quiet
    loud = render_text(mixed, width=160, verbose=True)
    assert "Info thing" in loud
    details = loud.split("Details:", 1)[1]
    assert "why it matters" in details and "info detail" in details
    assert "ticket OPS-1" not in details  # waived findings are not in the details section


def test_text_finding_cell_has_subject_env_and_location(mixed):
    out = render_text(mixed, width=200)
    assert "High thing [cs-1]  @ db/b.sql:7" in out
    assert "Medium thing (prod)" in out


def test_text_subject_already_in_title_is_not_repeated():
    rep = make_report(result(finding(title="Drop column cs-9", subject="cs-9")))
    assert "[cs-9]" not in render_text(rep, width=160)


def test_text_clean_row_label_and_default_summary():
    rep = make_report(clean(adapter="avro"), clean("custom", adapter=None))
    out = render_text(rep, width=160)
    assert re.search(r"^OK\s+Avro\s+No issues found\s+None$", out, re.M)
    assert re.search(r"^OK\s+Custom\s+No issues found\s+None$", out, re.M)


def test_text_missing_action_is_dash():
    out = render_text(make_report(result(finding(action=""))), width=160)
    assert re.search(r"^HIGH\s+DB migrations\s+Risky thing\s+-$", out, re.M)


def test_text_errors_waived_and_notes_sections(mixed):
    out = render_text(mixed, width=160)
    assert "Check errors:\n  - Secrets: boom: backend down" in out
    assert "Waived:\n  - [HIGH] DB migrations: Waived thing - ticket OPS-1" in out
    notes = out.split("Notes:", 1)[1].split("GATE:", 1)[0]
    assert notes.count("note A") == 1 and "note B" in notes  # de-duplicated, report + results


def test_text_waived_entry_includes_subject():
    f = finding(subject="api-key", waived=True, waiver_reason="ok")
    out = render_text(make_report(result(f)), width=160)
    assert "Risky thing [api-key] - ok" in out


def test_text_no_rows():
    out = render_text(make_report(), width=120)
    assert "No checks ran." in out and "SEVERITY" not in out


def test_text_only_info_without_verbose_is_no_rows():
    rep = make_report(result(finding(Severity.INFO), status=CheckStatus.PASSED))
    # A check whose only finding is INFO is clean -> one OK row, INFO row hidden.
    out = render_text(rep, width=120)
    assert "Risky thing" not in out and re.search(r"^OK\s+DB migrations", out, re.M)


@pytest.mark.parametrize(
    "g, expected",
    [
        (gate(), "GATE: PASS (no findings at or above HIGH)"),
        (gate(reached=True), "GATE: WARN - findings at or above HIGH (mode=warn, not blocking)"),
        (gate(blocked=True, fail_on=Severity.MEDIUM), "GATE: BLOCKED (mode=block, fail_on=MEDIUM)"),
    ],
)
def test_text_gate_line(g, expected):
    out = render_text(make_report(clean(), g=g), width=120)
    assert out.rstrip("\n").splitlines()[-1] == expected
    assert out.endswith("\n")


def test_text_colour_only_when_requested(mixed):
    plain = render_text(mixed, width=160)
    assert "\033[" not in plain
    coloured = render_text(mixed, width=160, color=True)
    assert "\033[1;31m1 HIGH\033[0m" in coloured
    assert "\033[1;32m" in coloured  # OK badge / OK row
    assert ANSI.sub("", coloured) == plain


def test_text_wraps_long_cells_within_width():
    long = "word " * 60
    rep = make_report(result(finding(title=long, action=long)))
    out = render_text(rep, width=100)
    table = out.split("ACTION BEFORE DEPLOY", 1)[1].split("GATE:", 1)[0]
    assert max(len(line) for line in table.splitlines()) <= 100
    assert table.count("word") == 120  # nothing dropped by wrapping


def test_text_uses_terminal_width_when_unset(monkeypatch):
    import os
    import shutil

    monkeypatch.setattr(
        shutil, "get_terminal_size", lambda fallback=None: os.terminal_size((60, 20))
    )
    rep = make_report(result(finding(title="word " * 40)))
    table = render_text(rep).split("ACTION BEFORE DEPLOY", 1)[1].split("GATE:", 1)[0]
    assert max(len(line) for line in table.splitlines()) <= 70


# --------------------------------------------------------------------------- markdown


def test_markdown_escape_helpers():
    assert _esc(None) == "" and _esc("") == ""
    assert _esc("a|b <x> & c\r\nd") == "a\\|b &lt;x&gt; &amp; c<br>d"
    assert _code(None) == ""
    assert _code("a`b|c\r\nd <x>") == "a'b\\|c d <x>"  # literal in a code span: no entities


def test_markdown_header_counts_and_marker(mixed):
    md = render_markdown(mixed)
    assert md.startswith(COMMENT_MARKER + "\n")
    assert "## Release readiness report: `svc`" in md
    assert "**1 HIGH** · **1 MEDIUM** · 1 LOW · **1 OK** · 1 waived" in md
    assert "Range `abc123` → `def456`" in md and "environments: dev, prod" in md
    assert render_markdown(mixed, marker=False).startswith("## Release")


@pytest.mark.parametrize(
    "g, expected",
    [
        (gate(), "✅ **Ready**: nothing at or above HIGH"),
        (gate(reached=True), "⚠️ **Warning**: findings at or above HIGH (not blocking, mode=warn)"),
        (gate(blocked=True, fail_on=Severity.LOW), "⛔ **Blocked**: findings at or above LOW"),
    ],
)
def test_markdown_gate_verdict(g, expected):
    assert expected in render_markdown(make_report(clean(), g=g))


def _table_rows(md: str) -> list[str]:
    body = md.split("|---|---|---|---|\n", 1)[1]
    return [line for line in body.splitlines() if line.startswith("|")]


def test_markdown_rows_order_badges_and_cells(mixed):
    rows = _table_rows(render_markdown(mixed))
    assert [r.split(" | ")[0] for r in rows] == ["| 🔴 HIGH", "| 🟠 MEDIUM", "| 🔵 LOW", "| 🟢 OK"]
    assert "High thing `cs-1`<br><sub>db/b.sql:7</sub>" in rows[0]
    assert "Medium thing _(prod)_" in rows[1]
    assert rows[0].endswith("| - |")  # no action
    assert rows[3] == "| 🟢 OK | Avro | 3 schemas compatible | None |"


def test_markdown_include_info():
    rep = make_report(result(finding(Severity.INFO, "fyi"), finding(Severity.LOW)))
    assert "fyi" not in render_markdown(rep)
    assert "| ⚪ INFO | DB migrations | fyi | - |" in render_markdown(rep, include_info=True)


def test_markdown_max_rows_counts_hidden_findings():
    rep = make_report(result(*(finding(title=f"f{i}") for i in range(5))), clean())
    md = render_markdown(rep, max_rows=2)
    rows = _table_rows(md)
    shown = [r for r in rows if "🔴" in r]
    assert len(shown) == 2
    assert "_3 more findings omitted; see the JSON/HTML report_" in md


def test_markdown_escapes_table_breaking_text():
    f = finding(
        title="a | b\nline2 <rollback>",
        subject="x`y|z",
        action="do <this> | that",
        environment="e|1",
    )
    row = _table_rows(render_markdown(make_report(result(f))))[0]
    assert row.count(" | ") == 3  # still exactly four cells
    assert "a \\| b<br>line2 &lt;rollback&gt;" in row
    assert "`x'y\\|z`" in row
    assert "do &lt;this&gt; \\| that" in row
    assert "_(e\\|1)_" in row


def test_markdown_details_section_excludes_info_and_waived(mixed):
    md = render_markdown(mixed)
    details = md.split("<details><summary>Details</summary>", 1)[1].split("</details>", 1)[0]
    assert "- **Medium thing** · `migrations.risky`: why it matters" in details
    assert "info detail" not in details


def test_markdown_details_include_location():
    f = finding(detail="d <x>", file="a.sql", line=2)
    md = render_markdown(make_report(result(f)))
    assert "- **Risky thing** (a.sql:2) · `migrations.risky`: d &lt;x&gt;" in md


def test_markdown_waived_and_notes_sections(mixed):
    md = render_markdown(mixed)
    waived = md.split("<summary>Waived findings</summary>", 1)[1].split("</details>", 1)[0]
    assert "- [HIGH] DB migrations: Waived thing: ticket OPS-1" in waived
    notes = md.split("<summary>Notes</summary>", 1)[1].split("</details>", 1)[0]
    assert "- ❗ Secrets could not complete: `boom: backend down`" in notes
    assert notes.count("note A") == 1 and "- note B" in notes


def test_markdown_waived_subject_in_code_span():
    f = finding(subject="k`1", waived=True, waiver_reason="r")
    assert "Risky thing `k'1`: r" in render_markdown(make_report(result(f)))


def test_markdown_minimal_report_has_no_optional_sections():
    md = render_markdown(make_report(clean(), base=None, head=None, environments=[]))
    assert "<details>" not in md and "waived" not in md
    assert "Range `no baseline` → `working tree`" in md and "environments: -" in md
    assert md.rstrip().endswith(
        "<sub>Release Readiness Agent v9.9.9 · 2026-12-09T00:00:00+00:00</sub>"
    )


def test_markdown_only_marker_opens_html_comment():
    f = finding(title="<!-- hide -->", detail="<!-- x -->", action="<!--")
    md = render_markdown(make_report(result(f), project="<!--p"))
    assert md.count("<!--") == 2  # the marker, plus the project shown literally in a code span
    assert "`<!--p`" in md


# --------------------------------------------------------------------------- html


def test_html_structure_and_badges(mixed):
    html = render_html(mixed)
    assert html.startswith("<!doctype html>")
    assert "<title>Release readiness: svc</title>" in html
    for badge in ("1 HIGH", "1 MEDIUM", "1 LOW", "1 OK"):
        assert badge in html
    assert "abc123 &rarr; def456" in html and "environments: dev, prod" in html
    assert "Release Readiness Agent v9.9.9" in html
    assert "HIGH &gt; MEDIUM &gt; LOW &gt; INFO &gt; OK" in html
    assert "http" not in html.split("<body>", 1)[1]  # self-contained: no external assets


@pytest.mark.parametrize(
    "g, expected",
    [
        (gate(), "Ready: nothing at or above HIGH"),
        (gate(reached=True), "Warning: findings at or above HIGH (not blocking)"),
        (gate(blocked=True), "Blocked: findings at or above HIGH"),
    ],
)
def test_html_gate(g, expected):
    assert f'<div class="gate">{expected}</div>' in render_html(make_report(clean(), g=g))


def test_html_rows_ordered_with_subject_env_location_detail(mixed):
    html = render_html(mixed)
    body = html.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
    sevs = re.findall(r'class="badge pill (\w+)"', body)
    # HTML is the full report: INFO rows are always shown; waived ones never are.
    assert sevs == ["HIGH", "MEDIUM", "LOW", "INFO", "OK"]
    assert "Waived thing" not in body
    assert '<code>cs-1</code><div class="loc">db/b.sql:7</div>' in body
    assert "<em>(prod)</em><details><summary>details</summary>why it matters</details>" in body
    assert "<td><b>Avro</b></td><td>3 schemas compatible</td>" in body
    assert '<span class="none">-</span>' in body  # finding without action


def test_html_empty_report():
    html = render_html(make_report(base=None, head=None, environments=[]))
    assert '<tr><td colspan="4">No checks ran.</td></tr>' in html
    assert "no baseline &rarr; working tree" in html and "environments: -" in html
    assert "Waived findings" not in html and "<b>Notes</b>" not in html


def test_html_waived_errors_and_notes(mixed):
    html = render_html(mixed)
    assert "<li>[HIGH] DB migrations: Waived thing - ticket OPS-1</li>" in html
    assert "<li>Secrets could not complete: <code>boom: backend down</code></li>" in html
    notes = html.split("<b>Notes</b>", 1)[1]
    assert notes.count("note A") == 1 and "note B" in notes


def test_html_escapes_every_untrusted_field():
    evil = "<img src=x onerror=alert(1)>"
    f = finding(
        title=evil,
        subject=evil + "s",
        environment=evil + "e",
        file=evil + "f",
        detail=evil + "d",
        action=evil + "a",
        adapter=evil + "ad",
    )
    w = finding(title=evil + "w", waived=True, waiver_reason=evil + "r")
    err = CheckResult("x", evil + "t", CheckStatus.ERROR, [], error=evil + "err")
    rep = make_report(
        result(f, w),
        clean(summary=evil + "sum"),
        err,
        project=evil,
        base=evil,
        head=evil,
        environments=[evil],
        notes=[evil + "n"],
        agent_version=evil,
        generated_at=evil,
    )
    html = render_html(rep)
    assert "<img" not in html
    assert html.count("&lt;img src=x onerror=alert(1)&gt;") >= 15


# --------------------------------------------------------------------------- sarif


def _sarif(rep: Report) -> dict:
    return json.loads(render_sarif(rep))


def test_sarif_document_shape():
    doc = _sarif(make_report())
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    (run,) = doc["runs"]
    assert run["tool"]["driver"]["name"] == "release-readiness-agent"
    assert run["tool"]["driver"]["version"] == __version__
    assert run["tool"]["driver"]["rules"] == [] and run["results"] == []


def test_sarif_levels_and_ok_skipped():
    sevs = [Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO, Severity.OK]
    rep = make_report(result(*(finding(s, rule=f"r.{s.name}") for s in sevs)))
    results = _sarif(rep)["runs"][0]["results"]
    assert {r["ruleId"]: r["level"] for r in results} == {
        "r.HIGH": "error",
        "r.MEDIUM": "warning",
        "r.LOW": "note",
        "r.INFO": "note",
    }
    assert all(r["properties"]["severity"] == r["ruleId"][2:] for r in results)


def test_sarif_rules_deduplicated_and_named():
    a = finding(rule="migrations.low-traffic", title="first title")
    b = finding(rule="migrations.low-traffic", title="second title", subject="x")
    run = _sarif(make_report(result(a, b)))["runs"][0]
    assert run["tool"]["driver"]["rules"] == [
        {
            "id": "migrations.low-traffic",
            "name": "migrations_low_traffic",
            "shortDescription": {"text": "first title"},
            "properties": {"check": "migrations"},
        }
    ]
    assert len(run["results"]) == 2


def test_sarif_message_location_and_fingerprint():
    f = finding(
        title="T", subject="S", environment="prod", action="A", detail="D", file="db/x.sql", line=12
    )
    (res,) = _sarif(make_report(result(f)))["runs"][0]["results"]
    assert res["message"]["text"] == "T - S - env prod - Action: A - D"
    assert res["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "db/x.sql"},
                "region": {"startLine": 12},
            }
        }
    ]
    assert res["partialFingerprints"] == {"releaseAgent/v1": f.fingerprint}
    assert "suppressions" not in res


def test_sarif_message_skips_empty_parts():
    (res,) = _sarif(make_report(result(finding(title="only"))))["runs"][0]["results"]
    assert res["message"]["text"] == "only"
    assert "locations" not in res


@pytest.mark.parametrize("line, region", [(None, None), (0, None), (-4, {"startLine": 1})])
def test_sarif_region_handles_missing_and_bad_lines(line, region):
    (res,) = _sarif(make_report(result(finding(file="a.sql", line=line))))["runs"][0]["results"]
    assert res["locations"][0]["physicalLocation"].get("region") == region


def test_sarif_waived_findings_are_suppressed_not_dropped():
    w = finding(waived=True, waiver_reason="accepted risk")
    w2 = finding(rule="r2", waived=True, waiver_reason=None)
    results = _sarif(make_report(result(w, w2)))["runs"][0]["results"]
    assert results[0]["suppressions"] == [{"kind": "external", "justification": "accepted risk"}]
    assert results[1]["suppressions"] == [{"kind": "external", "justification": ""}]
