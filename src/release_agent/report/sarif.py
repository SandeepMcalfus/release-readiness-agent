"""SARIF 2.1.0 output so findings show up in GitHub code scanning / IDEs."""

from __future__ import annotations

import json

from .. import __version__
from ..models import Report, Severity

_LEVEL = {
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
    Severity.OK: "none",
}


def render_sarif(report: Report) -> str:
    """Render findings (except OK) as a SARIF 2.1.0 log.

    Waived findings are included as suppressions; each rule appears once in the driver.
    """
    rules: dict[str, dict] = {}
    results = []
    for f in report.findings:
        if f.severity == Severity.OK:
            continue
        rules.setdefault(
            f.rule,
            {
                "id": f.rule,
                "name": f.rule.replace(".", "_").replace("-", "_"),
                "shortDescription": {"text": f.title},
                "properties": {"check": f.check},
            },
        )
        res = {
            "ruleId": f.rule,
            "level": _LEVEL[f.severity],
            "message": {
                "text": " - ".join(
                    x for x in (f.title, f.subject, f.environment and f"env {f.environment}",
                                f.action and f"Action: {f.action}", f.detail) if x
                )
            },
            "partialFingerprints": {"releaseAgent/v1": f.fingerprint},
            "properties": {"severity": f.severity.name},
        }
        if f.waived:
            res["suppressions"] = [{"kind": "external", "justification": f.waiver_reason or ""}]
        if f.file:
            loc = {"physicalLocation": {"artifactLocation": {"uri": f.file}}}
            if f.line:
                loc["physicalLocation"]["region"] = {"startLine": max(1, int(f.line))}
            res["locations"] = [loc]
        results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "release-readiness-agent",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"
