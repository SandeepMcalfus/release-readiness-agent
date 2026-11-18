"""Core data model: severities, findings, check results and the release report."""

from __future__ import annotations

import enum
import hashlib
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


class Severity(enum.IntEnum):
    """Ordered severity. Higher value = more severe.

    OK is used for "check ran and found nothing to act on" rows so that the
    report always shows one line per enabled check, matching the proposal.
    """

    OK = 0
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4

    @classmethod
    def parse(cls, value: str | Severity | None, default: Severity | None = None) -> Severity:
        """Parse a severity name case-insensitively, accepting aliases like critical or warning.

        Empty values return default (ValueError if there is none); unknown names raise ValueError.
        """
        if isinstance(value, Severity):
            return value
        if value is None or str(value).strip() == "":
            if default is None:
                raise ValueError("severity is required")
            return default
        key = str(value).strip().upper()
        aliases = {"CRITICAL": "HIGH", "BLOCKER": "HIGH", "WARN": "MEDIUM", "WARNING": "MEDIUM",
                   "NOTICE": "LOW", "PASS": "OK", "NONE": "OK"}
        key = aliases.get(key, key)
        try:
            return cls[key]
        except KeyError as exc:
            raise ValueError(
                f"unknown severity {value!r}; expected one of {', '.join(s.name.lower() for s in cls)}"
            ) from exc

    @property
    def label(self) -> str:
        """The severity's display name, e.g. "HIGH"."""
        return self.name


class CheckStatus(str, enum.Enum):
    """Outcome of running one check."""

    PASSED = "passed"        # ran, nothing above INFO
    FINDINGS = "findings"    # ran, produced actionable findings
    ERROR = "error"          # crashed or could not complete
    SKIPPED = "skipped"      # nothing relevant changed / disabled by filter
    UNVERIFIED = "unverified"  # ran but could not verify against external system


@dataclass
class Finding:
    """One deploy risk reported by a check, with its severity, location and waiver state."""

    check: str                     # plugin name, e.g. "migrations"
    rule: str                      # stable rule id, e.g. "migrations.low-traffic"
    severity: Severity
    title: str                     # short "FINDING" column text
    action: str = ""               # "ACTION BEFORE DEPLOY" column text
    detail: str = ""               # longer explanation
    file: str | None = None
    line: int | None = None
    subject: str | None = None     # the thing the finding is about (changeset id, key, topic...)
    adapter: str | None = None     # e.g. "liquibase" - used as the CHECK column label
    environment: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    waived: bool = False
    waiver_reason: str | None = None
    original_severity: Severity | None = None

    @property
    def display_check(self) -> str:
        """Label for the CHECK column: the adapter's display name, else the check's."""
        if self.adapter:
            return ADAPTER_LABELS.get(self.adapter, self.adapter)
        return CHECK_LABELS.get(self.check, self.check)

    @property
    def fingerprint(self) -> str:
        """Stable id so CI tools / waivers can track a finding across runs."""
        raw = "|".join(
            str(x or "") for x in (self.rule, self.file, self.subject, self.environment, self.title)
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def location(self) -> str:
        """The finding's location as file:line (or just file), or "" if it has no file."""
        if not self.file:
            return ""
        return f"{self.file}:{self.line}" if self.line else self.file

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready dict of the finding, with severity names, fingerprint and display label."""
        d = asdict(self)
        d["severity"] = self.severity.name
        d["original_severity"] = self.original_severity.name if self.original_severity else None
        d["fingerprint"] = self.fingerprint
        d["display_check"] = self.display_check
        return d


@dataclass
class CheckResult:
    """The outcome of one check run: status, findings, timing, error and notes."""

    check: str
    title: str
    status: CheckStatus
    findings: list[Finding] = field(default_factory=list)
    adapter: str | None = None
    duration_ms: int = 0
    error: str | None = None
    notes: list[str] = field(default_factory=list)
    summary: str = ""              # shown on the OK row when there are no findings

    @property
    def max_severity(self) -> Severity:
        """Highest severity among unwaived findings, or OK if there are none."""
        active = [f.severity for f in self.findings if not f.waived]
        return max(active, default=Severity.OK)

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready dict of the result, including its serialised findings."""
        return {
            "check": self.check,
            "title": self.title,
            "adapter": self.adapter,
            "status": self.status.value,
            "max_severity": self.max_severity.name,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "notes": list(self.notes),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class GateDecision:
    """Whether the release is blocked, and the findings that reached the fail_on threshold."""

    mode: str                 # "warn" | "block"
    fail_on: Severity
    blocked: bool             # True only when mode == block and threshold reached
    threshold_reached: bool   # True if any active finding >= fail_on (regardless of mode)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready dict of the gate decision."""
        return {
            "mode": self.mode,
            "fail_on": self.fail_on.name,
            "blocked": self.blocked,
            "threshold_reached": self.threshold_reached,
            "reasons": list(self.reasons),
        }


@dataclass
class Report:
    """The full release-readiness report: refs compared, per-check results and the gate."""

    project: str
    base: str | None
    head: str | None
    environments: list[str]
    results: list[CheckResult]
    gate: GateDecision
    generated_at: str = field(
        default_factory=lambda: datetime.now(UTC).replace(microsecond=0).isoformat()
    )
    repo: str | None = None
    notes: list[str] = field(default_factory=list)
    changed_files: int = 0
    agent_version: str = ""

    @property
    def findings(self) -> list[Finding]:
        """All findings from every check result, including waived ones."""
        out: list[Finding] = []
        for r in self.results:
            out.extend(r.findings)
        return out

    @property
    def active_findings(self) -> list[Finding]:
        """Findings that are not waived."""
        return [f for f in self.findings if not f.waived]

    def counts(self) -> dict[str, int]:
        """Active findings per severity, plus OK (clean checks), WAIVED and ERRORS counts."""
        c = {s.name: 0 for s in sorted(Severity, reverse=True)}
        for f in self.active_findings:
            c[f.severity.name] += 1
        # OK = number of checks that ran clean (one OK row per clean check)
        c["OK"] = sum(1 for r in self.results if _is_clean(r))
        c["WAIVED"] = sum(1 for f in self.findings if f.waived)
        c["ERRORS"] = sum(1 for r in self.results if r.status == CheckStatus.ERROR)
        return c

    def sorted_rows(self) -> list[Finding | CheckResult]:
        """Rows in report order: actionable findings by severity, then clean checks."""
        active = sorted(
            self.active_findings,
            key=lambda f: (-int(f.severity), f.check, f.file or "", f.line or 0, f.subject or ""),
        )
        clean = [r for r in self.results if _is_clean(r)]
        return [*active, *clean]

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready dict of the whole report, including counts, gate and results."""
        return {
            "project": self.project,
            "repo": self.repo,
            "base": self.base,
            "head": self.head,
            "environments": self.environments,
            "generated_at": self.generated_at,
            "agent_version": self.agent_version,
            "changed_files": self.changed_files,
            "counts": self.counts(),
            "gate": self.gate.to_dict(),
            "notes": list(self.notes),
            "results": [r.to_dict() for r in self.results],
        }


def _is_clean(r: CheckResult) -> bool:
    """True if a check ran (no error/unverified) and has nothing unwaived above INFO."""
    if r.status in (CheckStatus.ERROR, CheckStatus.UNVERIFIED):
        return False
    return all(f.waived or f.severity <= Severity.INFO for f in r.findings)


CHECK_LABELS = {
    "migrations": "DB migrations",
    "workflows": "Workflows",
    "schemas": "Schemas",
    "config": "Config",
    "secrets": "Secrets",
    "messaging": "Topic drift",
}

ADAPTER_LABELS = {
    "liquibase": "Liquibase",
    "flyway": "Flyway",
    "bpmn": "BPMN",
    "avro": "Avro",
    "protobuf": "Protobuf",
    "json-schema": "JSON Schema",
    "helm-values": "Config",
    "spring": "Config",
    "dotenv": "Config",
    "gcp-secret-manager": "ExternalSecret",
    "aws-secrets-manager": "ExternalSecret",
    "vault": "ExternalSecret",
    "inventory": "ExternalSecret",
    "kafka": "Kafka",
    "rabbitmq": "RabbitMQ",
}
