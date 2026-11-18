"""Shared base-vs-head driver for schema adapters."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ...util.text import find_line
from ..base import Adapter, CheckContext

DEFAULT_ACTION = "Coordinate consumer upgrade or make change compatible"

DIRECTIONS = {
    "BACKWARD": {"backward"},
    "FORWARD": {"forward"},
    "FULL": {"backward", "forward"},
    "NONE": set(),
}


class SchemaParseError(ValueError):
    """Raised by an adapter when a schema file cannot be parsed (reported as `parse-error`)."""

    pass


@dataclass
class Issue:
    """One compatibility problem returned by an adapter's `compare`, turned into a finding."""

    rule: str
    severity: str
    title: str
    detail: str
    action: str = DEFAULT_ACTION
    subject: str | None = None


@dataclass
class Definition:
    """A named schema unit from one file: stable key, parsed value and change fingerprint."""

    key: str
    value: Any
    fingerprint: str
    label: str  # human name used in messages / line lookup


class SchemaAdapter(Adapter):
    """Base for schema adapters: shared base-vs-head diffing in `run`, format hooks to override.

    Subclasses implement `load` and `compare` (and optionally `build_side`).
    """

    kind = "Schema"
    pair_renames = True
    deleted_severity = "HIGH"

    # -- adapter hooks --------------------------------------------------------
    def load(self, text: str, path: str) -> list[Definition]:  # pragma: no cover - interface
        """Parse one schema file into its definitions; raise SchemaParseError if invalid."""
        raise NotImplementedError

    def build_side(self, index: dict[str, tuple[str, Definition]]) -> Any:
        """Build per-side context passed to `compare` (default: the key -> definition index)."""
        return index

    def compare(
        self, old: Definition, new: Definition, base_side: Any, head_side: Any,
        directions: set[str], mode: str,
    ) -> list[Issue]:  # pragma: no cover - interface
        """Compare a base definition with its head counterpart for the enforced directions."""
        raise NotImplementedError

    # -- driver ----------------------------------------------------------------
    def run(self, ctx: CheckContext) -> list:
        """Parse touched schemas on both sides, pair definitions and report the differences.

        Emits parse-error, schema-deleted, type-removed and schema-added findings itself, plus
        the adapter's `compare` issues for changed pairs; without a baseline it only parses.
        """
        mode = str(ctx.options.get("compatibility") or "BACKWARD").upper()
        if mode.endswith("_TRANSITIVE"):
            ctx.notes.append(
                f"{mode}: only the base version is available, so compatibility is checked "
                "against the previous version only (non-transitive)."
            )
            mode = mode[: -len("_TRANSITIVE")]
        directions = DIRECTIONS[mode]
        paths = self.options["paths"]
        exclude = [*ctx.exclude, *(ctx.options.get("exclude") or [])]
        ws = ctx.workspace
        touched = ws.changes.touched(paths, exclude)
        if not touched:
            ctx.skipped = True
            ctx.summary = "No schema changes"
            return []

        findings: list = []
        touched_head = {c.path for c in touched if not c.is_deleted}
        texts: dict[tuple[str, str], str] = {}
        failed_head: set[str] = set()

        def load_side(snapshot, files, side: str, report: bool) -> dict[str, list[Definition]]:
            """Read and parse each file of one snapshot, keyed by path.

            Caches the text for line lookup; with `report`, unparsable touched files become
            parse-error findings.
            """
            out: dict[str, list[Definition]] = {}
            for f in files:
                text = snapshot.read_text(f)
                if text is None:
                    continue
                texts[(side, f)] = text
                try:
                    out[f] = self.load(text, f)
                except (SchemaParseError, ValueError, RecursionError) as exc:
                    if report:
                        failed_head.add(f)
                    if report and f in touched_head:
                        findings.append(ctx.finding(
                            "parse-error", "MEDIUM", f"{self.kind} schema could not be parsed",
                            action="Fix the schema file before deploying",
                            detail=str(exc), file=f, subject=f,
                        ))
            return out

        head_pf = load_side(ws.head, ws.head.glob(paths, exclude), "head", True)
        if ws.changes.full_scan:
            ctx.notes.append(
                "No baseline: schemas were only parsed, not checked for compatibility."
            )
            if not findings:
                ctx.summary = f"{len(head_pf)} {self.kind} schema file(s) parsed"
            return findings
        base_pf = load_side(ws.base, ws.base.glob(paths, exclude), "base", False)

        def index(pf: dict[str, list[Definition]]) -> dict[str, tuple[str, Definition]]:
            """Map each definition key to (file, definition); first file in path order wins."""
            idx: dict[str, tuple[str, Definition]] = {}
            for f in sorted(pf):
                for d in pf[f]:
                    idx.setdefault(d.key, (f, d))
            return idx

        head_idx, base_idx = index(head_pf), index(base_pf)
        head_side, base_side = self.build_side(head_idx), self.build_side(base_idx)

        renames = {c.old_path: c.path for c in touched if c.old_path}
        scope_base: dict[str, str] = {}
        scope_head: dict[str, str] = {}
        for c in touched:
            if not c.is_added and c.path not in failed_head:
                # a head file that failed to parse is reported as parse-error, not as removals
                bf = c.old_path or c.path
                for d in base_pf.get(bf, []):
                    scope_base.setdefault(d.key, bf)
            if not c.is_deleted:
                for d in head_pf.get(c.path, []):
                    scope_head.setdefault(d.key, c.path)

        removed = sorted(k for k in scope_base if k not in head_idx)
        added = sorted(k for k in scope_head if k not in base_idx)
        pairs: list[tuple[str, str]] = [
            (k, k) for k in sorted((set(scope_base) | set(scope_head)) & set(head_idx) & set(base_idx))
        ]
        if self.pair_renames:
            used: set[str] = set()
            for k in list(removed):
                bf = scope_base[k]
                hf = renames.get(bf, bf)
                cands = [a for a in added if scope_head.get(a) == hf and a not in used]
                same_file_removed = [r for r in removed if scope_base[r] == bf]
                if len(cands) == 1 and len(same_file_removed) == 1:
                    used.add(cands[0])
                    pairs.append((k, cands[0]))
                    removed.remove(k)
            added = [a for a in added if a not in used]

        def line_for(side: str, f: str, d: Definition) -> int | None:
            """Line number of the definition's label in the cached file text, if found."""
            return find_line(texts.get((side, f)), d.label)

        # Deleted / removed definitions
        deleted_paths = {c.path for c in touched if c.is_deleted}
        deleted_files: dict[str, list[str]] = {}
        for k in removed:
            deleted_files.setdefault(scope_base[k], []).append(k)
        for bf, keys in sorted(deleted_files.items()):
            whole_file = bf in deleted_paths
            if whole_file:
                findings.append(ctx.finding(
                    "schema-deleted", self.deleted_severity, f"{self.kind} schema deleted",
                    action="Confirm no producer or consumer still uses it",
                    detail=f"{bf} was deleted; it defined: {', '.join(base_idx[k][1].label for k in keys)}",
                    file=bf, subject=bf,
                ))
            else:
                for k in keys:
                    d = base_idx[k][1]
                    findings.append(ctx.finding(
                        "type-removed", "HIGH", f"{self.kind} type removed",
                        action="Confirm no producer or consumer still uses it",
                        detail=f"{d.label} was removed from {bf}.",
                        file=renames.get(bf, bf), subject=d.label,
                    ))
        for k in added:
            hf, d = head_idx[k]
            findings.append(ctx.finding(
                "schema-added", "INFO", f"New {self.kind} schema",
                detail=f"{d.label} added in {hf}; no existing consumers.",
                file=hf, line=line_for("head", hf, d), subject=d.label,
            ))

        compared = 0
        for ok, nk in pairs:
            bf, bd = base_idx[ok]
            hf, hd = head_idx[nk]
            if bd.fingerprint == hd.fingerprint and ok == nk:
                continue
            compared += 1
            for issue in self.compare(bd, hd, base_side, head_side, directions, mode):
                findings.append(ctx.finding(
                    issue.rule, issue.severity, issue.title,
                    action=issue.action, detail=issue.detail,
                    file=hf, line=line_for("head", hf, hd),
                    subject=issue.subject or hd.label,
                    compatibility=mode,
                ))

        if not any(f.severity.name not in ("OK", "INFO") for f in findings):
            if compared:
                ctx.summary = "Schema change is compatible"
            elif added:
                ctx.summary = "Only new schemas added"
            else:
                ctx.summary = "No effective schema changes"
            if mode == "NONE":
                ctx.summary += " (compatibility: NONE)"
        return findings
