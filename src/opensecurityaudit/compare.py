"""What changed between two scans. It never says 'fixed', because a finding can also vanish when a check didn't run."""

from __future__ import annotations

from pydantic import BaseModel, Field

from .core.models import CoverageRow, CoverageStatus, Domain, Finding, ScanResult, Severity

GOOD = {CoverageStatus.FINDINGS, CoverageStatus.CLEAN}


class Comparison(BaseModel):
    base: str
    head: str
    new: list[Finding] = Field(default_factory=list)
    still_there: list[Finding] = Field(default_factory=list)
    changed: list[str] = Field(default_factory=list)
    not_detected: list[Finding] = Field(default_factory=list)
    not_comparable: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def compare(base: ScanResult, head: ScanResult) -> Comparison:
    old, new = {f.fingerprint: f for f in base.findings}, {f.fingerprint: f for f in head.findings}
    out = Comparison(base=base.metadata.scan_id, head=head.metadata.scan_id)
    out.new = [f for mark, f in new.items() if mark not in old]
    out.still_there = [f for mark, f in new.items() if mark in old]
    for mark, item in new.items():
        before = old.get(mark)
        if before and (before.severity, before.confidence, before.validation) != (item.severity, item.confidence, item.validation):
            out.changed.append(f"{item.id} ({item.title}): {before.severity.value}/{before.confidence.value} before, {item.severity.value}/{item.confidence.value} now")
    weaker = _weaker(base, head)
    for mark, item in old.items():
        if mark not in new:
            (out.not_comparable if weaker else out.not_detected).append(item)
    out.warnings += [f"The newer scan looked at less ({name}), so missing findings prove nothing." for name in weaker]
    if base.metadata.target != head.metadata.target:
        out.warnings.append("The two scans looked at different folders.")
    if base.metadata.ruleset_version != head.metadata.ruleset_version:
        out.warnings.append("The rules changed between the two scans, so some differences come from the auditor and not from the code.")
    if base.metadata.profile != head.metadata.profile:
        out.warnings.append(f"The profiles differ: {base.metadata.profile} and {head.metadata.profile}.")
    return out


def _weaker(base: ScanResult, head: ScanResult) -> list[str]:
    then = {(r.kind, r.name): r.status for r in base.coverage if r.kind in ("stage", "adapter")}
    now = {(r.kind, r.name): r for r in head.coverage if r.kind in ("stage", "adapter")}
    out = [name for (kind, name), status in then.items() if status in GOOD and not _worked(now.get((kind, name)))]
    return out + _narrower(base, head)


def _worked(row: CoverageRow | None) -> bool:
    """A check with nothing to read (for example no Python files any more) counts as done."""
    return row is not None and (row.status in GOOD or row.status in (CoverageStatus.NOT_RUN, CoverageStatus.SKIPPED) and row.explanation.startswith("No "))


def _narrower(base: ScanResult, head: ScanResult) -> list[str]:
    """A newer scan that shows less can't say that something is gone."""
    old, new = base.metadata.options, head.metadata.options
    out = [f"severity filter {new.get('severity')}"] if Severity(new.get("severity", "informational")).rank < Severity(old.get("severity", "informational")).rank else []
    if new.get("categories") and set(old.get("categories") or [d.value for d in Domain]) - set(new["categories"]):
        out.append(f"only the categories {', '.join(new['categories'])}")
    return out


def markdown(c: Comparison) -> str:
    from .core.text import md

    rows = ["# Comparison of two security audits", "", f"- Older scan: `{c.base}`", f"- Newer scan: `{c.head}`", f"- New: {len(c.new)}", f"- Still there: {len(c.still_there)}", f"- Not detected in current scan: {len(c.not_detected)}", f"- Can't be compared: {len(c.not_comparable)}", ""]
    rows += [f"> {md(w)}" for w in c.warnings] + ([""] if c.warnings else [])
    for title, items in (("New", c.new), ("Not detected in current scan", c.not_detected), ("Can't be compared, because a check didn't run", c.not_comparable), ("Still there", c.still_there)):
        if items:
            rows += [f"## {title}", "", "| Severity | Finding | Place |", "|---|---|---|"] + [f"| {f.severity.value} | {md(f.title)} | {md(f.file)}:{f.line} |" for f in items] + [""]
    if c.changed:
        rows += ["## Changed level", ""] + [f"- {md(x)}" for x in c.changed] + [""]
    rows.append("\"Not detected in current scan\" doesn't mean fixed. Look at the code, or test it, before you close a finding.")
    return "\n".join(rows) + "\n"
