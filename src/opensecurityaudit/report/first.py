"""FIX-FIRST.md: one page for the person who has to act. The full report stays the place for details."""

from __future__ import annotations

from collections import Counter, defaultdict

from ..core.models import CoverageStatus, Finding, ScanResult, Severity, Validation
from ..core.remedies import remedy
from ..core.text import code, md

MOST = 10
PROVEN = (Validation.STRONG, Validation.RUNTIME, Validation.FIXTURE)
SET_ASIDE = (Validation.FALSE_POSITIVE, Validation.NOT_APPLICABLE)


def urgency(f: Finding) -> tuple[int, int]:
    """Attacked in the wild, then severity, then how good the evidence is."""
    return (0 if f.kev or f.rule == "dep.malicious" else 1, f.severity.rank * 2 + (f.validation not in PROVEN))


def groups(findings: list[Finding]) -> list[list[Finding]]:
    """One weakness in ten places is one job, so it is one entry."""
    found: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        found[f.rule].append(f)
    return sorted((sorted(g, key=urgency) for g in found.values()), key=lambda g: (urgency(g[0]), -len(g)))


def render(r: ScanResult, posture: str) -> str:
    live = [f for f in r.findings if f.validation not in SET_ASIDE]
    act = groups([f for f in live if f.severity.rank <= Severity.MEDIUM.rank])
    count = Counter(f.severity for f in live)
    out = ["# Fix first", "", f"**{md(posture)}**", "", ", ".join(f"{count[s]} {s.value}" for s in Severity if count[s]) or "No findings.", ""]
    if r.metadata.failures:
        out += [f"**This scan is not complete:** {md(r.metadata.failures[0], 300)}", ""]
    for n, group in enumerate(act[:MOST], 1):
        out += _entry(n, group)
    if len(act) > MOST:
        out += ["## After that", "", "| Weakness | Severity | Places |", "|---|---|---|"] + [f"| {md(g[0].title)} | {g[0].severity.value} | {len(g)} |" for g in act[MOST:MOST + 30]] + [""]
    weak = [c for c in r.coverage if c.status in (CoverageStatus.PARTIAL, CoverageStatus.FAILED, CoverageStatus.TIMED_OUT)]
    if weak:
        out += ["## What this scan didn't see fully", ""] + [f"- {md(c.name)}: {md(c.explanation, 260)}" for c in weak[:12]] + [""]
    out += ["## How to read this", "", "- **Strong evidence** means the audit followed the flaw in the code. **Possible** means a person has to look first.", "- Try the checks on a test system that you own.", "- No finding doesn't mean no flaw. Business rules and the live cloud account need a person.", "- Every detail and the full list are in OpenSecurityAudit.md.", ""]
    return "\n".join(out)


def _entry(number: int, group: list[Finding]) -> list[str]:
    first = group[0]
    advice = remedy(first.rule, first.investigate)
    sure = "strong evidence" if first.validation in PROVEN else "possible, look first"
    out = [f"## {number}. {md(first.title)}", "", f"{first.severity.value.capitalize()}, {sure}, {len(group)} {'place' if len(group) == 1 else 'places'}", ""]
    out += [f"- {code(f'{f.file}:{f.line}', 300)} ({f.id}): {md(f.summary, 220)}" for f in group[:4]] + ([f"- and {len(group) - 4} more"] if len(group) > 4 else [])
    out += ["", f"**Why it matters.** {md(first.impact, 300)} {md(first.exploitation, 400)}", "", "**What to do**", ""] + [f"{n}. {md(step, 400)}" for n, step in enumerate(advice.steps, 1)] + [""]
    if first.rule.startswith("dep.known"):
        versions = {f"{f.extra.get('package')} {f.extra.get('version')} to {f.extra.get('fixed_in') or '(no fixed version yet)'}" for f in group}
        out += ["Versions: " + ", ".join(md(v) for v in sorted(versions)[:20]) + ".", ""]
    return [*out, *([f"**How to check it.** {md(advice.check, 400)}", ""] if advice.check else [])]
