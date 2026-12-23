"""One finding as a Markdown card. Every value that came from the repository goes through an escape function."""

from __future__ import annotations

from ..core.models import Finding, Validation
from ..core.remedies import remedy
from ..core.text import code, md

OWASP_NAMES = {"A": "OWASP Top 10", "API": "OWASP API Top 10", "LLM": "OWASP LLM Top 10", "ASI": "OWASP Agentic Top 10", "CICD": "OWASP CI/CD Top 10"}


def standards(item: Finding) -> str:
    out = [ref for ref in item.owasp]
    if item.asvs:
        out.append("ASVS 5.0.0: " + ", ".join(item.asvs))
    return ", ".join(out) or "none that fits"


def card(item: Finding) -> str:
    place = f"{item.file}:{item.line}" + (f"-{item.end_line}" if item.end_line > item.line else "")
    rows = [
        f"### {item.id}: {md(item.title)}", "",
        "| | |", "|---|---|",
        f"| Severity | {item.severity.value} |", f"| Confidence | {item.confidence.value} |", f"| Validation | {item.validation.value} |", f"| Domain | {item.domain.value} |", f"| CWE | {md(item.cwe)} (list version {item.cwe_version}) |", f"| Standards | {md(standards(item))} |",
        f"| File | {code(place, 400)} |", f"| Symbol | {code(item.symbol) if item.symbol else 'not inside a named function'} |", f"| Endpoint | {code(item.route) if item.route else 'none known'} |", f"| Affected component | {md(str(item.extra.get('purl') or item.file), 300)} |",
    ]
    if item.cvss_score is not None:
        rows.append(f"| CVSS (from the advisory) | {item.cvss_score} {code(item.cvss_vector, 200)} |")
    if item.epss is not None:
        rows.append(f"| EPSS | {item.epss:.3f} on {item.epss_date} |")
    if item.kev:
        rows.append("| Known to be exploited | yes, on the CISA list |")
    choice = item.extra.get("disposition")
    if choice:
        rows.append(f"| Decision | {md(choice['status'])} by {md(choice['owner'])}, until {md(choice['expires'])}: {md(choice['reason'], 500)} |")
    rows += ["", "**What was found**", "", md(item.summary), "", f"**Exact breakpoint** {code(place, 400)}", ""]
    if item.code:
        rows += [code(item.code), ""]
    rows += [md(item.missing_control), "", "**Attacker entry point and prerequisites**", "", f"{md(item.entry_point)} {md(item.prerequisites)}", "", "**How it could be exploited**", "", md(item.exploitation), ""]
    if item.trace:
        rows += [f"{n}. {code(f'{t.file}:{t.line}', 300)} {md(t.note)}" + (f": {code(t.code, 200)}" if t.code else "") for n, t in enumerate(item.trace, 1)] + [""]
    if flaws := item.extra.get("advisories"):
        rows += _advisories(flaws)
    if routes := item.extra.get("routes"):
        rows += ["Routes: " + ", ".join(code(r, 120) for r in routes[:40]), ""]
    if places := item.extra.get("places"):
        rows += ["Places: " + ", ".join(code(p, 200) for p in places[:40]) + (f" and {len(places) - 40} more in findings.json" if len(places) > 40 else ""), ""]
    rows += [
        "**How it was tested**", "", f"{md(item.test_method)} Sources: {', '.join(md(f'{s.engine} ({s.rule})') for s in item.sources)}.", "", "**Expected secure behavior**", "", md(item.expected), "",
        "**Observed behavior and evidence**", "", md(item.observed), "", *[f"- {e.id}: {e.kind}, {md(e.summary)}, SHA-256 {code(e.sha256[:16])}" for e in item.evidence], "",
        "**Potential impact**", "", md(item.impact) + _level(item), "", "**Recommended engineering investigation**", "", md(item.investigate), "", *_fix(item), "**Limitations and next verification**", "", f"{md(item.limitations)} {md(item.benign)}{_next(item)}", "",
    ]
    return "\n".join(rows)


def _fix(item: Finding) -> list[str]:
    advice = remedy(item.rule, item.investigate)
    if advice.steps == (item.investigate,):
        return []
    return ["**How to fix it**", "", *(f"{n}. {md(step)}" for n, step in enumerate(advice.steps, 1)), "", *(["**How to check the fix**", "", md(advice.check), ""] if advice.check else [])]


def _level(item: Finding) -> str:
    """Only says something about the level when it isn't the usual one."""
    _, _, extra = item.severity_rationale.partition(item.impact[1:])
    return md(extra) and f" {md(extra)}"


def _next(item: Finding) -> str:
    if item.validation in (Validation.RUNTIME, Validation.FIXTURE):
        return ""
    return " Next step: confirm it in a test system that you own."


def _advisories(flaws: list[dict]) -> list[str]:
    rows = ["| Advisory | Severity | First fixed version | Summary |", "|---|---|---|---|"]
    for f in flaws[:12]:
        rows.append(f"| {md(f.get('cve') or f['id'])} | {md(f.get('severity', ''))} | {md(f.get('fixed') or 'none listed')} | {md(f.get('summary', ''), 160)} |")
    if len(flaws) > 12:
        rows.append(f"| {len(flaws) - 12} more | | | see findings.json |")
    return [*rows, ""]
