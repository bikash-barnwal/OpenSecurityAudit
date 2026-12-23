"""Turns raw hits into findings: joins what several checks saw, adds meaning from the rule list, and gives each one a stable mark."""

from __future__ import annotations

import re
from collections import defaultdict

from .core.models import Confidence, Evidence, Finding, Raw, Severity, Source, Validation
from .core.registry import CWE_VERSION, RULES
from .core.scenarios import HOW
from .core.text import sha

STRENGTH = {Confidence.HIGH: 3, Confidence.MEDIUM: 2, Confidence.LOW: 1}
OWN = "OpenSecurityAudit"


def findings(raws: list[Raw], digests: dict[str, str], when: str) -> tuple[list[Finding], list[Raw]]:
    """Findings in order of urgency, and hits that only a second-opinion scanner saw."""
    groups: dict[tuple, list[Raw]] = defaultdict(list)
    for raw in raws:
        groups[(raw.rule, raw.file, raw.line, raw.key if raw.rule.startswith(("dep.", "secret.")) else "")].append(raw)
    _join_neighbours(groups)
    out, alone = [], []
    for group in groups.values():
        main = max(group, key=lambda r: (not r.extra.get("second_opinion"), STRENGTH[r.confidence or Confidence.LOW], len(r.trace)))
        if main.extra.get("second_opinion"):
            alone.append(main)
            continue
        out.append(_finding(main, group, digests, when))
    out = _unique(out)
    out.sort(key=lambda f: (f.rule != "dep.malicious", f.severity.rank, not f.kev, f.validation is not Validation.STRONG, -STRENGTH[f.confidence], f.rule.startswith("dep."), f.domain, f.file, f.line))
    for index, item in enumerate(out, 1):
        item.id = f"SEC-{index:03d}"
        for number, proof in enumerate(item.evidence, 1):
            proof.id = f"{item.id}-E{number}"
            proof.path = f"evidence/{item.id}/{proof.kind}-{number}.json"
    return out, alone


def _join_neighbours(groups: dict[tuple, list[Raw]]) -> None:
    """Scanners disagree by a line or two about where a call starts."""
    for key in sorted(groups, key=lambda k: (k[0], k[1], k[2])):
        if key not in groups or key[3] or all(not r.extra.get("second_opinion") and r.engine.startswith((OWN, "js", "py", "pattern", "template")) for r in groups[key]):
            continue
        for step in (-1, 1, -2, 2):
            other = (key[0], key[1], key[2] + step, "")
            if other in groups:
                groups[other] += groups.pop(key)
                break
        else:
            if key[0] == "ci.risky-trigger":  # zizmor points at the trigger, the built-in check at the checkout, which is worse
                own = next((k for k in groups if k[0] == "ci.untrusted-checkout" and k[1] == key[1] and any(r.engine != "zizmor" for r in groups[k])), None)
                if own:
                    groups[own] += groups.pop(key)


def _unique(items: list[Finding]) -> list[Finding]:
    """The same line of code twice in one file is two findings, so their marks must differ too."""
    seen: dict[str, int] = defaultdict(int)
    for item in sorted(items, key=lambda f: (f.file, f.line)):
        count = seen[item.fingerprint]
        seen[item.fingerprint] += 1
        if count:
            item.fingerprint = sha(f"{item.fingerprint}#{count}")[:32]
    return items


def fingerprint(raw: Raw) -> str:
    """Doesn't use the line number, so that moved code keeps its mark."""
    where = re.sub(r"\s+", " ", raw.code).strip() if not raw.key else raw.key
    return sha("|".join([raw.rule, raw.file, raw.symbol, where]))[:32]


def _finding(raw: Raw, group: list[Raw], digests: dict[str, str], when: str) -> Finding:
    rule, family = RULES[raw.rule], RULES[raw.rule].family
    engines = {(r.engine, r.engine_rule) for r in group}
    severity = raw.severity or rule.severity
    confidence = raw.confidence or Confidence.MEDIUM
    others = sorted({e for e, _ in engines} - {raw.engine})
    flaws = raw.extra.get("advisories") or []
    vector, score = _score(flaws)
    top = max((f for f in flaws if f.get("epss")), key=lambda f: f["epss"][0], default=None)
    item = Finding(
        fingerprint=fingerprint(raw), rule=raw.rule, title=rule.title + (f": {raw.extra['package']} {raw.extra['version']}" if raw.extra.get("package") else ""), summary=raw.what, domain=rule.domain, subcategory=raw.rule.partition(".")[2], severity=severity, severity_rationale=_why_severity(raw, rule.impact, severity, rule.severity), cvss_vector=vector, cvss_score=score,
        epss=top["epss"][0] if top else None, epss_date=top["epss"][1] if top else "", kev=any(f.get("kev") for f in flaws), confidence=confidence, validation=raw.validation or Validation.POTENTIAL, cwe=raw.cwe or rule.cwe, cwe_version=CWE_VERSION, owasp=list(rule.refs), asvs=list(rule.asvs),
        sources=[Source(engine=e, rule=r) for e, r in sorted(engines)], file=raw.file, line=raw.line, end_line=max(raw.end_line, raw.line), symbol=raw.symbol, route=raw.route, file_digest=digests.get(raw.file, ""), code=raw.code, entry_point=raw.entry or (f"The route {raw.route}." if raw.route else family.entry),
        prerequisites=_needs(raw, family.needs), trace=raw.trace, missing_control=family.control, exploitation=HOW.get(raw.rule, family.how), impact=rule.impact, test_method=family.method + (f". Also reported by {', '.join(others)}" if others else "") + ". The code was read and not run.",
        expected=family.expected, observed=raw.what, investigate=_look(raw, rule.fix or family.investigate), benign=family.benign, limitations=family.limits, first_seen=when, last_seen=when, extra=raw.extra,
    )
    item.evidence = _evidence(item, raw, flaws)
    return item


def _why_severity(raw: Raw, impact: str, severity: Severity, usual: Severity) -> str:
    text = f"{severity.value.capitalize()}, because: {impact[0].lower()}{impact[1:]}"
    if severity is not usual and not raw.rule.startswith("dep."):
        text += f" The usual level for this rule is {usual.value}. It was changed because of what was seen in this place."
    if raw.extra.get("dev"):
        text += " One level lower, because it is a development dependency."
    return text


def _needs(raw: Raw, usual: str) -> str:
    checks = raw.extra.get("route_checks")
    if checks is None or not raw.route:
        return usual
    if checks:
        return f"Whatever this check on {raw.route} asks for: {', '.join(checks)}."
    return f"No login check was seen on {raw.route}, so perhaps only network access."


def _look(raw: Raw, text: str) -> str:
    fixed = raw.extra.get("fixed_in")
    return f"{text} The first version without these flaws is {fixed}." if fixed else text


def _score(flaws: list[dict]) -> tuple[str, float | None]:
    """Only for published advisories. For the project's own code a score would need facts about the deployment."""
    from cvss import CVSS3, CVSS4

    best: tuple[str, float | None] = ("", None)
    for flaw in flaws:
        vector = flaw.get("vector", "")
        try:
            score = float(CVSS4(vector).base_score) if vector.startswith("CVSS:4") else float(CVSS3(vector).scores()[0]) if vector.startswith("CVSS:3") else None
        except Exception:  # the library raises its own types for odd vectors
            continue
        if score is not None and (best[1] is None or score > best[1]):
            best = (vector, score)
    return best


def _evidence(item: Finding, raw: Raw, flaws: list[dict]) -> list[Evidence]:
    out = [Evidence(id="", kind="code", summary=f"{raw.file}:{raw.line}", sha256=sha(raw.code))]
    if raw.trace:
        out.append(Evidence(id="", kind="trace", summary=f"{len(raw.trace)} steps from the input to the call", sha256=sha("".join(f"{t.file}:{t.line}:{t.code}" for t in raw.trace))))
    if flaws:
        out.append(Evidence(id="", kind="advisory", summary=", ".join(f.get("cve") or f["id"] for f in flaws[:8]), sha256=sha("".join(f["id"] for f in flaws))))
    if len(item.sources) > 1:
        out.append(Evidence(id="", kind="scanner", summary=", ".join(f"{s.engine} ({s.rule})" for s in item.sources), sha256=sha("".join(s.engine + s.rule for s in item.sources))))
    return out
