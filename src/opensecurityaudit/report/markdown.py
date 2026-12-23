"""The report for people, in twelve fixed sections."""

from __future__ import annotations

from collections import Counter, defaultdict

from ..core.models import CoverageStatus, Domain, Finding, ScanResult, Severity, Validation
from ..core.text import code, md, mermaid
from .cards import card, standards

MAX_CARDS = 400
SET_ASIDE = (Validation.FALSE_POSITIVE, Validation.NOT_APPLICABLE)


def render(r: ScanResult) -> str:
    parts = [_top(r), _meta(r), _summary(r), _inventory(r), _coverage(r), _paths(r), _index(r), _cards(r), _supply(r), _malware(r), _runtime(r), _manual(r), _roadmap(r)]
    return "\n".join(parts).rstrip() + "\n"


def _top(r: ScanResult) -> str:
    return "\n".join(["# Security audit report", "", f"Target {code(r.metadata.target, 400)}, scan {code(r.metadata.scan_id)}", "", "> This is an audit only. Nothing in the audited folder was changed and none of its code was run. A report with no findings doesn't prove that the software is safe.", "", "Short on time? FIX-FIRST.md is one page with the most urgent work, and what to do about it.", ""])


def _table(rows: list[tuple[str, str]]) -> list[str]:
    return ["| | |", "|---|---|", *(f"| {k} | {v} |" for k, v in rows), ""]


def _meta(r: ScanResult) -> str:
    m = r.metadata
    sandbox = m.sandbox
    layers = ", ".join(sandbox.get("layers", {})) or "none"
    db = m.advisories
    flaws = f"built {md(str(db.get('built_at', '')))}, newest advisory {md(str(db.get('newest_advisory', '')))}, {md(str(db.get('age_days', '?')))} days old" + (" (**older than a week, run db-update**)" if db.get("stale") else "") if db.get("available") else md(db.get("note", "not available"))
    out = ["## 1. Audit Metadata, Authorization Scope, and Reproducibility", ""]
    out += _table([
        ("Scan id", code(m.scan_id)), ("Auditor", f"OpenSecurityAudit {m.auditor_version}, record format {m.schema_version}"), ("Started and finished", f"{m.started_at} to {m.finished_at} ({m.seconds} seconds)"), ("Profile", m.profile), ("Commit", code(m.revision) if m.revision else "not a Git checkout"), ("Git history", md(m.git_history)),
        ("Rules", f"{m.ruleset_rules} rules, version {code(m.ruleset_version)}"), ("Advisory copy", flaws), ("Sandbox", f"{sandbox.get('level', 'unknown')}: {md(layers)}"), ("Network during the code audit", "blocked, and the block was tested" if sandbox.get("network_blocked") else "**not blocked**"), ("Digest of the folder before", code(m.tree_digest)), ("Digest of the folder after", code(m.tree_digest_after)),
        ("Folder unchanged", {True: "yes", False: "**no**", None: "not checked"}[m.target_unchanged]), ("Machine", md(m.platform)), ("Permission for live tests", f"scope file {code(r.runtime.scope_hash[:16])}" if r.runtime.executed else "none given, and none needed: no request was sent to any system"),
    ])
    out += ["Scanners:", ""] + [f"- {md(f'{t["name"]} {t["version"]}'.strip())}: {md(t['state'])}, {md(t['note'], 300)}" for t in m.tools] + ["", "Standards used: " + ", ".join(f"{k} {v}" for k, v in m.standards.items()) + ".", ""]
    if m.failures:
        out += ["**This audit is not complete:**", ""] + [f"- {md(f, 400)}" for f in m.failures] + [""]
    return "\n".join(out)


def _live(r: ScanResult) -> list[Finding]:
    return [f for f in r.findings if f.validation not in SET_ASIDE]


def posture(r: ScanResult) -> str:
    live = _live(r)
    strong = [f for f in live if f.validation in (Validation.STRONG, Validation.RUNTIME, Validation.FIXTURE) and f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if any(f.kev or f.severity is Severity.CRITICAL for f in strong):
        return "Act now: at least one critical weakness has strong evidence."
    if strong:
        return "High risk: serious weaknesses with strong evidence."
    if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in live):
        return "Needs review: serious weaknesses are possible and not yet confirmed."
    return "No serious weakness was found by these checks. That isn't proof of safety, see section 4." if not r.metadata.failures else "Unclear: parts of the audit failed, see section 1."


def _summary(r: ScanResult) -> str:
    live = _live(r)
    by = Counter((f.severity, "strong" if f.validation in (Validation.STRONG, Validation.RUNTIME, Validation.FIXTURE) else "possible") for f in live)
    out = ["## 2. Executive Summary and Risk Posture", "", f"**{posture(r)}**", "", "| Severity | Strong evidence | Possible, needs a look | Total |", "|---|---|---|---|"]
    out += [f"| {s.value} | {by[(s, 'strong')]} | {by[(s, 'possible')]} | {by[(s, 'strong')] + by[(s, 'possible')]} |" for s in Severity]
    out += ["", "Severity says how bad it would be. Confidence says how sure the audit is. They are separate on purpose.", ""]
    if live:
        out += ["Most urgent:", ""] + [f"{n}. {f.id} {md(f.title)} in {code(f'{f.file}:{f.line}', 300)}: {md(f.summary, 260)}" for n, f in enumerate(live[:5], 1)] + [""]
    if hidden := r.metadata.options.get("hidden_by_filter"):
        out += [f"{hidden} findings are left out by the chosen categories or severity.", ""]
    return "\n".join(out)


def _inventory(r: ScanResult) -> str:
    i = r.inventory
    out = ["## 3. Repository Inventory, Architecture, and Trust Boundaries", ""]
    out += _table([
        ("Files read", f"{i.files_total}, {i.bytes_total / 1_000_000:.1f} MB"), ("Languages", md(", ".join(f"{k} ({v})" for k, v in i.languages.items())) or "none"), ("Frameworks", md(", ".join(i.frameworks)) or "none recognised"), ("Package managers", md(", ".join(i.package_managers)) or "none"),
        ("Packages", str(len(r.components))), ("Data stores", md(", ".join(i.data_stores)) or "none recognised"), ("AI", md(", ".join(i.ai)) or "none recognised"), ("Outside services", md(", ".join(i.external_services)) or "none recognised"), ("HTTP routes", str(len(i.routes))),
    ])
    for name, files in i.artefacts.items():
        out.append(f"- {md(name)}: {', '.join(code(f, 200) for f in files[:8])}" + (f" and {len(files) - 8} more" if len(files) > 8 else ""))
    out += ["", "Trust boundaries that the files show:", "", "```mermaid", "flowchart LR", '  U["Visitors"]', f'  A["Application: {mermaid(", ".join(i.frameworks[:3]) or "code")}"]', "  U -->|" + f"{len(i.routes)} routes" + "| A"]
    out += [f'  A --> D{n}[("{mermaid(name)}")]' for n, name in enumerate(i.data_stores[:5])] + [f'  A --> S{n}["{mermaid(name)}"]' for n, name in enumerate((i.external_services + i.ai)[:6])] + ["```", ""]
    if i.routes:
        bare = [x for x in i.routes if not x.auth]
        out += [f"{len(i.routes) - len(bare)} of {len(i.routes)} routes have a check that this audit recognises. Routes without one:", ""] + [f"- {code(x.label, 200)} in {code(f'{x.file}:{x.line}', 300)}" for x in bare[:30]] + ([f"- and {len(bare) - 30} more in security-graph.json"] if len(bare) > 30 else []) + [""]
    out += [f"- Fact: {md(x, 500)}" for x in i.facts] + [f"- Link: {code(x, 300)}" for x in i.symlinks[:20]] + ["- Assumption: every route can be reached from outside, unless a file shows otherwise.", ""]
    return "\n".join(out)


def _coverage(r: ScanResult) -> str:
    out = ["## 4. Security Coverage and Suppression Audit", "", "\"CompletedNoFindings\" means that these checks saw nothing. It doesn't mean that nothing is there.", ""]
    for kind, title in (("domain", "Security domains"), ("language", "Languages"), ("adapter", "Outside scanners"), ("stage", "Steps of this audit")):
        rows = [c for c in r.coverage if c.kind == kind]
        if rows:
            out += [f"### {title}", "", "| Name | Status | What this means |", "|---|---|---|"] + [f"| {md(c.name)} | {c.status.value} | {md(c.explanation, 500)} |" for c in rows] + [""]
    out += ["### Suppressions in the repository", ""]
    if not r.suppressions:
        return "\n".join([*out, "None found.", ""])
    out += [f"{len(r.suppressions)} places tell a scanner to look away. This audit obeyed none of them.", "", "| Place | Tool | Hides |", "|---|---|---|"]
    out += [f"| {code(f'{s.file}:{s.line}', 300)} | {md(s.tool)} | {md(s.affects)} |" for s in r.suppressions[:60]]
    return "\n".join([*out, *([f"| {len(r.suppressions) - 60} more | | see suppression-inventory.json |"] if len(r.suppressions) > 60 else []), ""])


def _paths(r: ScanResult) -> str:
    out = ["## 5. Attack-Path Analysis", ""]
    if not r.paths:
        return "\n".join([*out, "No path from an outside entry point to a real effect could be put together from these findings.", ""])
    labels = {n.id: n for n in r.nodes}
    out += [f"{len(r.paths)} paths. None of them was carried out, unless it says so. Each lists what has to be true.", ""]
    for p in r.paths:
        out += [f"### {p.id}: {md(p.title)}", "", "```mermaid", "flowchart LR"]
        for n, node in enumerate(p.nodes):
            label = labels[node].label if node in labels else node
            out.append(f'  N{n}["{mermaid(label, 80)}"]')
        out += [f"  N{n} -->|{e.provenance.value}| N{n + 1}" for n, e in enumerate(p.edges)] + ["```", ""]
        out += [f"- Findings: {', '.join(p.findings)}", f"- What the attacker needs: {md(p.privilege)}", f"- Effect: {md(p.impact)}", f"- Carried out in a live test: {'yes' if p.demonstrated else 'no'}"] + [f"- Assumption: {md(a, 300)}" for a in p.assumptions] + [""]
    return "\n".join(out)


def _index(r: ScanResult) -> str:
    out = ["## 6. Master Finding Index", ""]
    if not r.findings:
        return "\n".join([*out, "No findings.", ""])
    out += ["| Id | Severity | Confidence | Validation | Finding | Place | CWE | Standards |", "|---|---|---|---|---|---|---|---|"]
    out += [f"| {f.id} | {f.severity.value} | {f.confidence.value} | {f.validation.value} | {md(f.title)} | {code(f'{f.file}:{f.line}', 300)} | {md(f.cwe)} | {md(standards(f))} |" for f in r.findings]
    return "\n".join([*out, ""])


def _cards(r: ScanResult) -> str:
    out = ["## 7. Detailed Finding Records", ""]
    groups: dict[Domain, list[Finding]] = defaultdict(list)
    for f in r.findings[:MAX_CARDS]:
        groups[f.domain].append(f)
    out += [card(f) for f in r.findings[:MAX_CARDS]] or ["No findings.", ""]
    if len(r.findings) > MAX_CARDS:
        out += [f"{len(r.findings) - MAX_CARDS} more findings are only in findings.json, to keep this file readable.", ""]
    return "\n".join(out)


def _supply(r: ScanResult) -> str:
    db = r.metadata.advisories
    out = ["## 8. Dependency, Supply-Chain, and Cryptography Summary", ""]
    eco = Counter(c.ecosystem for c in r.components)
    out += [f"{len(r.components)} packages: {md(', '.join(f'{k} {v}' for k, v in eco.most_common())) or 'none with a fixed version'}.", ""]
    if not db.get("available"):
        out += [f"**{md(db.get('note', ''))}**", ""]
    packages = [f for f in r.findings if f.rule.startswith("dep.known") or f.rule == "dep.malicious"]
    if packages:
        out += ["| Package | Severity | Flaws | Exploited in the wild | Imported by this project's code | First version without them |", "|---|---|---|---|---|---|"]
        out += [f"| {md(f.extra['package'])} {md(f.extra['version'])} | {f.severity.value} | {len(f.extra['advisories'])} | {'**yes**' if f.kev else 'not known'} | {({True: 'yes', False: 'not seen', None: 'unknown'})[f.extra.get('imported')]} | {md(f.extra.get('fixed_in') or 'none listed')} |" for f in packages[:150]] + [""]
    other = [f for f in r.findings if f.domain in (Domain.SUPPLY_CHAIN, Domain.CRYPTO, Domain.CICD) and f not in packages]
    out += [f"- {f.id} {md(f.title)}: {code(f'{f.file}:{f.line}', 300)}" for f in other[:80]]
    return "\n".join([*out, "", "The full package list is in sbom.cdx.json (CycloneDX 1.7).", ""])


def _malware(r: ScanResult) -> str:
    rows = [f for f in r.findings if f.domain in (Domain.MALWARE, Domain.WORKSPACE) or f.rule == "dep.malicious"]
    out = ["## 9. Malware and Suspicious-Code Indicators", "", "These are signs, not proof. Nothing was run.", ""]
    out += [f"- {f.id} {md(f.title)}: {code(f'{f.file}:{f.line}', 300)} {md(f.summary, 300)}" for f in rows] or ["No signs were seen. That is not a promise that the code is harmless."]
    return "\n".join([*out, ""])


def _runtime(r: ScanResult) -> str:
    out = ["## 10. Runtime Validation Results", ""]
    if not r.runtime.executed:
        return "\n".join([*out, "Not executed (passive mode).", ""])
    sent = sum(x["decision"] == "sent" for x in r.runtime.gate_log)
    out += [f"Profile {r.runtime.profile}. {sent} requests were sent and {len(r.runtime.gate_log) - sent} were blocked by the scope gate. Every one is listed in evidence/runtime-requests.json.", "", "| Check | Target | Result | Detail |", "|---|---|---|---|"]
    return "\n".join([*out, *(f"| {md(c.name)} | {code(c.target)} | {c.result} | {md(c.detail, 400)} |" for c in r.runtime.checks), ""])


def _manual(r: ScanResult) -> str:
    out = ["## 11. False Positives, Dispositions, and Manual Review Queue", ""]
    marked = [f for f in r.findings if f.extra.get("disposition")]
    out += [f"- {f.id}: {md(f.extra['disposition']['status'])} by {md(f.extra['disposition']['owner'])} until {md(f.extra['disposition']['expires'])}" for f in marked] or ["No earlier decisions were given."]
    out += ["", f"{len(r.ruled_out)} places were looked at and ruled out by the audit itself:", ""] + [f"- {code(f'{x["file"]}:{x["line"]}', 300)} {md(x['rule'])}: {md(x['reason'], 260)}" for x in r.ruled_out[:40]] + ([f"- and {len(r.ruled_out) - 40} more in findings.json"] if len(r.ruled_out) > 40 else [])
    out += ["", "For a person to look at:", ""] + ([f"- {md(q, 400)}" for q in r.review_queue[:80]] or ["- Nothing was put aside."])
    return "\n".join([*out, ""])


def _roadmap(r: ScanResult) -> str:
    live = _live(r)
    strong = {Validation.STRONG, Validation.RUNTIME, Validation.FIXTURE}
    steps = [
        ("First", [f for f in live if f.kev or f.rule in ("dep.malicious", "mal.known-indicator") or f.severity is Severity.CRITICAL and f.validation in strong]),
        ("Next", [f for f in live if f.severity is Severity.HIGH and f.validation in strong and not f.kev]),
        ("Then confirm", [f for f in live if f.severity.rank <= 1 and f.validation not in strong and not f.kev]),
        ("Later", [f for f in live if f.severity.rank >= 2]),
    ]
    out = ["## 12. Prioritized Engineering Investigation Roadmap and Final Assessment", ""]
    seen: set[str] = set()
    for title, items in steps:
        groups: dict[tuple[str, str], list[str]] = defaultdict(list)
        packages = []
        for f in items:
            if f.id not in seen:
                seen.add(f.id)
                if f.rule.startswith("dep.known"):
                    packages.append(f)
                    continue
                groups[(f.title, f.investigate if len(f.investigate) < 200 else f.investigate[:200])].append(f.id)
        if groups or packages:
            upgrades = [f"- Packages with published flaws ({len(packages)}). Check whether the affected feature is used, then plan these versions: " + ", ".join(f"{md(p.extra['package'])} {md(p.extra.get('fixed_in') or '(no fixed version listed)')}" for p in packages[:40]) + (f" and {len(packages) - 40} more, see section 8" if len(packages) > 40 else "") + "."] if packages else []
            out += [f"### {title}", "", *upgrades] + [f"- {md(name)} ({', '.join(ids[:12])}{f' and {len(ids) - 12} more' if len(ids) > 12 else ''}): {md(todo, 240)}" for (name, todo), ids in groups.items()] + [""]
    gaps = [c for c in r.coverage if c.kind == "domain" and c.status not in (CoverageStatus.FINDINGS, CoverageStatus.CLEAN)]
    out += ["### Final assessment", "", posture(r), ""]
    if gaps:
        out += ["Not fully covered: " + ", ".join(f"{md(c.name)} ({c.status.value})" for c in gaps) + ".", ""]
    return "\n".join([*out, "This audit suggests where to look. It proposes no patches, and a person has to decide about each finding.", ""])
