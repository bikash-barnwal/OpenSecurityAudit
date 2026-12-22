"""Says what was really looked at. A domain with nothing found is never presented as proof of safety."""

from __future__ import annotations

from collections import Counter

from .core.models import CoverageRow, CoverageStatus, Domain, Finding, Inventory
from .core.registry import RULES

S = CoverageStatus
# Which steps look at a domain, and what stays outside.
DOMAINS: dict[Domain, tuple[tuple[str, ...], str]] = {
    Domain.AUTHENTICATION: (("Python data flow", "code patterns", "access rules"), "Password policy, multi-factor login and session behaviour at run time are not checked."),
    Domain.AUTHORIZATION: (("Python data flow", "JavaScript data flow", "access rules"), "Business rules can't be known from code. Object ownership needs a test with two accounts."),
    Domain.INJECTION: (("Python data flow", "JavaScript data flow"), "Reflection, generated code and calls into unknown packages are not followed."),
    Domain.API: (("code patterns", "Python data flow", "JavaScript data flow"), "Rate limits and resource limits in gateways are not visible."),
    Domain.CLIENT: (("code patterns", "templates", "JavaScript data flow"), "Pages were not opened in a browser."),
    Domain.PROXY: (("cloud and container files",), "Only nginx files are read. Request smuggling and live cache behaviour are not tested."),
    Domain.INPUT: (("Python data flow", "JavaScript data flow"), "Covered as part of injection. There is no separate check for missing schemas."),
    Domain.SECRETS: (("secrets", "data and AI services"), "Found values were not tried against any service."),
    Domain.DATABASE: (("data and AI services", "code patterns"), "Only what migrations and settings show. The live database was not looked at."),
    Domain.FILES: (("Python data flow", "JavaScript data flow", "code patterns"), "File type checks at run time are not tested."),
    Domain.CRYPTO: (("code patterns", "Python data flow"), "Key handling and random quality at run time are not checked."),
    Domain.SUPPLY_CHAIN: (("known flaws in packages", "package hygiene"), "Images and system packages are not scanned. Release signatures are not verified."),
    Domain.MALWARE: (("malware signs",), "Signs only. No clean result can be promised for hostile code."),
    Domain.INFRASTRUCTURE: (("cloud and container files",), "Helm templates and Terraform modules are not expanded. The live cloud was not looked at."),
    Domain.CICD: (("pipelines",), "GitHub Actions and GitLab only. Organisation settings are not visible."),
    Domain.LOGIC: (("data and AI services", "access rules"), "Leads only. Needs a person who knows the business rules."),
    Domain.FAIL_OPEN: (("code patterns",), "Python and JavaScript only."),
    Domain.AI: (("data and AI services", "JavaScript data flow", "Python data flow"), "Prompt injection was not tried against a live model."),
    Domain.NATIVE: (("code patterns",), "Pattern checks only. No memory-safety analysis, fuzzing or sanitizer."),
    Domain.MOBILE_DESKTOP: (("cloud and container files", "code patterns"), "Manifest and Electron settings only. App packages are not opened."),
    Domain.LOGGING: (("code patterns", "Python data flow"), "Retention, access and alerting are not visible."),
    Domain.SUPPRESSION: (("suppressions",), ""),
    Domain.WORKSPACE: (("workspace files",), "Settings in a developer's own home folder are not visible."),
}
FULL = {"Python", "JavaScript", "TypeScript"}
FLOW = {"Go", "Java", "PHP", "Ruby", "C#"}
PATTERNS = {"Kotlin", "Rust", "Swift", "Scala", "C", "C++", "Vue", "Svelte", "HTML"}
FILES = {"Shell", "SQL", "Terraform", "Firebase rules", "PowerShell"}
NEEDS = {Domain.NATIVE: {"C", "C++", "Rust"}}


def rows(stages: list[CoverageRow], found: list[Finding], inventory: Inventory, languages: dict[str, dict], chosen: list[str]) -> list[CoverageRow]:
    by_name = {r.name: r for r in stages if r.kind == "stage"}
    counts = Counter(f.domain for f in found)
    rules = Counter(r.domain for r in RULES.values())
    engine = next((r for r in stages if r.kind == "adapter" and r.name in ("semgrep", "opengrep")), None)
    return [_domain(d, by_name, counts[d], rules[d], languages, chosen) for d in Domain] + [_language(n, info, by_name, engine) for n, info in languages.items()] + stages


def _domain(domain: Domain, by_name: dict[str, CoverageRow], count: int, rules: int, languages: dict[str, dict], chosen: list[str]) -> CoverageRow:
    steps, limits = DOMAINS[domain]
    if chosen and domain.value not in chosen:
        return CoverageRow(kind="domain", name=domain.value, status=S.SKIPPED, explanation="Not in the chosen categories.", rules=rules)
    need = NEEDS.get(domain)
    if need and not need & languages.keys():
        return CoverageRow(kind="domain", name=domain.value, status=S.NOT_RUN, explanation=f"No {', '.join(sorted(need))} code.", rules=rules)
    states = [by_name[s] for s in steps if s in by_name]
    broken = [s for s in states if s.status in (S.FAILED, S.TIMED_OUT)]
    missing = [s for s in states if s.status in (S.NOT_RUN, S.SKIPPED) and "No " not in s.explanation[:3]]
    if broken and len(broken) == len(states):
        return CoverageRow(kind="domain", name=domain.value, status=broken[0].status, explanation=broken[0].explanation, rules=rules)
    if missing and len(missing) == len(states):
        return CoverageRow(kind="domain", name=domain.value, status=missing[0].status, explanation=missing[0].explanation, rules=rules)
    if broken or missing:
        return CoverageRow(kind="domain", name=domain.value, status=S.PARTIAL, explanation=f"Without: {', '.join(s.name for s in broken + missing)}. {limits}", rules=rules)
    return CoverageRow(kind="domain", name=domain.value, status=S.FINDINGS if count else S.CLEAN, explanation=limits, rules=rules)


def _language(name: str, info: dict, by_name: dict[str, CoverageRow], engine: CoverageRow | None) -> CoverageRow:
    row, left = _depth(name, info, by_name, engine), info["files"] - info["own"]
    if left and row.status is not S.UNSUPPORTED:
        row.explanation += f" {left} of {info['files']} files look like tests, samples or copied libraries, so only secrets, malware signs and settings were checked there."
        if not info["own"]:
            row.status, row.explanation = S.EXCLUDED, f"All {left} files look like tests, samples or copied libraries. Only secrets, malware signs and settings were checked."
    return row


def _depth(name: str, info: dict, by_name: dict[str, CoverageRow], engine: CoverageRow | None) -> CoverageRow:
    files = info["own"]
    if name in FULL:
        step = by_name.get("Python data flow" if name == "Python" else "JavaScript data flow")
        if step is None or step.status in (S.FAILED, S.TIMED_OUT, S.NOT_RUN, S.SKIPPED):
            return CoverageRow(kind="language", name=name, status=S.PARTIAL, explanation=f"Pattern checks only. {step.explanation if step else 'Data flow was left out by the profile.'}", files=files)
        return CoverageRow(kind="language", name=name, status=S.CLEAN if step.status is S.CLEAN else S.FINDINGS, explanation="Data flow across files, routes and access checks.", files=files)
    if name in FLOW:
        if engine and engine.status not in (S.FAILED, S.TIMED_OUT, S.SKIPPED):
            return CoverageRow(kind="language", name=name, status=S.PARTIAL, explanation="Data flow inside single functions, and pattern checks. No route or access-control map.", files=files)
        return CoverageRow(kind="language", name=name, status=S.PARTIAL, explanation="Pattern checks only. Install semgrep to add data flow for this language.", files=files)
    if name in PATTERNS:
        return CoverageRow(kind="language", name=name, status=S.PARTIAL, explanation="Pattern checks only. Data flow isn't followed.", files=files)
    if name in FILES:
        return CoverageRow(kind="language", name=name, status=S.PARTIAL, explanation="Checked for settings, secrets and malware signs.", files=files)
    return CoverageRow(kind="language", name=name, status=S.UNSUPPORTED, explanation="Only the secret, malware and package checks read these files.", files=files)
