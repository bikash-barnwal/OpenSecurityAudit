"""SARIF 2.1.0, for code-review pages and editors."""

from __future__ import annotations

from urllib.parse import quote

from ..core.models import Finding, ScanResult, Severity, Validation
from ..core.remedies import remedy
from ..core.registry import RULES

LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note"}
SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0", Severity.INFO: "0.0"}


def _place(file: str, line: int, end: int = 0, text: str = "") -> dict:
    region: dict = {"startLine": max(line, 1)}
    if end > line:
        region["endLine"] = end
    if text:
        region["snippet"] = {"text": text}
    return {"physicalLocation": {"artifactLocation": {"uri": quote(file, safe="/"), "uriBaseId": "SRCROOT"}, "region": region}}


def _words(text: str) -> str:
    """SARIF viewers turn [text](address) into a link. Names from the audited code must not make one."""
    return text.replace("](", "] (")


def _result(f: Finding, index: dict[str, int]) -> dict:
    out: dict = {
        "ruleId": f.rule, "ruleIndex": index[f.rule], "level": LEVEL[f.severity], "message": {"text": _words(f.summary)}, "locations": [_place(f.file, f.line, f.end_line, f.code)], "partialFingerprints": {"openSecurityAudit/v1": f.fingerprint},
        "properties": {"id": f.id, "confidence": f.confidence.value, "validation": f.validation.value, "severity": f.severity.value, "security-severity": SCORE[f.severity]},
    }
    if f.symbol:
        out["locations"][0]["logicalLocations"] = [{"fullyQualifiedName": f.symbol}]
    if f.trace:
        out["codeFlows"] = [{"threadFlows": [{"locations": [{"location": {**_place(t.file, t.line, text=t.code), "message": {"text": _words(t.note)}}} for t in f.trace]}]}]
    if f.validation in (Validation.FALSE_POSITIVE, Validation.NOT_APPLICABLE):
        out["suppressions"] = [{"kind": "external", "status": "accepted", "justification": f.extra.get("disposition", {}).get("reason", "")}]
    return out


def render(r: ScanResult) -> dict:
    used = sorted({f.rule for f in r.findings})
    rules = [{
        "id": x, "name": "".join(w.capitalize() for w in x.replace(".", "-").split("-")), "shortDescription": {"text": RULES[x].title}, "fullDescription": {"text": RULES[x].impact}, "help": {"text": " ".join(remedy(x, RULES[x].family.investigate).steps)}, "defaultConfiguration": {"level": LEVEL[RULES[x].severity]},
        "properties": {"tags": ["security", RULES[x].domain.value, RULES[x].cwe, *RULES[x].refs], "security-severity": SCORE[RULES[x].severity]},
    } for x in used]
    index = {x: n for n, x in enumerate(used)}
    m = r.metadata
    failed = [{"level": "error", "message": {"text": f}} for f in m.failures]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "OpenSecurityAudit", "version": m.auditor_version, "semanticVersion": m.auditor_version, "rules": rules}}, "automationDetails": {"id": f"opensecurityaudit/{m.scan_id}"}, "columnKind": "unicodeCodePoints",
        "invocations": [{"executionSuccessful": not m.failures, "startTimeUtc": m.started_at.replace("+00:00", "Z"), "endTimeUtc": m.finished_at.replace("+00:00", "Z"), "toolExecutionNotifications": failed}],
        "originalUriBaseIds": {"SRCROOT": {"description": {"text": "The audited folder"}}}, "results": [_result(f, index) for f in r.findings],
    }]}
