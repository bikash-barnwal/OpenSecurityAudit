"""Writes the report folder and checks the machine-readable files against their official schemas before it calls them done."""

from __future__ import annotations

import json
import os
from pathlib import Path

from ..core.models import Finding, ScanResult
from ..core.text import sha
from . import first, markdown, sarif, sbom

DATA = Path(__file__).resolve().parents[1] / "data"


class BadReport(RuntimeError):
    pass


def validate_sarif(data: dict) -> list[str]:
    from jsonschema import Draft7Validator

    return [e.message[:200] for e in Draft7Validator(json.loads((DATA / "sarif-schema-2.1.0.json").read_text("utf-8"))).iter_errors(data)][:5]


def validate_sbom(data: dict) -> list[str]:
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    def load(name: str) -> Resource:
        return Resource.from_contents(json.loads((DATA / name).read_text("utf-8")), default_specification=DRAFT7)

    names = ("spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json", "bom-1.7.schema.json")
    pairs = [(n, load(n)) for n in names]
    registry = Registry().with_resources([*pairs, *((f"http://cyclonedx.org/schema/{n}", r) for n, r in pairs)])
    return [e.message[:200] for e in Draft7Validator(json.loads((DATA / "bom-1.7.schema.json").read_text("utf-8")), registry=registry).iter_errors(data)][:5]


def _save(folder: Path, name: str, content: str) -> None:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def _json(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def write(result: ScanResult, folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=False, mode=0o700)
    proofs = {}
    for item in result.findings:
        for proof in item.evidence:
            proofs[proof.path] = _json(_evidence(item, proof.kind))
            proof.sha256 = sha(proofs[proof.path])  # the digest of the evidence file itself, so that anyone can check it
    report, bom = sarif.render(result), sbom.render(result)
    problems = [f"findings.sarif: {p}" for p in validate_sarif(report)] + [f"sbom.cdx.json: {p}" for p in validate_sbom(bom)]
    if problems:
        result.metadata.failures += problems
    data = result.model_dump(mode="json")
    _save(folder, "OpenSecurityAudit.md", markdown.render(result))
    _save(folder, "FIX-FIRST.md", first.render(result, markdown.posture(result)))
    _save(folder, "findings.json", _json({"schema_version": result.metadata.schema_version, "scan_id": result.metadata.scan_id, "findings": data["findings"], "ruled_out": data["ruled_out"]}))
    _save(folder, "findings.sarif", _json(report))
    _save(folder, "coverage.json", _json(data["coverage"]))
    _save(folder, "sbom.cdx.json", _json(bom))
    _save(folder, "scan-metadata.json", _json(data["metadata"]))
    _save(folder, "suppression-inventory.json", _json(data["suppressions"]))
    _save(folder, "security-graph.json", _json({"nodes": data["nodes"], "edges": data["edges"], "attack_paths": data["paths"], "routes": data["inventory"]["routes"]}))
    for name, content in proofs.items():
        _save(folder, name, content)
    if result.runtime.executed:
        _save(folder, "evidence/runtime-requests.json", _json(data["runtime"]))
    if problems:
        raise BadReport("; ".join(problems))
    return folder


def _evidence(item: Finding, kind: str) -> dict:
    base = {"finding": item.id, "rule": item.rule, "kind": kind}
    if kind == "trace":
        return {**base, "steps": [t.model_dump() for t in item.trace]}
    if kind == "advisory":
        return {**base, "advisories": item.extra.get("advisories", [])}
    if kind == "scanner":
        return {**base, "sources": [s.model_dump() for s in item.sources]}
    if kind == "runtime":
        return {**base, "observed": item.observed}
    return {**base, "file": item.file, "line": item.line, "code": item.code, "file_digest": item.file_digest}
