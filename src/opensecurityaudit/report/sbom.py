"""CycloneDX 1.7 package list."""

from __future__ import annotations

import base64
import re
import uuid

from ..core.models import ScanResult

SIZES = {40: "SHA-1", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}


def _hashes(text: str) -> list[dict]:
    if m := re.fullmatch(r"(?:sha(?:1|256|384|512)[:-])?([0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})", text):
        return [{"alg": SIZES[len(m.group(1))], "content": m.group(1)}]
    if m := re.match(r"sha(1|256|384|512)-([A-Za-z0-9+/=]+)", text):
        try:
            digest = base64.b64decode(m.group(2), validate=True).hex()
        except ValueError:
            return []
        return [{"alg": SIZES[len(digest)], "content": digest}] if len(digest) in SIZES else []
    return []


def render(r: ScanResult) -> dict:
    m = r.metadata
    parts: dict[str, dict] = {}
    for c in r.components:
        ref = c.purl
        if ref in parts:
            parts[ref]["properties"].append({"name": "opensecurityaudit:file", "value": c.file})
            continue
        parts[ref] = {"type": "library", "bom-ref": ref, "name": c.name, "version": c.version, "purl": ref, "scope": "optional" if c.dev else "required", "properties": [{"name": "opensecurityaudit:file", "value": c.file}], **({"hashes": h} if (h := _hashes(c.integrity)) else {})}
    flaws = []
    for f in r.findings:
        if not f.rule.startswith(("dep.known", "dep.malicious")):
            continue
        for a in f.extra["advisories"]:
            flaws.append({"id": a.get("cve") or a["id"], "source": {"name": "GitHub Advisory Database" if a["id"].startswith("GHSA") else "OpenSSF malicious packages"}, "description": a.get("summary", ""), "affects": [{"ref": f.extra["purl"]}], **({"recommendation": f"First fixed version: {a['fixed']}"} if a.get("fixed") else {})})
    seen, unique = set(), []
    for v in flaws:
        key = (v["id"], v["affects"][0]["ref"])
        if key not in seen:
            seen.add(key)
            unique.append(v)
    name = m.target.rstrip("/").rpartition("/")[2] or "target"
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, m.scan_id)}", "version": 1,
        "metadata": {"timestamp": m.started_at, "tools": {"components": [{"type": "application", "name": "opensecurityaudit", "version": m.auditor_version}]}, "component": {"type": "application", "name": name, "bom-ref": "audited-project", **({"version": m.revision} if m.revision else {})}},
        "components": [parts[k] for k in sorted(parts)], "vulnerabilities": unique, "compositions": [{"aggregate": "incomplete", "assemblies": ["audited-project"]}],
    }
