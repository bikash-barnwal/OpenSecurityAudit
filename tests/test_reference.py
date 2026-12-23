"""Shows every change in the findings on the samples, also in rules that a change wasn't meant to touch."""

from __future__ import annotations

import json
import os

import pytest
from conftest import HERE

from opensecurityaudit import settings
from opensecurityaudit.adapters import pins

REFERENCE = HERE / "reference" / "findings.json"


def test_findings_match_the_reference(scan):
    for tool in ("semgrep", "bandit", "zizmor"):
        if pins.check(tool, tool, settings.lock_file())[0] != "ready":
            pytest.skip(f"{tool} isn't installed in the pinned version")
    result, _ = scan(HERE / "fixtures")
    assert result.metadata.failures == []
    assert [r.explanation for r in result.coverage if "weren't followed" in r.explanation] == []
    rows = sorted([f.file, f.line, f.rule, f.severity.value, f.confidence.value, f.validation.value] for f in result.findings)
    if os.environ.get("UPDATE_REFERENCE"):
        REFERENCE.write_text("[\n" + ",\n".join(json.dumps(r) for r in rows) + "\n]\n", "utf-8")
    assert rows == json.loads(REFERENCE.read_text("utf-8"))
