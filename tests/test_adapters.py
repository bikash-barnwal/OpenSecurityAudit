"""What the auditor makes of answers from other scanners."""

from __future__ import annotations

import pytest
from conftest import put

from opensecurityaudit.adapters import run
from opensecurityaudit.analyzers.common import Context
from opensecurityaudit.core.models import CoverageStatus
from opensecurityaudit.discover import tech, walk

KILLED = {"code": 2, "level": "error", "type": "SemgrepError", "message": "Error while running rules:\n  the engine was killed."}
ONE_FILE = {"code": 3, "level": "warn", "type": "Syntax error", "message": "can't parse", "path": "src/0/f000000.go"}


@pytest.mark.parametrize(("error", "status"), [(KILLED, CoverageStatus.FAILED), (ONE_FILE, CoverageStatus.PARTIAL)])
def test_a_killed_engine_is_a_failure(repo, tmp_path, monkeypatch, error, status):
    put(repo, {"main.go": "package main\n"})
    monkeypatch.setattr(run, "execute", lambda *_: ({"results": [], "errors": [error]}, ""))
    result = run.flow(Context(walk.read(repo), tech.Inventory()), tmp_path / "scratch", 10, "semgrep")
    assert result.status is status
