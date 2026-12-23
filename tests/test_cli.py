"""The commands as a person or a CI job uses them."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner
from conftest import HERE, put

from opensecurityaudit.cli import main
from opensecurityaudit.core.registry import RULES

FIXTURES = HERE / "fixtures"
FILES = {"OpenSecurityAudit.md", "FIX-FIRST.md", "findings.json", "findings.sarif", "coverage.json", "sbom.cdx.json", "scan-metadata.json", "suppression-inventory.json", "security-graph.json"}


@pytest.fixture
def cli(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return lambda *args: CliRunner().invoke(main, [str(a) for a in args])


@pytest.fixture
def shop(tmp_path) -> Path:
    shutil.copytree(FIXTURES / "python/vulnerable", tmp_path / "shop")
    return tmp_path / "shop"


def newest(tmp_path: Path) -> Path:
    return max((tmp_path / "reports").iterdir())


def ids(tmp_path: Path) -> list[str]:
    return [p.name.split("_")[1] for p in sorted((tmp_path / "reports").iterdir())]


def test_scan_writes_every_file(cli, shop, tmp_path):
    answer = cli("scan", "--path", shop)
    assert answer.exit_code == 0, answer.output
    folder = newest(tmp_path)
    assert {p.name for p in folder.iterdir()} >= FILES, sorted(p.name for p in folder.iterdir())
    text = (folder / "OpenSecurityAudit.md").read_text()
    assert [line.split(".")[0] for line in text.splitlines() if line.startswith("## ")] == [f"## {n}" for n in range(1, 13)]
    sarif = json.loads((folder / "findings.sarif").read_text())
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == len(json.loads((folder / "findings.json").read_text())["findings"])
    assert json.loads((folder / "sbom.cdx.json").read_text())["specVersion"] == "1.7"
    assert folder.stat().st_mode & 0o077 == 0


def test_every_piece_of_evidence_exists(cli, shop, tmp_path):
    cli("scan", "--path", shop)
    folder = newest(tmp_path)
    for finding in json.loads((folder / "findings.json").read_text())["findings"]:
        assert finding["evidence"], finding["id"]
        for proof in finding["evidence"]:
            assert hashlib.sha256((folder / proof["path"]).read_bytes()).hexdigest() == proof["sha256"]


def test_exit_codes(cli, shop, tmp_path):
    assert cli("scan", "--path", shop, "--fail-on", "high").exit_code == 1
    shutil.copytree(FIXTURES / "python/secure", tmp_path / "safe")
    assert cli("scan", "--path", tmp_path / "safe", "--fail-on", "low").exit_code == 0
    assert cli("scan", "--path", tmp_path / "missing").exit_code == 3
    assert cli("scan").exit_code == 3 and cli("nonsense").exit_code == 3
    assert cli("scan", "--path", shop, "--output", shop / "out").exit_code == 3
    assert cli("scan", "--path", shop, "--profile", "active-safe").exit_code == 3
    assert cli("scan", "--path", shop, "--profile", "active-safe", "--offline").exit_code == 3


def test_there_is_no_command_that_changes_code(cli):
    assert set(main.commands) == {"version", "doctor", "tools", "db-update", "scan", "report", "compare", "benchmark"}
    assert not any("--fix" in o.opts or "--autofix" in o.opts for c in main.commands.values() for o in c.params)


def test_filters(cli, shop, tmp_path):
    cli("scan", "--path", shop, "--severity", "high")
    data = json.loads((newest(tmp_path) / "findings.json").read_text())
    assert {f["severity"] for f in data["findings"]} <= {"critical", "high"} and json.loads((newest(tmp_path) / "scan-metadata.json").read_text())["options"]["hidden_by_filter"] > 0


@pytest.mark.parametrize("profile", ["fast", "deep"])
def test_other_profiles(cli, shop, tmp_path, profile):
    answer = cli("scan", "--path", shop, "--profile", profile)
    assert answer.exit_code == 0, answer.output
    coverage = json.loads((newest(tmp_path) / "coverage.json").read_text())
    rows = coverage if isinstance(coverage, list) else coverage["coverage"]
    skipped = [r for r in rows if r["status"] == "SkippedByPolicy" and not r["explanation"].startswith("No ")]
    assert bool(skipped) is (profile == "fast")


def test_report_and_compare(cli, shop, tmp_path):
    cli("scan", "--path", shop)
    victim = next(shop.rglob("*.py"))
    victim.unlink()
    put(shop, {"new.py": "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.get('/n')\ndef n():\n    os.system(request.args['n'])\n    return ''\n"})
    cli("scan", "--path", shop, "--output", tmp_path / "later")
    old, new = ids(tmp_path)[0], next((tmp_path / "later").iterdir()).name.split("_")[1]
    assert old in cli("report").output and new in cli("report").output
    assert "Most urgent" in cli("report", "--scan-id", old).output
    assert json.loads(cli("report", "--latest", "--format", "json").output)["metadata"]["scan_id"] == new
    assert "## 12." in cli("report", "--latest", "--format", "markdown").output
    answer = cli("compare", "--base", old, "--head", "latest", "--output", tmp_path / "diff.md")
    assert answer.exit_code == 0 and "new.py" in answer.output and "Not detected in current scan" in answer.output
    assert "doesn't mean fixed" in answer.output
    assert cli("compare", "--base", old, "--head", new, "--output", tmp_path / "diff.md").exit_code == 3
    assert cli("compare", "--base", "nothing", "--head", new).exit_code == 3


def test_a_weaker_scan_proves_nothing(cli, shop, tmp_path):
    cli("scan", "--path", shop)
    cli("scan", "--path", shop, "--severity", "critical", "--output", tmp_path / "later")
    text = cli("compare", "--base", ids(tmp_path)[0], "--head", "latest").output
    assert "Not detected in current scan: 0" in text and "Can't be compared: 0" not in text


def test_decisions(cli, shop, tmp_path):
    cli("scan", "--path", shop)
    worst = [f for f in json.loads((newest(tmp_path) / "findings.json").read_text())["findings"] if f["severity"] in ("critical", "high")]
    rows = "".join(f"  - {{fingerprint: {f['fingerprint']}, status: false-positive, reason: checked by hand, owner: me, expires: {'2020-01-01' if n == 0 else '2099-01-01'}}}\n" for n, f in enumerate(worst))
    (tmp_path / "decisions.yaml").write_text("version: 1\nfindings:\n" + rows)
    answer = cli("scan", "--path", shop, "--dispositions", tmp_path / "decisions.yaml", "--output", tmp_path / "later", "--fail-on", "high")
    assert answer.exit_code == 1  # one decision has ended, so its finding counts again
    data = json.loads((next((tmp_path / "later").iterdir()) / "findings.json").read_text())
    assert sum(f["extra"].get("disposition", {}).get("status") == "false-positive" for f in data["findings"]) == len(worst) - 1
    assert "ended on 2020-01-01" in (next((tmp_path / "later").iterdir()) / "OpenSecurityAudit.md").read_text()
    shutil.copy(tmp_path / "decisions.yaml", shop / "decisions.yaml")
    assert cli("scan", "--path", shop, "--dispositions", shop / "decisions.yaml").exit_code == 3


def test_doctor_tools_version(cli):
    assert "Ready" in cli("doctor").output
    assert f"{len(RULES)} rules" in cli("version").output
    listing = cli("tools").output
    for name in ("semgrep", "bandit", "zizmor", "trivy", "nuclei"):
        assert name in listing.lower()


def test_a_changed_scanner_is_not_used(cli, shop, home, tmp_path):
    lock = home / "engines.lock.json"
    cli("tools", "--pin", "bandit")
    if not lock.exists():
        pytest.skip("bandit isn't installed")
    data = json.loads(lock.read_text())
    text = json.dumps(data)
    digest = next(v for v in json.dumps(data).split('"') if len(v) == 64)
    lock.write_text(text.replace(digest, "0" * 64))
    answer = cli("scan", "--path", shop)
    assert answer.exit_code == 2 and "bandit" in answer.output


def test_an_auditor_inside_the_target_is_explained(cli, shop, monkeypatch):
    monkeypatch.setattr("sys.prefix", str(shop / ".venv"))
    answer = cli("scan", "--path", shop)
    assert answer.exit_code == 3 and "installed inside the audited folder" in answer.output


def test_the_latest_of_two_scans_in_one_second(scan, shop, tmp_path):
    from opensecurityaudit.store import Store

    first, folder = scan(shop, profile="fast")
    second = first.model_copy(deep=True)
    second.metadata.scan_id = "0-saved-later"  # the same start time, and an id that sorts first
    store = Store(tmp_path / "history.db")
    for result in (first, second):
        store.save(result, folder)
    assert store.latest()[0].metadata.scan_id == "0-saved-later"
    assert store.listing()[0][0] == "0-saved-later"
