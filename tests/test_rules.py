"""Each rule has to find its flawed sample and stay silent on the safe one."""

from __future__ import annotations

from pathlib import Path

import pytest

from opensecurityaudit import settings
from opensecurityaudit.adapters import pins
from opensecurityaudit.bench import measure, wanted
from opensecurityaudit.core.registry import RULES
from opensecurityaudit.core.remedies import REMEDIES
from opensecurityaudit.core.scenarios import HOW

FIXTURES = Path(__file__).parent / "fixtures"
SUITES = sorted(p.name for p in FIXTURES.iterdir())
NEEDS = {"flow": ("semgrep",), "pipelines": ("zizmor",)}


@pytest.mark.parametrize("suite", SUITES)
def test_samples(suite):
    for tool in NEEDS.get(suite, ()):
        if pins.check(tool, tool, settings.lock_file())[0] != "ready":
            pytest.skip(f"{tool} isn't installed in the pinned version")
    score = measure(FIXTURES / suite)
    assert score.not_run == []
    assert score.missed == []
    assert score.false_alarms == []


def test_every_rule_has_both_samples():
    flawed: set[str] = set()
    for suite in SUITES:
        assert (FIXTURES / suite / "secure").is_dir(), f"{suite} has no safe sample"
        flawed |= {rule for _, rule in wanted(FIXTURES / suite / "vulnerable")}
    assert set(RULES) - flawed == {"secret.history"}  # needs a Git history, see test_secrets.py
    assert flawed <= set(RULES)


def test_rule_records_are_complete():
    for rule in RULES.values():
        assert rule.title and rule.impact and rule.cwe.startswith("CWE-") and rule.refs, rule.id
    assert set(HOW) <= set(RULES)


def test_every_remedy_belongs_to_a_rule_and_reads_well():
    assert set(REMEDIES) <= set(RULES)
    for name, advice in REMEDIES.items():
        assert advice.steps and all(isinstance(s, str) and s.endswith((".", ";", ")")) and len(s) > 15 for s in advice.steps), name
