"""The word filter in front of the patterns may only skip files in which the pattern can't match."""

from __future__ import annotations

import ast
import re
from functools import cache
from pathlib import Path

import pytest

import opensecurityaudit
from opensecurityaudit.core.prefilter import possible, words

SOURCE = Path(opensecurityaudit.__file__).parent
SAMPLES = [p.read_text("utf-8", "replace") for p in (Path(__file__).parent / "fixtures").rglob("*") if p.is_file()] + [p.read_text("utf-8") for p in SOURCE.rglob("*.py")]


def patterns() -> list[tuple[str, int]]:
    """Every text in the engine that is a valid pattern, with both kinds of case handling."""
    found = {n.value for p in SOURCE.rglob("*.py") for n in ast.walk(ast.parse(p.read_text("utf-8"))) if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search(r"\\[bswd]|\(\?|\[\^", n.value)}
    out = []
    for text in sorted(found):
        try:
            re.compile(text)
        except re.error:
            continue
        out += [(text, 0), (text, re.I)]
    return out


def test_a_skipped_file_never_holds_a_match():
    checked = 0
    for text in SAMPLES:
        folded = text.casefold()
        for pattern, flags in usable():
            if not possible(pattern, flags, text, folded):
                checked += 1
                assert not re.search(pattern, text[:20_000], flags), (pattern, flags)
    assert checked > 10_000


@cache
def usable() -> list[tuple[str, int]]:
    return [p for p in patterns() if words(*p)[0]]


@pytest.mark.parametrize("pattern, expected", [
    ("password", {"password"}), ("(?:one|two)x", {"onex", "twox"}), (r"\bfoo\s*\(", {"foo"}), ("(?:abc)?", set()), ("abc|", set()), ("ab(?:cd|)", {"ab"}), (r"\w+", set()), ("[ab]cd", {"acd", "bcd"}), ("(?:abc)*def", {"def"}),
])
def test_words(pattern, expected):
    assert set(words(pattern)[0]) == expected


def test_case():
    assert possible("PassWord", re.I, "PASSWORD", "password")
    assert possible("x(?i:abc)", 0, "xABC", "xabc")
    assert not possible("password", 0, "PASSWORD", "password")
