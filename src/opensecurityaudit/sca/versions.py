"""Compares versions the way each package system does."""

from __future__ import annotations

import re
from itertools import zip_longest

from packaging.version import InvalidVersion, Version

MAVEN = {"alpha": -5, "a": -5, "beta": -4, "b": -4, "milestone": -3, "m": -3, "rc": -2, "cr": -2, "snapshot": -1, "": 0, "ga": 0, "final": 0, "release": 0, "sp": 1}


def key(ecosystem: str, version: str):
    """A sortable key, or None when the text isn't a version."""
    version = version.strip()
    if ecosystem == "PyPI":
        try:
            return Version(version)
        except InvalidVersion:
            return None
    if ecosystem == "Maven":
        return _maven(version)
    if ecosystem == "RubyGems":
        return _ruby(version)
    return _semver(version)


def _semver(version: str):
    m = re.match(r"^[vV=]?(\d+(?:\.\d+)*)(?:[-.]?([0-9A-Za-z][0-9A-Za-z.-]*))?(?:\+.*)?$", version)
    if not m:
        return None
    numbers = tuple(int(n) for n in m.group(1).split("."))
    numbers = (*numbers, *([0] * (4 - len(numbers))))[:6]
    if not m.group(2):
        return numbers, (1,)
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"[.-]", m.group(2)))
    return numbers, (0, *parts)


def _ruby(version: str):
    parts = re.findall(r"\d+|[a-z]+", version.lower())
    if not parts:
        return None
    split = next((n for n, p in enumerate(parts) if not p.isdigit()), len(parts))  # Ruby drops ending zeros on both sides of the first letter
    out: tuple = ()
    for half in (parts[:split], parts[split:]):
        while half and half[-1].isdigit() and int(half[-1]) == 0:
            half = half[:-1]
        out += tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in half)
    return (*out, (1, 0, ""))


class _Maven(tuple):
    def __lt__(self, other) -> bool:
        for a, b in zip_longest(self, other, fillvalue=(1, 0)):
            if a != b:
                return a < b
        return False

    def __le__(self, other) -> bool:
        return not other < self

    def __gt__(self, other) -> bool:
        return other < self

    def __ge__(self, other) -> bool:
        return not self < other


def _maven(version: str):
    parts = re.findall(r"\d+|[a-z]+", version.lower())
    return _Maven((1, int(p)) if p.isdigit() else (0 if MAVEN.get(p, 2) < 0 else 1, MAVEN.get(p, 0)) for p in parts) if parts else None


def affected(ecosystem: str, version: str, ranges: list[list[dict[str, str]]], exact: list[str]) -> tuple[bool, str]:
    """Whether the version is in one of the ranges, and the first version that fixes it."""
    if version in exact:
        return True, _first_fix(ecosystem, version, ranges)
    mine = key(ecosystem, version)
    if mine is None:
        return False, ""
    for events in ranges:
        inside = False
        for event in events:
            if "introduced" in event:
                start = key(ecosystem, event["introduced"]) if event["introduced"] != "0" else None
                if event["introduced"] == "0" or start is not None and not mine < start:
                    inside = True
            elif "fixed" in event:
                end = key(ecosystem, event["fixed"])
                if end is not None and not mine < end:
                    inside = False
                elif inside:
                    return True, event["fixed"]
            elif "last_affected" in event:
                end = key(ecosystem, event["last_affected"])
                if end is not None and end < mine:
                    inside = False
                elif inside:
                    return True, ""
        if inside:
            return True, ""
    return False, ""


def _first_fix(ecosystem: str, version: str, ranges: list[list[dict[str, str]]]) -> str:
    mine = key(ecosystem, version)
    fixes = [e["fixed"] for events in ranges for e in events if "fixed" in e]
    later = [f for f in fixes if mine is not None and (k := key(ecosystem, f)) is not None and mine < k]
    return min(later, key=lambda f: key(ecosystem, f)) if later and ecosystem != "Maven" else later[0] if later else ""


def highest(ecosystem: str, versions: list[str]) -> str:
    best = ""
    for v in versions:
        k = key(ecosystem, v)
        if k is not None and (not best or key(ecosystem, best) < k):
            best = v
    return best
