"""Works out which words a pattern can't match without, so that a file without them is skipped in no time.

Most checks look for something rare. Finding a plain word is far cheaper than running a pattern, and the answer stays exact:
when no word can be proven necessary, the pattern simply runs.
"""

from __future__ import annotations

import re
from functools import lru_cache

import re._constants as op
import re._parser as parser

MOST = 48  # more words than this cost as much as the pattern
SHORTEST = 2


@lru_cache(maxsize=2048)
def words(pattern: str, flags: int = 0) -> tuple[tuple[str, ...], bool]:
    """(words of which a match holds at least one, whether to compare without case). No words: nothing could be proven."""
    try:
        tree = parser.parse(pattern, flags)
    except re.error:
        return (), False
    loose = bool(tree.state.flags & re.IGNORECASE) or _loose_inside(tree)
    found = _sequence(tree, loose)
    if not found or len(found) > MOST or min(map(len, found)) < SHORTEST:
        return (), False
    return tuple(sorted(w for w in found if not any(o != w and o in w for o in found))), loose


def possible(pattern: str, flags: int, text: str, folded: str) -> bool:
    """False only when the pattern can't match anywhere in this text."""
    needed, loose = words(pattern, flags)
    if not needed:
        return True
    where = folded if loose else text
    return any(word in where for word in needed)


def _loose_inside(tree) -> bool:
    """`(?i:...)` around a part only. Then everything is compared without case, which can only let more files through."""
    for code, value in tree:
        if code is op.SUBPATTERN and (value[1] & re.IGNORECASE or _loose_inside(value[3])):
            return True
        if code is op.BRANCH and any(map(_loose_inside, value[1])) or code in (op.MAX_REPEAT, op.MIN_REPEAT, op.POSSESSIVE_REPEAT) and _loose_inside(value[2]):
            return True
        if code is op.ATOMIC_GROUP and _loose_inside(value):
            return True
    return False


def _sequence(tree, loose: bool) -> set[str]:
    """The best choice in a row of parts. Each part has to match, so any one of them may stand for the whole."""
    choices, run = [], {""}
    for code, value in tree:
        fixed = _spelled(code, value, loose)
        if fixed and len(fixed) * len(run) <= MOST:
            run = {a + b for a in run for b in fixed}
            continue
        choices += [run, _part(code, value, loose)]
        run = {""}
    choices.append(run)
    return max((c for c in choices if c and "" not in c), key=_worth, default=set())


def _spelled(code, value, loose: bool) -> set[str]:
    """Every text that this part can stand for, when there are only a few: a letter, `[ab]`, `(?:one|two)`."""
    if code is op.LITERAL:
        return {chr(value).casefold() if loose else chr(value)}
    if code is op.IN and len(value) <= 8 and all(kind is op.LITERAL for kind, _ in value):
        return {chr(letter).casefold() if loose else chr(letter) for _, letter in value}
    if code is op.SUBPATTERN:
        return _spelled_row(value[3], loose)
    if code is op.BRANCH:
        rows = [_spelled_row(branch, loose) for branch in value[1]]
        return set().union(*rows) if all(rows) else set()
    return set()


def _spelled_row(tree, loose: bool) -> set[str]:
    out = {""}
    for code, value in tree:
        fixed = _spelled(code, value, loose)
        if not fixed or len(out) * len(fixed) > MOST:
            return set()
        out = {a + b for a in out for b in fixed}
    return out


def _part(code, value, loose: bool) -> set[str]:
    if code is op.SUBPATTERN:
        return _sequence(value[3], loose)
    if code is op.ATOMIC_GROUP:
        return _sequence(value, loose)
    if code in (op.MAX_REPEAT, op.MIN_REPEAT, op.POSSESSIVE_REPEAT):
        return _sequence(value[2], loose) if value[0] > 0 else set()
    if code is op.BRANCH:
        out: set[str] = set()
        for branch in value[1]:
            found = _sequence(branch, loose)
            if not found:
                return set()
            out |= found
        return out
    return set()


def _worth(found: set[str]) -> tuple[bool, int, int]:
    shortest = min(map(len, found))
    return len(found) <= MOST and shortest >= SHORTEST, min(shortest, 8), -len(found)
