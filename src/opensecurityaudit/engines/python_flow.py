"""Turns raw data-flow hits into findings: joins caller chains and decides the verdict."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from .models import Finding, Severity, TraceStep, Verdict
from .pytaint.engine import Engine, Hit
from .pytaint.indexer import Project, build
from .pytaint.knowledge import INFO
from .pytaint.values import MAX_STEPS, Origin, Step, Taint
from .secrets import short_lines

SEVERITY = {
    "cmd": Severity.CRITICAL, "code": Severity.CRITICAL, "ssti": Severity.CRITICAL, "deser": Severity.CRITICAL,
    "sql": Severity.CRITICAL, "path": Severity.HIGH, "ssrf": Severity.HIGH, "xxe": Severity.HIGH, "ldap": Severity.HIGH,
    "xpath": Severity.HIGH, "nosql": Severity.HIGH, "xss": Severity.MEDIUM, "redirect": Severity.MEDIUM, "regex": Severity.MEDIUM,
}
# For library code: classes where receiving a caller's value unescaped is a flaw in itself.
PARAM_CLASSES = {"cmd", "sql", "code", "ssti"}
RESPONSE_CLASSES = {"cmd", "code", "deser", "ssti"}
MAX_VISITS = 400
SAFE_FILTER = re.compile(r"\{\{-?\s{0,5}([\w.\[\]'\"]{1,120})[^{}]{0,200}?\|\s{0,5}safe\b")
AUTOESCAPE_OFF = re.compile(r"\{%-?\s{0,5}autoescape\s{1,5}(false|off)\s{0,5}-?%\}", re.I)
AUTOESCAPE_END = re.compile(r"\{%-?\s{0,5}endautoescape", re.I)
EXPRESSION = re.compile(r"\{\{-?\s{0,5}(\w{1,100})")


@dataclass(slots=True)
class Resolved:
    origin: Origin
    taint: Taint


def analyse(root: Path, py_files: list[Path], templates: list[Path], budget_s: float = 120.0) -> tuple[list[Finding], Project, Engine]:
    project = build(root, py_files)
    engine = Engine(project, budget_s)
    engine.run()
    findings = [f for hit in engine.hits.values() for f in _to_findings(engine, hit)]
    findings += _template_findings(engine, root, templates)
    return findings, project, engine


def _to_findings(engine: Engine, hit: Hit) -> list[Finding]:
    """One finding per unsafe call. A shared wrapper with several unsafe callers is reported at each caller."""
    if hit.origin.kind == "param" and not hit.taint.embedded:
        spots = []
        for (_, file, line), edge in engine.edges.get((hit.origin.func, hit.origin.index), {}).items():
            taint = Taint(edge.taint.neutral | hit.taint.neutral, _join_steps(edge.taint.steps, hit.taint.steps), edge.taint.embedded, edge.taint.guard or hit.taint.guard)
            if hit.cls in taint.neutral:
                continue
            found = resolve(engine, Hit(hit.cls, file, line, hit.func, hit.api, edge.origin, taint))
            if found is not None and found.origin.kind == "remote":
                spots.append((file, line, found))
        if len({(f, n) for f, n, _ in spots}) > 1:
            return [_to_finding(engine, Hit(hit.cls, file, line, hit.func, hit.api, hit.origin, hit.taint), found) for file, line, found in spots]
    return [_to_finding(engine, hit, resolve(engine, hit))]


def _to_finding(engine: Engine, hit: Hit, found: Resolved | None) -> Finding:
    verdict, why = judge(engine, hit, found)
    taint = found.taint if found else hit.taint
    title, cwe, impact, fix = INFO[hit.cls]
    severity = SEVERITY[hit.cls]
    if verdict is Verdict.LIKELY and severity is Severity.CRITICAL:
        severity = Severity.HIGH
    lines = _lines(engine.p, hit.file)
    return Finding(
        rule=f"py-{hit.cls}", title=title, severity=severity, verdict=verdict, cwe=cwe, file=hit.file, line=hit.line,
        code=_code(lines, hit.line), why=why, impact=impact, fix=fix, trace=_trace(engine.p, taint.steps), engine="python-flow",
    )


def resolve(engine: Engine, hit: Hit) -> Resolved | None:
    """Walks back through callers until outside input is found."""
    if hit.origin.kind != "param":
        return Resolved(hit.origin, hit.taint)
    queue: deque[tuple[Origin, Taint]] = deque([(hit.origin, hit.taint)])
    seen: set[Origin] = {hit.origin}
    best: Resolved | None = None
    for _ in range(MAX_VISITS):
        if not queue:
            break
        origin, taint = queue.popleft()
        for edge in engine.edges.get((origin.func, origin.index), {}).values():
            joined = Taint(
                edge.taint.neutral | taint.neutral, _join_steps(edge.taint.steps, taint.steps),
                "sql" if "sql" in (edge.taint.embedded, taint.embedded) else edge.taint.embedded or taint.embedded,
                edge.taint.guard or taint.guard,
            )
            if hit.cls in joined.neutral:
                continue
            if edge.origin.kind == "param":
                if edge.origin not in seen:
                    seen.add(edge.origin)
                    queue.append((edge.origin, joined))
                continue
            if edge.origin.kind == "remote" and not joined.guard:
                return Resolved(edge.origin, joined)
            if best is None or edge.origin.kind == "remote":
                best = Resolved(edge.origin, joined)
    return best


def _join_steps(first: tuple[Step, ...], second: tuple[Step, ...]) -> tuple[Step, ...]:
    tail = second[1:] if second and second[0].note.startswith("parameter ") else second
    steps = (*first, *tail)
    return steps if len(steps) <= MAX_STEPS else (*steps[: MAX_STEPS // 2], *steps[-MAX_STEPS // 2 :])


def judge(engine: Engine, hit: Hit, found: Resolved | None) -> tuple[Verdict, str]:
    if found is None:
        return _judge_param(engine, hit)
    label = found.origin.label
    if found.origin.kind == "remote":
        if found.taint.guard:
            return Verdict.LIKELY, f"Outside input ({label}) reaches {hit.api}() after {found.taint.guard}. Check that it blocks this attack."
        return Verdict.CONFIRMED, f"Outside input ({label}) reaches {hit.api}() and nothing on the way makes it safe."
    if found.origin.kind == "response" and hit.cls in RESPONSE_CLASSES:
        return Verdict.LIKELY, f"A {label} reaches {hit.api}(). Whoever controls that server, or the network path, controls this value."
    return Verdict.DROPPED, f"The value comes from a {label}, which the person running the program already controls."


def _judge_param(engine: Engine, hit: Hit) -> tuple[Verdict, str]:
    origin = hit.origin
    short = origin.func.rpartition(".")[2]
    if hit.cls not in PARAM_CLASSES:
        return Verdict.DROPPED, f"Only a caller of {short}() can set '{origin.label}', and no outside input was seen reaching it."
    if hit.cls in ("cmd", "sql") and not hit.taint.embedded:
        return Verdict.DROPPED, f"{short}() is a wrapper whose job is to run the text its caller gives it."
    if hit.cls in ("code", "ssti") and not _surprising(engine, hit):
        return Verdict.DROPPED, f"{short}() says in its name or argument that it runs the code or template it is given."
    if not engine.is_public(origin.func):
        caller = _public_caller(engine, hit)
        if caller is None:
            return Verdict.DROPPED, f"{short}() is internal and none of its callers pass outside input."
        origin, short = caller, caller.func.rpartition(".")[2]
    if hit.taint.guard:
        return Verdict.DROPPED, f"'{origin.label}' passes {hit.taint.guard} first and no outside input was seen."
    return Verdict.LIKELY, (
        f"'{origin.label}' of the public function {short}() is placed into {hit.api}() unescaped. "
        "It is exploitable if any caller passes outside input."
    )


def _public_caller(engine: Engine, hit: Hit) -> Origin | None:
    """A public function whose own argument ends up in this internal helper."""
    queue, seen = deque([hit.origin]), {hit.origin}
    for _ in range(MAX_VISITS):
        if not queue:
            return None
        origin = queue.popleft()
        for edge in engine.edges.get((origin.func, origin.index), {}).values():
            if edge.origin.kind != "param" or edge.origin in seen or hit.cls in edge.taint.neutral:
                continue
            if engine.is_public(edge.origin.func):
                return edge.origin
            seen.add(edge.origin)
            queue.append(edge.origin)
    return None


def _surprising(engine: Engine, hit: Hit) -> bool:
    words = f"{hit.origin.func.rpartition('.')[2]} {hit.origin.label}".lower()
    return not re.search(r"eval|exec|code|script|source|template|expr|stmt|statement|compile|cmd|command|render|python|run|func", words)


def _template_findings(engine: Engine, root: Path, templates: list[Path]) -> list[Finding]:
    texts = {t.relative_to(root).as_posix(): short_lines(t.read_text("utf-8", "replace")[:300_000]) for t in templates}
    out: list[Finding] = []
    title, cwe, impact, fix = INFO["xss"]
    seen: set[tuple[str, int]] = set()
    for name, var, origin, taint, file, line, _ in engine.template_vars:
        path = next((p for p in texts if p == name or p.endswith("/" + name)), None)
        if path is None:
            continue
        for at in _unescaped_uses(texts[path], var):
            if (path, at) in seen:
                continue
            seen.add((path, at))
            lines = texts[path].splitlines()
            steps = [*taint.steps, Step(file, line, f"handed to template {name} as '{var}'"), Step(path, at, "printed without escaping")]
            trace = [TraceStep(file=s.file, line=s.line, note=s.note, code=_code(lines if s.file == path else _lines(engine.p, s.file), s.line)) for s in steps]
            out.append(Finding(
                rule="py-template-xss", title=title, severity=Severity.MEDIUM, verdict=Verdict.CONFIRMED, cwe=cwe, file=path, line=at,
                code=_code(lines, at), why=f"Outside input ({origin.label}) is printed by this template with escaping turned off.",
                impact=impact, fix="Remove the |safe filter (or the autoescape-off block) so the template escapes the value.",
                trace=trace, engine="python-flow",
            ))
    return out


def _unescaped_uses(text: str, var: str) -> list[int]:
    spots = [m.start() for m in SAFE_FILTER.finditer(text) if re.split(r"[.\[]", m.group(1))[0] == var]
    at = 0
    while block := AUTOESCAPE_OFF.search(text, at):
        end = AUTOESCAPE_END.search(text, block.end())
        at = end.end() if end else len(text)
        spots += [m.start() for m in EXPRESSION.finditer(text, block.end(), at) if m.group(1) == var]
    return sorted({text.count("\n", 0, s) + 1 for s in spots})


def _trace(project: Project, steps: tuple[Step, ...]) -> list[TraceStep]:
    return [TraceStep(file=s.file, line=s.line, note=s.note, code=_code(_lines(project, s.file), s.line)) for s in steps]


def _lines(project: Project, file: str) -> list[str]:
    cache = project.__dict__.setdefault("_line_cache", {m.path: m.lines for m in project.modules.values()})
    return cache.get(file, [])


def _code(lines: list[str], line: int) -> str:
    return lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""
