"""Joins unsafe calls with the request that feeds them and decides how strong the evidence is."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import replace

from ...core.models import Confidence, Raw, Severity, TraceStep, Validation
from .flow import Flow
from .parse import Func
from .values import MAX_STEPS, Hit, Taint

LIBRARY_CLASSES = {"cmd", "sql", "code"}  # reported for exported functions even when no caller is seen
CLASS_RULE = {"system": "ai.input-in-system"}
NAMES = {"cmd": "a shell command", "code": "code that is run", "sql": "SQL text", "nosql": "a NoSQL query", "path": "a file path", "ssrf": "the address of a server-side request", "xss": "page content", "redirect": "a redirect address",
         "ssti": "template source", "deser": "an object loader", "xxe": "an XML parser with entities on", "regex": "a pattern", "proto": "an object key", "massassign": "a record write", "system": "the system prompt"}
MAX_VISITS = 300


def collect(flow: Flow) -> tuple[list[Raw], list[Raw]]:
    """Findings, and what was looked at and ruled out."""
    found: dict[tuple, Raw] = {}
    dropped: list[Raw] = []
    for hit in [h for one in flow.hits.values() for h in spread(flow, one)]:
        taint = resolve(flow, hit)
        raw = _raw(flow, hit, taint or hit.taint)
        verdict = _judge(flow, hit, taint, raw)
        if verdict:
            raw.dropped = verdict
            dropped.append(raw)
            continue
        key = (raw.rule, raw.file, raw.line)
        if key not in found or _strength(raw) > _strength(found[key]):
            found[key] = raw
    return list(found.values()), dropped


def spread(flow: Flow, hit: Hit, depth: int = 0) -> list[Hit]:
    """A shared helper such as runQuery(text) is reported at each caller that builds the unsafe text, not once inside the helper."""
    origin = hit.taint.origin
    if origin.kind != "param" or hit.taint.embedded or depth > 4:
        return [hit]
    made: dict[tuple, Hit] = {}
    for edge in flow.edges.get((origin.func, origin.index), {}).values():
        value = edge.value.get(origin.field) if origin.field else edge.value
        for source in value.all():
            joined = _join(source, hit.taint)
            if hit.cls in joined.neutral:
                continue
            func = flow.funcs_by_id.get(source.origin.func) if source.origin.kind == "param" else None
            made[(edge.file, edge.line, source.origin)] = Hit(hit.cls, edge.file, edge.line, edge.line, hit.call, func, joined)
    built = [h for h in made.values() if h.taint.embedded]
    places = {(h.file, h.line) for h in made.values() if h.taint.origin.kind != "param"}
    if built:
        return [x for h in made.values() for x in (spread(flow, h, depth + 1) if not h.taint.embedded else [h])]
    if len(places) > 1:
        return list(made.values())
    return [hit]


def _strength(raw: Raw) -> int:
    return {Confidence.HIGH: 3, Confidence.MEDIUM: 2, Confidence.LOW: 1}[raw.confidence]


def resolve(flow: Flow, hit: Hit) -> Taint | None:
    """Walks back through callers until a request or a model answer is found."""
    if hit.taint.origin.kind != "param":
        return hit.taint
    queue: deque[Taint] = deque([hit.taint])
    seen = {hit.taint.origin}
    best: Taint | None = None
    for _ in range(MAX_VISITS):
        if not queue:
            break
        taint = queue.popleft()
        origin = taint.origin
        for edge in flow.edges.get((origin.func, origin.index), {}).values():
            value = edge.value.get(origin.field) if origin.field else edge.value
            for source in value.all():
                joined = _join(source, taint)
                if hit.cls in joined.neutral or hit.cls == "ssrf" and flow.fixed_host(joined) or hit.cls == "redirect" and flow.stays_here(joined):
                    continue
                if hit.cls == "nosql" and not (joined.whole or taint.origin.field or taint.origin.label):
                    continue
                if joined.origin.kind == "param":
                    if joined.origin not in seen:
                        seen.add(joined.origin)
                        queue.append(joined)
                elif not joined.unseen and not joined.guard:
                    return joined
                else:
                    best = best or joined
    return best


def _join(first: Taint, second: Taint) -> Taint:
    tail = second.steps[1:] if second.steps and second.steps[0][2].startswith("parameter ") else second.steps
    steps = (*first.steps, *tail)
    if len(steps) > MAX_STEPS:
        steps = (*steps[: MAX_STEPS // 2], *steps[-MAX_STEPS // 2 :])
    prefix = second.prefix if second.prefix is not None else first.prefix
    return replace(first, steps=steps, neutral=first.neutral | second.neutral, unseen=first.unseen or second.unseen, guard=first.guard or second.guard, embedded=second.embedded or first.embedded, prefix=prefix, whole=first.whole and not second.origin.field)


def _judge(flow: Flow, hit: Hit, taint: Taint | None, raw: Raw) -> str:
    """Sets confidence and state on the record. Returns a reason when it is ruled out."""
    if taint is None:
        func: Func | None = flow.funcs_by_id.get(hit.taint.origin.func)
        name = func.name if func else "the function"
        if hit.cls not in LIBRARY_CLASSES or not func or not func.exported or func.module.use_client:
            return f"Only a caller of {name or 'this function'}() sets '{hit.taint.origin.label}', and no outside input was seen reaching it."
        if not hit.taint.embedded:
            return f"{name}() runs the text that its caller gives it. No outside input was seen reaching it."
        raw.confidence, raw.validation = Confidence.LOW, Validation.POTENTIAL
        raw.what = f"'{hit.taint.origin.label}' of the exported function {name}() is joined into {NAMES[hit.cls]} without escaping. It is unsafe if any caller passes outside input."
        raw.entry = f"The argument '{hit.taint.origin.label}' of {name}(). No caller with outside input was seen."
        return ""
    source = taint.origin.label
    verb = "The answer of an AI model" if taint.origin.kind == "model" else f"Outside input ({source})"
    raw.entry = source
    if hit.cls == "regex" and taint.guard:
        return "The pattern is checked first."
    if hit.cls == "massassign":
        raw.confidence, raw.validation = Confidence.MEDIUM, Validation.POTENTIAL
        raw.what = f"{verb} is written to the record as a whole by {hit.call}(), so the caller picks the fields."
    elif hit.cls == "nosql":
        raw.confidence, raw.validation = Confidence.MEDIUM, Validation.POTENTIAL
        raw.what = f"{verb} is used in {hit.call}() without a type check, so an object such as {{\"$ne\": null}} may get through."
    elif taint.guard:
        raw.confidence, raw.validation = Confidence.LOW, Validation.POTENTIAL
        raw.what = f"{verb} reaches {hit.call}() as {NAMES[hit.cls]}. On the way there is {taint.guard}, whose effect isn't certain."
    elif taint.unseen:
        raw.confidence, raw.validation = Confidence.MEDIUM, Validation.POTENTIAL
        raw.what = f"{verb} reaches {hit.call}() as {NAMES[hit.cls]}. It passes through {taint.unseen}(), which this audit can't see into."
    else:
        raw.confidence, raw.validation = Confidence.HIGH, Validation.STRONG
        raw.what = f"{verb} reaches {hit.call}() as {NAMES[hit.cls]}, and nothing on the way makes it safe."
    if hit.cls == "ssti" and re.search(r"handlebars|mustache", hit.call, re.I):
        raw.confidence, raw.validation, raw.severity = Confidence.LOW, Validation.POTENTIAL, Severity.MEDIUM
        raw.what = f"{verb} is used as the template in {hit.call}(). These templates run no code by themselves, but the writer can print every value that the template gets, and unescaped HTML."
    if hit.cls in ("system", "regex", "proto") and raw.confidence is Confidence.HIGH:
        raw.confidence, raw.validation = Confidence.MEDIUM, Validation.POTENTIAL
    return ""


def _raw(flow: Flow, hit: Hit, taint: Taint) -> Raw:
    rule = "ai.output-to-sink" if taint.origin.kind == "model" and hit.cls != "system" else CLASS_RULE.get(hit.cls, f"inj.{hit.cls}")
    module = flow.p.modules[hit.file]
    trace = [TraceStep(file=f, line=n, note=re.sub(r"\s+", " ", note)[:160], code=flow.p.modules[f].line(n)) for f, n, note in taint.steps]
    func = hit.func
    symbol = "" if func is None else f"{func.cls}.{func.name}" if func.cls else func.name or f"function at line {func.line}"
    return Raw(rule=rule, file=hit.file, line=hit.line, end_line=min(hit.end_line, hit.line + 30), code=module.line(hit.line), what="", symbol=symbol, trace=trace, engine="js-flow", engine_rule=f"js-{hit.cls}", confidence=Confidence.HIGH)
