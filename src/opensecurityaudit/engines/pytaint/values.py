"""Abstract values used by the Python data-flow engine."""

from __future__ import annotations

from dataclasses import dataclass, field

ALL = frozenset(
    ["cmd", "code", "sql", "path", "ssrf", "xss", "ssti", "deser", "redirect", "ldap", "xpath", "nosql", "xxe", "regex"]
)
UNSET = object()
CLEAN_PREFIX = "\x00"  # string starts with a server-controlled, non-literal value
MAX_ORIGINS = 8
MAX_STEPS = 14


@dataclass(frozen=True, slots=True)
class Step:
    file: str
    line: int
    note: str


@dataclass(frozen=True, slots=True)
class Origin:
    """Where a value came from. kind: remote | response | cli | param."""

    kind: str
    label: str
    file: str
    line: int
    func: str = ""
    index: int = -1


@dataclass(frozen=True, slots=True)
class Taint:
    neutral: frozenset[str] = frozenset()  # classes this value was made safe for
    steps: tuple[Step, ...] = ()
    embedded: str = ""  # joined into a larger string: "sql" when that text reads as SQL, else "text"
    guard: str = ""  # name of an unrecognised validation call seen on the way

    def add(self, step: Step) -> Taint:
        if self.steps and self.steps[-1].file == step.file and self.steps[-1].line == step.line:
            return self
        if len(self.steps) >= MAX_STEPS:
            return self
        return Taint(self.neutral, (*self.steps, step), self.embedded, self.guard)


TaintMap = dict[Origin, Taint]


@dataclass(slots=True)
class V:
    taint: TaintMap = field(default_factory=dict)
    const: object = UNSET
    fields: dict | None = None  # known elements of a literal dict / list / object
    typ: str = ""
    prefix: str | None = None  # known literal start of a string
    ref: str = ""  # dotted name when the value is an importable thing

    def all_taint(self, depth: int = 0) -> TaintMap:
        if not self.fields or depth > 4:
            return self.taint
        out = dict(self.taint)
        for child in self.fields.values():
            merge_taint(out, child.all_taint(depth + 1))
        return out

    def head(self) -> str | None:
        if isinstance(self.const, str):
            return self.const
        if self.prefix is not None:
            return self.prefix
        return None if self.taint else CLEAN_PREFIX


def merge_taint(into: TaintMap, other: TaintMap) -> None:
    for origin, taint in other.items():
        have = into.get(origin)
        if have is None:
            if len(into) < MAX_ORIGINS or origin.kind == "remote":
                into[origin] = taint
            continue
        base = have if len(have.neutral) <= len(taint.neutral) else taint
        into[origin] = Taint(
            have.neutral & taint.neutral,
            base.steps,
            _embed(have.embedded, taint.embedded),
            have.guard if have.guard and taint.guard else "",
        )


def _embed(a: str, b: str) -> str:
    return "sql" if "sql" in (a, b) else a or b


def union(*values: V) -> TaintMap:
    out: TaintMap = {}
    for value in values:
        merge_taint(out, value.all_taint())
    return out


def join(a: V, b: V) -> V:
    if a is b:
        return a
    out = V(dict(a.taint))
    merge_taint(out.taint, b.taint)
    if a.const is not UNSET and b.const is not UNSET and type(a.const) is type(b.const) and a.const == b.const:
        out.const = a.const
    if a.fields is not None and b.fields is not None:
        out.fields = {
            k: join(a.fields.get(k, V()), b.fields.get(k, V())) for k in {**a.fields, **b.fields}
        }
    elif a.fields is not None or b.fields is not None:
        merge_taint(out.taint, a.all_taint())
        merge_taint(out.taint, b.all_taint())
    out.typ = a.typ if a.typ == b.typ else (a.typ or b.typ)
    out.ref = a.ref if a.ref == b.ref else ""
    out.prefix = _common_head(a, b)
    return out


def _common_head(a: V, b: V) -> str | None:
    ha, hb = a.head(), b.head()
    if ha is None or hb is None:
        return None
    if ha == hb:
        return ha
    return None if not (ha and hb) else CLEAN_PREFIX if not (a.taint or b.taint) else None


def neutralise(value: V, classes: frozenset[str]) -> V:
    def fix(tm: TaintMap) -> TaintMap:
        return {o: Taint(t.neutral | classes, t.steps, t.embedded, t.guard) for o, t in tm.items()}

    fields = None
    if value.fields is not None:
        fields = {k: neutralise(v, classes) for k, v in value.fields.items()}
    return V(fix(value.taint), value.const, fields, value.typ, value.prefix, value.ref)


def guarded(value: V, name: str) -> V:
    return V(
        {o: Taint(t.neutral, t.steps, t.embedded, t.guard or name) for o, t in value.taint.items()},
        value.const, value.fields, value.typ, value.prefix, value.ref,
    )
