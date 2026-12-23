"""Values that the JavaScript engine carries around while it reads the code."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .parse import Func

Step = tuple[str, int, str]  # file, line, note
MAX_STEPS, MAX_TAINTS = 14, 12


@dataclass(frozen=True, slots=True)
class Origin:
    kind: str  # remote, param or model
    label: str
    func: int = 0  # for param: id of the function
    index: int = 0
    field: str = ""


@dataclass(frozen=True, slots=True)
class Taint:
    origin: Origin
    steps: tuple[Step, ...] = ()
    neutral: frozenset[str] = frozenset()
    unseen: str = ""  # a call on the way that couldn't be read
    guard: str = ""  # a check on the way whose effect isn't known
    prefix: str | None = None  # fixed text in front of the value, None when it stands alone
    embedded: str = ""  # the text that it was joined into
    whole: bool = False  # the entire request body or query, not one field

    def step(self, step: Step) -> Taint:
        if self.steps and self.steps[-1][:2] == step[:2]:
            return self
        steps = (*self.steps, step)
        if len(steps) > MAX_STEPS:
            steps = (*steps[: MAX_STEPS // 2], *steps[-MAX_STEPS // 2 :])
        return replace(self, steps=steps)


@dataclass(slots=True)
class Val:
    taints: tuple[Taint, ...] = ()
    fields: dict[str, Val] | None = None
    funcs: tuple[Func, ...] = ()
    ext: str = ""  # dotted name in an outside package, such as child_process.exec
    text: str | None = None  # a fixed string
    kind: str = ""  # request, record, list or schema

    def get(self, name: str) -> Val:
        if self.fields is not None and name in self.fields:
            return self.fields[name]
        if self.fields is not None and "*" in self.fields:
            return self.fields["*"]
        return Val(tuple(replace(t, whole=False) for t in self.taints)) if self.taints else Val()

    def all(self) -> tuple[Taint, ...]:
        """Taints of the value and of everything inside it."""
        if not self.fields:
            return self.taints
        out = list(self.taints)
        for value in self.fields.values():
            out += [replace(t, whole=False) for t in value.all()] if value is not self else []
        return merge_taints(out)

    def clean(self, classes: frozenset[str]) -> Val:
        def one(v: Val, depth: int) -> Val:
            fields = {k: one(x, depth + 1) for k, x in v.fields.items()} if v.fields and depth < 4 else v.fields
            return Val(tuple(replace(t, neutral=t.neutral | classes) for t in v.taints), fields, v.funcs, v.ext, v.text, v.kind)
        return one(self, 0)

    def mark(self, **changes: str) -> Val:
        fields = {k: v.mark(**changes) for k, v in self.fields.items()} if self.fields else self.fields
        return Val(tuple(replace(t, **{k: getattr(t, k) or v for k, v in changes.items()}) for t in self.taints), fields, self.funcs, self.ext, self.text, self.kind)


def opened(value: Val) -> list[Taint]:
    """Taints of a value whose fields are copied one by one, as in `{ ...req.body.changes }`: the sender picks the names of the fields."""
    return [t if t.unseen or t.embedded else replace(t, whole=True) for t in value.taints]


def merge_taints(items) -> tuple[Taint, ...]:
    """One taint per origin. The least protected one wins."""
    best: dict[tuple, Taint] = {}
    for t in items:
        key = (t.origin, t.neutral)
        old = best.get(key)
        if old is None or (bool(t.unseen or t.guard), len(t.steps)) < (bool(old.unseen or old.guard), len(old.steps)):
            best[key] = t
        elif t.whole and not old.whole:
            best[key] = replace(old, whole=True)
    return tuple(best.values())[:MAX_TAINTS]


def join(*values: Val) -> Val:
    live = [v for v in values if v is not None]
    if len(live) == 1:
        return live[0]
    fields: dict[str, Val] | None = None
    for v in live:
        if v.fields:
            fields = fields or {}
            for key, item in v.fields.items():
                fields[key] = join(fields[key], item) if key in fields and fields[key] is not item else item
    funcs = tuple({id(f): f for v in live for f in v.funcs}.values())[:4]
    return Val(merge_taints(t for v in live for t in v.taints), fields, funcs, next((v.ext for v in live if v.ext), ""), None, next((v.kind for v in live if v.kind), ""))


@dataclass(slots=True)
class Env:
    names: dict[str, Val] = field(default_factory=dict)
    parent: Env | None = None
    guards: dict[str, frozenset[str]] = field(default_factory=dict)
    notes: dict[str, str] = field(default_factory=dict)  # name -> check of unknown effect
    alias: dict[str, set[str]] = field(default_factory=dict)  # name -> names it was worked out from
    branch: bool = False

    def find(self, name: str) -> Env | None:
        env: Env | None = self
        while env is not None:
            if name in env.names:
                return env
            env = env.parent
        return None

    def guarded(self, text: str) -> tuple[frozenset[str], str]:
        classes: frozenset[str] = frozenset()
        note = ""
        env: Env | None = self
        while env is not None:
            for key, value in env.guards.items():
                if text == key or text.startswith((key + ".", key + "[")):
                    classes |= value
            for key, value in env.notes.items():
                if text == key or text.startswith(key + "."):
                    note = note or value
            env = env.parent
        return classes, note

    def sources(self, name: str) -> set[str]:
        out, queue = {name}, [name]
        while queue:
            current = queue.pop()
            env: Env | None = self
            while env is not None:
                for other in env.alias.get(current, ()):
                    if other not in out:
                        out.add(other)
                        queue.append(other)
                env = env.parent
        return out


@dataclass(slots=True)
class Hit:
    cls: str
    file: str
    line: int
    end_line: int
    call: str
    func: Func | None
    taint: Taint


@dataclass(slots=True)
class Edge:
    value: Val
    file: str
    line: int
