"""What the Python engine keeps while it follows values: states, frames, hits."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from .indexer import Func, Module
from .values import Origin, Taint, V

Env = dict[str, V]


@dataclass(slots=True)
class Hit:
    cls: str
    file: str
    line: int
    func: str
    api: str
    origin: Origin
    taint: Taint


@dataclass(slots=True)
class Edge:
    """A tainted argument handed to a project function's parameter."""

    origin: Origin
    taint: Taint


@dataclass
class State:
    env: Env
    dead: bool = False


@dataclass
class Frame:
    func: Func | None
    module: Module
    returns: list[V] = field(default_factory=list)
    breaks: list[list[State]] = field(default_factory=list)


@dataclass(slots=True)
class Args:
    pos: list[V]
    kw: dict[str, V]
    nodes: list[ast.expr]
    kwnodes: dict[str, ast.expr]
    star: bool

    def pick(self, selectors: tuple[int | str, ...], recv: V) -> list[V]:
        out = []
        for sel in selectors:
            if sel == "self":
                out.append(recv)
            elif isinstance(sel, int) and sel < len(self.pos):
                out.append(self.pos[sel])
            elif isinstance(sel, str) and sel in self.kw:
                out.append(self.kw[sel])
        return out
