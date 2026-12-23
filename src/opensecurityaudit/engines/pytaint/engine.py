"""Follows untrusted values through a Python project, across functions and files."""

from __future__ import annotations

import ast
import re
import time
from collections import defaultdict

from . import knowledge as K
from .calls import CallMixin
from .indexer import Func, Module, Project, annotation_name, dotted
from .names import Names
from .state import Edge, Env, Frame, Hit, State
from .statements import Statements
from .values import Origin, Step, Taint, V, join

MAX_CALL_DEPTH = 25


class Engine(CallMixin, Statements, Names):
    def __init__(self, project: Project, budget_s: float = 120.0) -> None:
        self.mongo: bool | None = None  # does the project use MongoDB? Worked out when it matters
        self.p = project
        self.deadline = time.monotonic() + budget_s
        self.timed_out = False
        self.hits: dict[tuple, Hit] = {}
        self.edges: dict[tuple[str, int], dict[tuple, Edge]] = defaultdict(dict)
        self.called: set[str] = set()
        self.summaries: dict[str, V] = {}
        self.active: set[str] = set()
        self.attrs: dict[tuple[str, str], V] = {}
        self.globals: dict[str, Env] = {}
        self.globals_active: set[str] = set()
        self.param_types: dict[tuple[str, int], set[str]] = defaultdict(set)
        roots = {name.split(".")[0] for m in project.modules.values() for name in m.imports.values()}
        self.web = bool(roots & K.WEB_FRAMEWORKS)
        self.template_vars: list[tuple[str, str, Origin, Taint, str, int, str]] = []

    # ---- driver -------------------------------------------------------------
    def run(self) -> None:
        for _ in range(2):  # the second pass sees attributes stored by any method in the first
            self.summaries.clear()
            self.globals.clear()
            for name in list(self.p.modules):
                self.module_env(name)
            for func in list(self.p.funcs.values()):
                if time.monotonic() > self.deadline:
                    self.timed_out = True
                    return
                self.summary(func)

    def module_env(self, name: str) -> Env:
        if name in self.globals:
            return self.globals[name]
        module = self.p.modules.get(name)
        if module is None or name in self.globals_active:
            return {}
        self.globals_active.add(name)
        state = State({})
        frame = Frame(None, module)
        body = [s for s in module.tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        try:
            self.block(body, state, frame)
        except RecursionError:
            self.p.skipped.append((module.path, "nested too deeply to follow"))
        self.globals_active.discard(name)
        self.globals[name] = state.env
        return state.env

    def summary(self, func: Func) -> V:
        if func.qual in self.summaries:
            return self.summaries[func.qual]
        if func.qual in self.active or len(self.active) > MAX_CALL_DEPTH:
            return V()
        self.active.add(func.qual)
        frame = Frame(func, func.module)
        state = State(self.entry_env(func))
        try:
            self.block(func.node.body, state, frame)
        except RecursionError:
            self.p.skipped.append((func.module.path, f"{func.name} is nested too deeply to follow"))
        self.active.discard(func.qual)
        out = V()
        for i, value in enumerate(frame.returns):
            out = value if i == 0 else join(out, value)
        self.summaries[func.qual] = out
        return out

    # ---- parameters ---------------------------------------------------------
    def entry_env(self, func: Func) -> Env:
        env: Env = {}
        args = func.node.args
        named = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        is_view = any(p in K.REQUEST_PARAM_NAMES for p in func.params[:2])
        graphql = func.cls is not None and any(K.GRAPHQL_BASES.search(b) for b in func.cls.bases) and (
            func.name == "mutate" or func.name.startswith("resolve_"))
        defaults = dict(zip([a.arg for a in args.args][::-1], args.defaults[::-1], strict=False))
        defaults |= {a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True) if d is not None}
        for i, arg in enumerate(named):
            env[arg.arg] = self.param_value(func, i, arg, is_view, graphql, defaults.get(arg.arg))
        if args.vararg:
            env[args.vararg.arg] = self.symbolic(func, len(named), args.vararg.arg)
        if args.kwarg:
            value = self.symbolic(func, len(named) + 1, args.kwarg.arg)
            env[args.kwarg.arg] = self.remote(f"GraphQL arguments of {func.name}", func.module, func.node.lineno) if graphql else value
        return env

    def param_value(self, func: Func, i: int, arg: ast.arg, is_view: bool, graphql: bool, default: ast.expr | None) -> V:
        name, ann = arg.arg, annotation_name(arg.annotation)
        short = ann.rsplit(".", 1)[-1]
        if i == 0 and func.is_method:
            return V(typ=func.cls.qual if func.cls else "")
        if (name in K.REQUEST_PARAM_NAMES and i < 2 and not short and self.web) or K.REQUEST_TYPES.search(ann):
            return V(typ="@request")
        if short in K.SAFE_ANNOTATIONS:
            return V()
        if func.routes:
            if isinstance(default, ast.Call) and dotted(default.func).rsplit(".", 1)[-1] in ("Depends", "Security"):
                return V(typ=self.resolve_name(func.module, ann))
            route = " ".join(func.routes)
            if re.search(rf"<(int|float|uuid):{re.escape(name)}>", route):
                return V()
            model = self.find_class(self.resolve_name(func.module, ann)) if ann else None
            if model and any(b.rsplit(".", 1)[-1] in ("Enum", "StrEnum", "IntEnum") for b in model.bases):
                return V()
            if ann and short not in ("str", "bytes", "dict", "list", "Any", "UploadFile", "Dict", "List") and model is None:
                return V()
            plain = frozenset() if short in ("dict", "Dict", "Any", "list", "List") else frozenset({"nosql"})  # the framework makes the others text or checks their shape
            value = self.remote(f"request parameter '{name}'", func.module, func.node.lineno, neutral=plain)
            value.typ = model.qual if model else ("@upload" if short == "UploadFile" else "")
            return value
        if graphql and i >= 2 or graphql and name not in ("self", "root", "info", "_", "parent", "cls"):
            return self.remote(f"GraphQL argument '{name}'", func.module, func.node.lineno)
        if is_view and i >= 1 and name in self.p.url_params and name not in self.p.safe_url_params:
            return self.remote(f"URL parameter '{name}'", func.module, func.node.lineno)
        value = self.symbolic(func, i, name)
        seen = self.param_types.get((func.qual, i), set())
        if "@request" in seen:
            return V(typ="@request")
        if len(seen) == 1 and not ann:
            value.typ = next(iter(seen))
        if ann:
            cls = self.find_class(self.resolve_name(func.module, ann))
            value.typ = cls.qual if cls else self.resolve_name(func.module, ann)
        return value

    def symbolic(self, func: Func, i: int, name: str) -> V:
        origin = Origin("param", name, func.module.path, func.node.lineno, func.qual, i)
        return V({origin: Taint(steps=(Step(func.module.path, func.node.lineno, f"parameter '{name}' of {func.name}()"),))})

    def remote(self, label: str, module: Module, line: int, kind: str = "remote", neutral: frozenset[str] = frozenset()) -> V:
        origin = Origin(kind, label, module.path, line)
        return V({origin: Taint(neutral, (Step(module.path, line, label),))})
