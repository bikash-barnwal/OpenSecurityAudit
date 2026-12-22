"""Follows untrusted values through a Python project, across functions and files."""

from __future__ import annotations

import ast
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field

from . import knowledge as K
from .calls import CallMixin
from .indexer import Cls, Func, Module, Project, annotation_name, decorator_names, dotted
from .values import ALL, UNSET, Origin, Step, Taint, V, guarded, join, merge_taint, neutralise

Env = dict[str, V]
MAX_CALL_DEPTH = 25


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


class Engine(CallMixin):
    def __init__(self, project: Project, budget_s: float = 120.0) -> None:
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
            value = self.remote(f"request parameter '{name}'", func.module, func.node.lineno)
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

    # ---- statements ---------------------------------------------------------
    def block(self, body: list[ast.stmt], st: State, fr: Frame) -> None:
        for stmt in body:
            if st.dead:
                return
            self.stmt(stmt, st, fr)

    def stmt(self, node: ast.stmt, st: State, fr: Frame) -> None:
        handler = getattr(self, f"s_{type(node).__name__}", None)
        if handler:
            handler(node, st, fr)
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.expr(child, st, fr)

    def s_FunctionDef(self, node: ast.FunctionDef, st: State, fr: Frame) -> None:
        return

    s_AsyncFunctionDef = s_ClassDef = s_Import = s_ImportFrom = s_FunctionDef  # noqa: N815

    def s_Assign(self, node: ast.Assign, st: State, fr: Frame) -> None:
        value = self.expr(node.value, st, fr)
        for target in node.targets:
            self.assign(target, value, st, fr)

    def s_AnnAssign(self, node: ast.AnnAssign, st: State, fr: Frame) -> None:
        if node.value is not None:
            self.assign(node.target, self.expr(node.value, st, fr), st, fr)

    def s_AugAssign(self, node: ast.AugAssign, st: State, fr: Frame) -> None:
        old, new = self.expr(node.target, st, fr), self.expr(node.value, st, fr)
        self.assign(node.target, self.binop(node.op, old, new), st, fr)

    def s_Return(self, node: ast.Return, st: State, fr: Frame) -> None:
        value = self.expr(node.value, st, fr) if node.value else V()
        fr.returns.append(value)
        if fr.func and fr.func.routes and node.value is not None:
            self.check_view_return(node, value, fr)
        st.dead = True

    def s_Raise(self, node: ast.Raise, st: State, fr: Frame) -> None:
        if node.exc:
            self.expr(node.exc, st, fr)
        st.dead = True

    def s_Break(self, node: ast.stmt, st: State, fr: Frame) -> None:
        if fr.breaks:
            fr.breaks[-1].append(State(dict(st.env)))
        st.dead = True

    s_Continue = s_Break  # noqa: N815

    def s_Expr(self, node: ast.Expr, st: State, fr: Frame) -> None:
        self.expr(node.value, st, fr)
        if isinstance(node.value, ast.Call):
            name = dotted(node.value.func)
            if name in ("sys.exit", "exit", "quit", "abort", "flask.abort", "os._exit") or name.endswith(".fail"):
                st.dead = True

    def s_Assert(self, node: ast.Assert, st: State, fr: Frame) -> None:
        self.expr(node.test, st, fr)
        self.refine(node.test, True, st, fr)

    def s_If(self, node: ast.If, st: State, fr: Frame) -> None:
        test = self.expr(node.test, st, fr)
        names = {n.id for n in ast.walk(node.test) if isinstance(n, ast.Name)}
        if test.const is not UNSET and names <= st.env.keys():
            self.block(node.body if test.const else node.orelse, st, fr)
            return
        yes, no = State(dict(st.env)), State(dict(st.env))
        self.refine(node.test, True, yes, fr)
        self.refine(node.test, False, no, fr)
        self.block(node.body, yes, fr)
        self.block(node.orelse, no, fr)
        self.merge(st, [yes, no])

    def s_Match(self, node: ast.Match, st: State, fr: Frame) -> None:
        subject = self.expr(node.subject, st, fr)
        branches: list[State] = []
        exhaustive = False
        for case in node.cases:
            pattern = case.pattern
            literal = pattern.value.value if isinstance(pattern, ast.MatchValue) and isinstance(pattern.value, ast.Constant) else UNSET
            wildcard = isinstance(pattern, ast.MatchAs) and pattern.pattern is None and case.guard is None
            if subject.const is not UNSET and literal is not UNSET and literal != subject.const:
                continue
            branch = State(dict(st.env))
            if isinstance(pattern, ast.MatchAs) and pattern.name:
                branch.env[pattern.name] = subject
            self.block(case.body, branch, fr)
            branches.append(branch)
            if wildcard or (subject.const is not UNSET and literal == subject.const):
                exhaustive = True
                break
        self.merge(st, branches if exhaustive else [*branches, State(dict(st.env))])

    def merge(self, st: State, branches: list[State]) -> None:
        live = [b for b in branches if not b.dead]
        if not live:
            st.dead = True
            return
        env = live[0].env
        for other in live[1:]:
            env = {k: join(env[k], other.env[k]) if k in env and k in other.env else env.get(k) or other.env[k]
                   for k in {**env, **other.env}}
        st.env = env

    def loop(self, body: list[ast.stmt], orelse: list[ast.stmt], st: State, fr: Frame) -> None:
        for _ in range(2):
            inner = State(dict(st.env))
            fr.breaks.append([])
            self.block(body, inner, fr)
            exits = fr.breaks.pop()
            self.merge(st, [State(dict(st.env)), *exits, inner])
        self.block(orelse, st, fr)

    def s_For(self, node: ast.For, st: State, fr: Frame) -> None:
        self.assign(node.target, self.element(self.expr(node.iter, st, fr)), st, fr)
        self.loop(node.body, node.orelse, st, fr)

    s_AsyncFor = s_For  # noqa: N815

    def s_While(self, node: ast.While, st: State, fr: Frame) -> None:
        self.expr(node.test, st, fr)
        self.loop(node.body, node.orelse, st, fr)

    def s_Try(self, node: ast.Try, st: State, fr: Frame) -> None:
        before = State(dict(st.env))
        body = State(dict(st.env))
        self.block(node.body, body, fr)
        self.block(node.orelse, body, fr)
        entry = State({k: join(before.env[k], v) if k in before.env else v for k, v in body.env.items()})
        branches = [body]
        for handler in node.handlers:
            branch = State(dict(entry.env))
            if handler.name:
                branch.env[handler.name] = V()
            self.block(handler.body, branch, fr)
            branches.append(branch)
        self.merge(st, branches)
        dead, st.dead = st.dead, False
        self.block(node.finalbody, st, fr)
        st.dead = st.dead or dead

    s_TryStar = s_Try  # noqa: N815

    def s_With(self, node: ast.With, st: State, fr: Frame) -> None:
        for item in node.items:
            value = self.expr(item.context_expr, st, fr)
            if item.optional_vars is not None:
                self.assign(item.optional_vars, value, st, fr)
        self.block(node.body, st, fr)

    s_AsyncWith = s_With  # noqa: N815

    # ---- assignment ---------------------------------------------------------
    def assign(self, target: ast.expr, value: V, st: State, fr: Frame) -> None:
        if isinstance(target, ast.Name):
            if value.taint:
                step = Step(fr.module.path, target.lineno, f"stored in '{target.id}'")
                value = V({o: t.add(step) for o, t in value.taint.items()}, value.const, value.fields, value.typ, value.prefix, value.ref)
            st.env[target.id] = value
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for i, elt in enumerate(target.elts):
                inner = elt.value if isinstance(elt, ast.Starred) else elt
                item = value.fields.get(i) if value.fields is not None else None
                self.assign(inner, item if item is not None else V(dict(value.all_taint())), st, fr)
            return
        if isinstance(target, ast.Attribute):
            self.store_attr(target, value, st, fr)
            return
        if isinstance(target, ast.Subscript):
            self.store_item(target, value, st, fr)

    def store_attr(self, target: ast.Attribute, value: V, st: State, fr: Frame) -> None:
        base = self.expr(target.value, st, fr)
        if base.typ in self.p.classes:
            key = (base.typ, target.attr)
            self.attrs[key] = join(self.attrs[key], value) if key in self.attrs else value
        name = dotted(target)
        if name:
            st.env[name] = value

    def store_item(self, target: ast.Subscript, value: V, st: State, fr: Frame) -> None:
        name = dotted(target.value)
        base = st.env.get(name) if name else None
        key = self.expr(target.slice, st, fr)
        if base is None:
            return
        if base.fields is not None and key.const is not UNSET and _hashable(key.const):
            fields = {**base.fields, key.const: value}
            st.env[name] = V(base.taint, UNSET, fields, base.typ)
            return
        merged = V(dict(base.taint), UNSET, base.fields, base.typ)
        merge_taint(merged.taint, value.all_taint())
        st.env[name] = merged

    def element(self, value: V) -> V:
        if value.fields:
            out: V | None = None
            for child in value.fields.values():
                out = child if out is None else join(out, child)
            result = out or V()
            merge_taint(result.taint, value.taint)
            return V(dict(result.taint), UNSET, result.fields, result.typ, result.prefix)
        return V(dict(value.all_taint()))

    # ---- guards -------------------------------------------------------------
    def refine(self, test: ast.expr, outcome: bool, st: State, fr: Frame) -> None:
        """Learn from a check: after `if x not in ALLOWED: return`, x is safe."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            self.refine(test.operand, not outcome, st, fr)
            return
        if isinstance(test, ast.BoolOp):
            if isinstance(test.op, ast.And) == outcome:
                for part in test.values:
                    self.refine(part, outcome, st, fr)
            return
        classes, guard = self.guard_effect(test, outcome, st, fr)
        if not classes and not guard:
            return
        if classes and re.search(r"\.(netloc|hostname|host)$", " ".join(dotted(n) for n in ast.walk(test) if isinstance(n, ast.Attribute))):
            self.clear_origins(test, frozenset({"ssrf", "redirect"}), st, fr)
        subjects = test.args if isinstance(test, ast.Call) and not isinstance(test.func, ast.Attribute) else [test]
        for sub in subjects:
            for node in ast.walk(sub):
                name = dotted(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
                value = st.env.get(name) if name else None
                if value is None or not value.all_taint():
                    continue
                st.env[name] = neutralise(value, classes) if classes else guarded(value, guard)

    def clear_origins(self, test: ast.expr, classes: frozenset[str], st: State, fr: Frame) -> None:
        checked = set(self.expr(test.left, st, fr).all_taint()) if isinstance(test, ast.Compare) else set()
        for name, value in list(st.env.items()):
            if checked & set(value.taint):
                st.env[name] = neutralise(value, classes)

    def guard_effect(self, test: ast.expr, outcome: bool, st: State, fr: Frame) -> tuple[frozenset[str], str]:
        none: tuple[frozenset[str], str] = (frozenset(), "")
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, right = test.ops[0], test.comparators[0]
            left_const = isinstance(test.left, ast.Constant)
            if isinstance(op, (ast.In, ast.NotIn)):
                positive = isinstance(op, ast.In) == outcome
                if left_const:  # "../" in x
                    text = str(test.left.value)
                    if positive:
                        return none
                    return (frozenset({"path"}), "") if ".." in text else (frozenset({"xpath"}), "") if text in "'\"" else none
                if positive and not self.expr(right, st, fr).all_taint():
                    return ALL, ""
                return none
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(op, ast.Eq) == outcome:
                if not self.expr(right, st, fr).all_taint() or not self.expr(test.left, st, fr).all_taint():
                    return ALL, ""
            return none
        if not isinstance(test, ast.Call):
            return none
        name = dotted(test.func)
        method = test.func.attr if isinstance(test.func, ast.Attribute) else name
        if not outcome:
            return none
        if method in ("isdigit", "isnumeric", "isdecimal", "isalnum", "isalpha", "isidentifier"):
            return ALL, ""
        if method == "startswith" and test.args:
            arg = self.expr(test.args[0], st, fr)
            text = arg.const if isinstance(arg.const, str) else None
            if text is None and all(o.kind == "param" for o in arg.all_taint()):
                return frozenset({"path", "ssrf", "redirect"}), ""
            if text and re.match(r"https?://[^/]+/", text):
                return frozenset({"ssrf", "redirect"}), ""
            return none
        if method in ("is_relative_to",):
            return frozenset({"path"}), ""
        if K.URL_HOST_VALIDATORS.search(method):
            return frozenset({"redirect", "ssrf"}), ""
        if method in ("match", "fullmatch") and test.args:
            pattern = self.expr(test.args[0], st, fr)
            if pattern.const is UNSET and isinstance(test.func, ast.Attribute):
                pattern = V(const=self.compiled_pattern(test.func.value, st, fr))
            if isinstance(pattern.const, str) and _strict_pattern(pattern.const, method):
                return ALL, ""
            return frozenset(), "a pattern check"
        if K.VALIDATOR_NAME.search(method) and method not in ("is_authenticated", "is_xhr", "is_ajax", "is_active"):
            return frozenset(), f"{method}()"
        return none

    def compiled_pattern(self, node: ast.expr, st: State, fr: Frame) -> object:
        value = self.expr(node, st, fr)
        return value.fields.get("@pattern", V()).const if value.fields else UNSET

    # ---- names --------------------------------------------------------------
    def resolve_name(self, module: Module, name: str) -> str:
        """Dotted source name -> fully qualified name, following import aliases."""
        head, _, rest = name.partition(".")
        if head in module.funcs or head in module.classes:
            full = f"{module.name}.{head}"
        else:
            full = module.imports.get(head, head)
        full = f"{full}.{rest}" if rest else full
        return self.follow_reexport(full)

    def follow_reexport(self, full: str, depth: int = 0) -> str:
        if full in self.p.funcs or full in self.p.classes or depth > 5:
            return full
        for cut in range(full.count("."), 0, -1):
            parts = full.split(".")
            mod = self.p.modules.get(".".join(parts[:cut]))
            if mod is None:
                continue
            target = mod.imports.get(parts[cut])
            if not target or target == ".".join(parts[: cut + 1]):
                return full
            return self.follow_reexport(".".join([target, *parts[cut + 1 :]]), depth + 1)
        return full

    def find_class(self, qual: str) -> Cls | None:
        return self.p.classes.get(qual)

    def find_method(self, cls: Cls, name: str, depth: int = 0) -> Func | None:
        if name in cls.methods:
            return cls.methods[name]
        if depth > 6:
            return None
        for base in cls.bases:
            parent = self.find_class(self.resolve_name(cls.module, base))
            found = self.find_method(parent, name, depth + 1) if parent and parent is not cls else None
            if found:
                return found
        return None

    def class_attr(self, qual: str, attr: str, depth: int = 0) -> V | None:
        found = self.attrs.get((qual, attr))
        cls = self.find_class(qual)
        if found is not None or cls is None or depth > 6:
            return found
        for base in cls.bases:
            parent = self.resolve_name(cls.module, base)
            value = self.class_attr(parent, attr, depth + 1) if parent != qual else None
            if value is not None:
                return value
        return None

    def handler_base(self, qual: str, pattern: re.Pattern[str], depth: int = 0) -> bool:
        cls = self.find_class(qual)
        if cls is None or depth > 6:
            return False
        for base in cls.bases:
            full = self.resolve_name(cls.module, base)
            if pattern.search(full) or (full != qual and self.handler_base(full, pattern, depth + 1)):
                return True
        return False

    def is_public(self, qual: str) -> bool:
        func = self.p.funcs.get(qual)
        if func is None or "<locals>" in qual:
            return False
        if func.name.startswith("_") and func.name != "__init__":
            return False
        if func.cls and func.cls.node.name.startswith("_"):
            return False
        return "property" not in decorator_names(func.node)


def _hashable(value: object) -> bool:
    return isinstance(value, (str, int, float, bool, bytes, type(None)))


def _strict_pattern(pattern: str, method: str) -> bool:
    """True for an anchored allow-list such as ^[A-Za-z0-9_-]+$."""
    if method == "match" and not re.search(r"(\$|\\Z)$", pattern):
        return False
    body = re.sub(r"\[[^\]^][^\]]*\]|\\[dw]|\{\d+(,\d*)?\}", "", pattern)
    return "." not in body.replace("\\.", "") and "\\S" not in body and "[^" not in pattern

