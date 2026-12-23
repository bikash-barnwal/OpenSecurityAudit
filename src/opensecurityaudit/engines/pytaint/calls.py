"""Call evaluation: sources, sinks, sanitisers and calls into project code."""

from __future__ import annotations

import ast

from . import knowledge as K
from .exprs import ExprMixin
from .indexer import Func, dotted
from .library import Library
from .sinks import Sinks
from .state import Args, Edge, Frame, State
from .values import UNSET, V, union


COMMON_METHODS = frozenset(
    ["get", "set", "save", "delete", "update", "create", "run", "execute", "add", "remove", "close", "open", "read", "write", "send", "start", "stop", "find", "filter", "all", "first", "count", "list", "load", "dump", "parse", "format", "process", "handle", "call", "search", "query", "commit", "append", "render", "validate", "post", "put"]
)
RENDERERS = {"flask.render_template": 1, "quart.render_template": 1, "django.shortcuts.render": 2, "django.template.loader.render_to_string": 1}


class CallMixin(ExprMixin, Sinks, Library):
    def e_Call(self, node: ast.Call, st: State, fr: Frame) -> V:
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        recv = self.expr(node.func.value, st, fr) if method else V()
        qual = self.callee(node, recv, st, fr)
        args = Args(
            [self.expr(a, st, fr) for a in node.args],
            {k.arg: self.expr(k.value, st, fr) for k in node.keywords if k.arg},
            node.args, {k.arg: k.value for k in node.keywords if k.arg},
            any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords),
        )
        for k in node.keywords:
            if k.arg is None:
                args.kw["**"] = self.expr(k.value, st, fr)
        source = self.source_call(node, qual, method, recv, fr)
        if source is not None:
            return source
        self.check_sinks(node, qual, method, recv, args, fr)
        self.check_xml(node, qual, method, args, st, fr)
        if qual in RENDERERS:
            self.note_template(node, qual, args, fr)
            return V()
        func, bound = self.project_target(node, qual, method, recv, st)
        if func is not None:
            return self.call_project(node, func, bound, args, fr)
        if qual in self.p.classes:
            return self.construct(node, qual, args, fr)
        return self.library_call(node, qual, method, recv, args, st, fr)

    def callee(self, node: ast.Call, recv: V, st: State, fr: Frame) -> str:
        if isinstance(node.func, ast.Name):
            value = st.env.get(node.func.id)
            if value is not None:
                return value.ref
            return self.e_Name(node.func, st, fr).ref or node.func.id
        if not isinstance(node.func, ast.Attribute):
            return ""
        attr = node.func.attr
        if isinstance(node.func.value, ast.Call) and dotted(node.func.value.func) == "super" and fr.func and fr.func.cls:
            for base in fr.func.cls.bases:
                parent = self.find_class(self.resolve_name(fr.module, base))
                found = self.find_method(parent, attr) if parent else None
                if found:
                    return found.qual
            return ""
        if recv.ref:
            return self.follow_reexport(f"{recv.ref}.{attr}")
        if recv.typ and recv.typ[0] != "@":
            cls = self.find_class(recv.typ)
            found = self.find_method(cls, attr) if cls else None
            return found.qual if found else f"{recv.typ}.{attr}"
        return ""

    # ---- sources ------------------------------------------------------------
    def source_call(self, node: ast.Call, qual: str, method: str, recv: V, fr: Frame) -> V | None:
        if qual in K.SOURCE_CALLS and qual not in fr.module.funcs:
            kind, label = K.SOURCE_CALLS[qual]
            return self.remote(label, fr.module, node.lineno, kind)
        if recv.typ == "@request" and method in K.REQUEST_TAINTED:
            return self.request_attr(method, node.lineno, fr)
        if recv.typ == "@upload" and method == "read":
            return self.remote("uploaded file", fr.module, node.lineno)
        if method in K.SELF_SOURCES and recv.typ in self.p.classes and not self.find_method(self.p.classes[recv.typ], method):
            return self.remote(f"web request (self.{method})", fr.module, node.lineno)
        if method == "parse_args" and "reqparse" in recv.typ:
            return self.remote("web request (parse_args)", fr.module, node.lineno)
        if method == "parse_args" and "argparse" in recv.typ:
            return self.remote("command-line argument", fr.module, node.lineno, "cli")
        return None

    # ---- project calls ------------------------------------------------------
    def project_target(self, node: ast.Call, qual: str, method: str, recv: V, st: State) -> tuple[Func | None, bool]:
        func = self.p.funcs.get(qual)
        if qual in K.SANITISERS:  # trusted by name, also when the library itself is being scanned
            return None, False
        if func is not None:
            return func, func.is_method and bool(method)
        if not method or qual or recv.taint or recv.const is not UNSET or method in COMMON_METHODS or method.startswith("__"):
            return None, False
        named = self.by_method.get(method, [])  # receiver type unknown: accept a unique match
        return (named[0], True) if 1 <= len(named) <= 3 else (None, False)

    @property
    def by_method(self) -> dict[str, list[Func]]:
        cache = getattr(self, "_by_method", None)
        if cache is None:
            cache = {}
            for func in self.p.funcs.values():
                if func.cls is not None:
                    cache.setdefault(func.name, []).append(func)
            self._by_method = cache
        return cache

    def call_project(self, node: ast.Call, func: Func, bound: bool, args: Args, fr: Frame) -> V:
        self.called.add(func.qual)
        by_index = self.bind(func, bound, args)
        self.add_edges(node, func, by_index, fr)
        result = self.summary(func)
        return self.substitute(node, result, func, by_index, fr)

    @staticmethod
    def bind(func: Func, bound: bool, args: Args) -> dict[int, V]:
        offset = 1 if bound else 0
        positional = len(func.node.args.posonlyargs) + len(func.node.args.args)
        out: dict[int, V] = {}
        for i, value in enumerate(args.pos):
            index = i + offset
            out[index if index < positional else len(func.params)] = value
        for name, value in args.kw.items():
            if name in func.params:
                out[func.params.index(name)] = value
            else:
                out[len(func.params) + 1] = value
        return out

    def add_edges(self, node: ast.Call, func: Func, by_index: dict[int, V], fr: Frame) -> None:
        for index, value in by_index.items():
            if value.typ and value.typ != "@upload":
                self.param_types[(func.qual, index)].add(value.typ)
            for origin, taint in value.all_taint().items():
                step = self.step(fr, node.lineno, f"passed to {func.name}()")
                self.edges[(func.qual, index)].setdefault((origin, fr.module.path, node.lineno), Edge(origin, taint.add(step)))

    def substitute(self, node: ast.Call, result: V, func: Func, by_index: dict[int, V], fr: Frame, depth: int = 0) -> V:
        from .values import Taint, merge_taint

        taint: dict = {}
        for origin, t in result.taint.items():
            if origin.kind != "param" or origin.func != func.qual:
                merge_taint(taint, {origin: t})
                continue
            arg = by_index.get(origin.index)
            if arg is None:
                continue
            step = self.step(fr, node.lineno, f"returned from {func.name}()")
            for src, s in arg.all_taint().items():
                moved = Taint(s.neutral | t.neutral, s.steps, "sql" if "sql" in (s.embedded, t.embedded) else s.embedded or t.embedded, s.guard or t.guard)
                merge_taint(taint, {src: moved.add(step)})
        fields = result.fields
        if fields is not None and depth < 3:
            fields = {k: self.substitute(node, v, func, by_index, fr, depth + 1) for k, v in fields.items()}
        passthrough = result.taint and not any(t.embedded for t in result.taint.values())
        prefix = None if passthrough else result.prefix
        return V(taint, result.const, fields, result.typ, prefix, result.ref)

    def construct(self, node: ast.Call, qual: str, args: Args, fr: Frame) -> V:
        cls = self.p.classes[qual]
        init = self.find_method(cls, "__init__")
        if init is not None:
            self.call_project(node, init, True, args, fr)
            return V(typ=qual)
        out = V(typ=qual)
        if args.kw and "**" not in args.kw:
            out.fields = dict(args.kw)
        elif args.pos or args.kw:
            out.taint = union(*args.pos, *args.kw.values())
        return out
