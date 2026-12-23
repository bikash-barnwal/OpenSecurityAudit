"""Expression evaluation: names, attributes, strings and containers."""

from __future__ import annotations

import ast
import re

from . import knowledge as K
from .indexer import dotted
from .operators import Operators
from .state import Frame, State
from .values import UNSET, Step, V, merge_taint, union


CLEAN_ATTRS = frozenset(["id", "pk", "size", "status_code", "ok", "content_length", "user", "method", "session", "app", "remote_addr", "is_authenticated", "state", "scheme"])


class ExprMixin(Operators):
    def expr(self, node: ast.expr | None, st: State, fr: Frame) -> V:
        if node is None:
            return V()
        handler = getattr(self, f"e_{type(node).__name__}", None)
        if handler:
            return handler(node, st, fr)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.expr(child, st, fr)
        return V()

    def e_Constant(self, node: ast.Constant, st: State, fr: Frame) -> V:
        return V(const=node.value)

    def e_Name(self, node: ast.Name, st: State, fr: Frame) -> V:
        if node.id in st.env:
            return st.env[node.id]
        return self.global_value(fr.module, node.id, node.lineno, fr)

    def global_value(self, module, name: str, line: int, fr: Frame) -> V:
        if name in module.funcs or name in module.classes:
            return V(ref=f"{module.name}.{name}")
        env = self.module_env(module.name)
        if name in env:
            return env[name]
        full = self.resolve_name(module, name)
        return self.qualified(full, line, fr) if name in module.imports else V(ref=full)

    def qualified(self, full: str, line: int, fr: Frame) -> V:
        """Value of an imported dotted name."""
        if full in K.REQUEST_MODULES:
            return V(typ="@request")
        if full in K.SOURCE_REFS:
            kind, label = K.SOURCE_REFS[full]
            return self.remote(label, fr.module, line, kind)
        if full in self.p.funcs or full in self.p.classes or full in self.p.modules:
            return V(ref=full)
        mod, _, attr = full.rpartition(".")
        if mod in self.p.modules:
            return self.module_env(mod).get(attr, V(ref=full))
        return V(ref=full)

    def e_Attribute(self, node: ast.Attribute, st: State, fr: Frame) -> V:
        name = dotted(node)
        if name and name in st.env:
            return st.env[name]
        base = self.expr(node.value, st, fr)
        attr = node.attr
        if base.typ == "@request":
            return self.request_attr(attr, node.lineno, fr)
        if base.ref:
            return self.qualified(self.follow_reexport(f"{base.ref}.{attr}"), node.lineno, fr)
        if base.fields is not None and attr in base.fields:
            return base.fields[attr]
        if base.typ:
            typed = self.typed_attr(base, attr, node, fr)
            if typed is not None:
                return typed
        if attr in ("cleaned_data", "validated_data", "initial_data"):
            return self.remote(f"submitted form data (.{attr})", fr.module, node.lineno)
        if attr == "data" and "form" in name.lower().rpartition(".")[0]:
            return self.remote(f"submitted form field ({name})", fr.module, node.lineno)
        if attr in CLEAN_ATTRS:
            return V()
        if attr == "name" and base.typ.startswith("pathlib"):
            return V()
        return V(dict(base.taint)) if base.taint else V(ref="", typ="")

    def request_attr(self, attr: str, line: int, fr: Frame) -> V:
        if attr not in K.REQUEST_TAINTED:
            return V()
        if attr in ("path", "path_info", "full_path") and fr.func and fr.func.routes and not any(set(r) & set("<{") for r in fr.func.routes):
            return V()  # a fixed route: the framework only calls this view for one exact path
        neutral = frozenset({"redirect", "ssrf"}) if attr in K.REQUEST_SELF_URL else frozenset()
        return self.remote(f"web request (request.{attr})", fr.module, line, neutral=neutral)

    def typed_attr(self, base: V, attr: str, node: ast.Attribute, fr: Frame) -> V | None:
        cls = self.find_class(base.typ)
        if cls is None:
            return None
        if attr == "request":
            return V(typ="@request")
        if attr == "kwargs" and self.handler_base(base.typ, re.compile(r"(View|ViewSet|Mixin|APIView)$")):
            return self.remote("URL parameter (self.kwargs)", fr.module, node.lineno)
        if attr in K.HTTP_HANDLER_ATTRS and self.handler_base(base.typ, K.HTTP_HANDLER_BASES):
            neutral = frozenset({"redirect", "ssrf"}) if attr == "headers" else frozenset()
            return self.remote(f"web request (self.{attr})", fr.module, node.lineno, neutral=neutral)
        if attr in cls.annotations:
            short = cls.annotations[attr].rsplit(".", 1)[-1]
            if short in K.SAFE_ANNOTATIONS:
                return V()
            nested = self.find_class(self.resolve_name(cls.module, cls.annotations[attr]))
            if nested and any(b.rsplit(".", 1)[-1] in ("Enum", "StrEnum", "IntEnum") for b in nested.bases):
                return V()
            if base.taint:
                return V(dict(base.taint), typ=nested.qual if nested else "")
        method = self.find_method(cls, attr)
        if method is not None:
            return V(ref=method.qual)
        return self.class_attr(base.typ, attr)

    def e_Subscript(self, node: ast.Subscript, st: State, fr: Frame) -> V:
        name = dotted(node.value)
        base = self.expr(node.value, st, fr)
        key = self.expr(node.slice, st, fr)
        if base.fields is not None and key.const is not UNSET:
            try:
                if key.const in base.fields:
                    return base.fields[key.const]
                if isinstance(key.const, int) and key.const < 0 and len(base.fields) + key.const in base.fields:
                    return base.fields[len(base.fields) + key.const]
            except TypeError:
                pass
        if isinstance(node.slice, ast.Slice) and base.const is not UNSET:
            return V()
        if name == "sys.argv":
            return base
        if isinstance(base.const, (str, tuple)) and isinstance(key.const, int) and -len(base.const) <= key.const < len(base.const):
            return V(const=base.const[key.const])
        return V(dict(base.all_taint()))

    # ---- containers ---------------------------------------------------------
    def e_List(self, node: ast.List | ast.Tuple, st: State, fr: Frame) -> V:
        values = [self.expr(e, st, fr) for e in node.elts]
        if len(values) > 200 or any(isinstance(e, ast.Starred) for e in node.elts):
            return V(union(*values))
        out = V(fields=dict(enumerate(values)))
        if values and isinstance(node, ast.Tuple) and all(v.const is not UNSET for v in values):
            out.const = tuple(v.const for v in values)
        return out

    e_Tuple = e_Set = e_List  # noqa: N815

    def e_Dict(self, node: ast.Dict, st: State, fr: Frame) -> V:
        fields: dict = {}
        taint = {}
        for key, val in zip(node.keys, node.values, strict=True):
            value = self.expr(val, st, fr)
            k = self.expr(key, st, fr) if key is not None else V()
            if isinstance(k.const, (str, int)) and k.const is not UNSET:
                fields[k.const] = value
            else:
                merge_taint(taint, value.all_taint())
        return V(taint, fields=fields)

    def comprehension(self, node, elts: list[ast.expr], st: State, fr: Frame) -> V:
        inner = State(dict(st.env))
        for gen in node.generators:
            self.assign(gen.target, self.element(self.expr(gen.iter, inner, fr)), inner, fr)
            for cond in gen.ifs:
                self.expr(cond, inner, fr)
                self.refine(cond, True, inner, fr)
        return V(union(*[self.expr(e, inner, fr) for e in elts]))

    def e_ListComp(self, node: ast.ListComp, st: State, fr: Frame) -> V:
        return self.comprehension(node, [node.elt], st, fr)

    e_SetComp = e_GeneratorExp = e_ListComp  # noqa: N815

    def e_DictComp(self, node: ast.DictComp, st: State, fr: Frame) -> V:
        return self.comprehension(node, [node.key, node.value], st, fr)

    def e_Await(self, node: ast.Await, st: State, fr: Frame) -> V:
        return self.expr(node.value, st, fr)

    e_Starred = e_Await  # noqa: N815

    def e_NamedExpr(self, node: ast.NamedExpr, st: State, fr: Frame) -> V:
        value = self.expr(node.value, st, fr)
        self.assign(node.target, value, st, fr)
        return value

    def e_Yield(self, node: ast.Yield, st: State, fr: Frame) -> V:
        fr.returns.append(self.expr(node.value, st, fr))
        return V()

    def e_Lambda(self, node: ast.Lambda, st: State, fr: Frame) -> V:
        inner = State({**st.env, **{a.arg: V() for a in node.args.args}})
        self.expr(node.body, inner, fr)
        return V()

    @staticmethod
    def step(fr: Frame, line: int, note: str) -> Step:
        return Step(fr.module.path, line, note)
