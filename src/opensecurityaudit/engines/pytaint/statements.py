"""What each Python statement does to the known values."""

from __future__ import annotations

import ast

from .indexer import dotted
from .state import Frame, State
from .values import UNSET, Step, V, join, merge_taint


class Statements:
    """Mixed into Engine."""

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


def _hashable(value: object) -> bool:
    return isinstance(value, (str, int, float, bool, bytes, type(None)))
