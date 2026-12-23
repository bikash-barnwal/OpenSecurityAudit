"""Operators in Python: joined texts, comparisons and choices."""

from __future__ import annotations

import ast
import operator
import re

from . import knowledge as K
from .state import Frame, State
from .values import CLEAN_PREFIX, UNSET, Taint, V, join, union


BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Mod: operator.mod,
    ast.FloorDiv: operator.floordiv, ast.Div: operator.truediv, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
}
COMPARES = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt,
    ast.GtE: operator.ge, ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
    ast.Is: lambda a, b: a is b, ast.IsNot: lambda a, b: a is not b,
}
MAX_CONST = 2000


class Operators:
    """Mixed into Engine, through ExprMixin."""

    # ---- operators ----------------------------------------------------------
    def e_BinOp(self, node: ast.BinOp, st: State, fr: Frame) -> V:
        left, right = self.expr(node.left, st, fr), self.expr(node.right, st, fr)
        if isinstance(node.op, ast.Div) and left.typ.startswith("pathlib"):
            return V(self.embed(union(left, right), ""), typ=left.typ, prefix=left.prefix)
        return self.binop(node.op, left, right)

    def binop(self, op: ast.operator, left: V, right: V) -> V:
        if left.const is not UNSET and right.const is not UNSET:
            return V(const=self.fold(BINOPS.get(type(op)), left.const, right.const))
        if isinstance(op, ast.Add):
            if left.fields is not None and right.fields is not None:
                return V(union(left, right))
            return self.concat([left, right])
        if isinstance(op, ast.Mod) and isinstance(left.const, (str, bytes)):
            return self.template(str(left.const), "%", right)
        return V(union(left, right)) if isinstance(op, (ast.Mod, ast.Mult, ast.BitOr)) else V()

    @staticmethod
    def fold(fn, a: object, b: object) -> object:
        ok = (int, float, str, bool)
        if fn is None or not isinstance(a, ok) or not isinstance(b, ok):
            return UNSET
        if fn is operator.mul and (isinstance(a, str) or isinstance(b, str)):
            return UNSET
        if any(isinstance(x, int) and abs(x) > 10**12 for x in (a, b)):
            return UNSET
        try:
            out = fn(a, b)
        except (TypeError, ValueError, ZeroDivisionError, KeyError, OverflowError):
            return UNSET
        return UNSET if isinstance(out, str) and len(out) > MAX_CONST else out

    def concat(self, parts: list[V]) -> V:
        if all(isinstance(p.const, str) for p in parts) and sum(len(p.const) for p in parts) < MAX_CONST:
            return V(const="".join(p.const for p in parts))
        head = ""
        for part in parts:
            if part.const is not UNSET:
                head += str(part.const)
                continue
            head += part.head() or ""
            break
        text = " ".join(str(p.const) if p.const is not UNSET else (p.prefix or "") for p in parts)
        fixed = any(p.const not in (UNSET, "") or (p.const is UNSET and not p.all_taint()) for p in parts)
        taint = union(*parts)
        return V(self.embed(taint, text) if fixed or len(parts) > 1 else taint, prefix=head)

    @staticmethod
    def embed(taint, text: str):
        kind = "sql" if K.SQL_WORDS.search(text) else "text"
        return {o: Taint(t.neutral, t.steps, "sql" if "sql" in (kind, t.embedded) else kind, t.guard) for o, t in taint.items()}

    def template(self, text: str, style: str, *values: V) -> V:
        cut = re.search(r"%[^%]" if style == "%" else r"\{", text)
        head = text[: cut.start()] if cut else text
        taint = self.embed(union(*values), text)
        if style == "%" and re.search(r"%[^%]", text) and not re.search(r"%(\(\w+\))?[-#0 +\d.]*[srac]", text):
            taint = {}  # only numeric placeholders
        first = next((v for v in values), V())
        if first.fields:
            first = next(iter(first.fields.values()))
        if cut and not first.all_taint():
            head += CLEAN_PREFIX
        return V(taint, prefix=head)

    def e_JoinedStr(self, node: ast.JoinedStr, st: State, fr: Frame) -> V:
        return self.concat([self.expr(p, st, fr) for p in node.values])

    def e_FormattedValue(self, node: ast.FormattedValue, st: State, fr: Frame) -> V:
        value = self.expr(node.value, st, fr)
        if value.const is not UNSET and node.format_spec is None:
            return V(const=str(value.const))
        return V(dict(value.all_taint()), prefix=value.prefix)

    def e_BoolOp(self, node: ast.BoolOp, st: State, fr: Frame) -> V:
        out: V | None = None
        for part in node.values:
            value = self.expr(part, st, fr)
            if value.const is not UNSET and not value.const and isinstance(node.op, ast.Or):
                continue
            out = value if out is None else join(out, value)
        return out or V()

    def e_UnaryOp(self, node: ast.UnaryOp, st: State, fr: Frame) -> V:
        value = self.expr(node.operand, st, fr)
        if value.const is UNSET:
            return V()
        if isinstance(node.op, ast.Not):
            return V(const=not value.const)
        if isinstance(node.op, ast.USub) and isinstance(value.const, (int, float)):
            return V(const=-value.const)
        return V()

    def e_Compare(self, node: ast.Compare, st: State, fr: Frame) -> V:
        left = self.expr(node.left, st, fr)
        rights = [self.expr(c, st, fr) for c in node.comparators]
        if len(rights) != 1 or left.const is UNSET or rights[0].const is UNSET:
            return V()
        return V(const=self.fold(COMPARES.get(type(node.ops[0])), left.const, rights[0].const))

    def e_IfExp(self, node: ast.IfExp, st: State, fr: Frame) -> V:
        test = self.expr(node.test, st, fr)
        if test.const is not UNSET:
            return self.expr(node.body if test.const else node.orelse, st, fr)
        yes, no = State(dict(st.env)), State(dict(st.env))
        self.refine(node.test, True, yes, fr)
        self.refine(node.test, False, no, fr)
        return join(self.expr(node.body, yes, fr), self.expr(node.orelse, no, fr))
