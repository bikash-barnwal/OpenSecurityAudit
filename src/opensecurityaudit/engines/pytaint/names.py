"""Conditions that make a value safe, and where a name leads to."""

from __future__ import annotations

import ast
import re

from . import knowledge as K
from .indexer import Cls, Func, Module, decorator_names, dotted
from .state import Frame, State
from .values import ALL, UNSET, V, guarded, neutralise


class Names:
    """Mixed into Engine."""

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


def _strict_pattern(pattern: str, method: str) -> bool:
    """True for an anchored allow-list such as ^[A-Za-z0-9_-]+$."""
    if method == "match" and not re.search(r"(\$|\\Z)$", pattern):
        return False
    body = re.sub(r"\[[^\]^][^\]]*\]|\\[dw]|\{\d+(,\d*)?\}", "", pattern)
    return "." not in body.replace("\\.", "") and "\\S" not in body and "[^" not in pattern
